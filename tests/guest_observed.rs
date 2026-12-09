//! `playpen run --profile observed-native` against the installed observer
//! service (bn-1szh; docs/sandbox-plan.md 14.17, 19.2 ADM-01, ADM-02,
//! EVD-02). Run as root in a disposable KVM guest booted with `bpf` in its
//! LSM list: `tests/guest/run.sh guest_observed`.
//!
//! The service (`playpen observer serve`, the debug binary) runs under
//! UID 990 in a cgroup of its own; the operator is UID 1000 (`op`). Each
//! case starts its own service, as root, and runs the launcher as the
//! operator, rootless, with no capability. The guest gives the operator
//! what a host's login gives it, made by the test as root before the
//! first case ([`host`]):
//!
//! - an `/etc/passwd` naming `op` and a subordinate range for it (staged),
//!   and copies of `newuidmap` and `newgidmap` with their file capabilities;
//! - the netfilter modules `native`'s ruleset needs, loaded;
//! - `/run/user/1000` and a process of UID 1000 in the user manager's
//!   cgroup, which `native` checks before it takes a subordinate ID;
//! - a cgroup delegated to the operator (`/sys/fs/cgroup/obs-op`, its
//!   directory and `cgroup.procs`, `cgroup.subtree_control` and
//!   `cgroup.threads` the operator's), into which the test moves each
//!   launcher before it runs: the launcher makes the run's cgroup there,
//!   from outside the run. On a real host the user manager's transient
//!   scope (`Delegate=yes`) is that cgroup instead.
//!
//! The cases: the positive run (`sh -c 'echo hi > out; echo held'`, its
//! standard output a regular file the launcher holds), whose verdict the
//! service writes from the journal and the report carries; nothing of
//! the command before the service answers `ENROLL` (ADM-02, with
//! `PLAYPEN_TEST_STOP_BEFORE_ENROLL`); the refusals before release (no
//! service, a listener under the operator's UID, a service with fewer LSM
//! programs attached than the sensor has, no `bpf` in the LSM list); a
//! stalled `--events-fd` and an unwritable report leaving the verdict as
//! the journal makes it (EVD-02); and an enrolled task refused `mkdir` and
//! `open` in its own run cgroup, which the service registered with the
//! guard before it answered (comment 2 of bn-1szh).
//!
//! The trust anchors (review th-27gcfn, plan 14.17): refusals before
//! release for the reviewer's attack (an operator-written configuration
//! and a listener under a subordinate UID answering with a whole
//! sensor), a writable directory above the configuration, a symbolic
//! link in its path, a service UID that is the command's or in the
//! operator's subordinate range, and a socket root did not make listen;
//! and a verdict replaced by a symbolic link, which is not read
//! (`PLAYPEN_TEST_STOP_BEFORE_VERDICT`). The stand-in service binds the
//! shared socket in a tree the test makes as the installed service would.
//!
//! The service must start single-threaded and the parties are forked, so
//! this target has no libtest harness, as `guest_admission`.

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, EnrollFds, Reply};
use playpen::observer::collect::SensorRecord;
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::load::PIN_DIR;
use playpen::observer::policy::{self, PolicyDoc};

const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;
/// The first of the operator's subordinate UIDs, as the attacker's.
const ATTACKER: u32 = 100_000;
/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;
/// The operator's delegated cgroup.
const OP_CGROUP: &str = "/sys/fs/cgroup/obs-op";
/// The services' cgroup.
const SVC_CGROUP: &str = "/sys/fs/cgroup/obs-svc";
/// Where the test keeps the copies and files it makes.
const OBS: &str = "/run/obs";

type Case = fn();

/// The cases, by name.
const CASES: [(&str, Case); 15] = [
    (
        "observed_native_runs_clean_and_its_journal_holds_the_write",
        positive,
    ),
    (
        "adm02_nothing_of_the_command_runs_before_the_enroll_reply",
        sentinel,
    ),
    ("refused_before_release_without_a_service", no_service),
    (
        "refused_before_release_with_a_service_under_the_operators_uid",
        operator_uid_service,
    ),
    (
        "refused_before_release_when_a_guard_program_is_not_attached",
        short_guard,
    ),
    (
        "refused_before_release_without_bpf_in_the_lsm_list",
        no_bpf_lsm,
    ),
    (
        "evd02_a_stalled_event_reader_or_unwritable_report_leaves_the_verdict",
        evd02,
    ),
    (
        "an_enrolled_task_cannot_open_or_make_anything_in_its_run_cgroup",
        cgroup_guarded,
    ),
    (
        "refused_before_release_with_an_operator_written_config_and_a_subordinate_listener",
        attack,
    ),
    (
        "refused_before_release_when_a_directory_above_the_config_is_writable",
        writable_parent,
    ),
    (
        "refused_before_release_with_a_symbolic_link_in_the_config_path",
        linked_config,
    ),
    (
        "refused_before_release_when_the_service_uid_is_the_workloads",
        workload_uid,
    ),
    (
        "refused_before_release_when_the_service_uid_is_a_subordinate_id",
        subordinate_uid,
    ),
    (
        "refused_before_release_when_root_did_not_make_the_socket_listen",
        unprivileged_listener,
    ),
    (
        "a_verdict_replaced_by_a_symbolic_link_is_not_read",
        linked_verdict,
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--fake-service") {
        fake_service(&args[1..]);
        return;
    }
    let cases = CASES;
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
    let filtered = cases.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_observed"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    let host = host();
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default();
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
        remove_pins();
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    drop(host);
    holders("/out");
    if failed > 0 {
        std::process::exit(101);
    }
}

/// Prints each process that still holds a file under `top` open or as
/// its working directory: the results disk must unmount at the end.
fn holders(top: &str) {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return;
    };
    for p in procs.flatten() {
        let pid = p.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let mut links: Vec<PathBuf> = vec![p.path().join("cwd")];
        if let Ok(fds) = std::fs::read_dir(p.path().join("fd")) {
            links.extend(fds.flatten().map(|f| f.path()));
        }
        for l in links {
            if let Ok(t) = std::fs::read_link(&l)
                && t.starts_with(top)
            {
                let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                show(&format!(
                    "holder: pid {pid} ({}) {} -> {}",
                    comm.trim(),
                    l.display(),
                    t.display()
                ));
            }
        }
    }
}

/// For a verdict that is not clean: where each finding's object is, by
/// its device in the mount table and a walk below each such mount.
fn explain(n: &serde_json::Value) {
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    for f in n["observer"]["lines"].as_array().into_iter().flatten() {
        let f = f.as_str().unwrap_or_default();
        let word = |k: &str| {
            f.split(' ')
                .find_map(|w| w.strip_prefix(k))
                .and_then(|v| v.parse::<u64>().ok())
        };
        let (Some(dev), Some(ino)) = (word("dev="), word("ino=")) else {
            continue;
        };
        let (major, minor) = (libc::major(dev), libc::minor(dev));
        for l in table.lines() {
            let w: Vec<&str> = l.split(' ').collect();
            if w.get(2) != Some(&format!("{major}:{minor}").as_str()) {
                continue;
            }
            show(&format!("finding dev {major}:{minor} ino {ino}: mount {l}"));
            let mut stack = vec![(PathBuf::from(w[4]), 0)];
            while let Some((d, depth)) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&d) else {
                    continue;
                };
                for e in rd.flatten() {
                    let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                        continue;
                    };
                    if m.dev() != dev {
                        continue;
                    }
                    if m.ino() == ino {
                        show(&format!("finding object: {}", e.path().display()));
                    }
                    if m.is_dir() && depth < 6 {
                        stack.push((e.path(), depth + 1));
                    }
                }
            }
        }
    }
}

fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn check(r: libc::c_int, what: &str) {
    assert!(r == 0, "{what}: {}", io::Error::last_os_error());
}

fn write(path: &str, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {text:?} to {path}: {e}"));
}

/// Makes `path` (if missing) with `uid` as owner and group, and `mode`.
fn make_dir(path: &Path, uid: u32, mode: u32) {
    std::fs::create_dir_all(path).expect("mkdir");
    std::os::unix::fs::chown(path, Some(uid), Some(uid)).expect("chown");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The sensor's pin directory as the installed load makes it: root's,
/// mode 0700, on the BPF filesystem; removed after each case.
fn pins() {
    make_dir(Path::new(PIN_DIR), 0, 0o700);
}

fn chown(path: &str, uid: u32, gid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .unwrap_or_else(|e| panic!("chown {path}: {e}"));
}

// ---- the host the operator needs ----

/// What [`host`] leaves running: the user manager's stand-in.
struct Host {
    manager: Child,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.manager.kill();
        let _ = self.manager.wait();
    }
}

/// Makes the guest a host `native` runs on for the operator (see the
/// module documentation).
fn host() -> Host {
    // The guest's /run is a tmpfs mounted with mode 1777; a host's is
    // root's, 0755, and the launcher trusts no configuration beneath a
    // directory others can write.
    std::fs::set_permissions("/run", std::fs::Permissions::from_mode(0o755)).expect("chmod /run");
    std::fs::create_dir_all(OBS).expect("mkdir /run/obs");
    std::fs::set_permissions(OBS, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    // The operator, and the service's own user, by name.
    write(
        &format!("{OBS}/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:op:/home/op:/bin/bash\nobserver:x:990:991::/:/usr/bin/false\n",
    );
    write(
        &format!("{OBS}/group"),
        "root:x:0:\nop:x:1000:\nobserver:x:991:\n",
    );
    for f in ["passwd", "group"] {
        nix::mount::mount(
            Some(Path::new(&format!("{OBS}/{f}"))),
            Path::new(&format!("/etc/{f}")),
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap_or_else(|e| panic!("bind /etc/{f}: {e}"));
    }
    // newuidmap and newgidmap with their capabilities, as a distribution
    // installs them; the staged files are not root's.
    std::fs::create_dir_all(format!("{OBS}/bin")).expect("mkdir");
    for (tool, cap) in [("newuidmap", 7_u32), ("newgidmap", 6)] {
        let to = format!("{OBS}/bin/{tool}");
        std::fs::copy(format!("/usr/bin/{tool}"), &to).expect("copy the tool");
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        // struct vfs_cap_data, revision 2, effective: the capability
        // permitted and effective.
        let mut v = Vec::new();
        v.extend_from_slice(&(0x0200_0000_u32 | 1).to_le_bytes());
        v.extend_from_slice(&(1_u32 << cap).to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        let path = std::ffi::CString::new(to).expect("path");
        // SAFETY: setxattr with a NUL-terminated path and name and a live
        // buffer of the length given.
        let r = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"security.capability".as_ptr(),
                v.as_ptr().cast(),
                v.len(),
                0,
            )
        };
        check(r, "setxattr security.capability");
    }
    // The netfilter modules, in order.
    let order = std::fs::read_to_string("/etc/guest/nf/order").expect("the module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/nf/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty
        // parameter string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
    // The runtime directory a login makes, and the user manager's cgroup
    // with a process of the operator's in it.
    let rt = format!("/run/user/{OPERATOR}");
    std::fs::create_dir_all(&rt).expect("mkdir /run/user/1000");
    chown(&rt, OPERATOR, OPERATOR);
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids");
    let init_scope = format!(
        "/sys/fs/cgroup/user.slice/user-{OPERATOR}.slice/user@{OPERATOR}.service/init.scope"
    );
    std::fs::create_dir_all(&init_scope).expect("the manager's cgroup");
    let procs = format!("{init_scope}/cgroup.procs");
    // SAFETY: pre_exec runs in the child before exec: a write and
    // credential calls only.
    let manager = unsafe {
        Command::new("/usr/bin/sleep")
            .arg("100000")
            .stdin(Stdio::null())
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                become_user(OPERATOR, OPERATOR)
            })
            .spawn()
    }
    .expect("the manager's stand-in");
    // The operator's delegated cgroup.
    std::fs::create_dir_all(OP_CGROUP).expect("mkdir the delegated cgroup");
    for f in [
        "",
        "/cgroup.procs",
        "/cgroup.subtree_control",
        "/cgroup.threads",
    ] {
        chown(&format!("{OP_CGROUP}{f}"), OPERATOR, OPERATOR);
    }
    std::fs::create_dir_all(SVC_CGROUP).expect("mkdir the services' cgroup");
    Host { manager }
}

/// Empties the operator's delegated cgroup of what a killed launcher left
/// (its `sup` and `run` groups and their controllers), so that the next
/// launcher holds it alone.
fn reset_op_cgroup() {
    for g in ["run", "sup"] {
        let dir = format!("{OP_CGROUP}/{g}");
        if !Path::new(&dir).exists() {
            continue;
        }
        let _ = std::fs::write(format!("{dir}/cgroup.kill"), "1");
        let end = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(format!("{dir}/cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
        {
            assert!(Instant::now() < end, "{dir} did not empty");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir(&dir).unwrap_or_else(|e| panic!("rmdir {dir}: {e}"));
    }
    let _ = std::fs::write(
        format!("{OP_CGROUP}/cgroup.subtree_control"),
        "-memory -pids",
    );
}

/// Becomes `uid` and `gid` from root, with no supplementary group.
fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---- the service ----

/// One case's service paths: under `/run/obs-NAME`, `/out/obs-NAME`
/// (the journals) and `/tiny/obs-NAME` (the status log, which must be on
/// another filesystem).
struct Setup {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self::with_service(name, SERVICE_UID)
    }

    /// A setup whose configuration names `uid` as the service UID.
    fn with_service(name: &str, uid: u32) -> Self {
        let dir = PathBuf::from(format!("/run/obs-{name}"));
        std::fs::create_dir(&dir).expect("make the configuration's directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let s = Self {
            config: dir.join("observer.conf"),
            state: PathBuf::from(format!("/out/obs-{name}/state")),
            status: PathBuf::from(format!("/tiny/obs-{name}/status")),
            runtime: dir.join("rt"),
            dir,
        };
        let text = format!(
            "service_uid={uid}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            s.state.display(),
            s.status.display(),
            s.runtime.display()
        );
        std::fs::write(&s.config, text).expect("write the configuration");
        std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::create_dir(s.op()).expect("mkdir the operator's directory");
        chown(s.op().to_str().expect("path"), OPERATOR, OPERATOR);
        s
    }

    /// A directory of the operator's, for the reports the launcher writes.
    fn op(&self) -> PathBuf {
        self.dir.join("op")
    }

    fn operator_socket(&self) -> PathBuf {
        self.runtime
            .join("operator")
            .join(OPERATOR.to_string())
            .join(admission::SOCKET)
    }

    fn shared_socket(&self) -> PathBuf {
        self.runtime.join("shared").join(admission::SOCKET)
    }

    /// The service tree a stand-in needs, as the installed service makes
    /// it for service UID `uid`: the shared socket's directory and the
    /// reports directory `uid`'s, mode 0755, beneath directories of
    /// root's, mode 0755.
    fn tree(&self, uid: u32) {
        let top = self.state.parent().expect("a parent");
        for (path, owner, mode) in [
            (top.to_path_buf(), 0, 0o755),
            (self.state.clone(), 0, 0o755),
            (self.state.join("reports"), uid, 0o755),
            (self.runtime.clone(), 0, 0o755),
            (self.runtime.join("shared"), uid, 0o755),
        ] {
            make_dir(&path, owner, mode);
        }
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.status.join("status.log")).unwrap_or_default()
    }

    fn journal_dir(&self) -> PathBuf {
        self.state.join("journal")
    }

    fn verdict(&self, run: RunId) -> String {
        std::fs::read_to_string(admission::verdict_path(&self.state.join("reports"), run))
            .unwrap_or_else(|e| panic!("run {run}'s verdict: {e}"))
    }
}

/// A running service; killed, and its pins removed, when dropped.
struct Svc {
    child: Option<Child>,
    out: PathBuf,
    err: PathBuf,
}

impl Drop for Svc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        remove_pins();
    }
}

fn remove_pins() {
    if let Ok(entries) = std::fs::read_dir(PIN_DIR) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir(PIN_DIR);
}

/// Starts the service on `s`, in its own cgroup, and waits until it is
/// ready.
fn start(s: &Setup) -> Svc {
    let out = s.dir.join("stdout");
    let err = s.dir.join("stderr");
    let procs = format!("{SVC_CGROUP}/cgroup.procs");
    // SAFETY: pre_exec writes one file before exec.
    let child = unsafe {
        Command::new(PLAYPEN)
            .args(["observer", "serve", "--config"])
            .arg(&s.config)
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).expect("stdout file"))
            .stderr(std::fs::File::create(&err).expect("stderr file"))
            .pre_exec(move || std::fs::write(&procs, std::process::id().to_string()))
            .spawn()
    }
    .expect("spawn the service");
    let mut svc = Svc {
        child: Some(child),
        out,
        err,
    };
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let ready = std::fs::read_to_string(&svc.out)
            .is_ok_and(|o| o.lines().any(|l| l.starts_with("playpen observer: ready ")));
        if ready {
            return svc;
        }
        let c = svc.child.as_mut().expect("a child");
        if let Some(st) = c.try_wait().expect("try_wait") {
            panic!(
                "the service exited ({st}) before ready: {}",
                std::fs::read_to_string(&svc.err).unwrap_or_default()
            );
        }
        assert!(Instant::now() < end, "the service was not ready in 120 s");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Svc {
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err).unwrap_or_default()
    }
}

// ---- the launcher ----

/// How a launcher's standard streams and extra descriptor are set.
#[derive(Default)]
struct Io {
    /// A file for standard output; a pipe the test reads otherwise.
    stdout_file: Option<PathBuf>,
    /// A descriptor to put at 3 (`--events-fd 3`).
    fd3: Option<OwnedFd>,
    /// More environment.
    env: Vec<(&'static str, &'static str)>,
}

/// Spawns `playpen run --profile observed-native --observer-config CONFIG
/// --no-network ARGS -- COMMAND` as the operator, moved into the delegated
/// cgroup first, with standard error to `err`.
fn launch(config: &Path, args: &[&str], command: &[&str], io: Io, err: &Path) -> Child {
    reset_op_cgroup();
    let procs = format!("{OP_CGROUP}/cgroup.procs");
    let fd3 = io.fd3.map(|f| {
        // Kept open, and not at 3 yet: dup2 in the child.
        let raw = f.as_raw_fd();
        std::mem::forget(f);
        raw
    });
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["run", "--profile", "observed-native", "--observer-config"])
        .arg(config)
        .arg("--no-network")
        .args(args)
        .arg("--")
        .args(command)
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .envs(io.env.iter().copied())
        .current_dir("/tmp")
        .stdin(Stdio::null())
        .stderr(std::fs::File::create(err).expect("stderr file"));
    match &io.stdout_file {
        Some(p) => cmd.stdout(std::fs::File::create(p).expect("stdout file")),
        None => cmd.stdout(Stdio::piped()),
    };
    // SAFETY: pre_exec writes one file, moves a descriptor and changes
    // credentials before exec.
    unsafe {
        cmd.pre_exec(move || {
            std::fs::write(&procs, std::process::id().to_string())?;
            if let Some(raw) = fd3
                && libc::dup2(raw, 3) != 3
            {
                return Err(io::Error::last_os_error());
            }
            become_user(OPERATOR, OPERATOR)
        });
    }
    let child = cmd.spawn().expect("spawn playpen");
    if let Some(raw) = fd3 {
        // SAFETY: the descriptor forgotten above; the child has its copy.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    child
}

/// Waits up to `limit` for `c`; its exit code.
fn wait(c: &mut Child, limit: Duration) -> i32 {
    let end = Instant::now() + limit;
    loop {
        if let Some(st) = c.try_wait().expect("try_wait") {
            return st.code().unwrap_or(-1);
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            panic!("playpen did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn report(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("the report: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("the report: {e}: {text}"))
}

/// The run the service enrolled for the launcher, from the report.
fn run_of(r: &serde_json::Value) -> RunId {
    let s = r["native"]["observer"]["run"]
        .as_str()
        .unwrap_or_else(|| panic!("no observer run in the report: {r}"));
    RunId(u64::from_str_radix(s, 16).expect("a run id"))
}

/// Waits until `run`'s journal ends with `CLOSE`; the scan.
fn closed(s: &Setup, run: RunId) -> journal::Scan {
    let path = s.journal_dir().join(format!("run-{run}.journal"));
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(scan) = journal::read_journal(&path, run)
            && scan.records.last().is_some_and(|r| r.close().is_some())
        {
            return scan;
        }
        assert!(
            Instant::now() < end,
            "run {run} did not close in 30 s; status log:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The run's completed writes: `(ino, bytes, comm)`.
fn writes(scan: &journal::Scan) -> Vec<(u64, i64, String)> {
    scan.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_VFS_WRITE)
        .map(|e| {
            let comm = e.comm.split(|&b| b == 0).next().unwrap_or_default();
            (e.ino, e.ret, String::from_utf8_lossy(comm).into_owned())
        })
        .collect()
}

/// The `VERDICT` line of a verdict file.
fn verdict_line(text: &str) -> &str {
    text.lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_else(|| panic!("no VERDICT line in {text:?}"))
}

/// Runs the positive command under `s`'s service with `io` and extra
/// `args`; the report, the run, and playpen's exit code.
fn positive_run(s: &Setup, name: &str, args: &[&str], io: Io) -> (i32, PathBuf, PathBuf) {
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut a = vec!["--report", rep.to_str().expect("path")];
    a.extend_from_slice(args);
    let mut c = launch(
        &s.config,
        &a,
        &["sh", "-c", "echo hi > out; echo held"],
        io,
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    (code, rep, err)
}

// ---- case: the positive run ----

fn positive() {
    let s = Setup::new("positive");
    let svc = start(&s);
    let stdout = s.dir.join("positive.stdout");
    let (code, rep, err) = positive_run(
        &s,
        "positive",
        &[],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
    );
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    show(&format!("playpen exit {code}; stderr:\n{errtext}"));
    assert_eq!(code, 0, "playpen's exit; service stderr: {}", svc.stderr());
    let rj = report(&rep);
    let n = &rj["native"];
    show(&format!("report.native.observer: {}", n["observer"]));
    assert_eq!(n["profile"], "observed-native");
    assert_eq!(n["observation"], "protected host observer");
    assert_eq!(n["effect_coverage"], "qualified_scope", "{n}");
    if n["observer"]["verdict"] != "clean" {
        explain(n);
    }
    assert_eq!(n["observer"]["verdict"], "clean", "{n}");
    assert_eq!(n["observer"]["claim_scope"], "qualified_effect_paths");
    // The command's standard output was a file the launcher held: its
    // write was granted by the file's identity, and it is there.
    assert_eq!(std::fs::read_to_string(&stdout).expect("stdout"), "held\n");
    let run = run_of(&rj);
    let scan = closed(&s, run);
    let w = writes(&scan);
    show(&format!("run {run}: writes (ino, bytes, comm): {w:?}"));
    // `out` is in the run's private home: the write of "hi\n" by sh.
    assert!(
        w.iter().any(|(_, ret, comm)| *ret == 3 && comm == "sh"),
        "no 3-byte write by sh in run {run}'s journal: {w:?}"
    );
    let ino = std::fs::metadata(&stdout).expect("stdout").ino();
    assert!(
        w.iter().any(|(i, ret, _)| *i == ino && *ret == 5),
        "no write of \"held\\n\" to the held stdout (ino {ino}) in run {run}'s journal: {w:?}"
    );
    // The report's verdict is the service's, from the journal.
    let v = s.verdict(run);
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-")
    );
    // The service logs the line after it wrote the verdict, which the
    // launcher may have read already.
    let end = Instant::now() + Duration::from_secs(10);
    let has = |status: &str| {
        status
            .lines()
            .any(|l| l.starts_with("ADMIT-VERDICT ") && l.contains(&format!("admitted={run}")))
    };
    let mut status = s.status_log();
    while !has(&status) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        status = s.status_log();
    }
    assert!(
        has(&status),
        "no ADMIT-VERDICT line for run {run}:\n{status}"
    );
}

// ---- case: ADM-02 ----

/// The state letter of `/proc/PID/stat`.
fn state(pid: u32) -> char {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next())
        .unwrap_or('?')
}

fn readable_now(fd: &impl AsRawFd) -> Vec<u8> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd without waiting.
    if unsafe { libc::poll(&raw mut p, 1, 0) } <= 0 {
        return Vec::new();
    }
    let mut b = [0_u8; 4096];
    // SAFETY: a read into a live buffer of its length.
    let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
    b[..usize::try_from(n).unwrap_or(0)].to_vec()
}

fn sentinel() {
    let s = Setup::new("sentinel");
    let svc = start(&s);
    let err = s.dir.join("sentinel.stderr");
    let rep = s.op().join("sentinel.json");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo first; echo hi > out"],
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_ENROLL", "1")],
            ..Io::default()
        },
        &err,
    );
    let mut out = c.stdout.take().expect("stdout");
    let pid = c.id();
    let end = Instant::now() + Duration::from_secs(60);
    while state(pid) != 'T' {
        assert!(
            Instant::now() < end,
            "playpen did not stop before ENROLL in 60 s: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        assert!(
            c.try_wait().expect("try_wait").is_none(),
            "playpen exited before ENROLL: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The run's init is parked; give a released command time to act.
    std::thread::sleep(Duration::from_secs(2));
    let early = readable_now(&out);
    let admits_before = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT "))
        .count();
    show(&format!(
        "while playpen was stopped before ENROLL: stdout {:?}, ADMIT lines {admits_before}",
        String::from_utf8_lossy(&early)
    ));
    if !early.is_empty() || admits_before != 0 {
        let _ = c.kill();
        let _ = c.wait();
    }
    assert!(
        early.is_empty(),
        "the command wrote {:?} before the service answered ENROLL",
        String::from_utf8_lossy(&early)
    );
    assert_eq!(
        admits_before, 0,
        "a run was admitted before ENROLL was sent"
    );
    // SAFETY: a signal to our own child.
    check(
        unsafe { libc::kill(i32::try_from(pid).expect("pid"), libc::SIGCONT) },
        "SIGCONT",
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let mut rest = String::new();
    let _ = out.read_to_string(&mut rest);
    assert_eq!(
        code,
        0,
        "playpen's exit: {}; service: {}",
        std::fs::read_to_string(&err).unwrap_or_default(),
        svc.stderr()
    );
    assert_eq!(rest, "first\n");
    let r = report(&rep);
    assert_eq!(r["native"]["observer"]["verdict"], "clean", "{r}");
}

// ---- cases: refusals before release ----

/// Asserts a refused launch: nothing written to its standard output (the
/// command's first act would be to), a report saying nothing ran, and
/// `want` in its message.
fn refused(s: &Setup, name: &str, want: &str) {
    refused_with(s, &s.config, name, want);
}

/// [`refused`], with the configuration at `config`.
fn refused_with(s: &Setup, config: &Path, name: &str, want: &str) {
    let err = s.dir.join(format!("{name}.stderr"));
    let rep = s.op().join(format!("{name}.json"));
    let mut c = launch(
        config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        Io::default(),
        &err,
    );
    let mut out = c.stdout.take().expect("stdout");
    let code = wait(&mut c, Duration::from_secs(120));
    let mut text = String::new();
    let _ = out.read_to_string(&mut text);
    let r = report(&rep);
    show(&format!(
        "{name}: exit {code}; outcome {}; message {}",
        r["outcome"], r["message"]
    ));
    assert_ne!(code, 0);
    assert_eq!(text, "", "the command ran");
    assert!(
        r["outcome"] == "refused" || r["outcome"] == "not_started",
        "{r}"
    );
    assert!(r["started_at"].is_null(), "{r}");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(msg.contains(want), "{want:?} not in {msg:?}");
}

fn no_service() {
    let s = Setup::new("none");
    refused(&s, "none", "none answers on");
}

/// This binary as a stand-in for the service: `--fake-service SOCKET
/// OWNER UID BIND REPLY`. With `BIND` `root` it binds and listens on
/// `SOCKET` as root and gives the socket to `OWNER`, as the installed
/// service does, then becomes `UID`; with `user` it becomes `UID` first.
/// It says `listening` on standard output and answers each connection
/// with `REPLY` (or nothing, with `-`).
fn fake_service(args: &[String]) {
    let [socket, owner, uid, bind, reply] = args else {
        eprintln!("usage: --fake-service SOCKET OWNER UID BIND REPLY");
        std::process::exit(2);
    };
    let socket = PathBuf::from(socket);
    let owner: u32 = owner.parse().expect("a UID");
    let uid: u32 = uid.parse().expect("a UID");
    // The operator's and the attacker's subordinate UID keep their own
    // number as GID; any other stands in for the service, with its GID.
    let gid = if uid == OPERATOR || uid == ATTACKER {
        uid
    } else {
        SERVICE_GID
    };
    let listener = if bind == "root" {
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::os::unix::fs::chown(&socket, Some(owner), Some(owner)).expect("chown");
        // Anyone may connect, as to the installed service's shared socket.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        // Listening began as root; now the UID a client sees.
        become_user(uid, gid).expect("become");
        l
    } else {
        become_user(uid, gid).expect("become");
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        l
    };
    println!("listening");
    let _ = io::stdout().flush();
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        if reply != "-" {
            // Wait for the request (and its descriptors) before answering.
            let mut b = [0_u8; 256];
            let _ = conn.read(&mut b);
            let _ = conn.write_all(format!("{reply}\n").as_bytes());
        }
    }
}

/// How a stand-in binds its socket.
#[derive(Clone, Copy)]
enum Bind {
    /// As root, before it becomes its UID: as the installed service.
    Root,
    /// As its UID: as anyone but root can.
    User,
}

/// Starts [`fake_service`] on `socket`, its socket `owner`'s, as `uid`.
fn fake(socket: &Path, owner: u32, uid: u32, bind: Bind, reply: &str) -> Child {
    let mut c = Command::new(std::env::current_exe().expect("this binary"))
        .arg("--fake-service")
        .arg(socket)
        .arg(owner.to_string())
        .arg(uid.to_string())
        .arg(match bind {
            Bind::Root => "root",
            Bind::User => "user",
        })
        .arg(reply)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the fake service");
    let mut line = [0_u8; 10];
    c.stdout
        .as_mut()
        .expect("stdout")
        .read_exact(&mut line)
        .expect("the fake service's line");
    assert_eq!(&line, b"listening\n");
    c
}

/// A reply `OK` with as many LSM programs as the sensor has.
fn whole_ok() -> String {
    format!(
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm={}",
        playpen::observed::expected_lsm().expect("the sensor's LSM programs")
    )
}

fn operator_uid_service() {
    let s = Setup::new("opuid");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(&s.shared_socket(), SERVICE_UID, OPERATOR, Bind::Root, "-");
    refused(&s, "opuid", "runs as your own UID 1000");
    let _ = f.kill();
    let _ = f.wait();
}

fn short_guard() {
    let s = Setup::new("short");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(
        &s.shared_socket(),
        SERVICE_UID,
        SERVICE_UID,
        Bind::Root,
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm=1",
    );
    refused(&s, "short", "of the sensor's");
    let _ = f.kill();
    let _ = f.wait();
}

fn no_bpf_lsm() {
    let s = Setup::new("nobpf");
    let _svc = start(&s);
    let list = format!("{OBS}/lsm");
    write(&list, "capability,landlock,lockdown,yama");
    let target = Path::new(playpen::observer::load::LSM_LIST);
    nix::mount::mount(
        Some(Path::new(&list)),
        target,
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind over the LSM list");
    let r =
        std::panic::catch_unwind(|| refused(&s, "nobpf", "bpf is not in the kernel's LSM list"));
    nix::mount::umount(target).expect("umount the LSM list");
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
}

// ---- case: EVD-02 ----

fn evd02() {
    let s = Setup::new("evd02");
    let svc = start(&s);
    // A stalled reader: a full pipe whose read end the test holds and
    // never reads.
    let (reader, w) = pipe();
    // SAFETY: fcntl with integer arguments on a live descriptor.
    unsafe {
        libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, 4096);
        libc::fcntl(w.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
    }
    // SAFETY: writes from a live buffer until the pipe is full.
    while unsafe { libc::write(w.as_raw_fd(), b"x".as_ptr().cast(), 1) } == 1 {}
    // SAFETY: back to blocking for the launcher, which sets its own.
    unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETFL, 0) };
    let stalled = s.dir.join("stalled.stdout");
    let (code, rep, err) = positive_run(
        &s,
        "stalled",
        &["--events-fd", "3"],
        Io {
            stdout_file: Some(stalled),
            fd3: Some(w),
            ..Io::default()
        },
    );
    show(&format!(
        "stalled reader: exit {code}; stderr: {}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let rr = report(&rep);
    let run = run_of(&rr);
    closed(&s, run);
    let v = s.verdict(run);
    show(&format!(
        "stalled reader: report observer {}; verdict {}",
        rr["native"]["observer"],
        verdict_line(&v)
    ));
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-"),
        "the service's verdict, from the journal"
    );
    assert_eq!(
        rr["native"]["observer"]["verdict"], "clean",
        "the report's verdict is not the service's"
    );
    assert_eq!(rr["native"]["effect_coverage"], "qualified_scope");
    drop(reader);
    unwritable_report(&s, &svc);
}

/// EVD-02's second half: the report cannot be written (a full
/// filesystem), and the run's verdict is the journal's all the same.
fn unwritable_report(s: &Setup, svc: &Svc) {
    let full = "/run/obs-full";
    std::fs::create_dir_all(full).expect("mkdir");
    nix::mount::mount(
        Some("tmpfs"),
        full,
        Some("tmpfs"),
        nix::mount::MsFlags::empty(),
        Some("size=4k,mode=0777"),
    )
    .expect("a small tmpfs");
    let mut filler = std::fs::File::create(format!("{full}/filler")).expect("filler");
    while filler.write_all(&[0_u8; 512]).is_ok() {}
    drop(filler);
    let before: Vec<String> = std::fs::read_dir(s.state.join("reports"))
        .expect("reports")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let rep2 = format!("{full}/report.json");
    let err2 = s.dir.join("full.stderr");
    let mut c = launch(
        &s.config,
        &["--report", &rep2],
        &["sh", "-c", "echo hi > out; echo held"],
        Io {
            stdout_file: Some(s.dir.join("full.stdout")),
            ..Io::default()
        },
        &err2,
    );
    let code2 = wait(&mut c, Duration::from_secs(120));
    show(&format!(
        "unwritable report: exit {code2}; stderr: {}",
        std::fs::read_to_string(&err2).unwrap_or_default()
    ));
    let _ = nix::mount::umount(full);
    // The run this launch made: the one verdict that is new.
    let end = Instant::now() + Duration::from_secs(30);
    let new = loop {
        let now: Vec<String> = std::fs::read_dir(s.state.join("reports"))
            .expect("reports")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !before.contains(n) && n.ends_with(".verdict"))
            .collect();
        if let [one] = now.as_slice() {
            break one.clone();
        }
        assert!(
            Instant::now() < end,
            "no new verdict in 30 s; service: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let run2 = new
        .strip_prefix("run-")
        .and_then(|n| n.strip_suffix(".verdict"))
        .and_then(|n| u64::from_str_radix(n, 16).ok())
        .map_or_else(|| panic!("a verdict file's name: {new}"), RunId);
    let scan = closed(s, run2);
    let w = writes(&scan);
    assert!(
        w.iter().any(|(_, ret, comm)| *ret == 3 && comm == "sh"),
        "no write by sh in run {run2}'s journal: {w:?}"
    );
    let v2 = s.verdict(run2);
    show(&format!("unwritable report: verdict {}", verdict_line(&v2)));
    assert_eq!(
        verdict_line(&v2),
        format!("VERDICT run={run2} class=clean findings=0 reasons=-")
    );
}

// ---- case: the run cgroup is the guard's ----

/// A forked party with one line back to the test.
struct Party {
    pid: libc::pid_t,
    from: OwnedFd,
    to: OwnedFd,
}

fn line_of(fd: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut b = [0_u8; 1];
    loop {
        // SAFETY: a one-byte read into a live buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        if n != 1 || b[0] == b'\n' {
            return String::from_utf8_lossy(&out).into_owned();
        }
        out.push(b[0]);
    }
}

fn say(fd: &OwnedFd, line: &str) {
    let _ = nix::unistd::write(fd, format!("{line}\n").as_bytes());
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    check(
        unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) },
        "pipe2",
    );
    // SAFETY: new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

/// Forks the run's root, as the operator: on `go` it tries `mkdir` in
/// `cgroup` and `open` of its `cgroup.procs` for reading, and says what
/// each gave (`ok` or the errno), then exits.
fn cgroup_root(cgroup: &str) -> Party {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let cgroup = cgroup.to_owned();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "go" {
                return 3;
            }
            let res = |r: io::Result<()>| {
                r.map_or_else(
                    |e| format!("errno={}", e.raw_os_error().unwrap_or(0)),
                    |()| "ok".to_owned(),
                )
            };
            let made = res(std::fs::create_dir(format!("{cgroup}/child")));
            let opened = res(std::fs::File::open(format!("{cgroup}/cgroup.procs")).map(drop));
            say(&b_w, &format!("mkdir={made} open={opened}"));
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let p = Party {
        pid,
        from: b_r,
        to: a_w,
    };
    assert_eq!(line_of(&p.from), "parked");
    p
}

fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

fn cgroup_guarded() {
    let s = Setup::new("cgroup");
    let svc = start(&s);
    // The run's cgroup, the operator's, as a delegation makes it.
    let cg = "/sys/fs/cgroup/obs-lib";
    std::fs::create_dir_all(cg).expect("mkdir the run cgroup");
    for f in ["", "/cgroup.procs", "/cgroup.freeze", "/cgroup.kill"] {
        chown(&format!("{cg}{f}"), OPERATOR, OPERATOR);
    }
    // The control: an unenrolled task of the operator's may do both.
    let control = cgroup_root(cg);
    say(&control.to, "go");
    let c = line_of(&control.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(control.pid, std::ptr::null_mut(), 0) };
    show(&format!("unenrolled: {c}"));
    assert_eq!(c, "mkdir=ok open=ok", "the operator's own access");
    std::fs::remove_dir(format!("{cg}/child")).expect("rmdir the control's group");
    // The enrolled root.
    let root = cgroup_root(cg);
    let root_fd = pidfd_open(root.pid);
    let (op_r, op_w) = pipe();
    let sock = s.operator_socket();
    let cgs = cg.to_owned();
    let root_raw = root_fd.as_raw_fd();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(op_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let netns = std::fs::metadata("/proc/self/ns/net").expect("netns").ino();
            let doc = PolicyDoc::new(
                Vec::new(),
                netns,
                &playpen::approval::Approval::new(Vec::new(), None),
            );
            let text = doc.encode();
            let memfd = playpen::observed::sealed(text.as_bytes()).expect("memfd");
            let open = |p: &str, f: i32| {
                let c = std::ffi::CString::new(p).expect("path");
                // SAFETY: open with a NUL-terminated path; checked.
                let fd = unsafe { libc::open(c.as_ptr(), f | libc::O_CLOEXEC) };
                assert!(fd >= 0, "open {p}: {}", io::Error::last_os_error());
                // SAFETY: a new descriptor.
                unsafe { OwnedFd::from_raw_fd(fd) }
            };
            let dir = open(&cgs, libc::O_PATH | libc::O_DIRECTORY);
            let freeze = open(&format!("{cgs}/cgroup.freeze"), libc::O_WRONLY);
            let kill = open(&format!("{cgs}/cgroup.kill"), libc::O_WRONLY);
            let stream = UnixStream::connect(&sock).expect("connect");
            // SAFETY: the root's pidfd, inherited across fork.
            let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
            let r = admission::enroll(
                &stream,
                "guard",
                &policy::digest(text.as_bytes()),
                EnrollFds {
                    root,
                    cgroup: dir.as_fd(),
                    freeze: freeze.as_fd(),
                    kill: kill.as_fd(),
                    policy: memfd.as_fd(),
                },
            );
            let line = match r {
                Ok(Reply::Enrolled { run, .. }) => format!("enrolled {run}"),
                other => format!("not {other:?}"),
            };
            say(&op_w, &line);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(op_w);
    let reply = line_of(&op_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    show(&format!("ENROLL: {reply}"));
    assert!(
        reply.starts_with("enrolled "),
        "{reply}; service: {}",
        svc.stderr()
    );
    say(&root.to, "go");
    let got = line_of(&root.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    show(&format!("enrolled: {got}"));
    let _ = std::fs::remove_dir(format!("{cg}/child"));
    assert_eq!(
        got,
        format!("mkdir=errno={0} open=errno={0}", libc::EPERM),
        "an enrolled task touched its run cgroup"
    );
    drop(root_fd);
}

// ---- cases: the trust anchor (th-27gcfn) ----

/// Sets the operator's runtime directory back to mode 0700 when dropped.
struct ClosedRuntimeDir;

impl Drop for ClosedRuntimeDir {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions("/run/user/1000", std::fs::Permissions::from_mode(0o700));
    }
}

/// The reviewer's attack: the operator writes a configuration of its own
/// naming a subordinate UID of its own as the service's, and runs a
/// listener under that UID that answers `ENROLL` with a whole sensor.
/// The configuration is not root's, so nothing runs.
fn attack() {
    let s = Setup::new("attack");
    // The operator opens its runtime directory to its subordinate UID,
    // and closes it again however the case ends: `native` takes its run
    // locks only in a runtime directory that is the operator's alone.
    let _closed = ClosedRuntimeDir;
    std::fs::set_permissions("/run/user/1000", std::fs::Permissions::from_mode(0o711))
        .expect("chmod /run/user/1000");
    let home = Path::new("/run/user/1000/attack");
    make_dir(home, OPERATOR, 0o755);
    let sub = ATTACKER;
    let (rt, state) = (home.join("rt"), home.join("state"));
    let config = home.join("observer.conf");
    std::fs::write(
        &config,
        format!(
            "service_uid={sub}\nservice_gid={sub}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            state.display(),
            home.join("status").display(),
            rt.display()
        ),
    )
    .expect("write the operator's configuration");
    chown(config.to_str().expect("path"), OPERATOR, OPERATOR);
    for (path, owner) in [
        (rt.clone(), OPERATOR),
        (rt.join("shared"), sub),
        (state.clone(), OPERATOR),
        (state.join("reports"), sub),
    ] {
        make_dir(&path, owner, 0o755);
    }
    pins();
    let mut f = fake(
        &rt.join("shared").join(admission::SOCKET),
        sub,
        sub,
        Bind::User,
        &whole_ok(),
    );
    refused_with(
        &s,
        &config,
        "attack",
        "/run/user/1000 is owned by UID 1000, not root",
    );
    let _ = f.kill();
    let _ = f.wait();
}

/// The configuration is root's, but a directory above it is writable by
/// others: whoever can write it can put another file in its place.
fn writable_parent() {
    let s = Setup::new("pdir");
    let w = s.dir.join("w");
    make_dir(&w, 0, 0o777);
    let config = w.join("observer.conf");
    std::fs::copy(&s.config, &config).expect("copy the configuration");
    refused_with(
        &s,
        &config,
        "pdir",
        "/run/obs-pdir/w can be written by its group or others (mode 777)",
    );
}

/// A symbolic link in the configuration's path, as a directory and as
/// the file itself, all root's: refused either way.
fn linked_config() {
    let s = Setup::new("link");
    let real = s.dir.join("real");
    make_dir(&real, 0, 0o755);
    std::fs::copy(&s.config, real.join("observer.conf")).expect("copy the configuration");
    std::os::unix::fs::symlink(&real, s.dir.join("via")).expect("symlink");
    std::os::unix::fs::symlink("observer.conf", real.join("link.conf")).expect("symlink");
    refused_with(
        &s,
        &s.dir.join("via").join("observer.conf"),
        "link-dir",
        "/run/obs-link/via is a symbolic link",
    );
    refused_with(
        &s,
        &real.join("link.conf"),
        "link-file",
        "/run/obs-link/real/link.conf is a symbolic link",
    );
}

/// The top of the operator's subordinate range (`op:100000:65536`): the
/// IDs the command runs as.
const WORKLOAD: u32 = 165_535;

/// The configured service UID is the one the command would run as. A
/// stand-in answers as the installed service would under that UID, so
/// only the ID checks stand between it and the run.
fn workload_uid() {
    let s = Setup::with_service("wuid", WORKLOAD);
    s.tree(WORKLOAD);
    pins();
    let mut f = fake(&s.shared_socket(), WORKLOAD, WORKLOAD, Bind::Root, "-");
    refused(&s, "wuid", "UID 165535 is the UID the command would run as");
    let _ = f.kill();
    let _ = f.wait();
}

/// The configured service UID is in the operator's subordinate range,
/// not the command's.
fn subordinate_uid() {
    let s = Setup::with_service("subuid", 100_005);
    refused(
        &s,
        "subuid",
        "UID 100005 is in your subordinate range 100000-165535 (/etc/subuid)",
    );
}

/// The socket was made listening by the service UID, not by root: what
/// anyone who can run as that UID could do, where the installed service
/// listens as root before its drop.
fn unprivileged_listener() {
    let s = Setup::new("unpriv");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(
        &s.shared_socket(),
        SERVICE_UID,
        SERVICE_UID,
        Bind::User,
        &whole_ok(),
    );
    refused(
        &s,
        "unpriv",
        "the observer socket was made listening by UID 990 GID 991, not by root",
    );
    let _ = f.kill();
    let _ = f.wait();
}

/// Once the service wrote the verdict, root replaces it with a symbolic
/// link to the same file elsewhere (the test stops the launcher first,
/// `PLAYPEN_TEST_STOP_BEFORE_VERDICT`). The launcher opens the verdict
/// beneath the reports directory without following a link: it reports
/// no verdict, and the run is not clean.
fn linked_verdict() {
    let s = Setup::new("vlink");
    let svc = start(&s);
    let rep = s.op().join("vlink.json");
    let err = s.dir.join("vlink.stderr");
    let reports = s.state.join("reports");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo hi > out"],
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_VERDICT", "1")],
            ..Io::default()
        },
        &err,
    );
    let pid = c.id();
    let end = Instant::now() + Duration::from_secs(120);
    while state(pid) != 'T' {
        assert!(
            Instant::now() < end && c.try_wait().expect("try_wait").is_none(),
            "playpen did not stop before the verdict: {}; service: {}",
            std::fs::read_to_string(&err).unwrap_or_default(),
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let name = loop {
        let found = std::fs::read_dir(&reports)
            .expect("reports")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.starts_with("run-") && n.ends_with(".verdict"));
        if let Some(n) = found {
            break n;
        }
        assert!(
            Instant::now() < end,
            "no verdict; service: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let moved = s.state.join("moved.verdict");
    std::fs::rename(reports.join(&name), &moved).expect("move the verdict");
    std::os::unix::fs::symlink(&moved, reports.join(&name)).expect("symlink");
    show(&format!(
        "{name} -> {}: {}",
        moved.display(),
        verdict_line(&std::fs::read_to_string(&moved).expect("the verdict"))
    ));
    // SAFETY: a signal to our own child.
    check(
        unsafe { libc::kill(i32::try_from(pid).expect("pid"), libc::SIGCONT) },
        "SIGCONT",
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let r = report(&rep);
    let o = &r["native"]["observer"];
    show(&format!("vlink: exit {code}; observer {o}"));
    assert_ne!(o["verdict"], "clean", "{r}");
    assert!(o["verdict"].is_null(), "{r}");
    assert_eq!(o["coverage"], "not_assessed", "{r}");
    let why = o["verdict_error"].as_str().unwrap_or_default();
    assert!(
        why.contains(&format!("{name} is a symbolic link")),
        "{why:?}"
    );
    assert_ne!(r["native"]["effect_coverage"], "qualified_scope", "{r}");
}
