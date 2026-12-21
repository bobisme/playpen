//! The VMM's jail (`src/vmm_jail.rs`; bn-1svk): S16's checks C09, C11, C12
//! and C13, without root.
//!
//! Each case runs S16's arrangement: a transient user scope with
//! delegation; in it a user namespace that maps 0 to the caller and
//! [`VMM_ID`] to one subordinate ID, with its own network namespace; and
//! in that, as its root, the supervisor stage, which is this program again
//! (`supervisor`). The supervisor makes the leaves `sup` and `vmm`, the
//! vsock directory and, where the case asks, a persistent TAP owned by the
//! VMM's ID, and starts the jail with a stand-in VMM
//! (`tests/fixtures/vmm_probe.rs`, compiled static).
//!
//! What the jailed probe reports of itself is checked, and so is what the
//! test reads of it from outside the user namespace, through `/proc` as
//! the caller: every thread's IDs, groups, capability sets,
//! `no_new_privs` and seccomp filters, its PID-namespace PID, its cgroup,
//! its mounts and the tree of its root. The supervisor reports, from
//! outside the jail, whether the TAP is still there and what is in the
//! vsock directory after the probe ended.
//!
//! The supervisor stage must be single-threaded to start the jail, and
//! libtest runs each test on a thread of its own, so this target has no
//! libtest harness: `main` runs the cases, and takes test names as
//! filters.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use sha2::Digest as _;

#[cfg(feature = "test-plants")]
use playpen::seccomp::VmmRule;
#[cfg(feature = "test-plants")]
use playpen::vmm_jail::Weaken;
use playpen::vmm_jail::{Access, Entry, Spec};

/// The VMM's user and group ID in the run's user namespace (S16's).
const VMM_ID: u32 = 65000;
/// The guest kernel's file name in the run's directory.
const GUEST_KERNEL: &str = "guest-vmlinux";
/// SHA-256 of the pinned Firecracker v1.18.0 binary, as `playpen hostile
/// fetch` checks it (bn-ki2j).
const FIRECRACKER_SHA256: &str = "b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba";
/// How long one case may take.
const LIMIT: Duration = Duration::from_secs(60);

/// One case: `Err` says what was wrong.
type Case = fn(&Host) -> Result<(), String>;

/// The cases, by name.
const CASES: [(&str, Case); 10] = [
    (
        "the_vmm_has_its_id_no_groups_no_capabilities_its_root_its_leaf_and_pid_1",
        identity_root_leaf_and_pid,
    ),
    (
        "a_caller_mapped_vmm_has_the_callers_ids_and_groups_and_no_capability_in_the_same_jail",
        caller_mapped_identity,
    ),
    (
        "landlock_refuses_a_file_in_the_vsock_directory_and_allows_a_socket",
        landlock_in_the_vsock_directory,
    ),
    (
        "tunsetpersist_is_refused_and_the_tap_stays",
        tunsetpersist_is_refused,
    ),
    (
        "a_jail_missing_one_restriction_starts_no_vmm",
        a_weaker_jail_starts_no_vmm,
    ),
    (
        "a_vmm_whose_keeper_ended_during_setup_never_runs",
        keeper_death_during_setup,
    ),
    (
        "a_crashing_vmm_hands_no_core_to_the_host",
        crash_dumps_no_core,
    ),
    (
        "a_vmm_cannot_clear_its_parent_death_signal_and_dies_with_its_keeper",
        pdeathsig_is_kept,
    ),
    ("the_leaf_dies_with_the_caller", caller_death_kills_the_leaf),
    (
        "every_firecracker_thread_has_the_jail_filter_and_its_own",
        firecracker_threads,
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("supervisor") {
        std::process::exit(supervisor(&args[1..]));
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
    let mut skipped = 0;
    for (name, case) in &chosen {
        match case(&host) {
            Ok(()) => println!("test {name} ... ok"),
            Err(why) if why.starts_with("SKIPPED: ") => {
                skipped += 1;
                println!("test {name} ... {why}");
            }
            Err(why) => {
                failed += 1;
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
    }
    host.cleanup();
    println!(
        "\ntest result: {}. {} passed; {failed} failed; {skipped} skipped",
        if failed > 0 {
            "FAILED"
        } else if skipped > 0 {
            "ok-with-skips"
        } else {
            "ok"
        },
        chosen.len() - failed - skipped
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

// ------------------------------------------------------------- driver ----

/// What the cases need of the host, found once.
struct Host {
    /// The caller's IDs.
    uid: u32,
    gid: u32,
    /// The VMM's IDs on the host.
    vmm_uid: u32,
    vmm_gid: u32,
    /// The static probe.
    probe: PathBuf,
    /// This run's scratch directory.
    dir: PathBuf,
}

fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
}

impl Host {
    /// Why the cases cannot run here, or what they need.
    fn find() -> Result<Self, String> {
        let abi = playpen::landlock::abi().unwrap_or(0);
        if abi < playpen::landlock::RESOLVE_UNIX_ABI {
            return Err(format!("Landlock ABI {abi} is below 9"));
        }
        for t in ["newuidmap", "newgidmap", "unshare", "systemd-run"] {
            if tool(t).is_none() {
                return Err(format!("{t} is not installed"));
            }
        }
        playpen::cgroup::manager()?;
        let ((us, uc), (gs, gc)) = playpen::identity::caller_ranges()?;
        // Below the native runs' slots, at the top of the ranges.
        let slots = playpen::slots::SLOTS;
        if uc <= slots + 1 || gc <= slots + 1 {
            return Err("the subordinate ranges are too small".into());
        }
        let user = us + uc - 1 - slots;
        let group = gs + gc - 1 - slots;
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
        let dir = std::env::temp_dir().join(format!("playpen-vmm-jail-{}", std::process::id()));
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
        if !out.status.success() {
            let _ = std::fs::remove_dir_all(&dir);
            panic!(
                "the probe did not compile: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", probe.display()))?;
        Ok(Self {
            uid: nix::unistd::getuid().as_raw(),
            gid: nix::unistd::getgid().as_raw(),
            vmm_uid: user,
            vmm_gid: group,
            probe,
            dir,
        })
    }

    /// Removes the scratch directory. A case that failed can leave a vsock
    /// directory the VMM's ID owns, which only root of a user namespace
    /// mapping that ID can remove.
    fn cleanup(&self) {
        if std::fs::remove_dir_all(&self.dir).is_ok() {
            return;
        }
        let removed = Command::new("unshare")
            .arg(format!("--map-users=0:{}:1", self.uid))
            .arg(format!("--map-users={VMM_ID}:{}:1", self.vmm_uid))
            .arg(format!("--map-groups=0:{}:1", self.gid))
            .arg(format!("--map-groups={VMM_ID}:{}:1", self.vmm_gid))
            .args(["--setgroups=allow", "--", "rm", "-r", "--"])
            .arg(&self.dir)
            .status();
        if !matches!(removed, Ok(s) if s.success()) {
            println!("could not remove {}: {removed:?}", self.dir.display());
        }
    }
}

/// The host processes running as `uid`.
fn processes_of(uid: u32) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
        let real =
            field(&status, "Uid:").and_then(|v| v.split_whitespace().next().map(str::to_owned));
        if real.as_deref() == Some(uid.to_string().as_str()) {
            out.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    out
}

fn field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(str::trim)
}

/// One run of the supervisor, while the probe waits.
struct Run {
    child: std::process::Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
    stderr: std::thread::JoinHandle<String>,
}

impl Run {
    /// Starts the supervisor for `case` with the probe's `args`, and waits
    /// until the probe is ready and the supervisor has named the VMM.
    fn start(host: &Host, case: &str, mode: &str, args: &[&str]) -> Result<Self, String> {
        Self::start_with(host, case, mode, &host.probe, args)
    }

    /// [`Run::start`] for Firecracker (`program`): waits until the
    /// supervisor has driven its API.
    fn start_program(
        host: &Host,
        case: &str,
        program: &Path,
        args: &[&str],
    ) -> Result<Self, String> {
        Self::start_with(host, case, "firecracker", program, args)
    }

    fn start_with(
        host: &Host,
        case: &str,
        mode: &str,
        program: &Path,
        args: &[&str],
    ) -> Result<Self, String> {
        let mut run = Self::launch(host, case, mode, program, args)?;
        let deadline = std::time::Instant::now() + LIMIT;
        let ready = if mode == "firecracker" {
            "SUP fc_ready"
        } else {
            "PROBE ready"
        };
        while !(run.has(ready) && run.has("SUP vmm ")) {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            match run.lines.recv_timeout(wait) {
                Ok(line) => run.seen.push(line),
                Err(_) => return Err(run.fail("the probe did not get ready")),
            }
        }
        Ok(run)
    }

    /// Starts the supervisor for `case` in `mode` (`tap`, `notap`,
    /// `killkeeper`, `pdeath` or `firecracker`) with the program's `args`.
    fn launch(
        host: &Host,
        case: &str,
        mode: &str,
        program: &Path,
        args: &[&str],
    ) -> Result<Self, String> {
        let left = processes_of(host.vmm_uid);
        if !left.is_empty() {
            return Err(format!(
                "processes already run as the VMM's host ID {}: {left:?}",
                host.vmm_uid
            ));
        }
        let scratch = host.dir.join(case);
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&scratch)
            .map_err(|e| format!("mkdir {}: {e}", scratch.display()))?;
        std::fs::write(scratch.join("vmlinux"), "not a kernel").map_err(|e| e.to_string())?;
        std::fs::write(scratch.join("vm.json"), "{}").map_err(|e| e.to_string())?;
        for f in ["vmlinux", "vm.json"] {
            std::fs::set_permissions(scratch.join(f), std::fs::Permissions::from_mode(0o644))
                .map_err(|e| e.to_string())?;
        }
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
        .arg(&scratch)
        .arg(program)
        .arg(mode)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        // The user manager is reached through these.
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
        })
    }

    fn has(&self, prefix: &str) -> bool {
        self.seen.iter().any(|l| l.starts_with(prefix))
    }

    /// The rest of the first line that starts with `prefix`.
    fn value(&self, prefix: &str) -> Option<&str> {
        self.seen.iter().find_map(|l| l.strip_prefix(prefix))
    }

    fn vmm(&self) -> Result<u32, String> {
        self.value("SUP vmm ")
            .and_then(|v| v.trim().parse().ok())
            .ok_or_else(|| "no VMM PID".to_owned())
    }

    /// Ends the probe (its standard input closes) and reads the rest.
    fn finish(mut self) -> Result<Vec<String>, String> {
        drop(self.child.stdin.take());
        let deadline = std::time::Instant::now() + LIMIT;
        loop {
            let wait = deadline.saturating_duration_since(std::time::Instant::now());
            match self.lines.recv_timeout(wait) {
                Ok(line) => self.seen.push(line),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(self.fail("the supervisor did not end"));
                }
            }
        }
        let status = self.child.wait().map_err(|e| e.to_string())?;
        let stderr = self.stderr.join().unwrap_or_default();
        if !status.success() {
            return Err(format!(
                "the supervisor ended with {status}\n{}\nstderr: {stderr}",
                self.seen.join("\n")
            ));
        }
        Ok(self.seen)
    }

    fn fail(mut self, why: &str) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        while let Ok(line) = self.lines.try_recv() {
            self.seen.push(line);
        }
        let stderr = self.stderr.join().unwrap_or_default();
        format!("{why}\n{}\nstderr: {stderr}", self.seen.join("\n"))
    }
}

fn expect(ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what()) }
}

/// The paths in the tree at `root`, relative and with a leading `/`;
/// `skip` is listed but not entered.
fn tree(root: &Path, skip: &[&str]) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        let at = root.join(&rel);
        for e in std::fs::read_dir(&at).map_err(|e| format!("list {}: {e}", at.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let r = rel.join(e.file_name());
            let shown = format!("/{}", r.display());
            if e.file_type().map_err(|e| e.to_string())?.is_dir() && !skip.contains(&shown.as_str())
            {
                todo.push(r);
            }
            out.insert(shown);
        }
    }
    Ok(out)
}

/// What the VMM's jail should look like from outside.
struct Shape {
    /// The tree of its root, but for what is below `sockets`.
    tree: BTreeSet<String>,
    /// Its mount points: `/` and the entries.
    mounts: BTreeSet<String>,
    /// The socket directory: the VMM ID's, mode 0700, so the caller cannot
    /// list it.
    sockets: &'static str,
    /// The devices, mounted without `nodev`.
    devices: Vec<&'static str>,
    /// At least this many threads.
    threads: usize,
    /// Seccomp filters on every thread: exactly this many when `exact`,
    /// else at least.
    filters: u32,
    exact: bool,
    /// The host IDs and the `Groups:` line every thread must show: the
    /// VMM's IDs and none when `None`.
    caller: Option<(u32, u32, String)>,
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

impl Shape {
    /// The stand-in's jail: the probe and its two waiting threads, with
    /// exactly the jail's filter. The bone's acceptance of at least two
    /// filters on every thread of the real VMM is [`Shape::firecracker`].
    fn probe() -> Self {
        let mut tree = set(&[
            "/probe",
            "/vmlinux",
            "/vm.json",
            "/dev",
            "/dev/net",
            "/dev/net/tun",
            "/run",
            "/run/vsock",
        ]);
        let mut mounts = set(&[
            "/",
            "/probe",
            "/vmlinux",
            "/vm.json",
            "/dev/net/tun",
            "/run/vsock",
        ]);
        if Path::new("/dev/kvm").exists() {
            tree.insert("/dev/kvm".into());
            mounts.insert("/dev/kvm".into());
        }
        Self {
            tree,
            mounts,
            sockets: "/run/vsock",
            devices: vec!["/dev/kvm", "/dev/net/tun"],
            threads: 3,
            filters: 1,
            exact: true,
            caller: None,
        }
    }

    /// Firecracker's jail: its program, the kernel, `/dev/kvm` and the API
    /// socket's directory; on every thread the jail's filter and
    /// Firecracker's own.
    fn firecracker() -> Self {
        Self {
            tree: set(&[
                "/firecracker",
                "/vmlinux",
                "/dev",
                "/dev/kvm",
                "/run",
                "/run/firecracker",
            ]),
            mounts: set(&[
                "/",
                "/firecracker",
                "/vmlinux",
                "/dev/kvm",
                "/run/firecracker",
            ]),
            sockets: "/run/firecracker",
            devices: vec!["/dev/kvm"],
            threads: 3,
            filters: 2,
            exact: false,
            caller: None,
        }
    }
}

/// What the test reads of the VMM from outside the run's user namespace,
/// with one `THREAD` line per thread.
fn outside_checks(host: &Host, run: &Run, shape: &Shape) -> Result<(), String> {
    let vmm = run.vmm()?;
    let proc = PathBuf::from(format!("/proc/{vmm}"));
    let mut tids = Vec::new();
    for e in std::fs::read_dir(proc.join("task")).map_err(|e| format!("list tasks: {e}"))? {
        tids.push(
            e.map_err(|e| e.to_string())?
                .file_name()
                .to_string_lossy()
                .into_owned(),
        );
    }
    tids.sort();
    expect(tids.len() >= shape.threads, || {
        format!("OUTSIDE threads {tids:?}, expected {}", shape.threads)
    })?;
    let ids = |id: u32| [id; 4].map(|i| i.to_string()).join("\t");
    let mut read = 0;
    for tid in &tids {
        let status = match std::fs::read_to_string(proc.join("task").join(tid).join("status")) {
            Ok(s) => s,
            // A thread that ended after the listing.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                println!("THREAD {tid} ended before it was read");
                continue;
            }
            Err(e) => return Err(format!("read status of {tid}: {e}")),
        };
        read += 1;
        let get = |k: &str| field(&status, k).unwrap_or("missing").to_owned();
        println!(
            "THREAD {tid} {:?} Uid={} Groups={:?} CapEff={} CapBnd={} NoNewPrivs={} Seccomp={} Seccomp_filters={}",
            get("Name:"),
            get("Uid:").replace('\t', ","),
            get("Groups:"),
            get("CapEff:"),
            get("CapBnd:"),
            get("NoNewPrivs:"),
            get("Seccomp:"),
            get("Seccomp_filters:")
        );
        let (uid, gid, groups) =
            shape
                .caller
                .clone()
                .unwrap_or((host.vmm_uid, host.vmm_gid, String::new()));
        for (key, want) in [
            ("Uid:", ids(uid)),
            ("Gid:", ids(gid)),
            ("Groups:", groups),
            ("CapInh:", "0000000000000000".into()),
            ("CapPrm:", "0000000000000000".into()),
            ("CapEff:", "0000000000000000".into()),
            ("CapBnd:", "0000000000000000".into()),
            ("CapAmb:", "0000000000000000".into()),
            ("NoNewPrivs:", "1".into()),
            ("Seccomp:", "2".into()),
        ] {
            let got = get(key);
            expect(got == want, || {
                format!("OUTSIDE thread {tid} {key} {got:?}, expected {want:?}")
            })?;
        }
        let filters: u32 = get("Seccomp_filters:").parse().unwrap_or(0);
        let ok = if shape.exact {
            filters == shape.filters
        } else {
            filters >= shape.filters
        };
        expect(ok, || {
            format!(
                "OUTSIDE thread {tid} {:?} Seccomp_filters {filters}, expected {} {}",
                get("Name:"),
                if shape.exact { "exactly" } else { "at least" },
                shape.filters
            )
        })?;
    }
    expect(read >= shape.threads, || {
        format!("OUTSIDE {read} threads read, expected {}", shape.threads)
    })?;
    core_limit(vmm)?;
    let status = std::fs::read_to_string(proc.join("status")).map_err(|e| e.to_string())?;
    let nspid = field(&status, "NSpid:").unwrap_or("missing").to_owned();
    expect(nspid == format!("{vmm}\t1"), || {
        format!("OUTSIDE NSpid {nspid:?}, expected PID 1 of a namespace of its own")
    })?;
    let leaf = run.value("SUP leaf ").ok_or("no leaf")?.trim().to_owned();
    let cgroup = std::fs::read_to_string(proc.join("cgroup")).map_err(|e| e.to_string())?;
    expect(cgroup.trim() == format!("0::{leaf}"), || {
        format!("OUTSIDE cgroup {:?}, expected 0::{leaf}", cgroup.trim())
    })?;
    let got = tree(&proc.join("root"), &[shape.sockets])?;
    expect(got == shape.tree, || {
        format!("OUTSIDE root {got:?}, expected {:?}", shape.tree)
    })?;
    mount_checks(&proc, shape)
}

/// The VMM's mounts, from outside: `/` and the entries, each with its flags.
fn mount_checks(proc: &Path, shape: &Shape) -> Result<(), String> {
    let mountinfo = std::fs::read_to_string(proc.join("mountinfo")).map_err(|e| e.to_string())?;
    let mut points = BTreeSet::new();
    for line in mountinfo.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let (point, opts) = (
            f.get(4).copied().unwrap_or(""),
            f.get(5).copied().unwrap_or(""),
        );
        let opts: BTreeSet<&str> = opts.split(',').collect();
        points.insert(point.to_owned());
        let dev = shape.devices.contains(&point);
        let rw = dev || point == shape.sockets;
        expect(
            opts.contains(if rw { "rw" } else { "ro" })
                && opts.contains("nosuid")
                && opts.contains("nodev") != dev,
            || format!("OUTSIDE mount {point} options {opts:?}"),
        )?;
    }
    expect(points == shape.mounts, || {
        format!("OUTSIDE mounts {points:?}, expected {:?}", shape.mounts)
    })
}

/// C11, C12 (PID namespace) and C13 (identity): from outside, and as the
/// probe reports it.
fn identity_root_leaf_and_pid(host: &Host) -> Result<(), String> {
    let run = Run::start(host, "identity", "notap", &["threads=2", "id"])?;
    let outside = outside_checks(host, &run, &Shape::probe());
    let lines = run.finish()?;
    let all = lines.join("\n");
    outside.map_err(|e| format!("{e}\n{all}"))?;
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    let id = format!("{VMM_ID} {VMM_ID} {VMM_ID}");
    for (key, want) in [
        ("PROBE uids ", id.as_str()),
        ("PROBE gids ", id.as_str()),
        ("PROBE groups ", "0"),
        (
            "PROBE caps ",
            "capget=0 effective=000000000 permitted=000000000 inheritable=000000000 bounding=0 ambient=0",
        ),
        ("PROBE nnp ", "1"),
        ("PROBE seccomp ", "2"),
        ("PROBE pid ", "1"),
        // Landlock grants nothing on `/` itself.
        ("PROBE root ", "refused errno=13"),
        ("SUP exit ", "0"),
        ("SUP leaf_procs_after ", "0"),
    ] {
        expect(line(key) == want, || {
            format!("{key}{:?}, expected {want:?}\n{all}", line(key))
        })?;
    }
    Ok(())
}

/// bn-200y: the caller-mapped VMM, for a host whose `/dev/kvm` only a group
/// may open. Read from outside, every thread has the caller's host IDs and
/// the caller's groups, as the test itself has them, and otherwise the
/// same jail: no capability in any set, `no_new_privs`, the jail's filter,
/// PID 1, its root and leaf. Inside, the probe sees the VMM's ID of its own
/// user namespace and as many groups as the caller has.
fn caller_mapped_identity(host: &Host) -> Result<(), String> {
    let own = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    let groups = field(&own, "Groups:").unwrap_or("").to_owned();
    let count = groups.split_whitespace().count();
    let mut shape = Shape::probe();
    shape.caller = Some((host.uid, host.gid, groups));
    let run = Run::start(host, "callermapped", "callermapped", &["threads=2", "id"])?;
    let outside = outside_checks(host, &run, &shape);
    let lines = run.finish()?;
    let all = lines.join("\n");
    outside.map_err(|e| format!("{e}\n{all}"))?;
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    let id = format!("{VMM_ID} {VMM_ID} {VMM_ID}");
    let count = count.to_string();
    for (key, want) in [
        ("PROBE uids ", id.as_str()),
        ("PROBE gids ", id.as_str()),
        ("PROBE groups ", count.as_str()),
        (
            "PROBE caps ",
            "capget=0 effective=000000000 permitted=000000000 inheritable=000000000 bounding=0 ambient=0",
        ),
        ("PROBE nnp ", "1"),
        ("PROBE seccomp ", "2"),
        ("PROBE pid ", "1"),
        ("PROBE root ", "refused errno=13"),
        ("SUP exit ", "0"),
        ("SUP leaf_procs_after ", "0"),
    ] {
        expect(line(key) == want, || {
            format!("{key}{:?}, expected {want:?}\n{all}", line(key))
        })?;
    }
    Ok(())
}

/// C12 (Landlock): the VMM's ID may write its vsock directory by its mode,
/// and Landlock lets it make only sockets there.
fn landlock_in_the_vsock_directory(host: &Host) -> Result<(), String> {
    let run = Run::start(
        host,
        "landlock",
        "notap",
        &["mkreg=/run/vsock", "mksock=/run/vsock", "udp"],
    )?;
    let lines = run.finish()?;
    let all = lines.join("\n");
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    for (key, want) in [
        ("PROBE mkreg ", "refused errno=13"),
        ("PROBE mksock ", "created removed=true"),
        // The jail's own check before the program ran: it starts no VMM
        // without both refusals.
        ("SUP checked ", playpen::vmm_jail::CHECKED),
        // No UDP port is granted (Landlock ABI 10).
        ("PROBE udp ", "socket=ok sendto errno=13 connect errno=13"),
        // Read by the supervisor after the probe ended.
        ("SUP vsock_entries ", ""),
        ("SUP exit ", "0"),
    ] {
        expect(line(key).trim() == want, || {
            format!("{key}{:?}, expected {want:?}\n{all}", line(key))
        })?;
    }
    Ok(())
}

/// C09: `TUNSETPERSIST` from the jail's identity, attached to the TAP,
/// gets `EPERM`, and the TAP stays.
fn tunsetpersist_is_refused(host: &Host) -> Result<(), String> {
    let run = Run::start(host, "tun", "tap", &["tun=tap0"])?;
    let lines = run.finish()?;
    let all = lines.join("\n");
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    for (key, want) in [
        ("SUP tap_before ", "present"),
        ("PROBE tun ", "attached TUNSETPERSIST rc=-1 errno=1"),
        ("SUP checked ", playpen::vmm_jail::CHECKED),
        // x32's ioctl reaches the same driver; this kernel has x32
        // (CONFIG_X86_X32_ABI), so ENOSYS here is the filter's.
        ("PROBE tun_x32 ", "TUNSETPERSIST rc=-1 errno=38"),
        // Read by the supervisor after the probe ended.
        ("SUP tap_after ", "present"),
        ("SUP exit ", "0"),
    ] {
        expect(line(key) == want, || {
            format!("{key}{:?}, expected {want:?}\n{all}", line(key))
        })?;
    }
    Ok(())
}

/// The jail's test plants (bn-35mn): the supervisor's mode, the
/// restriction V goes without, and what V's own check must then say. Only
/// a build with the `test-plants` feature has them.
#[cfg(feature = "test-plants")]
const WEAKENINGS: [(&str, Weaken, &str); 6] = [
    (
        "weaken-no-landlock",
        Weaken::NoLandlock,
        "a file could be made in the vsock directory",
    ),
    (
        "weaken-no-network-rules",
        Weaken::NoNetworkRules,
        "a TCP bind to port 0 was allowed: no Landlock network rule holds the VMM",
    ),
    (
        "weaken-no-udp-rules",
        Weaken::NoUdpRules,
        "a UDP connect to 192.0.2.1 port 9 gave ENETUNREACH",
    ),
    (
        "weaken-no-tunsetpersist",
        Weaken::Filter(VmmRule::Tunsetpersist),
        "TUNSETPERSIST was not refused by the filter: it gave ENOTTY",
    ),
    (
        "weaken-no-pdeathsig",
        Weaken::Filter(VmmRule::Pdeathsig),
        "PR_SET_PDEATHSIG was not refused by the filter: it returned 0,",
    ),
    (
        "weaken-no-x32",
        Weaken::Filter(VmmRule::X32),
        "an x32 getpid was not refused by the filter: it returned 1,",
    ),
];

/// Whether this kernel runs x32 calls: an x32 `getpid` from this process,
/// which has no filter.
#[cfg(feature = "test-plants")]
fn kernel_has_x32() -> bool {
    // SAFETY: getpid takes no argument and changes nothing.
    unsafe { libc::syscall(0x4000_0000 | libc::SYS_getpid) >= 0 }
}

/// C09 and C12's planted negatives, and the other probes of the jail's
/// check (bn-35mn): a jail without its Landlock domain, with a domain that
/// handles no network right or no UDP right, or with a filter that misses
/// `TUNSETPERSIST`, `PR_SET_PDEATHSIG` or the x32 range, refuses to start
/// the VMM, naming what its check found; the program never runs, and
/// nothing is left in the vsock directory or the leaf. The full jail's
/// report is [`playpen::vmm_jail::CHECKED`] (the Landlock and
/// `TUNSETPERSIST` cases). It needs a build with `--features test-plants`,
/// as `tests/hostile.rs`'s plant cases do: no other build can weaken the
/// jail.
#[cfg(not(feature = "test-plants"))]
fn a_weaker_jail_starts_no_vmm(_host: &Host) -> Result<(), String> {
    Err("SKIPPED: needs a build with --features test-plants".into())
}

#[cfg(feature = "test-plants")]
fn a_weaker_jail_starts_no_vmm(host: &Host) -> Result<(), String> {
    for (mode, _, why) in WEAKENINGS {
        if mode == "weaken-no-x32" && !kernel_has_x32() {
            println!("NOTE {mode}: this kernel runs no x32 call, so there is no rule to miss");
            continue;
        }
        let mut run = Run::launch(host, mode, mode, &host.probe, &["id"])?;
        drop(run.child.stdin.take());
        let lines = run.finish()?;
        let all = lines.join("\n");
        let line = |p: &str| {
            lines
                .iter()
                .find_map(|l| l.strip_prefix(p))
                .unwrap_or("missing")
        };
        expect(line("SUP spawn_error ").contains(why), || {
            format!(
                "{mode}: SUP spawn_error {:?}, not {why:?}\n{all}",
                line("SUP spawn_error ")
            )
        })?;
        expect(!lines.iter().any(|l| l.starts_with("PROBE")), || {
            format!("{mode}: the probe ran\n{all}")
        })?;
        expect(line("SUP vsock_entries ").is_empty(), || {
            format!("{mode}: the vsock directory holds something\n{all}")
        })?;
        expect(line("SUP leaf_procs_after ") == "0", || {
            format!("{mode}: the leaf is not empty\n{all}")
        })?;
        let left = processes_of(host.vmm_uid);
        expect(left.is_empty(), || {
            format!("{mode}: processes of the VMM's ID left: {left:?}\n{all}")
        })?;
        println!("{mode}: refused: {}", line("SUP spawn_error "));
    }
    Ok(())
}

/// The PIDs whose parent is `parent`, from the host's `/proc`.
fn children_of(parent: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let status = std::fs::read_to_string(e.path().join("status")).unwrap_or_default();
        if field(&status, "PPid:") == Some(parent.to_string().as_str()) {
            out.push(pid);
        }
    }
    out
}

/// The real user ID of `pid` on the host (the keeper-death case's, a test
/// plant's).
#[cfg(feature = "test-plants")]
fn uid_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    field(&status, "Uid:")?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// From outside: the VMM's core size limit is 1, soft and hard. With a
/// piped `core_pattern` the kernel ignores the limit except at exactly 1,
/// where it writes no core at all (core(5) says the limit is not enforced
/// for pipes; `fs/coredump.c` special-cases 1, which is what native's
/// `limit_core_dumps` relies on too). A limit of 0 would still feed the
/// handler.
fn core_limit(vmm: u32) -> Result<(), String> {
    let limits = std::fs::read_to_string(format!("/proc/{vmm}/limits"))
        .map_err(|e| format!("read limits: {e}"))?;
    let core: Vec<&str> = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max core file size"))
        .unwrap_or("missing")
        .split_whitespace()
        .collect();
    expect(core == ["1", "1", "bytes"], || {
        format!("OUTSIDE core limit {core:?}, expected 1 1 bytes")
    })
}

/// Review cr-i38723: V arms its parent-death signal only after its
/// credential change, which clears it. If K ended before that, no signal
/// comes, and V must see it and not run the program. The supervisor makes
/// V pause after its credential change; the test ends K then, as the
/// caller, and checks from outside that no process of the VMM's ID is left
/// and that the probe printed nothing. The pause is a test plant
/// ([`Spec::test_pause`]): it needs a build with `--features test-plants`,
/// as the weakened jails do (bn-pnr3).
#[cfg(not(feature = "test-plants"))]
fn keeper_death_during_setup(_host: &Host) -> Result<(), String> {
    Err("SKIPPED: needs a build with --features test-plants".into())
}

#[cfg(feature = "test-plants")]
fn keeper_death_during_setup(host: &Host) -> Result<(), String> {
    let mut run = Run::launch(host, "keeper", "killkeeper", &host.probe, &["id"])?;
    let supervisor = run.child.id();
    let deadline = std::time::Instant::now() + LIMIT;
    let keeper = loop {
        if std::time::Instant::now() > deadline {
            return Err(run.fail("V did not reach its pause"));
        }
        let ks = children_of(supervisor);
        if let Some(&k) = ks.first()
            && children_of(k)
                .iter()
                .any(|&v| uid_of(v) == Some(host.vmm_uid))
        {
            break k;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let pid = nix::unistd::Pid::from_raw(i32::try_from(keeper).map_err(|e| e.to_string())?);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL)
        .map_err(|e| format!("kill K {keeper}: {e}"))?;
    drop(run.child.stdin.take());
    let lines = run.finish()?;
    let all = lines.join("\n");
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    expect(
        line("SUP spawn_error ").ends_with("the keeper ended before the VMM ran"),
        || format!("SUP spawn_error {:?}\n{all}", line("SUP spawn_error ")),
    )?;
    expect(!lines.iter().any(|l| l.starts_with("PROBE")), || {
        format!("the probe ran\n{all}")
    })?;
    expect(line("SUP leaf_procs_after ") == "0", || {
        format!(
            "SUP leaf_procs_after {:?}\n{all}",
            line("SUP leaf_procs_after ")
        )
    })?;
    let left = processes_of(host.vmm_uid);
    expect(left.is_empty(), || {
        format!("OUTSIDE processes of the VMM's ID left: {left:?}\n{all}")
    })
}

/// The run's VMM leaf on the host, from the supervisor's `SUP leaf` line.
fn leaf_dir(run: &Run) -> Result<PathBuf, String> {
    let leaf = run.value("SUP leaf ").ok_or("no leaf")?.trim();
    Ok(PathBuf::from(format!("/sys/fs/cgroup{leaf}")))
}

/// K: the supervisor's child.
fn keeper_of(run: &Run) -> Result<u32, String> {
    children_of(run.child.id())
        .first()
        .copied()
        .ok_or_else(|| "no keeper under the supervisor".to_owned())
}

/// From outside: waits up to `bound` for the leaf to empty (`populated 0`,
/// or gone) and for no process of the VMM's ID to be left. The time it
/// took, or what was left. Where the supervisor lives on and waits too
/// (10 s) before its own cleanup kills the leaf, the bound must be
/// shorter, or that kill hides what was left.
fn leaf_empties(leaf: &Path, vmm_uid: u32, bound: Duration) -> Result<u128, String> {
    let start = std::time::Instant::now();
    loop {
        let populated = match std::fs::read_to_string(leaf.join("cgroup.events")) {
            Ok(events) => !events.lines().any(|l| l == "populated 0"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(format!("read {}: {e}", leaf.display())),
        };
        let left = processes_of(vmm_uid);
        if !populated && left.is_empty() {
            return Ok(start.elapsed().as_millis());
        }
        if start.elapsed() > bound {
            let procs = std::fs::read_to_string(leaf.join("cgroup.procs")).unwrap_or_default();
            return Err(format!(
                "OUTSIDE after {bound:?} the leaf holds {:?} and processes of the VMM's ID are left: {left:?}",
                procs.split_whitespace().collect::<Vec<_>>()
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Review cr-i38723 (th-25o1ni): after exec the VMM can neither clear its
/// parent-death signal nor swap it for one PID 1 ignores, and it dies with
/// K. The probe tries both, then becomes a subreaper and leaves a
/// grandchild in a session of its own with no parent-death signal; the
/// test kills K from outside and requires, within 10 s, an empty leaf and
/// no process of the VMM's ID: V's death takes its PID namespace with it.
fn pdeathsig_is_kept(host: &Host) -> Result<(), String> {
    let mut run = Run::start(host, "pdeath", "pdeath", &["pdeathsig", "orphan"])?;
    let leaf = leaf_dir(&run)?;
    let before = processes_of(host.vmm_uid);
    let keeper = keeper_of(&run)?;
    let pid = nix::unistd::Pid::from_raw(i32::try_from(keeper).map_err(|e| e.to_string())?);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL)
        .map_err(|e| format!("kill K {keeper}: {e}"))?;
    let emptied = leaf_empties(&leaf, host.vmm_uid, Duration::from_secs(5));
    if emptied.is_err() {
        // What outlived K must not outlive the test.
        let _ = std::fs::write(leaf.join("cgroup.kill"), "1");
        let _ = leaf_empties(&leaf, host.vmm_uid, Duration::from_secs(10));
    }
    let probe = run
        .value("PROBE pdeathsig ")
        .unwrap_or("missing")
        .to_owned();
    let orphan = run.value("PROBE orphan ").unwrap_or("missing").to_owned();
    drop(run.child.stdin.take());
    let lines = run.finish()?;
    let all = lines.join("\n");
    let mut failed = Vec::new();
    match &emptied {
        Ok(ms) => println!(
            "OUTSIDE pdeath: {} processes of the VMM's ID before K was killed; leaf empty and none left {ms} ms after",
            before.len()
        ),
        Err(e) => failed.push(e.clone()),
    }
    let want = "clear rc=-1 errno=1 sigchld rc=-1 errno=1 get rc=0 sig=9";
    if probe != want {
        failed.push(format!("PROBE pdeathsig {probe:?}, expected {want:?}"));
    }
    println!("PROBE pdeathsig {probe}");
    println!("PROBE orphan {orphan}");
    if !orphan.starts_with("subreaper rc=0 child=") {
        failed.push(format!("PROBE orphan {orphan:?}"));
    }
    // V and the grandchild at least: the escape was tried.
    if before.len() < 2 {
        failed.push(format!(
            "OUTSIDE before the kill only {before:?} ran as the VMM's ID"
        ));
    }
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    if line("SUP exit ") != "137" {
        failed.push(format!(
            "SUP exit {:?}, expected 137 (K killed)",
            line("SUP exit ")
        ));
    }
    // The supervisor's own reading, made before its cleanup kills the
    // leaf: V and its grandchild ended of themselves once K was gone.
    println!("SUP leaf_emptied_ms {}", line("SUP leaf_emptied_ms "));
    if line("SUP leaf_emptied_ms ").parse::<u64>().is_err() || line("SUP leaf_procs_after ") != "0"
    {
        failed.push(format!(
            "SUP leaf_emptied_ms {:?} leaf_procs_after {:?}: the VMM outlived K",
            line("SUP leaf_emptied_ms "),
            line("SUP leaf_procs_after ")
        ));
    }
    expect(failed.is_empty(), || {
        format!("{}\n{all}", failed.join("\n"))
    })
}

/// Defence in depth for review cr-i38723: when the caller dies, K's
/// parent-death handler kills the whole leaf, whatever V did. The test
/// kills the supervisor (the jail's caller) from outside, and requires
/// within 10 s an empty leaf, no process of the VMM's ID, and K gone.
fn caller_death_kills_the_leaf(host: &Host) -> Result<(), String> {
    let mut run = Run::start(host, "caller", "notap", &["pdeathsig", "orphan"])?;
    let leaf = leaf_dir(&run)?;
    let before = processes_of(host.vmm_uid);
    let keeper = keeper_of(&run)?;
    let _ = run.child.kill();
    // `Child::wait` would close the probe's standard input first, and the
    // probe ends of itself on that: poll instead, stdin left open.
    let deadline = std::time::Instant::now() + LIMIT;
    while matches!(run.child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let emptied = leaf_empties(&leaf, host.vmm_uid, Duration::from_secs(10));
    if emptied.is_err() {
        let _ = std::fs::write(leaf.join("cgroup.kill"), "1");
        let _ = leaf_empties(&leaf, host.vmm_uid, Duration::from_secs(10));
    }
    let keeper_state = std::fs::read_to_string(format!("/proc/{keeper}/status"))
        .ok()
        .and_then(|s| field(&s, "State:").map(str::to_owned));
    let seen = run.seen.join("\n");
    let ms = emptied.map_err(|e| format!("{e}\n{seen}"))?;
    println!(
        "OUTSIDE caller: {} processes of the VMM's ID before the caller was killed; leaf empty and none left {ms} ms after",
        before.len()
    );
    expect(before.len() >= 2, || {
        format!("OUTSIDE before the kill only {before:?} ran as the VMM's ID\n{seen}")
    })?;
    expect(
        keeper_state.as_deref().is_none_or(|s| s.starts_with('Z')),
        || format!("OUTSIDE K {keeper} is still there: {keeper_state:?}\n{seen}"),
    )
}

/// Review cr-i38723: the probe aborts in the jail, and the host's core
/// handler gets nothing. The limit is read from outside; where
/// `core_pattern` pipes to systemd-coredump, `coredumpctl` is asked for a
/// dump of the VMM's PID since the case began.
fn crash_dumps_no_core(host: &Host) -> Result<(), String> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let run = Run::start(host, "abort", "notap", &["abort"])?;
    let vmm = run.vmm()?;
    let limit = core_limit(vmm);
    let lines = run.finish()?;
    let all = lines.join("\n");
    limit.map_err(|e| format!("{e}\n{all}"))?;
    let exit = lines
        .iter()
        .find_map(|l| l.strip_prefix("SUP exit "))
        .unwrap_or("missing");
    // A signal that dumps core: 128 + SIGABRT, or 128 + SIGSEGV. The
    // probe is PID 1 of its namespace, and the kernel drops a signal that
    // init sends itself with the default action, so musl's abort() ends in
    // its crash instruction (SIGSEGV), which dumps core as well.
    expect(exit == "134" || exit == "139", || {
        format!("SUP exit {exit:?}, expected 134 or 139\n{all}")
    })?;
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").unwrap_or_default();
    if !pattern.contains("systemd-coredump") || tool("coredumpctl").is_none() {
        println!("NOTE: core_pattern is not systemd-coredump here; the handler was not asked");
        return Ok(());
    }
    // systemd-coredump records a dump a moment after the crash.
    std::thread::sleep(Duration::from_secs(3));
    let out = Command::new("coredumpctl")
        .args(["list", "--no-pager", "--no-legend", "--quiet"])
        .arg(format!("--since=@{since}"))
        .arg(vmm.to_string())
        .output()
        .map_err(|e| format!("coredumpctl: {e}"))?;
    // Rows name the PID in a column of their own; anything else is a notice.
    let pid = vmm.to_string();
    let listed: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.split_whitespace().any(|w| w == pid))
        .map(str::to_owned)
        .collect();
    expect(listed.is_empty(), || {
        format!("OUTSIDE coredumpctl lists a dump of {vmm}: {listed:?}\n{all}")
    })
}

/// Where `playpen hostile fetch` caches the pinned Firecracker
/// (`PLAYPEN_FIRECRACKER` names another copy).
fn cached_firecracker() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PLAYPEN_FIRECRACKER") {
        return Some(PathBuf::from(p));
    }
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".cache")))?;
    Some(cache.join("playpen/firecracker/v1.18.0/firecracker"))
}

/// An uncompressed ELF kernel from a bzImage, as the kernel's
/// `scripts/extract-vmlinux` finds it: at each compressed-payload magic,
/// decompress what follows and keep the first output that is ELF. The
/// decompressor may complain of the data after the payload.
fn extract_vmlinux(image: &Path, out: &Path) -> Result<(), String> {
    let data = std::fs::read(image).map_err(|e| format!("read {}: {e}", image.display()))?;
    let mut tried = Vec::new();
    for (magic, tool_name) in [
        (&[0x28u8, 0xb5, 0x2f, 0xfd][..], "zstd"),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0][..], "xz"),
        (&[0x1f, 0x8b, 0x08][..], "gzip"),
    ] {
        let starts = data
            .windows(magic.len())
            .enumerate()
            .filter(|(_, w)| *w == magic)
            .map(|(i, _)| i)
            .take(4);
        for at in starts {
            let file = std::fs::File::create(out).map_err(|e| e.to_string())?;
            let mut child = Command::new(tool_name)
                .arg("-dc")
                .stdin(Stdio::piped())
                .stdout(file)
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("{tool_name}: {e}"))?;
            let mut stdin = child.stdin.take().ok_or("no stdin")?;
            let payload = data[at..].to_vec();
            let feeder = std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            });
            let done = child.wait_with_output().map_err(|e| e.to_string())?;
            let _ = feeder.join();
            let mut head = [0u8; 4];
            let elf = std::fs::File::open(out)
                .and_then(|mut f| f.read_exact(&mut head))
                .is_ok()
                && head == *b"\x7fELF";
            if elf {
                return Ok(());
            }
            tried.push(format!(
                "{tool_name} at {at}: {}",
                String::from_utf8_lossy(&done.stderr).trim()
            ));
        }
    }
    let _ = std::fs::remove_file(out);
    Err(format!("no ELF kernel in {}: {tried:?}", image.display()))
}

/// The opt-out that lets the Firecracker case skip.
const NO_FIRECRACKER: &str = "PLAYPEN_VMM_JAIL_NO_FIRECRACKER";

/// The Firecracker case cannot run: a failure, since the acceptance needs
/// it, unless the caller opted out with `PLAYPEN_VMM_JAIL_NO_FIRECRACKER=1`.
/// A binary of the wrong hash is never this: it always fails.
fn without_firecracker(why: &str) -> Result<(), String> {
    if std::env::var_os(NO_FIRECRACKER).is_some_and(|v| v == "1") {
        Err(format!("SKIPPED: {why} ({NO_FIRECRACKER}=1)"))
    } else {
        Err(format!(
            "{why}; the acceptance needs it (set {NO_FIRECRACKER}=1 to skip)"
        ))
    }
}

/// The bone's acceptance on the real VMM: Firecracker v1.18.0, fetched and
/// checked by `playpen hostile fetch`, runs in the jail with its API
/// socket; the supervisor starts a VM of one vCPU, and the test reads
/// every thread from outside: the main thread (`firecracker`), the API
/// thread (`fc_api`) and the vCPU thread (`fc_vcpu 0`) each run as the
/// VMM's ID with no groups and no capability, with `no_new_privs`, and at
/// least two seccomp filters: the jail's and Firecracker's own. Then the
/// other outside checks: PID 1, the leaf, the root's tree and mounts.
fn firecracker_threads(host: &Host) -> Result<(), String> {
    let Some(cached) = cached_firecracker().filter(|p| p.exists()) else {
        return without_firecracker(&format!(
            "no Firecracker at {}; run `playpen hostile fetch`",
            cached_firecracker().map_or_else(|| "the cache".into(), |p| p.display().to_string())
        ));
    };
    let image = Path::new("/boot/vmlinuz-linux");
    if !image.exists() || !Path::new("/dev/kvm").exists() {
        return without_firecracker("no /boot/vmlinuz-linux or /dev/kvm to boot Firecracker with");
    }
    // The reference host's /dev/kvm is world-accessible: the selector
    // (bn-200y) chooses the subordinate VMM, and the jail below runs it so.
    kvm_mode_is_subordinate(host)?;
    let bytes = std::fs::read(&cached).map_err(|e| format!("read {}: {e}", cached.display()))?;
    let digest = sha2::Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        });
    expect(digest == FIRECRACKER_SHA256, || {
        format!(
            "{} has SHA-256 {digest}, not the pinned {FIRECRACKER_SHA256}",
            cached.display()
        )
    })?;
    // The cache is the caller's alone (0500): the VMM's ID runs a copy.
    let program = host.dir.join("firecracker-v1.18.0");
    std::fs::write(&program, &bytes).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let kernel = host.dir.join(GUEST_KERNEL);
    extract_vmlinux(image, &kernel)?;
    std::fs::set_permissions(&kernel, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    let run = Run::start_program(
        host,
        "firecracker",
        &program,
        &[
            "--api-sock",
            "/run/firecracker/api.sock",
            "--id",
            "jail-test",
        ],
    )?;
    let outside = firecracker_outside(host, &run);
    let lines = run.finish()?;
    let all: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("SUP") || l.starts_with("THREAD"))
        .collect();
    let all = all
        .iter()
        .map(|l| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    outside.map_err(|e| format!("{e}\n{all}"))?;
    let line = |p: &str| {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(p))
            .unwrap_or("missing")
    };
    for (key, want) in [
        ("SUP api /boot-source ", "HTTP/1.1 204"),
        ("SUP api /machine-config ", "HTTP/1.1 204"),
        ("SUP api /actions ", "HTTP/1.1 204"),
        // Ended by the supervisor's cgroup.kill: 128 + SIGKILL.
        ("SUP exit ", "137"),
        ("SUP leaf_procs_after ", "0"),
    ] {
        expect(line(key).starts_with(want), || {
            format!("{key}{:?}, expected {want:?}\n{all}", line(key))
        })?;
    }
    for l in lines.iter().filter(|l| l.starts_with("SUP leaf_")) {
        println!("{l}");
    }
    let left = processes_of(host.vmm_uid);
    expect(left.is_empty(), || {
        format!("OUTSIDE processes of the VMM's ID left: {left:?}")
    })
}

/// What the `/dev/kvm` selector chooses for the VMM's host IDs on this
/// host, from the device's permissions and an open as those IDs in a user
/// namespace that `newuidmap` maps: the subordinate mode.
fn kvm_mode_is_subordinate(host: &Host) -> Result<(), String> {
    use playpen::kvm_access::{KVM, Mappers, Mode, Request, detect, select};
    let w = playpen::identity::resolve()?;
    let mappers = Mappers {
        newuidmap: w.newuidmap,
        newgidmap: w.newgidmap,
    };
    let d = detect(Path::new(KVM), (host.vmm_uid, host.vmm_gid), &mappers)?;
    let choice = select(&d, Request::default()).map_err(|r| format!("OUTSIDE /dev/kvm: {r}"))?;
    println!(
        "KVM {} ({}): {}",
        choice.mode.name(),
        choice.mode.label(),
        choice.why
    );
    expect(choice.mode == Mode::Subordinate, || {
        format!(
            "OUTSIDE /dev/kvm mode {:?}, expected subordinate",
            choice.mode
        )
    })
}

/// The outside checks on Firecracker, with every thread kind present.
fn firecracker_outside(host: &Host, run: &Run) -> Result<(), String> {
    // Every thread's filters first, then that each kind is there.
    outside_checks(host, run, &Shape::firecracker())?;
    let vmm = run.vmm()?;
    let mut names = BTreeSet::new();
    for e in std::fs::read_dir(format!("/proc/{vmm}/task")).map_err(|e| e.to_string())? {
        let path = e.map_err(|e| e.to_string())?.path().join("status");
        let status = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        };
        names.insert(field(&status, "Name:").unwrap_or("missing").to_owned());
    }
    for kind in ["firecracker", "fc_api", "fc_vcpu 0"] {
        expect(names.contains(kind), || {
            format!("OUTSIDE no thread {kind:?} among {names:?}")
        })?;
    }
    Ok(())
}

// --------------------------------------------------------- supervisor ----

/// The supervisor stage: root of the run's user namespace, owner of its
/// network namespace, single-threaded. Arguments: the case's scratch
/// directory, the probe, `tap` or `notap`, the probe's arguments.
fn supervisor(args: &[String]) -> i32 {
    match supervise(args) {
        Ok(()) => 0,
        Err(e) => {
            println!("SUP error {e}");
            1
        }
    }
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| format!("write {value} to {}: {e}", path.display()))
}

fn tap_present() -> &'static str {
    // SAFETY: a valid C string.
    if unsafe { libc::if_nametoindex(c"tap0".as_ptr()) } == 0 {
        "absent"
    } else {
        "present"
    }
}

/// A persistent TAP `tap0` that only the VMM's ID may attach to, as S16's
/// `ip tuntap add dev tap0 mode tap user 65000 group 65000`.
fn make_tap() -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| format!("open /dev/net/tun: {e}"))?;
    let mut ifr = [0u8; 40];
    ifr[..4].copy_from_slice(b"tap0");
    let flags: u16 = 0x0002 | 0x1000 | 0x4000;
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    let fd = f.as_raw_fd();
    // SAFETY: a 40-byte ifreq for the kernel to read and write.
    if unsafe { libc::ioctl(fd, libc::TUNSETIFF, ifr.as_mut_ptr()) } != 0 {
        return Err(format!("TUNSETIFF: {}", std::io::Error::last_os_error()));
    }
    for (req, arg, what) in [
        (libc::TUNSETOWNER, u64::from(VMM_ID), "TUNSETOWNER"),
        (libc::TUNSETGROUP, u64::from(VMM_ID), "TUNSETGROUP"),
        (libc::TUNSETPERSIST, 1, "TUNSETPERSIST"),
    ] {
        // SAFETY: these take an integer argument.
        if unsafe { libc::ioctl(fd, req, arg) } != 0 {
            return Err(format!("{what}: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// The leaves `sup`, where the supervisor moves, and `vmm`, in the
/// supervisor's delegated scope; returns the scope's directory.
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
    println!("SUP leaf {own}/vmm");
    Ok(cg)
}

/// Once K is reaped, waits (up to 10 s) for the leaf's `populated 0`,
/// before the supervisor's own `cgroup.kill` could hide what is left.
/// After `cgroup.kill` (Firecracker), the kill reaches K and V at once,
/// and `Jailed::wait` reaps only K; the leaf has been seen to stay
/// populated some 20-30 ms past that (once with a process still in
/// `cgroup.procs`), while the VM's tasks finish exiting. After K alone was
/// killed (`pdeath`), V must die of its parent-death signal. Prints what
/// the leaf listed when K was reaped, and how long it took to empty; a
/// leaf that never empties fails the case.
fn wait_for_empty_leaf(leaf: &Path) -> Result<(), String> {
    let procs = std::fs::read_to_string(leaf.join("cgroup.procs")).map_err(|e| e.to_string())?;
    let held: Vec<String> = procs
        .lines()
        .map(|pid| {
            let name = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            format!("{pid}:{}", name.trim())
        })
        .collect();
    println!("SUP leaf_at_keeper_exit [{}]", held.join(" "));
    let start = std::time::Instant::now();
    loop {
        let events =
            std::fs::read_to_string(leaf.join("cgroup.events")).map_err(|e| e.to_string())?;
        if events.lines().any(|l| l == "populated 0") {
            println!("SUP leaf_emptied_ms {}", start.elapsed().as_millis());
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(10) {
            println!("SUP leaf_emptied_ms never");
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Moves our standard input to a descriptor of our own, and puts
/// /dev/null in its place.
fn own_stdin() -> Result<std::fs::File, String> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    // SAFETY: F_DUPFD_CLOEXEC on descriptor 0 returns a new descriptor
    // that nothing else owns.
    let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(format!("dup stdin: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: `fd` was just returned to us.
    let pipe = unsafe { std::fs::File::from_raw_fd(fd) };
    let null = std::fs::File::open("/dev/null").map_err(|e| format!("/dev/null: {e}"))?;
    // SAFETY: dup2 onto descriptor 0, which this process owns.
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } != 0 {
        return Err(format!("dup2: {}", std::io::Error::last_os_error()));
    }
    Ok(pipe)
}

/// One `PUT` to Firecracker's API; the response's status line.
fn api_put(sock: &Path, path: &str, body: &str) -> Result<String, String> {
    let mut s = std::os::unix::net::UnixStream::connect(sock)
        .map_err(|e| format!("connect {}: {e}", sock.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    write!(
        s,
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .map_err(|e| format!("send {path}: {e}"))?;
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut buf).map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&got);
    Ok(text.lines().next().unwrap_or("").to_owned())
}

/// Configures a VM of one vCPU and 128 MiB with the extracted kernel, no
/// drive and no network, and starts it, so Firecracker has its vCPU thread
/// as well as its main and API threads. The guest has no root device and
/// waits after its panic (`panic=0`). Prints a `SUP api` line per request,
/// or `SUP api_error`.
fn drive_firecracker(sock: &Path) {
    for _ in 0..500 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    for (path, body) in [
        (
            "/boot-source",
            r#"{"kernel_image_path": "/vmlinux", "boot_args": "console=ttyS0 quiet panic=0 pci=off"}"#,
        ),
        (
            "/machine-config",
            r#"{"vcpu_count": 1, "mem_size_mib": 128}"#,
        ),
        ("/actions", r#"{"action_type": "InstanceStart"}"#),
    ] {
        match api_put(sock, path, body) {
            Ok(status) => println!("SUP api {path} {status}"),
            Err(e) => {
                println!("SUP api_error {path} {e}");
                return;
            }
        }
    }
}

/// The jail's entries and program: the probe's, or Firecracker's.
fn entries_for(
    firecracker: bool,
    scratch: &Path,
    probe: &Path,
    vsock: &Path,
) -> Result<(&'static str, Vec<Entry>), String> {
    let entry = |source: &Path, target: &str, access| Entry {
        source: source.to_path_buf(),
        target: target.into(),
        access,
    };
    let (program, sockets) = if firecracker {
        ("/firecracker", "/run/firecracker")
    } else {
        ("/probe", "/run/vsock")
    };
    let mut entries = vec![
        entry(probe, program, Access::Exec),
        entry(vsock, sockets, Access::Sockets),
    ];
    if firecracker {
        // The guest kernel the driver extracted, beside the case directories.
        let kernel = scratch.parent().ok_or("no parent")?.join(GUEST_KERNEL);
        entries.push(entry(&kernel, "/vmlinux", Access::Read));
        entries.push(entry(Path::new("/dev/kvm"), "/dev/kvm", Access::Device));
    } else {
        entries.push(entry(&scratch.join("vmlinux"), "/vmlinux", Access::Read));
        entries.push(entry(&scratch.join("vm.json"), "/vm.json", Access::Read));
        entries.push(entry(
            Path::new("/dev/net/tun"),
            "/dev/net/tun",
            Access::Device,
        ));
        if Path::new("/dev/kvm").exists() {
            entries.push(entry(Path::new("/dev/kvm"), "/dev/kvm", Access::Device));
        }
    }
    Ok((program, entries))
}

/// The jail's test plant a supervisor `mode` names.
#[cfg(feature = "test-plants")]
fn weaken_mode(mode: &str) -> Option<Weaken> {
    WEAKENINGS
        .iter()
        .find(|(m, _, _)| *m == mode)
        .map(|(_, w, _)| *w)
}

fn supervise(args: &[String]) -> Result<(), String> {
    let [scratch, probe, mode, probe_args @ ..] = args else {
        return Err(
            "usage: supervisor DIR PROBE tap|notap|killkeeper|pdeath|firecracker ARGS".into(),
        );
    };
    let tap = if mode == "tap" { "tap" } else { "notap" };
    let scratch = Path::new(scratch);
    let cg = make_leaves()?;
    let vsock = scratch.join("vsock");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&vsock)
        .map_err(|e| format!("mkdir vsock: {e}"))?;
    std::os::unix::fs::chown(&vsock, Some(VMM_ID), Some(VMM_ID))
        .map_err(|e| format!("chown vsock: {e}"))?;
    if tap == "tap" {
        make_tap()?;
        println!("SUP tap_before {}", tap_present());
    }
    let firecracker = mode == "firecracker";
    let (program, entries) = entries_for(firecracker, scratch, Path::new(probe), &vsock)?;
    let leaf = cg.join("vmm");
    let spec = Spec {
        leaf: &leaf,
        identity: if mode == "callermapped" {
            playpen::vmm_jail::Identity::CallerMapped
        } else {
            playpen::vmm_jail::Identity::Subordinate
        },
        uid: VMM_ID,
        gid: VMM_ID,
        entries: &entries,
        // Time for the test to end K while V is in the window.
        #[cfg(feature = "test-plants")]
        test_pause: (mode == "killkeeper").then(|| Duration::from_secs(3)),
        #[cfg(feature = "test-plants")]
        test_weaken: weaken_mode(mode),
    };
    let mut command = vec![OsString::from(program)];
    command.extend(probe_args.iter().map(OsString::from));
    // Firecracker makes its standard input non-blocking, which would end
    // our wait on the same pipe at once: it gets /dev/null, and we keep
    // the driver's pipe on a descriptor of our own (close-on-exec, and the
    // jail closes it anyway).
    let driver = if firecracker {
        Some(own_stdin()?)
    } else {
        None
    };
    match playpen::vmm_jail::spawn(&spec, Path::new(program), &command) {
        Err(e) if mode == "killkeeper" || mode.starts_with("weaken-") => {
            println!("SUP spawn_error {e}");
        }
        Err(e) => return Err(e.into()),
        Ok(jailed) => {
            println!("SUP checked {}", jailed.checked);
            println!("SUP vmm {}", jailed.vmm);
            let _ = std::io::stdout().flush();
            if firecracker {
                drive_firecracker(&vsock.join("api.sock"));
                println!("SUP fc_ready");
                let _ = std::io::stdout().flush();
                // The driver reads the VMM from outside, then closes our
                // standard input; Firecracker does not end on its own.
                if let Some(mut pipe) = driver {
                    pipe.read_to_end(&mut Vec::new())
                        .map_err(|e| format!("wait for the driver: {e}"))?;
                }
                write(&leaf.join("cgroup.kill"), "1")?;
            }
            let code = jailed.wait()?;
            println!("SUP exit {code}");
            if firecracker || mode == "pdeath" {
                wait_for_empty_leaf(&leaf)?;
            }
        }
    }
    if mode == "killkeeper" {
        // V ends on its own; give it the time.
        std::thread::sleep(Duration::from_millis(300));
    }
    if tap == "tap" {
        println!("SUP tap_after {}", tap_present());
    }
    let names: Vec<String> = std::fs::read_dir(&vsock)
        .map_err(|e| format!("list vsock: {e}"))?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    println!("SUP vsock_entries {}", names.join(" "));
    let procs = std::fs::read_to_string(leaf.join("cgroup.procs")).map_err(|e| e.to_string())?;
    println!("SUP leaf_procs_after {}", procs.lines().count());
    write(&leaf.join("cgroup.kill"), "1")?;
    for _ in 0..100 {
        if std::fs::remove_dir(&leaf).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_dir_all(&vsock).map_err(|e| format!("remove vsock: {e}"))?;
    Ok(())
}
