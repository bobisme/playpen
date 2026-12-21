//! `/dev/kvm` access on a group-restricted host (`src/kvm_access.rs`;
//! bn-200y; docs/sandbox-plan.md 14.18). Run as root in a disposable KVM
//! guest that exposes virtualization to its own guests (QEMU's `-cpu host`
//! with nested KVM on the host): `tests/guest/run.sh guest_kvm_access`.
//!
//! The guest is the group-restricted host: root loads the KVM modules the
//! runner staged (`tests/guest/stage/guest_kvm_access.sh`), gives `/dev/kvm`
//! Ubuntu's `0660 root:kvm`, and makes an operator, `op` (1000), in group
//! `kvm`, with a subordinate range in `/etc/subuid` and `/etc/subgid` and
//! setuid copies of `newuidmap` and `newgidmap`. Each case then sets the
//! device's mode and ACL as root and runs a launch as the operator, as
//! playpen's would: the VMM's host IDs from the operator's range
//! ([`playpen::kvm_access::vmm_ids`]), the detection (the device read, an
//! open as the VMM's subordinate ID in a namespace `newuidmap` maps, and
//! the operator's own open), the selection, and then a run's user
//! namespace mapped by `newuidmap` whose root starts the pinned Firecracker
//! v1.18.0 in the VMM's jail with the selected identity. Firecracker boots
//! the guest's own kernel with no root disk: it prints its banner on the
//! serial console, panics for want of a root, and reboots, which ends
//! Firecracker.
//!
//! While the VMM runs, the test, as root outside every namespace, reads
//! each of its threads from `/proc`: IDs, groups, capability sets,
//! `no_new_privs`, seccomp mode and filters, and its PID-namespace PID.
//!
//! The jail must be started from a single-threaded process, and libtest
//! runs each test on a thread of its own, so this target has no libtest
//! harness: `main` runs the cases in the guest, and on the host lists
//! them as ignored, as the runner requires of a guest target.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Gid, Pid, Uid};

use playpen::kvm_access::{
    ACCEPT_WEAKER, AclEntry, KVM, KvmReport, Mappers, Mode, Refusal, Request, Tag, WEAKER_LABEL,
    at_boot, detect, encode_acl, select, vmm_ids,
};
use playpen::vmm_jail::{Access, Entry, Spec};

/// The operator's user and group ID, and the `kvm` group's.
const OP: u32 = 1000;
const KVM_GID: u32 = 78;
/// What the runner staged.
const STAGED: &str = "/etc/guest/kvm";
/// The case's files, and the setuid mappers.
const WORK: &str = "/tmp/kvm";
const BIN: &str = "/tmp/bin";
/// The operator's delegated cgroup: `launch` for the launch, `vmm` for the
/// VMM's leaf.
const CG: &str = "/sys/fs/cgroup/op";
/// How long a boot may take.
const LIMIT: Duration = Duration::from_secs(90);

type Case = fn() -> Result<(), String>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cases: [(&str, Case); 5] = [
        (
            "a_group_restricted_device_refuses_the_subordinate_vmm_with_the_cause",
            refused_without_opt_in,
        ),
        (
            "with_the_opt_in_the_caller_mapped_vmm_boots_and_the_report_says_weaker",
            caller_mapped_boots,
        ),
        (
            "plant_a_selector_ignoring_the_group_restriction_is_refused_at_boot_not_a_crash",
            plant_ignores_the_group,
        ),
        (
            "a_world_accessible_device_selects_and_boots_the_subordinate_vmm",
            world_accessible_boots,
        ),
        (
            "the_acl_decides_an_entry_for_the_vmm_boots_it_and_one_against_it_refuses",
            acl_decides,
        ),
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
    let filtered = cases.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_kvm_access"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    let mut failed = 0;
    let ready = setup();
    for (name, case) in &chosen {
        match ready.clone().and_then(|()| case()) {
            Ok(()) => println!("test {name} ... ok"),
            Err(why) => {
                failed += 1;
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

fn expect(ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what()) }
}

fn write(path: &str, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("write {path}: {e}"))
}

fn copy_mode(from: &str, to: &str, mode: u32) -> Result<(), String> {
    fs::copy(from, to).map_err(|e| format!("copy {from} to {to}: {e}"))?;
    chown(to, Some(0), Some(0)).map_err(|e| format!("chown {to}: {e}"))?;
    fs::set_permissions(to, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {to}: {e}"))
}

// -------------------------------------------------------------- setup ----

/// The group-restricted host: KVM, the operator, its range and mappers,
/// the VMM's files and the operator's delegated cgroup.
fn setup() -> Result<(), String> {
    let order = fs::read_to_string(format!("{STAGED}/modules"))
        .map_err(|e| format!("{STAGED}/modules: {e}; the runner's staging script makes it"))?;
    for m in order.lines() {
        let path = format!("{STAGED}/{m}");
        let f = fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
        // SAFETY: finit_module reads the module from a live descriptor.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        if r != 0 && Errno::last() != Errno::EEXIST {
            return Err(format!("load {path}: {}", Errno::last()));
        }
        println!("SETUP loaded {m}");
    }
    let kvm = fs::metadata(KVM).map_err(|e| format!("{KVM} after loading KVM: {e}"))?;
    println!("SETUP {KVM} {kvm:?}");
    for d in [WORK, BIN] {
        fs::create_dir(d).map_err(|e| format!("mkdir {d}: {e}"))?;
        fs::set_permissions(d, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    for tool in ["newuidmap", "newgidmap"] {
        copy_mode(
            &format!("/usr/bin/{tool}"),
            &format!("{BIN}/{tool}"),
            0o4755,
        )?;
    }
    copy_mode(
        &format!("{STAGED}/firecracker"),
        &format!("{WORK}/firecracker"),
        0o755,
    )?;
    copy_mode(
        &format!("{STAGED}/vmlinux"),
        &format!("{WORK}/vmlinux"),
        0o644,
    )?;
    write(
        &format!("{WORK}/vm.json"),
        r#"{"boot-source": {"kernel_image_path": "/vmlinux", "boot_args": "console=ttyS0 reboot=k panic=3 pci=off"}, "drives": [], "machine-config": {"vcpu_count": 1, "mem_size_mib": 256}}"#,
    )?;
    fs::set_permissions(format!("{WORK}/vm.json"), fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    // The operator and its range, on a tmpfs over the read-only /etc, once
    // what the runner staged there is copied.
    nix::mount::mount(
        Some("tmpfs"),
        "/etc",
        Some("tmpfs"),
        nix::mount::MsFlags::empty(),
        Some("mode=0755"),
    )
    .map_err(|e| format!("tmpfs on /etc: {e}"))?;
    write(
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:op:/tmp:/bin/bash\n",
    )?;
    write("/etc/group", "root:x:0:\nop:x:1000:\nkvm:x:78:op\n")?;
    write("/etc/subuid", "op:100000:65536\n")?;
    write("/etc/subgid", "op:100000:65536\n")?;
    // The operator's delegated subtree, as a user manager's.
    for d in [CG.to_owned(), format!("{CG}/launch"), format!("{CG}/vmm")] {
        fs::create_dir(&d).map_err(|e| format!("mkdir {d}: {e}"))?;
        chown(&d, Some(OP), Some(OP)).map_err(|e| format!("chown {d}: {e}"))?;
        for f in [
            "cgroup.procs",
            "cgroup.subtree_control",
            "cgroup.threads",
            "cgroup.kill",
        ] {
            chown(format!("{d}/{f}"), Some(OP), Some(OP))
                .map_err(|e| format!("chown {d}/{f}: {e}"))?;
        }
    }
    Ok(())
}

/// `/dev/kvm` as `root:kvm` with `mode`, then `acl` (which sets the group
/// bits to its mask), or none.
fn set_device(mode: u32, acl: Option<&[AclEntry]>) -> Result<(), String> {
    chown(KVM, Some(0), Some(KVM_GID)).map_err(|e| format!("chown {KVM}: {e}"))?;
    fs::set_permissions(KVM, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {KVM}: {e}"))?;
    let path = c"/dev/kvm";
    let name = c"system.posix_acl_access";
    if let Some(entries) = acl {
        let value = encode_acl(entries);
        // SAFETY: C strings and a buffer of the given length.
        let r = unsafe {
            libc::setxattr(
                path.as_ptr(),
                name.as_ptr(),
                value.as_ptr().cast(),
                value.len(),
                0,
            )
        };
        if r != 0 {
            return Err(format!("set the ACL of {KVM}: {}", Errno::last()));
        }
    } else {
        // SAFETY: C strings.
        let r = unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) };
        if r != 0 && Errno::last() != Errno::ENODATA {
            return Err(format!("remove the ACL of {KVM}: {}", Errno::last()));
        }
    }
    let meta = fs::metadata(KVM).map_err(|e| format!("stat {KVM}: {e}"))?;
    let ls = format!(
        "{:o} {}:{}",
        std::os::unix::fs::MetadataExt::mode(&meta) & 0o7777,
        std::os::unix::fs::MetadataExt::uid(&meta),
        std::os::unix::fs::MetadataExt::gid(&meta)
    );
    println!("DEVICE {mode:o} acl={acl:?} stat={ls}");
    Ok(())
}

fn acl(named: &[AclEntry], mask: u16, other: u16) -> Vec<AclEntry> {
    let e = |tag, perm| AclEntry { tag, perm };
    let mut v = vec![e(Tag::UserObj, 6), e(Tag::GroupObj, 6)];
    v.extend_from_slice(named);
    v.push(e(Tag::Mask, mask));
    v.push(e(Tag::Other, other));
    v
}

// ------------------------------------------------------------ a launch ----

/// What a launch asks for.
#[derive(Clone, Copy)]
struct Plan {
    request: Request,
    /// The plant: a selector that ignores the group restriction, as if the
    /// device were world-accessible and the VMM's open had succeeded.
    ignore_group: bool,
}

const PLAIN: Plan = Plan {
    request: Request {
        accept_weaker: false,
        separate_identity_required: false,
    },
    ignore_group: false,
};

/// What one launch left: its lines (`log`), the VMM's serial console, the
/// operator's exit status and every thread of the VMM as root read it.
struct Outcome {
    log: String,
    serial: String,
    status: String,
    threads: BTreeMap<String, String>,
}

impl Outcome {
    fn line(&self, prefix: &str) -> Option<&str> {
        self.log.lines().find_map(|l| l.strip_prefix(prefix))
    }

    fn show(&self) -> String {
        format!(
            "operator {}\n--- log\n{}--- threads\n{}--- serial (first 600 bytes)\n{}\n--- serial (last 1500 bytes)\n{}",
            self.status,
            self.log,
            self.threads.iter().fold(String::new(), |mut out, (t, s)| {
                let _ = writeln!(out, "{t}: {s}");
                out
            }),
            self.serial.get(..600).unwrap_or(&self.serial),
            self.serial
                .get(self.serial.len().saturating_sub(1500)..)
                .unwrap_or(&self.serial)
        )
    }
}

fn create(path: &str) -> Result<OwnedFd, String> {
    let _ = fs::remove_file(path);
    let f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create {path}: {e}"))?;
    Ok(f.into())
}

/// Runs a launch as the operator, and reads the VMM from outside while it
/// runs.
fn launch(case: &str, plan: Plan) -> Result<Outcome, String> {
    let log_path = format!("{WORK}/{case}.log");
    let serial_path = format!("{WORK}/{case}.serial");
    let log = create(&log_path)?;
    let serial = create(&serial_path)?;
    // SAFETY: this process is single-threaded.
    let op = match unsafe { nix::unistd::fork() }.map_err(|e| format!("fork: {e}"))? {
        ForkResult::Child => {
            let code = match become_operator(&log) {
                Ok(()) => operator(plan, &serial),
                Err(e) => {
                    eprintln!("OPERATOR_ERROR {e}");
                    1
                }
            };
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(code) }
        }
        ForkResult::Parent { child } => child,
    };
    drop((log, serial));
    let mut threads = BTreeMap::new();
    let start = Instant::now();
    let status = loop {
        match waitpid(op, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, c)) => break format!("exited {c}"),
            Ok(WaitStatus::Signaled(_, s, _)) => break format!("killed by {s}"),
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(format!("wait for the operator: {e}")),
        }
        if start.elapsed() > LIMIT * 2 {
            let _ = fs::write(format!("{CG}/vmm/cgroup.kill"), "1");
            let _ = nix::sys::signal::kill(op, nix::sys::signal::Signal::SIGKILL);
        }
        // The fullest view: once the vCPU runs, before teardown.
        if let Some(t) = vmm_threads().filter(|t| t.len() >= threads.len()) {
            threads = t;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    Ok(Outcome {
        log: fs::read_to_string(&log_path).unwrap_or_default(),
        serial: String::from_utf8_lossy(&fs::read(&serial_path).unwrap_or_default()).into_owned(),
        status,
        threads,
    })
}

/// Every thread of a running Firecracker in the VMM's leaf, from outside:
/// the status fields the cases check. `None` when there is none, or one of
/// its threads could not be read (it is ending).
fn vmm_threads() -> Option<BTreeMap<String, String>> {
    let procs = fs::read_to_string(format!("{CG}/vmm/cgroup.procs")).ok()?;
    for pid in procs.lines() {
        if fs::read_to_string(format!("/proc/{pid}/comm")).ok()?.trim() != "firecracker" {
            continue;
        }
        let mut out = BTreeMap::new();
        for t in fs::read_dir(format!("/proc/{pid}/task")).ok()? {
            let t = t.ok()?.file_name().to_string_lossy().into_owned();
            let status = fs::read_to_string(format!("/proc/{pid}/task/{t}/status")).ok()?;
            let keys = [
                "Name:",
                "Uid:",
                "Gid:",
                "Groups:",
                "CapInh:",
                "CapPrm:",
                "CapEff:",
                "CapBnd:",
                "CapAmb:",
                "NoNewPrivs:",
                "Seccomp:",
                "Seccomp_filters:",
                "NSpid:",
            ];
            let line: Vec<String> = keys
                .iter()
                .map(|k| {
                    let v = status.lines().find_map(|l| l.strip_prefix(k)).map_or_else(
                        || "missing".to_owned(),
                        |v| v.split_whitespace().collect::<Vec<_>>().join(","),
                    );
                    format!("{k}{v}")
                })
                .collect();
            out.insert(t, line.join(" "));
        }
        return (out.len() >= 2).then_some(out);
    }
    None
}

/// In the operator's child: its output to the case's log, its cgroup the
/// operator's `launch` leaf, then the operator's IDs and groups.
fn become_operator(log: &OwnedFd) -> Result<(), String> {
    for fd in [1, 2] {
        // SAFETY: dup2 onto this process's own standard streams.
        if unsafe { libc::dup2(log.as_raw_fd(), fd) } < 0 {
            return Err(format!("dup2: {}", Errno::last()));
        }
    }
    write(&format!("{CG}/launch/cgroup.procs"), "0")?;
    nix::unistd::setgroups(&[Gid::from_raw(OP), Gid::from_raw(KVM_GID)])
        .map_err(|e| format!("setgroups: {e}"))?;
    let (u, g) = (Uid::from_raw(OP), Gid::from_raw(OP));
    nix::unistd::setresgid(g, g, g).map_err(|e| format!("setresgid: {e}"))?;
    nix::unistd::setresuid(u, u, u).map_err(|e| format!("setresuid: {e}"))?;
    // The ID change made it non-dumpable, so its /proc files would be
    // root's and newuidmap could not map its children; a login's
    // processes are dumpable.
    nix::sys::prctl::set_dumpable(true).map_err(|e| format!("PR_SET_DUMPABLE: {e}"))
}

fn mappers() -> Mappers {
    Mappers {
        newuidmap: format!("{BIN}/newuidmap").into(),
        newgidmap: format!("{BIN}/newgidmap").into(),
    }
}

/// The operator's launch: detection, selection and, for a selected mode,
/// the run's supervisor in a user namespace `newuidmap` maps.
fn operator(plan: Plan, serial: &OwnedFd) -> i32 {
    let run = || -> Result<i32, String> {
        let ids = vmm_ids()?;
        println!("VMM_IDS {} {}", ids.0, ids.1);
        let mut d = detect(Path::new(KVM), ids, &mappers())?;
        println!(
            "DETECT {} | vmm_open {:?} | operator_open {:?} | operator {:?}",
            d.device.describe(),
            d.vmm_open,
            d.operator_open,
            d.operator
        );
        if plan.ignore_group {
            d.device.mode |= 0o006;
            d.vmm_open = Ok(Ok(()));
            println!(
                "PLANT the selector sees {:o} and an open that succeeded",
                d.device.mode
            );
        }
        let choice = match select(&d, plan.request) {
            Ok(c) => c,
            Err(r) => {
                println!("REFUSED {} {r}", variant(&r));
                return Ok(0);
            }
        };
        println!(
            "CHOICE {} | {} | {}",
            choice.mode.name(),
            choice.mode.label(),
            choice.why
        );
        let report =
            serde_json::to_string(&KvmReport::of(&choice, &d.device)).map_err(|e| e.to_string())?;
        in_run_namespace(ids, || supervisor(choice.mode, serial, &report))
    };
    match run() {
        Ok(code) => code,
        Err(e) => {
            println!("OPERATOR_ERROR {e}");
            1
        }
    }
}

const fn variant(r: &Refusal) -> &'static str {
    match r {
        Refusal::SubordinateDenied { .. } => "SubordinateDenied",
        Refusal::SeparateIdentityRequired { .. } => "SeparateIdentityRequired",
        Refusal::NoIdentity { .. } => "NoIdentity",
        Refusal::AtBoot { .. } => "AtBoot",
    }
}

/// Runs `f` in a child that is root of a new user namespace mapping 0 to
/// the operator and [`playpen::identity::INNER`] to the VMM's host IDs, as
/// a run's is; returns its exit status.
fn in_run_namespace(ids: (u32, u32), f: impl FnOnce() -> i32) -> Result<i32, String> {
    let (ready_r, ready_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| e.to_string())?;
    let (go_r, go_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| e.to_string())?;
    // SAFETY: this process is single-threaded.
    let child = match unsafe { nix::unistd::fork() }.map_err(|e| format!("fork: {e}"))? {
        ForkResult::Child => {
            drop((ready_r, go_w));
            let mut code = 1;
            if nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER).is_ok() {
                let _ = nix::unistd::write(&ready_w, b"1");
                let mut b = [0u8];
                if matches!(nix::unistd::read(&go_r, &mut b), Ok(1)) && b[0] == b'1' {
                    code = f();
                }
            }
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(code) }
        }
        ForkResult::Parent { child } => child,
    };
    drop((ready_w, go_r));
    let mut b = [0u8];
    let mapped = if matches!(nix::unistd::read(&ready_r, &mut b), Ok(1)) {
        map(child, ids)
    } else {
        Err("the supervisor could not make a user namespace".into())
    };
    let _ = nix::unistd::write(&go_w, if mapped.is_ok() { b"1" } else { b"0" });
    drop(go_w);
    let status = loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, c)) => break c,
            Ok(WaitStatus::Signaled(_, s, _)) => break 128 + s as i32,
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(format!("wait for the supervisor: {e}")),
        }
    };
    mapped.map(|()| status)
}

fn map(child: Pid, ids: (u32, u32)) -> Result<(), String> {
    let m = mappers();
    for (tool, id) in [(&m.newuidmap, ids.0), (&m.newgidmap, ids.1)] {
        let out = Command::new(tool)
            .args(playpen::identity::map_args(child.as_raw(), OP, id))
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", tool.display()))?;
        if !out.status.success() {
            return Err(format!(
                "{} {}: {}",
                tool.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

/// The run's supervisor, root of the run's user namespace: Firecracker in
/// the VMM's jail with `mode`'s identity, its standard output (the serial
/// console) to `serial`. Prints `BOOTED`, `EXIT` and the report's record,
/// or `BOOT_REFUSED` with the typed refusal, or `JAIL_ERROR`.
fn supervisor(mode: Mode, serial: &OwnedFd, report: &str) -> i32 {
    let entry = |source: &str, target: &str, access| Entry {
        source: source.into(),
        target: target.into(),
        access,
    };
    let entries = [
        entry(&format!("{WORK}/firecracker"), "/firecracker", Access::Exec),
        entry(&format!("{WORK}/vmlinux"), "/vmlinux", Access::Read),
        entry(&format!("{WORK}/vm.json"), "/vm.json", Access::Read),
        entry(KVM, KVM, Access::Device),
    ];
    let leaf = Path::new(CG).join("vmm");
    let inner = playpen::identity::INNER;
    let spec = Spec {
        leaf: &leaf,
        identity: mode.identity(),
        uid: inner,
        gid: inner,
        entries: &entries,
        #[cfg(feature = "test-plants")]
        test_pause: None,
        #[cfg(feature = "test-plants")]
        test_weaken: None,
    };
    // SAFETY: dup2 onto this process's own standard output.
    if unsafe { libc::dup2(serial.as_raw_fd(), 1) } < 0 {
        eprintln!("JAIL_ERROR dup2: {}", Errno::last());
        return 1;
    }
    let args: Vec<OsString> = ["/firecracker", "--no-api", "--config-file", "/vm.json"]
        .iter()
        .map(OsString::from)
        .collect();
    match playpen::vmm_jail::spawn(&spec, Path::new("/firecracker"), &args) {
        Ok(jailed) => {
            eprintln!("BOOTED vmm {}", jailed.vmm);
            let start = Instant::now();
            let code = loop {
                match waitpid(jailed.keeper, Some(WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::Exited(_, c)) => break c.to_string(),
                    Ok(WaitStatus::Signaled(_, s, _)) => break format!("signal {s}"),
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(e) => break format!("wait error {e}"),
                }
                if start.elapsed() > LIMIT {
                    let _ = fs::write(leaf.join("cgroup.kill"), "1");
                    eprintln!("TIMEOUT the VMM ran past {LIMIT:?}; killed");
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            eprintln!("EXIT {code}");
            eprintln!("REPORT {report}");
        }
        Err(e) => match at_boot(mode, e) {
            Ok(refusal) => eprintln!("BOOT_REFUSED {} {refusal}", variant(&refusal)),
            Err(why) => eprintln!("JAIL_ERROR {why}"),
        },
    }
    0
}

// -------------------------------------------------------------- cases ----

/// No process of `uid` is left.
fn none_left(uid: u32) -> Result<(), String> {
    let mut left = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let status = fs::read_to_string(e.path().join("status")).unwrap_or_default();
        let real = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next().map(str::to_owned));
        if real.as_deref() == Some(uid.to_string().as_str()) {
            left.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    expect(left.is_empty(), || {
        format!("processes of {uid} left: {left:?}")
    })
}

fn vmm_host_uid(o: &Outcome) -> Result<u32, String> {
    o.line("VMM_IDS ")
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .ok_or_else(|| format!("no VMM_IDS line\n{}", o.show()))
}

/// The guest kernel ran under Firecracker until it wanted a root, and
/// Firecracker ended when it rebooted; every thread read from outside had
/// `uid`, `gid` and `groups` (as `/proc` lists them, comma-separated), no
/// capability, `no_new_privs`, the jail's filter and Firecracker's, and the
/// VMM was PID 1 of its namespace.
fn booted_as(o: &Outcome, uid: u32, gid: u32, groups: &str) -> Result<(), String> {
    let all = o.show();
    for want in ["BOOTED vmm ", "REPORT "] {
        expect(o.log.contains(want), || format!("no {want:?}\n{all}"))?;
    }
    // The guest kernel's own lines, then Firecracker stopping on the
    // guest's reboot.
    for want in [
        "Comm: swapper/0 Not tainted",
        "Kernel panic - not syncing: VFS: Unable to mount root fs",
        "Rebooting in 3 seconds",
        "Vmm is stopping",
    ] {
        expect(o.serial.contains(want), || {
            format!("the serial console has no {want:?}\n{all}")
        })?;
    }
    // The guest's reset reaches Firecracker either through the keyboard
    // controller (exit 0) or, when the kernel falls through to a triple
    // fault, as KVM's shutdown exit, which Firecracker 1.18.0 ends with 1
    // (seen once in five boots here). Either is the guest's reboot; any
    // other end fails.
    let reset = o.log.contains("EXIT 0")
        && o.serial
            .contains("Firecracker exiting successfully. exit_code=0");
    let triple = o.log.contains("EXIT 1")
        && o.serial
            .contains("Unexpected exit reason on vcpu run: Shutdown");
    expect(reset || triple, || {
        format!("Firecracker did not end on the guest's reboot\n{all}")
    })?;
    expect(
        o.threads.values().any(|s| s.contains("Name:fc_vcpu,0 ")),
        || format!("the vCPU thread was not read from outside\n{all}"),
    )?;
    let ids = |i: u32| [i; 4].map(|v| v.to_string()).join(",");
    for (tid, s) in &o.threads {
        let field = |k: &str| {
            s.split(' ')
                .find_map(|f| f.strip_prefix(k))
                .unwrap_or("missing")
                .to_owned()
        };
        for (k, want) in [
            ("Uid:", ids(uid)),
            ("Gid:", ids(gid)),
            ("Groups:", groups.to_owned()),
            ("CapInh:", "0000000000000000".into()),
            ("CapPrm:", "0000000000000000".into()),
            ("CapEff:", "0000000000000000".into()),
            ("CapBnd:", "0000000000000000".into()),
            ("CapAmb:", "0000000000000000".into()),
            ("NoNewPrivs:", "1".into()),
            ("Seccomp:", "2".into()),
        ] {
            let got = field(k);
            expect(got == want, || {
                format!("thread {tid} {k} {got:?}, expected {want:?}\n{all}")
            })?;
        }
        let filters: u32 = field("Seccomp_filters:").parse().unwrap_or(0);
        expect(filters >= 2, || {
            format!("thread {tid} has {filters} seccomp filters, expected at least 2\n{all}")
        })?;
    }
    // The main thread's NSpid: its host PID, then 1 in its own namespace.
    expect(
        o.threads.values().any(|s| {
            s.contains("Name:firecracker ")
                && s.split(' ')
                    .any(|f| f.starts_with("NSpid:") && f.ends_with(",1"))
        }),
        || format!("the VMM is not PID 1 of its namespace\n{all}"),
    )
}

/// Ubuntu's `0660 root:kvm`, the operator in `kvm`: without the opt-in the
/// subordinate VMM is refused with the cause (the device, the VMM's ID,
/// the entry that decided and the real open's `EACCES`) and the fixes;
/// with the opt-in but a request that requires a separate identity, still
/// refused. Nothing boots.
fn refused_without_opt_in() -> Result<(), String> {
    set_device(0o660, None)?;
    let o = launch("refused", PLAIN)?;
    let all = o.show();
    expect(o.status == "exited 0", || {
        format!("the launch ended {}\n{all}", o.status)
    })?;
    let detect = o.line("DETECT ").unwrap_or("");
    for want in [
        "/dev/kvm 0660 root:kvm (0:78), no ACL",
        "vmm_open Ok(Err(EACCES))",
        "operator_open Ok(())",
    ] {
        expect(detect.contains(want), || {
            format!("DETECT lacks {want:?}\n{all}")
        })?;
    }
    let refused = o
        .line("REFUSED SubordinateDenied ")
        .ok_or_else(|| format!("not refused as SubordinateDenied\n{all}"))?;
    let vmm = vmm_host_uid(&o)?.to_string();
    for want in [
        "0660",
        vmm.as_str(),
        "others ---",
        "EACCES",
        "mode 0666",
        "installed service",
        ACCEPT_WEAKER,
        WEAKER_LABEL,
    ] {
        expect(refused.contains(want), || {
            format!("the refusal lacks {want:?}: {refused}\n{all}")
        })?;
    }
    expect(!o.log.contains("BOOTED") && o.threads.is_empty(), || {
        format!("a VMM ran\n{all}")
    })?;
    let required = Plan {
        request: Request {
            accept_weaker: true,
            separate_identity_required: true,
        },
        ignore_group: false,
    };
    let o = launch("required", required)?;
    let all = o.show();
    let refused = o
        .line("REFUSED SeparateIdentityRequired ")
        .ok_or_else(|| format!("not refused as SeparateIdentityRequired\n{all}"))?;
    expect(refused.contains("not offered"), || {
        format!("{refused}\n{all}")
    })?;
    expect(!o.log.contains("BOOTED"), || format!("a VMM ran\n{all}"))
}

/// The same device with the opt-in: the caller-mapped VMM boots with the
/// operator's IDs and groups (`kvm` among them), no capability, in the
/// same jail, and the report's record says "weaker: operator identity".
fn caller_mapped_boots() -> Result<(), String> {
    set_device(0o660, None)?;
    let plan = Plan {
        request: Request {
            accept_weaker: true,
            separate_identity_required: false,
        },
        ignore_group: false,
    };
    let o = launch("callermapped", plan)?;
    let all = o.show();
    expect(o.status == "exited 0", || {
        format!("the launch ended {}\n{all}", o.status)
    })?;
    let choice = o.line("CHOICE ").unwrap_or("");
    expect(
        choice.starts_with("caller-mapped | weaker: operator identity | "),
        || format!("CHOICE {choice:?}\n{all}"),
    )?;
    booted_as(&o, OP, OP, "78,1000")?;
    let report: serde_json::Value = serde_json::from_str(o.line("REPORT ").unwrap_or(""))
        .map_err(|e| format!("the report record: {e}\n{all}"))?;
    expect(
        report["mode"] == "caller-mapped" && report["label"] == "weaker: operator identity",
        || format!("report {report}\n{all}"),
    )?;
    none_left(OP)
}

/// The plant the bone names: a selector that ignores the group restriction
/// picks the subordinate VMM on the `0660 root:kvm` device. The jail's open
/// of `/dev/kvm` as that ID fails with `EACCES` before Firecracker runs,
/// and the launch reports it as the typed refusal `AtBoot`; the launch
/// ends normally and nothing of the VMM is left.
fn plant_ignores_the_group() -> Result<(), String> {
    set_device(0o660, None)?;
    let plan = Plan {
        ignore_group: true,
        ..PLAIN
    };
    let o = launch("plant", plan)?;
    let all = o.show();
    expect(o.status == "exited 0", || {
        format!("the launch ended {}\n{all}", o.status)
    })?;
    expect(o.line("CHOICE subordinate ").is_some(), || {
        format!("the planted selector did not pick the subordinate VMM\n{all}")
    })?;
    let refused = o
        .line("BOOT_REFUSED AtBoot ")
        .ok_or_else(|| format!("no typed refusal at boot\n{all}"))?;
    for want in ["subordinate VMM could not open /dev/kvm", "EACCES"] {
        expect(refused.contains(want), || {
            format!("{refused} lacks {want:?}\n{all}")
        })?;
    }
    expect(
        !o.log.contains("BOOTED") && !o.log.contains("JAIL_ERROR") && o.threads.is_empty(),
        || format!("a VMM ran, or the failure was untyped\n{all}"),
    )?;
    none_left(vmm_host_uid(&o)?)
}

/// The control: `0666`, the reference host's arrangement, selects the
/// subordinate VMM, which boots as the VMM's host IDs with no groups.
fn world_accessible_boots() -> Result<(), String> {
    set_device(0o666, None)?;
    let o = launch("world", PLAIN)?;
    let all = o.show();
    let choice = o.line("CHOICE ").unwrap_or("");
    expect(
        choice.starts_with("subordinate | separate identity: subordinate ID | "),
        || format!("CHOICE {choice:?}\n{all}"),
    )?;
    let vmm = vmm_host_uid(&o)?;
    booted_as(&o, vmm, vmm, "")?;
    none_left(vmm)
}

/// The ACL is read, not only the mode: on `0660 root:kvm` an entry granting
/// the VMM's ID read and write (the service's arrangement, made here by
/// root) selects and boots the subordinate VMM; on `0666` an entry for the
/// VMM's ID with no permission refuses it, and the real open agrees.
fn acl_decides() -> Result<(), String> {
    // The VMM's host ID as the launch computes it: the operator's range
    // 100000+65536, below the top by the slot count.
    let vmm = 100_000 + 65_536 - 1 - playpen::slots::SLOTS;
    set_device(
        0o660,
        Some(&acl(
            &[AclEntry {
                tag: Tag::User(vmm),
                perm: 6,
            }],
            6,
            0,
        )),
    )?;
    let o = launch("acl-grant", PLAIN)?;
    let all = o.show();
    expect(vmm_host_uid(&o)? == vmm, || {
        format!("VMM ID not {vmm}\n{all}")
    })?;
    let choice = o.line("CHOICE ").unwrap_or("");
    expect(
        choice.starts_with("subordinate | ") && choice.contains(&format!("user:{vmm}:")),
        || format!("CHOICE {choice:?}\n{all}"),
    )?;
    booted_as(&o, vmm, vmm, "")?;
    set_device(
        0o666,
        Some(&acl(
            &[AclEntry {
                tag: Tag::User(vmm),
                perm: 0,
            }],
            6,
            6,
        )),
    )?;
    let o = launch("acl-deny", PLAIN)?;
    let all = o.show();
    let detect = o.line("DETECT ").unwrap_or("");
    expect(detect.contains("vmm_open Ok(Err(EACCES))"), || {
        format!("the real open was not refused\n{all}")
    })?;
    let refused = o
        .line("REFUSED SubordinateDenied ")
        .ok_or_else(|| format!("not refused\n{all}"))?;
    expect(refused.contains(&format!("user:{vmm}:")), || {
        format!("the refusal does not name the ACL entry: {refused}\n{all}")
    })?;
    set_device(0o660, None)
}
