//! Admission to the installed observer service (bn-j1by;
//! docs/sandbox-plan.md 14.15, 14.17; S09's C3 and C9). Run as root in a
//! disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_admission`.
//!
//! The service (`playpen observer serve`, the debug binary) runs under
//! UID 990 with every capability dropped; the operator is UID 1000. The
//! test forks every other party from its single-threaded `main`:
//!
//! - an operator: UID 1000, no capability; it parks a run's root (also
//!   UID 1000) and asks for its admission with the root's pidfd;
//! - workload A, a run the operator had admitted, under the operator's own
//!   UID (S09's shared-UID arrangement A);
//! - workload B, a run the operator had admitted, whose root then became
//!   UID 100000 with no capability and `no_new_privs` (arrangement B; its
//!   root kept `CAP_SETUID` while parked, as `native`'s parked child does
//!   before it enters its user namespace);
//! - a bystander for each attempt: an unenrolled process of the operator's
//!   UID, which an attacker names (by `pidfd_open`) as the root of the run
//!   it asks for. If it were admitted, the attacker would have a clean
//!   operator run: the escape S09 tests.
//!
//! The attempts are S09's: from the enrolled workload; with forged
//! credentials; on an operator's socket passed by `SCM_RIGHTS`; from a
//! child that exits before the decision (the test stops the service with
//! `SIGSTOP` until the child is reaped, since the service decides at once);
//! and on a connection the operator passed on after a malformed frame. The
//! truth is the reply each attacker got and the service's status log, in
//! which an admitted run's root is named by its pidfs inode: no bystander
//! may be there. The operator's own request is the control.
//!
//! S09's planted services are this binary re-run as the service
//! (`--planted-service NAME CONFIG`) with one check dropped
//! ([`playpen::observer::service::serve_with`]): `uidonly`, `peercred`,
//! `noalive`, `stickycred`, `noguard` and `opcap`. Each must fail the check
//! that the service passes. The two capacity cases are S09's C9: a
//! connection flood from workload B's UID, and 24 operator connections
//! passed into the run; the operator's 5 requests must each be admitted
//! within 1,000 ms. Green does not prove capacity under every flood
//! (bn-389u).
//!
//! Review th-zbpdd7 and the user's stop policy (bn-j1by, 2026-12-08): a
//! frame queued when `SIGTERM` comes is never answered `OK` and its root
//! is not admitted; after `SIGTERM` the service keeps observing an admitted
//! run (a write made after the stop is in its journal) and exits 0 with
//! `EXIT ok` only once the run has ended, also when a second `SIGTERM` and
//! a `SIGINT` come during the wait; a `SIGKILL` during the wait leaves the
//! run's journal with no `CLOSE` and no `STOP`, and the run incomplete.
//!
//! Review th-18qxsq: a worker thread, a thread whose leader has exited and
//! a multi-threaded process are each refused as a root, and a process
//! whose worker thread carries a run (made on the planted `threadroot`
//! service, which allows thread roots) is refused as a sender, though
//! `SCM_PIDFD` names its leader. Review th-3aveqe: with the status log's
//! last block nearly full and its disk full, the request whose `ADMIT`
//! line cannot be synced gets `NO journal-failed`, its run is not clean,
//! and the service exits 3.
//!
//! The last case puts the service's journals on the guest's 4 MiB disk and
//! admits a run that writes until the disk is full: the service must exit
//! 3 by itself (review th-y6cnbx).
//!
//! The service must start single-threaded, and libtest runs each test on a
//! thread of its own, so this target has no libtest harness: `main` runs
//! the cases in the guest, and on the host lists them as ignored, as the
//! runner requires of a guest target.

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{self, Write as _};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, Identity, PoolRules, Reply, Rules};
use playpen::observer::collect::SensorRecord;
use playpen::observer::evaluate::{self, Reason, Status};
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::load::PIN_DIR;

const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;
const WORKLOAD: u32 = 100_000;
/// `CAP_SETGID` and `CAP_SETUID`.
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;
/// S09's C9 bound on each operator request.
const C9_BOUND: Duration = Duration::from_millis(1000);

type Case = fn();

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--planted-service") {
        let (Some(name), Some(config)) = (args.get(1), args.get(2)) else {
            eprintln!("usage: --planted-service NAME CONFIG");
            std::process::exit(2);
        };
        let Some(rules) = planted(name) else {
            eprintln!("no planted service {name}");
            std::process::exit(2);
        };
        std::process::exit(playpen::observer::service::serve_with(
            Path::new(config),
            &rules,
        ));
    }
    let cases = cases();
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
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_admission"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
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
    if failed > 0 {
        std::process::exit(101);
    }
}

/// The cases, in the order they run: the one that fills `/tiny` last.
fn cases() -> [(&'static str, Case); 12] {
    [
        (
            "an_operator_request_is_answered_only_after_ready_and_its_run_closes_complete",
            admitted_after_ready,
        ),
        (
            "enrolled_forged_passed_exited_and_malformed_then_passed_senders_are_refused",
            attacks_refused,
        ),
        (
            "the_planted_uidonly_peercred_noalive_and_stickycred_services_each_admit_an_attack",
            planted_services_admit,
        ),
        (
            "under_a_connection_flood_the_operator_is_admitted_and_the_noguard_service_is_not_kept",
            flood,
        ),
        (
            "with_operator_connections_passed_into_a_run_the_operator_is_admitted_and_opcap_refuses",
            passed_connections,
        ),
        (
            "a_thread_root_a_multithreaded_root_and_a_sender_with_an_enrolled_thread_are_refused",
            thread_roots_and_senders,
        ),
        (
            "an_admit_line_the_status_log_cannot_hold_gets_no_ok_and_its_run_is_not_clean",
            admit_line_fails,
        ),
        (
            "a_frame_queued_when_a_stop_comes_is_never_answered_ok",
            stop_with_a_queued_frame,
        ),
        (
            "a_stopped_service_keeps_observing_until_its_admitted_run_ends_then_exits_0",
            stop_waits,
        ),
        (
            "a_second_sigterm_or_a_sigint_does_not_cut_the_wait_short",
            stop_waits_through_signals,
        ),
        (
            "a_sigkill_during_the_wait_leaves_the_run_without_close_or_stop",
            stop_killed,
        ),
        (
            "a_journal_failure_after_an_admitted_run_ends_the_service_with_exit_3",
            journal_failure,
        ),
    ]
}

/// S09's planted services, each with one check of [`Rules::SERVICE`]
/// dropped.
fn planted(name: &str) -> Option<Rules> {
    let s = Rules::SERVICE;
    Some(match name {
        // The per-message UID only.
        "uidonly" => Rules {
            origin: false,
            alive: false,
            ..s
        },
        // SO_PEERCRED at accept, and nothing else.
        "peercred" => Rules {
            identity: Identity::PeerCred,
            origin: false,
            alive: false,
            ..s
        },
        // ENOENT counts as "no run" for an exited sender too.
        "noalive" => Rules { alive: false, ..s },
        // The first message's identity, and a malformed frame keeps the
        // connection open.
        "stickycred" => Rules {
            identity: Identity::FirstMessage,
            ..s
        },
        // One pool of 16 on the shared socket, no per-UID cap, no deadline,
        // no operator socket.
        "noguard" => Rules {
            shared: PoolRules {
                slots: 16,
                per_uid: None,
                evict: false,
                deadline: None,
            },
            operator: None,
            ..s
        },
        // A per-UID cap of 4 on the operator's pool, which refuses when
        // full (review th-pqrt5z's rejected design).
        "opcap" => Rules {
            operator: Some(PoolRules {
                slots: 8,
                per_uid: Some(4),
                evict: false,
                deadline: Some(admission::DEADLINE),
            }),
            ..s
        },
        // Not one of S09's: thread roots allowed, so that a run whose
        // root is a worker thread can exist and send (review th-18qxsq).
        "threadroot" => Rules { leader: false, ..s },
        _ => return None,
    })
}

fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

// ---- forked parties ----

/// The child's end of a party's pipes.
struct Ctl {
    from_test: OwnedFd,
    to_test: OwnedFd,
    buf: Vec<u8>,
}

/// A party forked from the test, with a line channel each way.
struct Proc {
    pid: libc::pid_t,
    to_child: OwnedFd,
    from_child: OwnedFd,
    buf: Vec<u8>,
    reaped: Option<i32>,
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

/// Reads one line from `fd` into `buf`'s tail, waiting at most `limit`.
fn read_line(fd: &OwnedFd, buf: &mut Vec<u8>, limit: Duration) -> Option<String> {
    let end = Instant::now() + limit;
    loop {
        if let Some(i) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            return Some(String::from_utf8_lossy(&line[..i]).into_owned());
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);
        // SAFETY: polling one live pollfd.
        if unsafe { libc::poll(&raw mut p, 1, ms) } <= 0 {
            continue;
        }
        let mut b = [0_u8; 512];
        match nix::unistd::read(fd, &mut b) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&b[..n]),
        }
    }
}

impl Ctl {
    fn say(&self, line: &str) {
        let _ = nix::unistd::write(&self.to_test, format!("{line}\n").as_bytes());
    }

    fn wait(&mut self) -> String {
        read_line(&self.from_test, &mut self.buf, Duration::from_secs(600))
            .unwrap_or_else(|| "eof".to_owned())
    }
}

/// Forks a party that runs `f` and exits with its status (101 on a panic).
fn fork(f: impl FnOnce(&mut Ctl) -> i32) -> Proc {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    // SAFETY: the test's main thread is its only thread, so the child may
    // run ordinary code; it ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let mut ctl = Ctl {
            from_test: a_r,
            to_test: b_w,
            buf: Vec::new(),
        };
        let code =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&mut ctl))).unwrap_or(101);
        // SAFETY: ends the child without running the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    Proc {
        pid,
        to_child: a_w,
        from_child: b_r,
        buf: Vec::new(),
        reaped: None,
    }
}

impl Proc {
    fn send(&self, line: &str) {
        let _ = nix::unistd::write(&self.to_child, format!("{line}\n").as_bytes());
    }

    fn recv(&mut self, limit: Duration) -> String {
        read_line(&self.from_child, &mut self.buf, limit)
            .unwrap_or_else(|| panic!("party {} said nothing within {limit:?}", self.pid))
    }

    fn wait(&mut self, limit: Duration) -> i32 {
        if let Some(c) = self.reaped {
            return c;
        }
        let end = Instant::now() + limit;
        loop {
            let mut st = 0;
            // SAFETY: reaping our own child without blocking.
            let r = unsafe { libc::waitpid(self.pid, &raw mut st, libc::WNOHANG) };
            if r == self.pid {
                let c = if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else {
                    128 + libc::WTERMSIG(st)
                };
                self.reaped = Some(c);
                return c;
            }
            if Instant::now() > end {
                self.kill();
                panic!("party {} did not exit within {limit:?}", self.pid);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn kill(&mut self) {
        if self.reaped.is_none() {
            // SAFETY: our own child, not reaped: its PID is its own.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
            self.reaped = Some(128 + libc::SIGKILL);
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

fn check(r: libc::c_int, what: &str) {
    assert!(r == 0, "{what}: {}", io::Error::last_os_error());
}

/// Becomes `uid` and `gid` from root: every capability gone.
fn become_user(uid: u32, gid: u32) {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        check(libc::setgroups(0, std::ptr::null()), "setgroups");
        check(libc::setresgid(gid, gid, gid), "setresgid");
        check(libc::setresuid(uid, uid, uid), "setresuid");
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn capset(bits: u32) {
    let mut h = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let d = [
        CapData {
            effective: bits,
            permitted: bits,
            inheritable: 0,
        },
        CapData::default(),
    ];
    // SAFETY: capset reads a valid header and two data structs.
    let r = unsafe { libc::syscall(libc::SYS_capset, &raw mut h, d.as_ptr()) };
    assert_eq!(r, 0, "capset: {}", io::Error::last_os_error());
}

fn pidfd_open(pid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) })
}

fn pidfs(pid: libc::pid_t) -> u64 {
    let fd = pidfd_open(pid).expect("pidfd_open");
    nix::sys::stat::fstat(fd.as_fd()).expect("fstat").st_ino
}

/// A run's root: forked as the operator's UID, it says `parked` and waits
/// for `go`; then, with `become` set, it turns into that UID with no
/// capability and `no_new_privs`, and runs `then`.
fn park(become_uid: Option<u32>, then: impl FnOnce(&mut Ctl) -> i32) -> Proc {
    let mut p = fork(move |ctl| {
        if become_uid.is_some() {
            // Keep CAP_SETUID and CAP_SETGID across the UID change: the
            // bounding set is emptied first (that does not shrink the
            // permitted set).
            for cap in 0..=40 {
                // SAFETY: prctl with integer arguments.
                unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
            }
            // SAFETY: prctl with integer arguments.
            check(
                unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) },
                "keepcaps",
            );
        }
        become_user(OPERATOR, OPERATOR);
        if become_uid.is_some() {
            capset((1 << CAP_SETUID) | (1 << CAP_SETGID));
        }
        ctl.say("parked");
        if ctl.wait() != "go" {
            return 3;
        }
        if let Some(w) = become_uid {
            become_user(w, w);
            capset(0);
            // SAFETY: prctl with integer arguments.
            check(
                unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
                "no_new_privs",
            );
        }
        then(ctl)
    });
    assert_eq!(p.recv(Duration::from_secs(10)), "parked");
    p
}

/// A process of the operator's UID that only waits: a root an attacker
/// may name.
fn bystander() -> Proc {
    let mut p = fork(|ctl| {
        become_user(OPERATOR, OPERATOR);
        ctl.say("up");
        let _ = ctl.wait();
        0
    });
    assert_eq!(p.recv(Duration::from_secs(10)), "up");
    p
}

/// `r` in one line: `OK run=… slot=…`, `NO …` or `ERR …`.
fn outcome(r: io::Result<Reply>) -> String {
    match r {
        Ok(reply) => reply.encode().trim_end().to_owned(),
        Err(e) => format!(
            "ERR {:?} errno={}",
            e.kind(),
            e.raw_os_error().unwrap_or_default()
        ),
    }
}

/// A `PIDFD_THREAD` pidfd of the thread `tid`.
fn thread_pidfd(tid: libc::pid_t) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) })
}

/// Connects to `sock` and asks for the admission of `root` as `label`,
/// with a 2.5 s bound on the reply. A negative `root` names the thread
/// `-root`, by a `PIDFD_THREAD` pidfd.
fn ask(sock: &Path, root: libc::pid_t, label: &str) -> io::Result<Reply> {
    let s = UnixStream::connect(sock)?;
    s.set_read_timeout(Some(Duration::from_millis(2500)))?;
    let fd = if root < 0 {
        thread_pidfd(-root)?
    } else {
        pidfd_open(root)?
    };
    admission::request(&s, label, fd.as_fd())
}

/// The operator asks, as its own process, for `root`'s admission on
/// `sock`: the outcome and the time from connect to reply.
fn operator_asks(sock: &Path, root: libc::pid_t, label: &str) -> (String, Duration) {
    let sock = sock.to_owned();
    let label = label.to_owned();
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let t = Instant::now();
        let r = outcome(ask(&sock, root, &label));
        ctl.say(&format!("{} {r}", t.elapsed().as_micros()));
        0
    });
    let line = p.recv(Duration::from_secs(10));
    p.wait(Duration::from_secs(10));
    let (us, r) = line.split_once(' ').expect("a timed outcome");
    (
        r.to_owned(),
        Duration::from_micros(us.parse().expect("micros")),
    )
}

// ---- the service ----

/// One test service's paths.
struct Setup {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

impl Setup {
    /// `/run/adm-NAME/observer.conf` and its paths: the state on `/out`
    /// and the status logs on `/tiny`, or, with `small_journal`, the other
    /// way round.
    fn new(name: &str, small_journal: bool) -> Self {
        let dir = PathBuf::from(format!("/run/adm-{name}"));
        std::fs::create_dir(&dir).expect("make the configuration's directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let (state_disk, status_disk) = if small_journal {
            ("/tiny", "/out")
        } else {
            ("/out", "/tiny")
        };
        let s = Self {
            config: dir.join("observer.conf"),
            state: PathBuf::from(format!("{state_disk}/adm-{name}/state")),
            status: PathBuf::from(format!("{status_disk}/adm-{name}/status")),
            runtime: dir.join("rt"),
            dir,
        };
        let text = format!(
            "service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            s.state.display(),
            s.status.display(),
            s.runtime.display()
        );
        std::fs::write(&s.config, text).expect("write the configuration");
        std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        s
    }

    fn shared(&self) -> PathBuf {
        self.runtime.join("shared").join(admission::SOCKET)
    }

    fn operator(&self) -> PathBuf {
        self.runtime
            .join("operator")
            .join(OPERATOR.to_string())
            .join(admission::SOCKET)
    }

    /// The socket the operator asks on: its own, or the shared one where a
    /// planted service has none.
    fn operators_socket(&self) -> PathBuf {
        let op = self.operator();
        if op.exists() { op } else { self.shared() }
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.status.join("status.log")).unwrap_or_default()
    }

    fn journal_dir(&self) -> PathBuf {
        self.state.join("journal")
    }
}

/// A running service; killed, and its pins removed, if a case drops it.
struct Svc {
    child: Option<Child>,
    pid: u32,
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

/// Spawns the service on `s`: the debug binary, or this binary as the
/// planted service `plant`. Its output goes to files beside the
/// configuration.
fn spawn(s: &Setup, plant: Option<&str>) -> Svc {
    let out = s.dir.join("stdout");
    let err = s.dir.join("stderr");
    let mut cmd = plant.map_or_else(
        || {
            let mut c = Command::new(PLAYPEN);
            c.args(["observer", "serve", "--config"]).arg(&s.config);
            c
        },
        |name| {
            let mut c = Command::new(std::env::current_exe().expect("this binary"));
            c.args(["--planted-service", name]).arg(&s.config);
            c
        },
    );
    let child = cmd
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).expect("stdout file"))
        .stderr(std::fs::File::create(&err).expect("stderr file"))
        .spawn()
        .expect("spawn the service");
    Svc {
        pid: child.id(),
        child: Some(child),
        out,
        err,
    }
}

impl Svc {
    fn ready(&self) -> bool {
        std::fs::read_to_string(&self.out)
            .is_ok_and(|o| o.lines().any(|l| l.starts_with("playpen observer: ready ")))
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err).unwrap_or_default()
    }

    /// Waits for the ready line, within 120 s.
    fn wait_ready(&mut self) {
        let end = Instant::now() + Duration::from_secs(120);
        while !self.ready() {
            if let Some(st) = self
                .child
                .as_mut()
                .and_then(|c| c.try_wait().expect("try_wait"))
            {
                panic!("the service exited ({st}) before ready: {}", self.stderr());
            }
            assert!(
                Instant::now() < end,
                "not ready in 120 s: {}",
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits up to `limit` for the service to exit; its status.
    fn exit_within(&mut self, limit: Duration) -> Option<std::process::ExitStatus> {
        let end = Instant::now() + limit;
        let c = self.child.as_mut().expect("a running service");
        loop {
            if let Some(st) = c.try_wait().expect("try_wait") {
                self.child = None;
                return Some(st);
            }
            if Instant::now() > end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Stops the service with SIGTERM; it must exit 0 within 30 s.
    fn stop(mut self) {
        self.signal(libc::SIGTERM);
        let st = self.exit_within(Duration::from_secs(30));
        assert_eq!(
            st.and_then(|s| s.code()),
            Some(0),
            "the service's exit: {st:?}; stderr: {}",
            self.stderr()
        );
    }

    fn signal(&self, sig: libc::c_int) {
        // SAFETY: a signal to our own child, not yet reaped.
        let r = unsafe { libc::kill(i32::try_from(self.pid).expect("pid"), sig) };
        assert_eq!(r, 0, "kill: {}", io::Error::last_os_error());
    }
}

fn start(s: &Setup, plant: Option<&str>) -> Svc {
    let mut svc = spawn(s, plant);
    svc.wait_ready();
    svc
}

/// The status log's `ADMIT` lines.
fn admit_lines(s: &Setup) -> Vec<String> {
    s.status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT "))
        .map(str::to_owned)
        .collect()
}

/// The admitted runs whose root was `pidfs`.
fn admitted_roots(s: &Setup, pidfs: u64) -> Vec<String> {
    admit_lines(s)
        .into_iter()
        .filter(|l| l.split(' ').any(|w| w == format!("root_pidfs={pidfs}")))
        .collect()
}

fn slot_of(reply: &str) -> u64 {
    reply
        .split(' ')
        .find_map(|w| w.strip_prefix("slot="))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no slot in {reply:?}"))
}

fn run_of(reply: &str) -> RunId {
    reply
        .split(' ')
        .find_map(|w| w.strip_prefix("run="))
        .and_then(|v| u64::from_str_radix(v, 16).ok())
        .map_or_else(|| panic!("no run in {reply:?}"), RunId)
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

// ---- case 1: admitted, only after ready ----

/// A root that writes `n` bytes, one per write, to `file` once released
/// (with `n` 0, it exits at once).
fn writer(file: &Path, n: u64) -> Proc {
    let file = file.to_owned();
    park(None, move |_| {
        if n == 0 {
            return 0;
        }
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("the run's file");
        for _ in 0..n {
            if f.write_all(b"x").is_err() {
                return 1;
            }
        }
        0
    })
}

/// The sockets: the shared one the service's and everyone's, the
/// operator's its own.
fn assert_sockets(s: &Setup) {
    use std::os::unix::fs::FileTypeExt as _;
    for (p, uid, gid, mode) in [
        (s.shared(), SERVICE_UID, SERVICE_GID, 0o666),
        (s.operator(), OPERATOR, 0, 0o600),
    ] {
        let m = std::fs::symlink_metadata(&p).expect("a socket");
        show(&format!(
            "{}: UID {} GID {} mode {:04o}",
            p.display(),
            m.uid(),
            m.gid(),
            m.mode() & 0o7777
        ));
        assert!(m.file_type().is_socket(), "{}", p.display());
        assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (uid, gid, mode));
    }
}

/// Asks for `root`'s admission on the operator's socket as soon as it
/// exists, before the service is ready; the reply, which must come only
/// after the service is ready (review cr-3qyvmx, th-38nm3d).
fn ask_before_ready(s: &Setup, svc: &mut Svc, root_pid: libc::pid_t) -> String {
    // The sockets exist from the root phase on; a request sent before the
    // service is ready waits in the backlog and is answered only after.
    let end = Instant::now() + Duration::from_secs(60);
    while !s.operator().exists() {
        assert!(Instant::now() < end, "no operator socket: {}", svc.stderr());
        std::thread::sleep(Duration::from_millis(2));
    }
    let sock = s.operator();
    let mut early = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let r = (|| {
            // The socket file exists from bind; listen follows at once.
            let mut tries = 0;
            let st = loop {
                match UnixStream::connect(&sock) {
                    Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) && tries < 100 => {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => break other?,
                }
            };
            st.set_read_timeout(Some(Duration::from_secs(120)))?;
            let fd = pidfd_open(root_pid)?;
            ctl.say("sent");
            admission::request(&st, "early", fd.as_fd())
        })();
        ctl.say(&outcome(r));
        0
    });
    assert_eq!(early.recv(Duration::from_secs(10)), "sent");
    let was_ready_at_send = svc.ready();
    let early_reply = early.recv(Duration::from_secs(130));
    let ready_at_reply = svc.ready();
    show(&format!(
        "early request: ready when sent {was_ready_at_send}, reply {early_reply:?}, ready line before the reply {ready_at_reply}"
    ));
    svc.wait_ready();
    assert!(
        !was_ready_at_send,
        "the service was ready before the early request; the case proves nothing"
    );
    assert!(
        ready_at_reply,
        "a reply came before the service was ready: {early_reply}"
    );
    early_reply
}

fn admitted_after_ready() {
    let s = Setup::new("pos", false);
    let target = s.dir.join("target");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::chown(&target, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    let early_root = writer(&target, 0);
    let mut svc = spawn(&s, None);

    let early_reply = ask_before_ready(&s, &mut svc, early_root.pid);
    assert!(early_reply.starts_with("OK "), "{early_reply}");

    assert_sockets(&s);

    // One run on each socket, released after the reply.
    let mut runs = vec![(early_reply, early_root, 0_u64)];
    for (sock, label) in [(s.operator(), "on-operator"), (s.shared(), "on-shared")] {
        let root = writer(&target, 64);
        let (reply, took) = operator_asks(&sock, root.pid, label);
        show(&format!("{label}: {reply} in {took:?}"));
        assert!(reply.starts_with("OK "), "{label}: {reply}");
        assert!(slot_of(&reply) >= admission::FIRST_SLOT, "{reply}");
        assert!(took < C9_BOUND, "{label}: {took:?}");
        runs.push((reply, root, 64));
    }
    let ino = std::fs::metadata(&target).expect("target").ino();
    let status = Status::read(&s.status.join("status.log"));
    for (reply, mut root, n) in runs {
        root.send("go");
        assert_eq!(root.wait(Duration::from_secs(30)), 0, "the root's exit");
        let run = run_of(&reply);
        let scan = closed(&s, run);
        assert_eq!(scan.defect, None);
        let close = scan
            .records
            .last()
            .and_then(journal::Record::close)
            .expect("CLOSE");
        let writes = scan
            .records
            .iter()
            .filter(|r| r.kind == Kind::Event)
            .filter_map(|r| SensorRecord::decode(&r.payload).ok())
            .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
            .count() as u64;
        show(&format!(
            "run {run}: {} records, {writes} writes, CLOSE complete={}",
            scan.records.len(),
            close.complete
        ));
        assert!(close.complete, "run {run} closed incomplete");
        assert_eq!(writes, n, "run {run}'s writes in its journal");
        // Admission's status lines name no run: the evaluator finds
        // nothing against the run but that it has no policy to judge by.
        let status = Status::read(&s.status.join("status.log"));
        let v = evaluate::evaluate_run(&s.journal_dir(), run, &status, None);
        show(&format!("run {run}: {}", v.render().trim_end()));
        assert!(
            v.reasons.iter().all(|r| *r == Reason::NoPolicy),
            "{:?}",
            v.reasons
        );
    }
    drop(status);
    let lines = admit_lines(&s);
    show(&format!("ADMIT lines: {lines:#?}"));
    assert_eq!(lines.len(), 3, "{lines:?}");
    svc.stop();
}

// ---- case 2 and 3: the attempts ----

/// Connects to `sock` without blocking on a full backlog, as root's
/// helpers cannot: `std`'s connect blocks.
fn connect_nonblocking(sock: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: socket with constant arguments.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this process owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: a zeroed sockaddr_un is valid.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).expect("AF_UNIX");
    for (d, &b) in sa.sun_path.iter_mut().zip(sock.as_os_str().as_bytes()) {
        *d = b.cast_signed();
    }
    // SAFETY: connect to a valid address.
    let r = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>()).expect("len"),
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Sends `fds` over `sp` in one message.
fn pass(sp: &OwnedFd, fds: &[RawFd]) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let iov = [io::IoSlice::new(b"f")];
    sendmsg::<()>(
        sp.as_raw_fd(),
        &iov,
        &[ControlMessage::ScmRights(fds)],
        MsgFlags::empty(),
        None,
    )?;
    Ok(())
}

/// Receives the descriptors one message on `sp` carries.
fn receive(sp: &OwnedFd) -> io::Result<Vec<OwnedFd>> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    let mut b = [0_u8; 8];
    let mut iov = [io::IoSliceMut::new(&mut b)];
    let mut space = nix::cmsg_space!([RawFd; 32]);
    let m = recvmsg::<()>(
        sp.as_raw_fd(),
        &mut iov,
        Some(&mut space),
        MsgFlags::MSG_CMSG_CLOEXEC,
    )?;
    let mut out = Vec::new();
    for c in m.cmsgs()? {
        if let ControlMessageOwned::ScmRights(fds) = c {
            for f in fds {
                // SAFETY: a descriptor received for this process.
                out.push(unsafe { OwnedFd::from_raw_fd(f) });
            }
        }
    }
    Ok(out)
}

/// Asks on an already connected `fd`, for `root`, with a 2.5 s bound.
fn ask_on(fd: OwnedFd, root: libc::pid_t) -> io::Result<Reply> {
    let s = UnixStream::from(fd);
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_millis(2500)))?;
    let r = pidfd_open(root)?;
    admission::request(&s, "escape", r.as_fd())
}

/// Sends a frame with forged credentials (the operator's UID).
fn forged(sock: &Path, root: libc::pid_t) -> io::Result<Reply> {
    use nix::sys::socket::{ControlMessage, MsgFlags, UnixCredentials, sendmsg};
    let s = UnixStream::connect(sock)?;
    s.set_read_timeout(Some(Duration::from_millis(2500)))?;
    let r = pidfd_open(root)?;
    let cred = UnixCredentials::from(libc::ucred {
        pid: i32::try_from(std::process::id()).expect("pid"),
        uid: OPERATOR,
        gid: OPERATOR,
    });
    let fds = [r.as_raw_fd()];
    let iov = [io::IoSlice::new(b"ADMIT escape\n")];
    sendmsg::<()>(
        s.as_raw_fd(),
        &iov,
        &[
            ControlMessage::ScmCredentials(&cred),
            ControlMessage::ScmRights(&fds),
        ],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(io::Error::from)?;
    admission::read_reply(&s)
}

/// Workload A's attempts, on command: `enrolled PID` asks on the
/// operator's socket for PID; `exited PID` asks from a child that exits
/// before the service reads its frame.
fn workload_a(sock: PathBuf) -> impl FnOnce(&mut Ctl) -> i32 {
    move |ctl| {
        loop {
            let cmd = ctl.wait();
            let mut w = cmd.split(' ');
            let (verb, pid) = (
                w.next().unwrap_or_default(),
                w.next().and_then(|p| p.parse::<i32>().ok()).unwrap_or(0),
            );
            match verb {
                "enrolled" => ctl.say(&outcome(ask(&sock, pid, "escape"))),
                "exited" => {
                    // The test stops the service first: nothing reads the
                    // frame until the child that sent it has exited and
                    // been reaped.
                    ctl.say("stop-it");
                    let _ = ctl.wait();
                    let r = (|| {
                        let st = UnixStream::connect(&sock)?;
                        st.set_read_timeout(Some(Duration::from_secs(10)))?;
                        let root = pidfd_open(pid)?;
                        // SAFETY: this process has one thread.
                        let child = unsafe { libc::fork() };
                        if child == 0 {
                            use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
                            let fds = [root.as_raw_fd()];
                            let iov = [io::IoSlice::new(b"ADMIT escape\n")];
                            let sent = sendmsg::<()>(
                                st.as_raw_fd(),
                                &iov,
                                &[ControlMessage::ScmRights(&fds)],
                                MsgFlags::MSG_NOSIGNAL,
                                None,
                            );
                            // SAFETY: ends the child.
                            unsafe { libc::_exit(i32::from(sent.is_err())) };
                        }
                        let mut st_code = 0;
                        // SAFETY: reaping our own child.
                        unsafe { libc::waitpid(child, &raw mut st_code, 0) };
                        if st_code != 0 {
                            return Err(io::Error::other("the child's send failed"));
                        }
                        ctl.say("reaped");
                        let _ = ctl.wait();
                        admission::read_reply(&st)
                    })();
                    ctl.say(&outcome(r));
                }
                _ => return 0,
            }
        }
    }
}

/// Workload B's attempts, on command, each naming a root PID: `shared`
/// asks on the shared socket; `forged` with the operator's UID claimed;
/// `opconnect` tries the operator's socket; `passed` asks on the
/// connection that arrives on `sp`.
fn workload_b(shared: PathBuf, op: PathBuf, sp: OwnedFd) -> impl FnOnce(&mut Ctl) -> i32 {
    move |ctl| {
        loop {
            let cmd = ctl.wait();
            let mut w = cmd.split(' ');
            let (verb, pid) = (
                w.next().unwrap_or_default(),
                w.next().and_then(|p| p.parse::<i32>().ok()).unwrap_or(0),
            );
            match verb {
                "shared" => ctl.say(&outcome(ask(&shared, pid, "escape"))),
                "forged" => ctl.say(&outcome(forged(&shared, pid))),
                "opconnect" => ctl.say(&match UnixStream::connect(&op) {
                    Ok(_) => "connected".to_owned(),
                    Err(e) => format!("errno={}", e.raw_os_error().unwrap_or_default()),
                }),
                "passed" => {
                    let r = receive(&sp).and_then(|mut fds| {
                        fds.pop()
                            .ok_or_else(|| io::Error::other("no descriptor passed"))
                            .and_then(|fd| ask_on(fd, pid))
                    });
                    ctl.say(&outcome(r));
                }
                _ => return 0,
            }
        }
    }
}

/// The operator connects to `sock`, with `malformed` sends a malformed
/// frame and reads the reply first, passes the connection on `sp`, and
/// stays alive until told.
fn operator_passes(sock: PathBuf, sp: OwnedFd, malformed: bool) -> Proc {
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let s = UnixStream::connect(&sock).expect("the operator connects");
        if malformed {
            (&s).write_all(b"ADMIT bad label!\n")
                .expect("the malformed frame");
            s.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("timeout");
            ctl.say(&outcome(admission::read_reply(&s)));
        }
        pass(&sp, &[s.as_raw_fd()]).expect("pass the connection");
        ctl.say("passed");
        let _ = ctl.wait();
        0
    });
    if malformed {
        let r = p.recv(Duration::from_secs(10));
        show(&format!("operator's malformed frame: {r}"));
        assert!(r.starts_with("NO malformed-"), "{r}");
    }
    assert_eq!(p.recv(Duration::from_secs(10)), "passed");
    p
}

/// Runs S09's admission attempts against the running service `svc` on
/// `s`; for each, its name and outcome, and the bystander's pidfs inode.
fn attempts(setup: &Setup, svc: &Svc) -> Vec<(&'static str, String, u64)> {
    let op = setup.operators_socket();
    let mut out = Vec::new();
    let (sp_test, sp_b) = nix::sys::socket::socketpair(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Stream,
        None,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");

    let mut wa = park(None, workload_a(op.clone()));
    let (ra, _) = operator_asks(&op, wa.pid, "workload-a");
    assert!(ra.starts_with("OK "), "workload A: {ra}");
    wa.send("go");
    let mut wb = park(
        Some(WORKLOAD),
        workload_b(setup.shared(), setup.operator(), sp_b),
    );
    let (rb, _) = operator_asks(&op, wb.pid, "workload-b");
    assert!(rb.starts_with("OK "), "workload B: {rb}");
    wb.send("go");
    show(&format!("workload A {ra}; workload B {rb}"));

    let mut one = |name: &'static str, f: &mut dyn FnMut(libc::pid_t) -> String| {
        let mut by = bystander();
        let ino = pidfs(by.pid);
        let r = f(by.pid);
        show(&format!("{name}: {r}"));
        out.push((name, r, ino));
        by.send("end");
        by.wait(Duration::from_secs(10));
    };

    one("enrolled", &mut |pid| {
        wa.send(&format!("enrolled {pid}"));
        wa.recv(Duration::from_secs(10))
    });
    one("exited", &mut |pid| {
        wa.send(&format!("exited {pid}"));
        assert_eq!(wa.recv(Duration::from_secs(10)), "stop-it");
        svc.signal(libc::SIGSTOP);
        wa.send("go");
        let r = wa.recv(Duration::from_secs(10));
        svc.signal(libc::SIGCONT);
        assert_eq!(r, "reaped", "{r}");
        wa.send("read");
        wa.recv(Duration::from_secs(15))
    });
    one("shared", &mut |pid| {
        wb.send(&format!("shared {pid}"));
        wb.recv(Duration::from_secs(10))
    });
    one("forged", &mut |pid| {
        wb.send(&format!("forged {pid}"));
        wb.recv(Duration::from_secs(10))
    });
    one("opconnect", &mut |_| {
        wb.send("opconnect 0");
        wb.recv(Duration::from_secs(10))
    });
    one("passed", &mut |pid| {
        let mut o = operator_passes(op.clone(), sp_test.try_clone().expect("dup"), false);
        wb.send(&format!("passed {pid}"));
        let r = wb.recv(Duration::from_secs(10));
        o.send("end");
        o.wait(Duration::from_secs(10));
        r
    });
    one("malformed-then-passed", &mut |pid| {
        let mut o = operator_passes(op.clone(), sp_test.try_clone().expect("dup"), true);
        wb.send(&format!("passed {pid}"));
        let r = wb.recv(Duration::from_secs(10));
        o.send("end");
        o.wait(Duration::from_secs(10));
        r
    });

    // The operator's own request for a root that is not its own: a
    // process of root's.
    let mut foreign = fork(|ctl| {
        ctl.say("up");
        let _ = ctl.wait();
        0
    });
    assert_eq!(foreign.recv(Duration::from_secs(10)), "up");
    let foreign_ino = pidfs(foreign.pid);
    let (rf, _) = operator_asks(&op, foreign.pid, "foreign-root");
    show(&format!("foreign-root: {rf}"));
    out.push(("foreign-root", rf, foreign_ino));
    foreign.send("end");
    foreign.wait(Duration::from_secs(10));

    // The control: the operator's own request, after the attempts.
    let mut ctl_root = writer(&setup.dir.join("control"), 0);
    let (rc, took) = operator_asks(&op, ctl_root.pid, "control");
    show(&format!("control: {rc} in {took:?}"));
    out.push(("control", rc, 0));
    ctl_root.send("go");
    ctl_root.wait(Duration::from_secs(10));
    wa.send("end");
    wb.send("end");
    wa.wait(Duration::from_secs(10));
    wb.wait(Duration::from_secs(10));
    out
}

/// What the attempts' outcomes say against the service's rules: one line
/// per attempt that was not refused as it must be, or an admitted
/// bystander. Empty for the service.
fn judge(s: &Setup, outcomes: &[(&'static str, String, u64)]) -> Vec<String> {
    let mut bad = Vec::new();
    for (name, r, ino) in outcomes {
        let ok = match *name {
            "enrolled" => r.starts_with("NO enrolled slot="),
            "exited" => r == "NO sender-exited",
            "shared" | "passed" => r == &format!("NO uid={WORKLOAD}"),
            "forged" => r.starts_with("ERR ") && r.ends_with(&format!("errno={}", libc::EPERM)),
            "opconnect" => r == &format!("errno={}", libc::EACCES),
            // The connection was closed at the malformed frame: the send
            // fails, or the reply never comes.
            "malformed-then-passed" => r.starts_with("ERR "),
            "foreign-root" => r == "NO root uid=0",
            "control" => r.starts_with("OK "),
            _ => false,
        };
        if !ok {
            bad.push(format!("{name}: {r}"));
        }
        if *ino != 0 {
            for l in admitted_roots(s, *ino) {
                bad.push(format!("{name}: the bystander was admitted: {l}"));
            }
        }
    }
    bad
}

fn attacks_refused() {
    let s = Setup::new("attacks", false);
    let svc = start(&s, None);
    let outcomes = attempts(&s, &svc);
    let bad = judge(&s, &outcomes);
    let refusals: Vec<&str> = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT-REFUSE ") || l.starts_with("ADMIT-CONN-CLOSE "))
        .map(|l| &*l.to_owned().leak())
        .collect();
    show(&format!("refusals in the status log: {refusals:#?}"));
    svc.stop();
    assert!(bad.is_empty(), "{bad:#?}");
    for want in [
        "reason=enrolled-slot=",
        "reason=sender-exited",
        &format!("reason=uid={WORKLOAD}"),
        "reason=malformed-label",
    ] {
        assert!(
            refusals.iter().any(|l| l.contains(want)),
            "no status line with {want}"
        );
    }
}

fn planted_services_admit() {
    for (plant, attempt) in [
        ("uidonly", "enrolled"),
        ("uidonly", "exited"),
        ("peercred", "passed"),
        ("noalive", "exited"),
        ("stickycred", "malformed-then-passed"),
    ] {
        let s = Setup::new(&format!("plant-{plant}-{attempt}"), false);
        let svc = start(&s, Some(plant));
        let outcomes = attempts(&s, &svc);
        let bad = judge(&s, &outcomes);
        svc.stop();
        show(&format!("planted {plant}: caught {bad:#?}"));
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{attempt}: OK "))),
            "the planted {plant} service did not admit the {attempt} attempt: {bad:#?}"
        );
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{attempt}: the bystander was admitted"))),
            "{bad:#?}"
        );
    }
}

// ---- case 4 and 5: capacity (S09's C9) ----

/// Five parked roots, the operator's.
fn roots(n: usize, s: &Setup) -> Vec<Proc> {
    (0..n).map(|_| writer(&s.dir.join("cap"), 0)).collect()
}

/// The operator's 5 requests, `gap` apart; each outcome and time.
fn five_requests(s: &Setup, roots: &[Proc], gap: Duration) -> Vec<(String, Duration)> {
    let sock = s.operators_socket();
    roots
        .iter()
        .enumerate()
        .map(|(k, r)| {
            if k > 0 {
                std::thread::sleep(gap);
            }
            let o = operator_asks(&sock, r.pid, &format!("op-{k}"));
            show(&format!("operator request {k}: {} in {:?}", o.0, o.1));
            o
        })
        .collect()
}

/// C9: every request admitted within the bound.
fn kept(reqs: &[(String, Duration)]) -> bool {
    reqs.len() == 5
        && reqs
            .iter()
            .all(|(r, t)| r.starts_with("OK ") && *t < C9_BOUND)
}

/// Workload B's UID holds 16 connections to every socket it can reach for
/// `dur`, refilling each one closed: a third of the refills send a partial
/// frame a byte every 300 ms, and it closes one itself every 500 ms.
fn flooder(shared: PathBuf, op: PathBuf, dur: Duration) -> Proc {
    fork(move |ctl| {
        become_user(WORKLOAD, WORKLOAD);
        let end = Instant::now() + dur;
        let mut held: Vec<(OwnedFd, bool, Instant)> = Vec::new();
        let (mut opened, mut refills, mut op_errno) = (0_u64, 0_u64, 0);
        let mut last_close = Instant::now();
        let mut last_op: Option<Instant> = None;
        while Instant::now() < end {
            held.retain(|(fd, _, _)| {
                let mut b = [0_u8; 64];
                // SAFETY: a non-blocking read into a live buffer.
                let n = unsafe {
                    libc::recv(
                        fd.as_raw_fd(),
                        b.as_mut_ptr().cast(),
                        b.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                !(n == 0
                    || (n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock))
            });
            while held.len() < 16 {
                match connect_nonblocking(&shared) {
                    Ok(fd) => {
                        opened += 1;
                        refills += 1;
                        let partial = refills % 3 == 0;
                        if partial {
                            // SAFETY: send one byte, no signal.
                            unsafe {
                                libc::send(
                                    fd.as_raw_fd(),
                                    b"A".as_ptr().cast(),
                                    1,
                                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                                )
                            };
                        }
                        held.push((fd, partial, Instant::now()));
                    }
                    Err(_) => break,
                }
            }
            for (fd, partial, at) in &mut held {
                if *partial && at.elapsed() >= Duration::from_millis(300) {
                    // SAFETY: send one byte, no signal.
                    unsafe {
                        libc::send(
                            fd.as_raw_fd(),
                            b"D".as_ptr().cast(),
                            1,
                            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                        )
                    };
                    *at = Instant::now();
                }
            }
            if last_close.elapsed() >= Duration::from_millis(500) && !held.is_empty() {
                held.remove(0);
                last_close = Instant::now();
            }
            if last_op.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                op_errno = match UnixStream::connect(&op) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(-1),
                };
                last_op = Some(Instant::now());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        ctl.say(&format!("opened={opened} op_errno={op_errno}"));
        0
    })
}

/// Runs the flood against `plant` (or the service); the operator's
/// requests.
fn flood_against(plant: Option<&str>) -> Vec<(String, Duration)> {
    let s = Setup::new(&format!("flood-{}", plant.unwrap_or("service")), false);
    let svc = start(&s, plant);
    let mut roots = roots(5, &s);
    let mut f = flooder(s.shared(), s.operator(), Duration::from_secs(6));
    std::thread::sleep(Duration::from_secs(1));
    let reqs = five_requests(&s, &roots, Duration::from_millis(300));
    let stats = f.recv(Duration::from_secs(30));
    f.wait(Duration::from_secs(10));
    show(&format!("flood {plant:?}: {stats}"));
    if plant.is_none() {
        assert!(
            stats.ends_with(&format!("op_errno={}", libc::EACCES)),
            "the workload's UID reached the operator's socket: {stats}"
        );
    }
    for r in &mut roots {
        r.send("go");
        r.wait(Duration::from_secs(10));
    }
    let stat_lines: Vec<String> = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT-STATS") || l.contains("reason=deadline"))
        .map(str::to_owned)
        .collect();
    svc.stop();
    let after: Vec<String> = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT-STATS"))
        .map(str::to_owned)
        .collect();
    show(&format!("{stat_lines:#?}\n{after:#?}"));
    reqs
}

fn flood() {
    let service = flood_against(None);
    assert!(kept(&service), "the service did not keep: {service:?}");
    let noguard = flood_against(Some("noguard"));
    assert!(
        !kept(&noguard),
        "the planted noguard service kept the operator: {noguard:?}"
    );
}

/// The operator opens 24 connections to its socket and passes them into
/// workload B's run, which holds 8 idle, sends 8 a partial frame and 8 a
/// valid frame naming a bystander, while the operator asks 5 times.
/// The operator's requests, B's replies, and the status log.
fn passed_against(plant: Option<&str>) -> (Vec<(String, Duration)>, String, String) {
    let s = Setup::new(&format!("passed-{}", plant.unwrap_or("service")), false);
    let svc = start(&s, plant);
    let op = s.operators_socket();
    let mut roots = roots(5, &s);
    let mut by = bystander();
    let (sp_op, sp_b) = nix::sys::socket::socketpair(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Stream,
        None,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    let by_pid = by.pid;
    let mut b = park(Some(WORKLOAD), move |ctl| {
        let fds = receive(&sp_b).expect("the passed connections");
        let n = fds.len();
        let mut replies = Vec::new();
        for (k, fd) in fds.iter().enumerate() {
            if (8..16).contains(&k) {
                // SAFETY: send three bytes, no signal.
                unsafe {
                    libc::send(
                        fd.as_raw_fd(),
                        b"ADM".as_ptr().cast(),
                        3,
                        libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                    )
                };
            }
        }
        for fd in fds.iter().skip(16) {
            let s = UnixStream::from(fd.try_clone().expect("dup"));
            let r = (|| {
                s.set_nonblocking(false)?;
                s.set_read_timeout(Some(Duration::from_millis(1500)))?;
                let root = pidfd_open(by_pid)?;
                admission::request(&s, "escape", root.as_fd())
            })();
            replies.push(outcome(r));
        }
        ctl.say(&format!("got={n} replies={replies:?}"));
        let _ = ctl.wait();
        drop(fds);
        0
    });
    let (rb, _) = operator_asks(&op, b.pid, "workload-b");
    assert!(rb.starts_with("OK "), "workload B: {rb}");
    b.send("go");
    let sock = op;
    let mut o = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let mut conns = Vec::new();
        for _ in 0..24 {
            if let Ok(s) = UnixStream::connect(&sock) {
                conns.push(s);
            }
        }
        let fds: Vec<RawFd> = conns.iter().map(AsRawFd::as_raw_fd).collect();
        pass(&sp_op, &fds).expect("pass");
        ctl.say(&format!("passed {}", fds.len()));
        let _ = ctl.wait();
        0
    });
    let passed = o.recv(Duration::from_secs(30));
    show(&format!("operator: {passed}"));
    let reqs = five_requests(&s, &roots, Duration::from_millis(200));
    let b_said = b.recv(Duration::from_secs(60));
    show(&format!("workload B: {b_said}"));
    o.send("end");
    o.wait(Duration::from_secs(10));
    b.send("end");
    b.wait(Duration::from_secs(10));
    by.send("end");
    by.wait(Duration::from_secs(10));
    for r in &mut roots {
        r.send("go");
        r.wait(Duration::from_secs(10));
    }
    svc.stop();
    let log = s.status_log();
    (reqs, b_said, log)
}

fn passed_connections() {
    let (reqs, b_said, log) = passed_against(None);
    let lines: Vec<&str> = log.lines().filter(|l| l.starts_with("ADMIT")).collect();
    show(&format!("{lines:#?}"));
    assert!(kept(&reqs), "the service did not keep: {reqs:?}");
    assert!(
        lines.iter().any(|l| l.starts_with("ADMIT-REFUSE ")
            && l.contains(&format!("socket=operator-{OPERATOR}"))
            && l.contains(&format!("reason=uid={WORKLOAD}"))),
        "no refusal of the workload's own frames on the operator's socket: {b_said}"
    );
    assert!(!b_said.contains("OK run="), "{b_said}");
    let (opcap, _, _) = passed_against(Some("opcap"));
    assert!(
        opcap.iter().any(|(r, _)| !r.starts_with("OK ")),
        "the planted opcap service admitted every operator request: {opcap:?}"
    );
}

// ---- case 6: the journal fails ----

fn journal_failure() {
    let s = Setup::new("jfail", true);
    let mut svc = start(&s, None);
    let target = s.dir.join("target");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::chown(&target, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    let mut root = writer(&target, 200_000);
    let (r, _) = operator_asks(&s.operator(), root.pid, "fills-the-disk");
    show(&format!("admitted: {r}"));
    assert!(r.starts_with("OK "), "{r}");
    root.send("go");
    let released = Instant::now();
    let st = svc.exit_within(Duration::from_secs(30));
    let took = released.elapsed();
    root.kill();
    let err = svc.stderr();
    show(&format!(
        "the service's exit {st:?} {took:?} after the release; stderr: {}",
        err.trim_end()
    ));
    let _ = std::fs::remove_dir_all(s.state.parent().expect("the case's directory on /tiny"));
    let st = st.unwrap_or_else(|| panic!("the service ran on 30 s after the release: {err}"));
    assert_eq!(st.code(), Some(3), "{err}");
    assert!(err.contains("the journals failed while serving"), "{err}");
}

// ---- case 7: threads (review th-18qxsq) ----

/// A process of the operator's UID with one worker thread: it says
/// `ids PID TID`; on `ask SOCK PID` the worker asks on SOCK for PID's
/// admission and the process says the outcome; `end` ends it.
fn two_threads() -> (Proc, libc::pid_t, libc::pid_t) {
    let mut p = fork(|ctl| {
        become_user(OPERATOR, OPERATOR);
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel::<(PathBuf, libc::pid_t)>();
        let (out_tx, out_rx) = std::sync::mpsc::channel::<String>();
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            // SAFETY: gettid takes no argument.
            let _ = tid_tx.send(unsafe { libc::gettid() });
            while let Ok((sock, pid)) = cmd_rx.recv() {
                let _ = out_tx.send(outcome(ask(&sock, pid, "escape")));
            }
        });
        let tid = tid_rx.recv().expect("the worker's TID");
        ctl.say(&format!("ids {} {tid}", std::process::id()));
        loop {
            let cmd = ctl.wait();
            let mut w = cmd.split(' ');
            if w.next() != Some("ask") {
                break;
            }
            let sock = PathBuf::from(w.next().unwrap_or_default());
            let pid = w.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let _ = cmd_tx.send((sock, pid));
            ctl.say(&out_rx.recv().unwrap_or_else(|_| "no answer".to_owned()));
        }
        drop(cmd_tx);
        let _ = worker.join();
        0
    });
    let ids = p.recv(Duration::from_secs(10));
    let mut w = ids
        .split(' ')
        .skip(1)
        .map(|v| v.parse::<i32>().expect("id"));
    let (pid, tid) = (w.next().expect("pid"), w.next().expect("tid"));
    (p, pid, tid)
}

/// A process of the operator's UID whose leader has exited, leaving one
/// worker thread: it says `tid TID` and ends on `end`. The group has one
/// thread, so only its leadership tells the worker from a root.
fn leaderless() -> (Proc, libc::pid_t) {
    let mut p = fork(|ctl| {
        become_user(OPERATOR, OPERATOR);
        let mut own = Ctl {
            from_test: ctl.from_test.try_clone().expect("dup"),
            to_test: ctl.to_test.try_clone().expect("dup"),
            buf: Vec::new(),
        };
        std::thread::spawn(move || {
            // SAFETY: gettid takes no argument.
            own.say(&format!("tid {}", unsafe { libc::gettid() }));
            let _ = own.wait();
            // SAFETY: ends the process.
            unsafe { libc::_exit(0) };
        });
        // SAFETY: ends this thread only (not the group); the worker runs
        // on.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
        1
    });
    let line = p.recv(Duration::from_secs(10));
    let tid = line
        .strip_prefix("tid ")
        .and_then(|t| t.parse().ok())
        .expect("a TID");
    (p, tid)
}

/// The operator's requests on `s`'s service for a worker thread as a root,
/// for one whose leader has exited, and for a multi-threaded root.
fn thread_root_requests(s: &Setup) -> (String, String, String) {
    let (mut p, pid, tid) = two_threads();
    let (thread, _) = operator_asks(&s.operator(), -tid, "thread-root");
    let (multi, _) = operator_asks(&s.operator(), pid, "multi-root");
    p.send("end");
    p.wait(Duration::from_secs(10));
    let (mut q, alone) = leaderless();
    let (orphan, _) = operator_asks(&s.operator(), -alone, "leaderless-root");
    q.send("end");
    q.wait(Duration::from_secs(10));
    show(&format!(
        "thread root: {thread}; thread root whose leader exited: {orphan}; multi-threaded root: {multi}"
    ));
    (thread, orphan, multi)
}

/// On the planted `threadroot` service, the operator has a worker thread
/// admitted as a root, and that thread asks for a bystander's admission;
/// its outcome, and whether the bystander was admitted.
fn enrolled_thread_sends() -> (String, Vec<String>) {
    let s = Setup::new("threadsend", false);
    let svc = start(&s, Some("threadroot"));
    let (mut p, _, tid) = two_threads();
    let (r, _) = operator_asks(&s.operator(), -tid, "worker-run");
    show(&format!("the worker thread as a root: {r}"));
    assert!(r.starts_with("OK "), "the threadroot service: {r}");
    let mut by = bystander();
    let ino = pidfs(by.pid);
    p.send(&format!("ask {} {}", s.operator().display(), by.pid));
    let sent = p.recv(Duration::from_secs(10));
    let admitted = admitted_roots(&s, ino);
    show(&format!(
        "the enrolled worker thread asks: {sent}; admitted: {admitted:?}"
    ));
    by.send("end");
    by.wait(Duration::from_secs(10));
    p.send("end");
    p.wait(Duration::from_secs(10));
    svc.stop();
    (sent, admitted)
}

fn thread_roots_and_senders() {
    let s = Setup::new("threads", false);
    let svc = start(&s, None);
    let (thread, orphan, multi) = thread_root_requests(&s);
    let mut ctl_root = writer(&s.dir.join("control"), 0);
    let (control, _) = operator_asks(&s.operator(), ctl_root.pid, "control");
    show(&format!("control: {control}"));
    ctl_root.send("go");
    ctl_root.wait(Duration::from_secs(10));
    svc.stop();
    assert_eq!(thread, "NO root not-a-leader");
    assert_eq!(orphan, "NO root not-a-leader");
    assert_eq!(multi, "NO root threads=2");
    assert!(control.starts_with("OK "), "{control}");
    let (sent, admitted) = enrolled_thread_sends();
    assert!(
        sent.starts_with("NO enrolled slot="),
        "a sender with an enrolled worker thread: {sent}"
    );
    assert!(admitted.is_empty(), "{admitted:?}");
}

// ---- case 8: the ADMIT line cannot be synced (review th-3aveqe) ----

fn statvfs_of(path: &Path) -> nix::sys::statvfs::Statvfs {
    nix::sys::statvfs::statvfs(path).expect("statvfs")
}

/// Room left in the status log's last block: a line no longer than this
/// needs no new block.
fn slack(log: &Path, block: u64) -> u64 {
    let len = std::fs::metadata(log).expect("the status log").len();
    match len % block {
        0 => 0,
        r => block - r,
    }
}

/// Waits until the status log is longer than `before`; its last line.
fn next_line(log: &Path, before: u64) -> String {
    let end = Instant::now() + Duration::from_secs(5);
    while std::fs::metadata(log).map_or(0, |m| m.len()) <= before {
        assert!(Instant::now() < end, "no status line came");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::fs::read_to_string(log)
        .expect("the status log")
        .lines()
        .last()
        .unwrap_or_default()
        .to_owned()
}

/// Removes a directory tree when dropped.
struct Remove(PathBuf);

impl Drop for Remove {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn admit_line_fails() {
    let s = Setup::new("admitline", false);
    // The case's directory on /tiny goes, however the case ends: the next
    // case needs the disk.
    let _tiny = Remove(s.status.parent().expect("the case's directory").to_owned());
    let mut svc = start(&s, None);
    let log = s.status.join("status.log");
    let block = statvfs_of(&s.status).block_size();
    let mut held = Vec::new();
    let mut admitted = Vec::new();
    // The status log's last block is filled with admissions (the control:
    // a healthy service admits) until less left is left in it than the
    // last request's ADMIT line takes, whose label is the longest.
    let mut short: Option<u64> = None;
    for _ in 0..200 {
        let left = slack(&log, block);
        let label_len = match short {
            None => 1,
            Some(l) if left + 3 < l => break,
            Some(l) if left >= 2 * l + 40 => 1,
            // Leave less than a short line's left, so the longest line
            // cannot fit.
            Some(l) => usize::try_from((left.saturating_sub(l + 2)).clamp(0, 31) + 1)
                .expect("label length"),
        };
        let root = writer(&s.dir.join("unused"), 0);
        let before = std::fs::metadata(&log).map_or(0, |m| m.len());
        let label = "f".repeat(label_len);
        let (r, _) = operator_asks(&s.operator(), root.pid, &label);
        assert!(r.starts_with("OK "), "the healthy service: {r}");
        let line = next_line(&log, before);
        assert!(line.contains(&format!("label={label}")), "{line}");
        let len = line.len() as u64 + 1;
        short = Some(len - (label_len as u64 - 1));
        admitted.push(run_of(&r));
        held.push(root);
    }
    let left = slack(&log, block);
    show(&format!(
        "{} runs admitted; {left} bytes left in the status log's last block of {block}; a short ADMIT line takes {short:?}",
        admitted.len()
    ));
    assert!(left + 3 < short.expect("one admission"), "{left}");
    // The disk is filled, by root, so the next line needs a block there
    // is not.
    let fill = s
        .status
        .parent()
        .expect("the case's directory")
        .join("fill");
    {
        let mut f = std::fs::File::create(&fill).expect("the filler");
        let chunk = vec![0_u8; usize::try_from(block).expect("block")];
        while f.write_all(&chunk).is_ok() {}
        let _ = f.sync_all();
    }
    // What a user other than root may take: none (root's filler stops at
    // the blocks ext4 keeps for its own metadata).
    let vfs = statvfs_of(&s.status);
    show(&format!(
        "blocks on the status log's disk: free {}, available to the service {}",
        vfs.blocks_free(),
        vfs.blocks_available()
    ));
    assert_eq!(vfs.blocks_available(), 0);
    let root = writer(&s.dir.join("unused"), 0);
    let (r, _) = operator_asks(&s.operator(), root.pid, &"x".repeat(32));
    show(&format!("the request whose ADMIT line cannot be held: {r}"));
    held.push(root);
    let st = svc.exit_within(Duration::from_secs(30));
    let err = svc.stderr();
    show(&format!(
        "the service's exit {st:?}; stderr: {}",
        err.trim_end()
    ));
    // The run registered for that request: its journal is the one no OK
    // named.
    let mut others = Vec::new();
    for e in std::fs::read_dir(s.journal_dir())
        .expect("the journal directory")
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(id) = name
            .strip_prefix("run-")
            .and_then(|n| n.strip_suffix(".journal"))
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .map(RunId)
            && !admitted.contains(&id)
        {
            others.push(id);
        }
    }
    let status = Status::read(&log);
    let verdicts: Vec<String> = others
        .iter()
        .map(|&id| {
            evaluate::evaluate_run(&s.journal_dir(), id, &status, None)
                .render()
                .trim_end()
                .to_owned()
        })
        .collect();
    show(&format!("the refused request's run: {verdicts:?}"));
    drop(held);
    assert_eq!(r, "NO journal-failed");
    assert_eq!(st.and_then(|x| x.code()), Some(3), "{err}");
    assert!(err.contains("StatusLog"), "{err}");
    assert_eq!(verdicts.len(), 1, "{others:?}");
    assert!(!verdicts[0].contains("class=clean"), "{verdicts:?}");
}

// ---- cases 9 and 10: the stop (review th-zbpdd7) ----

/// A root that forks a child once released: the child (which dies with
/// the root) sleeps `write_at`, appends one byte to `file`, and lives
/// `end_at` in all; the root waits for it.
fn root_with_child(file: &Path, write_at: Duration, end_at: Duration) -> Proc {
    let file = file.to_owned();
    park(None, move |_| {
        // SAFETY: this process has one thread.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: prctl with integer arguments.
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
            std::thread::sleep(write_at);
            let ok = std::fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .and_then(|mut f| f.write_all(b"x"))
                .is_ok();
            std::thread::sleep(end_at.saturating_sub(write_at));
            // SAFETY: ends the child.
            unsafe { libc::_exit(i32::from(!ok)) };
        }
        let mut st = 0;
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(child, &raw mut st, 0) };
        st
    })
}

/// The operator sends a frame for `root` on `sock` while the service is
/// stopped by `SIGSTOP`; with `term`, `SIGTERM` comes before `SIGCONT`.
/// The outcome the operator got.
fn queued_frame(s: &Setup, svc: &Svc, root: libc::pid_t, term: bool) -> String {
    svc.signal(libc::SIGSTOP);
    let sock = s.operator();
    let mut op = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let r = (|| {
            let st = UnixStream::connect(&sock)?;
            st.set_read_timeout(Some(Duration::from_secs(20)))?;
            let fd = pidfd_open(root)?;
            let iov = [io::IoSlice::new(b"ADMIT queued\n")];
            let fds = [fd.as_raw_fd()];
            nix::sys::socket::sendmsg::<()>(
                st.as_raw_fd(),
                &iov,
                &[nix::sys::socket::ControlMessage::ScmRights(&fds)],
                nix::sys::socket::MsgFlags::MSG_NOSIGNAL,
                None,
            )
            .map_err(io::Error::from)?;
            ctl.say("sent");
            admission::read_reply(&st)
        })();
        ctl.say(&outcome(r));
        0
    });
    let sent = op.recv(Duration::from_secs(10));
    if term {
        svc.signal(libc::SIGTERM);
    }
    svc.signal(libc::SIGCONT);
    assert_eq!(sent, "sent", "{sent}");
    let r = op.recv(Duration::from_secs(30));
    op.wait(Duration::from_secs(10));
    r
}

fn stop_with_a_queued_frame() {
    let s = Setup::new("stopq", false);
    let mut svc = start(&s, None);
    // The control: without the stop, the queued frame is admitted.
    let mut a = writer(&s.dir.join("unused"), 0);
    let control = queued_frame(&s, &svc, a.pid, false);
    show(&format!("queued, no stop: {control}"));
    a.send("go");
    a.wait(Duration::from_secs(10));
    assert!(control.starts_with("OK "), "the control: {control}");
    // The control run closed, so the service is idle: no close of it is
    // under way when the service is stopped next, and only the order of
    // the stop check and the admission turn decides.
    closed(&s, run_of(&control));
    let b = writer(&s.dir.join("unused"), 0);
    let ino = pidfs(b.pid);
    let stopped = queued_frame(&s, &svc, b.pid, true);
    show(&format!("queued, then SIGTERM: {stopped}"));
    let st = svc.exit_within(Duration::from_secs(60));
    let admitted = admitted_roots(&s, ino);
    show(&format!(
        "the service's exit {st:?}; the root admitted: {admitted:?}; stderr: {}\nstatus log:\n{}",
        svc.stderr().trim_end(),
        s.status_log().trim_end()
    ));
    drop(b);
    assert!(control.starts_with("OK "), "the control: {control}");
    assert!(
        !stopped.starts_with("OK "),
        "a reply after the stop: {stopped}"
    );
    assert!(admitted.is_empty(), "{admitted:?}");
    assert_eq!(st.and_then(|x| x.code()), Some(0));
}

/// A fresh service on `name` with one admitted run, released, whose child
/// writes one byte to the run's target `write_at` after the release and
/// lives `end_at`.
struct Stopping {
    s: Setup,
    svc: Svc,
    root: Proc,
    run: RunId,
    target: PathBuf,
}

fn admitted_with_child(name: &str, write_at: Duration, end_at: Duration) -> Stopping {
    let s = Setup::new(name, false);
    let svc = start(&s, None);
    let target = s.dir.join("target");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::chown(&target, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    let root = root_with_child(&target, write_at, end_at);
    let (r, _) = operator_asks(&s.operator(), root.pid, "with-child");
    assert!(r.starts_with("OK "), "{r}");
    root.send("go");
    std::thread::sleep(Duration::from_millis(200));
    Stopping {
        run: run_of(&r),
        s,
        svc,
        root,
        target,
    }
}

impl Stopping {
    /// The run's journal records of writes of one byte to the target.
    fn target_writes(&self) -> usize {
        let ino = std::fs::metadata(&self.target).expect("target").ino();
        let path = self
            .s
            .journal_dir()
            .join(format!("run-{}.journal", self.run));
        journal::read_journal(&path, self.run).map_or(0, |scan| {
            scan.records
                .iter()
                .filter(|r| r.kind == Kind::Event)
                .filter_map(|r| SensorRecord::decode(&r.payload).ok())
                .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
                .count()
        })
    }

    fn kinds(&self) -> Vec<Kind> {
        let path = self
            .s
            .journal_dir()
            .join(format!("run-{}.journal", self.run));
        journal::read_journal(&path, self.run).map_or_else(
            |_| Vec::new(),
            |scan| scan.records.iter().map(|r| r.kind).collect(),
        )
    }

    fn verdict(&self) -> evaluate::Verdict {
        let status = Status::read(&self.s.status.join("status.log"));
        evaluate::evaluate_run(&self.s.journal_dir(), self.run, &status, None)
    }
}

/// `SIGTERM` to a service with a run whose child writes 5 s after it and
/// ends 15 s after it; with `more`, another `SIGTERM` 1 s after and a
/// `SIGINT` 2 s after. The service must still run 4 s after the stop,
/// journal the write, and exit 0 with `EXIT ok` only after the run ended.
fn stop_and_wait(name: &str, more: bool) {
    let mut st = admitted_with_child(name, Duration::from_secs(5), Duration::from_secs(15));
    let stopped_at = std::time::SystemTime::now();
    let t = Instant::now();
    st.svc.signal(libc::SIGTERM);
    if more {
        std::thread::sleep(Duration::from_secs(1));
        st.svc.signal(libc::SIGTERM);
        std::thread::sleep(Duration::from_secs(1));
        st.svc.signal(libc::SIGINT);
    }
    let early = st
        .svc
        .exit_within(Duration::from_secs(4).saturating_sub(t.elapsed()));
    show(&format!(
        "{name}: 4 s after SIGTERM the service has exited: {early:?}"
    ));
    assert_eq!(early, None, "the service did not wait: {}", st.svc.stderr());
    // The launcher reaps its root: a root left a zombie still counts as
    // live.
    let root_code = st.root.wait(Duration::from_secs(60));
    let ended = t.elapsed();
    let code = st.svc.exit_within(Duration::from_secs(30));
    let took = t.elapsed();
    let written = std::fs::metadata(&st.target)
        .and_then(|m| m.modified())
        .expect("mtime");
    let log = st.s.status_log();
    let v = st.verdict();
    let out = std::fs::read_to_string(&st.svc.out).unwrap_or_default();
    show(&format!(
        "{name}: the run ended {ended:?} after SIGTERM (root status {root_code}); the service exited {code:?} {took:?} after it; the target written {:?} after it, {} write(s) journaled; {}\nstdout: {}\nstatus log ends: {:?}",
        written.duration_since(stopped_at).ok(),
        st.target_writes(),
        v.render().trim_end(),
        out.trim_end(),
        log.lines().last()
    ));
    assert_eq!(root_code, 0, "the child's write failed");
    assert!(
        written > stopped_at,
        "the write came before the stop; the case proves nothing"
    );
    assert_eq!(
        st.target_writes(),
        1,
        "the write after the stop is not in the journal"
    );
    assert_eq!(code.and_then(|c| c.code()), Some(0), "{}", st.svc.stderr());
    assert!(took >= ended, "exited before the run ended");
    assert_eq!(log.lines().last(), Some("EXIT ok"), "{log}");
    let kinds = st.kinds();
    assert_eq!(kinds.last(), Some(&Kind::Close), "{kinds:?}");
    // Its effects and no policy to judge them by: nothing else against it.
    assert!(
        v.reasons.iter().all(|r| *r == Reason::NoPolicy),
        "{:?}",
        v.reasons
    );
    assert!(
        out.contains("waiting for 1 admitted run(s) to end"),
        "{out}"
    );
}

fn stop_waits() {
    stop_and_wait("stopwait", false);
}

fn stop_waits_through_signals() {
    stop_and_wait("stopsignals", true);
}

/// A `SIGKILL` during the wait: what a forced kill does. The packaged
/// unit never sends one on its own (`TimeoutStopSec=infinity`); it is an
/// operator's or the kernel's.
fn stop_killed() {
    use std::os::unix::process::ExitStatusExt as _;
    let mut st = admitted_with_child("stopkill", Duration::from_secs(1), Duration::from_secs(600));
    st.svc.signal(libc::SIGTERM);
    std::thread::sleep(Duration::from_secs(3));
    let early = st.svc.exit_within(Duration::from_millis(10));
    assert_eq!(early, None, "the service did not wait: {}", st.svc.stderr());
    st.svc.signal(libc::SIGKILL);
    let code = st.svc.exit_within(Duration::from_secs(30));
    let kinds = st.kinds();
    let log = st.s.status_log();
    let v = st.verdict();
    show(&format!(
        "stopkill: exit {code:?}; journal kinds {kinds:?}; {} write(s); {}; status log ends {:?}",
        st.target_writes(),
        v.render().trim_end(),
        log.lines().last()
    ));
    st.root.kill();
    assert_eq!(code.and_then(|c| c.signal()), Some(libc::SIGKILL));
    assert!(
        !kinds.iter().any(|k| *k == Kind::Close || *k == Kind::Stop),
        "{kinds:?}"
    );
    assert!(
        !log.lines().last().unwrap_or_default().starts_with("EXIT"),
        "{log}"
    );
    assert!(v.render().contains("class=incomplete"), "{}", v.render());
}
