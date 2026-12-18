//! What `tests/guest_lifecycle.rs` and `tests/guest_reboot.rs` share
//! (bn-24co): the installed observer service under the guest's systemd,
//! the operator's runs admitted through it, and what is left of either.
//!
//! The guest boots systemd (`tests/guest/stage/systemd.sh`). The operator
//! is `op`, UID 1000, which [`host`] adds to `/etc/passwd`. Each run's root
//! and the operator that admits it are processes forked from the test's
//! single thread, which become the operator.
#![allow(dead_code, reason = "each target uses part of this module")]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeMap;
use std::io::{self, Write as _};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, EnrollFds, Reply};
use playpen::observer::collect::{Open, SensorRecord};
use playpen::observer::evaluate::{self, Reason, Status, Verdict};
use playpen::observer::install::{BIN, UNIT};
use playpen::observer::journal::{self, Kind, RunId, Scan};
use playpen::observer::policy::{self, PolicyDoc};
use playpen::observer::service::{CONFIG, Config};

/// The operator.
pub const OPERATOR: u32 = 1000;

/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;

pub fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn check(r: libc::c_int, what: &str) {
    assert!(r >= 0, "{what}: {}", io::Error::last_os_error());
}

/// The boot this is, under the guest's systemd: 1, or 2 after a reset.
pub fn boot() -> u32 {
    std::env::var("PLAYPEN_GUEST_BOOT")
        .ok()
        .and_then(|b| b.parse().ok())
        .unwrap_or_else(|| {
            panic!(
                "PLAYPEN_GUEST_BOOT is not set: this target runs only in a guest that boots systemd"
            )
        })
}

/// Whether this runs as root in a guest booted with systemd.
pub fn in_guest() -> bool {
    std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && std::env::var_os("PLAYPEN_GUEST_BOOT").is_some()
}

/// Makes the guest a host with the operator: `op` in `/etc/passwd` and
/// `/etc/group` (the staging gave it a subordinate range).
pub fn host() {
    let add = |file: &str, line: &str| {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        if !text.lines().any(|l| l.starts_with("op:")) {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(file)
                .unwrap_or_else(|e| panic!("open {file}: {e}"));
            writeln!(f, "{line}").expect("append");
        }
    };
    add("/etc/passwd", "op:x:1000:1000:op:/tmp:/bin/bash");
    add("/etc/group", "op:x:1000:");
}

/// Runs `program` with `args`; its output, whatever its status. A command
/// that has not returned in two minutes is killed and fails the case (an
/// uninstall that waits on an open run's stop would never return).
pub fn run(program: &str, args: &[&str]) -> Output {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if child.try_wait().expect("wait").is_some() {
            return child.wait_with_output().expect("its output");
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let out = child.wait_with_output().expect("its output");
            panic!(
                "{program} {args:?} did not return in 120 s (killed): {}",
                said(&out)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One line of what `out` printed, for messages.
pub fn said(out: &Output) -> String {
    format!(
        "status {}; stdout: {}; stderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
}

/// `systemctl ARGS`.
pub fn systemctl(args: &[&str]) -> Output {
    run("/usr/bin/systemctl", args)
}

/// The unit's properties `props`, as systemd has them.
pub fn unit(props: &[&str]) -> BTreeMap<String, String> {
    let p = format!("--property={}", props.join(","));
    let out = systemctl(&["show", &p, UNIT]);
    assert!(out.status.success(), "systemctl show: {}", said(&out));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// The unit's `MainPID` once it is active and running with a main
/// process other than `not`, within `limit`.
pub fn wait_active(not: u32, limit: Duration) -> u32 {
    let end = Instant::now() + limit;
    loop {
        let u = unit(&["ActiveState", "SubState", "MainPID"]);
        let pid: u32 = u["MainPID"].parse().unwrap_or(0);
        if u["ActiveState"] == "active" && u["SubState"] == "running" && pid != 0 && pid != not {
            return pid;
        }
        assert!(
            Instant::now() < end,
            "the service was not active with a new main process in {limit:?}: {u:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Waits until the unit's `ActiveState` is one of `states`; its state.
pub fn wait_state(states: &[&str], limit: Duration) -> String {
    let end = Instant::now() + limit;
    loop {
        let u = unit(&["ActiveState", "SubState"]);
        if states.contains(&u["ActiveState"].as_str()) {
            return u["ActiveState"].clone();
        }
        assert!(
            Instant::now() < end,
            "the service did not reach {states:?} in {limit:?}: {u:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Installs `src` as the installed binary, as `install -m 0755` does: a
/// new file, renamed over the old one, so a running service keeps its own.
/// Unlike `install`, it syncs the file and the directory: without that, a
/// reset soon after can leave `BIN` renamed but empty, and the next boot's
/// start fails with `ENOEXEC` (seen in `tests/guest_reboot.rs`).
pub fn put_binary(src: &str) {
    let tmp = Path::new("/usr/local/bin/.playpen.new");
    let _ = std::fs::remove_file(tmp);
    std::fs::copy(src, tmp).unwrap_or_else(|e| panic!("copy {src}: {e}"));
    std::fs::set_permissions(tmp, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::File::open(tmp)
        .and_then(|f| f.sync_all())
        .expect("fsync the binary");
    std::fs::rename(tmp, BIN).expect("rename the binary into place");
    std::fs::File::open("/usr/local/bin")
        .and_then(|d| d.sync_all())
        .expect("fsync /usr/local/bin");
}

/// `BIN observer ARGS`.
pub fn observer(args: &[&str]) -> Output {
    let mut a = vec!["observer"];
    a.extend_from_slice(args);
    run(BIN, &a)
}

/// Installs the service from the installed binary, for the operator, and
/// waits until it runs; its main PID.
pub fn install() -> u32 {
    let out = observer(&["install", "--operator", "op"]);
    show(&format!("install: {}", said(&out)));
    assert!(out.status.success(), "install: {}", said(&out));
    wait_active(0, Duration::from_secs(60))
}

/// The installed configuration.
pub fn config() -> Config {
    let text = std::fs::read_to_string(CONFIG).unwrap_or_else(|e| panic!("{CONFIG}: {e}"));
    Config::parse(&text).unwrap_or_else(|e| panic!("{CONFIG}: {e}"))
}

/// The status log's text.
pub fn status_log(cfg: &Config) -> String {
    std::fs::read_to_string(cfg.status_dir.join("status.log")).unwrap_or_default()
}

/// Run `run`'s journal path.
pub fn journal_path(cfg: &Config, run: RunId) -> PathBuf {
    cfg.journal_dir().join(format!("run-{run}.journal"))
}

/// Run `run`'s journal as it is on disk now.
pub fn scan(cfg: &Config, run: RunId) -> Scan {
    let p = journal_path(cfg, run);
    journal::read_journal(&p, run).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Waits until run `run`'s journal satisfies `done`; the journal then.
pub fn wait_journal(cfg: &Config, run: RunId, what: &str, done: impl Fn(&Scan) -> bool) -> Scan {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(s) = journal::read_journal(&journal_path(cfg, run), run)
            && done(&s)
        {
            return s;
        }
        assert!(
            Instant::now() < end,
            "run {run}'s journal never {what}: {:?}",
            journal::read_journal(&journal_path(cfg, run), run).map(|s| kinds(&s))
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The kinds of a journal's records, in order.
pub fn kinds(s: &Scan) -> Vec<Kind> {
    s.records.iter().map(|r| r.kind).collect()
}

/// The journal's completed one-byte writes to inode `ino`.
pub fn writes_to(s: &Scan, ino: u64) -> usize {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
        .count()
}

/// The epoch of the journal's `OPEN`.
pub fn open_epoch(s: &Scan) -> u64 {
    s.records
        .first()
        .filter(|r| r.kind == Kind::Open)
        .and_then(|r| Open::decode(&r.payload))
        .map(|o| o.epoch)
        .expect("the journal begins with OPEN")
}

/// Whether the journal's last record is a complete `CLOSE`.
pub fn closed_complete(s: &Scan) -> bool {
    s.records
        .last()
        .and_then(journal::Record::close)
        .is_some_and(|c| c.complete)
}

/// The evaluator's verdict on run `run`, from the journals and status log
/// as they are on disk, judged without a policy.
pub fn verdict(cfg: &Config, run: RunId) -> Verdict {
    let status = Status::read(&cfg.status_dir.join("status.log"));
    evaluate::evaluate_run(&cfg.journal_dir(), run, &status, None)
}

/// Asserts that the evaluator holds nothing against run `run`, an
/// `ADMIT` run, but that it has no policy to judge by (as
/// `tests/guest_admission.rs` does): no lost epoch, no gap, no missing
/// `CLOSE`. Only an enrolled run, which has a policy, reads `clean`
/// ([`enroll_idle_run`]).
pub fn assert_complete(cfg: &Config, run: RunId) {
    let v = verdict(cfg, run);
    show(&format!(
        "run {run}: {}",
        v.render().lines().next().unwrap_or("")
    ));
    assert!(
        !v.reasons.is_empty() && v.reasons.iter().all(|r| *r == Reason::NoPolicy),
        "{}",
        v.render()
    );
}

/// Asserts that run `run`, which the service did not see end (it was
/// killed first, or the host reset), reads incomplete because its epoch
/// was lost and it has no `CLOSE` (review: S3), and returns its verdict.
/// A run that closed, or one whose journal is incomplete for another
/// reason only, fails.
pub fn assert_epoch_lost(cfg: &Config, run: RunId) -> Verdict {
    let v = verdict(cfg, run);
    show(&format!(
        "run {run}: {}",
        v.render().lines().next().unwrap_or("")
    ));
    assert_eq!(v.class, evaluate::Class::Incomplete, "{}", v.render());
    for want in [Reason::EpochLost, Reason::NoClose] {
        assert!(v.reasons.contains(&want), "no {want:?}: {}", v.render());
    }
    v
}

/// Asserts that run `run`, an `ADMIT` run that a stop of the service ended
/// (bn-3aka) and that then closed, reads incomplete for the stop
/// (`stopped`) and for nothing but that and its having no policy, and
/// returns its verdict.
pub fn assert_stopped(cfg: &Config, run: RunId) -> Verdict {
    let v = verdict(cfg, run);
    show(&format!(
        "run {run}: {}",
        v.render().lines().next().unwrap_or("")
    ));
    assert_eq!(v.class, evaluate::Class::Incomplete, "{}", v.render());
    assert!(v.reasons.contains(&Reason::Stopped), "{}", v.render());
    assert!(
        v.reasons
            .iter()
            .all(|r| *r == Reason::Stopped || *r == Reason::NoPolicy),
        "{}",
        v.render()
    );
    v
}

// ---- the operator's processes ----

/// Becomes `uid` and `gid` from root, with no supplementary group.
pub fn become_user(uid: u32, gid: u32) -> io::Result<()> {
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

pub fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    check(
        unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) },
        "pipe2",
    );
    // SAFETY: new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

pub fn line_of(fd: &OwnedFd) -> String {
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

pub fn say(fd: &OwnedFd, line: &str) {
    let _ = nix::unistd::write(fd, format!("{line}\n").as_bytes());
}

pub fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

/// Runs `f` in a forked child and ends the child with its result as the
/// exit status (101 on a panic). The parent gets the child's PID. `f` is
/// dropped in the parent unrun, so it must own nothing the parent still
/// needs: it takes descriptors by number ([`own`]).
fn fork_child(f: impl FnOnce() -> i32) -> libc::pid_t {
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    pid
}

/// [`fork_child`], the child PID 1 of a new PID namespace.
fn clone_child_newpid(f: impl FnOnce() -> i32) -> libc::pid_t {
    let flags = libc::c_ulong::try_from(libc::CLONE_NEWPID | libc::SIGCHLD).expect("flags");
    // SAFETY: clone with no stack of its own, as fork: the test is
    // single-threaded; the child ends with _exit.
    let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
    assert!(r >= 0, "clone: {}", io::Error::last_os_error());
    let pid = libc::pid_t::try_from(r).expect("a PID");
    if pid == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    pid
}

/// In a forked child: takes descriptor `fd`, inherited from the parent.
fn own(fd: i32) -> OwnedFd {
    // SAFETY: the child's copy of a descriptor the parent holds open; the
    // child takes it once.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// In a forked child: closes its copy of the parent's descriptor `fd`.
fn close(fd: i32) {
    // SAFETY: the child's copy of a descriptor the parent holds; the child
    // does not use it.
    unsafe { libc::close(fd) };
}

/// Reaps child `pid`; its exit status, 128 plus the signal that ended it.
pub fn reap(pid: libc::pid_t) -> i32 {
    let mut st = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else {
        128 + libc::WTERMSIG(st)
    }
}

/// A run's root, the operator's: it makes one-byte writes to a file of its
/// own when told, and exits when told.
pub struct Root {
    pub pid: libc::pid_t,
    pub pidfd: OwnedFd,
    /// Its file's inode.
    pub ino: u64,
    to: OwnedFd,
    from: OwnedFd,
    reaped: bool,
}

impl Root {
    /// Forks a root writing `file` (made by the root, as the operator).
    pub fn start(file: &Path) -> Self {
        let (a_r, a_w) = pipe();
        let (b_r, b_w) = pipe();
        let file = file.to_owned();
        let _ = std::fs::remove_file(&file);
        let fds = (
            a_r.as_raw_fd(),
            a_w.as_raw_fd(),
            b_r.as_raw_fd(),
            b_w.as_raw_fd(),
        );
        let pid = fork_child(move || {
            let (cmds, _, _, _) = fds;
            close(fds.1);
            close(fds.2);
            let cmds = own(cmds);
            let replies = own(fds.3);
            become_user(OPERATOR, OPERATOR).expect("become the operator");
            let f = std::fs::File::create(&file).expect("the root's file");
            say(
                &replies,
                &format!("parked {}", f.metadata().expect("stat").ino()),
            );
            loop {
                let cmd = line_of(&cmds);
                if let Some(n) = cmd.strip_prefix("write ") {
                    let n: usize = n.parse().expect("a count");
                    for _ in 0..n {
                        // SAFETY: a one-byte write from a live array.
                        let w = unsafe { libc::write(f.as_raw_fd(), b"x".as_ptr().cast(), 1) };
                        assert_eq!(w, 1, "write: {}", io::Error::last_os_error());
                    }
                    say(&replies, &format!("wrote {n}"));
                } else {
                    return i32::from(cmd != "exit");
                }
            }
        });
        drop(a_r);
        drop(b_w);
        let parked = line_of(&b_r);
        let ino = parked
            .strip_prefix("parked ")
            .and_then(|i| i.parse().ok())
            .unwrap_or_else(|| panic!("the root said {parked:?}"));
        Self {
            pid,
            pidfd: pidfd_open(pid),
            ino,
            to: a_w,
            from: b_r,
            reaped: false,
        }
    }

    /// Has the root make `n` writes; waits until it made them.
    pub fn write(&self, n: usize) {
        say(&self.to, &format!("write {n}"));
        assert_eq!(line_of(&self.from), format!("wrote {n}"));
    }

    /// Whether the root has exited (been ended), within `limit`; it is not
    /// reaped, so a run of it cannot close until [`Self::reap_ended`].
    pub fn ended_within(&self, limit: Duration) -> bool {
        let mut p = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(limit.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: polling one pidfd.
        unsafe { libc::poll(&raw mut p, 1, ms) == 1 }
    }

    /// Reaps the root, which has ended; its status (`128 + signal` for a
    /// signal).
    pub fn reap_ended(&mut self) -> i32 {
        let c = reap(self.pid);
        self.reaped = true;
        c
    }

    /// Has the root exit, and reaps it.
    pub fn exit(&mut self) {
        say(&self.to, "exit");
        assert_eq!(reap(self.pid), 0, "the root's exit status");
        self.reaped = true;
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: kill and reap our own child, not yet reaped.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                libc::waitpid(self.pid, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// An admitted run: its id and slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    pub run: RunId,
    pub slot: u64,
}

/// Has the operator ask the installed service, on its operator socket, to
/// admit `root` (`ADMIT`); the reply, as `ok RUN SLOT` or why not.
pub fn try_admit(cfg: &Config, root: &Root) -> String {
    let sock = admission::operator_socket(cfg, OPERATOR);
    let raw = root.pidfd.as_raw_fd();
    let (r, w) = pipe();
    let fds = (r.as_raw_fd(), w.as_raw_fd());
    let pid = fork_child(move || {
        close(fds.0);
        let w = own(fds.1);
        become_user(OPERATOR, OPERATOR).expect("become the operator");
        let line = match UnixStream::connect(&sock) {
            Ok(stream) => {
                // SAFETY: the root's pidfd, inherited across fork.
                let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(raw) };
                match admission::request(&stream, "lifecycle", root) {
                    Ok(Reply::Admitted { run, slot }) => format!("ok {run} {slot}"),
                    other => format!("not {other:?}"),
                }
            }
            Err(e) => format!("connect {}: {e}", sock.display()),
        };
        say(&w, &line);
        0
    });
    drop(w);
    let line = line_of(&r);
    assert_eq!(reap(pid), 0, "the operator's exit status");
    line
}

/// `CLOCK_MONOTONIC` in microseconds, as systemd gives a unit's
/// `ActiveEnterTimestampMonotonic`.
pub fn monotonic_us() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills a live struct.
    check(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) },
        "clock_gettime",
    );
    u64::try_from(t.tv_sec).expect("seconds") * 1_000_000
        + u64::try_from(t.tv_nsec).expect("nanoseconds") / 1000
}

/// [`try_admit`] as soon as the operator's socket takes a connection,
/// trying again each millisecond for up to `limit` while it does not (a
/// service that is starting binds it before its recovery, and answers
/// only once it is ready): `AT REPLY`, `AT` the monotonic time in
/// microseconds when the connection was made ([`monotonic_us`]) and
/// `REPLY` as [`try_admit`]'s.
pub fn race_admit(cfg: &Config, root: &Root, limit: Duration) -> String {
    let sock = admission::operator_socket(cfg, OPERATOR);
    let raw = root.pidfd.as_raw_fd();
    let (r, w) = pipe();
    let fds = (r.as_raw_fd(), w.as_raw_fd());
    let pid = fork_child(move || {
        close(fds.0);
        let w = own(fds.1);
        become_user(OPERATOR, OPERATOR).expect("become the operator");
        let end = Instant::now() + limit;
        let stream = loop {
            match UnixStream::connect(&sock) {
                Ok(s) => break s,
                Err(e) if Instant::now() > end => {
                    say(&w, &format!("0 connect {}: {e}", sock.display()));
                    return 0;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        };
        let at = monotonic_us();
        // SAFETY: the root's pidfd, inherited across fork.
        let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(raw) };
        let reply = match admission::request(&stream, "racer", root) {
            Ok(Reply::Admitted { run, slot }) => format!("ok {run} {slot}"),
            other => format!("not {other:?}"),
        };
        say(&w, &format!("{at} {reply}"));
        0
    });
    drop(w);
    let line = line_of(&r);
    assert_eq!(reap(pid), 0, "the operator's exit status");
    line
}

/// [`try_admit`], which must admit.
pub fn admit(cfg: &Config, root: &Root) -> Admitted {
    let line = try_admit(cfg, root);
    show(&format!("ADMIT: {line}"));
    let w: Vec<&str> = line.split(' ').collect();
    match w.as_slice() {
        ["ok", run, slot] => Admitted {
            run: RunId(u64::from_str_radix(run, 16).expect("a run id")),
            slot: slot.parse().expect("a slot"),
        },
        _ => panic!("the service did not admit the run: {line}"),
    }
}

/// Forks the operator's root of an enrolled run into cgroup `cg`, PID 1 of
/// a new PID namespace as the launcher makes it (the service refuses an
/// observed root that is not: review th-q0gtf2): parked in poll until its
/// go pipe is readable (no read, no write once enrolled), then it exits.
/// Its PID and the go pipe's write end.
fn park_in(cg: &str) -> (libc::pid_t, OwnedFd) {
    let (go_r, go_w) = pipe();
    let (b_r, b_w) = pipe();
    let fds = (
        go_r.as_raw_fd(),
        go_w.as_raw_fd(),
        b_r.as_raw_fd(),
        b_w.as_raw_fd(),
    );
    let pid = clone_child_newpid(move || {
        close(fds.1);
        close(fds.2);
        let go = own(fds.0);
        become_user(OPERATOR, OPERATOR).expect("become the operator");
        let b_w = own(fds.3);
        say(&b_w, "parked");
        drop(b_w);
        let mut p = libc::pollfd {
            fd: go.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        let n = unsafe { libc::poll(&raw mut p, 1, -1) };
        i32::from(n != 1)
    });
    drop(go_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    (pid, go_w)
}

/// Starts a run that the operator enrolls (`ENROLL`, the launcher's
/// request) with an empty policy, in a cgroup of its own, and that does
/// nothing once released but exit: its verdict. Returns the run and the
/// path of the verdict the service writes.
pub fn enroll_idle_run(cfg: &Config, name: &str) -> (RunId, PathBuf) {
    let cg = format!("/sys/fs/cgroup/{name}");
    std::fs::create_dir_all(&cg).expect("mkdir the run cgroup");
    for f in ["", "/cgroup.procs", "/cgroup.freeze", "/cgroup.kill"] {
        let p = std::ffi::CString::new(format!("{cg}{f}")).expect("path");
        // SAFETY: chown with a NUL-terminated path.
        check(
            unsafe { libc::chown(p.as_ptr(), OPERATOR, OPERATOR) },
            "chown the run cgroup",
        );
    }
    let (pid, go_w) = park_in(&cg);
    let root = pidfd_open(pid);
    let root_raw = root.as_raw_fd();
    let sock = admission::shared_socket(cfg);
    let (r, w) = pipe();
    let fds = (r.as_raw_fd(), w.as_raw_fd());
    let child_cg = cg.clone();
    let op = fork_child(move || {
        let cg = child_cg;
        close(fds.0);
        let w = own(fds.1);
        become_user(OPERATOR, OPERATOR).expect("become the operator");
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
        let dir = open(&cg, libc::O_PATH | libc::O_DIRECTORY);
        let freeze = open(&format!("{cg}/cgroup.freeze"), libc::O_WRONLY);
        let kill = open(&format!("{cg}/cgroup.kill"), libc::O_WRONLY);
        let line = match UnixStream::connect(&sock) {
            Ok(stream) => {
                // SAFETY: the root's pidfd, inherited across fork.
                let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
                match admission::enroll(
                    &stream,
                    "lifecycle",
                    &policy::digest(text.as_bytes()),
                    EnrollFds {
                        root,
                        cgroup: dir.as_fd(),
                        freeze: freeze.as_fd(),
                        kill: kill.as_fd(),
                        policy: memfd.as_fd(),
                        helper: None,
                    },
                ) {
                    Ok(Reply::Enrolled { run, .. }) => format!("enrolled {run}"),
                    other => format!("not {other:?}"),
                }
            }
            Err(e) => format!("connect {}: {e}", sock.display()),
        };
        say(&w, &line);
        0
    });
    drop(w);
    let line = line_of(&r);
    assert_eq!(reap(op), 0, "the operator's exit status");
    show(&format!("ENROLL: {line}"));
    let run = line
        .strip_prefix("enrolled ")
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map_or_else(
            || panic!("the service did not enroll the run: {line}"),
            RunId,
        );
    say(&go_w, "go");
    assert_eq!(reap(pid), 0, "the enrolled root's exit status");
    drop(root);
    let verdict = admission::verdict_path(&cfg.reports_dir(), run);
    let end = Instant::now() + Duration::from_secs(30);
    while !verdict.exists() {
        assert!(Instant::now() < end, "no verdict at {}", verdict.display());
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = std::fs::remove_dir(&cg);
    (run, verdict)
}

// ---- what is left ----

/// The names of the sensor's programs loaded in the kernel now (the
/// kernel keeps 15 bytes of a name), by the BPF program IDs.
pub fn sensor_programs_loaded() -> Vec<String> {
    let specs = playpen::observer::load::programs(playpen::observer::load::SENSOR_OBJECT)
        .expect("the sensor's programs");
    let names: Vec<String> = specs
        .iter()
        .map(|s| s.name.chars().take(15).collect())
        .collect();
    let mut out = Vec::new();
    let mut id = 0_u32;
    loop {
        // union bpf_attr for BPF_PROG_GET_NEXT_ID: start_id, next_id.
        let mut attr = [0_u32; 4];
        attr[0] = id;
        // SAFETY: bpf() with a live, zeroed attribute of the size given.
        let r = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                11_i32, // BPF_PROG_GET_NEXT_ID
                attr.as_mut_ptr(),
                std::mem::size_of_val(&attr),
            )
        };
        if r != 0 {
            break;
        }
        id = attr[1];
        let mut a = [0_u32; 4];
        a[0] = id;
        // SAFETY: as above, BPF_PROG_GET_FD_BY_ID.
        let fd = unsafe { libc::syscall(libc::SYS_bpf, 13_i32, a.as_mut_ptr(), 16_usize) };
        if fd < 0 {
            continue;
        }
        // SAFETY: a new descriptor this function owns.
        let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("fd")) };
        let mut info = [0_u8; 80];
        // bpf_fd, info_len, info.
        let mut q = [0_u64; 2];
        q[0] = u64::from(u32::try_from(fd.as_raw_fd()).expect("fd")) | (80_u64 << 32);
        q[1] = info.as_mut_ptr() as u64;
        // SAFETY: BPF_OBJ_GET_INFO_BY_FD into an 80-byte buffer.
        let r = unsafe { libc::syscall(libc::SYS_bpf, 15_i32, q.as_mut_ptr(), 16_usize) };
        if r != 0 {
            continue;
        }
        let name: String = info[64..80]
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect();
        if names.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// Waits until no program of the sensor's is loaded (the kernel frees a
/// detached program after a grace period).
pub fn wait_no_sensor_programs() {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let left = sensor_programs_loaded();
        if left.is_empty() {
            return;
        }
        assert!(
            Instant::now() < end,
            "the sensor's programs are still loaded: {left:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The processes running with real UID `uid`.
pub fn processes_of(uid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(e.path().join("status")) else {
            continue;
        };
        let real = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u32>().ok());
        if real == Some(uid) {
            out.push(pid);
        }
    }
    out
}

/// Whether `path` exists (a dangling symbolic link included).
pub fn exists(path: &str) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}
