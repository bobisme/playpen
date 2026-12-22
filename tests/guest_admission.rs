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
//! within 1,000 ms.
//!
//! bn-389u's cases run the floods S09 did not (plan 14.15, "Not covered";
//! 14.17, "Admission under floods"), with the same measure: four UIDs
//! holding the shared socket, idle or sending a valid frame on each
//! connection; the service at its descriptor limit (`RLIMIT_NOFILE` set
//! for it), where a run is refused `NO descriptors…` and the service stays
//! up; connections the operator made and passed into a run queued in its
//! socket's backlog with frames sent; a second frame on a connection; and
//! a second operator's connects beside a slow operator client. The planted
//! `noguard`, `noreserve` (no operators' share on the shared socket),
//! `nofdreserve` (no descriptor accounting) and `oldest` (the operators'
//! share evicting its oldest connection) services each fail one. Green
//! does not prove capacity against host root, a kernel exploit, or CPU
//! starvation of the service.
//!
//! Review th-zbpdd7 and the user's stop policy of 2026-12-14 (bn-3aka,
//! which replaced bn-j1by's wait of 2026-12-08): a frame queued when
//! `SIGTERM` comes is never answered `OK` and its root is not admitted;
//! after `SIGTERM` the service ends an admitted run (an `ADMIT` run: by
//! kill by origin alone) before its child's write 5 s later, journals the
//! stop's record and the response, and exits 0 with `EXIT ok` once the run
//! has closed, incomplete (`stopped`), also when a second `SIGTERM` and a
//! `SIGINT` come during the stop; this binary run as a planted service that
//! does not respond at a stop (`nostop`) fails that check, its run alive;
//! a `SIGKILL` during the stop, while it waits for the ended run to
//! close, leaves the run's journal with no `CLOSE`, and the run
//! incomplete; and with its stop budget spent at once (`nobudget`), the
//! service still ends three admitted runs, where the planted deferral of
//! the runs past the budget (`defer`, review th-1cw7bf) leaves them alive.
//!
//! The lead's decision of 2026-12-15: the service never exits while an
//! admitted run's origin has a live task. With short stop bounds (a 5 s
//! settle) and its signals forced to fail for 12 s after the stop
//! (`survive`), the service is still up 9 s after the stop, names the
//! child's PID on stderr, journals the child's write made 7 s after the
//! stop, and exits 0 once the run's tasks have ended; the planted service
//! that leaves at the settle (`leave`, review th-24hlay) fails that check.
//! With its journals' disk filled at the stop and its signals forced to
//! fail for 8 s (`jsurvive`), the journals fail and the service still waits
//! for every task to end, then exits 3; the planted service that leaves at
//! the failure (`jleave`) fails that check. With its walks forced to fail
//! for 12 s instead (`wsurvive`, review S4), the service stays up as
//! well, saying the walk failed. With the short bounds alone (`open`,
//! review S3) and a root nobody reaps, it exits 4 after the settle and
//! the grace that counts from its response, the run left open, and reads
//! epoch-lost after the next start. `SIGHUP`, `SIGQUIT`, `SIGUSR1`, and
//! `SIGTRAP` and `SIGSEGV` sent by `kill(2)`, each stop the service as
//! `SIGTERM` does (review S7, review th-248383). A forced failure is the
//! service's procedure's (`Forcing`), not the kernel's: green does not
//! prove a task in uninterruptible sleep was waited for, only the loop
//! that waits.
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
//! 3 by itself (review th-y6cnbx), having ended the run (bn-3aka).
//!
//! The service must start single-threaded, and libtest runs each test on a
//! thread of its own, so this target has no libtest harness: `main` runs
//! the cases in the guest, and on the host lists them as ignored, as the
//! runner requires of a guest target.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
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

use playpen::observer::admission::{self, Evict, Identity, PoolRules, Reply, Rules};
use playpen::observer::collect::SensorRecord;
use playpen::observer::evaluate::{self, Reason, Status};
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::load::PIN_DIR;
use playpen::observer::respond::{Forcing, OnStop, Procedure};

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
        planted_service(&args);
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

/// `--planted-service NAME CONFIG`: a planted service, run as the service;
/// never returns.
fn planted_service(args: &[String]) -> ! {
    let (Some(name), Some(config)) = (args.get(1), args.get(2)) else {
        eprintln!("usage: --planted-service NAME CONFIG");
        std::process::exit(2);
    };
    // bn-3aka's planted stops: the service, but it does not respond to
    // the runs it admitted when it is stopped (`nostop`); its stop
    // budget spent at once (`nobudget`, the service's procedure
    // otherwise); and, so spent, the runs past it deferred, not
    // responded to (`defer`, review th-1cw7bf). The service with short
    // stop bounds and its signals forced to fail for a while after the
    // stop (`survive`, `jsurvive`), and so, leaving at the settle
    // (`leave`) or at a journal failure (`jleave`): the lead's decision
    // of 2026-12-15. With the short bounds alone (`open`, review S3), and
    // with its walks forced to fail (`wsurvive`, review S4).
    let short = |fail: u64| Procedure {
        stop_budget: Duration::from_secs(2),
        stop_settle: Duration::from_secs(5),
        forced: Forcing {
            fail_signals: Duration::from_secs(fail),
            ..Forcing::NONE
        },
        ..Procedure::SERVICE
    };
    let stop = match name.as_str() {
        "survive" => Some(short(SURVIVE_FAIL)),
        "open" => Some(short(0)),
        "wsurvive" => Some(Procedure {
            forced: Forcing {
                fail_walks: Duration::from_secs(SURVIVE_FAIL),
                ..Forcing::NONE
            },
            ..short(0)
        }),
        "leave" => Some(Procedure {
            on_stop: OnStop::LeaveAtSettle,
            ..short(SURVIVE_FAIL)
        }),
        "jsurvive" => Some(short(JSURVIVE_FAIL)),
        "jleave" => Some(Procedure {
            on_stop: OnStop::LeaveAtFailure,
            ..short(JSURVIVE_FAIL)
        }),
        "nostop" => Some(Procedure {
            on_stop: OnStop::Nothing,
            ..Procedure::SERVICE
        }),
        "nobudget" => Some(Procedure {
            stop_budget: Duration::ZERO,
            ..Procedure::SERVICE
        }),
        "defer" => Some(Procedure {
            stop_budget: Duration::ZERO,
            on_stop: OnStop::Defer,
            ..Procedure::SERVICE
        }),
        _ => None,
    };
    if let Some(procedure) = stop {
        std::process::exit(playpen::observer::service::serve_planted(
            Path::new(config),
            &Rules::SERVICE,
            procedure,
        ));
    }
    let Some(rules) = planted(name) else {
        eprintln!("no planted service {name}");
        std::process::exit(2);
    };
    std::process::exit(playpen::observer::service::serve_with(
        Path::new(config),
        &rules,
    ));
}

/// The cases, in the order they run: the one that fills `/tiny` last.
fn cases() -> [(&'static str, Case); 24] {
    [
        (
            "four_uids_filling_the_shared_socket_keep_no_operator_out_and_noguard_and_noreserve_do",
            several_uids,
        ),
        (
            "four_uids_sending_valid_frames_on_the_shared_socket_keep_no_operator_out",
            valid_frames,
        ),
        (
            "at_its_descriptor_limit_the_service_refuses_a_run_typed_and_stays_up_and_nofdreserve_does_not",
            descriptors,
        ),
        (
            "passed_connections_queued_in_the_operator_backlog_with_frames_keep_no_operator_out",
            queued_backlog,
        ),
        (
            "a_second_frame_on_a_connection_is_never_decided",
            second_frames,
        ),
        (
            "another_operators_connects_evict_no_genuine_operator_connection_and_oldest_does",
            operator_evicted,
        ),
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
            "a_stopped_service_ends_its_admitted_run_by_origin_then_exits_0",
            stop_ends,
        ),
        (
            "a_second_sigterm_or_a_sigint_changes_nothing_in_the_stop",
            stop_ends_through_signals,
        ),
        (
            "a_sighup_sigquit_sigusr1_sigtrap_or_sigsegv_stops_the_service_as_sigterm_does",
            stop_on_other_signals,
        ),
        (
            "a_sigkill_during_the_stop_leaves_the_run_without_close",
            stop_killed,
        ),
        (
            "a_run_that_cannot_close_is_left_open_after_the_settle_and_the_grace_with_exit_4",
            stop_left_open,
        ),
        (
            "a_stop_with_its_budget_spent_still_ends_every_admitted_run",
            stop_budget_spent,
        ),
        (
            "a_task_that_outlives_the_stops_bounds_keeps_the_service_up_and_observing_until_it_ends",
            stop_survivor,
        ),
        (
            "a_walk_that_fails_past_the_stops_bounds_keeps_the_service_up_until_it_works",
            stop_walk_fails,
        ),
        (
            "a_journal_failure_at_the_stop_does_not_end_it_before_every_task_has_ended",
            stop_journal_failure,
        ),
        (
            "a_journal_failure_after_an_admitted_run_ends_the_run_then_the_service_with_exit_3",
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
                evict: None,
                deadline: None,
                slots_per_operator: 0,
            },
            shared_operators: None,
            operator: None,
            ..s
        },
        // A per-UID cap of 4 on the operator's pool, which refuses when
        // full (review th-pqrt5z's rejected design).
        "opcap" => Rules {
            operator: Some(PoolRules {
                slots: 8,
                per_uid: Some(4),
                evict: None,
                deadline: Some(admission::DEADLINE),
                slots_per_operator: 0,
            }),
            ..s
        },
        // bn-389u: no operators' share on the shared socket (the rules
        // before bn-389u): an operator's connection takes a slot of the
        // pool the other UIDs fill.
        "noreserve" => Rules {
            shared_operators: None,
            ..s
        },
        // bn-389u: the operators' share evicts its oldest connection,
        // whoever holds it.
        "oldest" => Rules {
            shared_operators: s.shared_operators.map(|p| PoolRules {
                evict: Some(Evict::Oldest),
                ..p
            }),
            ..s
        },
        // Review th-1gn3wb of bn-389u: the operators' share has 8 slots
        // however many operators are configured.
        "share8" => Rules {
            shared_operators: s.shared_operators.map(|p| PoolRules {
                slots_per_operator: 0,
                ..p
            }),
            ..s
        },
        // bn-389u: no descriptor accounting; runs are admitted until the
        // kernel refuses a descriptor.
        "nofdreserve" => Rules {
            spare_descriptors: None,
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

    /// A line from the test, if one is there now.
    fn poll(&mut self) -> Option<String> {
        let mut p = libc::pollfd {
            fd: self.from_test.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd without waiting.
        if unsafe { libc::poll(&raw mut p, 1, 0) } <= 0 {
            return None;
        }
        read_line(&self.from_test, &mut self.buf, Duration::from_millis(10))
            .or_else(|| Some("eof".to_owned()))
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
    operator_asks_after(sock, root, label, Duration::ZERO)
}

/// As [`operator_asks`], with the frame sent `gap` after the connect (a
/// slow client).
fn operator_asks_after(
    sock: &Path,
    root: libc::pid_t,
    label: &str,
    gap: Duration,
) -> (String, Duration) {
    let sock = sock.to_owned();
    let label = label.to_owned();
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let t = Instant::now();
        let mut connected = Duration::ZERO;
        let r = outcome((|| {
            if gap.is_zero() {
                return ask(&sock, root, &label);
            }
            let s = UnixStream::connect(&sock)?;
            connected = t.elapsed();
            s.set_read_timeout(Some(Duration::from_millis(2500)))?;
            let fd = pidfd_open(root)?;
            std::thread::sleep(gap);
            admission::request(&s, &label, fd.as_fd())
        })());
        ctl.say(&format!(
            "{} {} {r}",
            t.elapsed().as_micros(),
            connected.as_micros()
        ));
        0
    });
    let line = p.recv(Duration::from_secs(10));
    p.wait(Duration::from_secs(10));
    let (us, rest) = line.split_once(' ').expect("a timed outcome");
    let (connect_us, r) = rest.split_once(' ').expect("a timed outcome");
    if gap > Duration::ZERO {
        show(&format!("  (connected in {connect_us} µs)"));
    }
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
        Self::with_operators(name, small_journal, &[OPERATOR])
    }

    /// As [`Setup::new`], with `operators` the configured operators.
    fn with_operators(name: &str, small_journal: bool, operators: &[u32]) -> Self {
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
        let ops = operators.iter().fold(String::new(), |mut a, u| {
            use std::fmt::Write as _;
            let _ = writeln!(a, "operator_uid={u}");
            a
        });
        let text = format!(
            "service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\n{ops}state_dir={}\nstatus_dir={}\nruntime_dir={}\n",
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
    spawn_limited(s, plant, None)
}

/// As [`spawn`], with `nofile` the service's `RLIMIT_NOFILE`, soft and
/// hard, when given.
fn spawn_limited(s: &Setup, plant: Option<&str>, nofile: Option<u64>) -> Svc {
    use std::os::unix::process::CommandExt as _;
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
    if let Some(n) = nofile {
        // SAFETY: setrlimit only, between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                let lim = libc::rlimit {
                    rlim_cur: n,
                    rlim_max: n,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                }
            });
        }
    }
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

    /// Its ready line, or an empty string.
    fn ready_line(&self) -> String {
        std::fs::read_to_string(&self.out)
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("playpen observer: ready "))
            .unwrap_or_default()
            .to_owned()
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
    show_waits(&s, &format!("flood {plant:?}"));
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
    show_waits(&s, &format!("passed {plant:?}"));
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

// ---- the floods S09 did not run (bn-389u; plan 14.15's "Not covered") ----

/// The UIDs of the several-UID floods: four, each with the shared
/// socket's per-UID share of its general pool (S09: "4 UIDs suffice").
const FLOOD_UIDS: [u32; 4] = [100_001, 100_002, 100_003, 100_004];
/// A second operator.
const OPERATOR_B: u32 = 1001;
/// How long a flood may last at most; the test ends it sooner.
const FLOOD_MAX: Duration = Duration::from_secs(90);

/// What a holder does on each connection it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hold {
    /// Nothing: it waits for the service to close it.
    Idle,
    /// A valid `ADMIT` frame naming the holder itself, at once.
    Valid,
}

/// Sends `ADMIT <label>\n` with `root` on `fd` without waiting; whether
/// the whole frame was sent.
fn send_frame(fd: RawFd, label: &str, root: RawFd) -> bool {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let frame = format!("ADMIT {label}\n");
    let iov = [io::IoSlice::new(frame.as_bytes())];
    let fds = [root];
    sendmsg::<()>(
        fd,
        &iov,
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
        None,
    )
    .is_ok_and(|n| n == frame.len())
}

/// A process of `uid` that holds up to `want` connections to `sock`,
/// connecting without blocking and refilling, within 0.2 ms, every one
/// the service closes, until the test says `stop` (or [`FLOOD_MAX`]); with
/// [`Hold::Valid`] it sends a valid frame on each at once. Then it says
/// its counts: `uid=… opened=… eagain=… other=…` (`eagain`: connects
/// refused at once, the backlog full).
fn holder(uid: u32, sock: PathBuf, want: usize, how: Hold) -> Proc {
    let mut p = fork(move |ctl| {
        become_user(uid, uid);
        // SAFETY: getpid has no preconditions.
        let me = pidfd_open(unsafe { libc::getpid() }).expect("own pidfd");
        ctl.say("up");
        let end = Instant::now() + FLOOD_MAX;
        let mut held: Vec<OwnedFd> = Vec::new();
        let (mut opened, mut eagain, mut other, mut frames) = (0_u64, 0_u64, 0_u64, 0_u64);
        while Instant::now() < end && ctl.poll().is_none() {
            held.retain(|fd| {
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
            while held.len() < want {
                match connect_nonblocking(&sock) {
                    Ok(fd) => {
                        opened += 1;
                        if how == Hold::Valid && send_frame(fd.as_raw_fd(), "flood", me.as_raw_fd())
                        {
                            frames += 1;
                        }
                        held.push(fd);
                    }
                    Err(e) => {
                        if e.raw_os_error() == Some(libc::EAGAIN) {
                            eagain += 1;
                        } else {
                            other += 1;
                        }
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        ctl.say(&format!(
            "uid={uid} opened={opened} frames={frames} eagain={eagain} other={other} held={}",
            held.len()
        ));
        0
    });
    assert_eq!(p.recv(Duration::from_secs(10)), "up");
    p
}

/// Four UIDs ([`FLOOD_UIDS`]) each holding as many connections to `sock`
/// as they can.
fn uid_flood(sock: &Path, how: Hold) -> Vec<Proc> {
    FLOOD_UIDS
        .iter()
        .map(|&u| holder(u, sock.to_owned(), 16, how))
        .collect()
}

/// Ends the holders `hs`; their counts.
fn end_holders(hs: &mut [Proc]) -> Vec<String> {
    for h in hs.iter() {
        h.send("stop");
    }
    hs.iter_mut()
        .map(|h| {
            let said = h.recv(Duration::from_secs(30));
            h.wait(Duration::from_secs(10));
            said
        })
        .collect()
}

/// The operator's 5 requests on `sock`, `gap` apart, each frame sent
/// `frame_gap` after its connect; each outcome and time.
fn five_requests_on(
    sock: &Path,
    roots: &[Proc],
    gap: Duration,
    frame_gap: Duration,
) -> Vec<(String, Duration)> {
    roots
        .iter()
        .enumerate()
        .map(|(k, r)| {
            if k > 0 {
                std::thread::sleep(gap);
            }
            let o = operator_asks_after(sock, r.pid, &format!("op-{k}"), frame_gap);
            show(&format!(
                "operator request {k} on {}: {} in {:?}",
                sock.display(),
                o.0,
                o.1
            ));
            o
        })
        .collect()
}

/// Releases each root in `roots` and reaps it.
fn release(roots: &mut [Proc]) {
    for r in roots.iter_mut() {
        r.send("go");
        r.wait(Duration::from_secs(10));
    }
}

/// Stops `svc` with SIGTERM if it still runs, without judging its exit;
/// its exit status.
fn end_service(mut svc: Svc) -> Option<std::process::ExitStatus> {
    if svc
        .child
        .as_mut()
        .and_then(|c| c.try_wait().ok().flatten())
        .is_none()
    {
        svc.signal(libc::SIGTERM);
    }
    svc.exit_within(Duration::from_secs(60))
}

/// The status log's admission counts and connection lines.
fn admission_lines(s: &Setup) -> Vec<String> {
    s.status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT-"))
        .map(str::to_owned)
        .collect()
}

/// Shows the service's `ADMIT-WAITS` line, written at its stop: the
/// longest an admitted request waited for its decision, and of that for
/// the disk (bn-389u, review F2), so that a slow run can be told from a
/// defect.
fn show_waits(s: &Setup, tag: &str) -> Vec<String> {
    let w: Vec<String> = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT-WAITS "))
        .map(str::to_owned)
        .collect();
    show(&format!("{tag}: {w:?}"));
    w
}

/// Several UIDs, together filling the shared socket, against `plant` (or
/// the service) while the operator asks on the shared socket, the one the
/// observed-native launcher enrolls on (`--hold` decides what each
/// flooder does on its connections); the operator's requests.
fn uids_against(plant: Option<&str>, how: Hold) -> Vec<(String, Duration)> {
    let s = Setup::new(
        &format!("uids-{how:?}-{}", plant.unwrap_or("service")).to_lowercase(),
        false,
    );
    let svc = start(&s, plant);
    let mut roots = roots(5, &s);
    let mut hs = uid_flood(&s.shared(), how);
    // Past the first deadline: each UID's first connections have been
    // closed and refilled.
    std::thread::sleep(Duration::from_millis(1500));
    let reqs = five_requests_on(
        &s.shared(),
        &roots,
        Duration::from_millis(300),
        Duration::ZERO,
    );
    let stats = end_holders(&mut hs);
    show(&format!("flood {plant:?} {how:?}: {stats:#?}"));
    release(&mut roots);
    let st = end_service(svc);
    let waits = show_waits(&s, &format!("uids {plant:?} {how:?}"));
    if plant.is_none() {
        assert!(
            waits
                .iter()
                .any(|l| l.starts_with("ADMIT-WAITS admitted=5 ")),
            "the service's waits: {waits:?}"
        );
    }
    show(&format!(
        "{plant:?} exit {st:?}; {:#?}",
        admission_lines(&s)
            .into_iter()
            .filter(|l| l.starts_with("ADMIT-STATS"))
            .collect::<Vec<_>>()
    ));
    reqs
}

/// Several UIDs fill the shared socket with idle connections (bn-389u
/// case 1).
fn several_uids() {
    let service = uids_against(None, Hold::Idle);
    assert!(kept(&service), "the service did not keep: {service:?}");
    for plant in ["noguard", "noreserve"] {
        let p = uids_against(Some(plant), Hold::Idle);
        assert!(
            !kept(&p),
            "the planted {plant} service kept the operator: {p:?}"
        );
    }
}

/// Several UIDs send valid frames on every connection they hold (bn-389u
/// case 2): each is decided at once, so none holds a slot through a
/// decision delay, as S09's did.
fn valid_frames() {
    let service = uids_against(None, Hold::Valid);
    assert!(kept(&service), "the service did not keep: {service:?}");
}

/// The service's open descriptors.
fn fds_of(pid: u32) -> u64 {
    std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |d| d.count() as u64)
}

/// Descriptors the exhaustion case gives the service above what it holds
/// once ready.
const FD_HEADROOM: u64 = 160;

/// The service, or `plant`, with `RLIMIT_NOFILE` set to what it holds
/// once ready and [`FD_HEADROOM`] more, the shared socket held by four
/// UIDs: the operator opens runs until one is refused; that refusal must
/// be the typed one (`NO descriptors…`), within the bound, with the
/// service still serving and its journals sound; then 5 of the runs end,
/// and the operator's 5 requests must each be admitted within the bound.
/// What was wrong, if anything.
fn descriptors_against(plant: Option<&str>) -> Vec<String> {
    let tag = plant.unwrap_or("service");
    let base = {
        let s = Setup::new(&format!("fdbase-{tag}"), false);
        let svc = start(&s, plant);
        let n = fds_of(svc.pid);
        svc.stop();
        n
    };
    let limit = base + FD_HEADROOM;
    let mut bad = Vec::new();
    show(&format!(
        "{tag}: {base} descriptors once ready; the limit {limit}"
    ));
    let s = Setup::new(&format!("fd-{tag}"), false);
    let mut svc = spawn_limited(&s, plant, Some(limit));
    svc.wait_ready();
    let ready = svc.ready_line();
    show(&format!("{tag}: {ready}"));
    let fit = ready
        .split(' ')
        .find_map(|w| w.strip_prefix("runs-fit="))
        .and_then(|n| n.parse::<usize>().ok());
    if !ready.contains(&format!(" nofile={limit}/{limit} ")) || fit.is_none_or(|n| n == 0) {
        bad.push(format!("the ready line: {ready}"));
    }
    let mut hs = uid_flood(&s.shared(), Hold::Idle);
    std::thread::sleep(Duration::from_millis(500));
    let op = s.operator();
    let mut open: Vec<(Proc, String)> = Vec::new();
    let mut refusal = None;
    for k in 0..400 {
        let root = writer(&s.dir.join("cap"), 0);
        let (r, took) = operator_asks(&op, root.pid, &format!("fill-{k}"));
        if took >= C9_BOUND {
            bad.push(format!("fill request {k} took {took:?}: {r}"));
        }
        if r.starts_with("OK ") {
            open.push((root, r));
        } else {
            show(&format!(
                "{tag}: fill request {k} refused after {} runs, in {took:?}: {r}; {} descriptors open",
                open.len(),
                fds_of(svc.pid)
            ));
            let mut root = root;
            root.send("go");
            root.wait(Duration::from_secs(10));
            refusal = Some(r);
            break;
        }
    }
    match &refusal {
        Some(r) if r.starts_with("NO descriptors") => {}
        other => bad.push(format!("the refusal at the limit: {other:?}")),
    }
    // The ready line's count is by the refusal's rule, a run counted 8:
    // it does not promise more runs than are admitted.
    if fit.is_some_and(|n| open.len() < n) {
        bad.push(format!(
            "{} runs admitted, under the ready line's runs-fit={fit:?}",
            open.len()
        ));
    }
    let live = svc
        .child
        .as_mut()
        .is_some_and(|c| c.try_wait().ok().flatten().is_none());
    if !live {
        bad.push(format!("the service exited: {}", svc.stderr()));
    }
    if s.status_log().contains("JOURNAL-FAIL") {
        bad.push("the journals failed".to_owned());
    }
    bad.extend(at_the_limit(&s));
    // Five runs end; their descriptors come back once they close.
    if open.len() >= 5 {
        for (mut root, reply) in open.drain(..5) {
            root.send("go");
            root.wait(Duration::from_secs(10));
            if live {
                closed(&s, run_of(&reply));
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    } else {
        bad.push(format!("only {} runs were admitted", open.len()));
    }
    let mut roots = roots(5, &s);
    let reqs = five_requests(&s, &roots, Duration::from_millis(100));
    if !kept(&reqs) {
        bad.push(format!("not kept: {reqs:?}"));
    }
    let stats = end_holders(&mut hs);
    show(&format!("{tag}: {stats:#?}"));
    release(&mut roots);
    for (mut root, _) in open {
        root.send("go");
        root.wait(Duration::from_secs(10));
    }
    let st = end_service(svc);
    show(&format!("{tag}: exit {st:?}"));
    show_waits(&s, tag);
    bad
}

/// The service on `s` at its descriptor limit: each of 5 further requests
/// must be answered within the bound, and refused only for the
/// descriptors (review F1 of bn-389u: without the reserve, the kernel
/// drops a descriptor of the frame, and the run is refused for a reason
/// that is not its own, or is not answered). What was wrong.
fn at_the_limit(s: &Setup) -> Vec<String> {
    let mut full_roots = roots(5, s);
    let bad = five_requests(s, &full_roots, Duration::from_millis(100))
        .into_iter()
        .enumerate()
        .filter(|(_, (r, took))| {
            !(r.starts_with("NO descriptors") || r.starts_with("OK ")) || *took >= C9_BOUND
        })
        .map(|(k, (r, took))| format!("at the limit, request {k}: {r} in {took:?}"))
        .collect();
    release(&mut full_roots);
    bad
}

/// The service with a descriptor limit `limit`, too low for one run
/// (review F4 of bn-389u): it says so at start (the ready line's
/// `runs-fit=0`, stderr, an `ADMIT-NOFILE` status line), and an
/// operator's request is refused `NO descriptors` within the bound. What
/// was wrong.
fn no_room(limit: u64) -> Vec<String> {
    let s = Setup::new("fd-none", false);
    let mut svc = spawn_limited(&s, None, Some(limit));
    svc.wait_ready();
    let ready = svc.ready_line();
    let mut root = writer(&s.dir.join("cap"), 0);
    let (r, took) = operator_asks(&s.operator(), root.pid, "none");
    root.send("go");
    root.wait(Duration::from_secs(10));
    let err = svc.stderr();
    svc.stop();
    let log = s.status_log();
    show(&format!("no room: {ready}; {err}; {r} in {took:?}"));
    let mut bad = Vec::new();
    if !ready.contains(&format!(" nofile={limit}/{limit} runs-fit=0 ")) {
        bad.push(format!("the ready line: {ready}"));
    }
    if !err.contains("leaves room for no run") {
        bad.push(format!("stderr: {err}"));
    }
    if !log
        .lines()
        .any(|l| l.starts_with("ADMIT-NOFILE ") && l.ends_with(" fit=0"))
    {
        bad.push("no ADMIT-NOFILE line".to_owned());
    }
    if !r.starts_with("NO descriptors") || took >= C9_BOUND {
        bad.push(format!("the request: {r} in {took:?}"));
    }
    bad
}

/// The word `key=N` of a ready line, as a number.
fn ready_word(ready: &str, key: &str) -> Option<u64> {
    ready
        .split(' ')
        .find_map(|w| w.strip_prefix(&format!("{key}=")))
        .and_then(|n| n.parse().ok())
}

/// The service's open descriptors by what they are: `bpf-prog`,
/// `bpf_link`, `bpf-map`, `btf` and other anonymous inodes by name,
/// `socket`, `pipe`, `file` (a path) and `other`.
fn fd_kinds(pid: u32) -> std::collections::BTreeMap<String, u64> {
    let mut kinds = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let target = std::fs::read_link(e.path())
            .map_or_else(|_| String::new(), |p| p.to_string_lossy().into_owned());
        let kind = match target.strip_prefix("anon_inode:") {
            Some(a) => a.trim_matches(|c| c == '[' || c == ']').to_owned(),
            None if target.starts_with("socket:") => "socket".to_owned(),
            None if target.starts_with("pipe:") => "pipe".to_owned(),
            None if target.starts_with('/') => "file".to_owned(),
            None => "other".to_owned(),
        };
        *kinds.entry(kind).or_insert(0) += 1;
    }
    kinds
}

/// How many BPF programs the kernel has loaded (`BPF_PROG_GET_NEXT_ID`).
fn bpf_programs() -> u64 {
    let mut n = 0;
    let mut id = 0_u32;
    loop {
        // union bpf_attr's start_id, next_id, open_flags.
        let mut attr = [id, 0_u32, 0, 0];
        // SAFETY: bpf(BPF_PROG_GET_NEXT_ID) with an attribute of 16 bytes.
        let r = unsafe { libc::syscall(libc::SYS_bpf, 11, attr.as_mut_ptr(), 16) };
        if r != 0 {
            return n;
        }
        id = attr[1];
        n += 1;
    }
}

/// The BPF programs loaded with no service running, once the count has
/// held for a second (a stopped service's programs are freed after an RCU
/// grace period), within 30 s.
fn idle_programs() -> u64 {
    let end = Instant::now() + Duration::from_secs(30);
    let mut last = bpf_programs();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = bpf_programs();
        if (now == last && !Path::new(PIN_DIR).exists()) || Instant::now() > end {
            return now;
        }
        last = now;
    }
}

/// After a start at `limit` that failed, the service exited: the pin
/// directory is gone and the kernel holds `idle` programs again, within
/// 10 s (a freed program goes after an RCU grace period), or what is wrong
/// (review cr-uhgg0h of bn-3c03: a load that fails at the descriptor limit
/// must leave no pinned link attached). Checked before the case's own
/// [`Svc`] drops, which removes the pins.
fn nothing_left(limit: u64, idle: u64) -> Option<String> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let pinned = Path::new(PIN_DIR).exists();
        let progs = bpf_programs();
        if !pinned && progs == idle {
            return None;
        }
        if Instant::now() > end {
            let names: Vec<String> = std::fs::read_dir(PIN_DIR).map_or_else(
                |_| Vec::new(),
                |d| {
                    d.flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                },
            );
            return Some(format!(
                "after the start at {limit}: {progs} BPF programs loaded, {idle} before; pins left {names:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether the service starts (says its ready line) with `RLIMIT_NOFILE`
/// `limit`: the ready line, or its stderr; and, whatever refused it, what
/// it left ([`nothing_left`], against `idle` programs). A start that fails
/// after the privilege drop cannot remove its pins: the unit's
/// `ExecStopPost` does, so that command is run here first, for the
/// failures that say they came after the drop and no other. A new message
/// is so checked without it (independent review F1 of bn-axz3: the check
/// was made for one message only, and pins left by another passed).
fn starts_at(limit: u64, idle: u64) -> (Result<String, String>, Option<String>) {
    static TRIES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let k = TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let s = Setup::new(&format!("fdmin-{k}-{limit}"), false);
    let mut svc = spawn_limited(&s, None, Some(limit));
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if svc.ready() {
            let ready = svc.ready_line();
            svc.stop();
            return (Ok(ready), None);
        }
        if let Some(st) = svc.exit_within(Duration::from_millis(20)) {
            let err = svc.stderr();
            if err.contains("after the drop: ") {
                let unpin = Command::new(PLAYPEN)
                    .args(["observer", "unpin"])
                    .output()
                    .expect("run playpen observer unpin");
                assert!(unpin.status.success(), "observer unpin: {unpin:?}");
            }
            return (
                Err(format!("exited {st}: {err}")),
                nothing_left(limit, idle),
            );
        }
        assert!(
            Instant::now() < end,
            "not ready or exited in 120 s at {limit}: {}",
            svc.stderr()
        );
    }
}

/// The most the service's start may need above what it holds once ready
/// (bn-3c03). The sensor's load opens each program and map once and keeps
/// them, and closes each link once it is pinned, so what it opens and
/// closes again is its own working set (the kernel's BTF, the object's,
/// the files it reads), not one descriptor a program or map. A load that
/// holds a descriptor of each program or map until the end crosses this
/// by the count of programs or maps. Measured: 108 with 98 programs and 32
/// maps when the load held every link and a copy of every map to its end
/// (main at b963a09f), which left a service with too few descriptors for a
/// run unable to start and say so; 4 once each link is pinned as it is
/// made and the maps are not copied.
const START_TRANSIENT_MAX: u64 = 32;

/// The protected paths the service holds open from after the sensor's
/// attach on (`guard::service_paths`; bn-axz3).
const PROTECTED_PATHS: u64 = 9;

/// The lowest `RLIMIT_NOFILE` the service starts at, searched between
/// `held` (what it holds once ready) and `limit`, or above `limit` past
/// `open` when it does not start there; and what was wrong.
fn lowest_start(held: u64, limit: u64, open: u64) -> (u64, Vec<String>) {
    let mut bad = Vec::new();
    // The lowest limit the service starts at: between what it holds and
    // the limit above when its start needs little more than it holds.
    // A start that fails leaves no pin and no program.
    let idle = idle_programs();
    show(&format!("{idle} BPF programs loaded with no service"));
    let start = |l: u64, bad: &mut Vec<String>| {
        let (r, left) = starts_at(l, idle);
        if let Err(e) = &r {
            show(&format!("no start at {l}: {e}"));
        }
        bad.extend(left);
        r
    };
    // Starts that fail in the sensor's attach, after links are pinned: 20
    // under what the service holds without its protected paths, which it
    // opens later, among the kprobe programs, which keep two descriptors
    // each and are attached last; and 60 under, among the others (review
    // cr-uhgg0h). And one that fails among the protected paths, with every
    // program attached and some paths registered (bn-axz3).
    let attached = held - PROTECTED_PATHS;
    for (l, at) in [
        (attached - 20, "did not load and attach"),
        (attached - 60, "did not load and attach"),
        (held - 18, "the guard's protected inodes: "),
    ] {
        match start(l, &mut bad) {
            Err(e) if e.contains(at) => {}
            other => bad.push(format!(
                "the start at {l} did not fail with {at:?}: {other:?}"
            )),
        }
    }
    let (mut lo, mut hi) = (held, limit);
    match start(hi, &mut bad) {
        Ok(_) => {
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if start(mid, &mut bad).is_ok() {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
        }
        Err(e) => {
            bad.push(format!(
                "the service does not start at {limit}, below one run's room above the {open} it holds: {e}"
            ));
            hi = (limit..=open + 400)
                .step_by(8)
                .find(|&l| start(l, &mut bad).is_ok())
                .unwrap_or(u64::MAX);
        }
    }
    (hi, bad)
}

/// The map descriptors the service opens besides the sensor's own, one a
/// pinned map: the collector's ring (`rb`, from its pin), the mapping
/// policy's `map_run` and `map_pol`, and enrollment's `origin`, `rc`,
/// `runs` and `helpers` (bn-285i); and two maps no program uses and none
/// pinned, enrollment's wait for programs in flight (its array of maps and
/// the map in it, bn-36lh).
const SERVICE_MAP_COPIES: u64 = 9;

/// The sensor's maps held and not pinned: its `.rodata` (`by_subvolume`,
/// bn-3ckf), which bpffs will not pin by its name.
const UNPINNED_MAPS: &[&str] = &[".rodata"];

/// What the service holds once ready, and what its start needs (bn-3c03):
/// its ready line's `nofile-open` is what `/proc/PID/fd` lists; the
/// sensor's descriptors are one a program, one a kprobe program's link
/// (the other links are pinned and closed) and the response walk's link
/// (from its pin), and one a pinned map and [`SERVICE_MAP_COPIES`]; the
/// lowest limit it starts at is at most [`START_TRANSIENT_MAX`] above what
/// it holds, and leaves a limit at which it starts and fits no run. The
/// limit for [`no_room`], computed from the ready line, and what was
/// wrong.
fn descriptor_accounting() -> (u64, Vec<String>) {
    let mut bad = Vec::new();
    let s = Setup::new("fdbase-none", false);
    let svc = start(&s, None);
    let ready = svc.ready_line();
    let held = fds_of(svc.pid);
    let kinds = fd_kinds(svc.pid);
    let mut pinned: Vec<String> = std::fs::read_dir(PIN_DIR).map_or_else(
        |_| Vec::new(),
        |d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("map-"))
                .collect()
        },
    );
    pinned.sort();
    show(&format!("maps pinned: {pinned:?}"));
    let maps = pinned.len() as u64;
    svc.stop();
    let specs = playpen::observer::load::programs(playpen::observer::load::SENSOR_OBJECT)
        .expect("the sensor's programs");
    let kprobes = specs.iter().filter(|p| p.kind.is_kprobe()).count() as u64;
    show(&format!(
        "once ready: {held} descriptors {kinds:?}; {} programs ({kprobes} kprobe), {maps} maps pinned; {ready}",
        specs.len()
    ));
    let open = ready_word(&ready, "nofile-open");
    let need = ready_word(&ready, "nofile-need");
    if open != Some(held) {
        bad.push(format!(
            "the ready line's nofile-open {open:?} is not the {held} descriptors the service holds"
        ));
    }
    let kind = |k: &str| kinds.get(k).copied().unwrap_or(0);
    if kind("bpf-prog") != specs.len() as u64 {
        bad.push(format!(
            "{} program descriptors for {} programs",
            kind("bpf-prog"),
            specs.len()
        ));
    }
    let links = kind("bpf_link") + kind("bpf-link");
    if links != kprobes + 1 {
        bad.push(format!(
            "{links} link descriptors held; only the {kprobes} kprobe programs' links and the response walk's are kept"
        ));
    }
    if kind("bpf-map") != maps + SERVICE_MAP_COPIES + UNPINNED_MAPS.len() as u64 {
        bad.push(format!(
            "{} map descriptors for {maps} pinned maps, the service's {SERVICE_MAP_COPIES} copies and the unpinned {UNPINNED_MAPS:?}",
            kind("bpf-map")
        ));
    }
    let (Some(open), Some(need)) = (open, need) else {
        bad.push(format!("the ready line: {ready}"));
        return (0, bad);
    };
    // The highest limit at which no run fits, with half a run's room
    // either way for a count that differs by a few at the start.
    let limit = open + need - admission::RUN_DESCRIPTORS / 2;
    let (hi, search) = lowest_start(held, limit, open);
    bad.extend(search);
    let transient = hi.saturating_sub(held);
    show(&format!(
        "the lowest limit the service starts at: {hi}, {transient} above the {held} it holds once ready; no run fits up to {}",
        open + need - 1
    ));
    if transient > START_TRANSIENT_MAX {
        bad.push(format!(
            "the start needs {transient} descriptors above what the service holds once ready, more than {START_TRANSIENT_MAX}"
        ));
    }
    (limit, bad)
}

/// Descriptor exhaustion of the service (bn-389u case 3).
fn descriptors() {
    let bad = descriptors_against(None);
    assert!(bad.is_empty(), "the service: {bad:#?}");
    let (limit, accounting) = descriptor_accounting();
    assert!(
        accounting.is_empty(),
        "the service's descriptors: {accounting:#?}"
    );
    let none = no_room(limit);
    assert!(none.is_empty(), "with no room for a run: {none:#?}");
    let plant = descriptors_against(Some("nofdreserve"));
    show(&format!("nofdreserve: caught {plant:#?}"));
    assert!(
        plant.iter().any(|b| b.starts_with("at the limit, ")),
        "the planted nofdreserve service answered every request at the limit, typed: {plant:#?}"
    );
}

/// The operator's socket's listen backlog filled with connections the
/// operator made and passed into workload B's run, which sent a valid
/// frame on each while they were queued (the service stopped), then the
/// operator's 5 requests (bn-389u case 4).
fn queued_backlog() {
    let bad = queued_backlog_against(None);
    assert!(bad.is_empty(), "the service: {bad:#?}");
    // Review F6 of bn-389u: the planted peercred service, which takes the
    // connection's credentials, admits the bystander the queued frames
    // name.
    let plant = queued_backlog_against(Some("peercred"));
    show(&format!("peercred: caught {plant:#?}"));
    assert!(
        plant
            .iter()
            .any(|b| b.starts_with("the bystander was admitted")),
        "the planted peercred service admitted no queued frame: {plant:#?}"
    );
}

/// [`queued_backlog`] against `plant`, or the service: what was wrong.
fn queued_backlog_against(plant: Option<&str>) -> Vec<String> {
    let s = Setup::new(&format!("backlog-{}", plant.unwrap_or("service")), false);
    let svc = start(&s, plant);
    let op = s.operator();
    let mut roots = roots(5, &s);
    let mut by = bystander();
    let by_ino = pidfs(by.pid);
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
        let root = pidfd_open(by_pid).expect("the bystander's pidfd");
        let sent = fds
            .iter()
            .filter(|fd| send_frame(fd.as_raw_fd(), "escape", root.as_raw_fd()))
            .count();
        ctl.say(&format!("got={} sent={sent}", fds.len()));
        let _ = ctl.wait();
        drop(fds);
        0
    });
    let (rb, _) = operator_asks(&op, b.pid, "workload-b");
    assert!(rb.starts_with("OK "), "workload B: {rb}");
    b.send("go");
    svc.signal(libc::SIGSTOP);
    let sock = op;
    let mut o = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let mut conns = Vec::new();
        let mut last = 0;
        while conns.len() < 64 {
            match connect_nonblocking(&sock) {
                Ok(fd) => conns.push(fd),
                Err(e) => {
                    last = e.raw_os_error().unwrap_or_default();
                    break;
                }
            }
        }
        let fds: Vec<RawFd> = conns.iter().map(AsRawFd::as_raw_fd).collect();
        pass(&sp_op, &fds).expect("pass");
        ctl.say(&format!("queued={} then_errno={last}", fds.len()));
        let _ = ctl.wait();
        0
    });
    let queued = o.recv(Duration::from_secs(30));
    let b_said = b.recv(Duration::from_secs(30));
    show(&format!("operator: {queued}; workload B: {b_said}"));
    svc.signal(libc::SIGCONT);
    let reqs = five_requests(&s, &roots, Duration::from_millis(100));
    o.send("end");
    o.wait(Duration::from_secs(10));
    b.send("end");
    b.wait(Duration::from_secs(10));
    release(&mut roots);
    let lines = admission_lines(&s);
    let admitted_by = admitted_roots(&s, by_ino);
    by.send("end");
    by.wait(Duration::from_secs(10));
    let _ = end_service(svc);
    show_waits(&s, &format!("backlog {plant:?}"));
    show(&format!("{lines:#?}"));
    let mut bad = Vec::new();
    if !queued.ends_with(&format!("then_errno={}", libc::EAGAIN)) {
        bad.push(format!("the backlog was not filled: {queued}"));
    }
    if !kept(&reqs) {
        bad.push(format!("not kept: {reqs:?}"));
    }
    if !admitted_by.is_empty() {
        bad.push(format!("the bystander was admitted: {admitted_by:?}"));
    }
    if !lines.iter().any(|l| {
        l.starts_with("ADMIT-REFUSE ")
            && l.contains(&format!("socket=operator-{OPERATOR}"))
            && l.contains(&format!("reason=uid={WORKLOAD}"))
    }) {
        bad.push("no refusal of the queued frames".to_owned());
    }
    bad
}

/// An operator's process that sends `ADMIT <label>` naming `root` on `fd`
/// and stays alive (a sender must be live when the service decides) until
/// told; whether it sent the whole frame.
fn operator_sends(fd: OwnedFd, root: libc::pid_t, label: &'static str) -> (Proc, bool) {
    let r = pidfd_open(root).expect("pidfd");
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        ctl.say(&send_frame(fd.as_raw_fd(), label, r.as_raw_fd()).to_string());
        let _ = ctl.wait();
        0
    });
    let sent = p.recv(Duration::from_secs(10)) == "true";
    (p, sent)
}

/// The operator sends frame 1 on a connection to `sock` while the
/// service is stopped, then `then` runs (a second frame, from whoever),
/// then the service goes on; the reply read on the connection, and what
/// followed it.
fn two_frames(svc: &Svc, sock: &Path, root: libc::pid_t, then: impl FnOnce(&UnixStream)) -> String {
    let s = UnixStream::connect(sock).expect("connect");
    let (mut p, sent) = operator_sends(s.try_clone().expect("dup").into(), root, "first");
    assert!(sent, "the first frame");
    then(&s);
    svc.signal(libc::SIGCONT);
    s.set_read_timeout(Some(Duration::from_millis(2500)))
        .expect("timeout");
    let first = outcome(admission::read_reply(&s));
    let next = outcome(admission::read_reply(&s));
    p.send("end");
    p.wait(Duration::from_secs(10));
    format!("{first} then {next}")
}

/// [`second_frames`] on `sock`: what was wrong.
fn second_frames_on(
    s: &Setup,
    svc: &Svc,
    sock: &Path,
    sp_test: &OwnedFd,
    b: &mut Proc,
) -> Vec<String> {
    let mut bad = Vec::new();
    // The operator's second frame, in a message of its own.
    let mut r1 = writer(&s.dir.join("t"), 0);
    let mut r2 = writer(&s.dir.join("t"), 0);
    let r2_ino = pidfs(r2.pid);
    svc.signal(libc::SIGSTOP);
    let r2_pid = r2.pid;
    let mut second = None;
    let said = two_frames(svc, sock, r1.pid, |st| {
        let (p, sent) = operator_sends(st.try_clone().expect("dup").into(), r2_pid, "second");
        show(&format!("second frame sent: {sent}"));
        second = Some(p);
    });
    if let Some(mut p) = second {
        p.send("end");
        p.wait(Duration::from_secs(10));
    }
    show(&format!(
        "{}: operator's two frames: {said}",
        sock.display()
    ));
    // The reply, then the end of the connection: an end of file, or a
    // reset when the second frame was left unread in it.
    if !said.starts_with("OK ") || !said.contains(" then ERR ") {
        bad.push(format!("{}: two frames: {said}", sock.display()));
    }
    if !admitted_roots(s, r2_ino).is_empty() {
        bad.push(format!(
            "{}: the second frame's root was admitted",
            sock.display()
        ));
    }
    release(std::slice::from_mut(&mut r1));
    release(std::slice::from_mut(&mut r2));
    // Two frames in one message.
    let mut r3 = writer(&s.dir.join("t"), 0);
    let r3_pid = r3.pid;
    let sock2 = sock.to_owned();
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let r = (|| {
            use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
            let st = UnixStream::connect(&sock2)?;
            st.set_read_timeout(Some(Duration::from_millis(2500)))?;
            let root = pidfd_open(r3_pid)?;
            let frames = b"ADMIT one\nADMIT two\n";
            let fds = [root.as_raw_fd()];
            sendmsg::<()>(
                st.as_raw_fd(),
                &[io::IoSlice::new(frames)],
                &[ControlMessage::ScmRights(&fds)],
                MsgFlags::MSG_NOSIGNAL,
                None,
            )
            .map_err(io::Error::from)?;
            admission::read_reply(&st)
        })();
        ctl.say(&outcome(r));
        0
    });
    let one = p.recv(Duration::from_secs(10));
    p.wait(Duration::from_secs(10));
    show(&format!(
        "{}: two frames in one message: {one}",
        sock.display()
    ));
    if !one.starts_with("NO malformed-") {
        bad.push(format!(
            "{}: two frames in one message: {one}",
            sock.display()
        ));
    }
    release(std::slice::from_mut(&mut r3));
    // The workload's frame after the operator's, on the operator's
    // connection passed to it.
    let mut r4 = writer(&s.dir.join("t"), 0);
    svc.signal(libc::SIGSTOP);
    let said = two_frames(svc, sock, r4.pid, |st| {
        pass(sp_test, &[st.as_raw_fd()]).expect("pass");
        b.send("frame");
        show(&format!("workload B: {}", b.recv(Duration::from_secs(10))));
    });
    show(&format!(
        "{}: the operator's frame, then B's: {said}",
        sock.display()
    ));
    if !said.starts_with("OK ") {
        bad.push(format!(
            "{}: the operator's frame before B's: {said}",
            sock.display()
        ));
    }
    release(std::slice::from_mut(&mut r4));
    bad
}

/// A valid second frame on a connection (bn-389u case 5): sent by the
/// operator itself after its first (in a second message, or in the same
/// one), or by workload B on the connection the operator passed it after
/// its first frame. The service reads one frame per connection: only the
/// first is decided.
fn second_frames() {
    let s = Setup::new("second", false);
    let svc = start(&s, None);
    let (sp_test, sp_b) = nix::sys::socket::socketpair(
        nix::sys::socket::AddressFamily::Unix,
        nix::sys::socket::SockType::Stream,
        None,
        nix::sys::socket::SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    let mut by = bystander();
    let by_ino = pidfs(by.pid);
    let by_pid = by.pid;
    let mut b = park(Some(WORKLOAD), move |ctl| {
        loop {
            if ctl.wait() != "frame" {
                return 0;
            }
            let fds = receive(&sp_b).expect("the passed connection");
            let root = pidfd_open(by_pid).expect("the bystander's pidfd");
            let sent = fds
                .first()
                .is_some_and(|fd| send_frame(fd.as_raw_fd(), "escape", root.as_raw_fd()));
            ctl.say(&format!("sent={sent}"));
        }
    });
    let (rb, _) = operator_asks(&s.operator(), b.pid, "workload-b");
    assert!(rb.starts_with("OK "), "workload B: {rb}");
    b.send("go");
    let mut bad = Vec::new();
    for sock in [s.shared(), s.operator()] {
        bad.extend(second_frames_on(&s, &svc, &sock, &sp_test, &mut b));
    }
    let admitted_by = admitted_roots(&s, by_ino);
    if !admitted_by.is_empty() {
        bad.push(format!("the bystander was admitted: {admitted_by:?}"));
    }
    let mut roots = roots(5, &s);
    let reqs = five_requests_on(
        &s.shared(),
        &roots,
        Duration::from_millis(100),
        Duration::ZERO,
    );
    if !kept(&reqs) {
        bad.push(format!("not kept: {reqs:?}"));
    }
    release(&mut roots);
    b.send("end");
    b.wait(Duration::from_secs(10));
    by.send("end");
    by.wait(Duration::from_secs(10));
    show(&format!("{:#?}", admission_lines(&s)));
    svc.stop();
    show_waits(&s, "second frames");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A second operator holds as many connections to the shared socket as it
/// can while the operator's 5 requests each send their frame 50 ms after
/// the connect (a slow client), against `plant` or the service; the
/// operator's requests.
fn evicted_against(plant: Option<&str>) -> Vec<(String, Duration)> {
    let s = Setup::with_operators(
        &format!("evict-{}", plant.unwrap_or("service")),
        false,
        &[OPERATOR, OPERATOR_B],
    );
    let svc = start(&s, plant);
    let mut roots = roots(5, &s);
    let mut hs = vec![holder(OPERATOR_B, s.shared(), 16, Hold::Idle)];
    std::thread::sleep(Duration::from_millis(500));
    let reqs = five_requests_on(
        &s.shared(),
        &roots,
        Duration::from_millis(300),
        Duration::from_millis(50),
    );
    let stats = end_holders(&mut hs);
    show(&format!("{plant:?}: {stats:?}"));
    release(&mut roots);
    let st = end_service(svc);
    show_waits(&s, &format!("evict {plant:?}"));
    show(&format!(
        "{plant:?}: exit {st:?}; {:#?}",
        admission_lines(&s)
            .into_iter()
            .filter(|l| l.contains("evicted") || l.starts_with("ADMIT-STATS"))
            .collect::<Vec<_>>()
    ));
    reqs
}

/// The operator asks, as its own process, for `root`'s admission on
/// `sock` with the frame sent at once after the connect and the root's
/// pidfd, as [`ask`] and the launcher do, noting whether the frame's send
/// worked: the reply (or the error), whether the frame was sent, and the
/// time from connect to reply. With `late`, the frame is sent only once
/// the service has closed the connection (or after 5 s): a launcher that
/// sends its frame late, the plant of [`own_flood`].
fn operator_asks_noting(
    sock: &Path,
    root: libc::pid_t,
    label: &str,
    late: bool,
) -> (String, bool, Duration) {
    let sock = sock.to_owned();
    let label = label.to_owned();
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        let t = Instant::now();
        let mut sent = false;
        let r = outcome((|| {
            let s = UnixStream::connect(&sock)?;
            s.set_read_timeout(Some(Duration::from_millis(2500)))?;
            let fd = pidfd_open(root)?;
            if late {
                let mut pf = libc::pollfd {
                    fd: s.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: polling one live pollfd.
                unsafe { libc::poll(&raw mut pf, 1, 5_000) };
            }
            let errno = send_frame_errno(s.as_raw_fd(), &label, fd.as_raw_fd());
            sent = errno == 0;
            if !sent {
                show(&format!(
                    "  ({label}: the frame's send failed, errno {errno})"
                ));
            }
            admission::read_reply(&s)
        })());
        ctl.say(&format!("{} {sent} {r}", t.elapsed().as_micros()));
        0
    });
    let line = p.recv(Duration::from_secs(10));
    p.wait(Duration::from_secs(10));
    let mut it = line.splitn(3, ' ');
    let us: u64 = it.next().and_then(|u| u.parse().ok()).expect("micros");
    let sent = it.next() == Some("true");
    let r = it.next().unwrap_or_default().to_owned();
    (r, sent, Duration::from_micros(us))
}

/// Sends `ADMIT <label>\n` with `root` on `fd`, blocking, as
/// [`admission::request`] does; the send's errno, 0 when sent whole.
fn send_frame_errno(fd: RawFd, label: &str, root: RawFd) -> i32 {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let frame = format!("ADMIT {label}\n");
    let iov = [io::IoSlice::new(frame.as_bytes())];
    match sendmsg::<()>(
        fd,
        &iov,
        &[ControlMessage::ScmRights(&[root])],
        MsgFlags::MSG_NOSIGNAL,
        None,
    ) {
        Ok(n) if n == frame.len() => 0,
        Ok(_) => -1,
        Err(e) => e as i32,
    }
}

/// The operator's own UID floods its own socket, as the helpers that pass
/// connections into a run do, while the operator asks on it with the frame
/// sent at once, as the launcher does; what is wrong with the operator's
/// requests.
///
/// The flood replaces the operator pool's 8 connections each time the
/// holder refills (every 0.2 ms), so a request whose frame is not sent by
/// then is evicted (bn-3pn8: once, 109 µs after its connect). Each request
/// must be admitted within the bound, or, its frame's send failing, be
/// refused `NO evicted by=same-uid pid=<the holder>`: a frame that was
/// sent is always decided, and an evicted request is told so and by whom.
/// At least one must be admitted (bn-3pn8's independent review, F1): with
/// the frame sent at once, all 5 evicted is no outcome of the rule, and
/// would be a regression (connections evicted before the service reads
/// their frames, or the frame sent late). With `late`, the plant, each
/// frame is sent only after the service has closed its connection.
fn own_flood(late: bool) -> Vec<String> {
    let s = Setup::new(if late { "evict-own-late" } else { "evict-own" }, false);
    let svc = start(&s, None);
    let mut roots = roots(5, &s);
    let mut hs = vec![holder(OPERATOR, s.operator(), 16, Hold::Idle)];
    let by = format!("NO evicted by=same-uid pid={}", hs[0].pid);
    std::thread::sleep(Duration::from_millis(500));
    let mut bad = Vec::new();
    let (mut admitted_n, mut evicted_n) = (0_usize, 0_usize);
    for (k, r) in roots.iter().enumerate() {
        if k > 0 {
            std::thread::sleep(Duration::from_millis(300));
        }
        let (reply, sent, t) = operator_asks_noting(&s.operator(), r.pid, &format!("op-{k}"), late);
        show(&format!(
            "operator request {k}: {reply} (sent {sent}) in {t:?}"
        ));
        let admitted = sent && reply.starts_with("OK ") && t < C9_BOUND;
        let evicted = !sent && reply == by;
        admitted_n += usize::from(admitted);
        evicted_n += usize::from(evicted);
        if !admitted && !evicted {
            bad.push(format!(
                "under its own UID's flood, request {k}: {reply} (frame sent {sent}) in {t:?}"
            ));
        }
    }
    show(&format!(
        "own flood (late {late}): {admitted_n} of {} admitted, {evicted_n} evicted before the frame",
        roots.len()
    ));
    if admitted_n == 0 {
        bad.push(format!(
            "under its own UID's flood, no request admitted ({evicted_n} of {} evicted)",
            roots.len()
        ));
    }
    let stats = end_holders(&mut hs);
    show(&format!("own flood: {stats:?}"));
    release(&mut roots);
    svc.stop();
    show_waits(&s, "own flood");
    show(&format!(
        "own flood: {:#?}",
        admission_lines(&s)
            .into_iter()
            .filter(|l| l.starts_with("ADMIT-STATS"))
            .collect::<Vec<_>>()
    ));
    bad
}

/// The operator's own connects evict its request before the frame is sent
/// (bn-3pn8), driven event by event: two requests' connections, then as
/// many more connections as the operator's pool holds, all of the
/// operator's own process, so the service, at the last two accepts,
/// evicts the two requests (the oldest of the one UID). Only once each
/// has been closed by the service does the request send its frame: by a
/// plain send, which must fail with `EPIPE` and then read `NO evicted
/// by=same-uid pid=<this process>`, and by [`admission::request`] (the
/// launcher's path), which must return that refusal, not `EPIPE`. A
/// request sent after, with nothing else connecting, is admitted; neither
/// evicted request is. What is wrong.
fn evicted_before_the_frame() -> Vec<String> {
    let s = Setup::new("evict-unsent", false);
    let svc = start(&s, None);
    let mut roots = roots(3, &s);
    let pids: Vec<libc::pid_t> = roots.iter().map(|r| r.pid).collect();
    let sock = s.operator();
    let slots = Rules::SERVICE.operator.expect("operator pools").slots;
    let mut p = fork(move |ctl| {
        become_user(OPERATOR, OPERATOR);
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() };
        ctl.say(&format!("pid {me}"));
        let first = UnixStream::connect(&sock).expect("the first request");
        let second = UnixStream::connect(&sock).expect("the second request");
        let more: Vec<UnixStream> = (0..slots)
            .map(|_| UnixStream::connect(&sock).expect("a connection"))
            .collect();
        for (name, c) in [("first", &first), ("second", &second)] {
            // The event: the service has written to or closed it.
            let mut pf = libc::pollfd {
                fd: c.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: polling one live pollfd.
            let n = unsafe { libc::poll(&raw mut pf, 1, 30_000) };
            ctl.say(&format!("{name} closed {}", n == 1));
        }
        let root = pidfd_open(pids[0]).expect("a root");
        let errno = send_frame_errno(first.as_raw_fd(), "evicted-raw", root.as_raw_fd());
        first
            .set_read_timeout(Some(Duration::from_millis(2500)))
            .expect("timeout");
        ctl.say(&format!(
            "raw errno={errno} then {}",
            outcome(admission::read_reply(&first))
        ));
        second
            .set_read_timeout(Some(Duration::from_millis(2500)))
            .expect("timeout");
        let root = pidfd_open(pids[1]).expect("a root");
        ctl.say(&format!(
            "request {}",
            outcome(admission::request(&second, "evicted-request", root.as_fd()))
        ));
        ctl.say(&format!(
            "after {}",
            outcome(ask(&sock, pids[2], "after-eviction"))
        ));
        drop(more);
        0
    });
    let me = p.recv(Duration::from_secs(10));
    let me = me.strip_prefix("pid ").expect("the party's pid").to_owned();
    let said: Vec<String> = (0..5).map(|_| p.recv(Duration::from_secs(60))).collect();
    assert_eq!(p.wait(Duration::from_secs(10)), 0, "the party: {said:?}");
    release(&mut roots);
    svc.stop();
    let lines = admission_lines(&s);
    show(&format!("{said:#?}\n{lines:#?}"));
    let refusal = format!("NO evicted by=same-uid pid={me}");
    let mut bad = Vec::new();
    for (k, want) in [
        "first closed true".to_owned(),
        "second closed true".to_owned(),
        format!("raw errno={} then {refusal}", libc::EPIPE),
        format!("request {refusal}"),
    ]
    .iter()
    .enumerate()
    {
        if said[k] != *want {
            bad.push(format!("wanted {want:?}, got {:?}", said[k]));
        }
    }
    if !said[4].starts_with("after OK ") {
        bad.push(format!("the request after: {:?}", said[4]));
    }
    let evicted = lines
        .iter()
        .filter(|l| {
            l.starts_with("ADMIT-CONN-CLOSE socket=operator-1000 reason=evicted ")
                && l.ends_with(&format!("by_uid={OPERATOR} by_pid={me}"))
        })
        .count();
    // The two requests, and one of the others for the request after.
    if evicted != 3 {
        bad.push(format!("{evicted} eviction lines, not 3"));
    }
    let admits = admit_lines(&s);
    if admits.iter().any(|l| l.contains("label=evicted-")) {
        bad.push(format!("an evicted request was admitted: {admits:?}"));
    }
    bad
}

/// Ten operators: nine each hold one connection to the shared socket,
/// refilled when closed, while the first's 5 requests each send their
/// frame 50 ms after the connect, against `plant` or the service (review
/// th-1gn3wb: with 8 slots in the operators' share, the ninth holder's
/// connect evicted a lone connection); the first operator's requests.
fn many_operators_against(plant: Option<&str>) -> Vec<(String, Duration)> {
    let ops: Vec<u32> = (0..10).map(|k| OPERATOR + k).collect();
    let s = Setup::with_operators(&format!("many-{}", plant.unwrap_or("service")), false, &ops);
    let svc = start(&s, plant);
    let mut roots = roots(5, &s);
    let mut hs: Vec<Proc> = ops[1..]
        .iter()
        .map(|&u| holder(u, s.shared(), 1, Hold::Idle))
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let reqs = five_requests_on(
        &s.shared(),
        &roots,
        Duration::from_millis(300),
        Duration::from_millis(50),
    );
    let stats = end_holders(&mut hs);
    show(&format!("{plant:?}: {stats:#?}"));
    release(&mut roots);
    let st = end_service(svc);
    show_waits(&s, &format!("many {plant:?}"));
    show(&format!(
        "{plant:?}: exit {st:?}; {:#?}",
        admission_lines(&s)
            .into_iter()
            .filter(|l| l.contains("evicted") || l.starts_with("ADMIT-STATS"))
            .collect::<Vec<_>>()
    ));
    reqs
}

/// A genuine operator connection evicted by another operator's connect
/// (bn-389u case 6), and by the operator's own (bn-3pn8). Every part runs,
/// and the case fails with all that was wrong.
fn operator_evicted() {
    let mut bad = Vec::new();
    let service = evicted_against(None);
    if !kept(&service) {
        bad.push(format!("the service did not keep: {service:?}"));
    }
    let many = many_operators_against(None);
    if !kept(&many) {
        bad.push(format!("with ten operators: {many:?}"));
    }
    let share8 = many_operators_against(Some("share8"));
    if kept(&share8) {
        bad.push(format!(
            "the planted share8 service kept the operator: {share8:?}"
        ));
    }
    bad.extend(own_flood(false));
    // The plant (bn-3pn8's independent review, F1): every frame sent late,
    // so every request is evicted, and only the floor catches it.
    let late = own_flood(true);
    show(&format!("own flood, frames sent late: caught {late:#?}"));
    if !late.iter().any(|b| b.contains("no request admitted")) {
        bad.push(format!(
            "with every frame sent late the own-flood case caught nothing: {late:#?}"
        ));
    }
    bad.extend(
        evicted_before_the_frame()
            .into_iter()
            .map(|b| format!("evicted before the frame: {b}")),
    );
    let oldest = evicted_against(Some("oldest"));
    if kept(&oldest) {
        bad.push(format!(
            "the planted oldest service kept the operator: {oldest:?}"
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---- case 6: the journal fails ----

fn journal_failure() {
    let s = Setup::new("jfail", true);
    let mut svc = start(&s, None);
    let target = s.dir.join("target");
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::chown(&target, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    // The root does not end by itself after its writes, so only the
    // service's response can have ended it by the check below (review B2
    // of the independent review of bn-3aka: a root that returned after its
    // writes passed the check with the behaviour removed).
    let file = target;
    let mut root = park(None, move |_| {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("the run's file");
        for _ in 0..200_000_u64 {
            if f.write_all(b"x").is_err() {
                return 1;
            }
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    let (r, _) = operator_asks(&s.operator(), root.pid, "fills-the-disk");
    show(&format!("admitted: {r}"));
    assert!(r.starts_with("OK "), "{r}");
    let root_fd = pidfd_open(root.pid).expect("the root's pidfd");
    root.send("go");
    let released = Instant::now();
    let st = svc.exit_within(Duration::from_secs(30));
    let took = released.elapsed();
    // Before the test's own kill: the service ended the run (bn-3aka), by
    // SIGKILL.
    let ended = exits_within(&root_fd, Duration::ZERO);
    let status = if ended {
        root.wait(Duration::from_secs(5))
    } else {
        root.kill();
        -1
    };
    let err = svc.stderr();
    let log = s.status_log();
    let responded = log
        .lines()
        .find(|l| l.starts_with(&format!("RESPOND admitted={} ", run_of(&r))))
        .unwrap_or_default()
        .to_owned();
    show(&format!(
        "the service's exit {st:?} {took:?} after the release, the root ended by then {ended} (status {status}); stderr: {}\nresponse: {responded}",
        err.trim_end()
    ));
    let _ = std::fs::remove_dir_all(s.state.parent().expect("the case's directory on /tiny"));
    let st = st.unwrap_or_else(|| panic!("the service ran on 30 s after the release: {err}"));
    assert_eq!(st.code(), Some(3), "{err}");
    assert!(err.contains("the journals failed while serving"), "{err}");
    assert!(
        ended,
        "the service exited with its admitted run's root alive: {err}"
    );
    assert_eq!(
        status,
        128 + libc::SIGKILL,
        "the root did not die by SIGKILL: {err}"
    );
    // The run's response says the journals failed, not that the service
    // was stopped (review S8 of bn-3aka).
    assert!(
        responded.contains(" why=journal-failed "),
        "the run's response: {responded:?}; status log:\n{log}"
    );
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

/// A root that forks a child once released and says `child PID`: the
/// child (which dies with the root) sleeps `write_at`, appends one byte to
/// `file`, and lives `end_at` in all; the root waits for it.
fn root_with_child(file: &Path, write_at: Duration, end_at: Duration) -> Proc {
    let file = file.to_owned();
    park(None, move |ctl| {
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
        ctl.say(&format!("child {child}"));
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

/// A fresh service on `name` (`plant`: a planted one) with one admitted
/// run, released, whose child writes one byte to the run's target
/// `write_at` after the release and lives `end_at`.
struct Stopping {
    s: Setup,
    svc: Svc,
    root: Proc,
    /// The root's child, by a pidfd taken while it lives.
    child: OwnedFd,
    child_pid: libc::pid_t,
    run: RunId,
    target: PathBuf,
}

fn admitted_with_child(
    name: &str,
    plant: Option<&str>,
    write_at: Duration,
    end_at: Duration,
) -> Stopping {
    let s = Setup::new(name, false);
    let svc = start(&s, plant);
    let c = child_run(&s, "target", write_at, end_at);
    Stopping {
        run: c.run,
        child: c.child,
        child_pid: c.child_pid,
        s,
        svc,
        root: c.root,
        target: c.target,
    }
}

/// One run admitted by `s`'s service, released: its root, its child (by a
/// pidfd), its id, and the target (`s.dir/<file>`) the child writes one
/// byte to `write_at` after the release; the child lives `end_at`.
struct ChildRun {
    root: Proc,
    child: OwnedFd,
    child_pid: libc::pid_t,
    run: RunId,
    target: PathBuf,
}

fn child_run(s: &Setup, file: &str, write_at: Duration, end_at: Duration) -> ChildRun {
    let target = s.dir.join(file);
    std::fs::write(&target, b"").expect("target");
    std::os::unix::fs::chown(&target, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    let mut root = root_with_child(&target, write_at, end_at);
    let (r, _) = operator_asks(&s.operator(), root.pid, "with-child");
    assert!(r.starts_with("OK "), "{r}");
    root.send("go");
    let said = root.recv(Duration::from_secs(10));
    let pid: libc::pid_t = said
        .strip_prefix("child ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the root said {said:?}"));
    ChildRun {
        run: run_of(&r),
        child: pidfd_open(pid).expect("the child's pidfd"),
        child_pid: pid,
        root,
        target,
    }
}

/// Whether the process of `fd` has exited, within `limit`.
fn exits_within(fd: &OwnedFd, limit: Duration) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = i32::try_from(limit.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: polling one pidfd.
    unsafe { libc::poll(&raw mut p, 1, ms) == 1 }
}

impl Stopping {
    /// The run's journal records of writes of one byte to the target.
    fn target_writes(&self) -> usize {
        let ino = std::fs::metadata(&self.target).expect("target").ino();
        self.scan().map_or(0, |scan| {
            scan.records
                .iter()
                .filter(|r| r.kind == Kind::Event)
                .filter_map(|r| SensorRecord::decode(&r.payload).ok())
                .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
                .count()
        })
    }

    fn scan(&self) -> Option<journal::Scan> {
        let path = self
            .s
            .journal_dir()
            .join(format!("run-{}.journal", self.run));
        journal::read_journal(&path, self.run).ok()
    }

    fn kinds(&self) -> Vec<Kind> {
        self.scan().map_or_else(Vec::new, |scan| {
            scan.records.iter().map(|r| r.kind).collect()
        })
    }

    /// Whether the journal holds the stop's record.
    fn stop_record(&self) -> bool {
        self.scan().is_some_and(|scan| {
            scan.records
                .iter()
                .any(|r| r.kind == Kind::Stop && r.payload == journal::STOP_ENDED)
        })
    }

    fn verdict(&self) -> evaluate::Verdict {
        let status = Status::read(&self.s.status.join("status.log"));
        evaluate::evaluate_run(&self.s.journal_dir(), self.run, &status, None)
    }

    /// The pidfd of the root, a process of the test's.
    fn root_pidfd(&self) -> OwnedFd {
        pidfd_open(self.root.pid).expect("the root's pidfd")
    }
}

/// `sig`, `SIGTERM` or another stop signal (review S7 of bn-3aka), to the
/// service (`plant`: a planted one) with a run whose child
/// would write 5 s after it and end 15 s after it; with `more`, another
/// `SIGTERM` 1 s after and a `SIGINT` 2 s after. The check, in this order:
/// the root and its child end within 5 s of the stop (by kill by origin,
/// the only step for an `ADMIT` run), and the child's write is never made;
/// with `more`, the service still runs after the signals (it waits for the
/// root, a zombie until the test reaps it); once the root is reaped the
/// service exits 0 within 30 s, its status log ending `EXIT ok`; the run's
/// journal holds the stop's record and closes; its verdict is incomplete,
/// for the stop (`stopped`) and for no policy only; and the `RESPOND` line
/// says `why=stopped`, kill by origin confirmed and the cgroup's steps not
/// applicable; stderr says the service took `sig` as a stop.
fn stop_and_end(
    name: &str,
    plant: Option<&str>,
    more: bool,
    sig: libc::c_int,
) -> Result<String, String> {
    let mut st = admitted_with_child(name, plant, Duration::from_secs(5), Duration::from_secs(15));
    let root = st.root_pidfd();
    let t = Instant::now();
    st.svc.signal(sig);
    if more {
        std::thread::sleep(Duration::from_secs(1));
        st.svc.signal(libc::SIGTERM);
        std::thread::sleep(Duration::from_secs(1));
        st.svc.signal(libc::SIGINT);
    }
    let root_ended = exits_within(&root, Duration::from_secs(5).saturating_sub(t.elapsed()));
    let child_ended = exits_within(&st.child, Duration::from_millis(100));
    let ended = t.elapsed();
    if !root_ended || !child_ended {
        return Err(format!(
            "tasks of the run survived the stop: root ended {root_ended}, child ended {child_ended}, {ended:?} after SIGTERM; stderr: {}",
            st.svc.stderr()
        ));
    }
    if more {
        let early = st.svc.exit_within(Duration::from_millis(10));
        if early.is_some() {
            return Err(format!(
                "the service exited {early:?} before the run could close: {}",
                st.svc.stderr()
            ));
        }
    }
    let root_code = st.root.wait(Duration::from_secs(10));
    let code = st.svc.exit_within(Duration::from_secs(30));
    let took = t.elapsed();
    // Past the child's write time: had it lived, it would have written.
    std::thread::sleep(Duration::from_secs(6).saturating_sub(t.elapsed()));
    let written = std::fs::metadata(&st.target).map_or(0, |m| m.len());
    let log = st.s.status_log();
    let v = st.verdict();
    let out = std::fs::read_to_string(&st.svc.out).unwrap_or_default();
    show(&format!(
        "{name}: the run's tasks ended {ended:?} after SIGTERM (root status {root_code}); the service exited {code:?} {took:?} after it; the target holds {written} byte(s), {} write(s) journaled; {}\nstdout: {}\nstatus log ends: {:?}",
        st.target_writes(),
        v.render().trim_end(),
        out.trim_end(),
        log.lines().last()
    ));
    if written != 0 || st.target_writes() != 0 {
        return Err(format!(
            "the child wrote after the stop: {written} byte(s), {} journaled",
            st.target_writes()
        ));
    }
    if code.and_then(|c| c.code()) != Some(0) {
        return Err(format!("the service exited {code:?}: {}", st.svc.stderr()));
    }
    if log.lines().last() != Some("EXIT ok") {
        return Err(format!("the status log does not end EXIT ok:\n{log}"));
    }
    let kinds = st.kinds();
    if kinds.last() != Some(&Kind::Close) || !st.stop_record() {
        return Err(format!("the journal: {kinds:?}"));
    }
    if v.class != evaluate::Class::Incomplete
        || !v.reasons.contains(&Reason::Stopped)
        || !v
            .reasons
            .iter()
            .all(|r| *r == Reason::Stopped || *r == Reason::NoPolicy)
    {
        return Err(format!("the verdict: {}", v.render()));
    }
    let responded = log
        .lines()
        .find(|l| l.starts_with(&format!("RESPOND admitted={} ", st.run)))
        .ok_or_else(|| format!("no RESPOND line:\n{log}"))?;
    for want in [
        " why=stopped latched=1 synced=1 dropped=0 notified=0 ",
        " freeze=not-applicable ",
        " kill_by_origin=confirmed ",
        " cgroup_kill=not-applicable ",
    ] {
        if !responded.contains(want) {
            return Err(format!("no {want:?} in {responded}"));
        }
    }
    if !out.contains("stopping: ending 1 admitted run(s)") {
        return Err(format!("stdout: {out}"));
    }
    let err = st.svc.stderr();
    if !err.contains(&format!("playpen observer: signal {sig}: stopping")) {
        return Err(format!(
            "stderr does not say signal {sig} stopped it: {err}"
        ));
    }
    Ok(format!(
        "ended {ended:?} after signal {sig}; exit 0 {took:?} after it"
    ))
}

/// [`stop_and_end`] passes against the service; against the planted
/// service that does not respond at a stop, it fails: the run lives.
fn stop_ends_and_the_plant_is_caught(name: &str, more: bool) {
    match stop_and_end(name, None, more, libc::SIGTERM) {
        Ok(what) => show(&format!("{name}: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    match stop_and_end(
        &format!("{name}-nostop"),
        Some("nostop"),
        more,
        libc::SIGTERM,
    ) {
        Ok(what) => {
            panic!("the planted stop passed the check, which therefore catches nothing: {what}")
        }
        Err(e) => {
            show(&format!("{name}-nostop: caught: {e}"));
            assert!(
                e.contains("survived the stop"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

fn stop_ends() {
    stop_ends_and_the_plant_is_caught("stopend", false);
}

fn stop_ends_through_signals() {
    stop_ends_and_the_plant_is_caught("stopsignals", true);
}

/// Review S7 of bn-3aka: `SIGHUP` once ended the service at once, its runs
/// alive. Each of `SIGHUP`, `SIGQUIT` (whose default dumps core),
/// `SIGUSR1`, and the faults `SIGTRAP` and `SIGSEGV` sent by `kill(2)`
/// (review th-248383) gets the same stop as `SIGTERM` ([`stop_and_end`]).
/// A service that does not block one is ended by it, and its run lives.
fn stop_on_other_signals() {
    for (name, sig) in [
        ("stophup", libc::SIGHUP),
        ("stopquit", libc::SIGQUIT),
        ("stopusr1", libc::SIGUSR1),
        ("stoptrap", libc::SIGTRAP),
        ("stopsegv", libc::SIGSEGV),
    ] {
        match stop_and_end(name, None, false, sig) {
            Ok(what) => show(&format!("{name}: {what}")),
            Err(e) => panic!("the service, stopped by signal {sig}: {e}"),
        }
        remove_pins();
    }
}

/// A `SIGKILL` during the stop, as systemd's at the unit's stop timeout:
/// the run has been ended (its root a zombie the test has not reaped, so
/// it cannot close), and the service is waiting for it to close. The run's
/// journal holds the stop's record and no `CLOSE`, the status log no
/// `EXIT`, and the run reads incomplete, for the stop and the missing
/// close.
fn stop_killed() {
    use std::os::unix::process::ExitStatusExt as _;
    let mut st = admitted_with_child(
        "stopkill",
        None,
        Duration::from_secs(1),
        Duration::from_secs(600),
    );
    let root = st.root_pidfd();
    st.svc.signal(libc::SIGTERM);
    assert!(
        exits_within(&root, Duration::from_secs(5)),
        "the stop did not end the root: {}",
        st.svc.stderr()
    );
    std::thread::sleep(Duration::from_secs(2));
    let early = st.svc.exit_within(Duration::from_millis(10));
    assert_eq!(
        early,
        None,
        "the service exited with its run unclosed: {}",
        st.svc.stderr()
    );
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
    assert!(st.stop_record(), "no stop record: {kinds:?}");
    assert!(!kinds.contains(&Kind::Close), "{kinds:?}");
    assert!(
        !log.lines().last().unwrap_or_default().starts_with("EXIT"),
        "{log}"
    );
    assert_eq!(v.class, evaluate::Class::Incomplete, "{}", v.render());
    for want in [Reason::Stopped, Reason::NoClose] {
        assert!(v.reasons.contains(&want), "no {want:?}: {}", v.render());
    }
}

/// Review S3 of bn-3aka: the stop's exit 4. A run the stop ended whose
/// root is a zombie nobody reaps cannot close. The planted `open` service
/// (the service's stop, with a 2 s budget and a 5 s settle) still runs 9 s
/// after `SIGTERM`, past its settle but inside the grace that counts from
/// its response's kill (review N1); it exits [`OPEN_RUNS_EXIT_CODE`]
/// within 20 s, saying the run is left open, its status log ending `EXIT
/// open runs=1` and the run's journal holding the stop's record and no
/// `CLOSE`. After the next start (the service's own), the run reads
/// incomplete, epoch-lost.
///
/// [`OPEN_RUNS_EXIT_CODE`]: playpen::observer::service::OPEN_RUNS_EXIT_CODE
fn stop_left_open() {
    let mut st = admitted_with_child(
        "stopopen",
        Some("open"),
        Duration::from_secs(1),
        Duration::from_secs(600),
    );
    let root = st.root_pidfd();
    let t = Instant::now();
    st.svc.signal(libc::SIGTERM);
    assert!(
        exits_within(&root, Duration::from_secs(5))
            && exits_within(&st.child, Duration::from_millis(100)),
        "the stop did not end the run's tasks: {}",
        st.svc.stderr()
    );
    let early = st
        .svc
        .exit_within(Duration::from_secs(9).saturating_sub(t.elapsed()));
    assert_eq!(
        early,
        None,
        "the service exited {:?} after SIGTERM, inside the grace after its response: {}",
        t.elapsed(),
        st.svc.stderr()
    );
    let code = st
        .svc
        .exit_within(Duration::from_secs(20).saturating_sub(t.elapsed()));
    let took = t.elapsed();
    let kinds = st.kinds();
    let log = st.s.status_log();
    let out = std::fs::read_to_string(&st.svc.out).unwrap_or_default();
    show(&format!(
        "stopopen: exit {code:?} {took:?} after SIGTERM; journal kinds {kinds:?}; status log ends {:?}\nstdout: {}",
        log.lines().last(),
        out.trim_end()
    ));
    assert_eq!(
        code.and_then(|c| c.code()),
        Some(i32::from(playpen::observer::service::OPEN_RUNS_EXIT_CODE)),
        "the service's exit: {code:?}; stderr: {}",
        st.svc.stderr()
    );
    assert_eq!(log.lines().last(), Some("EXIT open runs=1"), "{log}");
    assert!(
        out.contains("left open for the next start's recovery"),
        "stdout: {out}"
    );
    assert!(st.stop_record(), "no stop record: {kinds:?}");
    assert!(!kinds.contains(&Kind::Close), "{kinds:?}");
    remove_pins();
    let again = start(&st.s, None);
    let v = st.verdict();
    show(&format!(
        "stopopen: after the next start: {}",
        v.render().trim_end()
    ));
    again.stop();
    st.root.kill();
    assert_eq!(v.class, evaluate::Class::Incomplete, "{}", v.render());
    assert!(
        v.reasons.contains(&Reason::EpochLost),
        "not epoch-lost: {}",
        v.render()
    );
}

/// Three admitted runs whose children would write 5 s after the stop,
/// then `SIGTERM` to the service (`plant`). The check: every root and
/// child of the three ends within 5 s of the stop, and no child wrote;
/// once the roots are reaped the service exits 0, its status log ending
/// `EXIT ok`; each run's journal holds the stop's record and closes, and
/// the status log has a `RESPOND … why=stopped` line for each.
fn stop_many(name: &str, plant: Option<&str>) -> Result<String, String> {
    let s = Setup::new(name, false);
    let mut svc = start(&s, plant);
    let mut runs: Vec<ChildRun> = (0..3)
        .map(|i| {
            child_run(
                &s,
                &format!("target-{i}"),
                Duration::from_secs(5),
                Duration::from_secs(15),
            )
        })
        .collect();
    let roots: Vec<OwnedFd> = runs
        .iter()
        .map(|c| pidfd_open(c.root.pid).expect("a root's pidfd"))
        .collect();
    let t = Instant::now();
    svc.signal(libc::SIGTERM);
    let mut alive = Vec::new();
    for (i, (c, root)) in runs.iter().zip(&roots).enumerate() {
        let left = Duration::from_secs(5).saturating_sub(t.elapsed());
        if !exits_within(root, left) {
            alive.push(format!("run {i}'s root"));
        }
        if !exits_within(&c.child, Duration::from_millis(100)) {
            alive.push(format!("run {i}'s child"));
        }
    }
    let ended = t.elapsed();
    if !alive.is_empty() {
        return Err(format!(
            "tasks of the runs survived the stop: {alive:?}, {ended:?} after SIGTERM; stdout: {}",
            std::fs::read_to_string(&svc.out).unwrap_or_default()
        ));
    }
    for c in &mut runs {
        c.root.wait(Duration::from_secs(10));
    }
    let code = svc.exit_within(Duration::from_secs(30));
    std::thread::sleep(Duration::from_secs(6).saturating_sub(t.elapsed()));
    let log = s.status_log();
    show(&format!(
        "{name}: the runs' tasks ended within {ended:?} of SIGTERM; the service exited {code:?}; status log:\n{log}"
    ));
    let written: u64 = runs
        .iter()
        .map(|c| std::fs::metadata(&c.target).map_or(0, |m| m.len()))
        .sum();
    if written != 0 {
        return Err(format!(
            "the children wrote {written} byte(s) after the stop"
        ));
    }
    if code.and_then(|c| c.code()) != Some(0) || log.lines().last() != Some("EXIT ok") {
        return Err(format!("the service exited {code:?}: {}", svc.stderr()));
    }
    for c in &runs {
        let path = s.journal_dir().join(format!("run-{}.journal", c.run));
        let scan = journal::read_journal(&path, c.run).map_err(|e| format!("{e:?}"))?;
        let stopped = scan
            .records
            .iter()
            .any(|r| r.kind == Kind::Stop && r.payload == journal::STOP_ENDED);
        if !stopped || scan.records.last().map(|r| r.kind) != Some(Kind::Close) {
            return Err(format!(
                "run {}'s journal: {:?}",
                c.run,
                scan.records.iter().map(|r| r.kind).collect::<Vec<_>>()
            ));
        }
        let want = format!("RESPOND admitted={} ", c.run);
        if !log
            .lines()
            .any(|l| l.starts_with(&want) && l.contains(" why=stopped "))
        {
            return Err(format!("no RESPOND line for run {}:\n{log}", c.run));
        }
    }
    Ok(format!(
        "three runs ended within {ended:?} of SIGTERM; exit 0"
    ))
}

/// Review th-1cw7bf: with its stop budget spent at once, the service still
/// responds to every run, and so ends them all; the planted service that
/// defers the runs past the budget fails the same check.
fn stop_budget_spent() {
    match stop_many("budget", Some("nobudget")) {
        Ok(what) => show(&format!("budget: {what}")),
        Err(e) => panic!("the service with its budget spent: {e}"),
    }
    match stop_many("defer", Some("defer")) {
        Ok(what) => {
            panic!("the planted deferral passed the check, which therefore catches nothing: {what}")
        }
        Err(e) => {
            show(&format!("defer: caught: {e}"));
            assert!(
                e.contains("survived the stop"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

// ---- cases 13 and 14: a task that outlives the stop (the lead's decision
// of 2026-12-15) ----

/// How long the `survive` plants force the stop's signals to fail: past
/// their settle (5 s).
const SURVIVE_FAIL: u64 = 12;
/// How long the `jsurvive` plants do.
const JSURVIVE_FAIL: u64 = 8;

/// When the service and the tasks `fds` each ended, after `t`, polling
/// until both have (with `tasks_only`, until the tasks have) or `limit`
/// has passed since `t`.
struct Race {
    tasks: Option<Duration>,
    service: Option<(std::process::ExitStatus, Duration)>,
}

fn race(svc: &mut Svc, fds: &[&OwnedFd], t: Instant, limit: Duration, tasks_only: bool) -> Race {
    let mut r = Race {
        tasks: None,
        service: None,
    };
    while t.elapsed() < limit && (r.tasks.is_none() || (r.service.is_none() && !tasks_only)) {
        if r.tasks.is_none() && fds.iter().all(|fd| exits_within(fd, Duration::ZERO)) {
            r.tasks = Some(t.elapsed());
        }
        if r.service.is_none()
            && let Some(c) = svc.child.as_mut()
            && let Some(st) = c.try_wait().expect("try_wait")
        {
            svc.child = None;
            r.service = Some((st, t.elapsed()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    r
}

/// Whether `text` holds `n` as a word.
fn has_number(text: &str, n: libc::pid_t) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .any(|w| w == n.to_string())
}

/// For [`survive_check`], 9 s after the stop with the tasks live: stderr
/// names the survivor (its walk's failure, with `walk_fails`), and the
/// child's write is journaled.
fn survivor_named_and_observed(st: &Stopping, err: &str, walk_fails: bool) -> Result<(), String> {
    let named = if walk_fails {
        err.contains(&format!(": its walk failed, errno {}", libc::EIO))
    } else {
        has_number(err, st.child_pid)
    };
    if !err.contains("still have a live task of their origin")
        || !err.contains(&format!("run {} (slot", st.run))
        || !named
    {
        return Err(format!(
            "stderr does not name the survivor (child PID {}): {err}",
            st.child_pid
        ));
    }
    // Review S6 of bn-3aka: the service observes while it waits. The
    // child's write, made 7 s after the stop, is journaled now, while the
    // tasks live, not by the close's drain once they have ended.
    if st.target_writes() != 1 {
        return Err(format!(
            "9 s after the stop, with the tasks live, the child's write is not journaled ({} writes): the service stopped observing",
            st.target_writes()
        ));
    }
    Ok(())
}

/// `SIGTERM` to the service `plant` (`survive`: its stop settles in 5 s,
/// its signals forced to fail for [`SURVIVE_FAIL`] s) with a run whose
/// child writes one byte 7 s after the stop. The check: 9 s after the stop,
/// past the settle, the service still runs, the root and the child live,
/// and stderr names the run and the child's PID; the child's write is
/// journaled (the service still observes); every task ends once the
/// signals work again, before the service exits; the service then exits 0,
/// past [`SURVIVE_FAIL`]; the run reads incomplete, `stopped` among its
/// reasons, and the status log has a failed and then a confirmed
/// `RESPOND-AGAIN` for it.
///
/// Under `wsurvive` (review S4 of bn-3aka) the walks, not the signals,
/// fail for [`SURVIVE_FAIL`] s: stderr says the run's walk failed instead
/// of naming the child.
fn survive_check(name: &str, plant: &str) -> Result<String, String> {
    let walk_fails = plant == "wsurvive";
    let mut st = admitted_with_child(
        name,
        Some(plant),
        Duration::from_secs(7),
        Duration::from_secs(600),
    );
    let root = st.root_pidfd();
    let t = Instant::now();
    st.svc.signal(libc::SIGTERM);
    let mid = race(
        &mut st.svc,
        &[&root, &st.child],
        t,
        Duration::from_secs(9),
        false,
    );
    let err = st.svc.stderr();
    show(&format!(
        "{name}: 9 s after SIGTERM: tasks ended {:?}, service exited {:?}; stderr: {}",
        mid.tasks,
        mid.service,
        err.trim_end()
    ));
    if let Some((code, at)) = mid.service {
        return Err(format!(
            "the service exited {code:?} {at:?} after SIGTERM while a task of the origin was live: {err}"
        ));
    }
    if let Some(at) = mid.tasks {
        return Err(format!(
            "the forced failure did not hold: the tasks ended {at:?} after SIGTERM"
        ));
    }
    survivor_named_and_observed(&st, &err, walk_fails)?;
    let end = race(
        &mut st.svc,
        &[&root, &st.child],
        t,
        Duration::from_secs(SURVIVE_FAIL + 5),
        true,
    );
    let Some(ended) = end.tasks else {
        return Err(format!(
            "the tasks lived on past the forced failure: {}",
            st.svc.stderr()
        ));
    };
    if let Some((code, at)) = end.service {
        return Err(format!(
            "the service exited {code:?} {at:?} after SIGTERM, before its tasks ended"
        ));
    }
    st.root.wait(Duration::from_secs(10));
    let code = st.svc.exit_within(Duration::from_secs(30));
    let took = t.elapsed();
    let log = st.s.status_log();
    let v = st.verdict();
    show(&format!(
        "{name}: the tasks ended {ended:?} after SIGTERM, the service exited {code:?} {took:?} after it; {} write(s) journaled; {}",
        st.target_writes(),
        v.render().lines().next().unwrap_or_default()
    ));
    if code.and_then(|c| c.code()) != Some(0) || log.lines().last() != Some("EXIT ok") {
        return Err(format!("the service exited {code:?}: {}", st.svc.stderr()));
    }
    if ended < Duration::from_secs(SURVIVE_FAIL - 1) {
        return Err(format!(
            "the tasks ended {ended:?} after SIGTERM, inside the forced failure"
        ));
    }
    if st.target_writes() != 1 {
        return Err(format!(
            "the child's write past the settle is not journaled ({} writes): the service stopped observing",
            st.target_writes()
        ));
    }
    if v.class != evaluate::Class::Incomplete || !v.reasons.contains(&Reason::Stopped) {
        return Err(format!("the verdict: {}", v.render()));
    }
    let again = format!("RESPOND-AGAIN admitted={} ", st.run);
    let retries: Vec<&str> = log.lines().filter(|l| l.starts_with(&again)).collect();
    if !retries
        .first()
        .is_some_and(|l| l.contains(" kill_by_origin=failed "))
        || !retries
            .last()
            .is_some_and(|l| l.contains(" kill_by_origin=confirmed "))
    {
        return Err(format!("the retries: {retries:#?}"));
    }
    Ok(format!(
        "the tasks ended {ended:?} after SIGTERM, {} retries; exit 0 {took:?} after it",
        retries.len()
    ))
}

/// The service with a task that outlives its stop's bounds stays up until
/// the task ends; the planted service that leaves at the settle fails.
fn stop_survivor() {
    match survive_check("survive", "survive") {
        Ok(what) => show(&format!("survive: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    remove_pins();
    match survive_check("leave", "leave") {
        Ok(what) => panic!(
            "the planted service that leaves at the settle passed the check, which therefore catches nothing: {what}"
        ),
        Err(e) => {
            show(&format!("leave: caught: {e}"));
            assert!(
                e.contains("while a task of the origin was live"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

/// Review S4 of bn-3aka: the service whose walks fail past its stop's
/// settle (`wsurvive`) stays up until they work and the tasks end, as
/// with failed signals ([`survive_check`]).
fn stop_walk_fails() {
    match survive_check("wsurvive", "wsurvive") {
        Ok(what) => show(&format!("wsurvive: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
}

/// Writes `path` until its disk is full (as root: the reserve too).
fn fill(path: &Path) -> u64 {
    let mut f = std::fs::File::create(path).expect("the filler");
    let chunk = vec![0_u8; 64 * 1024];
    let mut n = 0;
    loop {
        match f.write(&chunk) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k as u64,
        }
    }
    let _ = f.sync_all();
    n
}

/// A journal failure at the stop (review cr-3aotvp, third round): the
/// service `plant` (`jsurvive`: its signals forced to fail for
/// [`JSURVIVE_FAIL`] s) on `/tiny` with one run, then `/tiny` filled, then
/// `SIGTERM`. The check: the journals fail (stderr says so), and 4 s after
/// the stop, the service still runs and the root and child live; every
/// task ends once the signals work again, before the service exits; then
/// the service exits 3, saying no origin has a live task.
fn journal_stop_check(name: &str, plant: &str) -> Result<String, String> {
    let s = Setup::new(name, true);
    let mut svc = start(&s, Some(plant));
    let c = child_run(
        &s,
        "target",
        Duration::from_secs(600),
        Duration::from_secs(600),
    );
    let root = pidfd_open(c.root.pid).expect("the root's pidfd");
    let case_dir = s
        .state
        .parent()
        .expect("the case's directory on /tiny")
        .to_owned();
    let filled = fill(&case_dir.join("filler"));
    let t = Instant::now();
    svc.signal(libc::SIGTERM);
    let mid = race(
        &mut svc,
        &[&root, &c.child],
        t,
        Duration::from_secs(4),
        false,
    );
    let err = svc.stderr();
    let mut c = c;
    let done = |c: &mut ChildRun| {
        c.root.kill();
        let _ = std::fs::remove_dir_all(&case_dir);
    };
    show(&format!(
        "{name}: filled {filled} bytes; 4 s after SIGTERM: tasks ended {:?}, service exited {:?}; stderr: {}",
        mid.tasks,
        mid.service,
        err.trim_end()
    ));
    if let Some((code, at)) = mid.service {
        done(&mut c);
        return Err(format!(
            "the service exited {code:?} {at:?} after SIGTERM while a task of the origin was live: {err}"
        ));
    }
    if let Some(at) = mid.tasks {
        done(&mut c);
        return Err(format!(
            "the forced failure did not hold: the tasks ended {at:?} after SIGTERM"
        ));
    }
    if !err.contains("the journals failed") {
        done(&mut c);
        return Err(format!("no journal failure at the stop: {err}"));
    }
    let end = race(
        &mut svc,
        &[&root, &c.child],
        t,
        Duration::from_secs(JSURVIVE_FAIL + 20),
        false,
    );
    let out = std::fs::read_to_string(&svc.out).unwrap_or_default();
    let err = svc.stderr();
    done(&mut c);
    show(&format!(
        "{name}: tasks ended {:?}, service exited {:?}; stdout: {}",
        end.tasks,
        end.service,
        out.trim_end()
    ));
    let (Some(ended), Some((code, exited))) = (end.tasks, end.service) else {
        return Err(format!(
            "tasks ended {:?}, service exited {:?}: {err}",
            end.tasks, end.service
        ));
    };
    if exited < ended {
        return Err(format!(
            "the service exited {exited:?} after SIGTERM, before its tasks ended ({ended:?})"
        ));
    }
    if ended < Duration::from_secs(JSURVIVE_FAIL - 1) {
        return Err(format!(
            "the tasks ended {ended:?} after SIGTERM, inside the forced failure"
        ));
    }
    if code.code() != Some(3) {
        return Err(format!("the service exited {code:?}: {err}"));
    }
    if !out.contains("no admitted run's origin has a live task") {
        return Err(format!("stdout: {out}"));
    }
    Ok(format!(
        "the tasks ended {ended:?} after SIGTERM; exit 3 {exited:?} after it"
    ))
}

/// The journal failure at the stop does not end it early; the planted
/// service that leaves at the failure fails the check.
fn stop_journal_failure() {
    match journal_stop_check("jsurvive", "jsurvive") {
        Ok(what) => show(&format!("jsurvive: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    remove_pins();
    match journal_stop_check("jleave", "jleave") {
        Ok(what) => panic!(
            "the planted service that leaves at the failure passed the check, which therefore catches nothing: {what}"
        ),
        Err(e) => {
            show(&format!("jleave: caught: {e}"));
            assert!(
                e.contains("while a task of the origin was live"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}
