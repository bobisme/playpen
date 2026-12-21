use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::*;
use crate::observer::journal::{Failure, Op};

#[test]
fn a_frame_is_admit_a_label_and_one_newline() {
    assert_eq!(parse_frame(b"ADMIT run-1\n"), Ok("run-1"));
    assert_eq!(parse_frame(b"ADMIT a.B_9-z\n"), Ok("a.B_9-z"));
    let long = format!("ADMIT {}\n", "x".repeat(MAX_LABEL));
    assert_eq!(
        parse_frame(long.as_bytes()),
        Ok("x".repeat(MAX_LABEL).as_str())
    );
    for (bytes, why) in [
        (&b"ADMIT run-1"[..], Malformed::Newline),
        (b"ADMIT run-1\n\n", Malformed::Newline),
        (b"ADMIT run\n-1\n", Malformed::Newline),
        (b"ADMIT \n", Malformed::Label),
        (b"ADMIT run 1\n", Malformed::Label),
        (b"ADMIT run=1\n", Malformed::Label),
        (b"ADMIT r\0n\n", Malformed::Label),
        (b"ADMIT r\xc3\xa9\n", Malformed::Label),
        (b"admit run-1\n", Malformed::Verb),
        (b"ADMITrun-1\n", Malformed::Verb),
        (b"AD", Malformed::Verb),
        (b"", Malformed::Verb),
    ] {
        assert_eq!(parse_frame(bytes), Err(why), "{bytes:?}");
    }
    let too_long = format!("ADMIT {}\n", "x".repeat(MAX_LABEL + 1));
    assert_eq!(parse_frame(too_long.as_bytes()), Err(Malformed::Label));
    let oversize = format!("ADMIT {}\n", "x".repeat(MAX_FRAME));
    assert_eq!(parse_frame(oversize.as_bytes()), Err(Malformed::Oversize));
}

/// The launcher's notice says why the service ends the run (review N1 of
/// bn-1yt3), so the report's stop reason can: each ending reads back as
/// itself, and a bare or unknown notice does not read.
#[test]
fn the_launchers_notice_names_why_the_run_ends() {
    use crate::observer::respond::Ending;
    for why in Ending::ALL {
        let notice = launcher_notice(why);
        let line = notice.strip_suffix('\n').expect("one line");
        assert_eq!(
            parse_launcher_request(line.as_bytes()),
            Some(ToLauncher::Responding(why)),
            "{notice:?}"
        );
    }
    assert_ne!(
        launcher_notice(Ending::Violation),
        launcher_notice(Ending::Unjudged)
    );
    assert_eq!(launcher_notice(Ending::Stopped), "RESPONDING stopped\n");
    // A journal failure has a word of its own (review S8 of bn-3aka).
    assert_eq!(
        launcher_notice(Ending::JournalFailed),
        "RESPONDING journal-failed\n"
    );
    for bad in [
        b"RESPONDING".as_slice(),
        b"RESPONDING ",
        b"RESPONDING overflow",
        b"RESPONDING violation ",
        b"RESPONDING  violation",
    ] {
        assert_eq!(parse_launcher_request(bad), None, "{bad:?}");
    }
}

#[test]
fn an_observed_run_is_refused_without_a_boundary_to_record() {
    use crate::observer::respond::{BootId, Boundary, PidNs};
    let boot = BootId(0x2a);
    let ns = PidNs::new(7, 1).expect("a namespace");
    let walked = std::cell::Cell::new(0);
    let walk = |r: io::Result<Option<PidNs>>| {
        let walked = &walked;
        move || {
            walked.set(walked.get() + 1);
            r
        }
    };
    assert_eq!(
        run_boundary(Some(boot), walk(Ok(Some(ns)))).map_err(|r| r.to_string()),
        Ok(Boundary { ns, boot })
    );
    // This boot's ID not known: refused, and the walk is not tried.
    walked.set(0);
    let why = run_boundary(None, walk(Ok(Some(ns)))).expect_err("no boot ID");
    assert_eq!(why.to_string(), "boundary boot-unknown");
    assert_eq!(walked.get(), 0, "walked with no boot ID");
    // The root not PID 1 of a namespace of its own.
    let why = run_boundary(Some(boot), walk(Ok(None))).expect_err("not PID 1");
    assert_eq!(why.to_string(), "boundary root-not-pid-1");
    // The walk failed.
    let why = run_boundary(
        Some(boot),
        walk(Err(io::Error::from_raw_os_error(libc::EIO))),
    )
    .expect_err("the walk failed");
    assert!(
        why.to_string().starts_with("boundary walk-failed "),
        "{why}"
    );
    assert_eq!(why.key(), "boundary");
}

#[test]
fn replies_round_trip_and_nothing_else_parses() {
    for r in [
        Reply::Admitted {
            run: RunId(0x00ab_cdef_0123_4567),
            slot: 2,
        },
        Reply::Refused("uid=100000".to_owned()),
        Reply::Refused("enrolled slot=3".to_owned()),
    ] {
        assert_eq!(Reply::parse(r.encode().as_bytes()), Some(r));
    }
    assert_eq!(
        Reply::Admitted {
            run: RunId(1),
            slot: 9
        }
        .encode(),
        "OK run=0000000000000001 slot=9\n"
    );
    for bad in [
        &b"OK run=1 slot=2\n"[..],
        b"OK run=0000000000000001 slot=x\n",
        b"OK run=0000000000000001 slot=2",
        b"NO \n",
        b"NO a\nNO b\n",
        b"YES\n",
    ] {
        assert_eq!(Reply::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn the_service_rules_are_s09s() {
    let r = Rules::SERVICE;
    assert_eq!(r.identity, Identity::Message);
    assert!(r.origin && r.alive);
    assert_eq!(
        r.shared,
        PoolRules {
            slots: 16,
            per_uid: Some(4),
            evict: None,
            deadline: Some(Duration::from_secs(1)),
            slots_per_operator: 0,
        }
    );
    let operators = PoolRules {
        slots: 8,
        per_uid: None,
        evict: Some(Evict::LargestHolder),
        deadline: Some(Duration::from_secs(1)),
        slots_per_operator: 1,
    };
    assert_eq!(r.shared_operators, Some(operators));
    assert_eq!(
        r.operator,
        Some(PoolRules {
            slots_per_operator: 0,
            ..operators
        })
    );
    assert_eq!(r.spare_descriptors, Some(SPARE_DESCRIPTORS));
}

/// A pidfd of this process, for a sender whose pidfd must exist.
fn own_pidfd() -> OwnedFd {
    // SAFETY: pidfd_open on this process.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0_u32) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

fn sender(uid: Option<u32>, pidfd: bool) -> Sender {
    Sender {
        uid,
        pid: 1,
        pidfd: pidfd.then(own_pidfd),
    }
}

fn origin(run: u64) -> Origin {
    let mut o = Origin::default();
    o.run = run;
    o
}

type Lookup = dyn Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>>;
type Alive = dyn Fn(BorrowedFd<'_>) -> io::Result<bool>;

fn check(
    rules: &Rules,
    failure: Option<Failure>,
    s: &Sender,
    lookup: &Lookup,
    alive: &Alive,
) -> Result<u32, Refusal> {
    check_sender(rules, &[1000, 1001], failure, s, lookup, alive)
}

fn none() -> impl Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>> {
    |_| Ok(None)
}

fn live() -> impl Fn(BorrowedFd<'_>) -> io::Result<bool> {
    |_| Ok(true)
}

#[test]
fn an_operator_sender_with_no_run_that_lives_is_accepted() {
    let r = Rules::SERVICE;
    assert_eq!(
        check(&r, None, &sender(Some(1001), true), &none(), &live()),
        Ok(1001)
    );
    // An origin record with run 0 is no run.
    assert_eq!(
        check(
            &r,
            None,
            &sender(Some(1000), true),
            &(|_| Ok(Some(origin(0)))),
            &live()
        ),
        Ok(1000)
    );
}

#[test]
fn each_check_refuses_with_its_reason() {
    let r = Rules::SERVICE;
    let fail = Failure {
        op: Op::Write,
        errno: libc::ENOSPC,
        run: None,
    };
    let s = sender(Some(1000), true);
    assert_eq!(
        check(&r, Some(fail), &s, &none(), &live()),
        Err(Refusal::JournalFailed)
    );
    assert_eq!(
        check(&r, None, &sender(None, true), &none(), &live()),
        Err(Refusal::NoCredentials)
    );
    assert_eq!(
        check(&r, None, &sender(Some(100_000), true), &none(), &live()),
        Err(Refusal::Uid(100_000))
    );
    assert_eq!(
        check(&r, None, &sender(Some(0), true), &none(), &live()),
        Err(Refusal::Uid(0))
    );
    assert_eq!(
        check(&r, None, &sender(Some(1000), false), &none(), &live()),
        Err(Refusal::NoPidfd)
    );
    assert_eq!(
        check(&r, None, &s, &(|_| Ok(Some(origin(7)))), &live()),
        Err(Refusal::Enrolled(7))
    );
    assert_eq!(
        check(
            &r,
            None,
            &s,
            &(|_| Err(io::Error::from_raw_os_error(libc::EPERM))),
            &live()
        ),
        Err(Refusal::OriginLookup(libc::EPERM))
    );
    assert_eq!(
        check(&r, None, &s, &none(), &(|_| Ok(false))),
        Err(Refusal::SenderExited)
    );
    // A pidfd that cannot be polled is not a live sender.
    assert_eq!(
        check(
            &r,
            None,
            &s,
            &none(),
            &(|_| Err(io::Error::from_raw_os_error(libc::EBADF)))
        ),
        Err(Refusal::SenderExited)
    );
}

/// The journal failure is checked first, at every decision: an operator's
/// own valid request is refused once it is set (review cr-3qyvmx,
/// th-y6cnbx).
#[test]
fn a_journal_failure_refuses_before_any_other_check() {
    let fail = Failure {
        op: Op::Fsync,
        errno: libc::EIO,
        run: None,
    };
    for s in [
        sender(Some(1000), true),
        sender(Some(100_000), false),
        sender(None, false),
    ] {
        assert_eq!(
            check(&Rules::SERVICE, Some(fail), &s, &none(), &live()),
            Err(Refusal::JournalFailed)
        );
    }
}

/// The lookup comes before the liveness check: a sender with a run is
/// refused as enrolled whether or not it lives, and the liveness check
/// runs after the lookup returned.
#[test]
fn liveness_is_checked_after_the_lookup() {
    let order = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let (a, b) = (order.clone(), order.clone());
    let res = check(
        &Rules::SERVICE,
        None,
        &sender(Some(1000), true),
        &(move |_| {
            a.borrow_mut().push("lookup");
            Ok(None)
        }),
        &(move |_| {
            b.borrow_mut().push("alive");
            Ok(true)
        }),
    );
    assert_eq!(res, Ok(1000));
    assert_eq!(*order.borrow(), vec!["lookup", "alive"]);
}

/// The planted rules of S09 each let one of these through: the rules are
/// what decides, not something else.
#[test]
fn the_planted_rules_drop_their_check() {
    let s = sender(Some(1000), true);
    let enrolled = |_: BorrowedFd<'_>| Ok(Some(origin(3)));
    let uidonly = Rules {
        origin: false,
        alive: false,
        ..Rules::SERVICE
    };
    assert_eq!(check(&uidonly, None, &s, &enrolled, &live()), Ok(1000));
    let noalive = Rules {
        alive: false,
        ..Rules::SERVICE
    };
    assert_eq!(
        check(&noalive, None, &s, &none(), &(|_| Ok(false))),
        Ok(1000)
    );
}

#[test]
fn a_full_shared_pool_refuses_and_caps_each_uid() {
    let r = Rules::SERVICE.shared;
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let held: Vec<(u32, Instant)> = (0..4).map(|k| (100_000, at(k))).collect();
    assert_eq!(on_accept(&r, &held, 100_000), OnAccept::UidCap);
    assert_eq!(on_accept(&r, &held, 1000), OnAccept::Take);
    let full: Vec<(u32, Instant)> = (0..16_u32).map(|k| (k, at(u64::from(k)))).collect();
    assert_eq!(on_accept(&r, &full, 999), OnAccept::Full);
}

#[test]
fn a_full_operator_pool_evicts_its_oldest_connection_and_caps_no_uid() {
    let r = Rules::SERVICE.operator.expect("operator pool");
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    let mut held: Vec<(u32, Instant)> = (0..7).map(|k| (1000, at(10 + k))).collect();
    assert_eq!(on_accept(&r, &held, 1000), OnAccept::Take);
    held.push((1000, at(3)));
    assert_eq!(on_accept(&r, &held, 1000), OnAccept::Evict(7));
    let opcap = PoolRules {
        per_uid: Some(4),
        evict: None,
        ..r
    };
    assert_eq!(on_accept(&opcap, &held[..4], 1000), OnAccept::UidCap);
    assert_eq!(on_accept(&opcap, &held, 1001), OnAccept::Full);
}

/// bn-389u: in a full operators' share, another operator's connect evicts
/// its own oldest connection once it holds the most, never the other
/// operator's; the planted oldest-first rule evicts the other's.
#[test]
fn a_full_operator_share_evicts_from_the_uid_that_holds_the_most() {
    let r = Rules::SERVICE.shared_operators.expect("operators' share");
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);
    // Operator 1000's genuine connection is the oldest; 1001 holds 7.
    let mut held: Vec<(u32, Instant)> = vec![(1000, at(0))];
    held.extend((1..8).map(|k| (1001, at(k))));
    assert_eq!(on_accept(&r, &held, 1001), OnAccept::Evict(1));
    let oldest = PoolRules {
        evict: Some(Evict::Oldest),
        ..r
    };
    assert_eq!(on_accept(&oldest, &held, 1001), OnAccept::Evict(0));
    // 1000's connect when 1001 holds 7: one of 1001's goes.
    assert_eq!(on_accept(&r, &held, 1000), OnAccept::Evict(1));
    // 4 and 4: the newcomer's own UID holds the most with it counted.
    let even: Vec<(u32, Instant)> = (0..8).map(|k| (1000 + (k % 2), at(u64::from(k)))).collect();
    assert_eq!(on_accept(&r, &even, 1001), OnAccept::Evict(1));
    assert_eq!(on_accept(&r, &even, 1000), OnAccept::Evict(0));
    // A UID that holds none: the oldest of the one that holds the most.
    let mixed: Vec<(u32, Instant)> = vec![
        (1000, at(0)),
        (1001, at(1)),
        (1001, at(2)),
        (1002, at(3)),
        (1002, at(4)),
        (1002, at(5)),
        (1003, at(6)),
        (1003, at(7)),
    ];
    assert_eq!(on_accept(&r, &mixed, 1004), OnAccept::Evict(3));
    // Eight UIDs with one each and a ninth: the oldest of them.
    let ones: Vec<(u32, Instant)> = (0..8).map(|k| (2000 + k, at(u64::from(k)))).collect();
    assert_eq!(on_accept(&r, &ones, 3000), OnAccept::Evict(0));
    // With room, nothing is evicted.
    assert_eq!(on_accept(&r, &held[..7], 1001), OnAccept::Take);
    // Review F3 (the independent review's probe): what the rule promises
    // is that no operator's connect evicts another's only connection, and
    // that the largest holder loses its own oldest, whoever connects. So
    // an operator holding the most loses a connection to another's
    // connect: with A holding 5 and B 3, B's connect evicts A's oldest.
    let (a, b) = (1000, 1001);
    let four_four: Vec<(u32, Instant)> = (0..8_u32)
        .map(|k| (if k < 4 { a } else { b }, at(u64::from(k))))
        .collect();
    assert_eq!(on_accept(&r, &four_four, a), OnAccept::Evict(0));
    assert_eq!(on_accept(&r, &four_four, b), OnAccept::Evict(4));
    let five_three: Vec<(u32, Instant)> = (0..8_u32)
        .map(|k| (if k < 5 { a } else { b }, at(u64::from(k))))
        .collect();
    assert_eq!(on_accept(&r, &five_three, b), OnAccept::Evict(0));
    assert_eq!(on_accept(&r, &five_three, a), OnAccept::Evict(0));
}

/// Every count of `slots` connections over `n` UIDs.
fn fillings(n: usize, slots: usize) -> Vec<Vec<usize>> {
    if n == 1 {
        return vec![vec![slots]];
    }
    (0..=slots)
        .flat_map(|k| {
            fillings(n - 1, slots - k).into_iter().map(move |mut rest| {
                rest.insert(0, k);
                rest
            })
        })
        .collect()
}

/// Review th-1gn3wb: the operators' share has a slot for each configured
/// operator, and then no operator's connect evicts the connection of a
/// UID that holds only one, whatever the share holds (every way of
/// filling it, for up to 6 operators, and with spare slots too); with 8
/// slots for 9 operators each holding one, a ninth's connect did.
#[test]
fn an_operator_share_with_a_slot_per_operator_never_evicts_a_lone_connection() {
    let share = Rules::SERVICE.shared_operators.expect("operators' share");
    let t0 = Instant::now();
    // Each filling in two orders of ages that group the UIDs (the rule
    // looks only at counts and ages).
    for n in 1..=6_u32 {
        let operators = usize::try_from(n).expect("a few");
        for extra in [0, 3] {
            let r = PoolRules { slots: 1, ..share }.for_operators(operators);
            let slots = r.slots + extra;
            let r = PoolRules { slots, ..r };
            for counts in fillings(operators, slots) {
                for oldest_first in [false, true] {
                    let mut held: Vec<(u32, Instant)> = Vec::new();
                    for (u, &c) in (1000_u32..).zip(&counts) {
                        for _ in 0..c {
                            let age = held.len() as u64;
                            let at = if oldest_first {
                                t0 + Duration::from_millis(1000 - age)
                            } else {
                                t0 + Duration::from_millis(age)
                            };
                            held.push((u, at));
                        }
                    }
                    for x in 0..n {
                        let newcomer = 1000 + x;
                        match on_accept(&r, &held, newcomer) {
                            OnAccept::Evict(i) => {
                                let (victim, at) = held[i];
                                let lone = held.iter().filter(|(u, _)| *u == victim).count() == 1;
                                assert!(
                                    victim == newcomer || !lone,
                                    "n={n} counts={counts:?} newcomer={newcomer}: evicted {victim}'s only connection"
                                );
                                // Review F3: the victim is a largest
                                // holder, the newcomer counted, and its
                                // own oldest connection.
                                let count = |u: u32| {
                                    held.iter().filter(|(h, _)| *h == u).count()
                                        + usize::from(u == newcomer)
                                };
                                let most = held
                                    .iter()
                                    .map(|&(u, _)| count(u))
                                    .chain([count(newcomer)])
                                    .max()
                                    .unwrap_or(0);
                                assert_eq!(
                                    count(victim),
                                    most,
                                    "n={n} counts={counts:?} newcomer={newcomer}: {victim} is not a largest holder"
                                );
                                assert!(
                                    held.iter().all(|&(u, t)| u != victim || t >= at),
                                    "n={n} counts={counts:?} newcomer={newcomer}: not {victim}'s oldest"
                                );
                            }
                            other => panic!("a full share: {other:?}"),
                        }
                    }
                }
            }
        }
    }
    assert_eq!(share.for_operators(1).slots, 8);
    assert_eq!(share.for_operators(8).slots, 8);
    assert_eq!(share.for_operators(9).slots, 9);
    assert_eq!(share.for_operators(200).slots, 200);
    let shared = Rules::SERVICE.shared;
    assert_eq!(shared.for_operators(200), shared);
    let pool = Rules::SERVICE.operator.expect("operator pool");
    assert_eq!(pool.for_operators(200), pool);
    // The boundary the review found: 8 slots for 9 operators, each of 8
    // holding one; the ninth's connect evicts a lone connection.
    let eight = PoolRules { slots: 8, ..share };
    let ones: Vec<(u32, Instant)> = (0..8)
        .map(|k| (1000 + k, t0 + Duration::from_millis(u64::from(k))))
        .collect();
    assert_eq!(on_accept(&eight, &ones, 1008), OnAccept::Evict(0));
    assert_eq!(
        on_accept(&share.for_operators(9), &ones, 1008),
        OnAccept::Take
    );
}

#[test]
fn a_descriptor_refusal_says_what_it_counted() {
    let r = Refusal::Descriptors {
        open: Some(300),
        limit: 306,
        need: 104,
    };
    assert_eq!(r.to_string(), "descriptors open=300 limit=306 need=104");
    let u = Refusal::Descriptors {
        open: None,
        limit: 306,
        need: 104,
    };
    assert_eq!(u.to_string(), "descriptors open=unknown limit=306 need=104");
}

#[test]
fn status_words_never_name_a_run() {
    assert_eq!(
        words("a journal for run=00ab exists"),
        "a journal for run:00ab exists"
    );
    assert_eq!(words("two\nlines\tand tab"), "two lines and tab");
}

fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "playpen-admission-{}-{}",
        std::process::id(),
        fresh_id()
    ));
    std::fs::create_dir(&d).expect("scratch dir");
    d
}

/// A socket bound by `bind_at` replaces what was at its path with the
/// owner and mode asked, leaves nothing else in the directory, and a message read from it carries the sender's credentials,
/// its pidfd and the descriptor passed; the reply reaches the client.
#[test]
fn a_bound_socket_reads_identity_and_root_from_one_message() {
    let d = scratch();
    let path = d.join(SOCKET);
    std::fs::write(&path, b"stale").expect("a stale file");
    let (uid, gid) = (
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    let l = bind_at(&d, &path, uid, gid, 0o600).expect("bind");
    let m = std::fs::symlink_metadata(&path).expect("socket");
    assert!(m.file_type().is_socket());
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (uid, gid, 0o600));
    let left: Vec<_> = std::fs::read_dir(&d)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name())
        .collect();
    assert_eq!(left, [std::ffi::OsString::from(SOCKET)]);
    let client = UnixStream::connect(&path).expect("connect");
    // SAFETY: accept4 on the listening socket.
    let raw = unsafe {
        libc::accept4(
            l.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    };
    assert!(raw >= 0, "accept: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this test owns.
    let conn = unsafe { OwnedFd::from_raw_fd(raw) };
    let root = own_pidfd();
    let t = std::thread::spawn(move || request(&client, "lbl", root.as_fd()));
    let msg = loop {
        match recv(conn.as_fd()) {
            Got::Message(m) => break m,
            Got::Nothing => std::thread::sleep(Duration::from_millis(5)),
            Got::Gone => panic!("the connection ended"),
        }
    };
    assert_eq!(parse_frame(&msg.bytes), Ok("lbl"));
    assert_eq!(msg.sender.uid, Some(uid));
    assert_eq!(
        msg.sender.pid,
        i32::try_from(std::process::id()).expect("pid")
    );
    assert_eq!(msg.pidfds, 1);
    assert!(!msg.truncated);
    assert_eq!(msg.rights.len(), 1);
    let me = nix::sys::stat::fstat(own_pidfd().as_fd())
        .expect("fstat")
        .st_ino;
    let sent = msg.sender.pidfd.as_ref().expect("SCM_PIDFD");
    assert_eq!(
        nix::sys::stat::fstat(sent.as_fd()).expect("fstat").st_ino,
        me
    );
    assert_eq!(
        root_task(msg.rights[0].as_fd()).map(|t| (t.uid, t.leader)),
        Ok((uid, true))
    );
    assert!(alive(sent.as_fd()).expect("poll"));
    send_reply(conn.as_fd(), &Reply::Refused("uid=1".to_owned()));
    let got = t.join().expect("client thread").expect("a reply");
    assert_eq!(got, Reply::Refused("uid=1".to_owned()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir(&d);
}

/// The longest shared socket path a `sockaddr_un` holds is still bound:
/// the private path is no longer than it (review th-1r4ap8).
#[test]
fn the_longest_shared_socket_path_is_bound() {
    let d = scratch();
    let tail = format!("/shared/{SOCKET}");
    // sun_path holds 108 bytes, its terminating NUL included.
    let pad = 107 - d.as_os_str().len() - 1 - tail.len();
    let runtime = d.join("r".repeat(pad));
    let path = PathBuf::from(format!("{}{tail}", runtime.display()));
    assert_eq!(path.as_os_str().len(), 107);
    std::fs::create_dir_all(path.parent().expect("parent")).expect("shared dir");
    let (uid, gid) = (
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    let bound = bind_at(&runtime, &path, uid, gid, 0o666);
    let _ = std::fs::remove_dir_all(&d);
    assert!(bound.is_ok(), "{bound:?}");
}

/// Binding never narrows the process-wide umask, which every thread shares
/// (bn-7xtt). One thread binds sockets of modes 0600 and 0666 over and over
/// while another makes 0700 directories and writes a file in each, until
/// each has done [`BINDS`] of its own: a umask narrowed around a bind would
/// make such a directory 0600, and the write in it would fail with EACCES.
#[test]
fn binding_leaves_the_umask_of_other_threads_alone() {
    use std::os::unix::fs::DirBuilderExt as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    const BINDS: u64 = 4000;
    let d = scratch();
    let w = scratch();
    let path = d.join(SOCKET);
    let (uid, gid) = (
        nix::unistd::geteuid().as_raw(),
        nix::unistd::getegid().as_raw(),
    );
    let stop = Arc::new(AtomicBool::new(false));
    let dirs = Arc::new(AtomicU64::new(0));
    let writer = {
        let (stop, dirs, w) = (Arc::clone(&stop), Arc::clone(&dirs), w.clone());
        std::thread::spawn(move || -> Result<(), String> {
            while !stop.load(Ordering::Relaxed) {
                let n = dirs.load(Ordering::Relaxed);
                let sub = w.join(n.to_string());
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&sub)
                    .map_err(|e| format!("mkdir {}: {e}", sub.display()))?;
                if let Err(e) = std::fs::write(sub.join("f"), b"x") {
                    let got = std::fs::symlink_metadata(&sub)
                        .map_or_else(|e| e.to_string(), |m| format!("{:04o}", m.mode() & 0o7777));
                    return Err(format!("write in directory {n} (mode {got}): {e}"));
                }
                std::fs::remove_file(sub.join("f")).map_err(|e| e.to_string())?;
                std::fs::remove_dir(&sub).map_err(|e| e.to_string())?;
                dirs.store(n + 1, Ordering::Relaxed);
            }
            Ok(())
        })
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut bound = 0_u64;
    while (bound < BINDS || dirs.load(Ordering::Relaxed) < BINDS)
        && !writer.is_finished()
        && Instant::now() < deadline
    {
        let want = if bound.is_multiple_of(2) {
            0o600
        } else {
            0o666
        };
        drop(bind_at(&d, &path, uid, gid, want).expect("bind"));
        bound += 1;
    }
    stop.store(true, Ordering::Relaxed);
    let wrote = writer.join().expect("writer thread");
    let made = dirs.load(Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&w);
    if let Err(e) = wrote {
        panic!("after {bound} binds: {e}");
    }
    assert!(
        bound >= BINDS && made >= BINDS,
        "{bound} binds and {made} directories by the deadline"
    );
}

/// A descriptor that is not a pidfd is not a root.
#[test]
fn a_root_must_be_a_pidfd() {
    let f = std::fs::File::open("/dev/null").expect("open");
    assert_eq!(root_task(f.as_fd()), Err("not-a-pidfd".to_owned()));
}

/// A child that has exited is neither a live sender nor a root.
#[test]
fn an_exited_task_is_not_alive_and_not_a_root() {
    let mut child = std::process::Command::new("true")
        .spawn()
        .expect("spawn true");
    // SAFETY: pidfd_open on our own child, not yet reaped.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0_u32) };
    assert!(r >= 0, "pidfd_open");
    // SAFETY: a new descriptor this test owns.
    let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) };
    child.wait().expect("wait");
    assert!(!alive(fd.as_fd()).expect("poll"));
    assert_eq!(root_task(fd.as_fd()), Err("exited".to_owned()));
}

/// A thread's own pidfd names a task that does not lead its group, and a
/// leader with other threads is not alone: neither may be a root
/// (review th-18qxsq). A process of one thread may.
#[test]
fn a_root_leads_its_group_and_is_alone() {
    let (tx, rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        // SAFETY: gettid takes no argument.
        tx.send(unsafe { libc::gettid() }).expect("send");
        let _ = stop_rx.recv();
    });
    let tid = rx.recv().expect("tid");
    // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this test owns.
    let thread = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) };
    let worker = root_task(thread.as_fd()).expect("the worker");
    assert!(!worker.leader);
    assert_eq!(
        root_shape(&Rules::SERVICE, &worker),
        Err("not-a-leader".to_owned())
    );
    let me = root_task(own_pidfd().as_fd()).expect("this process");
    assert!(me.leader);
    assert!(me.threads >= 2, "{me:?}");
    assert_eq!(
        root_shape(&Rules::SERVICE, &me),
        Err(format!("threads={}", me.threads))
    );
    let alone = RootTask { threads: 1, ..me };
    assert_eq!(root_shape(&Rules::SERVICE, &alone), Ok(()));
    let lax = Rules {
        leader: false,
        ..Rules::SERVICE
    };
    assert_eq!(root_shape(&lax, &worker), Ok(()));
    stop_tx.send(()).expect("stop");
    t.join().expect("join");
}

/// A worker thread of this process, parked until it is dropped, with a
/// `PIDFD_THREAD` pidfd of its own.
struct Worker {
    tid: i32,
    fd: OwnedFd,
    stop: Option<std::sync::mpsc::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let join = std::thread::spawn(move || {
            // SAFETY: gettid takes no argument.
            tx.send(unsafe { libc::gettid() }).expect("send");
            let _ = stop_rx.recv();
        });
        let tid = rx.recv().expect("tid");
        // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
        let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
        assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
        // SAFETY: a new descriptor this test owns.
        let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) };
        Self {
            tid,
            fd,
            stop: Some(stop_tx),
            join: Some(join),
        }
    }

    fn ino(&self) -> u64 {
        nix::sys::stat::fstat(self.fd.as_fd())
            .expect("fstat")
            .st_ino
    }

    /// A lookup that finds origin `run` on this worker only.
    fn lookup(&self, run: u64) -> impl Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>> {
        let worker = self.ino();
        move |fd: BorrowedFd<'_>| {
            let ino = nix::sys::stat::fstat(fd).map_err(io::Error::from)?.st_ino;
            Ok((ino == worker).then(|| origin(run)))
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// This process as a group of two, its leader and `worker`, whatever other
/// threads the test harness runs: the listings it gives are `listings` in
/// turn, then both threads; a status read of a TID in `unreadable` fails
/// with `EACCES`.
struct View {
    pid: i32,
    worker: i32,
    listings: std::cell::RefCell<std::collections::VecDeque<Vec<i32>>>,
    unreadable: Vec<i32>,
    lists: std::cell::Cell<usize>,
}

impl View {
    fn new(worker: &Worker, listings: Vec<Vec<i32>>, unreadable: Vec<i32>) -> Self {
        Self {
            pid: i32::try_from(std::process::id()).expect("pid"),
            worker: worker.tid,
            listings: std::cell::RefCell::new(listings.into()),
            unreadable,
            lists: std::cell::Cell::new(0),
        }
    }
}

impl TaskSource for View {
    fn list(&self, pid: i32) -> io::Result<Vec<i32>> {
        assert_eq!(pid, self.pid);
        self.lists.set(self.lists.get() + 1);
        Ok(self
            .listings
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| vec![self.worker, self.pid]))
    }

    fn status(&self, tid: i32) -> io::Result<String> {
        if self.unreadable.contains(&tid) {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        assert!(tid == self.pid || tid == self.worker, "{tid}");
        Ok(format!(
            "Name:\tt\nTgid:\t{}\nPid:\t{tid}\nThreads:\t2\n",
            self.pid
        ))
    }
}

/// An origin on any thread of the sender's process refuses it, though
/// `SCM_PIDFD` names its leader, which has none (review th-18qxsq). The
/// real `/proc` of a process whose threads do not come and go: this test,
/// run alone in a process of its own by the next one.
#[test]
#[ignore = "run alone, in a process of its own, by an_origin_on_a_worker_thread_is_the_senders"]
fn an_origin_on_a_worker_thread_alone() {
    let w = Worker::new();
    let me = own_pidfd();
    let leader_ino = nix::sys::stat::fstat(me.as_fd()).expect("fstat").st_ino;
    assert_ne!(w.ino(), leader_ino);
    let got = group_origin(me.as_fd(), &w.lookup(7)).expect("lookup");
    assert_eq!(got.map(|o| o.run), Some(7));
    let nothing = |_: BorrowedFd<'_>| Ok(None);
    assert_eq!(group_origin(me.as_fd(), &nothing).expect("lookup"), None);
    println!("worker origin found through /proc");
}

/// The test above, in a process of its own: in this one, other tests'
/// threads exit while `/proc/<pid>/task` is read, and a listing then
/// misses a live thread or does not settle (review FR3 of bn-1yt3).
#[test]
fn an_origin_on_a_worker_thread_is_the_senders() {
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let out = std::process::Command::new(exe)
        .args([
            "--exact",
            "observer::admission::tests::an_origin_on_a_worker_thread_alone",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .unwrap_or_else(|e| panic!("cannot run the test binary: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("worker origin found through /proc"),
        "{stdout}"
    );
    assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
}

/// A listing that misses a live thread is not the thread list: the group
/// is listed again until two listings agree with its `Threads:` count, and
/// the missed worker's origin is found (review FR3 of bn-1yt3).
#[test]
fn a_listing_that_misses_a_live_thread_is_listed_again() {
    let w = Worker::new();
    let me = own_pidfd();
    let pid = i32::try_from(std::process::id()).expect("pid");
    // The first listing misses the worker; then the second and third
    // disagree; then two agree.
    let view = View::new(&w, vec![vec![pid], vec![pid, w.tid], vec![pid]], Vec::new());
    let got = group_origin_in(&view, me.as_fd(), &w.lookup(7)).expect("lookup");
    assert_eq!(got.map(|o| o.run), Some(7));
    assert_eq!(view.lists.get(), 6, "three tries of two listings each");
    // Listings that agree but miss the worker do not match the count.
    let view = View::new(&w, vec![vec![pid], vec![pid]], Vec::new());
    let got = group_origin_in(&view, me.as_fd(), &w.lookup(7)).expect("lookup");
    assert_eq!(got.map(|o| o.run), Some(7));
    assert_eq!(view.lists.get(), 4);
}

/// A group whose listings never agree with its count is refused, not
/// judged by one of them (review FR3 of bn-1yt3).
#[test]
fn a_thread_list_that_never_settles_refuses() {
    let w = Worker::new();
    let me = own_pidfd();
    let pid = i32::try_from(std::process::id()).expect("pid");
    let view = View::new(&w, vec![vec![pid]; 2 * LISTINGS], Vec::new());
    let e = group_origin_in(&view, me.as_fd(), &w.lookup(7)).expect_err("refused");
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
    // The number the refusal prints (review R6 of bn-9e1y).
    assert_eq!(e.raw_os_error(), Some(libc::EAGAIN), "{e}");
    assert_eq!(view.lists.get(), 2 * LISTINGS);
}

/// A live thread whose status cannot be read is an error, not a thread
/// skipped; so is a leader whose status cannot be read (review FR3 of
/// bn-1yt3).
#[test]
fn an_unreadable_status_of_a_live_thread_refuses() {
    let w = Worker::new();
    let me = own_pidfd();
    let pid = i32::try_from(std::process::id()).expect("pid");
    for unreadable in [w.tid, pid] {
        let view = View::new(&w, Vec::new(), vec![unreadable]);
        let e = group_origin_in(&view, me.as_fd(), &w.lookup(7)).expect_err("refused");
        assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{unreadable}: {e}");
    }
    // The control: readable, the worker's origin is found.
    let view = View::new(&w, Vec::new(), Vec::new());
    let got = group_origin_in(&view, me.as_fd(), &w.lookup(7)).expect("lookup");
    assert_eq!(got.map(|o| o.run), Some(7));
}

/// bn-1szh: `ENROLL <label> <policy digest>\n` names a label as `ADMIT`
/// does and a lowercase SHA-256; `ADMIT` frames still parse as before.
#[test]
fn an_enroll_frame_carries_a_label_and_a_policy_digest() {
    let d = "0123456789abcdef".repeat(4);
    let frame = format!("ENROLL run-1 {d}\n");
    assert_eq!(
        parse_request(frame.as_bytes()),
        Ok(Frame::Enroll {
            label: "run-1",
            policy: &d,
            helper: false,
        })
    );
    // With the run's pass broker as its helper (bn-285i): one more
    // descriptor, named by the frame.
    let with = format!("ENROLL run-1 {d} helper\n");
    assert_eq!(
        parse_request(with.as_bytes()),
        Ok(Frame::Enroll {
            label: "run-1",
            policy: &d,
            helper: true,
        })
    );
    assert_eq!(
        Frame::Enroll {
            label: "a",
            policy: &d,
            helper: true,
        }
        .rights(),
        ENROLL_RIGHTS + 1
    );
    for bad in [
        format!("ENROLL run-1 {d} helpers\n"),
        format!("ENROLL run-1 {d}  helper\n"),
        format!("ENROLL run-1 helper {d}\n"),
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "{bad}");
    }
    assert_eq!(
        parse_request(b"ADMIT run-1\n"),
        Ok(Frame::Admit { label: "run-1" })
    );
    assert_eq!(
        Frame::Enroll {
            label: "a",
            policy: &d,
            helper: false,
        }
        .rights(),
        ENROLL_RIGHTS
    );
    assert_eq!(Frame::Admit { label: "a" }.rights(), 1);
    for (bytes, why) in [
        (format!("ENROLL run-1 {d}"), Malformed::Newline),
        (format!("ENROLL run-1 {}\n", &d[1..]), Malformed::Policy),
        (
            format!("ENROLL run-1 {}\n", d.to_uppercase()),
            Malformed::Policy,
        ),
        ("ENROLL run-1\n".to_owned(), Malformed::Policy),
        (format!("ENROLL run 1 {d}\n"), Malformed::Label),
        (format!("ENROLL  {d}\n"), Malformed::Label),
        (format!("enroll run-1 {d}\n"), Malformed::Verb),
        (
            format!("ENROLL {} {d}\n", "x".repeat(MAX_LABEL + 1)),
            Malformed::Label,
        ),
    ] {
        assert_eq!(parse_request(bytes.as_bytes()), Err(why), "{bytes:?}");
    }
}

/// bn-1szh: the `ENROLL` reply names the run, slot, epoch and attached
/// LSM programs, and round-trips; a short epoch does not parse.
#[test]
fn an_enrolled_reply_round_trips() {
    let r = Reply::Enrolled {
        run: RunId(0xab),
        slot: 3,
        epoch: 0x1234,
        lsm: 41,
    };
    assert_eq!(
        r.encode(),
        "OK run=00000000000000ab slot=3 epoch=0000000000001234 lsm=41\n"
    );
    assert_eq!(Reply::parse(r.encode().as_bytes()), Some(r));
    for bad in [
        &b"OK run=00000000000000ab slot=3 epoch=1234 lsm=41\n"[..],
        b"OK run=00000000000000ab slot=3 epoch=0000000000001234 lsm=x\n",
        b"OK run=00000000000000ab slot=3 epoch=0000000000001234\n",
    ] {
        assert_eq!(Reply::parse(bad), None, "{bad:?}");
    }
}

fn memfd(bytes: &[u8], seals: libc::c_int) -> OwnedFd {
    use std::os::fd::FromRawFd as _;
    // SAFETY: a NUL-terminated name; the result is checked.
    let fd = unsafe { libc::memfd_create(c"t".as_ptr(), libc::MFD_ALLOW_SEALING) };
    assert!(fd >= 0, "{}", io::Error::last_os_error());
    // SAFETY: a new descriptor.
    let mut f = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    io::Write::write_all(&mut f, bytes).expect("write");
    // SAFETY: F_ADD_SEALS on a live memfd.
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) }, 0);
    OwnedFd::from(f)
}

/// bn-1szh: the policy is read only from a memfd sealed against change,
/// and must match the frame's digest; the cgroup descriptors must be a
/// cgroup v2 directory and its own `cgroup.freeze` and `cgroup.kill`,
/// writable.
#[test]
fn an_enrollment_takes_a_sealed_policy_of_its_digest_and_a_cgroup() {
    let all = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    let text = b"playpen-policy 1\nnetns 7\nends -\n";
    assert_eq!(
        read_policy(memfd(text, all).as_fd()).as_deref(),
        Ok(&text[..])
    );
    let open = read_policy(memfd(text, libc::F_SEAL_GROW).as_fd()).expect_err("unsealed");
    assert!(open.starts_with("not-sealed"), "{open}");
    let file = std::fs::File::open("/proc/self/status").expect("open");
    let plain = read_policy(file.as_fd()).expect_err("a file");
    assert!(plain.starts_with("not-a-memfd"), "{plain}");
    let dir = |p: &str| OwnedFd::from(std::fs::File::open(p).expect("open"));
    let wrong = crate::observer::policy::digest(b"other");
    let fds = vec![dir("/tmp"), dir("/tmp"), dir("/tmp"), memfd(text, all)];
    assert!(matches!(
        observed_of(&wrong, fds),
        Err(Refusal::Policy(w)) if w == "digest-differs"
    ));
    let right = crate::observer::policy::digest(text);
    let fds = vec![dir("/tmp"), dir("/tmp"), dir("/tmp"), memfd(text, all)];
    assert!(matches!(
        observed_of(&right, fds),
        Err(Refusal::Cgroup(w)) if w == "not-a-cgroup-directory"
    ));
    let cg = dir("/sys/fs/cgroup");
    let procs = dir("/proc/self/status");
    assert_eq!(
        check_cgroup(cg.as_fd(), procs.as_fd(), procs.as_fd()),
        Err("cgroup.freeze-not-writable".to_owned())
    );
}

/// A retried run's `RESPOND-AGAIN` line is written when it is the first,
/// when it changed, and each ten seconds when it did not (review N2 of
/// bn-3aka): not once a second for a task that outlives `SIGKILL`.
#[test]
fn a_respond_again_line_is_written_on_change_and_each_ten_seconds() {
    let t0 = Instant::now();
    let line = "RESPOND-AGAIN admitted=7 slot=2 synced=1 kill_by_origin=failed signalled=0 failed=1 left=1";
    assert!(again_line_due(None, line, t0));
    let last = (line.to_owned(), t0);
    for s in [1, 5, 9] {
        assert!(
            !again_line_due(Some(&last), line, t0 + Duration::from_secs(s)),
            "the same line again {s} s later"
        );
    }
    assert!(again_line_due(Some(&last), line, t0 + AGAIN_LINE_EVERY));
    assert_eq!(AGAIN_LINE_EVERY, Duration::from_secs(10));
    let changed = line.replace("left=1", "left=0");
    assert!(again_line_due(
        Some(&last),
        &changed,
        t0 + Duration::from_secs(1)
    ));
}

/// A retry of kill by origin counts for the stop's grace whatever it
/// signalled (review R5 of the recheck of bn-3aka): one whose task ended
/// by itself, or whose signal failed, before a walk saw its origin empty
/// acted, and its run is no survivor; one left with a live task or a
/// failed walk acted and survives, with the PIDs or the errno.
#[test]
fn a_retry_counts_for_the_grace_whatever_it_signalled() {
    let tasks = |signalled: u64, failed: u64| respond::Tasks {
        status: respond::Status::Unknown,
        signalled,
        failed,
        exiting: 0,
        gone: 0,
        walks: 1,
        left: 0,
        errno: 0,
        ms: 0.0,
    };
    let mut out = Retried::default();
    out.add(
        RunId(1),
        3,
        &respond::Again {
            tasks: tasks(0, 1),
            live: Ok(Vec::new()),
        },
    );
    assert_eq!(
        out,
        Retried {
            acted: true,
            survivors: Vec::new(),
        },
        "a retry that signalled nothing and then saw its origin empty"
    );

    let mut out = Retried::default();
    out.add(
        RunId(2),
        4,
        &respond::Again {
            tasks: tasks(0, 0),
            live: Err(libc::EIO),
        },
    );
    assert_eq!(
        out,
        Retried {
            acted: true,
            survivors: vec![Survivor {
                id: RunId(2),
                slot: 4,
                live: Err(libc::EIO),
            }],
        },
        "a retry whose walk failed"
    );
}

/// Review F4 of bn-389u: the runs that fit by the refusal's own rule, and
/// what the service says when none does.
#[test]
fn the_runs_that_fit_under_the_limit_are_counted_by_the_refusals_rule() {
    // One operator: 16 + 8 + 8 slots unheld, 64 spare, 8 a run.
    let unheld = 32;
    assert_eq!(runs_that_fit(150, 1024, unheld, SPARE_DESCRIPTORS), 97);
    // Exactly one run's room, and one descriptor short of it.
    let one = 150 + unheld + SPARE_DESCRIPTORS + RUN_DESCRIPTORS;
    assert_eq!(runs_that_fit(150, one, unheld, SPARE_DESCRIPTORS), 1);
    assert_eq!(runs_that_fit(150, one - 1, unheld, SPARE_DESCRIPTORS), 0);
    // A limit below what is open already.
    assert_eq!(runs_that_fit(150, 100, unheld, SPARE_DESCRIPTORS), 0);
    let none = Capacity {
        soft: 200,
        hard: 200,
        open: Some(150),
        need: 104,
        fit: 0,
    };
    assert_eq!(none.words(), "soft=200 hard=200 open=150 need=104 fit=0");
    assert!(
        none.none_fit_line().starts_with(
            "RLIMIT_NOFILE 200/200 leaves room for no run (150 descriptors open, 104 needed free"
        ),
        "{}",
        none.none_fit_line()
    );
    assert!(!none.words().contains("run="));
}

/// Sends `ADMIT <label>\n` with this process's pidfd on `s` without
/// reading; the send's errno, 0 when it was sent whole.
fn send_admit(s: &UnixStream, label: &str) -> i32 {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let root = own_pidfd();
    let frame = format!("ADMIT {label}\n");
    let iov = [io::IoSlice::new(frame.as_bytes())];
    match sendmsg::<()>(
        s.as_raw_fd(),
        &iov,
        &[ControlMessage::ScmRights(&[root.as_raw_fd()])],
        MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT,
        None,
    ) {
        Ok(n) if n == frame.len() => 0,
        Ok(_) => -1,
        Err(e) => e as i32,
    }
}

/// bn-3pn8: a connection shut for eviction ([`stop_and_take`]) still
/// gives the frame its peer sent before, and the peer's later send fails
/// with `EPIPE`, so no frame is lost between the service's last read and
/// its close: either it is decided or its sender knows it was not taken.
#[test]
fn a_connection_shut_for_eviction_keeps_a_frame_sent_before_and_refuses_one_after() {
    let (client, server) = UnixStream::pair().expect("pair");
    assert_eq!(send_admit(&client, "before"), 0);
    match stop_and_take(server.as_fd()) {
        (Got::Message(m), 0) => {
            assert_eq!(m.bytes, b"ADMIT before\n");
            assert_eq!(m.rights.len(), 1);
        }
        (Got::Message(_), e) => panic!("the shutdown failed: errno {e}"),
        (Got::Nothing, _) => panic!("the frame sent before the shutdown was not read"),
        (Got::Gone, _) => panic!("the frame sent before the shutdown was lost"),
    }
    assert_eq!(send_admit(&client, "after"), libc::EPIPE);
    assert!(matches!(recv(server.as_fd()), Got::Gone));

    // Nothing sent: the read finds the connection empty and shut, and the
    // frame that comes after fails to send.
    let (client, server) = UnixStream::pair().expect("pair");
    assert!(matches!(stop_and_take(server.as_fd()), (Got::Gone, 0)));
    assert_eq!(send_admit(&client, "late"), libc::EPIPE);
    assert!(matches!(recv(server.as_fd()), Got::Gone));

    // A shutdown that fails is said (review cr-2xnam0): here on a pipe,
    // which is no socket.
    let (r, _w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
    assert_eq!(stop_and_take(r.as_fd()).1, libc::ENOTSOCK);
}

/// bn-3pn8: a request evicted before its frame was sent gets the
/// service's refusal, on the launcher's paths ([`request`], [`enroll`]),
/// instead of a bare `EPIPE`; anything but a refusal, or no reply, leaves
/// the send's error.
#[test]
fn a_request_evicted_before_its_frame_reads_the_refusal() {
    let evicted = |by| Reply::Refused(Refusal::Evicted { by }.to_string());
    let shut = |reply: Option<&Reply>| {
        let (client, server) = UnixStream::pair().expect("pair");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        assert!(!matches!(
            stop_and_take(server.as_fd()),
            (Got::Message(_), _)
        ));
        if let Some(r) = reply {
            send_reply(server.as_fd(), r);
        }
        drop(server);
        client
    };
    let same = evicted(EvictedBy::SameUid(7));
    assert_eq!(same, Reply::Refused("evicted by=same-uid pid=7".into()));
    let other = evicted(EvictedBy::OtherUid);
    assert_eq!(other, Reply::Refused("evicted by=other-uid".into()));
    let root = own_pidfd();
    assert_eq!(
        request(&shut(Some(&same)), "late", root.as_fd()).expect("the refusal"),
        same
    );
    let (memfd_, dir) = (own_pidfd(), own_pidfd());
    let fds = EnrollFds {
        root: root.as_fd(),
        cgroup: dir.as_fd(),
        freeze: dir.as_fd(),
        kill: dir.as_fd(),
        policy: memfd_.as_fd(),
        helper: None,
    };
    assert_eq!(
        enroll(&shut(Some(&other)), "late", "digest", fds).expect("the refusal"),
        other
    );
    // No reply, or a reply that is no refusal: the send's own error.
    let none = request(&shut(None), "late", root.as_fd()).expect_err("no reply");
    assert_eq!(none.raw_os_error(), Some(libc::EPIPE));
    let ok = Reply::Admitted {
        run: RunId(1),
        slot: 2,
    };
    let forged = request(&shut(Some(&ok)), "late", root.as_fd()).expect_err("an OK");
    assert_eq!(forged.raw_os_error(), Some(libc::EPIPE));
}

/// bn-3pn8: of what a connection shut for eviction held, every message is
/// taken as any message is but an `ENROLL` frame, whose run could not keep
/// a connection shut for reading as its launcher's link.
#[test]
fn an_enroll_frame_found_at_eviction_is_not_decided() {
    assert!(decided_at_eviction(b"ADMIT run-1\n"));
    assert!(decided_at_eviction(b"ADMIT"));
    assert!(decided_at_eviction(b"garbage\n"));
    assert!(decided_at_eviction(b""));
    assert!(!decided_at_eviction(
        b"ENROLL run-1 0000000000000000000000000000000000000000000000000000000000000000\n"
    ));
    assert!(!decided_at_eviction(b"ENROLL"));
}
