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
            evict: false,
            deadline: Some(Duration::from_secs(1)),
        }
    );
    assert_eq!(
        r.operator,
        Some(PoolRules {
            slots: 8,
            per_uid: None,
            evict: true,
            deadline: Some(Duration::from_secs(1)),
        })
    );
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
        evict: false,
        ..r
    };
    assert_eq!(on_accept(&opcap, &held[..4], 1000), OnAccept::UidCap);
    assert_eq!(on_accept(&opcap, &held, 1001), OnAccept::Full);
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

/// A socket bound by `bind_at` has its owner and mode from the bind
/// itself, and a message read from it carries the sender's credentials,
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
    let l = bind_at(&path, uid, gid, 0o600).expect("bind");
    let m = std::fs::symlink_metadata(&path).expect("socket");
    assert_eq!((m.uid(), m.mode() & 0o7777), (uid, 0o600));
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

/// An origin on any thread of the sender's process refuses it, though
/// `SCM_PIDFD` names its leader, which has none (review th-18qxsq).
#[test]
fn an_origin_on_a_worker_thread_is_the_senders() {
    let (tx, rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        // SAFETY: gettid takes no argument.
        tx.send(unsafe { libc::gettid() }).expect("send");
        let _ = stop_rx.recv();
    });
    let tid = rx.recv().expect("tid");
    let me = own_pidfd();
    let leader_ino = nix::sys::stat::fstat(me.as_fd()).expect("fstat").st_ino;
    // The worker's origin, found by its own pidfs inode.
    // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this test owns.
    let wfd = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) };
    let worker_ino = nix::sys::stat::fstat(wfd.as_fd()).expect("fstat").st_ino;
    assert_ne!(worker_ino, leader_ino);
    let lookup = |fd: BorrowedFd<'_>| {
        let ino = nix::sys::stat::fstat(fd).map_err(io::Error::from)?.st_ino;
        Ok((ino == worker_ino).then(|| origin(7)))
    };
    let got = group_origin(me.as_fd(), &lookup).expect("lookup");
    assert_eq!(got.map(|o| o.run), Some(7));
    let nothing = |_: BorrowedFd<'_>| Ok(None);
    assert_eq!(group_origin(me.as_fd(), &nothing).expect("lookup"), None);
    stop_tx.send(()).expect("stop");
    t.join().expect("join");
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
            policy: &d
        })
    );
    assert_eq!(
        parse_request(b"ADMIT run-1\n"),
        Ok(Frame::Admit { label: "run-1" })
    );
    assert_eq!(
        Frame::Enroll {
            label: "a",
            policy: &d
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
