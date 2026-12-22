use super::*;
use crate::lease::monotonic;
use crate::sandbox::{fork_checked, thread_count};
use nix::fcntl::OFlag;
use nix::sys::signal::Signal;
use nix::unistd::{ForkResult, pipe2};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::panic::catch_unwind;
use std::path::{Path, PathBuf};
use std::time::Instant;

const DIGEST: &str = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// Only the exact bytes of one good message are good: not a prefix, not
/// more after it, not one byte changed.
#[test]
fn only_a_complete_message_is_an_answer() {
    let digest: Digest = DIGEST.parse().unwrap_or_else(|e| panic!("{e:?}"));
    let stop = Recheck::Stop("the pass\nis \u{1b}[31mrevoked".into());
    for (found, want) in [
        (Recheck::Unchanged, Answer::Good(None)),
        (Recheck::Edited("notice".into()), Answer::Good(Some(digest))),
        (stop, Answer::Stop("the pass is  [31mrevoked".into())),
    ] {
        let whole = message(&found, digest).into_bytes();
        assert_eq!(parse(&whole), Some(want));
        for cut in 0..whole.len() {
            assert_eq!(parse(&whole[..cut]), None, "{cut} bytes of {found:?}");
        }
        for more in [&b"\n"[..], b"x", b"\0", &whole] {
            assert_eq!(parse(&[&whole, more].concat()), None, "{found:?}, {more:?}");
        }
    }
    let good = message(&Recheck::Unchanged, digest).into_bytes();
    for i in 0..good.len() {
        for bit in 0..8 {
            let mut other = good.clone();
            other[i] ^= 1 << bit;
            assert_eq!(parse(&other), None, "byte {i}, bit {bit}");
        }
    }
    for other in ["", "\n", "unchanged\n", "playpen-reread 1 \n"] {
        assert_eq!(parse(other.as_bytes()), None, "{other:?}");
    }
    let long = message(&Recheck::Stop("\u{20ac}".repeat(1 << 20)), digest);
    assert!(long.len() < MESSAGE_MAX && long.len() > WHY_MAX);
    assert!(matches!(parse(long.as_bytes()), Some(Answer::Stop(_))));
}

/// The test harness has threads: no re-read is started, and why is said.
#[test]
fn a_process_with_another_thread_starts_no_re_read() {
    let f = Files::new("threads");
    let e = std::thread::scope(|s| {
        s.spawn(|| std::thread::sleep(Duration::from_millis(300)));
        Reread::start(&f.watch(), monotonic(), None).err()
    });
    let e = e.unwrap_or_default();
    assert!(
        e.contains("threads and may not fork"),
        "with another thread: {e:?}"
    );
}

/// A pass in a directory of its own.
struct Files {
    root: PathBuf,
    pass: PathBuf,
}

impl Files {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("playpen-reread-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        let f = Self {
            pass: root.join("p.pass.toml"),
            root,
        };
        f.write("Example", "443", false);
        f
    }

    /// The pass with this name (nothing the run uses), these ports.
    fn write(&self, name: &str, ports: &str, revoked: bool) {
        self.write_until(name, ports, revoked, "2099-01-01T00:00:00Z");
    }

    fn write_until(&self, name: &str, ports: &str, revoked: bool, until: &str) {
        let text = format!(
            "format = 1\nid = \"example-1\"\nname = \"{name}\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"email\"\noperator = \"Sam Tester\"\nvalid_from = 2020-01-01T00:00:00Z\nvalid_until = {until}\nrevoked = {revoked}\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.10\"\nprotocol = \"tcp\"\nports = {ports}\n"
        );
        let new = self.root.join("new");
        std::fs::write(&new, text).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::rename(&new, &self.pass).unwrap_or_else(|e| panic!("{e}"));
    }

    fn watch(&self) -> PassWatch {
        crate::pass::load(&self.pass, &["web".to_owned()], OffsetDateTime::now_utc())
            .unwrap_or_else(|e| panic!("{e}"))
            .watch
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn answer_of(r: &mut Reread) -> Answer {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(answer) = r.answer() {
            return answer;
        }
        assert!(Instant::now() < until, "no answer");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Steps until the next thing to do.
fn next(r: &mut Rereads) -> Step {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        match r.step(monotonic()) {
            Step::Nothing => {}
            step => return step,
        }
        assert!(Instant::now() < until, "nothing due");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A child in the place of a re-read's: it runs `f` and exits with what
/// that returns.
fn planted(f: impl FnOnce(&OwnedFd) -> i32) -> Reread {
    planted_with(&[], f)
}

/// [`planted`], with these descriptors kept open.
fn planted_with(keep: &[i32], f: impl FnOnce(&OwnedFd) -> i32) -> Reread {
    Reread {
        child: Child::start(keep, f).unwrap_or_else(|e| panic!("{e}")),
        started: monotonic(),
    }
}

fn nothing(r: &mut Reread, why: &str) {
    match answer_of(r) {
        Answer::Nothing(e) => assert!(e.contains(why), "{e}"),
        other => panic!("{other:?} where nothing was found: {why}"),
    }
}

/// In a process of its own ([`the_child`] runs it), and there in a fork,
/// which has one thread, as the launcher has: the harness has two, of which
/// the other only waits for this test.
#[test]
#[ignore = "a helper process of the_child"]
fn the_child_alone() {
    if std::env::var_os("PLAYPEN_REREAD_ALONE").is_none() {
        return;
    }
    let ForkResult::Parent { child } = fork_checked().unwrap_or_else(|e| panic!("{e}")) else {
        let ran = catch_unwind(|| {
            assert_eq!(thread_count(), Ok(1));
            a_relative_path_is_re_read_from_elsewhere();
            two_edits_then_a_harmful_one();
            what_is_not_good();
            what_it_keeps_open();
            no_answer_in_time();
            what_counts_after_the_end();
            println!("ALL RAN");
        });
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(i32::from(ran.is_err())) }
    };
    let ended = crate::sandbox::reap_within(child, Duration::from_secs(100));
    assert_eq!(ended, Ok(()));
}

/// The child works in `/` ([`crate::bounded`]), not where the pass's path
/// was given: it reads the same pass, and an edit of it, all the same.
fn a_relative_path_is_re_read_from_elsewhere() {
    let f = Files::new("relative");
    let here = std::env::current_dir().unwrap_or_else(|e| panic!("{e}"));
    let (Some(dir), Some(name)) = (f.pass.parent(), f.pass.file_name()) else {
        panic!("{}", f.pass.display())
    };
    std::env::set_current_dir(dir).unwrap_or_else(|e| panic!("{e}"));
    let watch = crate::pass::load(
        Path::new(name),
        &["web".to_owned()],
        OffsetDateTime::now_utc(),
    )
    .unwrap_or_else(|e| panic!("{e}"))
    .watch;
    assert!(watch.shown().is_relative());
    let again = || Reread::start(&watch, monotonic(), None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(answer_of(&mut again()), Answer::Good(None));
    f.write("Edited", "443", false);
    assert!(matches!(answer_of(&mut again()), Answer::Good(Some(_))));
    f.write("Edited", "443", true);
    assert!(matches!(answer_of(&mut again()), Answer::Stop(_)));
    std::env::set_current_dir(here).unwrap_or_else(|e| panic!("{e}"));
}

/// Every edit is carried back: each child is a copy of P's state, and each
/// judges against what the one before accepted.
fn two_edits_then_a_harmful_one() {
    let f = Files::new("edits");
    let mut r = Rereads::new(f.watch(), Duration::from_millis(5), monotonic());
    let digest = |f: &Files| Digest::of(&std::fs::read(&f.pass).unwrap_or_else(|e| panic!("{e}")));
    let before = monotonic();
    let Step::Renew(end) = next(&mut r) else {
        panic!("the pass is good")
    };
    // From a time before the fork, not from the answer.
    assert!(end >= before + nanos(LEASE) && end < monotonic() + nanos(LEASE));
    for name in ["First edit", "Second edit"] {
        f.write(name, "443", false);
        let edited = digest(&f);
        assert_ne!(r.watch.digest(), edited);
        assert!(matches!(next(&mut r), Step::Renew(_)), "{name}");
        assert_eq!(r.watch.digest(), edited, "{name} was not carried back");
        // So the next finds nothing new.
        let mut again =
            Reread::start(&r.watch, monotonic(), None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(answer_of(&mut again), Answer::Good(None), "{name}");
    }
    f.write("Second edit", "444", false);
    let Step::End(ending) = next(&mut r) else {
        panic!("a rule in use changed")
    };
    assert!(ending.by_pass && ending.lapse.is_none(), "{ending:?}");
    assert!(
        ending.why.contains("`web`, which this run uses, changed"),
        "{ending:?}"
    );
    assert_eq!(r.finish(), Ok(()));
    // Back to the text of an edit accepted before, but revoked.
    f.write("Second edit", "443", true);
    let mut r = Rereads::new(
        {
            f.write("Example", "443", false);
            let w = f.watch();
            f.write("Second edit", "443", true);
            w
        },
        Duration::from_millis(5),
        monotonic(),
    );
    let Step::End(ending) = next(&mut r) else {
        panic!("revoked")
    };
    assert!(ending.why.contains("revoked"), "{ending:?}");
}

/// Everything that is not a complete good message and then exit status 0;
/// and none of it is a verdict: the run is not ended by it, but by the
/// lease, which names it.
fn what_is_not_good() {
    let good = message(
        &Recheck::Unchanged,
        DIGEST.parse().unwrap_or_else(|e| panic!("{e:?}")),
    );
    let say = |out: &OwnedFd, bytes: &[u8]| {
        let _ = send(out, bytes);
    };
    let whole = good.as_bytes();
    assert_eq!(
        answer_of(&mut planted(|out| {
            say(out, whole);
            0
        })),
        Answer::Good(None)
    );
    let incomplete = "is not a complete one";
    nothing(&mut planted(|_| 0), incomplete);
    nothing(
        &mut planted(|out| {
            say(out, &whole[..whole.len() - 1]);
            0
        }),
        incomplete,
    );
    nothing(
        &mut planted(|out| {
            say(out, whole);
            say(out, whole);
            0
        }),
        incomplete,
    );
    nothing(
        &mut planted(|out| {
            say(out, whole);
            7
        }),
        "exited with status 7",
    );
    nothing(
        &mut planted(|out| {
            say(out, whole);
            let _ = nix::sys::signal::raise(Signal::SIGKILL);
            0
        }),
        "killed by SIGKILL",
    );
    nothing(
        &mut planted(|out| {
            for _ in 0..200 {
                say(out, &[b'x'; 100]);
            }
            0
        }),
        "too long",
    );
    // A message against the pass counts, however the child ends.
    let mut stop = planted(|out| {
        say(out, b"playpen-reread 1 stop it was revoked\n");
        9
    });
    assert_eq!(answer_of(&mut stop), Answer::Stop("it was revoked".into()));

    let f = Files::new("faults");
    let mut r = Rereads::new(f.watch(), Duration::from_millis(5), monotonic());
    assert!(matches!(next(&mut r), Step::Renew(_)));
    r.current = Some(planted(|_| 7));
    let until = Instant::now() + Duration::from_secs(20);
    while r.current.is_some() {
        assert_eq!(r.step(monotonic()), Step::Nothing, "not a verdict");
        assert!(Instant::now() < until);
    }
    // Tried again within the lease.
    assert!(r.unconfirmed());
    assert!(matches!(next(&mut r), Step::Renew(_)));
    assert_eq!(r.fault, None);
    assert!(!r.unconfirmed());
    r.fault = Some("fork failed: EAGAIN".into());
    let Step::End(ending) = r.step(r.since + nanos(LEASE)) else {
        panic!("the lease is over")
    };
    assert_eq!((ending.by_pass, ending.lapse), (false, Some(NOT_CHECKED)));
    assert!(ending.why.contains("fork failed: EAGAIN"), "{ending:?}");
}

/// The child holds its pipe, the pass's directory and `/dev/null`, and not
/// this process's output or files.
fn what_it_keeps_open() {
    let f = Files::new("open");
    let watch = f.watch();
    let (kept, _other) = pipe2(OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    let dir = f.root.clone();
    let mut r = planted_with(&watch.descriptors(), |out| {
        let links = std::fs::read_dir("/proc/self/fd")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .map(|p| p.display().to_string());
        let mut links: Vec<String> = links.filter(|l| !l.contains("/proc/")).collect();
        links.sort();
        let _ = send(out, format!("{HEAD}stop {}\n", links.join(" ")).as_bytes());
        0
    });
    let Answer::Stop(links) = answer_of(&mut r) else {
        panic!("no list")
    };
    let links: Vec<&str> = links.split(' ').collect();
    assert_eq!(links.len(), 5, "{links:?}");
    assert_eq!(links[..3], ["/dev/null"; 3], "{links:?}");
    assert_eq!(Path::new(links[3]), dir, "{links:?}");
    assert!(links[4].starts_with("pipe:["), "{links:?}");
    let ours = std::fs::read_link(format!("/proc/self/fd/{}", kept.as_raw_fd()));
    assert_ne!(ours.unwrap_or_default(), Path::new(links[4]));
}

/// A re-read that does not answer: at 3 s it ends the run; and what is said
/// when P was stopped meanwhile, with and without an answer waiting.
fn no_answer_in_time() {
    let f = Files::new("late");
    let start = || {
        let mut r = Rereads::new(f.watch(), Duration::from_millis(5), monotonic());
        assert!(matches!(next(&mut r), Step::Renew(_)));
        r
    };
    let silent = || {
        planted(|_| {
            std::thread::sleep(Duration::from_secs(60));
            0
        })
    };
    let mut r = start();
    r.current = Some(silent());
    let began = r.current.as_ref().map_or(0, |c| c.started);
    assert_eq!(r.step(began + nanos(READ_WITHIN) - 1), Step::Nothing);
    let Step::End(ending) = r.step(began + nanos(READ_WITHIN)) else {
        panic!("3 s are over")
    };
    assert!(ending.by_pass && ending.lapse.is_none(), "{ending:?}");
    assert!(ending.why.contains("did not answer a re-read within 3 s"));
    assert_eq!(r.finish(), Ok(()));

    // P stopped past the lease's end.
    let mut r = start();
    r.current = Some(silent());
    let Step::End(ending) = r.step(began + nanos(Duration::from_secs(20))) else {
        panic!("the lease is over")
    };
    assert_eq!(
        (ending.by_pass, ending.lapse),
        (true, Some(PASS_UNANSWERED))
    );
    assert!(
        ending.why.contains("has not answered a re-read for 1") || ending.why.contains("for 20 s"),
        "{ending:?}"
    );
    assert_eq!(r.finish(), Ok(()));

    let answered = |bytes: &'static [u8]| {
        let c = planted(move |out| {
            let _ = send(out, bytes);
            0
        });
        std::thread::sleep(Duration::from_millis(100));
        Some(c)
    };
    // An answer that waited comes before the timers.
    let mut r = start();
    r.current = answered(b"playpen-reread 1 stop it was revoked\n");
    let Step::End(ending) = r.step(monotonic() + nanos(Duration::from_secs(20))) else {
        panic!("revoked")
    };
    assert_eq!(
        (ending.why.as_str(), ending.lapse),
        ("it was revoked", None)
    );
    let mut r = start();
    r.current = answered(b"playpen-reread 1 unchanged\n");
    let later = monotonic() + nanos(Duration::from_secs(20));
    let Step::Renew(end) = r.step(later) else {
        panic!("a good answer")
    };
    assert!(end < later, "from the read's start, so of no use now");
    let Step::End(ending) = r.step(later) else {
        panic!("the lease is over")
    };
    assert_eq!((ending.by_pass, ending.lapse), (false, Some(PLAYPEN_SLOW)));
    assert!(
        ending.why.contains("was not found revoked (last read at 2"),
        "{ending:?}"
    );
}

/// Once the run has ended, a re-read made again after the pass expired
/// judges it at the run's end; an expiry before that end, a revocation and
/// an unreadable pass still count. And no lease closed the network then.
fn what_counts_after_the_end() {
    let f = Files::new("after-end");
    let until = (OffsetDateTime::now_utc() + Duration::from_secs(3))
        .replace_nanosecond(0)
        .unwrap_or_else(|e| panic!("{e}"));
    let shown = until
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|e| panic!("{e}"));
    f.write_until("Example", "443", false, &shown);
    let watch = f.watch();
    let start = || Rereads::new(watch.clone(), Duration::from_millis(5), monotonic());
    while OffsetDateTime::now_utc() <= until {
        std::thread::sleep(Duration::from_millis(20));
    }
    let stops = |r: &mut Rereads, word: &str| match next(r) {
        Step::End(ending) => assert!(ending.by_pass && ending.why.contains(word), "{ending:?}"),
        other => panic!("{other:?}, not {word}"),
    };
    stops(&mut start(), "expired");
    let before = until - Duration::from_secs(1);
    let mut r = start();
    r.run_ended(before);
    assert!(matches!(next(&mut r), Step::Renew(_)), "expired later");
    let mut r = start();
    r.run_ended(until);
    stops(&mut r, "expired");
    f.write_until("Example", "443", true, &shown);
    let mut r = start();
    r.run_ended(before);
    stops(&mut r, "revoked");
    f.write_until("Example", "444", false, &shown);
    let mut r = start();
    r.run_ended(before);
    stops(&mut r, "changed");
    std::fs::remove_file(&f.pass).unwrap_or_else(|e| panic!("{e}"));
    let mut r = start();
    r.run_ended(before);
    stops(&mut r, "can no longer be read");

    for (ended, closed) in [(None, true), (Some(before), false)] {
        let mut r = start();
        r.ended = ended;
        r.fault = Some("fork failed: EAGAIN".into());
        let of_fault = r.lapsed(r.since + nanos(LEASE), None).why;
        r.fault = None;
        let of_slowness = r.lapsed(r.since + nanos(LEASE), None).why;
        for why in [of_fault, of_slowness] {
            assert_eq!(
                why.contains("the run's network was closed"),
                closed,
                "{why}"
            );
        }
    }
}

/// Runs [`the_child_alone`] in a process with one thread: the tests above
/// fork, which this one may not.
#[test]
fn the_child() {
    let me = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let out = std::process::Command::new(me)
        .args([
            "reread::tests::the_child_alone",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PLAYPEN_REREAD_ALONE", "1")
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("ALL RAN"),
        "{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
