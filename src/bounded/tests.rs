use super::*;
use std::time::Instant;

/// Its end, once the pipe has closed; it is taken from meanwhile.
fn end_of(c: &mut Child, max: usize) -> Result<(), String> {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        c.take(max)?;
        if c.ended()
            && let Some(how) = c.status()
        {
            return how;
        }
        assert!(Instant::now() < until, "no end");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn started(keep: &[RawFd], work: impl FnOnce(&OwnedFd) -> i32) -> Child {
    Child::start(keep, work).unwrap_or_else(|e| panic!("{e}"))
}

/// In a process of its own ([`the_child`] runs it), and there in a fork,
/// which has one thread, as the launcher has.
#[test]
#[ignore = "a helper process of the_child"]
fn the_child_alone() {
    if std::env::var_os("PLAYPEN_BOUNDED_ALONE").is_none() {
        return;
    }
    let ForkResult::Parent { child } = fork_checked().unwrap_or_else(|e| panic!("{e}")) else {
        let ran = catch_unwind(|| {
            assert_eq!(thread_count(), Ok(1));
            how_it_ended_is_told();
            it_holds_only_what_it_was_given();
            one_that_never_ends_is_killed_and_reaped();
            println!("ALL RAN");
        });
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(i32::from(ran.is_err())) }
    };
    assert_eq!(reap_within(child, Duration::from_secs(60)), Ok(()));
}

fn how_it_ended_is_told() {
    let mut c = started(&[], |out| i32::from(!send(out, &vec![b'x'; 200_000])));
    assert_eq!(end_of(&mut c, 200_000), Ok(()));
    assert_eq!(c.said().len(), 200_000);
    let mut c = started(&[], |out| i32::from(!send(out, &vec![b'x'; 200_000])));
    assert_eq!(
        end_of(&mut c, 199_999),
        Err("its answer is too long".into())
    );
    assert_eq!(c.reap(Duration::from_secs(2)), Ok(()));
    let mut c = started(&[], |_| 7);
    assert_eq!(end_of(&mut c, 0), Err("it exited with status 7".into()));
    let mut c = started(&[], |_| panic!("planted"));
    assert_eq!(end_of(&mut c, 0), Err("it exited with status 101".into()));
    let mut c = started(&[], |_| {
        let _ = kill(getpid(), Signal::SIGKILL);
        0
    });
    assert_eq!(end_of(&mut c, 0), Err("it was killed by SIGKILL".into()));
}

fn it_holds_only_what_it_was_given() {
    let mut c = started(&[], |_| {
        i32::from(std::env::current_dir().ok().as_deref() != Some(std::path::Path::new("/")))
    });
    assert_eq!(end_of(&mut c, 0), Ok(()), "it works in /");
    let given = std::fs::File::open("/dev/zero").unwrap_or_else(|e| panic!("{e}"));
    let _other = std::fs::File::open("/dev/full").unwrap_or_else(|e| panic!("{e}"));
    let mut c = started(&[given.as_raw_fd()], |out| {
        let mut open: Vec<String> = (0..64)
            .filter_map(|fd| std::fs::read_link(format!("/proc/self/fd/{fd}")).ok())
            .map(|p| p.to_string_lossy().into_owned())
            .map(|p| {
                if p.starts_with("pipe:") {
                    "pipe".into()
                } else {
                    p
                }
            })
            .collect();
        open.sort();
        let session = getpid() == nix::unistd::getsid(None).unwrap_or(Pid::from_raw(0));
        i32::from(!send(
            out,
            format!("{} {session}", open.join(" ")).as_bytes(),
        ))
    });
    assert_eq!(end_of(&mut c, 4096), Ok(()));
    assert_eq!(
        String::from_utf8_lossy(c.said()),
        "/dev/null /dev/null /dev/null /dev/zero pipe true"
    );
}

fn one_that_never_ends_is_killed_and_reaped() {
    let mut c = started(&[], |out| {
        let _ = send(out, b"here");
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    let until = Instant::now() + Duration::from_secs(20);
    while c.said() != b"here" {
        assert!(Instant::now() < until && c.take(64).is_ok(), "nothing said");
    }
    assert!(!c.ended() && c.status().is_none());
    let pid = c.pid;
    assert_eq!(c.reap(Duration::from_secs(2)), Ok(()));
    assert_eq!(kill(pid, None), Err(Errno::ESRCH));
}

/// Runs [`the_child_alone`] in a process with one thread.
#[test]
fn the_child() {
    let me = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    #[expect(clippy::disallowed_methods, reason = "its waits are bounded")]
    let out = std::process::Command::new(me)
        .args([
            "bounded::tests::the_child_alone",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PLAYPEN_BOUNDED_ALONE", "1")
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("ALL RAN"),
        "{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
