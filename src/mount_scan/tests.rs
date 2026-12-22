use super::*;
use crate::fuse_hang::{Never, mounted, serve};
use crate::sandbox::fork_checked;
use nix::mount::{MsFlags, mount};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{ForkResult, Pid};
use std::io::BufRead as _;
use std::process::{Command, Stdio};

/// The temporary directory, or for a test in namespaces of its own the
/// directory [`the_scan`] made there: its PID is the same in every run.
fn base() -> PathBuf {
    std::env::var_os("PLAYPEN_MOUNTS_ALONE").map_or_else(std::env::temp_dir, PathBuf::from)
}

fn scratch(name: &str) -> PathBuf {
    let d = base().join(format!("playpen-mounts-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    d
}

fn put(p: &Path) {
    let dir = p.parent().unwrap_or_else(|| panic!("{}", p.display()));
    fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{e}"));
    fs::write(p, p.display().to_string()).unwrap_or_else(|e| panic!("{e}"));
}

fn table(what: &'static str, info: &Path, root: &Path) -> Table {
    Table::open(what, info, root).unwrap_or_else(|e| panic!("{e}"))
}

fn device(p: &Path) -> (u32, u32) {
    let files = Files::of(&[p]).unwrap_or_else(|e| panic!("{e}"));
    *files
        .filesystems
        .first()
        .unwrap_or_else(|| panic!("no filesystem"))
}

/// [`scan`] of the host's mounts for `dirs`.
fn scan_for(dirs: &[PathBuf]) -> Found {
    let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
    scan(&host(), Files::of(&dirs), &mut || false)
}

/// A table of `lines` in a file, seen from `/`.
fn made(dir: &Path, lines: &str) -> Table {
    let info = dir.join("mountinfo");
    fs::write(&info, lines).unwrap_or_else(|e| panic!("{e}"));
    table("a made table", &info, Path::new("/"))
}

/// All but the fork: what the items come to when each is looked at here.
fn judged(t: Table, dirs: &[&Path], between: impl FnOnce()) -> Found {
    let mut found = Found::default();
    let files = Files::of(dirs).unwrap_or_else(|e| panic!("{e}"));
    let tables = [t];
    let items = sort_out(&tables, &files, &mut found);
    let ends: Vec<_> = items
        .iter()
        .map(|i| Some(End::Looked(look(i, &files.ids))))
        .collect();
    between();
    judge(&tables, &items, &ends, &files, None, &mut found);
    found
}

#[test]
fn mount_fields_are_unescaped() {
    assert_eq!(unescape(br"/a\040b\134c\011"), b"/a b\\c\t");
    assert_eq!(unescape(br"/end\04"), b"/end\\04");
}

/// Mount points come with their escapes undone, a name that only begins as
/// the run's does is not the run's, and a line that cannot be read is a
/// problem and not passed over.
#[test]
fn a_mount_point_is_unescaped_and_a_line_that_cannot_be_read_is_a_problem() {
    let dir = scratch("lines");
    let run = dir.join("run dir\\x");
    fs::create_dir_all(run.join("out")).unwrap_or_else(|e| panic!("{e}"));
    let shown = run
        .to_string_lossy()
        .replace('\\', "\\134")
        .replace(' ', "\\040");
    let good = format!(
        "22 1 0:21 / / rw - ext4 /dev/x rw\n\
         40 22 0:30 / {shown}/out rw - ext4 /dev/y rw\n\
         41 22 0:31 / {shown}-other rw - tmpfs t rw\n"
    );
    let found = judged(made(&dir, &good), &[&run], || {});
    assert_eq!(found.naming[0].len(), 1, "{found:?}");
    assert!(found.naming[0][0].starts_with("40 "), "{found:?}");
    assert_eq!(found.problems, Vec::<String>::new());
    for bad in [
        "x 22 0:9 / /a rw",
        "42 22 09 / /a rw",
        "42 22 0:x / /a rw",
        "42 22 0:9 /",
        "42 22 0:9 / a rw",
        "42",
    ] {
        let found = judged(made(&dir, &format!("{good}{bad}\n")), &[&run], || {});
        assert_eq!(found.problems.len(), 1, "{bad:?}: {found:?}");
        assert!(
            found.problems[0].contains(&format!(
                "cannot be read, so its mount was not looked at: {bad:?}"
            )),
            "{found:?}"
        );
    }
    let found = judged(made(&dir, ""), &[&run], || {});
    assert_eq!(found.problems, ["a made table have no mount"]);
    let e = Table::open("x", &dir.join("none"), Path::new("/")).err();
    assert!(e.is_some_and(|e| e.starts_with("cannot read ")));
    // Directories never made have nothing mounted at or from them.
    assert_eq!(
        scan(
            &[made(&dir, "x\n")],
            Files::of(&[&dir.join("gone")]),
            &mut || false
        )
        .problems,
        Vec::<String>::new()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A mount that cannot be looked at is a notice on another filesystem. On
/// the run's own, what mountinfo says it shows decides: found, a notice, or
/// a problem when that is not to be relied on. One unmounted meanwhile is
/// nothing.
#[test]
fn a_failed_look_is_said_and_counts_only_on_the_runs_own_filesystem() {
    let dir = scratch("failed");
    put(&dir.join("run/file"));
    put(&dir.join("run/out/file"));
    let run = dir.join("run");
    let (major, minor) = device(&run);
    let own = format!("{major}:{minor}");
    let (_, place) = place_of(&run).unwrap_or_else(|e| panic!("{e}"));
    let place = place.unwrap_or_else(|e| panic!("run these tests on a filesystem of TOLD: {e}"));
    let line = |id: u32, dev: &str, root: &str, kind: &str| {
        format!(
            "{id} 1 {dev} {root} {}/gone rw - {kind} x rw\n",
            dir.display()
        )
    };
    let (none, info) = (Vec::<String>::new(), dir.join("mountinfo"));
    let found = judged(made(&dir, &line(7, "4095:1", "/", "ext4")), &[&run], || {});
    assert_eq!(found.problems, none);
    assert_eq!(found.notices.len(), 1, "{found:?}");
    assert!(
        found.notices[0].contains("/gone (a made table): No such file"),
        "{found:?}"
    );
    let inside = place.join("file").display().to_string();
    let beside = format!("{}-2/file", place.display());
    for (root, kind, how) in [
        (inside.as_str(), "ext4", "named"),
        (&place.display().to_string(), "btrfs", "named"),
        (&beside, "tmpfs", "notice"),
        ("/", "overlay", "notice"),
        (
            "/",
            "nfs4",
            "what mountinfo says of \"nfs4\" is not relied on",
        ),
        (
            &inside,
            "fuse.x",
            "what mountinfo says of \"fuse.x\" is not relied on",
        ),
        (
            &format!("{beside}//deleted"),
            "ext4",
            "what it shows was deleted",
        ),
        (
            "net:[1]",
            "ext4",
            "mountinfo gives no path for what it shows",
        ),
    ] {
        let found = judged(made(&dir, &line(7, &own, root, kind)), &[&run], || {});
        let (named, problems) = (found.naming[0].len(), found.problems.join(" "));
        match how {
            "named" => assert_eq!(
                (named, &found.problems, &found.notices),
                (1, &none, &none),
                "{root}"
            ),
            "notice" => assert_eq!(
                (named, &found.problems, found.notices.len()),
                (0, &none, 1),
                "{root}"
            ),
            why => assert!(named == 0 && problems.contains(why), "{root}: {found:?}"),
        }
    }
    // A second link of a run file has another path: only what is inside is
    // told then.
    fs::hard_link(run.join("file"), dir.join("link")).unwrap_or_else(|e| panic!("{e}"));
    let found = judged(made(&dir, &line(7, &own, &beside, "ext4")), &[&run], || {});
    assert!(
        found.problems.join(" ").contains("/run/file has 2 links"),
        "{found:?}"
    );
    let found = judged(made(&dir, &line(7, &own, &inside, "ext4")), &[&run], || {});
    assert_eq!((found.naming[0].len(), &found.problems), (1, &none));
    let found = judged(made(&dir, &line(7, &own, &beside, "ext4")), &[&run], || {
        fs::write(&info, line(8, &own, &beside, "ext4")).unwrap_or_else(|e| panic!("{e}"));
    });
    assert_eq!(
        found,
        Found {
            naming: vec![vec![]],
            ..Found::default()
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A directory whose place was not recorded: nothing can be told, on any
/// filesystem, but that a mount shows a file of another that was.
#[test]
fn a_directory_with_no_recorded_place_leaves_nothing_told() {
    let dir = scratch("unrecorded");
    put(&dir.join("run/out/file"));
    let run = dir.join("run");
    let [first, second] = run_dirs(&run, None);
    let mut files = Files::of(&[&first, &second]).unwrap_or_else(|e| panic!("{e}"));
    let at = |root: &Path, device: (u32, u32)| Mount {
        id: 7,
        device,
        root: root.as_os_str().as_bytes().to_vec(),
        point: "/x".into(),
        kind: b"ext4".to_vec(),
    };
    let (on, place) = place_of(&run).unwrap_or_else(|e| panic!("{e}"));
    let place = place.unwrap_or_else(|e| panic!("{e}"));
    let parent = place.parent().unwrap_or_else(|| panic!("no parent"));
    let beside = parent.join("run-2");
    assert_eq!(settle(&at(&place, on), &files), Told::Named);
    assert_eq!(settle(&at(&beside, on), &files), Told::Not);
    assert_eq!(settle(&at(parent, on), &files), Told::Above);
    files.given[0].place = None;
    for (root, device) in [
        (&*place, on),
        (&place.join("file"), on),
        (&beside, on),
        (parent, on),
        (&beside, (4095, 1)),
    ] {
        let told = settle(&at(root, device), &files);
        assert!(
            matches!(&told, Told::Cannot(why) if why.contains("was not recorded")),
            "{}: {told:?}",
            root.display()
        );
    }
    assert_eq!(settle(&at(&place.join("out"), on), &files), Told::Named);
    let _ = fs::remove_dir_all(&dir);
}

/// Thousands of mounts of the run's filesystem that fail to be looked at:
/// the table is read again once for them all, not for each.
#[test]
fn many_failed_mounts_are_judged_with_one_more_read_of_the_table() {
    use std::fmt::Write as _;
    let dir = scratch("thousands");
    let run = dir.join("run");
    put(&run.join("file"));
    let (major, minor) = device(&run);
    let mut lines = String::new();
    for id in 0..5000 {
        let _ = writeln!(
            lines,
            "{id} 1 {major}:{minor} /x {}/gone rw - ext4 x rw",
            dir.display()
        );
    }
    let from = Instant::now();
    let found = judged(made(&dir, &lines), &[&run, &run.join("out")], || {});
    println!("OBS 5000 judged in {:?}", from.elapsed());
    assert_eq!(found.problems, Vec::<String>::new());
    assert!(found.notices[0].starts_with("5000 mounts "), "{found:?}");
    assert!(from.elapsed() < Duration::from_secs(5));
    let _ = fs::remove_dir_all(&dir);
}

/// Every prefix of what a child says is read as what it had looked at by
/// then, never as done, and anything out of order is refused.
#[test]
fn only_what_the_child_said_in_order_is_an_answer() {
    let todo = [4, 9, 2];
    let whole = b"at 4\nother 4\nat 9\nfailed 9 13\nat 2\nmatch 2\ndone\n";
    let all = vec![Look::Other, Look::Failed(Errno::EACCES), Look::Match];
    assert_eq!(read_answers(whole, &todo), Ok((all.clone(), true, 7)));
    for cut in 0..whole.len() {
        let (looks, done, _) =
            read_answers(&whole[..cut], &todo).unwrap_or_else(|e| panic!("{cut}: {e}"));
        assert!(!done && all.starts_with(&looks), "{cut}: {looks:?}");
    }
    for bad in [
        "other 4\n",
        "at 9\n",
        "at 4\nother 9\n",
        "at 4\nat 4\n",
        "at 4\nfailed 4\n",
        "at 4\nfine 4\n",
        "at 4\nother 4\ndone\n",
        "done\n",
        "\n",
    ] {
        assert!(read_answers(bad.as_bytes(), &todo).is_err(), "{bad:?}");
    }
}

/// The harness has threads: nothing is looked at, and that is a problem.
#[test]
fn a_process_with_another_thread_looks_at_nothing_and_says_so() {
    let dir = scratch("threads");
    put(&dir.join("run/file"));
    put(&dir.join("run/out/file"));
    let found = std::thread::scope(|s| {
        s.spawn(|| std::thread::sleep(Duration::from_millis(300)));
        let host = table(
            "the host's mounts",
            Path::new("/proc/self/mountinfo"),
            Path::new("/"),
        );
        scan(&[host], Files::of(&[&dir.join("run")]), &mut || false)
    });
    assert!(
        found
            .problems
            .iter()
            .any(|p| p.contains("threads and may not fork")),
        "{found:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The servers of hung mounts, killed at the end, which ends what waits on
/// them.
struct Servers(Vec<Pid>);

impl Servers {
    fn hang(&mut self, at: &Path, never: Never) {
        fs::create_dir_all(at).unwrap_or_else(|e| panic!("{e}"));
        match fork_checked().unwrap_or_else(|e| panic!("{e}")) {
            ForkResult::Child => serve(at, never),
            ForkResult::Parent { child } => self.0.push(child),
        }
        let until = Instant::now() + Duration::from_secs(20);
        while !mounted(at) {
            assert!(Instant::now() < until, "no mount at {}", at.display());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn end(&mut self) {
        for p in self.0.drain(..) {
            let _ = kill(p, Signal::SIGKILL);
        }
    }
}

/// Waits for a fork that runs a scene, and fails when that did:
/// `reap_within` does not tell the exit status.
fn ran_well(child: Pid, limit: Duration) {
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    let until = Instant::now() + limit;
    loop {
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        let status = waitpid(child, Some(WaitPidFlag::WNOHANG));
        if status != Ok(WaitStatus::StillAlive) {
            assert_eq!(status, Ok(WaitStatus::Exited(child, 0)), "a scene failed");
            return;
        }
        assert!(Instant::now() < until, "a scene did not end");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn bind(from: &Path, to: &Path) {
    mount(Some(from), to, None::<&str>, MsFlags::MS_BIND, None::<&str>)
        .unwrap_or_else(|e| panic!("bind {} at {}: {e}", from.display(), to.display()));
}

fn tmpfs(at: &Path) {
    mount(Some("t"), at, Some("tmpfs"), MsFlags::empty(), None::<&str>)
        .unwrap_or_else(|e| panic!("tmpfs at {}: {e}", at.display()));
}

fn host() -> [Table; 1] {
    [table(
        "the host's mounts",
        Path::new("/proc/self/mountinfo"),
        Path::new("/proc/self/root"),
    )]
}

/// [`scan`], and how long it took.
fn timed(run: &Path) -> (Found, Duration) {
    let from = Instant::now();
    let found = scan_for(&run_dirs(run, None));
    println!("OBS {:.2} s {found:#?}", from.elapsed().as_secs_f64());
    (found, from.elapsed())
}

/// In a user and mount namespace of its own ([`the_scan`] runs it), and
/// there in a fork, which has one thread, as the launcher has.
#[test]
#[ignore = "a helper process of the_scan"]
fn the_scan_alone() {
    if std::env::var_os("PLAYPEN_MOUNTS_ALONE").is_none() {
        return;
    }
    let ForkResult::Parent { child } = fork_checked().unwrap_or_else(|e| panic!("{e}")) else {
        let ran = std::panic::catch_unwind(|| {
            assert_eq!(crate::sandbox::thread_count(), Ok(1));
            what_is_mounted_is_found();
            a_hung_mount_of_another_filesystem_is_a_notice();
            many_hung_mounts_hold_up_three_children_at_most();
            mounts_under_a_hung_one_are_told_by_mountinfo();
            mounts_under_a_healthy_one_are_told_by_mountinfo();
            mounts_under_a_private_directory_are_told_by_mountinfo();
            each_directory_of_a_run_is_told_by_mountinfo();
            what_a_stopped_playpen_had_not_seen_is_not_called_slow();
            mountinfo_agrees_on_each_filesystem_at_hand();
            a_scan_whose_playpen_is_killed_leaves_nothing_once_the_mount_goes();
            a_thousand_covered_mounts_are_judged_within_the_bound();
            println!("ALL RAN");
        });
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(i32::from(ran.is_err())) }
    };
    ran_well(child, Duration::from_secs(100));
}

/// A tmpfs under the run, a bind of a run file and one of a run directory
/// elsewhere, a bind of a bind: each is found, and nothing else is said, nor
/// of a mount of the directory the run is in.
fn what_is_mounted_is_found() {
    let dir = scratch("found");
    let run = dir.join("run dir");
    put(&run.join("out/file"));
    fs::create_dir_all(run.join("out/sub")).unwrap_or_else(|e| panic!("{e}"));
    for f in ["file-at", "again-at", "beside/file"] {
        put(&dir.join(f));
    }
    for d in ["dir-at", "above-at"] {
        fs::create_dir_all(dir.join(d)).unwrap_or_else(|e| panic!("{e}"));
    }
    let (none, _) = timed(&run);
    assert_eq!(
        none,
        Found {
            naming: vec![vec![]],
            ..Found::default()
        }
    );
    tmpfs(&run.join("out/sub"));
    bind(&run.join("out/file"), &dir.join("file-at"));
    bind(&dir.join("file-at"), &dir.join("again-at"));
    bind(&run.join("out"), &dir.join("dir-at"));
    // The run's files can be seen through this one, as through `/`.
    bind(&dir, &dir.join("above-at"));
    let (found, took) = timed(&run);
    assert_eq!(found.naming[0].len(), 4, "{found:?}");
    for point in ["run\\040dir/out/sub", "file-at", "again-at", "dir-at"] {
        assert!(found.naming[0].iter().any(|l| l.contains(point)), "{point}");
    }
    assert_eq!(
        (found.problems.len(), found.notices.len()),
        (0, 0),
        "{found:?}"
    );
    assert!(took < Duration::from_secs(3), "{took:?}");
    let (beside, _) = timed(&dir.join("beside"));
    assert_eq!(beside.naming, [Vec::<String>::new()]);
}

/// One filesystem that does not answer, at two mounts: named once, the
/// check stands, and a bind of a run file is found all the same.
fn a_hung_mount_of_another_filesystem_is_a_notice() {
    let dir = scratch("hung");
    let run = dir.join("run");
    put(&run.join("file"));
    put(&run.join("out/file"));
    put(&dir.join("at"));
    let mut servers = Servers(Vec::new());
    servers.hang(&dir.join("hung"), Never::Attr);
    fs::create_dir_all(dir.join("hung-too")).unwrap_or_else(|e| panic!("{e}"));
    bind(&dir.join("hung"), &dir.join("hung-too"));
    bind(&run.join("file"), &dir.join("at"));
    let (found, took) = timed(&run);
    servers.end();
    assert_eq!(found.problems, Vec::<String>::new());
    assert_eq!(found.naming[0].len(), 1, "{found:?}");
    let said = found.notices.join("\n");
    assert!(
        said.contains("1 mount of another filesystem did not answer")
            && said.contains(&format!(
                "{}: no answer in 1.",
                dir.join("hung (the host's mounts)").display()
            )),
        "{said}"
    );
    assert!(
        took >= OTHER_WITHIN && took < Duration::from_secs(4),
        "{took:?}"
    );
}

fn many_hung_mounts_hold_up_three_children_at_most() {
    let dir = scratch("many");
    let run = dir.join("run");
    put(&run.join("file"));
    put(&run.join("out/file"));
    let mut servers = Servers(Vec::new());
    for i in 0..8 {
        servers.hang(&dir.join(format!("hung{i}")), Never::Attr);
    }
    let (found, took) = timed(&run);
    servers.end();
    assert_eq!(found.problems, Vec::<String>::new());
    let said = found.notices.join("\n");
    assert!(
        said.contains("3 mounts of other filesystems did not answer"),
        "{said}"
    );
    assert!(
        said.contains("5 mounts of other filesystems were not looked at"),
        "{said}"
    );
    assert!(
        took < ALL_WITHIN + REAP_WITHIN + Duration::from_secs(2),
        "{took:?}"
    );
}

/// Mounts of the run's filesystem that no `stat` reaches: a bind of a run
/// file is found, one of another file is a notice, and once a run file has
/// a second link that one is a problem.
/// Why no `stat` reached it is one of `whys`.
fn unreached(run: &Path, dir: &Path, at: [&Path; 2], whys: &[&str], scan: impl Fn() -> Found) {
    let [ours, other] = at;
    let found = scan();
    assert_eq!(found.problems, Vec::<String>::new());
    assert_eq!(found.naming[0].len(), 1, "{found:?}");
    assert!(
        found.naming[0][0].contains(&format!(" {} ", ours.display())),
        "{found:?}"
    );
    let said = found.notices.join("\n");
    let named = |said: &str| {
        whys.iter()
            .any(|why| said.contains(&format!("{} (the host's mounts): {why}", other.display())))
    };
    assert!(
        said.contains("could not be looked at, and by its entry in mountinfo is not one of them")
            && named(&said),
        "{said}"
    );
    let link = dir.join("link");
    fs::hard_link(run.join("file"), &link).unwrap_or_else(|e| panic!("{e}"));
    let found = scan();
    assert_eq!(found.naming[0].len(), 1, "{found:?}");
    let said = found.problems.join("\n");
    assert!(
        named(&said) && said.contains("/run/file has 2 links"),
        "{said}"
    );
    fs::remove_file(&link).unwrap_or_else(|e| panic!("{e}"));
}

/// A run, and in `cover` a bind of a run file (`ours`) and of another
/// (`other`).
fn two_binds(name: &str) -> (PathBuf, PathBuf, [PathBuf; 2]) {
    let dir = scratch(name);
    let (run, at) = (
        dir.join("run"),
        ["ours", "other"].map(|n| dir.join("cover").join(n)),
    );
    for f in [
        &run.join("file"),
        &run.join("out/file"),
        &dir.join("other"),
        &at[0],
        &at[1],
    ] {
        put(f);
    }
    bind(&run.join("file"), &at[0]);
    bind(&dir.join("other"), &at[1]);
    (dir, run, at)
}

fn mounts_under_a_hung_one_are_told_by_mountinfo() {
    let (dir, run, [ours, other]) = two_binds("under-hung");
    let mut servers = Servers(Vec::new());
    servers.hang(&dir.join("cover"), Never::Lookup);
    // The first has its 3 s. The second's end with the 6 s for all, and
    // either may be seen to be over first.
    let whys = [
        "the time was up before an answer was seen",
        "no answer in 3.",
    ];
    unreached(&run, &dir, [&ours, &other], &whys, || {
        let (found, took) = timed(&run);
        assert!(
            took >= OWN_WITHIN && took < Duration::from_secs(9),
            "{took:?}"
        );
        found
    });
    servers.end();
    away(&[&dir.join("cover"), &ours, &other]);
}

/// Takes the mounts at `points` away, the last made first.
fn away(points: &[&Path]) {
    for p in points {
        nix::mount::umount2(*p, nix::mount::MntFlags::MNT_DETACH)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }
}

fn mounts_under_a_healthy_one_are_told_by_mountinfo() {
    let (dir, run, [ours, other]) = two_binds("under");
    tmpfs(&dir.join("cover"));
    unreached(
        &run,
        &dir,
        [&ours, &other],
        &["No such file or directory"],
        || timed(&run).0,
    );
    put(&ours);
    put(&other);
    unreached(
        &run,
        &dir,
        [&ours, &other],
        &["another mount covers it"],
        || timed(&run).0,
    );
    away(&[&dir.join("cover"), &ours, &other]);
}

/// As dockerd's directories are to a user: bound onto themselves below one
/// that the scan may not enter. On main both were passed over.
fn mounts_under_a_private_directory_are_told_by_mountinfo() {
    let dir = scratch("private");
    let run = dir.join("run");
    let own = dir.join("cover/self");
    put(&run.join("file"));
    put(&run.join("out/file"));
    put(&dir.join("cover/ours"));
    fs::create_dir_all(&own).unwrap_or_else(|e| panic!("{e}"));
    bind(&own, &own);
    bind(&run.join("file"), &dir.join("cover/ours"));
    let mode = |m: u32| {
        fs::set_permissions(
            dir.join("cover"),
            std::os::unix::fs::PermissionsExt::from_mode(m),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    };
    mode(0);
    let ForkResult::Parent { child } = fork_checked().unwrap_or_else(|e| panic!("{e}")) else {
        let ran = std::panic::catch_unwind(|| {
            // Without its capabilities this user is any owner of a
            // directory of mode 0.
            let head: [u32; 2] = [0x2008_0522, 0];
            let none = [0u32; 6];
            // SAFETY: capset reads the two live arrays, of the sizes this
            // version has.
            let r = unsafe { libc::syscall(libc::SYS_capset, head.as_ptr(), none.as_ptr()) };
            assert_eq!(r, 0);
            let at = [&dir.join("cover/ours") as &Path, &own];
            unreached(&run, &dir, at, &["Permission denied"], || timed(&run).0);
        });
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(i32::from(ran.is_err())) }
    };
    ran_well(child, Duration::from_secs(30));
    mode(0o755);
    away(&[&dir.join("cover/ours"), &own]);
}

/// The run's filesystem mounted at 1000 points, each covered by a mount of
/// another, and 2000 more mounts of that: every covered one is judged by the
/// table as it is after the looking. Two tables, as the teardown has. The
/// last scene: its mounts stay.
fn a_thousand_covered_mounts_are_judged_within_the_bound() {
    let dir = scratch("covered");
    let run = dir.join("run");
    put(&run.join("out/file"));
    for f in ["beside", "elsewhere/file"] {
        fs::create_dir_all(dir.join("elsewhere")).unwrap_or_else(|e| panic!("{e}"));
        if f == "elsewhere/file" {
            tmpfs(&dir.join("elsewhere"));
        }
        put(&dir.join(f));
    }
    for n in 0..3000 {
        let at = dir.join(format!("at/{n}"));
        put(&at);
        if n < 1000 {
            bind(&dir.join("beside"), &at);
        }
        bind(&dir.join("elsewhere/file"), &at);
    }
    let [one] = host();
    let [two] = host();
    let from = Instant::now();
    let found = scan(
        &[one, two],
        Files::of(&[&run, &run.join("out")]),
        &mut || false,
    );
    let took = from.elapsed();
    println!("OBS 1000 covered of 4000, two tables: {took:?}");
    assert_eq!(found.problems, Vec::<String>::new());
    assert!(
        found
            .notices
            .iter()
            .any(|n| n.starts_with("2000 mounts ") && n.contains("another mount covers it")),
        "{:?}",
        found.notices
    );
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// Every place a run's files can be, as the teardown passes them and in the
/// other order: the output in the run's directory, on its filesystem, on
/// another. Binds that no `stat` reaches, of each directory and of a file in
/// it, are found when it is one of the run's and are notices when it is not.
fn each_directory_of_a_run_is_told_by_mountinfo() {
    let dir = scratch("layouts");
    let (run, same, other) = (
        dir.join("run"),
        dir.join("artifacts"),
        dir.join("elsewhere/artifacts"),
    );
    fs::create_dir_all(dir.join("elsewhere")).unwrap_or_else(|e| panic!("{e}"));
    tmpfs(&dir.join("elsewhere"));
    let beside = dir.join("beside");
    let shown = [
        beside.clone(),
        run.clone(),
        run.join("file"),
        run.join("out"),
        run.join("out/file"),
        same.clone(),
        same.join("file"),
        other.clone(),
        other.join("file"),
        dir.clone(),
    ];
    for f in shown.iter().filter(|p| p.ends_with("file")) {
        put(f);
    }
    put(&beside);
    let at: Vec<PathBuf> = (0..shown.len())
        .map(|n| dir.join(format!("cover/{n}")))
        .collect();
    for (from, to) in shown.iter().zip(&at) {
        if from.is_dir() {
            fs::create_dir_all(to).unwrap_or_else(|e| panic!("{e}"));
        } else {
            put(to);
        }
        bind(from, to);
    }
    tmpfs(&dir.join("cover"));
    for artifacts in [None, Some(&*same), Some(&*other)] {
        let dirs = run_dirs(&run, artifacts);
        let turned = [dirs[1].clone(), dirs[0].clone()];
        for dirs in [dirs, turned] {
            let found = scan_for(&dirs);
            let mut of_the_run = 0;
            for (from, to) in shown.iter().zip(&at) {
                let expected = dirs.iter().any(|d| from.starts_with(d));
                of_the_run += usize::from(expected);
                let point = format!(" {} ", to.display());
                let named = found.naming[0].iter().any(|l| l.contains(&point));
                assert_eq!(
                    named,
                    expected,
                    "{} for {dirs:?}: {found:#?}",
                    from.display()
                );
            }
            println!("OBS {dirs:?}: {of_the_run} found");
            assert_eq!(found.naming[0].len(), of_the_run, "{found:#?}");
            assert_eq!(found.problems, Vec::<String>::new());
            for (to, words) in [
                (&at[0], "is not one of them: "),
                (&at[9], "seen through it: "),
            ] {
                let more = words.replace("is not one of them", "are not among them");
                let point = format!("{} (the host's mounts): No such file", to.display());
                assert!(
                    found
                        .notices
                        .iter()
                        .any(|n| n.contains(&point) && (n.contains(words) || n.contains(&more))),
                    "{words}{point}: {found:#?}"
                );
            }
        }
    }
    away(&[&dir.join("cover")]);
    away(&at.iter().map(PathBuf::as_path).collect::<Vec<_>>());
}

/// playpen stopped (SIGSTOP) until the deadline has passed, while its child
/// goes on: what the child had answered counts, and what it was at, which
/// playpen gave no time, could not be looked at and is not called slow.
fn what_a_stopped_playpen_had_not_seen_is_not_called_slow() {
    let dir = scratch("stopped");
    let run_at = dir.join("run");
    put(&run_at.join("file"));
    let ForkResult::Parent { child: playpen } = fork_checked().unwrap_or_else(|e| panic!("{e}"))
    else {
        let ran = std::panic::catch_unwind(|| {
            let line = "7 1 4095:1 / / rw - x x rw\n";
            let tables = [made(&dir, &line.repeat(4))];
            let files = Files::of(&[&run_at]).unwrap_or_else(|e| panic!("{e}"));
            let items = sort_out(&tables, &files, &mut Found::default());
            let me = nix::unistd::getpid();
            let deadline = Instant::now() + Duration::from_millis(500);
            let (ends, children, broken) = run(&items, &[], deadline, &mut || false, |_, out| {
                let _ = kill(me, Signal::SIGSTOP);
                let _ = send(out, b"at 0\nother 0\nat 1\nother 1\nat 2\n");
                std::thread::sleep(Duration::from_secs(100));
                0
            });
            for c in children {
                let _ = c.reap(Duration::from_secs(5));
            }
            println!("OBS stopped past the deadline: {ends:?}");
            let other = Some(End::Looked(Look::Other));
            assert_eq!(
                (ends, broken),
                (vec![other, other, Some(End::Cut), None], None)
            );
        });
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(i32::from(ran.is_err())) }
    };
    #[expect(clippy::disallowed_methods, reason = "it stops at once or ends")]
    let stopped = nix::sys::wait::waitpid(playpen, Some(nix::sys::wait::WaitPidFlag::WUNTRACED));
    assert!(
        matches!(stopped, Ok(nix::sys::wait::WaitStatus::Stopped(..))),
        "{stopped:?}"
    );
    std::thread::sleep(Duration::from_secs(1));
    let _ = kill(playpen, Signal::SIGCONT);
    ran_well(playpen, Duration::from_secs(20));
}

/// Mounts of many kinds beside and of a run in `base`, on one of [`TOLD`]:
/// wherever a `stat` answers, what mountinfo says is the same.
fn mountinfo_agrees_with_stat(base: &Path, on: &str) {
    let run = base.join("run dir");
    let old = base.join("before");
    put(&old.join("out/a b\\c\td\ne#"));
    put(&old.join("file"));
    for f in ["run dir-2/file", "moved/x/file", "gone"] {
        put(&base.join(f));
    }
    let at = |n: &str| base.join("at").join(n);
    let mut n = 0;
    let mut bound = |from: &Path| {
        n += 1;
        if from.is_dir() {
            fs::create_dir_all(at(&n.to_string())).unwrap_or_else(|e| panic!("{e}"));
        } else {
            put(&at(&n.to_string()));
        }
        bind(from, &at(&n.to_string()));
    };
    for f in [
        "before",
        "before/out",
        "before/file",
        "before/out/a b\\c\td\ne#",
        "run dir-2",
        "run dir-2/file",
        "moved",
        "moved/x",
        "moved/x/file",
    ] {
        bound(&base.join(f));
    }
    // Renamed once they are mounted: the run itself, and another directory.
    fs::rename(&old, &run).unwrap_or_else(|e| panic!("{e}"));
    fs::rename(base.join("moved"), base.join("moved to")).unwrap_or_else(|e| panic!("{e}"));
    for f in ["run dir/out", "moved to/x/file"] {
        bound(&base.join(f));
    }
    bound(base);
    let [t] = host();
    let (agreed, not) = compare(t, &[&run, &run.join("out")]).unwrap_or_else(|e| panic!("{e}"));
    println!("OBS mountinfo on {on}: {agreed} agree, not: {not:?}");
    let place = place_of(&run).unwrap_or_else(|e| panic!("{e}")).1;
    if let Err(e) = place {
        println!("OBS not compared on {on}: {e}");
        return;
    }
    assert!(agreed >= 12, "{agreed}");
    assert_eq!(not, Vec::<String>::new());
    let [t] = host();
    let named = judged(t, &[&run], || {}).naming[0].len();
    assert_eq!(named, 5, "the run's own binds");
    // A deleted file's mount cannot be told, and is not taken for told.
    bound(&base.join("gone"));
    let _ = fs::remove_file(base.join("gone"));
    let text = fs::read("/proc/self/mountinfo").unwrap_or_else(|e| panic!("{e}"));
    let gone = text
        .split(|&b| b == b'\n')
        .filter_map(parse)
        .find(|m| m.point == at(&n.to_string()));
    println!(
        "OBS deleted: {:?}",
        gone.as_ref()
            .map(|m| String::from_utf8_lossy(&m.root).into_owned())
    );
    assert!(gone.is_some_and(|m| m.told() == Err("what it shows was deleted".into())));
}

fn mountinfo_agrees_on_each_filesystem_at_hand() {
    mountinfo_agrees_with_stat(&scratch("agree"), "the temporary directory");
    let disk =
        std::env::var_os("PLAYPEN_MOUNTS_DISK").map_or_else(|| panic!("no disk"), PathBuf::from);
    mountinfo_agrees_with_stat(&disk, "the build's directory");
    for (name, upper) in [
        ("overlay-tmpfs", scratch("layers")),
        ("overlay-disk", disk.join("layers")),
    ] {
        let at = scratch(name);
        for d in ["low", "up", "work"] {
            fs::create_dir_all(upper.join(d)).unwrap_or_else(|e| panic!("{e}"));
        }
        put(&disk.join("low/run dir-2/file"));
        let options = format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            disk.join("low").display(),
            upper.join("up").display(),
            upper.join("work").display()
        );
        mount(
            Some("o"),
            &at,
            Some("overlay"),
            MsFlags::empty(),
            Some(options.as_str()),
        )
        .unwrap_or_else(|e| panic!("overlay: {e}"));
        mountinfo_agrees_with_stat(&at, name);
    }
}

/// playpen killed while the scan waits: its child is killed with it, and
/// one that a mount holds ends as soon as that answers or goes.
fn a_scan_whose_playpen_is_killed_leaves_nothing_once_the_mount_goes() {
    let dir = scratch("killed");
    let run = dir.join("run");
    put(&run.join("file"));
    put(&run.join("out/file"));
    let mut servers = Servers(Vec::new());
    servers.hang(&dir.join("hung"), Never::Attr);
    let ForkResult::Parent { child: playpen } = fork_checked().unwrap_or_else(|e| panic!("{e}"))
    else {
        let _ = scan(&host(), Files::of(&[&run]), &mut || false);
        // SAFETY: ends the forked child.
        unsafe { libc::_exit(0) }
    };
    let field = |pid: i32, name: &str| {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.map(|v| v.trim().to_owned())
    };
    let until = Instant::now() + Duration::from_secs(20);
    let held = loop {
        let children = fs::read_to_string(format!("/proc/{playpen}/task/{playpen}/children"));
        let one = children
            .ok()
            .and_then(|c| c.split(' ').next()?.parse::<i32>().ok());
        if let Some(c) = one
            && field(c, "State:").is_some_and(|s| s.starts_with('D') || s.starts_with('S'))
            && fs::read_to_string(format!("/proc/{c}/wchan")).is_ok_and(|w| w.contains("request"))
        {
            break c;
        }
        assert!(Instant::now() < until, "no child is held");
        std::thread::sleep(Duration::from_millis(2));
    };
    let _ = kill(playpen, Signal::SIGKILL);
    let _ = crate::sandbox::reap_within(playpen, Duration::from_secs(5));
    let gone = || field(held, "State:").is_none_or(|s| s.starts_with('Z'));
    std::thread::sleep(Duration::from_millis(200));
    println!(
        "OBS playpen killed: child {:?}, pending {:?}",
        field(held, "State:"),
        field(held, "ShdPnd:")
    );
    servers.end();
    let until = Instant::now() + Duration::from_secs(10);
    while !gone() {
        assert!(Instant::now() < until, "the child is still there");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Removes `d`, in which an overlay's work directory has mode 0.
fn cleared(d: &Path) {
    let mut todo = vec![d.to_path_buf()];
    while let Some(p) = todo.pop() {
        let _ = fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        for e in fs::read_dir(&p).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                todo.push(e.path());
            }
        }
    }
    fs::remove_dir_all(d).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
}

/// Runs [`the_scan_alone`] in namespaces where it may mount.
#[test]
fn the_scan() {
    let me = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let beside = me.parent().unwrap_or_else(|| panic!("no parent"));
    let made = [std::env::temp_dir().as_path(), beside]
        .map(|d| d.join(format!("playpen-mounts-{}", std::process::id())));
    for d in &made {
        fs::create_dir_all(d).unwrap_or_else(|e| panic!("{e}"));
    }
    #[expect(clippy::disallowed_methods, reason = "its waits are bounded")]
    let out = Command::new("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "--",
        ])
        .arg(&me)
        .args([
            "mount_scan::tests::the_scan_alone",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PLAYPEN_MOUNTS_ALONE", &made[0])
        .env("PLAYPEN_MOUNTS_DISK", &made[1])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    // Its mounts went with its namespace.
    for d in &made {
        cleared(d);
    }
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("ALL RAN"),
        "{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{said}");
}

/// A namespace's table and root, opened while its PID 1 lives, still tell
/// its mounts once that has ended, as playpen looks at the supervisor's.
#[test]
fn the_mounts_of_a_namespace_are_found_after_its_first_process_ended() {
    let dir = scratch("ended");
    let run = dir.join("run");
    put(&run.join("file"));
    put(&run.join("out/file"));
    put(&dir.join("at"));
    let mut child = Command::new("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--kill-child",
            "--",
            "sh",
            "-c",
        ])
        .arg("mount --bind \"$1/run/file\" \"$1/at\" && echo ready && exec sleep 100")
        .arg("sh")
        .arg(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("unshare: {e}"));
    let mut line = String::new();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("stdout")));
    let _ = out.read_line(&mut line);
    assert_eq!(line, "ready\n");
    // unshare is in the namespace itself; sh is its PID 1.
    let first = fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id()))
        .ok()
        .and_then(|c| c.trim().parse::<i32>().ok())
        .unwrap_or_else(|| panic!("no PID 1"));
    let t = table(
        "the run's own mounts",
        Path::new(&format!("/proc/{first}/mountinfo")),
        Path::new(&format!("/proc/{first}/root")),
    );
    let _ = kill(Pid::from_raw(first), Signal::SIGKILL);
    #[expect(clippy::disallowed_methods, reason = "its only child was killed")]
    let _ = child.wait();
    assert!(!Path::new(&format!("/proc/{first}")).exists());
    let again = |f: &File| f.try_clone().unwrap_or_else(|e| panic!("{e}"));
    let same = Table {
        what: t.what,
        info: again(&t.info),
        root: again(&t.root),
    };
    let (agreed, not) = compare(same, &[&run]).unwrap_or_else(|e| panic!("{e}"));
    println!("OBS mountinfo of an ended namespace: {agreed} agree, not: {not:?}");
    assert!(agreed > 0 && not.is_empty(), "{not:?}");
    let found = judged(t, &[&run], || {});
    assert_eq!(found.naming[0].len(), 1, "{found:?}");
    assert!(found.naming[0][0].contains("/at "), "{found:?}");
    let _ = fs::remove_dir_all(&dir);
}

/// What a child sends of the files is what it found, paths that are not
/// UTF-8 too; and a directory that goes on growing ends the listing.
#[test]
fn the_files_go_through_a_pipe_whole_and_are_bounded() {
    let dir = std::env::temp_dir().join(format!("bn3car-files-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let odd = dir.join(std::ffi::OsStr::from_bytes(b"run-\xff"));
    fs::create_dir_all(odd.join("out")).expect("mkdir");
    fs::write(odd.join("out/stdout"), "x").expect("write");
    fs::hard_link(odd.join("out/stdout"), odd.join("out/again")).expect("link");
    let files = Files::of(&[&odd, &odd.join("out"), &odd.join("gone")]).expect("files");
    let sent = serde_json::to_vec(&files).expect("to JSON");
    let got: Files = serde_json::from_slice(&sent).expect("from JSON");
    assert_eq!(format!("{got:?}"), format!("{files:?}"));
    // `out` is listed twice: by itself, and in the run's directory.
    assert_eq!(
        (got.given.len(), got.ids.len(), got.linked.len()),
        (2, 3, 4)
    );
    fs::remove_dir_all(&odd).expect("remove");
    // One total over both trees, each entry counted: here all but the
    // directories are links of one file.
    let two = [dir.join("run"), dir.join("kept")];
    let per_dir = 1000;
    let mut entries = 0;
    for tree in &two {
        fs::create_dir(tree).expect("mkdir");
        entries += 1;
    }
    fs::write(two[0].join("one"), "").expect("write");
    entries += 1;
    'fill: for n in 0.. {
        let sub = two[n % 2].join(n.to_string());
        fs::create_dir(&sub).expect("mkdir");
        entries += 1;
        for l in 0..per_dir {
            if entries == FILES_MAX {
                break 'fill;
            }
            fs::hard_link(two[0].join("one"), sub.join(l.to_string())).expect("link");
            entries += 1;
        }
    }
    let both = [two[0].as_path(), two[1].as_path()];
    let full = Files::of(&both).expect("as many as may be");
    assert!(full.ids.len() < 20, "{}", full.ids.len());
    fs::hard_link(two[0].join("one"), two[1].join("last")).expect("link");
    let e = Files::of(&both).expect_err("too many");
    assert!(e.contains("more than 10000 entries"), "{e}");
    fs::remove_dir_all(&two[0]).expect("remove");
    // Nesting deeper than a path can name is an error, so no path that is
    // kept is longer.
    let deep = dir.join("deep");
    fs::create_dir(&deep).expect("mkdir");
    let mut at = File::open(&deep).expect("open");
    let name = "n".repeat(250);
    for _ in 0..20 {
        nix::sys::stat::mkdirat(&at, name.as_str(), nix::sys::stat::Mode::S_IRWXU)
            .expect("mkdirat");
        let below = format!("/proc/self/fd/{}/{name}", at.as_raw_fd());
        at = File::open(below).expect("open");
    }
    let e = Files::of(&[&deep]).expect_err("too deep");
    assert!(e.contains("File name too long"), "{e}");
    let _ = fs::remove_dir_all(&dir);
}
