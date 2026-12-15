use std::path::{Path, PathBuf};

use super::*;
use crate::observer::journal::{Kind, RunId, encode};

const SAMPLE_CONFIG: &str = include_str!("../../packaging/systemd/observer.conf");
const PACKAGED_TMPFILES: &str = include_str!("../../packaging/systemd/playpen-observer.tmpfiles");

fn sample() -> Config {
    let text = SAMPLE_CONFIG
        .replace("@SERVICE_UID@", "990")
        .replace("@SERVICE_GID@", "991")
        .replace("@OPERATOR_UID@", "1000");
    Config::parse(&text).expect("the sample configuration parses")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "playpen-install-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// What install writes as the tmpfiles file for the default paths is the
/// packaged file, byte for byte, so a packager's copy and an install agree.
#[test]
fn the_tmpfiles_file_install_writes_is_the_packaged_one() {
    assert_eq!(tmpfiles_text(&sample()), PACKAGED_TMPFILES);
}

/// Every directory of the layout but the operators' gets one line, with its
/// owner and mode; a custom state and status directory move their lines.
#[test]
fn the_tmpfiles_file_follows_the_configured_paths() {
    let mut cfg = sample();
    cfg.state_dir = PathBuf::from("/srv/a/state");
    cfg.status_dir = PathBuf::from("/srv/b/status");
    cfg.operators = vec![1000, 1001];
    let text = tmpfiles_text(&cfg);
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(
        lines,
        vec![
            "d /srv/a/state 0755 root root -",
            "d /srv/a/state/journal 0700 playpen-observer playpen-observer -",
            "d /srv/a/state/probe 0700 playpen-observer playpen-observer -",
            "d /srv/a/state/reports 0755 playpen-observer playpen-observer -",
            "d /srv/b/status 0700 playpen-observer playpen-observer -",
            "d /run/playpen/observer 0755 root root -",
            "d /run/playpen/observer/shared 0755 playpen-observer playpen-observer -",
            "d /run/playpen/observer/operator 0755 root root -",
        ]
    );
}

/// The configuration install writes reads back as the configuration it
/// was made from, IDs numeric.
#[test]
fn the_configuration_install_writes_reads_back() {
    let mut cfg = sample();
    cfg.operators = vec![1000, 1002];
    let text = config_text(&cfg);
    assert_eq!(Config::parse(&text), Ok(cfg));
    assert!(
        text.contains("\noperator_uid=1000\noperator_uid=1002\n"),
        "{text}"
    );
}

/// The unit install writes starts and unpins with the installed binary,
/// as root, and the sysusers file makes the service's user.
#[test]
fn the_unit_starts_and_unpins_the_installed_binary() {
    let lines: Vec<&str> = UNIT_TEXT.lines().collect();
    assert!(
        lines.contains(&format!("ExecStart={BIN} observer serve --config {CONFIG}").as_str()),
        "{UNIT_TEXT}"
    );
    let post: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.strip_prefix("ExecStopPost="))
        .collect();
    assert_eq!(post, vec![format!("{BIN} observer unpin")]);
    assert!(
        lines.contains(&"WantedBy=multi-user.target"),
        "enabled at boot"
    );
    let users: Vec<&str> = SYSUSERS_TEXT
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        users,
        vec!["u playpen-observer - \"playpen observer service\" / -"]
    );
}

#[test]
fn operators_are_named_by_uid_or_user() {
    assert_eq!(
        operator_uids(&["1000".to_owned(), "1000".to_owned(), "0".to_owned()]).expect("UIDs"),
        vec![1000, 0]
    );
    assert_eq!(
        operator_uids(&["root".to_owned()]).expect("a name"),
        vec![0]
    );
    for bad in [
        vec![],
        vec!["4294967295".to_owned()],
        vec!["99999999999".to_owned()],
        vec!["no-such-user-playpen".to_owned()],
    ] {
        let e = operator_uids(&bad).expect_err("refused");
        assert_eq!(e.status, crate::cli::EXIT_REFUSED, "{bad:?}: {}", e.message);
    }
}

/// The IDs the launcher refuses (plan 14.17's trust anchors) are refused
/// at install: root's, an operator's, and one in an operator's subordinate
/// range, by name or by UID; the IDs of a system user pass.
#[test]
fn service_ids_the_launcher_refuses_are_refused_at_install() {
    let ops = vec![(1000, "op".to_owned())];
    let users = "op:100000:65536\nother:200000:65536\n";
    let groups = "1000:300000:10\n";
    assert_eq!(ids_refusal(999, 999, &ops, users, groups), None);
    assert_eq!(ids_refusal(200_000, 999, &ops, users, groups), None);
    for (uid, gid, want) in [
        (0, 999, "not root's"),
        (999, 0, "not root's"),
        (1000, 999, "the operator's"),
        (
            100_000,
            999,
            "subordinate range 100000-165535 (/etc/subuid)",
        ),
        (
            165_535,
            999,
            "subordinate range 100000-165535 (/etc/subuid)",
        ),
        (
            999,
            300_009,
            "subordinate range 300000-300009 (/etc/subgid)",
        ),
    ] {
        let why = ids_refusal(uid, gid, &ops, users, groups)
            .unwrap_or_else(|| panic!("{uid}/{gid} passed"));
        assert!(why.contains(want), "{uid}/{gid}: {why}");
    }
}

/// A range file line for an operator that is not `OWNER:START:COUNT` with
/// a 32-bit range refuses the install, by name or by UID (review
/// cr-1xkapb); other users' lines, comments and empty lines do not.
#[test]
fn a_malformed_range_line_for_an_operator_refuses_the_install() {
    let ops = vec![(1000, "op".to_owned())];
    for ok in [
        "",
        "op:100000:65536\n",
        "# op:junk\n\nop:100000:65536\n",
        "other:x:y\nop:100000:65536\n",
        "1000:4294967295:1\n",
    ] {
        assert_eq!(ranges_refusal(ok, "/etc/subuid", &ops), None, "{ok:?}");
    }
    for (bad, line) in [
        ("op:100000\n", 1),
        ("op:100000:65536:9\n", 1),
        ("other:1:1\nop:x:10\n", 2),
        ("1000:100000:-1\n", 1),
        ("op:4294967295:2\n", 1),
        ("op\n", 1),
    ] {
        let why =
            ranges_refusal(bad, "/etc/subuid", &ops).unwrap_or_else(|| panic!("{bad:?} passed"));
        assert!(
            why.contains(&format!("/etc/subuid line {line}, for operator 1000")),
            "{bad:?}: {why}"
        );
    }
}

/// Writes a journal for `run` holding records of `kinds`, in order.
fn journal(dir: &Path, run: RunId, kinds: &[Kind]) {
    let mut out = Vec::new();
    for (n, &k) in (0_u64..).zip(kinds) {
        encode(&mut out, n, run, k, &[0; 8]);
    }
    std::fs::write(dir.join(format!("run-{run}.journal")), out).expect("write a journal");
}

/// Open runs are those whose journal neither ends with `CLOSE` nor holds
/// `EPOCHLOST`; a journal that cannot be read is open; other files are
/// not runs.
#[test]
fn a_run_is_open_until_it_closes_or_its_epoch_is_lost() {
    let d = scratch("open");
    journal(&d, RunId(1), &[Kind::Open, Kind::Event, Kind::Close]);
    journal(&d, RunId(2), &[Kind::Open, Kind::Event]);
    journal(&d, RunId(3), &[Kind::Open, Kind::Resume, Kind::EpochLost]);
    journal(&d, RunId(4), &[Kind::Open, Kind::Stop]);
    journal(&d, RunId(5), &[Kind::Open, Kind::Close, Kind::Event]);
    std::fs::write(d.join("run-0000000000000006.reg"), b"x").expect("a registration");
    std::fs::write(d.join("reserve"), b"x").expect("a reserve");
    let unreadable = d.join("run-0000000000000007.journal");
    std::fs::create_dir(&unreadable).expect("a directory where a journal would be");
    let open = open_runs(&d).expect("the directory lists");
    let runs: Vec<u64> = open.iter().map(|o| o.run.0).collect();
    assert_eq!(runs, vec![2, 4, 5, 7], "{open:?}");
    assert!(open[3].why.contains("cannot be read"), "{open:?}");
    assert_eq!(open_runs(&d.join("missing")).expect("none"), Vec::new());
    // Root lists a bounded number of entries, journals or not, and reads a
    // bounded number of bytes (review: R9, th-2wz39a): eight entries here.
    assert_eq!(open_runs_within(&d, 8, 1 << 20).expect("eight").len(), 4);
    let e = open_runs_within(&d, 7, 1 << 20).expect_err("past seven entries");
    assert!(e.to_string().contains("more than 7 entries"), "{e}");
    let bytes: u64 = (1..=5)
        .map(|r| {
            std::fs::metadata(d.join(format!("run-{}.journal", RunId(r))))
                .expect("stat")
                .len()
        })
        .sum();
    assert_eq!(open_runs_within(&d, 8, bytes).expect("all bytes").len(), 4);
    assert!(
        open_runs_within(&d, 8, bytes - 1).is_err(),
        "past the bytes"
    );
    // Entries that are not journals count too.
    let others = d.join("others");
    std::fs::create_dir(&others).expect("mkdir");
    for n in 0..3 {
        std::fs::write(others.join(format!("x{n}")), b"").expect("a file");
    }
    assert!(
        open_runs_within(&others, 2, 1 << 20).is_err(),
        "three files"
    );
    assert_eq!(
        open_runs_within(&others, 3, 1 << 20).expect("three"),
        Vec::new()
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Pins are removed only from a directory the sensor's load made (root's,
/// 0700, on the BPF filesystem): any other is refused with nothing removed.
#[test]
fn a_pin_directory_the_load_did_not_make_is_left_alone() {
    let lock = InstanceLock::unheld_for_tests();
    let d = scratch("pins");
    assert_eq!(remove_stale_pins(&lock, &d.join("none")), Ok(false));
    let pins = d.join("playpen");
    std::fs::create_dir(&pins).expect("mkdir");
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(pins.join("map-origin"), b"").expect("a file");
    let e = remove_stale_pins(&lock, &pins).expect_err("not root's, not bpffs");
    assert!(
        e.contains("not root's directory") || e.contains("not on the BPF filesystem"),
        "{e}"
    );
    assert!(pins.join("map-origin").exists(), "nothing was removed");
    let _ = std::fs::remove_dir_all(&d);
}

/// An evidence root is a dedicated leaf (review cr-1xkapb): a shared
/// system directory, a file, a symbolic link, a directory of another
/// owner, one holding anything the service does not make, a file below it
/// not the service's, or a file in a state or status directory with no
/// evidence ID is refused; a directory that does not exist yet, an empty
/// layout, or a marked tree of the service's passes. The test runs as one
/// user, so it stands for root and the service, or for root alone.
#[test]
fn only_a_dedicated_directory_is_an_evidence_root() {
    let me = nix::unistd::getuid().as_raw();
    let other = u32::MAX - 7;
    let d = scratch("evidence-root");
    let mk = |rel: &str| {
        let p = d.join(rel);
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    };
    let put = |rel: &str, text: &str| std::fs::write(d.join(rel), text).expect("write");
    let id = "0123456789abcdef0123456789abcdef\n";

    let ours = mk("ours");
    mk("ours/journal");
    mk("ours/reports");
    put("ours/journal/run-1.journal", "j");
    put("ours/evidence-id", id);
    let empty = mk("empty");
    mk("empty/journal");
    mk("empty/probe");
    let status = mk("status");
    put("status/status.log", "s");
    put("status/evidence-id", id);
    put("status/.evidence-id.playpen-new", "");
    for (dir, which) in [
        (ours.clone(), Root::State),
        (empty, Root::State),
        (d.join("new"), Root::State),
        (status.clone(), Root::Status),
    ] {
        assert_eq!(
            evidence_root_refusal(&dir, which, me, me),
            None,
            "{}",
            dir.display()
        );
    }

    put("file", "");
    let link = d.join("link");
    std::os::unix::fs::symlink(&ours, &link).expect("symlink");
    let keep = mk("keep");
    put("keep/keep", "x");
    let unmarked = mk("unmarked");
    mk("unmarked/reports");
    put("unmarked/reports/precious", "x");
    let deep = mk("deep");
    mk("deep/reports/nested");
    put("deep/evidence-id", id);
    let bad_id = mk("bad-id");
    put("bad-id/evidence-id", "not an id\n");
    let log_dir = mk("log-dir");
    mk("log-dir/status.log");
    let state_log = mk("state-log");
    put("state-log/status.log", "s");
    let unmarked_log = mk("unmarked-log");
    put("unmarked-log/status.log", "s");
    let sv = "not a regular file of the service's";
    let other_owners = [
        (ours.clone(), Root::State, other, other, "owned by UID"),
        // Root's files below the layout: not the service's.
        (ours, Root::State, me, other, "not by the service"),
        (status, Root::Status, me, other, sv),
    ];
    let mine = [
        (
            PathBuf::from("/var/lib"),
            Root::State,
            "other software shares",
        ),
        (
            PathBuf::from("/home"),
            Root::Status,
            "other software shares",
        ),
        (d.join("file"), Root::State, "is not a directory"),
        (link, Root::State, "is not a directory"),
        (keep, Root::State, "which the service does not make"),
        (unmarked, Root::State, "but no evidence-id"),
        (deep, Root::State, "is not a regular file"),
        (bad_id, Root::State, "does not hold an evidence ID"),
        (log_dir, Root::Status, sv),
        (state_log, Root::State, "which the service does not make"),
        (unmarked_log, Root::Status, "but no evidence-id"),
    ];
    let cases = other_owners
        .into_iter()
        .chain(mine.into_iter().map(|(d, w, want)| (d, w, me, me, want)));
    for (dir, which, root, service, want) in cases {
        let why = evidence_root_refusal(&dir, which, root, service)
            .unwrap_or_else(|| panic!("{} passed", dir.display()));
        assert!(why.contains(want), "{}: {why}", dir.display());
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Makes a FIFO at `p`.
fn fifo(p: &Path) {
    nix::unistd::mkfifo(p, nix::sys::stat::Mode::from_bits_truncate(0o644)).expect("mkfifo");
}

/// An evidence ID is read without blocking or following a link, from a
/// small regular file of the expected owner (review: S2): a FIFO, a link
/// to /dev/zero, a file larger than an ID can be and a file of another
/// owner are refused at once, and a missing file is no ID.
#[test]
fn an_evidence_id_is_read_only_from_a_small_file_of_its_owner() {
    let d = scratch("evidence-read");
    let me = nix::unistd::getuid().as_raw();
    let good = d.join("good");
    std::fs::write(&good, "0123456789abcdef0123456789abcdef\n").expect("write");
    assert_eq!(
        read_evidence_id(&good, me),
        Ok(Some("0123456789abcdef0123456789abcdef".to_owned()))
    );
    assert_eq!(read_evidence_id(&d.join("missing"), me), Ok(None));
    let pipe = d.join("fifo");
    fifo(&pipe);
    let zero = d.join("zero");
    std::os::unix::fs::symlink("/dev/zero", &zero).expect("symlink");
    let big = d.join("big");
    std::fs::File::create(&big)
        .and_then(|f| f.set_len(1 << 30))
        .expect("a sparse file");
    for (p, owner, want) in [
        (&pipe, me, "is not a regular file"),
        (&zero, me, "Too many levels of symbolic links"),
        (&big, me, "is larger than 64 bytes"),
        (&good, me.wrapping_add(1), "is not a regular file of UID"),
    ] {
        let why = read_evidence_id(p, owner).expect_err(&p.display().to_string());
        assert!(why.contains(want), "{}: {why}", p.display());
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A journal that is a FIFO, a link to /dev/zero or larger than a journal
/// can be is an open run that cannot be read (review: S2), found without
/// blocking or reading it.
#[test]
fn a_journal_that_is_not_a_small_regular_file_is_open_and_unreadable() {
    let d = scratch("open-unreadable");
    journal(&d, RunId(1), &[Kind::Open, Kind::Close]);
    fifo(&d.join("run-0000000000000002.journal"));
    std::os::unix::fs::symlink("/dev/zero", d.join("run-0000000000000003.journal"))
        .expect("symlink");
    std::fs::File::create(d.join("run-0000000000000004.journal"))
        .and_then(|f| f.set_len(super::super::evaluate::MAX_JOURNAL_BYTES + 1))
        .expect("a sparse file");
    let open = open_runs(&d).expect("the directory lists");
    let runs: Vec<(u64, bool)> = open.iter().map(|o| (o.run.0, o.readable)).collect();
    assert_eq!(runs, vec![(2, false), (3, false), (4, false)], "{open:?}");
    assert!(
        open.iter().all(|o| o.why.contains("cannot be read")),
        "{open:?}"
    );
    let refusal = no_open_runs(&d, false).expect_err("open runs");
    assert!(
        refusal
            .message
            .contains("reconciled by nothing, a start included")
            && !refusal.message.contains("start it once"),
        "{}",
        refusal.message
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A path systemd-tmpfiles would read otherwise is refused (review: N1).
#[test]
fn a_path_tmpfiles_would_misread_is_refused() {
    for ok in ["/var/lib/playpen", "/srv/a-b_c.d/x+y@z:1,2=3"] {
        assert_eq!(path_refusal("--state-dir", Path::new(ok)), None, "{ok}");
    }
    for bad in [
        "/var/lib/pp %H",
        "/var/lib/pp%H",
        "/var/lib/a b",
        "/var/lib/a\tb",
        "/var/lib/a\\x20b",
        "/var/lib/\"a\"",
        "/var/lib/'a'",
        "/var/lib/é",
    ] {
        let why =
            path_refusal("--state-dir", Path::new(bad)).unwrap_or_else(|| panic!("{bad:?} passed"));
        assert!(
            why.contains("systemd-tmpfiles would read otherwise"),
            "{why}"
        );
    }
}

/// A scratch directory on the disk the workspace is on, below its
/// `target/`, not `TMPDIR`: `/tmp` is a tmpfs on many hosts, which does not
/// give a directory made again the inode of the one removed, as ext4 does
/// (review: R1).
fn scratch_on_disk(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "target/install-tests/{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// A token, as install's.
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Uninstall removes only the directories install made (review: B1, N5,
/// R1, R4): those missing before, made marked and recorded one by one,
/// removed deepest first when empty and still the directory made; a
/// directory that was there before, one not empty, one made again in its
/// place (on ext4, with the same inode), one reached through a symbolic
/// link, one whose mark holds another token, and a malformed record are
/// kept.
///
/// The mark is a `user.` attribute of the test's UID here: only root can
/// set install's `trusted.` one, which `tests/guest_lifecycle.rs` uses.
#[test]
fn only_the_directories_install_made_are_removed() {
    use std::os::unix::fs::MetadataExt as _;
    let d = scratch_on_disk("made");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    let mk = |target: &Path| {
        let mut made = Vec::new();
        make_dirs(target, mark, TOKEN, &mut |m| {
            made.push(m);
            Ok(())
        })
        .expect("make_dirs");
        made
    };
    let before = d.join("before");
    std::fs::create_dir(&before).expect("mkdir");
    let target = before.join("a").join("b");
    let made = mk(&target);
    let paths: Vec<&Path> = made.iter().map(|m| m.path.as_path()).collect();
    assert_eq!(paths, vec![before.join("a").as_path(), target.as_path()]);
    for m in &made {
        assert_eq!(m.token, TOKEN);
        let st = std::fs::symlink_metadata(&m.path).expect("stat");
        assert_eq!((st.uid(), st.mode() & 0o7777), (me, 0o755), "{m:?}");
        assert!(still_made(m, mark), "{m:?}");
    }
    assert_eq!(mk(&target), Vec::new(), "nothing is missing now");
    let record = d.join("record");
    std::fs::write(&record, made_text(&made)).expect("write");
    assert_eq!(read_made(&record, me), made);
    assert_eq!(
        read_made(&record, me.wrapping_add(1)),
        Vec::new(),
        "another owner's"
    );
    assert_eq!(
        remove_made(&made, mark),
        vec![
            target.display().to_string(),
            before.join("a").display().to_string()
        ]
    );
    assert!(before.is_dir() && !before.join("a").exists());

    // Not empty: kept.
    let made = mk(&target);
    std::fs::write(target.join("keep"), b"").expect("a file");
    assert_eq!(remove_made(&made, mark), Vec::<String>::new());
    std::fs::remove_file(target.join("keep")).expect("rm");

    // Made again in its place: kept, and so is the one above, which is not
    // empty then. On ext4 the new one has the old one's inode.
    let ino = std::fs::symlink_metadata(&target).expect("stat").ino();
    std::fs::remove_dir(&target).expect("rmdir");
    std::fs::create_dir(&target).expect("another directory of the name");
    println!(
        "made again: inode {} (was {ino})",
        std::fs::symlink_metadata(&target).expect("stat").ino()
    );
    assert!(!still_made(&made[1], mark) && still_made(&made[0], mark));
    assert_eq!(remove_made(&made, mark), Vec::<String>::new());
    assert!(target.is_dir());
    std::fs::remove_dir(&target).expect("rmdir");

    // Reached through a symbolic link: kept.
    let elsewhere = d.join("elsewhere");
    let moved = mk(&elsewhere.join("b"));
    std::fs::rename(before.join("a"), d.join("a-was")).expect("move a away");
    std::os::unix::fs::symlink(&elsewhere, before.join("a")).expect("a link where a was");
    let linked = Made {
        token: TOKEN.to_owned(),
        path: target.clone(),
    };
    assert!(still_made(&moved[1], mark) && !still_made(&linked, mark));
    assert_eq!(
        remove_made(std::slice::from_ref(&linked), mark),
        Vec::<String>::new()
    );
    assert!(elsewhere.join("b").is_dir(), "removed through the link");
    // make_dirs follows no link either.
    let mut never = |_: Made| -> Result<(), String> { panic!("made below a link") };
    let e = make_dirs(&target.join("c"), mark, TOKEN, &mut never).expect_err("a link on the way");
    assert!(e.contains("before/a"), "{e}");
    std::fs::remove_file(before.join("a")).expect("rm the link");

    // Another install's token: kept.
    let made = mk(&target);
    let other: Vec<Made> = made
        .iter()
        .map(|m| Made {
            token: "f".repeat(32),
            path: m.path.clone(),
        })
        .collect();
    assert_eq!(remove_made(&other, mark), Vec::<String>::new());
    // A path in both records, with a stale token first: tried with each.
    let both: Vec<Made> = other.iter().chain(&made).cloned().collect();
    assert_eq!(
        remove_made(&both, mark),
        vec![
            target.display().to_string(),
            before.join("a").display().to_string()
        ]
    );

    let _ = std::fs::remove_dir_all(&d);
}

/// A malformed record of made directories holds nothing; the earlier
/// `DEV INO PATH` form (bn-24co) is malformed.
#[test]
fn a_malformed_made_record_holds_nothing() {
    let d = scratch_on_disk("made-record");
    let me = nix::unistd::getuid().as_raw();
    let record = d.join("record");
    for bad in [
        "66308 25320027 /a\n",
        "0123456789abcdef0123456789abcdef\n",
        "0123456789ABCDEF0123456789ABCDEF /a\n",
        "0123456789abcdef0123456789abcdef relative\n",
        "0123456789abcdef0123456789abcdef /\n",
        "0123456789abcdef0123456789abcdef /a/../b\n",
    ] {
        std::fs::write(&record, bad).expect("write");
        assert_eq!(read_made(&record, me), Vec::new(), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The directory made in is refused when a user other than the mark's
/// owner can change it: no directory is made there (review: R3, R4).
#[test]
fn no_directory_is_made_where_another_user_can_change() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch_on_disk("made-open");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    let mut never = |_: Made| -> Result<(), String> { panic!("made") };
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let e = make_dirs(&d.join("a"), mark, TOKEN, &mut never).expect_err("world-writable");
    assert!(e.contains("can be changed by a user other than"), "{e}");
    assert!(!d.join("a").exists());
    let other = Mark {
        attr: mark.attr,
        owner: me.wrapping_add(1),
    };
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(
        make_dirs(&d.join("a"), other, TOKEN, &mut never).is_err(),
        "not the owner's"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_directory_whose_record_cannot_be_written_is_removed_again() {
    let d = scratch_on_disk("made-unrecorded");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    // The record of the first is written; that of the second is not
    // (review: th-2seaco): the second is removed again, the first stays.
    let mut recorded = Vec::new();
    let mut second_fails = |m: Made| -> Result<(), String> {
        if recorded.is_empty() {
            recorded.push(m.path);
            Ok(())
        } else {
            Err(format!(
                "{}: rename: No space left on device",
                m.path.display()
            ))
        }
    };
    let target = d.join("a").join("b").join("c");
    let e = make_dirs(&target, mark, TOKEN, &mut second_fails).expect_err("the record fails");
    assert!(e.contains("No space left on device"), "{e}");
    assert!(
        e.contains(&format!("{} was removed again", d.join("a/b").display())),
        "{e}"
    );
    assert_eq!(recorded, [d.join("a")]);
    assert!(d.join("a").is_dir(), "the recorded directory was removed");
    assert!(!d.join("a/b").exists(), "the unrecorded directory was left");
    let _ = std::fs::remove_dir_all(&d);
}
