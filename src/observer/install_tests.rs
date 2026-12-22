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

/// The service's UID as these tests make its files: the test's own.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Writes `bytes` to `path` as the service writes its files: mode 0600.
fn private(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).expect("write a file");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

/// A well-formed `CLOSE` payload: complete, nothing dropped, no detail.
const CLOSE: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// Writes a journal for `run` holding records of `kinds`, in order; a
/// `CLOSE` is a well-formed one.
fn journal(dir: &Path, run: RunId, kinds: &[Kind]) {
    let records: Vec<(Kind, &[u8])> = kinds
        .iter()
        .map(|&k| {
            (
                k,
                if k == Kind::Close {
                    &CLOSE[..]
                } else {
                    &[0_u8; 8][..]
                },
            )
        })
        .collect();
    journal_of(dir, run, &records);
}

/// Writes a journal for `run` holding `records` (kind, payload), in order.
fn journal_of(dir: &Path, run: RunId, records: &[(Kind, &[u8])]) {
    let mut out = Vec::new();
    for (n, &(k, payload)) in (0_u64..).zip(records) {
        encode(&mut out, n, run, k, payload);
    }
    private(&dir.join(format!("run-{run}.journal")), &out);
}

/// Open runs are those whose journal neither ends with `CLOSE` nor holds
/// `EPOCHLOST`, or holds `EPOCHLOST` with a response not settled; a
/// journal that cannot be read is open, and so is a registration with no
/// journal that is not well-formed; other files are not runs.
#[test]
fn a_run_is_open_until_it_closes_or_its_epoch_is_lost() {
    let d = scratch("open");
    journal(&d, RunId(1), &[Kind::Open, Kind::Event, Kind::Close]);
    journal(&d, RunId(2), &[Kind::Open, Kind::Event]);
    // Lost, its response answered at a later start.
    journal(&d, RunId(3), &[Kind::Open, Kind::Resume, Kind::EpochLost]);
    private(&d.join("run-0000000000000003.answered"), b"PPANS1\n");
    journal(&d, RunId(4), &[Kind::Open, Kind::Stop]);
    journal(&d, RunId(5), &[Kind::Open, Kind::Close, Kind::Event]);
    private(&d.join("run-0000000000000006.reg"), b"x");
    std::fs::write(d.join("reserve"), b"x").expect("a reserve");
    let unreadable = d.join("run-0000000000000007.journal");
    std::fs::create_dir(&unreadable).expect("a directory where a journal would be");
    let open = open_runs(&d, me()).expect("the directory lists");
    let runs: Vec<u64> = open.iter().map(|o| o.run.0).collect();
    assert_eq!(runs, vec![2, 4, 5, 6, 7], "{open:?}");
    assert!(
        open[3].file == "run-0000000000000006.reg"
            && open[3].why == "its registration is not well-formed"
            && !open[3].readable,
        "{open:?}"
    );
    assert!(open[4].why.contains("cannot be read"), "{open:?}");
    assert_eq!(
        open_runs(&d.join("missing"), me()).expect("none"),
        Vec::new()
    );
    // Root lists a bounded number of entries, journals or not, and reads a
    // bounded number of bytes (review: R9, th-2wz39a): nine entries here
    // (five journals, run 3's answered marker, run 6's registration, the
    // reserve and the directory in run 7's journal's place).
    assert_eq!(
        open_runs_within(&d, me(), 9, 1 << 20).expect("nine").len(),
        5
    );
    let e = open_runs_within(&d, me(), 8, 1 << 20).expect_err("past eight entries");
    assert!(e.to_string().contains("more than 8 entries"), "{e}");
    let bytes: u64 = (1..=5)
        .map(|r| {
            std::fs::metadata(d.join(format!("run-{}.journal", RunId(r))))
                .expect("stat")
                .len()
        })
        .sum();
    assert_eq!(
        open_runs_within(&d, me(), 9, bytes)
            .expect("all bytes")
            .len(),
        5
    );
    assert!(
        open_runs_within(&d, me(), 9, bytes - 1).is_err(),
        "past the bytes"
    );
    // Entries that are not journals count too.
    let others = d.join("others");
    std::fs::create_dir(&others).expect("mkdir");
    for n in 0..3 {
        std::fs::write(others.join(format!("x{n}")), b"").expect("a file");
    }
    assert!(
        open_runs_within(&others, me(), 2, 1 << 20).is_err(),
        "three files"
    );
    assert_eq!(
        open_runs_within(&others, me(), 3, 1 << 20).expect("three"),
        Vec::new()
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A well-formed registration of run `run`, recording no boundary.
fn registration_of(run: u64) -> Vec<u8> {
    use crate::observer::collect::Role;
    use crate::observer::registry::{Registration, State};
    Registration {
        run: RunId(run),
        epoch: 7,
        slot: 1,
        role: Role::Run,
        holder: 4242,
        start: 17,
        pidns: None,
        state: State::Open,
    }
    .encode()
}

/// The lost runs of [`a_lost_run_whose_response_is_not_settled_is_open`],
/// in `d`: runs 1 to 16, each with its response's steps, registration and
/// markers. The steps of tries are [`crate::observer::respond::boundary`]'s
/// against a scripted walk (bn-1rap).
fn lost_runs(d: &Path) {
    use crate::observer::respond::scripted::{Task, step};
    let lost = |run: u64, steps: &[&str]| {
        let mut records: Vec<(Kind, &[u8])> =
            vec![(Kind::Open, &[0; 8]), (Kind::EpochLost, &[0; 16])];
        records.extend(steps.iter().map(|l| (Kind::Respond, l.as_bytes())));
        journal_of(d, RunId(run), &records);
        private(
            &d.join(format!("run-{}.reg", RunId(run))),
            &registration_of(run),
        );
    };
    let retried = |run: u64, step: &str| {
        private(
            &d.join(format!("run-{}.retried", RunId(run))),
            format!("PPRTY2 run={} try=3 {step}\n", RunId(run)).as_bytes(),
        );
    };
    let deferred = "pidns-kill status=unknown reason=deferred";
    let failed = step(Task::WalkFails);
    let failed = failed.as_str();
    let stays = step(Task::Stays);
    let stays = stays.as_str();
    lost(1, &[]);
    lost(2, &["pidns-kill status=confirmed pidns=4/1"]);
    lost(3, &["pidns-kill status=unknown reason=registration-unread"]);
    lost(4, &["pidns-kill status=unknown reason=other-boot"]);
    lost(5, &[failed]);
    lost(6, &["pidns-kill status=confirmed pidns=4/1", stays]);
    lost(
        7,
        &["pidns-kill status=unknown reason=no-boundary-recorded"],
    );
    lost(8, &[]);
    private(&d.join("run-0000000000000008.answered"), b"PPANS1\n");
    lost(9, &[]);
    std::os::unix::fs::symlink("/etc/hostname", d.join("run-0000000000000009.answered"))
        .expect("symlink");
    lost(10, &[]);
    let others = d.join("run-000000000000000a.answered");
    private(&others, b"PPANS1\n");
    std::fs::set_permissions(&others, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    // Its registration did not read, and still does not.
    lost(
        11,
        &["pidns-kill status=unknown reason=registration-unread"],
    );
    private(&d.join("run-000000000000000b.reg"), b"x");
    // No registration at all.
    lost(12, &[deferred]);
    std::fs::remove_file(d.join("run-000000000000000c.reg")).expect("rm");
    // The retried marker, a later start's try, over the journal's step,
    // which was no try.
    lost(13, &[deferred]);
    retried(13, stays);
    // No marker: the journal's try, a task left after SIGKILL.
    lost(14, &[stays]);
    // A marker of the earlier form does not read: what the run's last try
    // did is not known, though the journal's step was no try (review F2 of
    // cr-o2g1f7).
    lost(15, &[deferred]);
    private(
        &d.join(format!("run-{}.retried", RunId(15))),
        format!("PPRTY1 run={} {failed}\n", RunId(15)).as_bytes(),
    );
    // Neither a marker nor a try.
    lost(16, &[deferred]);
}

/// A lost run whose response is not settled is open: each start of the
/// service retries it, and an uninstall or a move that took its journal
/// would drop the retry (review FN6 of bn-1yt3). Its response is settled
/// by its journal's last step (the namespace confirmed emptied, or no
/// boundary, or another boot) or by an answered marker recovery accepts:
/// a regular file of the service's UID with no group or other permission
/// (review cr-3ibwhf).
///
/// Which start settles it is by its registration and its last step, the
/// retried marker's when there is one, else its journal's (review R3 of
/// bn-9e1y, a deliberate change: these runs had all read as settled by
/// the next start). With no registration recovery can respond from (none,
/// or one that does not read, as after `registration-unread`) none does,
/// and it is unreadable; with its namespace not emptied by its last try
/// (a walk or a signal that failed, or a task left after `SIGKILL`) a start
/// may not, and the first start after a reboot does (bn-1rap: a task left
/// had got the advice of a start only); otherwise the next start.
#[test]
fn a_lost_run_whose_response_is_not_settled_is_open() {
    let d = scratch("open-lost");
    lost_runs(&d);
    let open = open_runs(&d, me()).expect("the directory lists");
    let seen: Vec<(u64, bool, bool)> = open
        .iter()
        .map(|o| (o.run.0, o.readable, o.reboot))
        .collect();
    assert_eq!(
        seen,
        vec![
            (1, true, false),
            (3, true, false),
            (5, true, true),
            (6, true, true),
            (9, true, false),
            (10, true, false),
            (11, false, false),
            (12, false, false),
            (13, true, true),
            (14, true, true),
            (15, true, true),
            (16, true, false),
        ],
        "{open:?}"
    );
    let why = |run: u64| open.iter().find(|o| o.run.0 == run).map(|o| o.why.as_str());
    assert_eq!(why(1), Some("EPOCHLOST with its response not settled"));
    assert_eq!(
        why(5),
        Some("EPOCHLOST, its PID namespace not emptied by its last try")
    );
    assert_eq!(
        why(11),
        Some("EPOCHLOST with its response not settled, and its registration is not well-formed")
    );
    assert_eq!(
        why(12),
        Some("EPOCHLOST with its response not settled, and it has no registration")
    );
    // Each kind gets its own advice.
    let refusal = no_open_runs(&d, me(), false).expect_err("open runs");
    for want in [
        "run-0000000000000001.journal",
        "start it once",
        "if the run is still open, reboot and start the service once",
        "move them out of",
    ] {
        assert!(
            refusal.message.contains(want),
            "{want}: {}",
            refusal.message
        );
    }
    // Files of another UID's than the service's settle nothing: every
    // journal is refused, as recovery refuses it, and open.
    let open = open_runs(&d, me().wrapping_add(1)).expect("the directory lists");
    let runs: Vec<u64> = open.iter().map(|o| o.run.0).collect();
    assert_eq!(runs, (1..=16).collect::<Vec<u64>>(), "{open:?}");
    assert!(open.iter().all(|o| !o.readable), "{open:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// With no configuration and no service user, uninstall checks the
/// journal directory's files as root's: its refusal names their owner as
/// why the service's closed journals read as ones that cannot be read
/// (review R9 of bn-9e1y).
#[test]
fn a_refusal_checked_as_root_names_the_owner_as_the_cause() {
    let d = scratch("as-root");
    journal(&d, RunId(1), &[Kind::Open, Kind::Close]);
    let refusal = || no_open_runs(&d, me().wrapping_add(1), false).expect_err("another UID's");
    let plain = owner_cause(refusal(), false).message;
    assert!(plain.contains("cannot be read"), "{plain}");
    assert_eq!(plain, refusal().message);
    let named = owner_cause(refusal(), true).message;
    assert!(named.starts_with(&plain), "{named}");
    assert!(
        named.contains("the service's UID is not known")
            && named.contains("for its owner, not its contents"),
        "{named}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A run open for each reason alone gets only that reason's advice: the
/// next start; a start and, if the run is still open, a reboot and a
/// start; or moving its files out (review R3 of bn-9e1y). The second is
/// for every try that did not settle the run, as the service writes it
/// (bn-1rap): a task left after `SIGKILL` (`status=unknown … left=1`), a
/// signal that failed, a walk that failed, and this boot not known, once
/// or at try after try. The second names what a reboot needs: a start that
/// can read the boot ID (review th-14bcqd of cr-o2g1f7).
#[test]
fn an_open_run_gets_the_advice_that_settles_it() {
    use crate::observer::respond::scripted::{Task, lines, recorded, step};
    let advice = |name: &str, steps: &[&str], reg: bool| {
        let d = scratch(name);
        let mut records: Vec<(Kind, &[u8])> =
            vec![(Kind::Open, &[0; 8]), (Kind::EpochLost, &[0; 16])];
        records.extend(steps.iter().map(|l| (Kind::Respond, l.as_bytes())));
        journal_of(&d, RunId(1), &records);
        if reg {
            private(&d.join("run-0000000000000001.reg"), &registration_of(1));
        }
        let m = no_open_runs(&d, me(), false).expect_err("open").message;
        let _ = std::fs::remove_dir_all(&d);
        let has = |s: &str| m.contains(s);
        let reboot = has("if the run is still open, reboot and start the service once");
        // A reboot settles a run only for a start that reads the boot ID,
        // and the advice says so (review th-14bcqd of cr-o2g1f7).
        assert_eq!(
            reboot,
            has(
                "the first start after a reboot that can read the boot ID (/proc/sys/kernel/random/boot_id) settles it"
            ) && has(
                "A start that cannot read the boot ID settles no run whose boundary was recorded, before a reboot or after it (its step says reason=boot-unknown"
            ),
            "{m}"
        );
        (has("start it once"), reboot, has("move them out of"))
    };
    let deferred = "pidns-kill status=unknown reason=deferred";
    assert_eq!(
        advice("advice-start", &[deferred], true),
        (true, false, false)
    );
    let unknown_boot = lines(Task::Stays, Some(recorded()), None);
    for (name, s) in [
        ("advice-stays", step(Task::Stays)),
        ("advice-refused", step(Task::Refused)),
        ("advice-walk", step(Task::WalkFails)),
        ("advice-boot", unknown_boot.last().expect("a step").clone()),
    ] {
        assert_eq!(advice(name, &[&s], true), (false, true, false), "{s}");
    }
    // The boot not known at try after try, a reboot between them or not:
    // still a start, a reboot and a start, with the boot ID they need.
    let boot = unknown_boot.last().expect("a step").clone();
    assert_eq!(
        advice("advice-boot-again", &[&boot, &boot, &boot], true),
        (false, true, false),
        "{boot}"
    );
    assert_eq!(
        advice("advice-move", &[deferred], false),
        (false, false, true)
    );
}

/// A run whose last try is not known by its retried marker (a temporary
/// file a write that failed left, or a marker that does not read) gets the
/// advice of a start and, if it is still open, a reboot and a start, for
/// that try may have left its namespace as it was: a registration-only
/// run, whose marker is its only record of a try, and a lost run whose
/// journal's step was no try alike (review F2 of cr-o2g1f7). One with no
/// marker gets the advice of a start, which says what a run still open
/// after that start needs.
#[test]
fn a_run_whose_last_try_is_not_known_gets_the_advice_of_a_reboot() {
    use crate::observer::respond::scripted::{Task, step};
    let d = scratch("advice-unknown");
    let reg = |run: u64| {
        private(
            &d.join(format!("run-{}.reg", RunId(run))),
            &registration_of(run),
        );
    };
    let name = |run: u64, ext: &str| d.join(format!("run-{}.{ext}", RunId(run)));
    let stays = step(Task::Stays);
    // Registration only: a write's temporary file, over a marker of the
    // try before it whose step was no unsettled one.
    reg(1);
    private(&name(1, "retried.tmp"), b"");
    // Registration only: a marker that does not read.
    reg(2);
    private(&name(2, "retried"), b"PPRTY2 run=garbage\n");
    // Registration only: a marker of a try that did not settle it.
    reg(3);
    private(
        &name(3, "retried"),
        format!("PPRTY2 run={} try=3 {stays}\n", RunId(3)).as_bytes(),
    );
    // Registration only, no marker: never tried, or the write failed
    // before it made its temporary file.
    reg(4);
    // Lost, its journal's step no try, a write's temporary file left.
    let records: Vec<(Kind, &[u8])> = vec![
        (Kind::Open, &[0; 8]),
        (Kind::EpochLost, &[0; 16]),
        (Kind::Respond, b"pidns-kill status=unknown reason=deferred"),
    ];
    journal_of(&d, RunId(5), &records);
    reg(5);
    private(&name(5, "retried.tmp"), b"PPRTY2 partial");
    let open = open_runs(&d, me()).expect("the directory lists");
    let seen: Vec<(u64, bool, bool, &str)> = open
        .iter()
        .map(|o| (o.run.0, o.readable, o.reboot, o.why.as_str()))
        .collect();
    let unknown = "registered with no journal, its last try's result not known";
    assert_eq!(
        seen,
        vec![
            (1, true, true, unknown),
            (2, true, true, unknown),
            (
                3,
                true,
                true,
                "registered with no journal, its PID namespace not emptied by its last try"
            ),
            (
                4,
                true,
                false,
                "registered with no journal, its response not settled"
            ),
            (5, true, true, "EPOCHLOST, its last try's result not known"),
        ],
        "{open:?}"
    );
    let m = no_open_runs(&d, me(), true).expect_err("open").message;
    assert!(
        m.contains("if the run is still open, reboot and start the service once"),
        "{m}"
    );
    // Run 4 alone: a start, and what a run still open after it needs.
    for run in [1, 2, 3, 5] {
        for f in ["reg", "retried", "retried.tmp", "journal"] {
            let _ = std::fs::remove_file(name(run, f));
        }
    }
    let m = no_open_runs(&d, me(), true).expect_err("open").message;
    assert!(
        m.contains("Start the service once")
            && m.contains("a run still open after that start is settled by the first start after a reboot that can read the boot ID (/proc/sys/kernel/random/boot_id): reboot, start the service once, then uninstall")
            && !m.contains("if the run is still open, reboot"),
        "{m}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A run is closed only by a last record recovery reads as a `CLOSE`, and
/// named only by recovery's rule for a run's file name (lower-case hex):
/// a journal whose last record is a `CLOSE` too short to decode is open,
/// so is a closed one recovery refuses to read (another UID's, or one
/// others can read),
/// and a journal named in upper case is no run's, so it neither hides the
/// registration of the run recovery reads by that number nor counts as
/// open itself (review cr-3ibwhf).
#[test]
fn only_what_recovery_reads_as_closed_or_as_a_run_counts() {
    use crate::observer::collect::Role;
    use crate::observer::registry::{Registration, State};
    let d = scratch("open-as-recovery");
    let short: &[u8] = &[1, 0, 0, 0, 0, 0, 0, 0];
    journal_of(
        &d,
        RunId(1),
        &[
            (Kind::Open, &[0; 8]),
            (Kind::EpochLost, &[0; 16]),
            (Kind::Close, short),
        ],
    );
    // Registered, so a start can respond for it (review R3 of bn-9e1y).
    private(&d.join("run-0000000000000001.reg"), &registration_of(1));
    journal_of(&d, RunId(2), &[(Kind::Open, &[0; 8]), (Kind::Close, short)]);
    journal_of(
        &d,
        RunId(3),
        &[
            (Kind::Open, &[0; 8]),
            (Kind::EpochLost, &[0; 16]),
            (Kind::Close, &CLOSE),
        ],
    );
    // Run 10's registration, and a closed journal by an upper-case name.
    let reg = Registration {
        run: RunId(10),
        epoch: 7,
        slot: 1,
        role: Role::Run,
        holder: 4242,
        start: 17,
        pidns: None,
        state: State::Open,
    };
    private(&d.join("run-000000000000000a.reg"), &reg.encode());
    journal_of(
        &d,
        RunId(10),
        &[(Kind::Open, &[0; 8]), (Kind::Close, &CLOSE)],
    );
    std::fs::rename(
        d.join("run-000000000000000a.journal"),
        d.join("run-000000000000000A.journal"),
    )
    .expect("rename");
    // Closed journals recovery refuses to read: others can read one, and
    // another is another UID's (below). Open, and unreadable.
    journal(&d, RunId(12), &[Kind::Open, Kind::Close]);
    let shared = d.join("run-000000000000000c.journal");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    // An upper-case journal with no CLOSE is no run's either.
    journal(&d, RunId(11), &[Kind::Open]);
    std::fs::rename(
        d.join("run-000000000000000b.journal"),
        d.join("run-000000000000000B.journal"),
    )
    .expect("rename");
    let open = open_runs(&d, me()).expect("the directory lists");
    let seen: Vec<(u64, &str, &str)> = open
        .iter()
        .map(|o| (o.run.0, o.file.as_str(), o.why.as_str()))
        .collect();
    assert_eq!(
        seen,
        vec![
            (
                1,
                "run-0000000000000001.journal",
                "EPOCHLOST with its response not settled"
            ),
            (
                2,
                "run-0000000000000002.journal",
                "no CLOSE and no EPOCHLOST"
            ),
            (
                10,
                "run-000000000000000a.reg",
                "registered with no journal, its response not settled"
            ),
            (
                12,
                "run-000000000000000c.journal",
                "its journal cannot be read: Operation not permitted (os error 1)"
            ),
        ],
        "{open:?}"
    );
    // Every journal of another UID's than the service's is refused, a
    // closed one included (run 3's).
    let open = open_runs(&d, me().wrapping_add(1)).expect("the directory lists");
    assert!(
        open.iter().any(|o| o.run == RunId(3) && !o.readable),
        "{open:?}"
    );
    assert!(
        open.iter()
            .filter(|o| o.file.ends_with(".journal"))
            .all(|o| !o.readable && o.why.contains("cannot be read")),
        "{open:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A run with a registration and no journal is open: recovery retries its
/// response at each start until one is answered (`RESPOND-UNJOURNALED`),
/// and an uninstall or a move that took the registration would drop the
/// retry and the boundary it holds (review cr-3ibwhf). An answered marker
/// recovery accepts settles it; one readable by others does not. A
/// registration that cannot be read, or is not well-formed, is open and
/// unreadable: no start responds for it.
#[test]
fn a_registration_with_no_journal_is_open_until_answered() {
    use crate::observer::collect::Role;
    use crate::observer::registry::{Registration, State};
    let d = scratch("open-registered");
    let reg = |run: u64| Registration {
        run: RunId(run),
        epoch: 7,
        slot: 1,
        role: Role::Run,
        holder: 4242,
        start: 17,
        pidns: None,
        state: State::Open,
    };
    private(&d.join("run-0000000000000001.reg"), &reg(1).encode());
    // Another run's registration under this run's name.
    private(&d.join("run-0000000000000002.reg"), &reg(9).encode());
    let shared = d.join("run-0000000000000003.reg");
    private(&shared, &reg(3).encode());
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    // With its journal, the journal says whether it is open.
    private(&d.join("run-0000000000000004.reg"), &reg(4).encode());
    journal(&d, RunId(4), &[Kind::Open, Kind::Close]);
    let open = open_runs(&d, me()).expect("the directory lists");
    let seen: Vec<(u64, &str, bool)> = open
        .iter()
        .map(|o| (o.run.0, o.file.as_str(), o.readable))
        .collect();
    assert_eq!(
        seen,
        vec![
            (1, "run-0000000000000001.reg", true),
            (2, "run-0000000000000002.reg", false),
            (3, "run-0000000000000003.reg", false),
        ],
        "{open:?}"
    );
    assert_eq!(
        open[0].why, "registered with no journal, its response not settled",
        "{open:?}"
    );
    assert!(open[2].why.contains("cannot be read"), "{open:?}");
    let refusal = no_open_runs(&d, me(), false).expect_err("open runs");
    assert!(
        refusal
            .message
            .contains("run-0000000000000001.reg (registered")
            && !refusal.message.contains(".journal ("),
        "{}",
        refusal.message
    );
    // Unreadable to the service's UID: open for good.
    let open = open_runs(&d, me().wrapping_add(1)).expect("the directory lists");
    assert!(open.iter().all(|o| !o.readable), "{open:?}");
    // A marker recovery refuses leaves it open; one it accepts settles it.
    let marker = d.join("run-0000000000000001.answered");
    private(&marker, b"PPANS1\n");
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o604)).expect("chmod");
    let runs = |euid: u32| -> Vec<u64> {
        open_runs(&d, euid)
            .expect("the directory lists")
            .iter()
            .map(|o| o.run.0)
            .collect()
    };
    assert_eq!(runs(me()), vec![1, 2, 3]);
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert_eq!(runs(me()), vec![2, 3]);
    std::fs::remove_file(d.join("run-0000000000000002.reg")).expect("rm");
    std::fs::remove_file(&shared).expect("rm");
    assert_eq!(runs(me()), Vec::<u64>::new());
    assert!(no_open_runs(&d, me(), false).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// Pins are removed only from a directory the sensor's load made (root's,
/// 0700, on the BPF filesystem): any other is refused with nothing removed.
/// Each check is reached on its own (review: N9 of bn-24co): the owner's
/// for a directory of another owner, and, for one of the expected owner
/// (the test's IDs standing for root's), the filesystem's.
#[test]
fn a_pin_directory_the_load_did_not_make_is_left_alone() {
    let lock = InstanceLock::unheld_for_tests();
    let d = scratch("pins");
    assert_eq!(remove_stale_pins(&lock, &d.join("none")), Ok(false));
    let pins = d.join("playpen");
    std::fs::create_dir(&pins).expect("mkdir");
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    std::fs::write(pins.join("map-origin"), b"").expect("a file");
    let e = remove_stale_pins(&lock, &pins).expect_err("not root's");
    assert!(e.contains("is not root's directory with mode 0700"), "{e}");
    assert!(pins.join("map-origin").exists(), "nothing was removed");
    let me = (
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
    );
    // The expected owner's, but a mode other than 0700.
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o750)).expect("chmod");
    let e = remove_stale_pins_of(&lock, &pins, me).expect_err("mode 0750");
    assert!(
        e.contains("is not root's directory with mode 0700") && e.contains("mode 0750)"),
        "{e}"
    );
    assert!(pins.join("map-origin").exists(), "nothing was removed");
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let e = remove_stale_pins_of(&lock, &pins, me).expect_err("not on bpffs");
    assert!(e.contains("is not on the BPF filesystem"), "{e}");
    assert!(pins.join("map-origin").exists(), "nothing was removed");
    let _ = std::fs::remove_dir_all(&d);
}

/// An entry of an evidence root that is gone between the listing and its
/// `lstat`, as the running service's renames leave it during an upgrade,
/// is skipped, not refused (review: N9 of bn-24co); an entry that cannot
/// be read for another reason is still refused.
#[test]
fn an_entry_gone_since_the_listing_is_not_refused() {
    let me = nix::unistd::getuid().as_raw();
    let d = scratch("evidence-gone");
    let state = d.join("state");
    std::fs::create_dir_all(state.join("journal")).expect("mkdir");
    std::fs::write(
        state.join("evidence-id"),
        "0123456789abcdef0123456789abcdef\n",
    )
    .expect("write");
    // Listed, and renamed away before it is read: a name the service does
    // not make in the state directory, and a file in its journal directory.
    std::fs::write(state.join("run-1.journal.tmp"), "j").expect("write");
    std::fs::write(state.join("journal/run-1.tmp"), "j").expect("write");
    let gone = |p: &Path| {
        if p.file_name()
            .is_some_and(|n| n.to_string_lossy().ends_with(".tmp"))
        {
            Err(io::Error::from(io::ErrorKind::NotFound))
        } else {
            std::fs::symlink_metadata(p)
        }
    };
    assert_eq!(
        evidence_root_refusal_by(&state, Root::State, me, me, &gone),
        None
    );
    let denied = |p: &Path| {
        if p.file_name()
            .is_some_and(|n| n.to_string_lossy().ends_with(".tmp"))
        {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            std::fs::symlink_metadata(p)
        }
    };
    let why = evidence_root_refusal_by(&state, Root::State, me, me, &denied)
        .expect("an entry that cannot be read is refused");
    assert!(why.contains("permission denied"), "{why}");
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
    let big = d.join("run-0000000000000004.journal");
    std::fs::File::create(&big)
        .and_then(|f| f.set_len(super::super::evaluate::MAX_JOURNAL_BYTES + 1))
        .expect("a sparse file");
    std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let open = open_runs(&d, me()).expect("the directory lists");
    let runs: Vec<(u64, bool)> = open.iter().map(|o| (o.run.0, o.readable)).collect();
    assert_eq!(runs, vec![(2, false), (3, false), (4, false)], "{open:?}");
    assert!(
        open.iter().all(|o| o.why.contains("cannot be read")),
        "{open:?}"
    );
    let refusal = no_open_runs(&d, me(), false).expect_err("open runs");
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

/// Writes `run`'s closed mark in `dir` for its journal as it is: the
/// journal's length, and the offset and number of its last record, as
/// the service writes it after the `CLOSE` (bn-2wci).
fn mark(dir: &Path, run: RunId) {
    let bytes = std::fs::read(dir.join(format!("run-{run}.journal"))).expect("the journal");
    let s = journal::scan(&bytes, run);
    let last = s.records.last().expect("a record");
    let len = bytes.len() as u64;
    let at = len - journal::record_len(last.payload.len()) as u64;
    private(
        &dir.join(format!("run-{run}.closed")),
        format!("PPCLS1 run={run} len={len} at={at} jseq={}\n", last.jseq).as_bytes(),
    );
}

/// The gate reads a closed journal by its mark: only its `CLOSE`, where
/// the mark says, whatever its size (bn-2wci). Two thousand closed
/// journals of 34 KiB each (66 MiB) pass a bound of 1 MiB read when
/// marked; unmarked, they are read whole and past that bound the gate
/// refuses, as it did before at 16 GiB.
#[test]
fn closed_journals_with_their_mark_are_not_read_whole() {
    let d = scratch("marked-many");
    let event = [7_u8; 1024];
    let mut records: Vec<(Kind, &[u8])> = vec![(Kind::Open, &[0_u8; 8][..])];
    records.extend(std::iter::repeat_n((Kind::Event, &event[..]), 32));
    records.push((Kind::Close, &CLOSE[..]));
    let n = 2000_u64;
    let mut total = 0;
    for r in 1..=n {
        journal_of(&d, RunId(r), &records);
        mark(&d, RunId(r));
        total += std::fs::metadata(d.join(format!("run-{}.journal", RunId(r))))
            .expect("stat")
            .len();
    }
    // One open run among them, unmarked: read whole, and open.
    journal(&d, RunId(n + 1), &[Kind::Open, Kind::Event]);
    let t = std::time::Instant::now();
    let open = open_runs_within(&d, me(), MAX_JOURNAL_DIR_ENTRIES, 1 << 20).expect("within 1 MiB");
    let marked = t.elapsed();
    assert_eq!(
        open.iter().map(|o| o.run.0).collect::<Vec<_>>(),
        [n + 1],
        "{open:?}"
    );
    for r in 1..=n {
        std::fs::remove_file(d.join(format!("run-{}.closed", RunId(r)))).expect("unmark");
    }
    let e = open_runs_within(&d, me(), MAX_JOURNAL_DIR_ENTRIES, 1 << 20)
        .expect_err("unmarked, past 1 MiB");
    let e = e.to_string();
    assert!(e.contains("bytes of journals to read whole"), "{e}");
    assert!(e.contains("systemctl start"), "{e}");
    assert!(e.contains("marked N closed journal(s)"), "{e}");
    // Review R6 of bn-2wci's second Mythos review: the advice names the
    // ready line's count, and what to do when it is 0.
    assert!(e.contains("to-mark=N"), "{e}");
    assert!(
        e.contains("When N is 0, a start does not lower the bytes"),
        "{e}"
    );
    let t = std::time::Instant::now();
    let open = open_runs_within(&d, me(), MAX_JOURNAL_DIR_ENTRIES, 2 * total).expect("all bytes");
    let unmarked = t.elapsed();
    assert_eq!(open.len(), 1);
    println!(
        "{n} closed journals, {total} bytes: the gate took {marked:?} with their marks, {unmarked:?} reading them whole"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Plant: a mark is no proof of a close. A mark beside a journal with no
/// `CLOSE` (at its last record), or one that does not match a closed
/// journal (another length, not well-formed, not the service's private
/// file), makes the run open and unreadable, whatever the journal says
/// read whole; the refusal names the mark and says to move the run's
/// files out (bn-2wci).
#[test]
fn a_mark_that_does_not_match_its_journal_leaves_the_run_open() {
    let d = scratch("marked-bad");
    // Open: no CLOSE, a mark at its last record, as long as a CLOSE can
    // be, so only the CLOSE check refuses it (review F5 of bn-2wci's
    // Mythos review).
    journal_of(
        &d,
        RunId(1),
        &[(Kind::Open, &[0_u8; 8][..]), (Kind::Event, &[0_u8; 16][..])],
    );
    mark(&d, RunId(1));
    // Closed, with a mark of another length.
    journal(&d, RunId(2), &[Kind::Open, Kind::Event, Kind::Close]);
    mark(&d, RunId(2));
    let p = d.join("run-0000000000000002.closed");
    let text = std::fs::read_to_string(&p).expect("the mark");
    let len = std::fs::metadata(d.join("run-0000000000000002.journal"))
        .expect("stat")
        .len();
    private(
        &p,
        text.replace(&format!("len={len}"), &format!("len={}", len + 8))
            .as_bytes(),
    );
    // Closed, a mark that is not well-formed.
    journal(&d, RunId(3), &[Kind::Open, Kind::Close]);
    private(&d.join("run-0000000000000003.closed"), b"PPCLS1\n");
    // Closed, its mark right but others can write it.
    journal(&d, RunId(4), &[Kind::Open, Kind::Close]);
    mark(&d, RunId(4));
    std::fs::set_permissions(
        d.join("run-0000000000000004.closed"),
        std::fs::Permissions::from_mode(0o644),
    )
    .expect("chmod");
    // Lost and settled, read whole closed; a mark at its last record, as
    // long as a CLOSE can be.
    journal_of(
        &d,
        RunId(5),
        &[
            (Kind::Open, &[0_u8; 8][..]),
            (Kind::Resume, &[0_u8; 8][..]),
            (Kind::EpochLost, &[0_u8; 16][..]),
        ],
    );
    private(&d.join("run-0000000000000005.answered"), b"PPANS1\n");
    mark(&d, RunId(5));
    // Closed and its mark right: closed.
    journal(&d, RunId(6), &[Kind::Open, Kind::Close]);
    mark(&d, RunId(6));
    let open = open_runs(&d, me()).expect("the directory lists");
    let runs: Vec<(u64, bool)> = open.iter().map(|o| (o.run.0, o.readable)).collect();
    assert_eq!(
        runs,
        [(1, false), (2, false), (3, false), (4, false), (5, false)],
        "{open:?}"
    );
    assert!(
        open.iter().all(|o| o
            .why
            .starts_with("its closed mark does not match its journal")),
        "{open:?}"
    );
    let refusal = no_open_runs(&d, me(), false).expect_err("open runs");
    assert!(
        refusal.message.contains("CLOSED-MARK-BAD") && refusal.message.contains("move them out of"),
        "{}",
        refusal.message
    );
    // Without the marks, runs 2 to 6 read closed and run 1 open.
    for r in 1..=6 {
        std::fs::remove_file(d.join(format!("run-{}.closed", RunId(r)))).expect("unmark");
    }
    let open = open_runs(&d, me()).expect("the directory lists");
    assert_eq!(
        open.iter()
            .map(|o| (o.run.0, o.readable))
            .collect::<Vec<_>>(),
        [(1, true)]
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Rewrites `run`'s journal in `dir` as a sparse file of `len` bytes that
/// ends with its `CLOSE` record, and marks it (bn-2wci).
fn sparse_closed(dir: &Path, run: RunId, len: u64) {
    use std::os::unix::fs::FileExt as _;
    let path = dir.join(format!("run-{run}.journal"));
    let bytes = std::fs::read(&path).expect("the journal");
    let s = journal::scan(&bytes, run);
    let last = s.records.last().expect("a record");
    let close = journal::record_len(last.payload.len());
    let tail = &bytes[bytes.len() - close..];
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("the journal");
    f.set_len(0).expect("empty it");
    let at = len - close as u64;
    f.write_all_at(tail, at).expect("its CLOSE");
    assert_eq!(f.metadata().expect("stat").len(), len);
    private(
        &dir.join(format!("run-{run}.closed")),
        format!("PPCLS1 run={run} len={len} at={at} jseq={}\n", last.jseq).as_bytes(),
    );
}

/// A marked journal larger than the evaluator reads is open and
/// unreadable, as it is read whole: a mark does not make closed a
/// journal no evaluation can read (review th-24ba2p). One of exactly the
/// evaluator's bound, its mark matching, reads closed.
#[test]
fn a_marked_journal_past_the_evaluators_bound_is_open() {
    let max = super::super::evaluate::MAX_JOURNAL_BYTES;
    let d = scratch("marked-big");
    journal(&d, RunId(1), &[Kind::Open, Kind::Close]);
    sparse_closed(&d, RunId(1), max);
    journal(&d, RunId(2), &[Kind::Open, Kind::Close]);
    sparse_closed(&d, RunId(2), max + 1);
    let open = open_runs(&d, me()).expect("the directory lists");
    let runs: Vec<(u64, bool)> = open.iter().map(|o| (o.run.0, o.readable)).collect();
    assert_eq!(runs, [(2, false)], "{open:?}");
    assert!(
        open[0]
            .why
            .starts_with("its closed mark does not match its journal")
            && open[0].why.contains(&format!("past the {max}")),
        "{open:?}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A move of one evidence root alone is refused when it would part
/// journals from the status log that names their runs: the status
/// directory alone, away from a status log that holds a line (review: N2
/// of bn-24co), and the state directory alone, away from a journal, a
/// probe journal or a verdict (bn-232i). A move of both, a move of a
/// state directory no service ran on, and a move away from an empty log
/// go through.
#[test]
fn a_move_of_one_root_alone_is_refused_when_it_parts_journals_from_their_log() {
    let d = scratch("parted");
    let mut old = sample();
    old.state_dir = d.join("state");
    old.status_dir = d.join("status");
    for sub in STATE_DIRS {
        std::fs::create_dir_all(old.state_dir.join(sub)).expect("mkdir");
    }
    std::fs::create_dir_all(&old.status_dir).expect("mkdir");
    let state_only = Config {
        state_dir: d.join("moved-state"),
        ..old.clone()
    };
    let status_only = Config {
        status_dir: d.join("moved-status"),
        ..old.clone()
    };
    let both = Config {
        state_dir: d.join("moved-state"),
        status_dir: d.join("moved-status"),
        ..old.clone()
    };
    let none_refused = |what: &str| {
        for draft in [&old, &state_only, &status_only, &both] {
            assert_eq!(journals_parted(&old, draft), None, "{what}: {draft:?}");
            assert_eq!(status_log_parted(&old, draft), None, "{what}: {draft:?}");
        }
    };
    none_refused("no service ran");
    // What every start makes, a run or not: each journal directory's
    // reserve and the probe's target.
    for f in ["journal/reserve", "probe/reserve", "probe/target"] {
        std::fs::write(old.state_dir.join(f), b"x").expect("write");
    }
    none_refused("a service ran no run");
    // An empty status log names no run.
    std::fs::write(old.status_dir.join("status.log"), b"").expect("write");
    none_refused("an empty status log");
    // Each kind of the state directory's evidence refuses a move of the
    // state directory alone, and nothing else.
    for (sub, name) in [
        ("journal", "run-0000000000000001.journal"),
        ("journal", "run-0000000000000001.reg"),
        ("probe", "run-0000000000000001.journal"),
        ("reports", "run-0000000000000001.verdict"),
        ("reports", ".run-0000000000000001.verdict.tmp"),
        // Only the journal directories have a reserve.
        ("reports", "reserve"),
        // A file of no name the service gives counts as a run's.
        ("journal", "target"),
    ] {
        let p = old.state_dir.join(sub).join(name);
        std::fs::write(&p, b"x").expect("write");
        let why = journals_parted(&old, &state_only)
            .unwrap_or_else(|| panic!("a move away from {} passed", p.display()));
        for want in [
            format!(
                "the status log stays in {} and the journals would move from {} to {}",
                old.status_dir.display(),
                old.state_dir.display(),
                state_only.state_dir.display()
            ),
            format!("{} is of a run", p.display()),
            "Move both (give --status-dir too".to_owned(),
            format!("or keep --state-dir {}", old.state_dir.display()),
            "nothing was changed".to_owned(),
        ] {
            assert!(why.contains(&want), "want {want:?} in {why}");
        }
        for draft in [&old, &status_only, &both] {
            assert_eq!(journals_parted(&old, draft), None, "{name}: {draft:?}");
        }
        std::fs::remove_file(&p).expect("rm");
    }
    none_refused("the evidence gone again");
    // A status log that holds a line refuses a move of the status
    // directory alone, and nothing else.
    for log in STATUS_LOGS {
        let p = old.status_dir.join(log);
        std::fs::write(&p, b"READY\n").expect("write");
        let why = status_log_parted(&old, &status_only)
            .unwrap_or_else(|| panic!("a move away from {} passed", p.display()));
        assert!(
            why.contains(&format!("{} names their runs", p.display()))
                && why.contains("Move both (give --state-dir too"),
            "{why}"
        );
        for draft in [&old, &state_only, &both] {
            assert_eq!(status_log_parted(&old, draft), None, "{log}: {draft:?}");
        }
        std::fs::write(&p, b"").expect("empty it");
    }
    none_refused("the logs emptied again");
    // The state directory's directories missing: nothing to part.
    for sub in STATE_DIRS {
        std::fs::remove_dir_all(old.state_dir.join(sub)).expect("rm");
    }
    none_refused("no directories in the state directory");
    let _ = std::fs::remove_dir_all(&d);
}

/// A directory of the state directory that cannot be listed may hold a
/// run's files: a move of the state directory alone is refused (bn-232i).
/// Not as root, whom the mode does not stop.
#[test]
fn a_state_directory_that_cannot_be_listed_does_not_move_alone() {
    if nix::unistd::geteuid().as_raw() == 0 {
        return;
    }
    let d = scratch("parted-unlisted");
    let mut old = sample();
    old.state_dir = d.join("state");
    old.status_dir = d.join("status");
    let journal = old.state_dir.join("journal");
    std::fs::create_dir_all(&journal).expect("mkdir");
    let state_only = Config {
        state_dir: d.join("moved-state"),
        ..old.clone()
    };
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let why = journals_parted(&old, &state_only);
    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o700)).expect("chmod back");
    let why = why.expect("an unlistable journal directory passed");
    assert!(
        why.contains(&format!("{} (it cannot be listed:", journal.display())),
        "{why}"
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
/// `target/`, not `TMPDIR`: the tests that use it set `user.` extended
/// attributes, which a `/tmp` on tmpfs refuses on older kernels.
///
/// The tests that use it hold its lock while they run, one at a time
/// (review: N1 of bn-3d7x, when one of them waited for an inode another
/// could take; none does since bn-232i).
fn scratch_on_disk(name: &str) -> (PathBuf, std::sync::MutexGuard<'static, ()>) {
    static DISK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let held = DISK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "target/install-tests/{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    (d, held)
}

/// A token, as install's.
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Takes the mark off the directory `target`, which stays the very
/// directory install made: the same device, inode, inode generation and
/// birth time. That is what a directory made again in its place looks like
/// to any identity but the mark, as ext4 gives a directory made again the
/// inode freed (review: R1), and it needs no inode to be reused, which
/// other activity on the filesystem can prevent (bn-232i: the test once
/// waited in vain for it).
fn unmarked(target: &Path, mark: Mark) {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(target.as_os_str().as_bytes()).expect("a path");
    // SAFETY: two NUL-terminated strings.
    let r = unsafe { libc::lremovexattr(c.as_ptr(), mark.attr.as_ptr()) };
    assert_eq!(
        r,
        0,
        "remove the mark of {}: {}",
        target.display(),
        std::io::Error::last_os_error()
    );
}

/// Uninstall removes only the directories install made (review: B1, N5,
/// R1, R4): those missing before, made marked and recorded one by one,
/// removed deepest first when empty and still the directory made; a
/// directory that was there before, one not empty, one made again in its
/// place, one reached through a symbolic link, one whose mark holds
/// another token, and a malformed record are kept.
///
/// The mark is a `user.` attribute of the test's UID here: only root can
/// set install's `trusted.` one, which `tests/guest_lifecycle.rs` uses.
#[test]
fn only_the_directories_install_made_are_removed() {
    use std::os::unix::fs::MetadataExt as _;
    let (d, _disk) = scratch_on_disk("made");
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
    assert_eq!(read_made(&record, me), Ok(made.clone()));
    assert!(
        read_made(&record, me.wrapping_add(1))
            .is_err_and(|e| e.contains("is not a regular file of UID")),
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
    // empty then. First the very directory, its mark gone, so that device,
    // inode, generation and birth time are the ones made, as on ext4 for a
    // directory made again (review: R1, N1 of bn-3d7x); then a directory
    // truly made again, whatever its inode.
    let st = std::fs::symlink_metadata(&target).expect("stat");
    unmarked(&target, mark);
    let now = std::fs::symlink_metadata(&target).expect("stat");
    assert_eq!((now.dev(), now.ino()), (st.dev(), st.ino()));
    assert!(!still_made(&made[1], mark) && still_made(&made[0], mark));
    assert!(!still_recorded(&made[1], mark) && still_recorded(&made[0], mark));
    assert_eq!(remove_made(&made, mark), Vec::<String>::new());
    assert!(target.is_dir());
    std::fs::remove_dir(&target).expect("rmdir");
    std::fs::create_dir(&target).expect("another directory of the name");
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

/// A malformed record of made directories is refused whole, a line after
/// good ones too, never read as holding nothing (review: F3 of bn-mjx1);
/// the earlier `DEV INO PATH` form (bn-24co) is malformed, and so is an
/// empty one. A missing one holds nothing.
#[test]
fn a_malformed_made_record_is_refused() {
    let (d, _disk) = scratch_on_disk("made-record");
    let me = nix::unistd::getuid().as_raw();
    let record = d.join("record");
    let good = "0123456789abcdef0123456789abcdef /a\n";
    for bad in [
        "66308 25320027 /a\n",
        "0123456789abcdef0123456789abcdef\n",
        "0123456789ABCDEF0123456789ABCDEF /a\n",
        "0123456789abcdef0123456789abcdef relative\n",
        "0123456789abcdef0123456789abcdef /\n",
        "0123456789abcdef0123456789abcdef /a/../b\n",
        "\n",
    ] {
        for text in [bad.to_owned(), format!("{good}{bad}")] {
            std::fs::write(&record, &text).expect("write");
            let got = read_made(&record, me);
            assert!(
                got.as_ref().is_err_and(|e| e.contains("is not TOKEN PATH")
                    && e.contains(&record.display().to_string())),
                "{text:?}: {got:?}"
            );
        }
    }
    std::fs::write(&record, b"0123456789abcdef0123456789abcdef /\xff\n").expect("write");
    assert!(read_made(&record, me).is_err_and(|e| e.contains("not UTF-8")));
    // Install removes a record rather than leave it empty, so an empty one
    // was cut short (review th-2mjpyr).
    std::fs::write(&record, "").expect("write");
    assert!(
        read_made(&record, me).is_err_and(|e| e.contains("is empty")),
        "an empty record"
    );
    std::fs::remove_file(&record).expect("rm");
    assert_eq!(read_made(&record, me), Ok(Vec::new()));
    let _ = std::fs::remove_dir_all(&d);
}

/// A record of made directories that would be left naming none is
/// removed, not written empty (review th-2mjpyr): here its only directory
/// is there without the mark, so it is no longer install's.
#[test]
fn a_made_record_that_would_name_nothing_is_removed() {
    let (d, _disk) = scratch_on_disk("made-record-empty");
    let record = d.join("record");
    let unmarked = d.join("unmarked");
    std::fs::create_dir(&unmarked).expect("mkdir");
    std::fs::write(
        &record,
        format!("0123456789abcdef0123456789abcdef {}\n", unmarked.display()),
    )
    .expect("write");
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: nix::unistd::getuid().as_raw(),
    };
    record_made_with(&record, Vec::new(), mark).expect("written again");
    assert!(!record.exists(), "an empty record was left");
    let _ = std::fs::remove_dir_all(&d);
}

/// A malformed record of the roots of an install that did not finish is
/// refused whole, never read as holding none (review: F3 of bn-mjx1); so
/// is an empty one, which install never writes, one of the earlier form,
/// with no token, and another owner's.
#[test]
fn a_malformed_roots_record_is_refused() {
    let (d, _disk) = scratch_on_disk("roots-record");
    let record = d.join("record");
    let good = "state 0123456789abcdef0123456789abcdef /a\n";
    let me = nix::unistd::getuid().as_raw();
    std::fs::write(&record, good).expect("write");
    assert_eq!(
        read_roots_of(&record, me),
        Ok(vec![(
            Root::State,
            Made {
                token: "0123456789abcdef0123456789abcdef".to_owned(),
                path: PathBuf::from("/a"),
            }
        )])
    );
    assert!(
        read_roots_of(&record, me.wrapping_add(1))
            .is_err_and(|e| e.contains("is not a regular file of UID")),
        "another owner's"
    );
    for bad in [
        "state /a\n",
        "root 0123456789abcdef0123456789abcdef /a\n",
        "status 0123456789abcdef0123456789abcdef\n",
        "status 0123456789abcdef0123456789abcdef relative\n",
        "status 0123456789abcdef0123456789abcdef /\n",
        "\n",
    ] {
        for text in [bad.to_owned(), format!("{good}{bad}")] {
            std::fs::write(&record, &text).expect("write");
            let got = read_roots_of(&record, me);
            assert!(
                got.as_ref()
                    .is_err_and(|e| e.contains("is not state|status TOKEN PATH")),
                "{text:?}: {got:?}"
            );
        }
    }
    std::fs::write(&record, "").expect("write");
    assert!(
        read_roots_of(&record, me).is_err_and(|e| e.contains("is empty")),
        "an empty record"
    );
    std::fs::remove_file(&record).expect("rm");
    assert_eq!(read_roots_of(&record, me), Ok(Vec::new()));
    let _ = std::fs::remove_dir_all(&d);
}

/// The directory made in is refused when a user other than the mark's
/// owner can change it: no directory is made there (review: R3, R4).
#[test]
fn no_directory_is_made_where_another_user_can_change() {
    use std::os::unix::fs::PermissionsExt as _;
    let (d, _disk) = scratch_on_disk("made-open");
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

/// Each directory is recorded before it is made (review: N3 of bn-3d7x):
/// when its record cannot be written it is not made, so no directory is
/// left that no record names (review: th-2seaco); the one recorded before
/// it stays.
#[test]
fn a_directory_whose_record_cannot_be_written_is_not_made() {
    let (d, _disk) = scratch_on_disk("made-unrecorded");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    let mut recorded = Vec::new();
    let mut second_fails = |m: Made| -> Result<(), String> {
        // Recorded first: the directory is not there yet.
        assert!(
            !m.path.exists(),
            "{} was made before its record",
            m.path.display()
        );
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
    assert!(!e.contains("removed again"), "{e}");
    assert_eq!(recorded, [d.join("a")]);
    assert!(d.join("a").is_dir(), "the recorded directory was not made");
    assert!(!d.join("a/b").exists(), "the unrecorded directory was made");
    let _ = std::fs::remove_dir_all(&d);
}

/// A mark that fails for any reason but a filesystem without such
/// attributes (`ENOTSUP`) or a process refused them (`EPERM`) fails the
/// directory, which is removed again (review: N2 of bn-3d7x): here
/// `ERANGE`, from an attribute name longer than the kernel takes. (The
/// unmarked directory of a filesystem without the attributes is
/// `tests/guest_lifecycle.rs`'s, on a ramfs.)
#[test]
fn a_mark_that_fails_otherwise_removes_the_directory_again() {
    let (d, _disk) = scratch_on_disk("made-mark-fails");
    let me = nix::unistd::getuid().as_raw();
    let long: &'static CStr = Box::leak(
        std::ffi::CString::new(format!("user.{}", "m".repeat(300)))
            .expect("a name")
            .into_boxed_c_str(),
    );
    let mark = Mark {
        attr: long,
        owner: me,
    };
    let mut recorded = Vec::new();
    let target = d.join("a");
    let e = make_dirs(&target, mark, TOKEN, &mut |m| {
        recorded.push(m.path);
        Ok(())
    })
    .expect_err("the mark fails");
    assert!(e.contains("cannot set its mark"), "{e}");
    assert!(e.contains("Numerical result out of range"), "{e}");
    assert!(
        e.contains(&format!("{} was removed again", target.display())),
        "{e}"
    );
    assert!(!target.exists(), "the directory whose mark failed was left");
    assert_eq!(
        recorded,
        std::slice::from_ref(&target),
        "it was recorded first"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// A record written again keeps what it cannot open to check (its path
/// gone, or below a file or a filesystem not mounted now) and what is
/// still marked with its token; it drops a directory there without the
/// mark or with another token (review: N7 of bn-3d7x).
#[test]
fn a_record_written_again_keeps_what_it_cannot_open() {
    let (d, _disk) = scratch_on_disk("made-merge");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    for n in ["ours", "unmarked", "theirs"] {
        make_dirs(&d.join(n), mark, TOKEN, &mut |_| Ok(())).expect("make_dirs");
    }
    std::fs::remove_dir(d.join("unmarked")).expect("rmdir");
    std::fs::create_dir(d.join("unmarked")).expect("made again, unmarked");
    let at = |n: &str| Made {
        token: TOKEN.to_owned(),
        path: d.join(n),
    };
    let theirs = Made {
        token: "f".repeat(32),
        path: d.join("theirs"),
    };
    std::fs::write(d.join("file"), b"").expect("a file");
    let old = vec![
        at("ours"),
        at("unmarked"),
        theirs,
        at("gone"),
        at("file/below"),
    ];
    let new = vec![at("new"), at("ours")];
    assert_eq!(
        merged(old, new, mark),
        vec![at("ours"), at("gone"), at("file/below"), at("new")]
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The filesystem of a file is its mount's superblock device in
/// mountinfo (bn-mjx1): the third field of the line whose first is the
/// mount's ID. Two mounts with one superblock device, as two subvolumes of
/// one btrfs, are one filesystem, whatever their `st_dev`
/// (`tests/guest_btrfs.rs` mounts such a btrfs).
#[test]
fn a_filesystem_is_told_by_its_superblock_device() {
    use std::os::unix::fs::MetadataExt as _;
    let text = "\
21 1 0:20 / /proc rw,nosuid shared:5 - proc proc rw
36 1 0:31 / /mnt/a rw,relatime shared:9 - btrfs /dev/loop0 rw,subvol=/a
37 1 0:31 / /mnt/b rw,relatime shared:10 - btrfs /dev/loop0 rw,subvol=/b
38 1 259:3 / /home rw - ext4 /dev/nvme1n1p1 rw
bad line
39 1 x:y / /bad rw - ext4 /dev/sda rw
";
    assert_eq!(journal::superblock_of(text, 36), Some((0, 31)));
    assert_eq!(
        journal::superblock_of(text, 36),
        journal::superblock_of(text, 37)
    );
    assert_eq!(journal::superblock_of(text, 38), Some((259, 3)));
    assert_eq!(journal::superblock_of(text, 39), None, "malformed");
    assert_eq!(journal::superblock_of(text, 3), None, "no such mount");
    // On this host: one file and itself, two files of one filesystem, and
    // two filesystems.
    let (d, _disk) = scratch_on_disk("one-fs");
    std::fs::write(d.join("a"), b"").expect("write");
    std::fs::write(d.join("b"), b"").expect("write");
    let open = |p: &Path| File::open(p).expect("open");
    let (a, b) = (open(&d.join("a")), open(&d.join("b")));
    assert!(journal::one_filesystem(&a, &a).expect("one filesystem"));
    assert!(journal::one_filesystem(&a, &b).expect("one filesystem"));
    let proc_ = open(Path::new("/proc/self/status"));
    assert!(!journal::one_filesystem(&a, &proc_).expect("two filesystems"));
    let mine = journal::filesystem_of(&a).expect("its filesystem");
    let dev = a.metadata().expect("stat").dev();
    // On ext4 the superblock's device is st_dev.
    if journal::fs_type(&a).ok() == Some(0xef53) {
        assert_eq!(mine, (libc::major(dev), libc::minor(dev)));
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Makes a tree `depth` directories deep below `top`, each named `d` and
/// each holding a file, one at a time by `openat`, so its depth is not
/// bound by the length of a path; every hundredth level also holds a
/// symbolic link to `link_to`.
fn deep_tree(top: &Path, depth: usize, link_to: &Path) {
    let mut fd = open_dir(top).expect("open the top");
    let target = std::ffi::CString::new(link_to.as_os_str().as_encoded_bytes()).expect("path");
    for i in 0..depth {
        // SAFETY: a live directory descriptor and NUL-terminated names.
        unsafe {
            assert_eq!(
                libc::mkdirat(fd.as_raw_fd(), c"d".as_ptr(), 0o700),
                0,
                "mkdirat"
            );
            let f = libc::openat(
                fd.as_raw_fd(),
                c"f".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            );
            assert!(f >= 0, "a file");
            libc::close(f);
            if i % 100 == 0 {
                assert_eq!(
                    libc::symlinkat(target.as_ptr(), fd.as_raw_fd(), c"l".as_ptr()),
                    0
                );
            }
        }
        fd = open_in(&fd, c"d").expect("down");
    }
}

/// Runs `f` in a child process whose open-file limit is `limit`; its exit
/// status (the status `f` returns, 0..=255).
fn with_file_limit(limit: u64, f: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child sets its limit, runs f and exits without
    // returning into the test harness.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // Only the standard streams: the harness's other threads hold
        // descriptors the child inherits.
        // SAFETY: closes descriptors the child does not use.
        unsafe { libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32) };
        let lim = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: a live struct; _exit ends the child at once.
        unsafe {
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) != 0 {
                libc::_exit(100);
            }
            libc::_exit(f());
        }
    }
    let mut status = 0;
    // SAFETY: our own child and a live int.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert!(libc::WIFEXITED(status), "the child was killed: {status:#x}");
    libc::WEXITSTATUS(status)
}

/// The runtime tree is removed, and checked for mounts, with a few
/// descriptors however deep it is (review: N3 of bn-24co): a tree 3000
/// directories deep, deeper than a path can name, goes with an open-file
/// limit of 16, its symbolic links removed and not followed, where
/// `remove_dir_all`, which keeps a descriptor for each level, fails.
#[test]
fn a_deep_tree_is_walked_with_a_few_descriptors() {
    let d = scratch("deep-tree");
    let outside = d.join("outside");
    std::fs::create_dir(&outside).expect("mkdir");
    std::fs::write(outside.join("keep"), "not the tree's").expect("write");
    for t in ["walked", "std"] {
        std::fs::create_dir(d.join(t)).expect("mkdir");
        deep_tree(&d.join(t), 3000, &outside);
    }
    let walked = d.join("walked");
    let (mount, _) = mount_of(&walked).expect("mount");

    let status = with_file_limit(16, || {
        i32::from(walk_tree(&walked, mount, Walk::Check).is_err())
    });
    assert_eq!(status, 0, "the check of a deep tree failed");
    assert!(walked.join("d/d/d").is_dir(), "a check removed nothing");

    let status = with_file_limit(16, || match walk_tree(&walked, mount, Walk::Remove) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    });
    assert_eq!(status, 0, "the removal of a deep tree failed");
    assert_eq!(
        std::fs::read_dir(&walked).expect("the top stays").count(),
        0,
        "the tree below the top is gone"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("keep")).expect("kept"),
        "not the tree's"
    );

    // The control: the limit is one remove_dir_all does not keep under.
    let std_tree = d.join("std");
    let status = with_file_limit(16, || i32::from(std::fs::remove_dir_all(&std_tree).is_ok()));
    assert_eq!(
        status, 0,
        "remove_dir_all removed a tree 3000 deep with 16 descriptors"
    );
    std::fs::remove_dir_all(&d).expect("clean up");
}

/// A directory moved out of the tree while it is walked ends the walk
/// before anything outside the tree is touched (review: N3 of bn-24co):
/// going back up by `..` from a directory moved out finds a directory that
/// is not the one it came down from, and the directory it moved to, with
/// the directory moved and what else it holds, is kept.
#[test]
fn a_directory_moved_out_while_walked_stops_the_walk() {
    let d = scratch("moved-out");
    let top = d.join("top");
    let out = d.join("out");
    std::fs::create_dir_all(top.join("a/b/c")).expect("mkdir");
    std::fs::write(top.join("a/b/c/f"), "").expect("write");
    std::fs::create_dir(&out).expect("mkdir");
    std::fs::write(out.join("keep"), "").expect("write");
    let (mount, _) = mount_of(&top).expect("mount");
    let mut moved = false;
    let why = walk_tree_with(&top, mount, Walk::Remove, &mut |depth| {
        // Leaving c for b: b goes to out/b.
        if depth == 3 && !moved {
            std::fs::rename(top.join("a/b"), out.join("b")).expect("rename");
            moved = true;
        }
    })
    .expect_err("the walk went on outside the tree");
    assert!(moved, "the hook ran");
    assert!(
        why.contains("was moved out of it while it was walked"),
        "{why}"
    );
    assert!(
        out.join("keep").exists(),
        "a file outside the tree was removed"
    );
    assert!(
        out.join("b").is_dir(),
        "the directory moved out was removed"
    );
    std::fs::remove_dir_all(&d).expect("clean up");
}

/// A directory install made is kept when a user other than its owner can
/// change the directory above it (review: S4 of bn-3d7x): another could
/// put a directory of their own at its name between the check and the
/// removal. With the directory above changeable by its owner only, or
/// sticky, it goes.
#[test]
fn a_directory_below_one_others_can_change_is_kept() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = scratch("writable-above");
    let me = nix::unistd::getuid().as_raw();
    let mark = Mark {
        attr: c"user.playpen.made",
        owner: me,
    };
    for (mode, removed) in [
        (0o777, false),
        (0o775, false),
        (0o1777, true),
        (0o755, true),
    ] {
        let up = d.join(format!("up-{mode:o}"));
        std::fs::create_dir(&up).expect("mkdir");
        let mut made = Vec::new();
        make_dirs(&up.join("made"), mark, TOKEN, &mut |m| {
            made.push(m);
            Ok(())
        })
        .expect("make_dirs");
        std::fs::set_permissions(&up, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let gone = remove_made(&made, mark);
        assert_eq!(
            up.join("made").exists(),
            !removed,
            "mode {mode:o} above: removed {gone:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A state and a status root with their evidence IDs and something each,
/// below `d`.
fn purge_pair(d: &Path) -> (PathBuf, PathBuf) {
    let (state, status) = (d.join("state"), d.join("status"));
    for r in [&state, &status] {
        std::fs::create_dir_all(r.join("journal")).expect("mkdir");
        std::fs::write(r.join(EVIDENCE_ID), b"0123456789abcdef\n").expect("write");
        std::fs::write(r.join("journal").join("j"), b"j").expect("write");
    }
    std::fs::write(
        state.join(MADE_ABOVE),
        b"0123456789abcdef0123456789abcdef /purge-above\n",
    )
    .expect("write");
    std::fs::write(status.join("status.log"), b"log\n").expect("write");
    (state, status)
}

/// A purge of recorded roots (the configuration's or `observer.kept`'s)
/// one of which is not there, its filesystem perhaps not mounted, fails
/// and changes nothing, so that uninstall keeps the record (review
/// cr-2hz8t9); the default roots, of no record, may be missing. Both
/// roots are emptied before either goes: a removal that fails in the state
/// root leaves the status root there and marked, so that a later purge
/// finds both.
#[test]
fn a_purge_of_recorded_roots_needs_them_there_and_keeps_both_until_both_are_empty() {
    assert_ne!(
        nix::unistd::geteuid().as_raw(),
        0,
        "run as a user: a mode 0555 directory must stop the removal"
    );
    let d = scratch("purge-roots");
    let (state, status) = purge_pair(&d);
    let away = d.join("status.away");
    std::fs::rename(&status, &away).expect("move");
    let mut removed = Vec::new();
    let e = purge_roots(&pair(&state, &status, None), true, &mut removed)
        .expect_err("a recorded root not there");
    assert!(e.contains("is not there, though it is recorded"), "{e}");
    assert!(removed.is_empty(), "{removed:?}");
    assert!(
        state.join("journal").join("j").exists(),
        "the state root was changed"
    );
    // With no record, a root not there is not an error.
    purge_roots(&pair(&state, &status, None), false, &mut removed).expect("the default roots");
    assert!(!state.exists(), "the state root was not removed");
    assert_eq!(removed, vec![state.display().to_string()]);
    std::fs::rename(&away, &status).expect("move back");
    std::fs::remove_dir_all(&status).expect("rm");
    // A removal that fails in the state root.
    let (state, status) = purge_pair(&d);
    let held = state.join("journal").join("held");
    std::fs::create_dir(&held).expect("mkdir");
    std::fs::write(held.join("f"), b"f").expect("write");
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let mut removed = Vec::new();
    purge_roots(&pair(&state, &status, None), true, &mut removed)
        .expect_err("a file that cannot be removed");
    assert!(removed.is_empty(), "{removed:?}");
    for r in [&state, &status] {
        assert!(
            r.join(EVIDENCE_ID).exists(),
            "{} lost its evidence ID",
            r.display()
        );
    }
    assert!(
        state.join(MADE_ABOVE).exists(),
        "the state root lost its record"
    );
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    purge_roots(&pair(&state, &status, None), true, &mut removed).expect("purged again");
    assert!(!state.exists() && !status.exists(), "{removed:?}");
    // A root that cannot be removed once its evidence ID went (the
    // directory above it changeable by no one now): the ID is written back,
    // so that the purge run again finds the root the record names (review
    // th-ipbwf8), and it finishes once the cause is gone.
    let (state, status) = purge_pair(&d);
    let k = pair(&state, &status, None);
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let mut removed = Vec::new();
    let e = purge_roots(&k, true, &mut removed).expect_err("a root that cannot be removed");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(e.contains(&status.display().to_string()), "{e}");
    assert!(removed.is_empty(), "{removed:?}");
    assert_eq!(
        std::fs::read_to_string(status.join(EVIDENCE_ID)).ok(),
        Some(format!("{}\n", k.id)),
        "the status root's evidence ID was not written back"
    );
    assert!(
        state.join(EVIDENCE_ID).exists() && state.join(MADE_ABOVE).exists(),
        "the state root was changed past emptying"
    );
    purge_roots(&k, true, &mut removed).expect("purged again");
    assert!(!state.exists() && !status.exists(), "{removed:?}");
    // The status root an earlier purge removed, as the record says: not
    // there, and skipped.
    let (state, status) = purge_pair(&d);
    std::fs::remove_dir_all(&status).expect("rm");
    let mut removed = Vec::new();
    purge_roots(
        &pair(&state, &status, Some(Root::Status)),
        true,
        &mut removed,
    )
    .expect("the state root of a pair whose status root a purge removed");
    assert!(!state.exists(), "{removed:?}");
    assert_eq!(removed, vec![state.display().to_string()]);
    let _ = std::fs::remove_dir_all(&d);
}

/// A recorded pair of `state` and `status`, with its `purged` root.
fn pair(state: &Path, status: &Path, purged: Option<Root>) -> Kept {
    Kept {
        id: "0123456789abcdef0123456789abcdef".to_owned(),
        state: state.to_owned(),
        status: status.to_owned(),
        purged,
    }
}

/// The record of the roots an uninstall kept reads back as written, a
/// root a failed purge removed included, and any line that does not parse
/// makes the whole record an error (review cr-2hz8t9): uninstall refuses
/// it rather than fall back to the default roots.
#[test]
fn the_record_of_kept_roots_is_read_whole_or_refused() {
    let kept = vec![
        pair(Path::new("/srv/a/state"), Path::new("/srv/a/status"), None),
        pair(
            Path::new("/srv/b/state"),
            Path::new("/srv/b/status"),
            Some(Root::Status),
        ),
        pair(
            Path::new("/srv/c/state"),
            Path::new("/srv/c/status"),
            Some(Root::State),
        ),
    ];
    let text = kept_text(&kept);
    assert_eq!(parse_kept(&text), Ok(kept));
    assert_eq!(parse_kept(""), Ok(Vec::new()));
    let good = "0123456789abcdef0123456789abcdef /srv/a/state /srv/a/status\n";
    for bad in [
        "0123456789abcdef0123456789abcdef /srv/a/state\n",
        "0123456789abcdef /srv/a/state /srv/a/status\n",
        "0123456789abcdef0123456789abcdef srv/a/state /srv/a/status\n",
        "0123456789abcdef0123456789abcdef /srv/a/state /srv/a/status purged\n",
        "0123456789abcdef0123456789abcdef / /srv/a/status\n",
        "0123456789abcdef0123456789abcdef  /srv/a/state /srv/a/status\n",
    ] {
        let e = parse_kept(&format!("{good}{bad}")).expect_err(bad);
        assert!(e.starts_with("line 2 "), "{e}");
    }
    // Missing: no record. Not root's (this test's user): refused.
    let d = scratch("kept-record");
    assert_eq!(read_kept(&d.join("none")), Ok(Vec::new()));
    std::fs::write(d.join("kept"), good).expect("write");
    if nix::unistd::geteuid().as_raw() != 0 {
        let e = read_kept(&d.join("kept")).expect_err("not root's");
        assert!(e.contains("is not a regular file of UID 0"), "{e}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A directory that was listed and is replaced by a symbolic link to a
/// directory outside the tree before the walk opens it is not followed:
/// the link is removed, and what it names is kept (review: F1 of bn-mjx1;
/// Mythos's probe, adopted).
#[test]
fn a_listed_directory_replaced_by_a_link_is_not_followed() {
    let d = scratch("walk-swap");
    let top = d.join("top");
    let outside = d.join("outside");
    for x in ["x", "y"] {
        std::fs::create_dir_all(top.join(x)).expect("mkdir");
        std::fs::write(top.join(x).join("f"), "").expect("write");
    }
    std::fs::create_dir(&outside).expect("mkdir");
    std::fs::write(outside.join("keep"), "not the tree's").expect("write");
    std::fs::create_dir(outside.join("sub")).expect("mkdir");
    std::fs::write(outside.join("sub").join("keep"), "not the tree's").expect("write");
    let (mount, _) = mount_of(&top).expect("mount");
    let mut swapped = None;
    let r = walk_tree_with(&top, mount, Walk::Remove, &mut |depth| {
        if depth == 1 && swapped.is_none() {
            // The directory being left has lost its file; the other one is
            // still pending in the top's listing.
            let pending = if top.join("x").join("f").exists() {
                "x"
            } else {
                "y"
            };
            assert!(top.join(pending).join("f").exists(), "neither is pending");
            std::fs::remove_dir_all(top.join(pending)).expect("rm");
            std::os::unix::fs::symlink(&outside, top.join(pending)).expect("symlink");
            swapped = Some(pending);
        }
    });
    assert!(swapped.is_some(), "the hook ran");
    assert_eq!(
        std::fs::read_to_string(outside.join("keep"))
            .ok()
            .as_deref(),
        Some("not the tree's"),
        "the walk followed the link and removed a file outside the tree"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("sub").join("keep"))
            .ok()
            .as_deref(),
        Some("not the tree's"),
        "the walk followed the link and removed a file below a directory outside the tree"
    );
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(
        std::fs::read_dir(&top).expect("the top").count(),
        0,
        "the tree is gone"
    );
    std::fs::remove_dir_all(&d).expect("clean up");
}

/// An entry made in a directory after its last listing and before its
/// removal is found when the removal finds the directory not empty, and
/// removed with it (review: N-a of bn-mjx1; Mythos's probe, adopted).
#[test]
fn an_entry_made_after_the_last_listing_is_removed_too() {
    let d = scratch("walk-refill");
    let top = d.join("top");
    std::fs::create_dir_all(top.join("a/b")).expect("mkdir");
    std::fs::write(top.join("a/b/f"), "").expect("write");
    let (mount, _) = mount_of(&top).expect("mount");
    let mut made = 0;
    let r = walk_tree_with(&top, mount, Walk::Remove, &mut |depth| {
        // Leaving b for a: a new file and a new directory in b, after b's
        // last listing.
        if depth == 2 && made < 1 {
            std::fs::write(top.join("a/b/late"), "").expect("write");
            std::fs::create_dir_all(top.join("a/b/later/c")).expect("mkdir");
            made += 1;
        }
    });
    assert_eq!(made, 1, "the hook ran");
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(
        std::fs::read_dir(&top).expect("the top").count(),
        0,
        "the tree is gone"
    );
    std::fs::remove_dir_all(&d).expect("clean up");
}

/// [`ended`] for a change that succeeded, failed or refused: each exit
/// status, with what is said besides.
fn endings(
    removed: impl Fn() -> Result<Vec<String>, crate::qualification::pending::Unremoved>,
) -> [(i32, Option<String>); 3] {
    [Ok(()), Err(failed("own")), Err(refused("own"))].map(|done| {
        let own = done.is_err();
        let (done, said) = ended(done, removed());
        match done {
            Ok(()) => (0, said),
            Err(f) if own => {
                assert_eq!(f.message, "own", "its own message stands");
                (f.status, said)
            }
            Err(f) => (f.status, Some(f.message)),
        }
    })
}

/// bn-1nvn: qualify's state directory that stays is said the same way
/// whether it holds more than the lock or cannot be removed, and the
/// command's own result stands.
#[test]
fn a_state_directory_of_qualify_s_that_stays_is_said_with_why() {
    use crate::qualification::pending::{DIR, Unremoved};
    assert_eq!(
        endings(|| Ok(Vec::new())),
        [(0, None), (1, None), (2, None)]
    );
    let kept = |why: &str| Some(format!("kept {DIR}, qualify's state directory: {why}"));
    let holds = kept("it holds created, notes");
    assert_eq!(
        endings(|| Ok(vec!["created".to_owned(), "notes".to_owned()])),
        [(0, holds.clone()), (1, holds.clone()), (2, holds)]
    );
    let busy = kept("cannot remove it: busy");
    assert_eq!(
        endings(|| Err(Unremoved::Stays("cannot remove it: busy".to_owned()))),
        [(0, busy.clone()), (1, busy.clone()), (2, busy)]
    );
}

/// bn-1nvn, independent review finding 1: a lock lost while the command ran
/// is no tidying error. A success becomes exit 1, a failure or refusal
/// keeps its own exit, and each says what may have happened, never "kept".
#[test]
fn a_qualification_lock_lost_during_the_command_fails_it() {
    use crate::qualification::pending::Unremoved;
    let ends = endings(|| Err(Unremoved::Lost("the path is another's".to_owned())));
    assert_eq!(ends.each_ref().map(|(status, _)| *status), [1, 1, 2]);
    for (_, said) in ends {
        let said = said.expect("it is said");
        assert!(
            said.contains("the qualification lock went while this ran (the path is another's)")
                && said.contains("may have changed the host meanwhile")
                && !said.contains("kept"),
            "{said}"
        );
    }
}
