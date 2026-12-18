//! The response's procedure against a scripted walk (bn-1yt3). The guest
//! target `tests/guest_respond.rs` runs it against the sensor.

use super::*;
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt as _;

fn row(pidfs: u64, pid: u32) -> Row {
    Row {
        pid,
        tgid: pid,
        flags: 0,
        err: 0,
        run: 3,
        birth: pidfs * 10,
        pidfs,
        cgid: 77,
        ns_id: 4_026_532_201,
        level: 1,
        nr: pid - 99,
    }
}

#[test]
fn a_row_reads_back_as_written_and_a_foreign_one_does_not() {
    let mut r = row(41, 100);
    r.flags = flag::SIGNAL | flag::EXITING;
    r.err = -3;
    let b = r.encode();
    assert_eq!(Row::decode(&b), Some(r));
    assert!(Row::decode(&b[..ROW_LEN - 1]).is_none(), "a short row");
    let mut bad = b;
    bad[0] ^= 1;
    assert!(Row::decode(&bad).is_none(), "no magic");
}

#[test]
fn a_pid_namespace_is_never_the_initial_one_or_id_zero() {
    assert_eq!(PidNs::new(7, 1), Some(PidNs { id: 7, level: 1 }));
    assert_eq!(PidNs::new(0, 1), None);
    assert_eq!(PidNs::new(7, 0), None);
    assert_eq!(PidNs::new(7, 32), None);
    assert!(PidNs::new(7, 31).is_some());
}

#[test]
fn only_the_leader_and_pid_1_of_a_namespace_is_a_boundary() {
    let mut r = row(41, 100);
    r.nr = 1;
    assert_eq!(boundary_of(&[r]), PidNs::new(r.ns_id, 1));
    let mut not_one = r;
    not_one.nr = 2;
    assert_eq!(boundary_of(&[not_one]), None, "not PID 1");
    let mut thread = r;
    thread.pid = 101;
    assert_eq!(boundary_of(&[thread]), None, "a thread, not the leader");
    let mut top = r;
    top.level = 0;
    assert_eq!(boundary_of(&[top]), None, "the initial namespace");
    let mut deep = r;
    deep.flags = flag::DEEP;
    assert_eq!(boundary_of(&[deep]), None, "deeper than the walk reads");
    assert_eq!(boundary_of(&[]), None, "no task");
    assert_eq!(boundary_of(&[r, r]), None, "two tasks for one inode");
}

/// A walk over scripted tasks: a signal returns `err[pidfs]` (0 by
/// default) and a task signalled with 0 is gone from the next walk; each
/// walk with the signal first adds the tasks of `spawn`'s next entry.
#[derive(Default)]
struct Script {
    tasks: Vec<Row>,
    err: BTreeMap<u64, i64>,
    spawn: Vec<Vec<Row>>,
    walks: Vec<(Scope, bool)>,
    /// Signalled tasks stay, exiting, for this many walks.
    exiting_for: u32,
    dying: Vec<(Row, u32)>,
}

impl Walk for Script {
    fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
        self.walks.push((scope, kill));
        // Exiting tasks go after their walks.
        for d in &mut self.dying {
            d.1 = d.1.saturating_sub(1);
        }
        self.dying.retain(|d| d.1 > 0);
        let matches = |r: &Row| match scope {
            Scope::Run(s) => r.run == s,
            Scope::PidNs(n) => r.ns_id == n.id,
            Scope::Pidfs(i) => r.pidfs == i,
        };
        let mut out = Vec::new();
        let mut keep = Vec::new();
        for mut r in std::mem::take(&mut self.tasks) {
            if !matches(&r) {
                keep.push(r);
                continue;
            }
            if kill {
                r.flags |= flag::SIGNAL;
                r.err = self.err.get(&r.pidfs).copied().unwrap_or(0);
                out.push(r);
                if r.err == 0 {
                    if self.exiting_for > 0 {
                        let mut x = r;
                        x.flags = flag::EXITING;
                        x.err = 0;
                        self.dying.push((x, self.exiting_for + 1));
                    }
                    continue;
                }
                r.flags &= !flag::SIGNAL;
                r.err = 0;
            } else {
                out.push(r);
            }
            keep.push(r);
        }
        if !kill {
            out.extend(self.dying.iter().map(|d| d.0).filter(|r| matches(r)));
        }
        self.tasks = keep;
        if kill && !self.spawn.is_empty() {
            let born = self.spawn.remove(0);
            self.tasks.extend(born);
        }
        Ok(out)
    }
}

fn quick() -> Procedure {
    Procedure {
        kill_wait: Duration::from_millis(200),
        ..Procedure::SERVICE
    }
}

fn kill_by_origin(p: &Procedure, w: &mut Script) -> (Tasks, Vec<String>) {
    let mut lines = Vec::new();
    let t = signal_all(
        w,
        Scope::Run(3),
        TASK_ROW,
        "kill-by-origin",
        "",
        alive,
        p.count_errors,
        p.kill_wait,
        &mut |l| lines.push(l.to_owned()),
    );
    (t, lines)
}

#[test]
fn every_task_of_the_origin_is_signalled_once_and_the_step_confirmed() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101), row(3, 102)],
        exiting_for: 2,
        ..Script::default()
    };
    let mut other = row(9, 200);
    other.run = 4;
    w.tasks.push(other);
    let (t, lines) = kill_by_origin(&quick(), &mut w);
    assert_eq!(t.status, Status::Confirmed);
    assert_eq!((t.signalled, t.failed, t.left), (3, 0, 0));
    assert_eq!(
        lines.iter().filter(|l| l.starts_with(TASK_ROW)).count(),
        3,
        "one row per task"
    );
    assert!(
        lines
            .last()
            .expect("a line")
            .starts_with("kill-by-origin status=confirmed ")
    );
    assert_eq!(w.tasks, vec![other], "another run's task is not touched");
}

/// A step journals at most `MAX_ROWS` rows and counts the rest in one
/// line, so its records fit the journal's room for them; its counts are of
/// every task.
#[test]
fn a_step_journals_at_most_max_rows_rows_and_counts_the_rest() {
    let n = MAX_ROWS + 10;
    let mut w = Script {
        tasks: (1..=n)
            .map(|i| row(i, 100 + u32::try_from(i).expect("small")))
            .collect(),
        ..Script::default()
    };
    let (t, lines) = kill_by_origin(&quick(), &mut w);
    assert_eq!(t.status, Status::Confirmed);
    assert_eq!(t.signalled, n);
    let rows = lines.iter().filter(|l| l.starts_with(TASK_ROW)).count() as u64;
    assert_eq!(rows, MAX_ROWS);
    assert!(
        lines.contains(&"rows-omitted step=kill-by-origin rows=10".to_owned()),
        "{:?}",
        &lines[lines.len() - 2..]
    );
}

#[test]
fn tasks_forked_during_the_walk_are_found_and_signalled_by_another() {
    // Each walk with the signal finds the tasks there; each lets new ones
    // be born after it passed (a fork storm), three rounds of them.
    let mut w = Script {
        tasks: vec![row(1, 100)],
        spawn: vec![
            vec![row(2, 101), row(3, 102)],
            vec![row(4, 103)],
            vec![row(5, 104), row(6, 105)],
        ],
        ..Script::default()
    };
    let (t, _) = kill_by_origin(&quick(), &mut w);
    assert_eq!(t.status, Status::Confirmed, "{t:?}");
    assert_eq!(t.signalled, 6);
    assert_eq!(t.walks, 4, "one walk per generation and the one after");
    assert_eq!(w.tasks, []);
}

#[test]
fn a_signal_that_fails_is_counted_failed_never_killed() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    w.err.insert(2, -16);
    let (t, lines) = kill_by_origin(&quick(), &mut w);
    assert_eq!(t.status, Status::Failed, "{t:?}");
    assert_eq!((t.signalled, t.failed, t.left), (1, 1, 1));
    assert!(t.walks > 1, "the failed task is tried again");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(TASK_ROW) && l.contains("pidfs=2 ") && l.contains("err=-16")),
        "{lines:?}"
    );
}

#[test]
fn the_planted_count_of_errors_calls_a_failed_task_killed() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    w.err.insert(2, -16);
    let p = Procedure {
        count_errors: true,
        ..quick()
    };
    let (t, _) = kill_by_origin(&p, &mut w);
    assert_eq!((t.signalled, t.failed), (2, 0), "the plant's lie");
}

#[test]
fn a_task_signalled_ok_that_is_still_exiting_is_not_left() {
    let mut w = Script {
        tasks: vec![row(1, 100)],
        exiting_for: 3,
        ..Script::default()
    };
    let (t, _) = kill_by_origin(&quick(), &mut w);
    assert_eq!(t.status, Status::Confirmed);
    assert_eq!(t.walks, 1);
}

#[test]
fn a_task_exiting_already_whose_signal_is_refused_is_not_counted_failed() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    // Task 2 is exiting on its own: the helper refuses it, and it is gone
    // by the next walk.
    w.tasks[1].flags = flag::EXITING;
    w.err.insert(2, -i64::from(libc::EPERM));
    let mut lines = Vec::new();
    let t = {
        struct Gone<'a>(&'a mut Script);
        impl Walk for Gone<'_> {
            fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
                let rows = self.0.walk(scope, kill)?;
                self.0.tasks.retain(|r| r.pidfs != 2);
                Ok(rows)
            }
        }
        signal_all(
            &mut Gone(&mut w),
            Scope::Run(3),
            TASK_ROW,
            "kill-by-origin",
            "",
            alive,
            false,
            Duration::from_millis(100),
            &mut |l| lines.push(l.to_owned()),
        )
    };
    assert_eq!(t.status, Status::Confirmed, "{t:?}");
    assert_eq!((t.signalled, t.failed, t.exiting), (1, 0, 1));
    assert!(
        lines
            .last()
            .expect("a line")
            .contains(" signalled=1 failed=0 exiting=1 "),
        "{lines:?}"
    );
}

/// bn-wyk5: of two tasks whose signal the helper refused (`-EPERM`), the
/// one whose row the sensor flagged exiting (as it does when the flags it
/// reads again after the refusal show `PF_EXITING`) is counted exiting,
/// and the live one, not flagged, is counted failed: a real signal error is
/// never hidden as exiting. The live one is left, so the step is not
/// confirmed.
#[test]
fn a_refused_task_is_counted_exiting_only_when_its_row_says_so() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101), row(3, 102)],
        ..Script::default()
    };
    w.tasks[1].flags = flag::EXITING;
    w.err.insert(2, -i64::from(libc::EPERM));
    w.err.insert(3, -i64::from(libc::EPERM));
    let mut lines = Vec::new();
    let t = {
        struct Gone<'a>(&'a mut Script);
        impl Walk for Gone<'_> {
            fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
                let rows = self.0.walk(scope, kill)?;
                self.0.tasks.retain(|r| r.pidfs != 2);
                Ok(rows)
            }
        }
        signal_all(
            &mut Gone(&mut w),
            Scope::Run(3),
            TASK_ROW,
            "kill-by-origin",
            "",
            alive,
            false,
            Duration::from_millis(100),
            &mut |l| lines.push(l.to_owned()),
        )
    };
    assert_ne!(t.status, Status::Confirmed, "{t:?}");
    assert_eq!(
        (t.signalled, t.failed, t.exiting, t.gone, t.left),
        (1, 1, 1, 0, 1),
        "{t:?}"
    );
    assert!(
        lines
            .last()
            .expect("a line")
            .contains(" signalled=1 failed=1 exiting=1 gone=0 "),
        "{lines:?}"
    );
}

/// A walk whose tasks the scripted walk `0` gives, and after each walk
/// with the signal drops the tasks in `1`: released, as by `release_task`.
struct Released<'a>(&'a mut Script, &'a [u64]);

impl Walk for Released<'_> {
    fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
        let rows = self.0.walk(scope, kill)?;
        if kill {
            self.0.tasks.retain(|r| !self.1.contains(&r.pidfs));
        }
        Ok(rows)
    }
}

/// bn-1es7: a group's thread, killed by its group's signal at its
/// leader's row, is released before its own row's signal, which returns
/// `-ESRCH`. It is counted gone, apart from signalled, failed and exiting,
/// and the step is confirmed by the walk that finds nothing left.
#[test]
fn a_task_released_before_its_signal_is_counted_gone_never_failed() {
    let mut thread = row(2, 101);
    thread.tgid = 100;
    let mut w = Script {
        tasks: vec![row(1, 100), thread, row(3, 102)],
        ..Script::default()
    };
    w.err.insert(2, -i64::from(libc::ESRCH));
    let mut lines = Vec::new();
    let t = signal_all(
        &mut Released(&mut w, &[2]),
        Scope::Run(3),
        TASK_ROW,
        "kill-by-origin",
        "",
        alive,
        false,
        Duration::from_millis(100),
        &mut |l| lines.push(l.to_owned()),
    );
    assert_eq!(t.status, Status::Confirmed, "{t:?}");
    assert_eq!(
        (t.signalled, t.failed, t.exiting, t.gone, t.left),
        (2, 0, 0, 1, 0),
        "{t:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(TASK_ROW) && l.contains("pidfs=2 ") && l.contains("err=-3 ")),
        "{lines:?}"
    );
    assert!(
        lines
            .last()
            .expect("a line")
            .contains(" signalled=2 failed=0 exiting=0 gone=1 "),
        "{lines:?}"
    );
}

/// bn-1es7: `-ESRCH` never confirms a step by itself, nor hides a task
/// left. A task whose signal returned it but that the walks still find
/// there, not exiting, is counted failed, and so is a task whose signal
/// returned another error; a task released with `-ESRCH` beside them is
/// counted gone, and the step, with tasks left, is not confirmed.
#[test]
fn a_task_with_esrch_that_a_walk_still_finds_is_counted_failed() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101), row(3, 102), row(4, 103)],
        ..Script::default()
    };
    w.err.insert(2, -i64::from(libc::ESRCH));
    w.err.insert(3, -i64::from(libc::EBUSY));
    w.err.insert(4, -i64::from(libc::ESRCH));
    let mut lines = Vec::new();
    let t = signal_all(
        &mut Released(&mut w, &[4]),
        Scope::Run(3),
        TASK_ROW,
        "kill-by-origin",
        "",
        alive,
        false,
        Duration::from_millis(100),
        &mut |l| lines.push(l.to_owned()),
    );
    assert_eq!(t.status, Status::Failed, "{t:?}");
    assert_eq!(
        (t.signalled, t.failed, t.exiting, t.gone, t.left),
        (1, 2, 0, 1, 2),
        "{t:?}"
    );
    assert!(
        lines
            .last()
            .expect("a line")
            .contains(" signalled=1 failed=2 exiting=0 gone=1 "),
        "{lines:?}"
    );
}

/// bn-1es7: a released task's `-ESRCH` in the boundary's step (the same
/// helper, by PID namespace) is counted gone too.
#[test]
fn a_task_released_in_the_boundary_step_is_counted_gone() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    w.err.insert(2, -i64::from(libc::ESRCH));
    let ns = PidNs::new(4_026_532_201, 1).expect("a namespace");
    let mut lines = Vec::new();
    let t = signal_all(
        &mut Released(&mut w, &[2]),
        Scope::PidNs(ns),
        BOUNDARY_ROW,
        "pidns-kill",
        "",
        alive,
        false,
        Duration::from_millis(100),
        &mut |l| lines.push(l.to_owned()),
    );
    assert!(
        lines.last().expect("a line").contains(" gone=1 "),
        "{lines:?}"
    );
    assert_eq!(t.status, Status::Confirmed, "{t:?}");
    assert_eq!((t.signalled, t.failed, t.gone), (1, 0, 1), "{t:?}");
}

#[test]
fn a_walk_that_fails_fails_the_step() {
    struct Broken;
    impl Walk for Broken {
        fn walk(&mut self, _: Scope, _: bool) -> io::Result<Vec<Row>> {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        }
    }
    let mut lines = Vec::new();
    let t = signal_all(
        &mut Broken,
        Scope::Run(3),
        TASK_ROW,
        "kill-by-origin",
        "",
        alive,
        false,
        Duration::from_millis(50),
        &mut |l| lines.push(l.to_owned()),
    );
    assert_eq!(t.status, Status::Failed);
    assert_eq!(t.errno, libc::EPERM);
    assert_eq!(lines.len(), 1, "no row, one step: {lines:?}");
    assert!(
        lines[0].starts_with("kill-by-origin status=failed "),
        "{lines:?}"
    );
}

const BOOT: BootId = BootId(0x0123_4567_89ab_cdef_0011_2233_4455_66ff);

fn recorded(ns: PidNs) -> Option<Boundary> {
    Some(Boundary { ns, boot: BOOT })
}

#[test]
fn a_boundary_is_emptied_of_every_task_in_it_and_none_without_one() {
    let ns = PidNs::new(4_026_532_201, 1).expect("a namespace");
    let mut outside = row(9, 200);
    outside.ns_id = 1;
    outside.run = 0;
    let mut lost = row(1, 100);
    lost.run = 0; // no origin: the lineage is lost
    let mut w = Script {
        tasks: vec![lost, row(2, 101), outside],
        ..Script::default()
    };
    let mut lines = Vec::new();
    let t = boundary(
        &Procedure::SERVICE,
        &mut w,
        recorded(ns),
        Some(BOOT),
        &mut |l| {
            lines.push(l.to_owned());
        },
    )
    .expect("a step");
    assert_eq!(t.status, Status::Confirmed);
    assert_eq!(t.signalled, 2);
    assert_eq!(w.tasks, vec![outside]);
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with(BOUNDARY_ROW) || l.starts_with("pidns-kill "))
    );
    assert!(
        lines
            .last()
            .expect("a line")
            .contains("pidns=4026532201/1 ")
    );

    let mut lines = Vec::new();
    assert!(
        boundary(&Procedure::SERVICE, &mut w, None, Some(BOOT), &mut |l| {
            lines.push(l.to_owned());
        })
        .is_none()
    );
    assert_eq!(
        lines,
        ["pidns-kill status=unknown reason=no-boundary-recorded"]
    );
    let plant = Procedure {
        boundary: false,
        ..Procedure::SERVICE
    };
    let mut lines = Vec::new();
    assert!(
        boundary(&plant, &mut w, recorded(ns), Some(BOOT), &mut |l| lines
            .push(l.to_owned()))
        .is_none()
    );
    assert_eq!(lines, ["pidns-kill status=unknown reason=not-done"]);
}

/// A boundary recorded in another boot names nothing of this one: its ID
/// may be any namespace's now. Nothing is signalled, and the step says why.
#[test]
fn a_boundary_of_another_boot_or_an_unknown_boot_is_not_acted_on() {
    let ns = PidNs::new(4_026_532_201, 1).expect("a namespace");
    let now = BootId(BOOT.0 ^ 1);
    let live = || Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    let mut w = live();
    let mut lines = Vec::new();
    assert!(
        boundary(
            &Procedure::SERVICE,
            &mut w,
            recorded(ns),
            Some(now),
            &mut |l| {
                lines.push(l.to_owned());
            }
        )
        .is_none()
    );
    assert_eq!(w.tasks, live().tasks, "a task of this boot was signalled");
    assert_eq!(
        lines,
        [format!(
            "pidns-kill status=unknown reason=other-boot recorded_boot={} boot={}",
            BOOT.hex(),
            now.hex()
        )]
    );
    let mut lines = Vec::new();
    assert!(
        boundary(&Procedure::SERVICE, &mut w, recorded(ns), None, &mut |l| {
            lines.push(l.to_owned());
        })
        .is_none()
    );
    assert_eq!(lines, ["pidns-kill status=unknown reason=boot-unknown"]);
    assert_eq!(w.tasks, live().tasks);
    // The plant that does not check the boot signals this boot's tasks.
    let plant = Procedure {
        check_boot: false,
        ..Procedure::SERVICE
    };
    let t = boundary(&plant, &mut w, recorded(ns), Some(now), &mut |_| {}).expect("a step");
    assert_eq!(t.signalled, 2);
    assert_eq!(w.tasks, []);
}

#[test]
fn a_boot_id_reads_as_the_kernel_writes_it_and_back_as_recorded() {
    let b = BootId::parse("01234567-89ab-cdef-0011-2233445566ff").expect("a boot ID");
    assert_eq!(b, BOOT);
    assert_eq!(b.hex(), "0123456789abcdef00112233445566ff");
    assert_eq!(BootId::from_hex(&b.hex()), Some(b));
    for bad in [
        "",
        "0123456789abcdef00112233445566ff",
        "01234567-89ab-cdef-0011-2233445566f",
        "01234567-89ab-cdef-0011-2233445566FF",
        "01234567-89ab-cdef-00112-233445566ff",
        "00000000-0000-0000-0000-000000000000",
        "01234567-89ab-cdef-0011-2233445566fg",
        "+1234567-89ab-cdef-0011-2233445566ff",
    ] {
        assert_eq!(BootId::parse(bad), None, "{bad:?}");
    }
    // This host's, if it has one, reads.
    if std::path::Path::new(BootId::PATH).exists() {
        BootId::current().unwrap_or_else(|e| panic!("{e}"));
    }
}

#[test]
fn the_summary_names_every_step() {
    let w = Write {
        status: Status::Confirmed,
        actuator: Actuator::Launcher,
        errno: libc::EPERM,
        ms: 1.0,
    };
    let o = Outcome {
        revoke: Status::NotApplicable,
        freeze: w,
        kill: Tasks {
            status: Status::Failed,
            signalled: 1,
            failed: 1,
            exiting: 0,
            gone: 0,
            walks: 2,
            left: 1,
            errno: 0,
            ms: 1.0,
        },
        cgroup_kill: Write {
            status: Status::Requested,
            actuator: Actuator::Service,
            errno: 0,
            ms: 1.0,
        },
    };
    assert_eq!(
        o.summary(),
        "summary revoke=not-applicable freeze=confirmed freeze_actuator=launcher kill_by_origin=failed cgroup_kill=requested cgroup_kill_actuator=service"
    );
}

/// A cgroup directory stand-in: `cgroup.events` holding `events`, or none
/// (the cgroup removed), and a file for the write.
struct FakeCgroup {
    dir: std::path::PathBuf,
}

impl FakeCgroup {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pp-respond-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        Self { dir }
    }

    fn events(&self, text: &str) {
        std::fs::write(self.dir.join("cgroup.events"), text).unwrap_or_else(|e| panic!("{e}"));
    }

    fn remove(&self) {
        let _ = std::fs::remove_file(self.dir.join("cgroup.events"));
    }

    fn kill(&self, writable: bool) -> (Write, String) {
        self.kill_reading(writable, &event)
    }

    /// As [`Self::kill`], reading `cgroup.events` by `events`.
    fn kill_reading(&self, writable: bool, events: &Events) -> (Write, String) {
        let path = self.dir.join("cgroup.kill");
        std::fs::write(&path, "").unwrap_or_else(|e| panic!("{e}"));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(writable)
            .open(&path)
            .unwrap_or_else(|e| panic!("{e}"));
        let dir = std::fs::File::open(&self.dir).unwrap_or_else(|e| panic!("{e}"));
        let mut lines = Vec::new();
        let w = cgroup_write(
            "cgroup-kill",
            events,
            file.as_fd(),
            dir.as_fd(),
            Ask::Kill,
            &mut None,
            "populated",
            0,
            Duration::from_millis(5),
            Status::Requested,
            &mut |l: &str| lines.push(l.to_owned()),
        );
        (w, lines.concat())
    }
}

impl Drop for FakeCgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_cgroup_write_is_confirmed_by_its_events_or_by_the_cgroup_being_removed() {
    let cg = FakeCgroup::new("events");
    cg.events("populated 0\nfrozen 0\n");
    let (w, line) = cg.kill(true);
    assert_eq!(w.status, Status::Confirmed, "{line}");
    assert!(line.contains(" events_errno=0 removed=0 "), "{line}");
    // The step names the cgroup it is of.
    let id = std::fs::metadata(&cg.dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .ino();
    assert!(line.contains(&format!(" cgroup={id} ")), "{line}");
    // Still populated at the deadline: only requested.
    cg.events("populated 1\nfrozen 0\n");
    let (w, line) = cg.kill(true);
    assert_eq!(w.status, Status::Requested, "{line}");
    // Removed: nothing live can be in it.
    cg.remove();
    let (w, line) = cg.kill(true);
    assert_eq!(w.status, Status::Confirmed, "{line}");
    assert!(line.contains(" events_errno=2 removed=1 "), "{line}");
    // A write refused with no launcher fails, unless the cgroup is gone.
    let (w, line) = cg.kill(false);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Confirmed, Actuator::None),
        "{line}"
    );
    cg.events("populated 1\n");
    let (w, line) = cg.kill(false);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Failed, Actuator::None),
        "{line}"
    );
    assert!(line.contains(" removed=0 "), "{line}");
}

/// A cgroup whose `cgroup.events` cannot be opened because the kernel is
/// removing its node (`ENODEV`) is found removed on both arms (review R3
/// of the recheck of bn-3aka): after a write that went through, the poll
/// confirms it; after a write refused with no launcher, the one read does.
/// Each line says `removed=1` with the errno. Another errno (`EIO`) is no
/// sign of removal: the write is only requested, or failed, `removed=0`.
#[test]
fn a_cgroup_being_removed_confirms_a_write_on_both_arms_and_another_errno_does_not() {
    let cg = FakeCgroup::new("events-errno");
    cg.events("populated 1\nfrozen 0\n");
    let fails = |errno: i32| {
        move |_: BorrowedFd<'_>, _: &str| -> io::Result<Option<u64>> {
            Err(io::Error::from_raw_os_error(errno))
        }
    };
    let enodev = fails(libc::ENODEV);
    let eio = fails(libc::EIO);

    let (w, line) = cg.kill_reading(true, &enodev);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Confirmed, Actuator::Service),
        "{line}"
    );
    assert!(line.contains(" events_errno=19 removed=1 "), "{line}");
    let (w, line) = cg.kill_reading(false, &enodev);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Confirmed, Actuator::None),
        "{line}"
    );
    assert!(line.contains(" events_errno=19 removed=1 "), "{line}");

    let (w, line) = cg.kill_reading(true, &eio);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Requested, Actuator::Service),
        "{line}"
    );
    assert!(line.contains(" events_errno=5 removed=0 "), "{line}");
    let (w, line) = cg.kill_reading(false, &eio);
    assert_eq!(
        (w.status, w.actuator),
        (Status::Failed, Actuator::None),
        "{line}"
    );
    assert!(line.contains(" removed=0 "), "{line}");
}

/// A response by boundary settles a run only when its namespace was
/// confirmed emptied, or no later start could do more (review th-2prr8u
/// of bn-1yt3): no boundary recorded, or one of another boot. A boot not
/// known, a failed or unknown walk, or no step, leave it to be tried
/// again; the last step counts.
#[test]
fn only_a_confirmed_or_final_boundary_response_settles_a_run() {
    let settles = |lines: &[&str]| settled(lines.iter().copied());
    for done in [
        &[
            "pidns-task pid=4 ret=0",
            "pidns-kill status=confirmed pidns=9/1 signalled=1",
        ][..],
        &["pidns-kill status=unknown reason=no-boundary-recorded"],
        &["pidns-kill status=unknown reason=other-boot recorded_boot=01 boot=02"],
        &[
            "pidns-kill status=failed signalled=0",
            "pidns-kill status=confirmed signalled=0",
        ],
    ] {
        assert!(settles(done), "{done:?}");
    }
    for open in [
        &["pidns-kill status=unknown reason=boot-unknown"][..],
        &[
            "pidns-task pid=4 ret=-3",
            "pidns-kill status=failed pidns=9/1 failed=1",
        ],
        &["pidns-kill status=unknown pidns=9/1 left=2"],
        &["pidns-kill status=unknown reason=not-done"],
        &[
            "pidns-kill status=confirmed",
            "pidns-kill status=unknown reason=boot-unknown",
        ],
        &["pidns-task pid=4 ret=0"],
        &[],
    ] {
        assert!(!settles(open), "{open:?}");
    }
}

/// A stop's response to a run admitted without its cgroup's descriptors
/// (bn-3aka): kill by origin ends every task of the origin, and the freeze
/// and `cgroup.kill`, which have no object, are journaled not applicable,
/// never claimed.
#[test]
fn a_stop_without_a_cgroup_kills_by_origin_and_the_cgroups_steps_do_not_apply() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        ..Script::default()
    };
    let mut other = row(9, 200);
    other.run = 4;
    w.tasks.push(other);
    let mut lines = Vec::new();
    let o = stop(&quick(), &mut w, 3, None, None, None, &mut |l| {
        lines.push(l.to_owned());
    })
    .expect("the service responds at a stop");
    assert_eq!(o.kill.status, Status::Confirmed, "{lines:?}");
    assert_eq!((o.kill.signalled, o.kill.failed, o.kill.left), (2, 0, 0));
    assert_eq!(o.freeze.status, Status::NotApplicable);
    assert_eq!(o.cgroup_kill.status, Status::NotApplicable);
    assert_eq!(w.tasks, vec![other], "another run's task is not touched");
    for want in [
        "freeze status=not-applicable reason=no-cgroup",
        "cgroup-kill status=not-applicable reason=no-cgroup",
    ] {
        assert!(lines.iter().any(|l| l == want), "no {want:?}: {lines:?}");
    }
    assert!(
        o.summary()
            .contains(" freeze=not-applicable freeze_actuator=none kill_by_origin=confirmed cgroup_kill=not-applicable "),
        "{}",
        o.summary()
    );
}

/// The planted stop (`OnStop::Nothing`) responds to nothing: no walk, no
/// signal, and the step line says the response was not done; the guest
/// tests' `nostop` service is this procedure.
#[test]
fn the_planted_stop_responds_to_nothing_and_says_so() {
    let mut w = Script {
        tasks: vec![row(1, 100)],
        ..Script::default()
    };
    let p = Procedure {
        on_stop: OnStop::Nothing,
        ..quick()
    };
    let mut lines = Vec::new();
    let o = stop(&p, &mut w, 3, None, None, None, &mut |l| {
        lines.push(l.to_owned());
    });
    assert!(o.is_none());
    assert_eq!(lines, vec![STOP_NOT_DONE.to_owned()]);
    assert_eq!(w.walks, Vec::new(), "no walk");
    assert_eq!(w.tasks, vec![row(1, 100)]);
}

/// A response's waits cut to a share take no longer than it by their
/// bounds (bn-3aka, review th-1cw7bf), down to none for a share of zero;
/// a share the whole procedure fits leaves it as it is; and only the waits
/// change, never what the procedure does.
#[test]
fn a_procedure_within_a_share_takes_no_longer_than_it() {
    let lw = Duration::from_millis(500);
    let full = Procedure::SERVICE.longest(lw);
    for ms in [0_u64, 1, 7, 100, 999, 5249] {
        let share = Duration::from_millis(ms);
        let (p, l) = Procedure::SERVICE.within(share, lw);
        assert!(
            p.longest(l) <= share + Duration::from_micros(1),
            "{share:?}: {:?}",
            p.longest(l)
        );
        assert_eq!(
            Procedure {
                freeze_wait: Procedure::SERVICE.freeze_wait,
                kill_wait: Procedure::SERVICE.kill_wait,
                ..p
            },
            Procedure::SERVICE,
            "only the waits change"
        );
    }
    let (p, l) = Procedure::SERVICE.within(Duration::ZERO, lw);
    assert_eq!(
        (p.freeze_wait, p.kill_wait, l),
        (Duration::ZERO, Duration::ZERO, Duration::ZERO)
    );
    for share in [full, full * 2, Duration::from_secs(30)] {
        assert_eq!(
            Procedure::SERVICE.within(share, lw),
            (Procedure::SERVICE, lw)
        );
    }
}

/// With every wait cut to nothing, a stop's response still signals every
/// task of the origin that its first walk finds (review th-1cw7bf): a
/// share of zero cuts the confirmation, never the kill.
#[test]
fn a_stop_with_no_share_left_still_signals_every_task_of_the_origin() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101), row(3, 102)],
        ..Script::default()
    };
    let (p, _) = quick().within(Duration::ZERO, Duration::from_millis(500));
    let mut lines = Vec::new();
    let o = stop(&p, &mut w, 3, None, None, None, &mut |l| {
        lines.push(l.to_owned());
    })
    .expect("the service responds at a stop");
    assert_eq!(o.kill.signalled, 3, "{lines:?}");
    assert!(
        w.tasks.is_empty(),
        "a task was not signalled: {:?}",
        w.tasks
    );
}

/// While the stop waits for the runs it ended to close, kill by origin
/// again ends a task the stop's response left (review th-24hlay): here
/// one whose signal failed then, and which a later signal ends; and a run
/// whose origin has no live task gets no step and no walk that signals.
#[test]
fn kill_again_ends_a_task_the_stops_response_left_and_skips_an_empty_origin() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        err: BTreeMap::from([(2, -i64::from(libc::EPERM))]),
        ..Script::default()
    };
    let mut lines = Vec::new();
    let o = stop(&quick(), &mut w, 3, None, None, None, &mut |l| {
        lines.push(l.to_owned());
    })
    .expect("the service responds at a stop");
    assert_eq!((o.kill.failed, o.kill.left), (1, 1), "{lines:?}");
    assert_eq!(w.tasks.len(), 1, "the task whose signal failed is left");
    w.err.clear();
    let mut again = Vec::new();
    let k = kill_again(&quick(), &mut w, 3, &mut |l| again.push(l.to_owned()))
        .expect("a live task: the step runs");
    assert_eq!(k.tasks.status, Status::Confirmed, "{again:?}");
    assert_eq!(k.tasks.signalled, 1);
    assert!(w.tasks.is_empty(), "the task is left: {:?}", w.tasks);
    assert!(
        again
            .last()
            .is_some_and(|l| l.starts_with("kill-again status=confirmed ")),
        "{again:?}"
    );
    let walks = w.walks.len();
    let mut none = Vec::new();
    assert!(kill_again(&quick(), &mut w, 3, &mut |l| none.push(l.to_owned())).is_none());
    assert!(none.is_empty(), "{none:?}");
    assert_eq!(w.walks.len(), walks + 1, "one walk, to look");
    assert!(!w.walks[walks].1, "the walk that looked signalled");
}

/// A retry whose signal fails again says what is left of the origin: the
/// live task's row, so the stop goes on (bn-3aka, the lead's decision of
/// 2026-12-15); a retry it ends leaves nothing.
#[test]
fn kill_again_reports_the_task_its_signal_did_not_end() {
    let mut w = Script {
        tasks: vec![row(1, 100), row(2, 101)],
        err: BTreeMap::from([(2, -i64::from(libc::EPERM))]),
        ..Script::default()
    };
    let mut lines = Vec::new();
    let k = kill_again(&quick(), &mut w, 3, &mut |l| lines.push(l.to_owned()))
        .expect("live tasks: the step runs");
    assert!(k.survived(), "{k:?}");
    assert_eq!(k.tasks.status, Status::Failed, "{lines:?}");
    let pids: Vec<u32> = k
        .live
        .clone()
        .expect("the walk worked")
        .iter()
        .map(|r| r.pid)
        .collect();
    assert_eq!(pids, [101], "{k:?}");
    w.err.clear();
    let k = kill_again(&quick(), &mut w, 3, &mut |l| lines.push(l.to_owned()))
        .expect("a live task: the step runs");
    assert!(!k.survived(), "{k:?}");
    assert_eq!(k.live, Ok(Vec::new()));
}

/// A walk that cannot be made.
struct Broken;

impl Walk for Broken {
    fn walk(&mut self, _: Scope, _: bool) -> io::Result<Vec<Row>> {
        Err(io::Error::from_raw_os_error(libc::EIO))
    }
}

/// A walk that fails says nothing of the origin: the retry runs, fails,
/// and the origin counts as not empty (a failed walk is not an empty one).
#[test]
fn kill_again_counts_a_failed_walk_as_a_live_origin() {
    let mut lines = Vec::new();
    let k = kill_again(&quick(), &mut Broken, 3, &mut |l| lines.push(l.to_owned()))
        .expect("a failed walk: the step runs");
    assert_eq!(k.tasks.status, Status::Failed, "{lines:?}");
    assert_eq!(k.live, Err(libc::EIO));
    assert!(k.survived());
}

/// The test-forced failure: until its time a walk that would signal does
/// not, each row a refused signal (`-EBUSY`, forced), and the task stays;
/// after it, the signal is sent. A walk without signals is never changed.
#[test]
fn a_forced_signal_failure_sends_nothing_until_its_time() {
    let mut w = Script {
        tasks: vec![row(1, 100)],
        ..Script::default()
    };
    let mut f = Forced {
        inner: &mut w,
        signals_until: Instant::now() + Duration::from_secs(3600),
        walks_until: Instant::now(),
    };
    let rows = f.walk(Scope::Run(3), true).expect("walk");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].flags & (flag::SIGNAL | flag::FORCED),
        flag::SIGNAL | flag::FORCED
    );
    assert_eq!(rows[0].err, -i64::from(libc::EBUSY));
    let looked = f.walk(Scope::Run(3), false).expect("walk");
    assert_eq!(looked[0].flags, 0, "{looked:?}");
    f.signals_until = Instant::now();
    let rows = f.walk(Scope::Run(3), true).expect("walk");
    assert_eq!((rows[0].flags & flag::FORCED, rows[0].err), (0, 0));
    assert!(w.tasks.is_empty(), "the signal ended the task");
    assert_eq!(
        w.walks,
        [
            (Scope::Run(3), false),
            (Scope::Run(3), false),
            (Scope::Run(3), true)
        ]
    );
}

/// The test-forced walk failure (review S4 of bn-3aka): until its time
/// every walk fails with `EIO`, with or without signals, and the walk
/// under it is not asked; after it, walks work, and the signals' own
/// window applies. Both windows count from the first response.
#[test]
fn a_forced_walk_failure_fails_every_walk_until_its_time() {
    let mut w = Script {
        tasks: vec![row(1, 100)],
        ..Script::default()
    };
    let forcing = Forcing {
        fail_walks: Duration::from_secs(3600),
        ..Forcing::NONE
    };
    let mut f = Forced::new(&mut w, &forcing, Instant::now());
    for kill in [false, true] {
        let e = f
            .walk(Scope::Run(3), kill)
            .expect_err("a forced walk failure");
        assert_eq!(e.raw_os_error(), Some(libc::EIO));
    }
    let k = kill_again(&quick(), &mut f, 3, &mut |_| {}).expect("a failed walk: the step runs");
    assert_eq!(k.live, Err(libc::EIO));
    assert!(k.survived());
    f.walks_until = Instant::now();
    let rows = f.walk(Scope::Run(3), true).expect("walk");
    assert_eq!((rows[0].flags & flag::FORCED, rows[0].err), (0, 0));
    assert!(w.tasks.is_empty(), "the signal ended the task");
    assert_eq!(
        w.walks,
        [(Scope::Run(3), true)],
        "no walk reached the sensor before"
    );
    assert!(!forcing.walks_as_they_are() && Forcing::NONE.walks_as_they_are());
}

/// A cgroup step that finds the cgroup removed is confirmed: `cgroup.events`
/// gone (`ENOENT`) or its node being removed (`ENODEV`, which kernfs gives
/// an open that finds the node deactivated: the guest's stop cases met it
/// when the launcher removed the cgroup during the step). Another errno
/// says nothing of the cgroup.
#[test]
fn a_cgroup_found_removed_is_confirmed_by_enoent_or_enodev_only() {
    assert!(cgroup_removed(libc::ENOENT));
    assert!(cgroup_removed(libc::ENODEV));
    for e in [
        0,
        libc::EACCES,
        libc::EIO,
        libc::EBADF,
        libc::EBUSY,
        libc::ENOTDIR,
    ] {
        assert!(!cgroup_removed(e), "errno {e}");
    }
}

/// bn-1rap: a try that did not settle its run is any step of a response
/// made whose namespace was not confirmed emptied, as [`boundary`] writes
/// them: a task left after `SIGKILL`, a signal or a walk that failed, this
/// boot not known; not a step that settles the run, nor one that was no
/// try (review N2 of bn-9e1y's recheck: only `status=failed` had counted).
#[test]
fn a_try_that_did_not_settle_is_every_unsettled_step_of_a_response_made() {
    use scripted::{Task, lines, recorded, step};
    let last = |l: Vec<String>| l.last().expect("a step").clone();
    let r = recorded();
    let mut other = r;
    other.boot = BootId(0x9999);
    for (s, want) in [
        (step(Task::Stays), true),
        (step(Task::Refused), true),
        (step(Task::WalkFails), true),
        (last(lines(Task::Stays, Some(r), None)), true),
        (step(Task::Ends), false),
        (last(lines(Task::Stays, Some(other), Some(r.boot))), false),
        (last(lines(Task::Stays, None, Some(r.boot))), false),
        (DEFERRED.to_owned(), false),
        (REGISTRATION_UNREAD.to_owned(), false),
    ] {
        assert_eq!(unsettled_try(Some(&s)), want, "{s}");
    }
    assert!(!unsettled_try(None));
    assert!(step(Task::Stays).starts_with("pidns-kill status=unknown "));
}

/// bn-1rap (review N7 of bn-9e1y's recheck): a response by boundary acts
/// only in the boot its boundary was recorded in, so only then may
/// recovery defer it.
#[test]
fn a_response_acts_only_in_its_boundarys_boot() {
    let r = scripted::recorded();
    assert!(acts(&r, Some(r.boot)));
    assert!(!acts(&r, Some(BootId(0x9999))));
    assert!(!acts(&r, None));
}
