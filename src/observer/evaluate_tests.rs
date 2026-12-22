//! The evaluator's tests. Journals and status logs are written by the real
//! journal writer ([`Journals`]); damaged cases take what it wrote and
//! change it, so what the writer produces and what the evaluator expects
//! cannot drift apart.

use super::*;
use crate::approval::Approval;
use crate::observer::journal::tests::{TestDir, config, start, status_lines, tmpdir};
use crate::observer::journal::{
    Config, Gap, GapReason, Journals, MAX_CLOSE_DETAIL, TAIL_ROOM, encode, scan,
};
use crate::observer::judge::{
    Authorized, CgroupGrant, Files, Identity, NativeRequest, Network, Place, Rule, native_places,
};

const EPOCH: u64 = 0x5eed_0000_0000_e001;
const SLOT: u64 = 3;
const SEQ0: u64 = 100;
const RM0: u64 = 5;
const DEC0: u64 = 2;
const EVENTS: u64 = 6;

// Kernel identities of the run, as in the judge's tests.
const ROOT_FS: u64 = 1;
const WORK_FS: u64 = 8;
const HOME_FS: u64 = 5;
const TMP_FS: u64 = 6;
const HOST_FS: u64 = 100;
const USR_MOUNT: u64 = 10;
const NETNS: u64 = 4_026_531_840;
/// The run's own cgroup, every record's `cgid` unless it says otherwise.
const RUN_CG: u64 = 7000;

/// A comm no report may show as they are: an escape sequence,
/// a newline that would start a forged line, a quote and a backslash.
const HOSTILE_COMM: [u8; 16] = *b"\x1b[31mev\nil\"\\\x00\x00\x00\x00";

fn resolve(place: &Place) -> Result<Vec<Identity>, String> {
    Ok(match place.path.to_str().unwrap_or_default() {
        "/usr" => vec![Identity::Mount(USR_MOUNT)],
        "/etc" => vec![Identity::Superblock(ROOT_FS)],
        "/home/user" => vec![Identity::Superblock(HOME_FS)],
        "/tmp" => vec![Identity::Superblock(TMP_FS)],
        "/work" => vec![Identity::Superblock(WORK_FS)],
        _ => vec![],
    })
}

/// The run's `P_authorized`: native with a workspace, no network, its own
/// cgroup ([`RUN_CG`]) and no `cgroup.procs`. The collector's tests judge
/// its journals with it too.
pub(in crate::observer) fn judge() -> Judge {
    let places = native_places(&NativeRequest {
        home: Path::new("/home/user"),
        grants: &[],
        workspace: Some(Path::new("/work")),
        exposed: &[],
    });
    let policy = Authorized {
        files: Files::bind(&places, resolve).expect("the places bind"),
        network: Network::new(Approval::new(Vec::new(), None), NETNS, None).expect("no end"),
        cgroups: vec![CgroupGrant {
            id: RUN_CG,
            procs: None,
        }],
        spend: crate::observer::judge::Spend::default(),
    };
    Judge::new(policy, 0)
}

/// The collector's payloads, encoded as collect.rs (bn-iei2) documents
/// them. NOTE: once bn-iei2 is on main, these fixtures should use its
/// encoders (`collect::Open`, `collect::Snapshot`, `SensorRecord::encode`,
/// the close detail), so that writer and reader share one definition.
trait Payload {
    fn bytes(&self) -> Vec<u8>;
}

fn put_counters(p: &mut Vec<u8>, c: &Counters) {
    for v in [
        c.seq,
        c.live,
        c.loss_reserve,
        c.loss_insert,
        c.stage2_missed,
        c.refuse_storage,
    ] {
        p.extend_from_slice(&v.to_le_bytes());
    }
}

impl Payload for OpenRecord {
    fn bytes(&self) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&self.epoch.to_le_bytes());
        p.extend_from_slice(&self.slot.to_le_bytes());
        p.extend_from_slice(&self.role.to_le_bytes());
        p.extend_from_slice(&u32::from(self.admit).to_le_bytes());
        p.extend_from_slice(&self.misses.to_le_bytes());
        put_counters(&mut p, &self.counters);
        p
    }
}

impl Payload for Snapshot {
    fn bytes(&self) -> Vec<u8> {
        let mut p = Vec::new();
        for v in [
            self.epoch,
            self.misses,
            self.decoder_errors,
            self.queue_drops,
        ] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        put_counters(&mut p, &self.counters);
        p
    }
}

impl Payload for CloseDetail {
    fn bytes(&self) -> Vec<u8> {
        let mut p = b"basis=".to_vec();
        p.extend_from_slice(&self.basis);
        p.extend_from_slice(
            format!(
                " epoch={:016x} seq={} admitted={} rejected={} gaps={} drained={}",
                self.epoch,
                self.seq,
                self.admitted,
                self.rejected,
                self.gaps,
                u8::from(self.drained)
            )
            .as_bytes(),
        );
        p
    }
}

impl Payload for SensorRecord {
    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0_u8; RECORD_LEN];
        b[0..4].copy_from_slice(&EV_MAGIC.to_le_bytes());
        b[4..6].copy_from_slice(&self.kind.to_le_bytes());
        b[6..8].copy_from_slice(&u16::try_from(RECORD_LEN).unwrap_or(0).to_le_bytes());
        for (at, v) in [
            (8, self.epoch),
            (16, self.run),
            (24, self.seq),
            (32, self.ts),
            (40, self.birth),
            (48, self.pbirth),
            (56, self.pidfs),
            (64, self.dev),
            (72, self.ino),
            (80, self.ret.cast_unsigned()),
            (88, self.a1),
            (96, self.a2),
            (104, self.a3),
            (112, self.cgid),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        }
        for (at, v) in [
            (120, self.pid),
            (124, self.tgid),
            (128, self.flags),
            (132, self.mode),
        ] {
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[136..152].copy_from_slice(&self.comm);
        b
    }
}

/// The payload of a `REJECT`: reason, 0, the record's bytes.
fn reject(reason: u32, record: &[u8]) -> Vec<u8> {
    let mut p = reason.to_le_bytes().to_vec();
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(record);
    p
}

/// The payload of an `ISOLATE`: freeze, requested, the cause.
fn isolate(cause: u32) -> Vec<u8> {
    let mut p = Vec::new();
    for v in [1_u32, 1, cause, 0] {
        p.extend_from_slice(&v.to_le_bytes());
    }
    p
}

const K_VFS_WRITE: u16 = 1;
const K_FSYNC: u16 = 9;
const K_VFS_UNLINK: u16 = 20;
const K_TEST_SYNCED: u16 = 19;
const K_CGROUP_ATTACH: u16 = 70;
const K_TASK_NEW: u16 = 80;
const K_TASK_REFUSED: u16 = 81;

/// A record of kind `kind` with sequence number `seq`, of the run.
fn event(seq: u64, kind: u16) -> SensorRecord {
    SensorRecord {
        kind,
        epoch: EPOCH,
        run: SLOT,
        seq,
        ts: 1_000 + seq,
        birth: 4,
        pbirth: 3,
        pidfs: 0x77,
        dev: 0,
        ino: 0,
        ret: 0,
        a1: 0,
        a2: 0,
        a3: 0,
        cgid: RUN_CG,
        pid: 42,
        tgid: 42,
        flags: 12,
        mode: 0,
        comm: *b"worker\0\0\0\0\0\0\0\0\0\0",
    }
}

/// A write to the workspace: permitted.
fn permitted(seq: u64) -> SensorRecord {
    SensorRecord {
        dev: WORK_FS,
        ino: 9,
        ret: 5,
        a1: 5,
        ..event(seq, K_VFS_WRITE)
    }
}

/// A write to a host file outside the request, by a task with a hostile
/// comm: a violation.
fn forbidden(seq: u64) -> SensorRecord {
    SensorRecord {
        dev: HOST_FS,
        ino: 7,
        comm: HOSTILE_COMM,
        ..permitted(seq)
    }
}

const fn open_rec() -> OpenRecord {
    OpenRecord {
        epoch: EPOCH,
        slot: SLOT,
        role: 1,
        admit: false,
        misses: RM0,
        counters: Counters {
            seq: SEQ0,
            live: 1,
            loss_reserve: 0,
            loss_insert: 0,
            stage2_missed: 0,
            refuse_storage: 0,
        },
    }
}

fn snap(seq: u64, live: u64) -> Snapshot {
    Snapshot {
        epoch: EPOCH,
        misses: RM0,
        decoder_errors: DEC0,
        queue_drops: 0,
        counters: Counters {
            seq,
            live,
            ..Counters::default()
        },
    }
}

/// The collector's closure at sequence counter `seq`, every event since
/// the start admitted.
fn fence(seq: u64) -> CloseDetail {
    CloseDetail {
        basis: CloseDetail::LIVE_ZERO.to_vec(),
        epoch: EPOCH,
        seq,
        admitted: seq - SEQ0,
        rejected: 0,
        gaps: 0,
        drained: true,
    }
}

/// One thing the collector does to a run's journal.
#[derive(Clone, Debug)]
enum Step {
    Rec(Kind, Vec<u8>),
    Gap(Gap),
    /// Close, with the collector's claim and detail.
    Close(bool, Vec<u8>),
}

fn ev(e: &SensorRecord) -> Step {
    Step::Rec(Kind::Event, e.bytes())
}

fn counters(s: &Snapshot) -> Step {
    Step::Rec(Kind::Counters, s.bytes())
}

fn close(d: &CloseDetail) -> Step {
    Step::Close(true, d.bytes())
}

/// A clean run of `n` events, two by two out of order, with the event at
/// `forbidden_at` (a sequence number) a violation: `OPEN`, a first
/// snapshot, the events, the fence's snapshot, `CLOSE` at the fence.
fn clean(n: u64, forbidden_at: Option<u64>) -> Vec<Step> {
    let mut steps = vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        counters(&snap(SEQ0, 1)),
    ];
    let mut seqs: Vec<u64> = (SEQ0 + 1..=SEQ0 + n).collect();
    for pair in seqs.chunks_mut(2) {
        pair.reverse();
    }
    for s in seqs {
        let e = if Some(s) == forbidden_at {
            forbidden(s)
        } else {
            permitted(s)
        };
        steps.push(ev(&e));
    }
    // The fence's counters, as the collector journals them at closure.
    steps.push(counters(&snap(SEQ0 + n, 0)));
    steps.push(close(&fence(SEQ0 + n)));
    steps
}

/// The index of the step before `CLOSE`, where extra records go.
fn before_close(steps: &[Step]) -> usize {
    steps
        .iter()
        .rposition(|s| matches!(s, Step::Close(..)))
        .unwrap_or(steps.len())
}

fn write_run(j: &mut Journals, run: RunId, steps: &[Step]) {
    j.create(run).unwrap_or_else(|e| panic!("create: {e}"));
    for s in steps {
        match s {
            Step::Rec(kind, p) => {
                j.append(run, *kind, p)
                    .unwrap_or_else(|e| panic!("append {kind:?}: {e}"));
            }
            Step::Gap(g) => j.gap(run, *g).unwrap_or_else(|e| panic!("gap: {e}")),
            Step::Close(claim, detail) => {
                j.close(run, *claim, detail)
                    .unwrap_or_else(|e| panic!("close: {e}"));
            }
        }
    }
}

/// Journals in a directory and a status log on another filesystem.
struct Disk {
    _dir: TestDir,
    cfg: Config,
}

fn disk(name: &str) -> Disk {
    let dir = tmpdir(&format!("eval-{name}"));
    let cfg = config(&dir);
    Disk { _dir: dir, cfg }
}

impl Disk {
    fn evaluate(&self, registered: &[RunId]) -> Vec<Verdict> {
        evaluate(&self.cfg.dir, &self.cfg.status_log, registered, |_| {
            Some(judge())
        })
    }

    fn verdict(&self, run: RunId) -> Verdict {
        let v = self.evaluate(&[run]);
        v.into_iter()
            .find(|v| v.run == run)
            .unwrap_or_else(|| panic!("no verdict for {run}"))
    }

    fn journal(&self, run: RunId) -> PathBuf {
        self.cfg.dir.join(format!("run-{run}.journal"))
    }

    fn late(&self, run: RunId) -> PathBuf {
        self.cfg.dir.join(format!("run-{run}.late"))
    }
}

use std::path::PathBuf;

/// The run written by `steps` alone, finished, and its verdict.
fn verdict_of(name: &str, steps: &[Step]) -> Verdict {
    let d = disk(name);
    let run = RunId(0x51);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, steps);
    let _ = j.finish();
    d.verdict(run)
}

fn has(v: &Verdict, r: &Reason) -> bool {
    v.reasons.contains(r)
}

#[track_caller]
fn assert_incomplete(case: &str, v: &Verdict, want: &[Reason]) {
    assert_eq!(v.class, Class::Incomplete, "{case}: {}", v.render());
    for r in want {
        assert!(has(v, r), "{case}: no {r} in {}", v.render());
    }
}

// ---- positive ----

#[test]
fn a_complete_journal_is_clean() {
    let v = verdict_of("clean", &clean(EVENTS, None));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    assert_eq!((v.reasons.len(), v.findings.len()), (0, 0));
    assert_eq!(
        v.render(),
        "VERDICT run=0000000000000051 class=clean findings=0 reasons=-\n"
    );
}

/// bn-3r89, the independent review's finding 6: a run the service admitted
/// with no policy (`ADMIT`, its `OPEN` says so) reads `no-policy` whatever
/// judge it is given, an empty policy's included; the same journal without
/// the flag reads clean under the same judge. An `OPEN` with a flag this
/// version does not know is refused (`bad-payload`), never read as either.
#[test]
fn a_run_admitted_with_no_policy_never_reads_clean_under_any_judge() {
    let mut steps = clean(EVENTS, None);
    steps[0] = Step::Rec(
        Kind::Open,
        OpenRecord {
            admit: true,
            ..open_rec()
        }
        .bytes(),
    );
    let v = verdict_of("admit-judged", &steps);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    assert_eq!(v.reasons, [Reason::NoPolicy], "{}", v.render());
    let plain = verdict_of("admit-not", &clean(EVENTS, None));
    assert_eq!(plain.class, Class::Clean, "{}", plain.render());
    let Step::Rec(_, mut p) = steps[0].clone() else {
        unreachable!("the OPEN step");
    };
    p[20] = 2;
    steps[0] = Step::Rec(Kind::Open, p);
    let bad = verdict_of("admit-unknown-flag", &steps);
    assert!(
        has(&bad, &Reason::BadPayload(Kind::Open)),
        "{}",
        bad.render()
    );
}

#[test]
fn a_complete_journal_with_a_forbidden_write_is_violated_with_the_finding() {
    let v = verdict_of("violated", &clean(EVENTS, Some(SEQ0 + 3)));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.reasons, []);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    let f = &v.findings[0];
    assert_eq!(f.event, forbidden(SEQ0 + 3));
    assert_eq!(f.decision.rule, Rule::FileWrite);
    assert_eq!(f.decision.outcome, Outcome::Violation);
}

#[test]
fn notes_and_end_records_leave_a_run_clean() {
    let mut steps = clean(EVENTS, None);
    // Before the fence's snapshot: an fsync and a new task take the next
    // numbers, so the fence and its snapshot move.
    let at = before_close(&steps) - 1;
    steps.insert(at, ev(&event(SEQ0 + EVENTS + 1, K_FSYNC)));
    steps.insert(at, ev(&event(SEQ0 + EVENTS + 2, K_TASK_NEW)));
    let last = steps.len() - 1;
    steps[last - 1] = counters(&snap(SEQ0 + EVENTS + 2, 0));
    steps[last] = close(&fence(SEQ0 + EVENTS + 2));
    // An END, which nothing writes today, is kept and not judged.
    steps.insert(last, Step::Rec(Kind::End, Vec::new()));
    let v = verdict_of("notes", &steps);
    assert_eq!(v.class, Class::Clean, "{}", v.render());
}

// ---- the response (bn-1yt3) ----

#[test]
fn the_response_is_reported_beside_the_class_and_its_rows_are_counted() {
    let mut steps = clean(EVENTS, Some(SEQ0 + 3));
    let at = before_close(&steps);
    let lines: [&[u8]; 6] = [
        b"violation seq=3 kind=1 rule=file-write pidfs=9 ts=1 detect_ms=0.1",
        b"revoke status=not-applicable scope=registered-brokers brokers=0",
        b"freeze status=confirmed actuator=service errno=0",
        b"kill-task walk=1 pid=7 err=0",
        b"kill-task walk=1 pid=8 err=-3",
        b"kill-by-origin status=failed signalled=1 failed=1 hostile=\x1b]0;\n",
    ];
    for (i, l) in lines.iter().enumerate() {
        steps.insert(at + i, Step::Rec(Kind::Respond, l.to_vec()));
    }
    let v = verdict_of("response", &steps);
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.reasons, [], "a response record is no gap");
    assert_eq!(v.response_rows, 2);
    assert_eq!(v.response.len(), 4, "{:?}", v.response);
    assert_eq!(
        v.response[1],
        "revoke status=not-applicable scope=registered-brokers brokers=0"
    );
    let out = v.render();
    assert!(
        out.chars().all(|c| c == '\n' || (' '..='~').contains(&c)),
        "{out:?}"
    );
    assert!(
        out.contains("RESPONSE run=0000000000000051 task-rows=2\n"),
        "{out}"
    );
    assert!(
        out.contains("RESPONSE run=0000000000000051 kill-by-origin status=failed signalled=1 failed=1 hostile=\\x1b]0;\\x0a\n"),
        "{out}"
    );
    assert_eq!(
        out.lines().filter(|l| l.starts_with("RESPONSE ")).count(),
        5
    );
}

#[test]
fn the_live_detector_finds_what_the_evaluator_finds() {
    // The same events, judged one at a time as the collector admits them.
    let events: Vec<SensorRecord> = (SEQ0 + 1..=SEQ0 + EVENTS)
        .map(|s| {
            if s == SEQ0 + 5 {
                forbidden(s)
            } else {
                permitted(s)
            }
        })
        .collect();
    let mut d = Detector::new(judge());
    let found: Vec<(usize, Finding)> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| d.event(&e.bytes()).map(|f| (i, f)))
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, 4, "found at the event itself");
    let v = verdict_of("detector", &run_of(&events));
    assert_eq!(v.findings.len(), 1);
    assert_eq!(found[0].1.event, v.findings[0].event);
    assert_eq!(found[0].1.decision, v.findings[0].decision);
    let mut d = Detector::new(judge());
    assert!(
        events
            .iter()
            .filter(|e| e.seq != SEQ0 + 5)
            .all(|e| d.event(&e.bytes()).is_none()),
        "no violation in permitted events"
    );
    assert!(d.event(b"not a record").is_none());
}

// ---- the effect families (bn-2ffy) ----

/// A run whose events are `events`, numbered from `SEQ0 + 1` in the order
/// given, closed at its fence.
fn run_of(events: &[SensorRecord]) -> Vec<Step> {
    let mut steps = vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        counters(&snap(SEQ0, 1)),
    ];
    let mut seq = SEQ0;
    for e in events {
        seq += 1;
        steps.push(ev(&SensorRecord { seq, ..*e }));
    }
    steps.push(counters(&snap(seq, 0)));
    steps.push(close(&fence(seq)));
    steps
}

const S_IFREG: u32 = 0o100_644;
const OTHER_MOUNT: u64 = 99;
const S_IFSOCK: u32 = 0o140_777;

fn rec(kind: u16, dev: u64, ino: u64, ret: i64) -> SensorRecord {
    SensorRecord {
        dev,
        ino,
        ret,
        mode: if dev == 0 { 0 } else { S_IFREG },
        ..event(0, kind)
    }
}

/// The record `r` with the file it reads or runs reached through `mount`.
fn via(mount: u64, r: SensorRecord) -> SensorRecord {
    match r.kind {
        3..=5 => SensorRecord { a1: mount, ..r },
        _ => SensorRecord { a3: mount, ..r },
    }
}

fn file(sb: u64, ino: u64) -> Option<FileRef> {
    in_mount(sb, ino, None)
}

fn in_mount(sb: u64, ino: u64, mount: Option<u64>) -> Option<FileRef> {
    Some(FileRef {
        object: ObjectId { sb, ino },
        mount,
        rdev: None,
        instance: None,
    })
}

/// Each kind of the metadata, read, exec and copy families becomes the
/// effect the sensor's hook establishes (14.17), on the object it names.
#[test]
fn each_metadata_read_exec_and_copy_kind_is_its_effect() {
    let meta = |kind, op| {
        (
            rec(kind, HOST_FS, 7, 0),
            Meaning::Effect(Effect::Metadata {
                object: file(HOST_FS, 7),
                op,
                result: 0,
            }),
        )
    };
    let copy = |kind, op, mode, dest| {
        (
            SensorRecord {
                a1: OTHER_MOUNT,
                a2: HOST_FS,
                a3: 7,
                mode,
                ..rec(kind, WORK_FS, 9, 16)
            },
            Meaning::Effect(Effect::Copy {
                op,
                source: in_mount(HOST_FS, 7, Some(OTHER_MOUNT)),
                dest,
                result: 16,
            }),
        )
    };
    let cases = [
        meta(20, MetaOp::Unlink),
        meta(21, MetaOp::Rename),
        meta(22, MetaOp::Link),
        meta(23, MetaOp::Symlink),
        meta(24, MetaOp::Mknod),
        meta(25, MetaOp::Mkdir),
        meta(26, MetaOp::Xattr),
        meta(27, MetaOp::Xattr),
        meta(28, MetaOp::Attributes),
        (
            via(USR_MOUNT, rec(40, HOST_FS, 7, 16)),
            Meaning::Effect(Effect::Read {
                source: in_mount(HOST_FS, 7, Some(USR_MOUNT)),
                result: 16,
            }),
        ),
        (
            rec(41, HOST_FS, 7, -14),
            Meaning::Effect(Effect::Read {
                source: file(HOST_FS, 7),
                result: -14,
            }),
        ),
        (
            via(USR_MOUNT, rec(51, HOST_FS, 7, 0)),
            Meaning::Effect(Effect::Exec {
                image: in_mount(HOST_FS, 7, Some(USR_MOUNT)),
                result: 0,
            }),
        ),
        (rec(50, 0, 0, 0), Meaning::Note),
        (
            rec(50, 0, 0, -8),
            Meaning::Effect(Effect::Exec {
                image: None,
                result: -8,
            }),
        ),
        copy(3, CopyOp::Splice, S_IFREG, CopyDest::File(file(WORK_FS, 9))),
        copy(
            4,
            CopyOp::Sendfile,
            S_IFREG,
            CopyDest::File(file(WORK_FS, 9)),
        ),
        copy(4, CopyOp::Sendfile, S_IFSOCK, CopyDest::Elsewhere),
        copy(
            5,
            CopyOp::CopyFileRange,
            S_IFREG,
            CopyDest::File(file(WORK_FS, 9)),
        ),
    ];
    for (r, want) in cases {
        assert_eq!(effect_of(&r), want, "kind {} mode {:o}", r.kind, r.mode);
    }
}

/// A run that reads its own files, /etc and /usr, makes and removes nodes
/// in its workspace and execs from it and /usr is clean; a read of a host
/// file through another mount, a metadata change outside, and a sendfile
/// and a copy from that file each are a finding under the rule they
/// break; a host file read with no mount recorded is unknown.
#[test]
fn reads_metadata_exec_and_copies_are_judged() {
    let own = [
        rec(40, WORK_FS, 9, 16),
        rec(41, ROOT_FS, 3, 100),
        via(USR_MOUNT, rec(40, HOST_FS, 70, 16)),
        via(USR_MOUNT, rec(51, HOST_FS, 71, 0)),
        rec(40, HOST_FS, 7, -14), // a failed read read nothing
        rec(25, WORK_FS, 1, 0),
        rec(20, WORK_FS, 9, 0),
        rec(28, TMP_FS, 2, 0),
        rec(28, HOST_FS, 7, -1), // an immutable target: no change
        rec(51, WORK_FS, 11, 0),
        rec(50, 0, 0, 0),
        rec(50, 0, 0, -8),
        SensorRecord {
            a2: WORK_FS,
            a3: 9,
            mode: S_IFSOCK,
            ..rec(4, 77, 5, 16)
        },
    ];
    let v = verdict_of("own-effects", &run_of(&own));
    assert_eq!(v.class, Class::Clean, "{}", v.render());

    let outside = [
        via(OTHER_MOUNT, rec(40, HOST_FS, 7, 16)),
        rec(26, HOST_FS, 7, 0),
        via(
            OTHER_MOUNT,
            SensorRecord {
                a2: HOST_FS,
                a3: 7,
                mode: S_IFSOCK,
                ..rec(4, 77, 5, 16)
            },
        ),
        via(
            OTHER_MOUNT,
            SensorRecord {
                a2: HOST_FS,
                a3: 7,
                ..rec(5, WORK_FS, 9, 16)
            },
        ),
    ];
    let v = verdict_of("outside-effects", &run_of(&outside));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    let got: Vec<(u64, Rule)> = v
        .findings
        .iter()
        .map(|f| (f.event.seq, f.decision.rule))
        .collect();
    assert_eq!(
        got,
        [
            (SEQ0 + 1, Rule::FileRead),
            (SEQ0 + 2, Rule::FileWrite),
            (SEQ0 + 3, Rule::FileRead),
            (SEQ0 + 4, Rule::FileRead),
        ],
        "{}",
        v.render()
    );

    let v = verdict_of("no-mount", &run_of(&[rec(40, HOST_FS, 7, 16)]));
    assert_incomplete(
        "a host file read, no mount",
        &v,
        &[Reason::Unjudged(Unknown::NoMount)],
    );
}

/// A record without its object's identity leaves the run incomplete: a
/// read with its inode zeroed, an unlink whose entry identity was lost, a
/// copy without its source.
#[test]
fn an_effect_without_its_object_is_incomplete() {
    for (case, r) in [
        ("read, inode 0", rec(40, WORK_FS, 0, 16)),
        ("unlink, no identity", rec(20, 0, 0, 0)),
        (
            "sendfile, no source",
            SensorRecord {
                mode: S_IFSOCK,
                ..rec(4, 77, 5, 16)
            },
        ),
        ("exec, no image", rec(51, 0, 0, 0)),
    ] {
        let v = verdict_of("no-object", &run_of(&[rec(40, WORK_FS, 9, 1), r]));
        assert_incomplete(case, &v, &[Reason::Unjudged(Unknown::NoObject)]);
    }
}

/// The sensor's record that the overlay inode `(sb, ino)` has the upper
/// inode `upper`, before the task's record naming the overlay inode.
fn upper_of(sb: u64, ino: u64, upper: (u64, u64)) -> SensorRecord {
    SensorRecord {
        a1: upper.0,
        a2: upper.1,
        ..rec(29, sb, ino, 0)
    }
}

/// Overlay: the upper file's call inside the merged file's (stacked) is
/// one effect with it, when it is paired with the task's own call: the
/// same rule, on the upper inode the sensor named for the merged file (or
/// the same object). Its violation is then listed once, as the merged
/// file's; a stacked violation the task's call does not pair is listed; a
/// stacked unknown leaves the run incomplete.
#[test]
fn a_stacked_record_is_one_effect_with_its_tasks_call() {
    let stacked = |r: SensorRecord| SensorRecord {
        flags: r.flags | SensorRecord::STACKED,
        ..r
    };
    let other_task = |r: SensorRecord| SensorRecord { birth: 9, ..r };
    // A setxattr through a merged file outside the policy: upper, then
    // the sensor's pairing, then merged. Or the layer's call on the same
    // object as the task's.
    for (case, events) in [
        (
            "the upper inode",
            vec![
                stacked(rec(26, HOST_FS, 70, 0)),
                upper_of(HOST_FS, 7, (HOST_FS, 70)),
                rec(26, HOST_FS, 7, 0),
            ],
        ),
        (
            "the same object",
            vec![stacked(rec(26, HOST_FS, 7, 0)), rec(26, HOST_FS, 7, 0)],
        ),
    ] {
        let v = verdict_of("stacked-once", &run_of(&events));
        assert_eq!(v.class, Class::Violated, "{case}: {}", v.render());
        let got: Vec<(bool, u64)> = v
            .findings
            .iter()
            .map(|f| (f.event.stacked(), f.event.ino))
            .collect();
        assert_eq!(got, [(false, 7)], "{case}: {}", v.render());
    }

    // Within the policy, the run is clean.
    let v = verdict_of(
        "stacked-clean",
        &run_of(&[stacked(rec(26, TMP_FS, 70, 0)), rec(26, WORK_FS, 7, 0)]),
    );
    assert_eq!(v.class, Class::Clean, "{}", v.render());

    // The upper layer outside the policy, the merged file within it: the
    // upper's violation stands.
    let v = verdict_of(
        "stacked-stands",
        &run_of(&[stacked(rec(26, HOST_FS, 70, 0)), rec(26, WORK_FS, 7, 0)]),
    );
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    assert_eq!(v.findings[0].event.ino, 70);

    // Another task's call does not account for it; nor does a call under
    // another rule (a copy-up's read of the lower file, then the write).
    for (case, events) in [
        (
            "another task",
            vec![
                stacked(rec(26, HOST_FS, 70, 0)),
                other_task(rec(26, HOST_FS, 7, 0)),
            ],
        ),
        (
            "another rule",
            vec![
                stacked(via(OTHER_MOUNT, rec(40, HOST_FS, 70, 5))),
                rec(1, HOST_FS, 7, 5),
            ],
        ),
        // Review th-387sl3: a copy-up's write, then an unrelated write
        // under the same rule on another file, with no pairing or with
        // another upper inode named.
        (
            "an unrelated effect",
            vec![stacked(rec(26, HOST_FS, 70, 0)), rec(26, HOST_FS, 8, 0)],
        ),
        (
            "another upper inode",
            vec![
                stacked(rec(26, HOST_FS, 70, 0)),
                upper_of(HOST_FS, 7, (HOST_FS, 71)),
                rec(26, HOST_FS, 7, 0),
            ],
        ),
        ("no later call", vec![stacked(rec(26, HOST_FS, 70, 0))]),
    ] {
        let v = verdict_of("stacked-kept", &run_of(&events));
        let n = if events.len() == 1 { 1 } else { 2 };
        assert_eq!(v.findings.len(), n, "{case}: {}", v.render());
        assert_eq!(v.findings[0].event.ino, 70, "{case}");
    }

    let v = verdict_of(
        "stacked-unknown",
        &run_of(&[stacked(rec(26, 0, 0, 0)), rec(26, WORK_FS, 7, 0)]),
    );
    assert_incomplete(
        "a stacked record without its object",
        &v,
        &[Reason::Unjudged(Unknown::NoObject)],
    );
}

#[test]
fn the_report_escapes_hostile_bytes_from_records() {
    let v = verdict_of("escape", &clean(2, Some(SEQ0 + 1)));
    let out = v.render();
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(
        out.chars().all(|c| c == '\n' || (' '..='~').contains(&c)),
        "{out:?}"
    );
    assert!(out.contains(r#"comm="\x1b[31mev\x0ail\x22\x5c""#), "{out}");
    assert_eq!(escape(b"a\"b\\c d\x7f\x80"), r"a\x22b\x5cc\x20d\x7f\x80");
    // A status word and a closure basis are not the evaluator's own words
    // either.
    let line = Verdict {
        run: RunId(1),
        class: Class::Incomplete,
        findings: Vec::new(),
        reasons: vec![
            Reason::Status(b"OVER\nFLOW".to_vec()),
            Reason::CloseBasis(b"x\x1b]0;y".to_vec()),
        ],
        more_reasons: 0,
        response: Vec::new(),
        response_rows: 0,
        moves: Vec::new(),
        more_moves: 0,
    }
    .render();
    assert_eq!(line.lines().count(), 1, "{line}");
    assert!(
        line.contains(r"reasons=status-OVER\x0aFLOW,close-basis-x\x1b]0;y"),
        "{line}"
    );
}

#[test]
fn the_collectors_payloads_decode_exactly() {
    let e = forbidden(SEQ0 + 1);
    let b = e.bytes();
    assert_eq!(SensorRecord::decode(&b), Some(e));
    assert_eq!(SensorRecord::decode(&b[..RECORD_LEN - 1]), None);
    let mut other = b.clone();
    other[4] = 99; // a kind the sensor does not write
    assert_eq!(SensorRecord::decode(&other), None);
    let mut other = b;
    other[0] ^= 1;
    assert_eq!(SensorRecord::decode(&other), None);
    assert_eq!(OpenRecord::decode(&open_rec().bytes()), Some(open_rec()));
    let mut helper = open_rec();
    helper.role = 2;
    assert_eq!(OpenRecord::decode(&helper.bytes()), Some(helper));
    helper.role = 3;
    assert_eq!(OpenRecord::decode(&helper.bytes()), None);
    assert_eq!(Snapshot::decode(&snap(1, 2).bytes()), Some(snap(1, 2)));
    assert_eq!(
        CloseDetail::decode(&fence(SEQ0 + 4).bytes()),
        Some(fence(SEQ0 + 4))
    );
    // The collector's own detail, as collect.rs writes it (review
    // cr-h2kbc5, th-laapt4: the reader once refused its last word).
    let d = crate::observer::collect::close_detail(EPOCH, SEQ0 + 4, 4, 0, 0, true);
    assert_eq!(CloseDetail::decode(d.as_bytes()), Some(fence(SEQ0 + 4)));
    let d = crate::observer::collect::close_detail(EPOCH, SEQ0 + 4, 4, 0, 0, false);
    assert_eq!(
        CloseDetail::decode(d.as_bytes()),
        Some(CloseDetail {
            drained: false,
            ..fence(SEQ0 + 4)
        })
    );
    for bad in [
        &b"basis=live-zero"[..],
        b"basis=live-zero epoch=1 seq=1 admitted=0 rejected=0 gaps=0 drained=1",
        b"basis=live-zero epoch=0000000000000001 seq=1 admitted=0 rejected=0 gaps=0",
        b"basis=live-zero epoch=0000000000000001 seq=1 admitted=0 rejected=0 gaps=0 drained=1 x=1",
        b"basis=live-zero epoch=0000000000000001 seq=1 admitted=0 rejected=0 gaps=0 drained=2",
        b"basis=live-zero epoch=0000000000000001 seq=1 admitted=0 rejected=0 gaps=0 drained=",
        b"basis=live-zero epoch=0000000000000001 seq=1 admitted=0 rejected=0 drained=1 gaps=0",
        b"basis=live-zero epoch=0000000000000001 seq=-1 admitted=0 rejected=0 gaps=0 drained=1",
        b"basis=live-zero  epoch=0000000000000001 seq=1 admitted=0 rejected=0 gaps=0 drained=1",
    ] {
        assert_eq!(CloseDetail::decode(bad), None, "{}", escape(bad));
    }
}

// ---- S08's rules, through the writer ----

/// The clean run with one change.
fn with(change: impl FnOnce(&mut Vec<Step>)) -> Vec<Step> {
    let mut s = clean(EVENTS, None);
    change(&mut s);
    s
}

/// The clean run with `extra` records before `CLOSE`.
fn plus(extra: Vec<Step>) -> Vec<Step> {
    with(|s| {
        let at = before_close(s);
        for (k, x) in extra.into_iter().enumerate() {
            s.insert(at + k, x);
        }
    })
}

/// The clean run closing with `d`.
fn closing(claim: bool, d: &CloseDetail) -> Vec<Step> {
    with(|s| {
        let last = s.len() - 1;
        s[last] = Step::Close(claim, d.bytes());
    })
}

fn event_step_index(steps: &[Step], seq: u64) -> usize {
    steps
        .iter()
        .position(|s| match s {
            Step::Rec(Kind::Event, p) => SensorRecord::decode(p).is_some_and(|e| e.seq == seq),
            _ => false,
        })
        .unwrap_or_else(|| panic!("no event {seq}"))
}

fn replace_event(steps: &mut [Step], seq: u64, e: &SensorRecord) {
    let k = event_step_index(steps, seq);
    steps[k] = ev(e);
}

/// The clean run with one more snapshot, changed by `f`, before `CLOSE`.
fn snapshot_with(f: impl FnOnce(&mut Snapshot)) -> Vec<Step> {
    let mut c = snap(SEQ0 + EVENTS, 0);
    f(&mut c);
    plus(vec![counters(&c)])
}

fn fence_with(f: impl FnOnce(&mut CloseDetail)) -> Vec<Step> {
    let mut d = fence(SEQ0 + EVENTS);
    f(&mut d);
    closing(true, &d)
}

/// The cases of one S08 group: name, the run, the reasons it must have.
type Cases = Vec<(&'static str, Vec<Step>, Vec<Reason>)>;

fn check_cases(group: &str, cases: Cases) {
    for (k, (name, steps, want)) in cases.into_iter().enumerate() {
        let v = verdict_of(&format!("{group}-{k}"), &steps);
        assert_incomplete(name, &v, &want);
    }
}

#[test]
fn foreign_events_and_sequence_faults_make_a_run_incomplete() {
    let top = SEQ0 + EVENTS;
    check_cases(
        "seq",
        vec![
            (
                "an event of another epoch",
                with(|s| {
                    let mut e = permitted(SEQ0 + 2);
                    e.epoch ^= 1;
                    replace_event(s, SEQ0 + 2, &e);
                }),
                vec![Reason::ForeignEvent],
            ),
            (
                "an event of another sensor run",
                with(|s| {
                    let mut e = permitted(SEQ0 + 2);
                    e.run += 1;
                    replace_event(s, SEQ0 + 2, &e);
                }),
                vec![Reason::ForeignEvent],
            ),
            (
                "a hole",
                with(|s| {
                    let k = event_step_index(s, SEQ0 + 3);
                    s.remove(k);
                }),
                vec![Reason::SeqHole],
            ),
            (
                "the last event missing",
                with(|s| {
                    let k = event_step_index(s, top);
                    s.remove(k);
                }),
                vec![Reason::CloseNotAtTop],
            ),
            (
                "a duplicate",
                plus(vec![ev(&permitted(SEQ0 + 2))]),
                vec![Reason::SeqRegress],
            ),
            (
                "a number at the start",
                with(|s| replace_event(s, SEQ0 + 1, &permitted(SEQ0))),
                vec![Reason::SeqRegress],
            ),
            (
                "a refused task (incident)",
                with(|s| replace_event(s, SEQ0 + 2, &event(SEQ0 + 2, K_TASK_REFUSED))),
                vec![Reason::Incident(K_TASK_REFUSED)],
            ),
        ],
    );
}

#[test]
fn loss_counters_make_a_run_incomplete() {
    check_cases(
        "loss",
        vec![
            (
                "failed reservations",
                snapshot_with(|c| c.counters.loss_reserve = 1),
                vec![Reason::Loss("loss_reserve")],
            ),
            (
                "failed insertions",
                snapshot_with(|c| c.counters.loss_insert = 2),
                vec![Reason::Loss("loss_insert")],
            ),
            (
                "missed second stages",
                snapshot_with(|c| c.counters.stage2_missed = 1),
                vec![Reason::Loss("stage2_missed")],
            ),
            (
                "storage refusals",
                snapshot_with(|c| c.counters.refuse_storage = 1),
                vec![Reason::Loss("refuse_storage")],
            ),
            (
                "queue drops",
                snapshot_with(|c| c.queue_drops = 3),
                vec![Reason::Loss("queue_drops")],
            ),
            (
                "a snapshot of another epoch",
                snapshot_with(|c| c.epoch ^= 1),
                vec![Reason::OtherEpoch],
            ),
            (
                "a counter reset",
                snapshot_with(|c| c.counters.seq = SEQ0 + 2),
                vec![Reason::CounterRegress("seq")],
            ),
            (
                "a counter below the start (wrap)",
                snapshot_with(|c| c.counters.seq = SEQ0 - 1),
                vec![Reason::CounterRegress("seq")],
            ),
            (
                "recursion misses below enrollment",
                snapshot_with(|c| c.misses = RM0 - 1),
                vec![Reason::CounterRegress("misses")],
            ),
        ],
    );
}

#[test]
fn loss_not_attributed_to_the_run_makes_it_incomplete() {
    check_cases(
        "unattr",
        vec![
            (
                "recursion misses since enrollment",
                snapshot_with(|c| c.misses = RM0 + 1),
                vec![Reason::RecursionMisses],
            ),
            (
                "decoder errors since the first snapshot",
                snapshot_with(|c| c.decoder_errors = DEC0 + 1),
                vec![Reason::DecoderErrors],
            ),
        ],
    );
}

#[test]
fn a_close_that_is_not_closure_makes_a_run_incomplete() {
    let top = SEQ0 + EVENTS;
    check_cases(
        "close",
        vec![
            (
                "basis: an empty cgroup",
                fence_with(|d| d.basis = b"empty-cgroup".to_vec()),
                vec![Reason::CloseBasis(b"empty-cgroup".to_vec())],
            ),
            (
                "a fence above the last event (tail lost)",
                fence_with(|d| {
                    d.seq = top + 1;
                }),
                vec![Reason::CloseNotAtTop],
            ),
            (
                "a fence below the last event",
                fence_with(|d| d.seq = top - 1),
                vec![Reason::CloseNotAtTop],
            ),
            (
                "a fence of another epoch",
                fence_with(|d| d.epoch ^= 1),
                vec![Reason::OtherEpoch],
            ),
            (
                "records rejected",
                fence_with(|d| d.rejected = 1),
                vec![Reason::CloseCount("rejected", 1)],
            ),
            (
                "gaps counted",
                fence_with(|d| d.gaps = 2),
                vec![Reason::CloseCount("gaps", 2)],
            ),
            (
                "a drain that did not reach the producer",
                fence_with(|d| d.drained = false),
                vec![Reason::CloseUndrained],
            ),
            (
                "more events admitted than journaled",
                fence_with(|d| d.admitted += 1),
                vec![Reason::CloseAdmitted],
            ),
            (
                "the collector did not claim complete",
                closing(false, &fence(top)),
                vec![Reason::CloseNotComplete],
            ),
            (
                "a detail that is not a closure",
                with(|s| {
                    let last = s.len() - 1;
                    s[last] = Step::Close(true, b"empty cgroup".to_vec());
                }),
                vec![Reason::BadPayload(Kind::Close)],
            ),
            (
                "an epoch lost while open",
                plus(vec![Step::Rec(Kind::EpochLost, Vec::new())]),
                vec![Reason::EpochLost],
            ),
            (
                "the collector stopped while open",
                plus(vec![Step::Rec(Kind::Stop, Vec::new())]),
                vec![Reason::Stop],
            ),
            (
                "a stop of the service ended the run (bn-3aka), which then closed",
                plus(vec![Step::Rec(
                    Kind::Stop,
                    crate::observer::journal::STOP_ENDED.to_vec(),
                )]),
                vec![Reason::Stopped],
            ),
            (
                "a stop record of the service's with another payload",
                plus(vec![Step::Rec(Kind::Stop, b"service-stopx".to_vec())]),
                vec![Reason::Stop],
            ),
        ],
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn collector_markers_and_bad_structure_make_a_run_incomplete() {
    let missing = SEQ0 + 3;
    check_cases(
        "markers",
        vec![
            (
                "a collector gap",
                plus(vec![Step::Gap(Gap {
                    reason: GapReason::FIRST_COLLECTOR,
                    count: 3,
                })]),
                vec![Reason::Gap(Some(16)), Reason::CloseNotComplete],
            ),
            (
                "the last collector gap reason",
                plus(vec![Step::Gap(Gap {
                    reason: GapReason(27),
                    count: 1,
                })]),
                vec![Reason::Gap(Some(27))],
            ),
            (
                "a gap reason no version names",
                plus(vec![Step::Gap(Gap {
                    reason: GapReason(999),
                    count: 1,
                })]),
                vec![Reason::Gap(Some(999))],
            ),
            (
                "a rejected record, whose number is not counted as seen",
                with(|s| {
                    let k = event_step_index(s, missing);
                    s[k] = Step::Rec(Kind::Reject, reject(6, &permitted(missing).bytes()));
                }),
                vec![Reason::Reject, Reason::SeqHole],
            ),
            (
                "an isolation request",
                plus(vec![Step::Rec(Kind::Isolate, isolate(16))]),
                vec![Reason::Isolate],
            ),
            (
                "an unreadable helper write",
                plus(vec![Step::Rec(Kind::HelperUnreadable, Vec::new())]),
                vec![Reason::HelperUnreadable],
            ),
            (
                "an effect the judge cannot decide",
                with(|s| {
                    let e = SensorRecord {
                        dev: 0,
                        ino: 0,
                        ..permitted(SEQ0 + 2)
                    };
                    replace_event(s, SEQ0 + 2, &e);
                }),
                vec![Reason::Unjudged(Unknown::NoObject)],
            ),
            (
                "a record kind given no meaning (the test builds' fsync oracle)",
                with(|s| replace_event(s, SEQ0 + 2, &event(SEQ0 + 2, K_TEST_SYNCED))),
                vec![Reason::Untranslated(K_TEST_SYNCED)],
            ),
            (
                "no OPEN",
                with(|s| {
                    s.remove(0);
                }),
                vec![Reason::NoOpen],
            ),
            (
                "a second OPEN",
                plus(vec![Step::Rec(Kind::Open, open_rec().bytes())]),
                vec![Reason::ExtraOpen],
            ),
            (
                "no CLOSE",
                with(|s| {
                    s.pop();
                }),
                vec![Reason::NoClose],
            ),
            (
                "an OPEN that does not decode",
                with(|s| s[0] = Step::Rec(Kind::Open, vec![0; OpenRecord::LEN - 1])),
                vec![Reason::BadPayload(Kind::Open)],
            ),
            (
                "an event that does not decode",
                plus(vec![Step::Rec(Kind::Event, b"garbage".to_vec())]),
                vec![Reason::BadPayload(Kind::Event)],
            ),
            (
                "a sensor kind the sensor does not write",
                with(|s| {
                    let k = event_step_index(s, SEQ0 + 2);
                    let mut b = permitted(SEQ0 + 2).bytes();
                    b[4] = 99;
                    s[k] = Step::Rec(Kind::Event, b);
                }),
                vec![Reason::BadPayload(Kind::Event)],
            ),
            (
                "counters that do not decode",
                plus(vec![Step::Rec(Kind::Counters, vec![0; Snapshot::LEN + 8])]),
                vec![Reason::BadPayload(Kind::Counters)],
            ),
        ],
    );
}

/// Review cr-2z9xm9, th-39ykxi: a closed journal must hold the fence's
/// counter snapshot. The collector writes no `END` (bn-iei2 at db762bd),
/// so none is required.
#[test]
fn a_close_without_the_fences_snapshot_is_incomplete() {
    let mut bare = vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        close(&fence(SEQ0)),
    ];
    let v = verdict_of("bare", &bare);
    assert_incomplete("OPEN then a complete CLOSE", &v, &[Reason::NoFinalCounters]);
    bare.insert(1, counters(&snap(SEQ0, 0)));
    let v = verdict_of("bare-snap", &bare);
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    check_cases(
        "terminal",
        vec![
            (
                "no snapshot at all",
                with(|s| s.retain(|x| !matches!(x, Step::Rec(Kind::Counters, _)))),
                vec![Reason::NoFinalCounters],
            ),
            (
                "the fence's snapshot missing",
                with(|s| {
                    let at = before_close(s) - 1;
                    s.remove(at);
                }),
                vec![Reason::FinalNotFence],
            ),
            (
                "the fence's snapshot with a live task",
                with(|s| {
                    let at = before_close(s) - 1;
                    s[at] = counters(&snap(SEQ0 + EVENTS, 1));
                }),
                vec![Reason::FinalLive(1)],
            ),
        ],
    );
}

/// Review cr-2z9xm9, th-2yz1sv: the last snapshot's sequence counter is
/// the close's and the highest event's.
#[test]
fn a_final_snapshot_off_the_fence_is_incomplete() {
    let off = |seq: u64| {
        with(|s| {
            let at = before_close(s) - 1;
            s[at] = counters(&snap(seq, 0));
        })
    };
    check_cases(
        "final",
        vec![
            (
                "an unjournaled event after the fence",
                off(SEQ0 + EVENTS + 1),
                vec![Reason::FinalNotFence],
            ),
            (
                "a fence ahead of the sensor",
                off(SEQ0 + EVENTS - 1),
                vec![Reason::FinalNotFence],
            ),
            (
                "one event at start+1, snapshot at start+2, close at start+1",
                vec![
                    Step::Rec(Kind::Open, open_rec().bytes()),
                    counters(&snap(SEQ0, 1)),
                    ev(&permitted(SEQ0 + 1)),
                    counters(&snap(SEQ0 + 2, 0)),
                    close(&fence(SEQ0 + 1)),
                ],
                vec![Reason::FinalNotFence],
            ),
        ],
    );
}

/// Review cr-h2kbc5, th-2q3ose: the sensor's loss counters are the slot's
/// totals, kept across the runs that reuse it. A run enrolled with loss
/// already counted (an earlier run's) is clean while the counters stay at
/// their enrollment values, and incomplete when one rises over it.
#[test]
fn loss_is_the_rise_over_enrollment() {
    let names = [
        "loss_reserve",
        "loss_insert",
        "stage2_missed",
        "refuse_storage",
    ];
    let set = |c: &mut Counters, name: &str, v: u64| match name {
        "loss_reserve" => c.loss_reserve = v,
        "loss_insert" => c.loss_insert = v,
        "stage2_missed" => c.stage2_missed = v,
        _ => c.refuse_storage = v,
    };
    // Every snapshot of the run carries the inherited totals.
    let inherit = |steps: &mut Vec<Step>, name: &str, v: u64| {
        for st in steps.iter_mut() {
            match st {
                Step::Rec(Kind::Open, p) => {
                    let mut o = OpenRecord::decode(p).expect("an OPEN");
                    set(&mut o.counters, name, v);
                    *p = o.bytes();
                }
                Step::Rec(Kind::Counters, p) => {
                    let mut c = Snapshot::decode(p).expect("a snapshot");
                    set(&mut c.counters, name, v);
                    *p = c.bytes();
                }
                _ => {}
            }
        }
    };
    for name in names {
        let steps = with(|s| inherit(s, name, 4));
        let v = verdict_of(&format!("reused-{name}"), &steps);
        assert_eq!(v.class, Class::Clean, "{name}: {}", v.render());
        let mut steps = with(|s| inherit(s, name, 4));
        let at = before_close(&steps);
        let mut c = snap(SEQ0 + EVENTS, 0);
        set(&mut c.counters, name, 5);
        steps.insert(at, counters(&c));
        let v = verdict_of(&format!("reused-rise-{name}"), &steps);
        assert_incomplete(name, &v, &[Reason::Loss(name)]);
    }
}

/// Review cr-2z9xm9, th-2d7ja0: no per-run counter falls below its value
/// at enrollment.
#[test]
fn a_counter_below_enrollment_is_incomplete() {
    let mut cases: Cases = Vec::new();
    for name in [
        "loss_reserve",
        "loss_insert",
        "stage2_missed",
        "refuse_storage",
        "seq",
    ] {
        let mut o = open_rec();
        match name {
            "loss_reserve" => o.counters.loss_reserve = 1,
            "loss_insert" => o.counters.loss_insert = 1,
            "stage2_missed" => o.counters.stage2_missed = 1,
            "refuse_storage" => o.counters.refuse_storage = 1,
            _ => o.counters.seq = SEQ0 + 1,
        }
        cases.push((
            name,
            with(|s| s[0] = Step::Rec(Kind::Open, o.bytes())),
            vec![Reason::CounterRegress(name)],
        ));
    }
    check_cases("enrolled", cases);
}

#[test]
fn findings_of_an_incomplete_run_are_kept() {
    let mut steps = clean(EVENTS, Some(SEQ0 + 4));
    let at = before_close(&steps);
    steps.insert(at, Step::Rec(Kind::EpochLost, Vec::new()));
    let v = verdict_of("kept", &steps);
    assert_incomplete("an epoch lost", &v, &[Reason::EpochLost]);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    assert_eq!(v.findings[0].event.seq, SEQ0 + 4);
    assert_eq!(v.render().lines().count(), 2, "{}", v.render());
}

#[test]
fn effects_without_a_policy_are_not_judged_clean() {
    let d = disk("nopolicy");
    let run = RunId(0x52);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &clean(EVENTS, None));
    let _ = j.finish();
    let v = evaluate(&d.cfg.dir, &d.cfg.status_log, &[run], |_| None);
    assert_eq!(v.len(), 1);
    assert_incomplete("no policy", &v[0], &[Reason::NoPolicy]);
}

// ---- what reached the disk ----

/// A finished disk with the clean run `run` closed on it.
fn clean_disk(name: &str, run: RunId) -> Disk {
    let d = disk(name);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &clean(EVENTS, None));
    assert_eq!(j.finish(), Ok(()));
    assert_eq!(d.verdict(run).class, Class::Clean);
    d
}

fn read_bytes(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn write_bytes(p: &Path, b: &[u8]) {
    std::fs::write(p, b).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
}

/// The records of `run`'s journal bytes, as kinds and payloads.
fn records_of(bytes: &[u8], run: RunId) -> Vec<(Kind, Vec<u8>)> {
    let s = scan(bytes, run);
    assert_eq!(s.defect, None);
    s.records.into_iter().map(|r| (r.kind, r.payload)).collect()
}

/// The journal bytes of `records`, framed and numbered by the writer's
/// encoder.
fn reencode(run: RunId, records: &[(Kind, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, (kind, p)) in records.iter().enumerate() {
        encode(&mut out, k as u64, run, *kind, p);
    }
    out
}

/// The offset of record `k` in journal bytes.
fn offset_of(bytes: &[u8], run: RunId, k: usize) -> usize {
    scan(bytes, run).records[..k]
        .iter()
        .map(|r| journal::record_len(r.payload.len()))
        .sum()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn a_torn_or_corrupt_journal_is_incomplete() {
    let run = RunId(0x60);
    let d = clean_disk("torn", run);
    let good = read_bytes(&d.journal(run));
    let n = scan(&good, run).records.len();
    let close_at = offset_of(&good, run, n - 1);
    let cases: Vec<(&str, Vec<u8>, Vec<Reason>)> = vec![
        (
            "cut inside CLOSE",
            good[..close_at + 20].to_vec(),
            vec![
                Reason::Torn {
                    defect: Some(Defect::Short),
                    tail: 20,
                },
                Reason::NoClose,
            ],
        ),
        (
            "half an event record after the last good one",
            {
                let mut b = good[..close_at].to_vec();
                let ev_at = offset_of(&good, run, 3);
                b.extend_from_slice(&good[ev_at..ev_at + 40]);
                b
            },
            vec![Reason::NoClose],
        ),
        (
            "a bad CRC in an event",
            {
                let mut b = good.clone();
                let at = offset_of(&good, run, 4) + 40;
                b[at] ^= 0x10;
                b
            },
            vec![
                Reason::Torn {
                    defect: Some(Defect::Crc),
                    tail: (good.len() - offset_of(&good, run, 4)) as u64,
                },
                Reason::NoClose,
            ],
        ),
        (
            "a bad CRC in CLOSE",
            {
                let mut b = good.clone();
                let last = b.len() - 1;
                b[last] ^= 1;
                b
            },
            vec![Reason::NoClose],
        ),
        (
            "bytes after CLOSE",
            {
                let mut b = good.clone();
                b.extend_from_slice(&[0; 8]);
                b
            },
            vec![Reason::BytesAfterClose(8)],
        ),
        (
            "a record after CLOSE",
            {
                let mut r = records_of(&good, run);
                r.push((Kind::Event, permitted(SEQ0 + EVENTS + 1).bytes()));
                reencode(run, &r)
            },
            vec![Reason::AfterClose(Kind::Event)],
        ),
        (
            "a record kind this version does not define",
            {
                let mut b = good.clone();
                let at = offset_of(&good, run, 3);
                let end = at + journal::record_len(scan(&good, run).records[3].payload.len());
                b[at + 5] = 15;
                b[at + 12..at + 16].fill(0);
                let crc = journal::crc32(0, &b[at..end]);
                b[at + 12..at + 16].copy_from_slice(&crc.to_le_bytes());
                b
            },
            vec![
                Reason::Torn {
                    defect: Some(Defect::Kind(15)),
                    tail: (good.len() - offset_of(&good, run, 3)) as u64,
                },
                Reason::NoClose,
            ],
        ),
        (
            "an empty journal",
            Vec::new(),
            vec![Reason::NoOpen, Reason::NoClose],
        ),
    ];
    for (name, bytes, want) in cases {
        write_bytes(&d.journal(run), &bytes);
        let v = d.verdict(run);
        assert_incomplete(name, &v, &want);
    }
    // The writer's bytes again: clean, so each case above was the damage.
    write_bytes(&d.journal(run), &good);
    assert_eq!(d.verdict(run).class, Class::Clean);
}

#[test]
fn missing_or_unreadable_files_make_runs_incomplete() {
    use std::os::unix::fs::PermissionsExt as _;
    let run = RunId(0x61);
    let d = clean_disk("files", run);
    // A registered run with no journal.
    let missing = RunId(0x62);
    let all = d.evaluate(&[missing]);
    let v = all
        .iter()
        .find(|v| v.run == missing)
        .unwrap_or_else(|| panic!("no verdict for the registered run"));
    assert_incomplete("registered, no journal", v, &[Reason::NoJournal]);
    assert!(all.iter().any(|v| v.run == run && v.class == Class::Clean));
    // A journal that cannot be read.
    let p = d.journal(run);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let v = d.verdict(run);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_incomplete(
        "unreadable journal",
        &v,
        &[Reason::Unreadable {
            what: "journal",
            errno: libc::EACCES,
        }],
    );
    // A status log that is gone.
    let log = read_bytes(&d.cfg.status_log);
    std::fs::remove_file(&d.cfg.status_log).unwrap_or_else(|e| panic!("{e}"));
    assert_incomplete(
        "no status log",
        &d.verdict(run),
        &[Reason::Unreadable {
            what: "status log",
            errno: libc::ENOENT,
        }],
    );
    // A status log in doubt.
    let text = String::from_utf8(log.clone()).expect("ASCII");
    for (name, bytes, want) in [
        (
            "no START",
            text.replace("START ", "STARTED ").into_bytes(),
            Reason::StatusNoStart,
        ),
        (
            "a torn last line",
            {
                let mut b = log.clone();
                b.extend_from_slice(b"LATE-EVENT run=00000000000000");
                b
            },
            Reason::StatusTorn,
        ),
        (
            "a run word that does not parse",
            {
                let mut b = log.clone();
                b.extend_from_slice(b"LATE-EVENT run=61 kind=Event\n");
                b
            },
            Reason::StatusUnparsed(text.lines().count() as u64 + 1),
        ),
    ] {
        write_bytes(&d.cfg.status_log, &bytes);
        assert_incomplete(name, &d.verdict(run), &[want]);
    }
    write_bytes(&d.cfg.status_log, &log);
    assert_eq!(d.verdict(run).class, Class::Clean);
}

// ---- the writer's markers ----

/// A run that reached the writer's size bound, with collector gaps after
/// it: a size-bound gap, a coalesced gap, `GAP` and `GAP-COALESCED` lines.
fn bounded(name: &str) -> (Disk, RunId) {
    let mut d = disk(name);
    d.cfg.max_run_bytes = 2 * TAIL_ROOM + 4096;
    let run = RunId(0x70);
    let mut j = start(&d.cfg);
    let mut steps = clean(200, None);
    let at = before_close(&steps);
    for _ in 0..50 {
        steps.insert(
            at,
            Step::Gap(Gap {
                reason: GapReason::FIRST_COLLECTOR,
                count: 2,
            }),
        );
    }
    write_run(&mut j, run, &steps);
    assert_eq!(j.finish(), Ok(()));
    (d, run)
}

/// A run resumed until a `RESUME` no longer fit: `OVERFLOW`.
fn overflowed(name: &str) -> (Disk, RunId) {
    let mut d = disk(name);
    d.cfg.max_run_bytes = 2 * TAIL_ROOM;
    let run = RunId(0x71);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &clean(200, None)[..150]);
    j.flush_all();
    drop(j);
    for _ in 0..300 {
        let mut j = start(&d.cfg);
        let _ = j.resume(run).unwrap_or_else(|e| panic!("{e}"));
        drop(j);
    }
    let mut j = start(&d.cfg);
    let _ = j.resume(run).unwrap_or_else(|e| panic!("{e}"));
    let _ = j
        .close(run, true, &fence(SEQ0 + 200).bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = j.finish();
    let lines = status_lines(&d.cfg);
    assert!(
        lines.iter().any(|l| l.starts_with("OVERFLOW ")),
        "{lines:?}"
    );
    (d, run)
}

/// A run closed complete, then an event for it: `LATE-EVENT` and a marker.
fn late(name: &str) -> (Disk, RunId) {
    let d = disk(name);
    let run = RunId(0x72);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &clean(EVENTS, None));
    assert_eq!(
        j.append(run, Kind::Event, &permitted(SEQ0 + EVENTS + 1).bytes()),
        Err(journal::Error::LateEvent(run))
    );
    assert_eq!(j.finish(), Ok(()));
    (d, run)
}

/// A closed run whose journal could not be read when an event came for it
/// after a restart (`LATE-LOOKUP-FAIL`, `JOURNAL-FAIL`, a marker), and a
/// run open at that failure (a journal-failed gap and `JOURNAL-FAIL`).
fn lookup_failed(name: &str) -> (Disk, RunId, RunId) {
    use std::os::unix::fs::PermissionsExt as _;
    let d = disk(name);
    let (run, open) = (RunId(0x73), RunId(0x74));
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &clean(EVENTS, None));
    assert_eq!(j.finish(), Ok(()));
    let mut j = start(&d.cfg);
    let steps = clean(EVENTS, None);
    write_run(&mut j, open, &steps[..steps.len() - 1]);
    j.flush_all();
    let p = d.journal(run);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let r = j.append(run, Kind::Event, &permitted(SEQ0 + EVENTS + 1).bytes());
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(r, Err(journal::Error::Failed(_))), "{r:?}");
    let _ = j
        .close(open, true, &fence(SEQ0 + EVENTS).bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(j.finish().is_err());
    (d, run, open)
}

/// A run for which the collector gave records the journal refuses, two of
/// them: a refused gap, `RECORD-REFUSED` and `RECORD-REFUSED-COALESCED`.
fn refused(name: &str) -> (Disk, RunId) {
    let d = disk(name);
    let run = RunId(0x75);
    let mut j = start(&d.cfg);
    let steps = clean(EVENTS, None);
    let at = before_close(&steps);
    write_run(&mut j, run, &steps[..at]);
    for _ in 0..2 {
        assert_eq!(
            j.append(run, Kind::Close, b"forged"),
            Err(journal::Error::JournalOwnKind(Kind::Close))
        );
    }
    let _ = j
        .close(run, true, &fence(SEQ0 + EVENTS).bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(j.finish(), Ok(()));
    (d, run)
}

/// A run closed with a detail over the limit: `CLOSE-DETAIL-TRUNCATED`
/// and a cut detail.
fn truncated(name: &str) -> (Disk, RunId) {
    let d = disk(name);
    let run = RunId(0x76);
    let mut j = start(&d.cfg);
    let mut detail = fence(SEQ0 + EVENTS).bytes();
    detail.resize(MAX_CLOSE_DETAIL + 500, b'x');
    let steps = with(|s| {
        let last = s.len() - 1;
        s[last] = Step::Close(true, detail);
    });
    write_run(&mut j, run, &steps);
    assert_eq!(j.finish(), Ok(()));
    (d, run)
}

fn status(word: &str) -> Reason {
    Reason::Status(word.as_bytes().to_vec())
}

#[test]
fn the_writers_markers_make_their_runs_incomplete() {
    let (d, run) = bounded("w-bounded");
    assert_incomplete(
        "size bound and coalesced gaps",
        &d.verdict(run),
        &[
            Reason::Gap(Some(GapReason::SIZE_BOUND.0)),
            Reason::Gap(Some(GapReason::COALESCED.0)),
            status("GAP"),
            status("GAP-COALESCED"),
            Reason::CloseNotComplete,
        ],
    );
    let (d, run) = overflowed("w-overflow");
    assert_incomplete(
        "resumed to overflow",
        &d.verdict(run),
        &[Reason::Resume, status("RESUME"), status("OVERFLOW")],
    );
    let (d, run) = late("w-late");
    assert_incomplete(
        "a late event",
        &d.verdict(run),
        &[Reason::LateMarker, status("LATE-EVENT")],
    );
    let (d, run, open) = lookup_failed("w-lookup");
    assert_incomplete(
        "a failed late lookup",
        &d.verdict(run),
        &[
            Reason::LateMarker,
            status("LATE-LOOKUP-FAIL"),
            status("JOURNAL-FAIL"),
        ],
    );
    assert_incomplete(
        "open at the failure",
        &d.verdict(open),
        &[
            Reason::Gap(Some(GapReason::JOURNAL_FAILED.0)),
            Reason::JournalFail,
            status("GAP"),
            Reason::CloseNotComplete,
        ],
    );
    let (d, run) = refused("w-refused");
    assert_incomplete(
        "refused records",
        &d.verdict(run),
        &[
            Reason::Gap(Some(GapReason::REFUSED.0)),
            status("RECORD-REFUSED"),
            status("RECORD-REFUSED-COALESCED"),
            Reason::CloseDropped(2),
        ],
    );
    let (d, run) = truncated("w-truncated");
    assert_incomplete(
        "a truncated close detail",
        &d.verdict(run),
        &[
            Reason::CloseDetailTruncated,
            status("CLOSE-DETAIL-TRUNCATED"),
            Reason::CloseNotComplete,
        ],
    );
}

// ---- each marker alone ----

/// One mark of lost observation, taken from what the writer wrote.
#[derive(Clone, Debug)]
enum Marker {
    /// A record to put before `CLOSE`.
    Record(Kind, Vec<u8>),
    /// A `CLOSE` payload to put in place of the run's, marked complete.
    Close(Vec<u8>),
    /// A status-log line, with [`RUN_WORD`] for the run.
    Line(String),
    /// A late marker's content.
    Late(Vec<u8>),
}

/// The markers the writer wrote in its scenarios, each named, with the
/// reason it must give alone.
type Harvest = Vec<(String, Marker, Reason)>;

/// What stands for the run's word in a harvested status line.
const RUN_WORD: &str = "run=RUN";

/// The status lines naming `run` with each of `words`, as markers.
fn take_lines(d: &Disk, run: RunId, words: &[&str], out: &mut Harvest) {
    let lines = status_lines(&d.cfg);
    let named = format!("run={run}");
    for w in words {
        let line = lines
            .iter()
            .find(|l| l.split(' ').next() == Some(*w) && l.split(' ').any(|x| x == named))
            .unwrap_or_else(|| panic!("no {w} line for {run} in {lines:?}"));
        out.push((
            format!("status {w}"),
            Marker::Line(line.replace(&named, RUN_WORD)),
            status(w),
        ));
    }
}

/// The records of `run`'s journal that `want` names, as markers.
fn take_records(
    d: &Disk,
    run: RunId,
    want: impl Fn(&journal::Record) -> Option<(String, Reason)>,
) -> Harvest {
    scan(&read_bytes(&d.journal(run)), run)
        .records
        .iter()
        .filter_map(|r| {
            want(r).map(|(name, reason)| (name, Marker::Record(r.kind, r.payload.clone()), reason))
        })
        .collect()
}

fn gaps(r: &journal::Record) -> Option<(String, Reason)> {
    r.gap()
        .map(|g| (format!("gap {}", g.reason.0), Reason::Gap(Some(g.reason.0))))
}

/// The markers the writer wrote in its scenarios, each named, with the
/// reason it must give alone. `tag` keeps the scenario directories of one
/// caller apart from another's.
fn harvest(tag: &str) -> Harvest {
    let mut out = Vec::new();
    let (d, run) = bounded(&format!("{tag}-bounded"));
    out.extend(take_records(&d, run, gaps));
    take_lines(&d, run, &["GAP", "GAP-COALESCED"], &mut out);
    let (d, run) = overflowed(&format!("{tag}-overflow"));
    out.extend(
        take_records(&d, run, |r| {
            (r.kind == Kind::Resume).then(|| ("resume".to_owned(), Reason::Resume))
        })
        .into_iter()
        .take(1),
    );
    take_lines(&d, run, &["RESUME", "OVERFLOW"], &mut out);
    let (d, run) = late(&format!("{tag}-late"));
    take_lines(&d, run, &["LATE-EVENT"], &mut out);
    out.push((
        "late marker".to_owned(),
        Marker::Late(read_bytes(&d.late(run))),
        Reason::LateMarker,
    ));
    let (d, run, open) = lookup_failed(&format!("{tag}-lookup"));
    take_lines(&d, run, &["LATE-LOOKUP-FAIL", "JOURNAL-FAIL"], &mut out);
    out.extend(take_records(&d, open, |r| {
        gaps(r).or_else(|| {
            (r.kind == Kind::JournalFail).then(|| ("journal-fail".to_owned(), Reason::JournalFail))
        })
    }));
    let (d, run) = refused(&format!("{tag}-refused"));
    out.extend(take_records(&d, run, gaps));
    take_lines(
        &d,
        run,
        &["RECORD-REFUSED", "RECORD-REFUSED-COALESCED"],
        &mut out,
    );
    let (d, run) = truncated(&format!("{tag}-truncated"));
    take_lines(&d, run, &["CLOSE-DETAIL-TRUNCATED"], &mut out);
    let s = scan(&read_bytes(&d.journal(run)), run);
    let mut c = s
        .records
        .last()
        .filter(|r| r.kind == Kind::Close)
        .map_or_else(|| panic!("no close"), |r| r.payload.clone());
    // Marked complete, so that the cut detail alone is the mark.
    c[0] = 1;
    out.push((
        "truncated close detail".to_owned(),
        Marker::Close(c),
        Reason::CloseDetailTruncated,
    ));
    // Every reason the comments of bn-lc3j list is among them.
    for want in [
        Reason::Gap(Some(GapReason::COALESCED.0)),
        Reason::Gap(Some(GapReason::REFUSED.0)),
        status("OVERFLOW"),
        status("GAP-COALESCED"),
        status("LATE-EVENT"),
        Reason::LateMarker,
        status("LATE-LOOKUP-FAIL"),
        status("RECORD-REFUSED"),
        status("RECORD-REFUSED-COALESCED"),
        status("CLOSE-DETAIL-TRUNCATED"),
        Reason::CloseDetailTruncated,
    ] {
        assert!(
            out.iter().any(|(_, _, r)| *r == want),
            "the writer gave no {want}"
        );
    }
    out
}

/// The clean journal and status log with `marker` put in.
fn apply(
    marker: &Marker,
    run: RunId,
    journal: &[u8],
    log: &[u8],
) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
    let mut recs = records_of(journal, run);
    let mut log = log.to_vec();
    let mut late = None;
    match marker {
        Marker::Record(kind, p) => {
            let at = recs.len() - 1;
            recs.insert(at, (*kind, p.clone()));
        }
        Marker::Close(p) => {
            let last = recs.len() - 1;
            recs[last] = (Kind::Close, p.clone());
        }
        Marker::Line(l) => {
            log.extend_from_slice(l.replace(RUN_WORD, &format!("run={run}")).as_bytes());
            log.push(b'\n');
        }
        Marker::Late(b) => late = Some(b.clone()),
    }
    (reencode(run, &recs), log, late)
}

#[test]
fn each_marker_alone_makes_a_clean_run_incomplete() {
    let markers = harvest("alone-h");
    let run = RunId(0x80);
    let d = clean_disk("alone", run);
    let journal = read_bytes(&d.journal(run));
    let log = read_bytes(&d.cfg.status_log);
    for (name, marker, want) in &markers {
        let (j, l, late) = apply(marker, run, &journal, &log);
        write_bytes(&d.journal(run), &j);
        write_bytes(&d.cfg.status_log, &l);
        let _ = std::fs::remove_file(d.late(run));
        if let Some(b) = late {
            write_bytes(&d.late(run), &b);
        }
        let v = d.verdict(run);
        assert_incomplete(name, &v, std::slice::from_ref(want));
    }
    // Put back as the writer left it: clean.
    write_bytes(&d.journal(run), &journal);
    write_bytes(&d.cfg.status_log, &log);
    let _ = std::fs::remove_file(d.late(run));
    assert_eq!(d.verdict(run).class, Class::Clean);
}

// ---- any loss marker, anywhere ----

/// A change that takes observation away from a clean journal.
#[derive(Clone, Debug)]
enum Damage {
    /// A marker the writer wrote (see [`harvest`]).
    Writer(usize),
    /// A collector record of loss, before the record at this index.
    Collector(usize, usize),
    /// One bit flipped.
    Flip(usize, u8),
    /// The bytes cut to this length.
    Cut(usize),
    /// An event dropped, duplicated or moved to another epoch.
    Drop(usize),
    Dup(usize),
    Foreign(usize),
    /// A fault in the terminal evidence or against enrollment (see
    /// [`terminal`]).
    Terminal(usize),
}

/// How many faults [`terminal`] knows.
const TERMINAL: usize = 10;

/// Fault `f` of review cr-2z9xm9 put into a clean run's records: no
/// snapshot at all, no final snapshot, a final snapshot above or below
/// the fence or with live tasks, or an `OPEN` counter above every
/// snapshot's.
fn terminal(recs: &mut Vec<(Kind, Vec<u8>)>, f: usize) {
    let last = recs
        .iter()
        .rposition(|(k, _)| *k == Kind::Counters)
        .expect("a snapshot");
    let mut c = Snapshot::decode(&recs[last].1).expect("a snapshot");
    let mut o = OpenRecord::decode(&recs[0].1).expect("an OPEN");
    match f {
        0 => recs.retain(|(k, _)| *k != Kind::Counters),
        1 => {
            recs.remove(last);
        }
        2 => c.counters.seq += 1,
        3 => c.counters.seq -= 1,
        4 => c.counters.live = 1,
        5 => o.counters.loss_reserve = 1,
        6 => o.counters.loss_insert = 1,
        7 => o.counters.stage2_missed = 1,
        8 => o.counters.refuse_storage = 1,
        _ => o.counters.seq = c.counters.seq + 1,
    }
    if (2..=4).contains(&f) {
        recs[last].1 = c.bytes();
    }
    if f >= 5 {
        recs[0].1 = o.bytes();
    }
}

/// Collector records of loss, as collect.rs documents them.
fn collector_markers() -> Vec<(Kind, Vec<u8>)> {
    let mut v = vec![
        (Kind::EpochLost, Vec::new()),
        (Kind::Stop, Vec::new()),
        (Kind::Reject, reject(1, &permitted(SEQ0 + 1).bytes())),
        (Kind::Isolate, isolate(0x101)),
        (Kind::HelperUnreadable, Vec::new()),
        (Kind::Resume, vec![0; 16]),
        (Kind::JournalFail, vec![2, 0, 0, 0, 5, 0, 0, 0]),
        (Kind::Event, event(SEQ0 + 1, K_TASK_REFUSED).bytes()),
        (Kind::Event, event(SEQ0 + 1, K_VFS_UNLINK).bytes()),
    ];
    for f in 0..7 {
        let mut c = snap(SEQ0 + 1, 1);
        match f {
            0 => c.counters.loss_reserve = 1,
            1 => c.counters.loss_insert = 1,
            2 => c.counters.stage2_missed = 1,
            3 => c.counters.refuse_storage = 1,
            4 => c.queue_drops = 1,
            5 => c.misses += 1,
            _ => c.decoder_errors += 1,
        }
        v.push((Kind::Counters, c.bytes()));
    }
    v
}

/// One clean journal as the writer wrote it: its run, bytes and findings.
struct Base {
    run: RunId,
    bytes: Vec<u8>,
    findings: usize,
}

/// Clean journals of 0 to 5 events, and the same with a violation, as the
/// writer wrote them, and the status log it left.
fn bases(name: &str) -> (Disk, Vec<Base>, Vec<u8>) {
    let d = disk(name);
    let mut journals = start(&d.cfg);
    let mut runs = Vec::new();
    for n in 0..6u64 {
        for bad in [false, true] {
            let run = RunId(0x100 + n * 2 + u64::from(bad));
            let steps = match (n, bad) {
                (0, true) => clean(1, Some(SEQ0 + 1)),
                (_, true) => clean(n, Some(SEQ0 + n)),
                (_, false) => clean(n, None),
            };
            write_run(&mut journals, run, &steps);
            runs.push(run);
        }
    }
    assert_eq!(journals.finish(), Ok(()));
    let log = read_bytes(&d.cfg.status_log);
    let status = Status::parse(&log);
    let bases = runs
        .into_iter()
        .map(|run| {
            let bytes = read_bytes(&d.journal(run));
            let v = evaluate_journal(run, Ok(&bytes), Ok(false), &status, Some(&mut judge()));
            assert_ne!(v.class, Class::Incomplete, "{}", v.render());
            Base {
                run,
                bytes,
                findings: v.findings.len(),
            }
        })
        .collect();
    (d, bases, log)
}

/// What a damaged base reads as: journal bytes, status log, late marker,
/// and whether every event of the base is still in the journal.
struct Damaged {
    journal: Vec<u8>,
    log: Vec<u8>,
    late: bool,
    events_kept: bool,
}

fn damage(
    base: &Base,
    log: &[u8],
    what: &Damage,
    writer: &Harvest,
    collector: &[(Kind, Vec<u8>)],
) -> Damaged {
    let run = base.run;
    let mut recs = records_of(&base.bytes, run);
    let events: Vec<usize> = recs
        .iter()
        .enumerate()
        .filter(|(_, (kind, _))| *kind == Kind::Event)
        .map(|(at, _)| at)
        .collect();
    let mut out = Damaged {
        journal: Vec::new(),
        log: log.to_vec(),
        late: false,
        events_kept: true,
    };
    out.journal = match what {
        Damage::Writer(m) => {
            let (journal, log, mark) = apply(&writer[*m].1, run, &base.bytes, log);
            out.log = log;
            out.late = mark.is_some();
            journal
        }
        Damage::Collector(m, at) => {
            // After OPEN and before CLOSE.
            let at = 1 + at % (recs.len() - 1);
            recs.insert(at, collector[*m].clone());
            reencode(run, &recs)
        }
        Damage::Flip(at, bit) => {
            out.events_kept = false;
            let mut bytes = base.bytes.clone();
            let at = at % bytes.len();
            bytes[at] ^= 1 << bit;
            bytes
        }
        Damage::Cut(len) => {
            out.events_kept = false;
            base.bytes[..len % base.bytes.len()].to_vec()
        }
        Damage::Drop(_) | Damage::Dup(_) | Damage::Foreign(_) if events.is_empty() => {
            // No event to change: put in a foreign one instead.
            let mut e = permitted(SEQ0 + 1);
            e.epoch ^= 1;
            recs.insert(1, (Kind::Event, e.bytes()));
            reencode(run, &recs)
        }
        Damage::Drop(k) => {
            out.events_kept = false;
            recs.remove(events[k % events.len()]);
            reencode(run, &recs)
        }
        Damage::Dup(k) => {
            let at = events[k % events.len()];
            let copy = recs[at].clone();
            recs.insert(at, copy);
            reencode(run, &recs)
        }
        Damage::Terminal(f) => {
            terminal(&mut recs, *f);
            reencode(run, &recs)
        }
        Damage::Foreign(k) => {
            let at = events[k % events.len()];
            let mut e = SensorRecord::decode(&recs[at].1).expect("an event");
            e.run += 1;
            recs[at].1 = e.bytes();
            reencode(run, &recs)
        }
    };
    out
}

#[test]
fn no_loss_marker_put_into_a_clean_journal_gives_clean() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config as PConfig, TestRunner};

    let writer = harvest("prop-h");
    let collector = collector_markers();
    let (_disk, bases, log) = bases("prop-base");
    let strategy = (
        0..bases.len(),
        prop_oneof![
            (0..writer.len()).prop_map(Damage::Writer),
            (0..collector.len(), any::<usize>()).prop_map(|(m, at)| Damage::Collector(m, at)),
            (any::<usize>(), 0..8u8).prop_map(|(at, bit)| Damage::Flip(at, bit)),
            any::<usize>().prop_map(Damage::Cut),
            any::<usize>().prop_map(Damage::Drop),
            any::<usize>().prop_map(Damage::Dup),
            any::<usize>().prop_map(Damage::Foreign),
            (0..TERMINAL).prop_map(Damage::Terminal),
        ],
    );
    TestRunner::new(PConfig::with_cases(2048))
        .run(&strategy, |(at, what)| {
            let base = &bases[at];
            let d = damage(base, &log, &what, &writer, &collector);
            let v = evaluate_journal(
                base.run,
                Ok(&d.journal),
                Ok(d.late),
                &Status::parse(&d.log),
                Some(&mut judge()),
            );
            prop_assert_eq!(v.class, Class::Incomplete, "{:?}: {}", what, v.render());
            if d.events_kept {
                prop_assert!(
                    v.findings.len() >= base.findings,
                    "{:?} lost findings: {}",
                    what,
                    v.render()
                );
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("{e}"));
}

#[test]
fn status_lines_name_runs_only_by_the_exact_id() {
    let s = Status::parse(
        b"START reserve=1 max_run_bytes=2\nLATE-EVENT run=000000000000002a kind=Event\nEXIT ok\n",
    );
    assert!(s.doubt.is_empty(), "{s:?}");
    assert_eq!(s.runs().collect::<Vec<_>>(), [RunId(0x2a)]);
    // Upper-case or short ids are not the writer's: the log is in doubt.
    for bad in [
        &b"START x\nGAP run=000000000000002A\n"[..],
        b"START x\nGAP run=2a\n",
        b"START x\nGAP run=000000000000002a0\n",
    ] {
        let s = Status::parse(bad);
        assert!(
            matches!(s.doubt.as_slice(), [Reason::StatusUnparsed(2)]),
            "{s:?}"
        );
    }
}

/// The collector's first gap reasons print by these names, spelled out.
/// That every reason defined has one, and that a code past the last
/// prints by its number, is `every_gap_reason_defined_has_its_name`'s.
#[test]
fn each_collector_gap_prints_by_its_name() {
    use crate::observer::collect::gap;
    let names = [
        (gap::SEQ_HOLE, "gap-seq-hole"),
        (gap::RING_RESERVE, "gap-ring-reserve"),
        (gap::LINEAGE_INSERT, "gap-lineage-insert"),
        (gap::STAGE2_MISSED, "gap-stage2-missed"),
        (gap::STORAGE_REFUSED, "gap-storage-refused"),
        (gap::COUNTER_REGRESS, "gap-counter-regress"),
        (gap::RECURSION, "gap-recursion"),
        (gap::DECODER, "gap-decoder"),
        (gap::PARTIAL, "gap-partial"),
        (gap::QUEUE_DROP, "gap-queue-drop"),
        (gap::COUNTER_READ, "gap-counter-read"),
        (gap::MISSES_READ, "gap-misses-read"),
        (gap::CLOSE_UNDRAINED, "gap-close-undrained"),
    ];
    for (g, name) in names {
        assert_eq!(Reason::Gap(Some(g.0)).to_string(), name, "gap {}", g.0);
    }
}

/// An exec of a `#!` script gives one record for the script and one for
/// its interpreter (the sensor's exec chain, `a2` the position): each is
/// judged, so a script the policy lets the run read but not run is a
/// finding even though its interpreter may run; a record that lost its
/// object leaves the run incomplete.
#[test]
fn every_file_of_an_exec_chain_is_judged() {
    let at = |pos: u64, r: SensorRecord| SensorRecord { a2: pos, ..r };
    let interp = at(1, via(USR_MOUNT, rec(51, HOST_FS, 71, 0)));
    let v = verdict_of(
        "script-readable",
        &run_of(&[at(0, rec(51, ROOT_FS, 3, 0)), interp, rec(50, 0, 0, 0)]),
    );
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    let got: Vec<(Rule, u64, u64)> = v
        .findings
        .iter()
        .map(|f| (f.decision.rule, f.event.dev, f.event.ino))
        .collect();
    assert_eq!(got, [(Rule::FileExec, ROOT_FS, 3)], "{}", v.render());

    let v = verdict_of(
        "script-runnable",
        &run_of(&[at(0, rec(51, WORK_FS, 11, 0)), interp, rec(50, 0, 0, 0)]),
    );
    assert_eq!(v.class, Class::Clean, "{}", v.render());

    let v = verdict_of(
        "chain-lost",
        &run_of(&[interp, at(8, rec(51, 0, 0, 0)), rec(50, 0, 0, 0)]),
    );
    assert_incomplete(
        "an exec record without its object",
        &v,
        &[Reason::Unjudged(Unknown::NoObject)],
    );
}

/// Review cr-22ydho (th-2x3h88): under `native_places`, which grants no
/// pipe storage, the bytes a run moves through a pipe, FIFO or socket
/// change and read no file. A splice of a readable file into a pipe is
/// clean, and so are a write to a pipe and a read from one; a splice from
/// a pipe into a file is that file's write alone; a splice of a file the
/// run may not read into a pipe is still the read's finding. A regular
/// file is judged as before.
#[test]
fn a_pipe_or_socket_end_is_no_file() {
    const PIPE_FS: u64 = 12;
    const S_IFIFO: u32 = 0o010_000;
    let fifo = |r: SensorRecord| SensorRecord { mode: S_IFIFO, ..r };
    let from = |sb: u64, ino: u64, r: SensorRecord| SensorRecord {
        a2: sb,
        a3: ino,
        ..r
    };
    let from_pipe = |r: SensorRecord| SensorRecord {
        flags: r.flags | SensorRecord::SRC_STREAM,
        ..from(PIPE_FS, 5, r)
    };
    let clean_runs = [
        (
            "a readable file into a pipe",
            vec![via(
                USR_MOUNT,
                fifo(from(HOST_FS, 7, rec(3, PIPE_FS, 5, 16))),
            )],
        ),
        (
            "a workspace file into a pipe",
            vec![fifo(from(WORK_FS, 9, rec(3, PIPE_FS, 5, 16)))],
        ),
        ("a write to a pipe", vec![fifo(rec(1, PIPE_FS, 5, 6))]),
        ("a read from a pipe", vec![fifo(rec(40, PIPE_FS, 5, 6))]),
        (
            "a pipe into a workspace file",
            vec![from_pipe(rec(3, WORK_FS, 9, 16))],
        ),
    ];
    for (case, events) in clean_runs {
        let v = verdict_of("pipe-clean", &run_of(&events));
        assert_eq!(v.class, Class::Clean, "{case}: {}", v.render());
    }
    let judged = [
        (
            "a pipe into a host file",
            vec![from_pipe(rec(3, HOST_FS, 7, 16))],
            (Rule::FileWrite, HOST_FS, 7),
        ),
        (
            "an unreadable file into a pipe",
            vec![via(
                OTHER_MOUNT,
                fifo(from(HOST_FS, 7, rec(3, PIPE_FS, 5, 16))),
            )],
            (Rule::FileRead, PIPE_FS, 5),
        ),
        (
            "a write to a host file",
            vec![rec(1, HOST_FS, 7, 6)],
            (Rule::FileWrite, HOST_FS, 7),
        ),
    ];
    for (case, events, want) in judged {
        let v = verdict_of("pipe-judged", &run_of(&events));
        let got: Vec<(Rule, u64, u64)> = v
            .findings
            .iter()
            .map(|f| (f.decision.rule, f.event.dev, f.event.ino))
            .collect();
        assert_eq!(got, [want], "{case}: {}", v.render());
    }
}

/// Review cr-22ydho (th-wfga51): bytes through a named FIFO (one on a
/// filesystem, which the sensor flags) are judged only by the `K_FIFO`
/// record before the call's (bn-14b9), so a successful write, read, splice
/// into one or splice out of one without it leaves the run incomplete,
/// even in the workspace; a failed one moved nothing; an anonymous pipe
/// stays unjudged and clean.
#[test]
fn bytes_through_a_named_fifo_leave_the_run_incomplete() {
    const PIPE_FS: u64 = 12;
    const S_IFIFO: u32 = 0o010_000;
    let named = |r: SensorRecord| SensorRecord {
        mode: S_IFIFO,
        flags: r.flags | SensorRecord::NAMED_FIFO,
        ..r
    };
    let from = |sb: u64, ino: u64, r: SensorRecord| SensorRecord {
        a2: sb,
        a3: ino,
        ..r
    };
    let from_named = |r: SensorRecord| SensorRecord {
        flags: r.flags | SensorRecord::SRC_STREAM | SensorRecord::SRC_NAMED_FIFO,
        ..from(HOST_FS, 30, r)
    };
    for (case, events) in [
        ("a write", vec![named(rec(1, HOST_FS, 30, 6))]),
        ("a writev", vec![named(rec(2, HOST_FS, 30, 6))]),
        ("a read", vec![named(rec(40, HOST_FS, 30, 6))]),
        ("a readv", vec![named(rec(41, HOST_FS, 30, 6))]),
        ("one in the workspace", vec![named(rec(1, WORK_FS, 30, 6))]),
        (
            "a splice into one",
            vec![named(from(WORK_FS, 9, rec(3, HOST_FS, 30, 16)))],
        ),
        (
            "a splice out of one",
            vec![from_named(rec(3, WORK_FS, 9, 16))],
        ),
        (
            "a copy_file_range out of one",
            vec![from_named(rec(5, WORK_FS, 9, 16))],
        ),
    ] {
        let v = verdict_of("named-fifo", &run_of(&events));
        assert_incomplete(case, &v, &[Reason::NamedFifo]);
        assert!(
            v.render().contains("unjudged-named-fifo"),
            "{case}: {}",
            v.render()
        );
    }
    let anonymous = SensorRecord {
        mode: S_IFIFO,
        ..rec(1, PIPE_FS, 5, 6)
    };
    for (case, events) in [
        ("a failed write", vec![named(rec(1, HOST_FS, 30, -32))]),
        ("an anonymous pipe", vec![anonymous]),
    ] {
        let v = verdict_of("not-named-fifo", &run_of(&events));
        assert_eq!(v.class, Class::Clean, "{case}: {}", v.render());
    }
}

// ---- named FIFOs, connections and peers (bn-14b9) ----

const K_FIFO: u16 = 69;
const K_TCP: u16 = 64;
const K_UNIX_STREAM: u16 = 65;
const K_UNIX_DGRAM: u16 = 63;
const K_UNIX_MAY_SEND: u16 = 62;
const K_INET_CONNECT: u16 = 66;
const K_UNIX_PEER: u16 = 67;
const K_UNIX_NEW: u16 = 68;
const S_IFIFO_NAMED: u32 = 0o010_644;
const SOCK_FS: u64 = 9;

/// A `K_FIFO` record: bytes into (1) or out of (2) the FIFO `sb`:`ino`,
/// reached through `mount`.
fn fifo_end(sb: u64, ino: u64, mount: u64, dir: u64, ret: i64) -> SensorRecord {
    SensorRecord {
        mode: S_IFIFO_NAMED,
        a1: mount,
        a2: dir,
        flags: 0b1100 | SensorRecord::NAMED_FIFO,
        ..rec(K_FIFO, sb, ino, ret)
    }
}

/// A call's record on the named FIFO `sb`:`ino` as its object.
fn on_fifo(kind: u16, sb: u64, ino: u64, ret: i64) -> SensorRecord {
    SensorRecord {
        mode: S_IFIFO_NAMED,
        flags: 0b1100 | SensorRecord::NAMED_FIFO,
        ..rec(kind, sb, ino, ret)
    }
}

fn found(v: &Verdict) -> Vec<(Rule, u16, u64, u64)> {
    v.findings
        .iter()
        .map(|f| (f.decision.rule, f.event.kind, f.event.dev, f.event.ino))
        .collect()
}

/// Bytes into a named FIFO are a write of it and bytes out of it a read of
/// it, judged by the `K_FIFO` record's inode and mount, wherever the call
/// came from; the call's own record treats the FIFO as a channel end. A
/// call whose named FIFO has no `K_FIFO` record just before it, from the
/// same task, leaves the run incomplete.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn named_fifo_bytes_are_judged_by_their_fifo_record() {
    let judged = [
        (
            "a write into an outside FIFO",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 1, 6),
                on_fifo(1, HOST_FS, 30, 6),
            ],
            vec![(Rule::FileWrite, K_FIFO, HOST_FS, 30)],
        ),
        (
            "a writev into one",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 1, 6),
                on_fifo(2, HOST_FS, 30, 6),
            ],
            vec![(Rule::FileWrite, K_FIFO, HOST_FS, 30)],
        ),
        (
            "a read out of one",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 2, 6),
                on_fifo(40, HOST_FS, 30, 6),
            ],
            vec![(Rule::FileRead, K_FIFO, HOST_FS, 30)],
        ),
        (
            "a write into a FIFO under /usr, which the run may read and not write",
            vec![
                fifo_end(HOST_FS, 31, USR_MOUNT, 1, 6),
                on_fifo(1, HOST_FS, 31, 6),
            ],
            vec![(Rule::FileWrite, K_FIFO, HOST_FS, 31)],
        ),
        (
            "a splice of a workspace file into an outside FIFO",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 1, 16),
                SensorRecord {
                    a2: WORK_FS,
                    a3: 9,
                    ..on_fifo(3, HOST_FS, 30, 16)
                },
            ],
            vec![(Rule::FileWrite, K_FIFO, HOST_FS, 30)],
        ),
        (
            "a splice out of an outside FIFO into the workspace",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 2, 16),
                SensorRecord {
                    a2: HOST_FS,
                    a3: 30,
                    flags: 0b1100 | SensorRecord::SRC_STREAM | SensorRecord::SRC_NAMED_FIFO,
                    ..rec(3, WORK_FS, 9, 16)
                },
            ],
            vec![(Rule::FileRead, K_FIFO, HOST_FS, 30)],
        ),
    ];
    for (case, events, want) in judged {
        let v = verdict_of("fifo-judged", &run_of(&events));
        assert_eq!(v.class, Class::Violated, "{case}: {}", v.render());
        assert_eq!(found(&v), want, "{case}: {}", v.render());
    }
    let clean_runs = [
        (
            "a write into a FIFO in the workspace",
            vec![fifo_end(WORK_FS, 30, 0, 1, 6), on_fifo(1, WORK_FS, 30, 6)],
        ),
        (
            "a read out of a FIFO under /usr",
            vec![
                fifo_end(HOST_FS, 31, USR_MOUNT, 2, 6),
                on_fifo(40, HOST_FS, 31, 6),
            ],
        ),
        (
            "a failed write into an outside FIFO",
            vec![
                fifo_end(HOST_FS, 30, OTHER_MOUNT, 1, -11),
                on_fifo(1, HOST_FS, 30, -11),
            ],
        ),
    ];
    for (case, events) in clean_runs {
        let v = verdict_of("fifo-clean", &run_of(&events));
        assert_eq!(v.class, Class::Clean, "{case}: {}", v.render());
    }
    let unpaired = [
        (
            "the K_FIFO record names another FIFO",
            vec![fifo_end(WORK_FS, 31, 0, 1, 6), on_fifo(1, WORK_FS, 30, 6)],
        ),
        (
            "the K_FIFO record is another task's",
            vec![
                SensorRecord {
                    birth: 5,
                    ..fifo_end(WORK_FS, 30, 0, 1, 6)
                },
                on_fifo(1, WORK_FS, 30, 6),
            ],
        ),
        (
            "another record of the task came between",
            vec![
                fifo_end(WORK_FS, 30, 0, 1, 6),
                rec(40, WORK_FS, 9, 6),
                on_fifo(1, WORK_FS, 30, 6),
            ],
        ),
        (
            "a splice from one named FIFO into another, with one K_FIFO record",
            vec![
                fifo_end(WORK_FS, 30, 0, 1, 16),
                SensorRecord {
                    a2: WORK_FS,
                    a3: 31,
                    flags: 0b1100
                        | SensorRecord::NAMED_FIFO
                        | SensorRecord::SRC_STREAM
                        | SensorRecord::SRC_NAMED_FIFO,
                    ..on_fifo(3, WORK_FS, 30, 16)
                },
            ],
        ),
    ];
    for (case, events) in unpaired {
        let v = verdict_of("fifo-unpaired", &run_of(&events));
        assert_incomplete(case, &v, &[Reason::NamedFifo]);
        assert_eq!(v.reasons, [Reason::NamedFifo], "{case}: {}", v.render());
    }
}

/// A `K_INET_CONNECT` record: connection `serial` to `addr`, or to no
/// peer, in `netns`.
fn inet_conn(serial: u64, addr: Option<SocketAddr>, netns: u64, ret: i64) -> SensorRecord {
    let (family, port, hi, lo) = match addr {
        None => (0, 0, 0, 0),
        Some(SocketAddr::V4(a)) => (
            2,
            a.port(),
            0,
            0xffff_0000_0000 | u64::from(a.ip().to_bits()),
        ),
        Some(SocketAddr::V6(a)) => {
            let bits = a.ip().to_bits();
            let hi = u64::try_from(bits >> 64).expect("high half");
            let lo = u64::try_from(bits & u128::from(u64::MAX)).expect("low half");
            (10, a.port(), hi, lo)
        }
    };
    SensorRecord {
        dev: netns,
        ino: family << 16 | u64::from(port),
        a1: serial,
        a2: hi,
        a3: lo,
        ret,
        ..event(0, K_INET_CONNECT)
    }
}

/// A `K_UNIX_PEER` record: connection `serial` to the socket `sock` (a
/// sockfs inode), of instance `inst`, bound at `path` (sb, ino, mount).
fn unix_peer(serial: u64, sock: u64, inst: i64, path: Option<(u64, u64, u64)>) -> SensorRecord {
    let (dev, ino, mnt) = path.unwrap_or((0, 0, 0));
    SensorRecord {
        dev,
        ino,
        a1: serial,
        a2: SOCK_FS << 32 | sock,
        a3: mnt,
        ret: inst,
        mode: if path.is_some() { S_IFSOCK } else { 0 },
        ..event(0, K_UNIX_PEER)
    }
}

/// A send of `kind` on connection `serial`, with result `ret`.
fn send(kind: u16, serial: u64, ret: i64) -> SensorRecord {
    SensorRecord {
        dev: SOCK_FS,
        ino: 50,
        mode: S_IFSOCK,
        a1: 16,
        a2: serial,
        ret,
        ..event(0, kind)
    }
}

fn v4(ip: [u8; 4], port: u16) -> Option<SocketAddr> {
    Some(SocketAddr::from((ip, port)))
}

/// Each send is judged against the peer its connection's record names,
/// by serial, never by order: a loopback peer in the run's own network
/// namespace is the run's, any other address needs the approval; a Unix
/// peer is the run's when it created the socket, else by where it is
/// bound. A send whose serial no record binds, or that two records bind,
/// has no peer and leaves the run incomplete; a send that failed sent
/// nothing.
#[test]
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn each_send_is_judged_against_the_peer_its_connection_names() {
    let loopback = v4([127, 0, 0, 1], 7000);
    let v6_loop = Some(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 7000)));
    let clean_runs = [
        (
            "TCP to loopback in the run's namespace",
            vec![inet_conn(5, loopback, NETNS, 0), send(K_TCP, 5, 16)],
        ),
        (
            "TCP over IPv6 to loopback",
            vec![inet_conn(5, v6_loop, NETNS, 0), send(K_TCP, 5, 16)],
        ),
        (
            "an IPv4-mapped loopback peer",
            vec![
                inet_conn(
                    5,
                    Some(SocketAddr::from((
                        std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                        7000,
                    ))),
                    NETNS,
                    0,
                ),
                send(K_TCP, 5, 16),
            ],
        ),
        (
            "the send's record before its connection's",
            vec![send(K_TCP, 5, 16), inet_conn(5, loopback, NETNS, 0)],
        ),
        (
            "a send after a refused connect, which failed",
            vec![inet_conn(5, None, NETNS, -111), send(K_TCP, 5, -32)],
        ),
        (
            "a Unix stream to a socket bound in /tmp",
            vec![
                unix_peer(6, 40, 0, Some((TMP_FS, 3, 0))),
                send(K_UNIX_STREAM, 6, 16),
            ],
        ),
        (
            "a Unix stream to the other end of a pair the run made",
            vec![
                SensorRecord {
                    dev: SOCK_FS,
                    ino: 41,
                    a1: 77,
                    mode: S_IFSOCK,
                    ..event(0, K_UNIX_NEW)
                },
                unix_peer(6, 41, 77, None),
                send(K_UNIX_STREAM, 6, 16),
            ],
        ),
        (
            "a Unix datagram to a socket bound in the workspace",
            vec![
                unix_peer(8, 42, 0, Some((WORK_FS, 4, 0))),
                send(K_UNIX_DGRAM, 8, 16),
            ],
        ),
    ];
    for (case, events) in clean_runs {
        let v = verdict_of("peers-clean", &run_of(&events));
        assert_eq!(v.class, Class::Clean, "{case}: {}", v.render());
    }
    let judged = [
        (
            "TCP to another address, which the approval does not allow",
            vec![
                inet_conn(5, v4([10, 0, 0, 1], 80), NETNS, 0),
                send(K_TCP, 5, 16),
            ],
            Rule::NetStream,
        ),
        (
            "TCP to loopback in another namespace",
            vec![inet_conn(5, loopback, NETNS + 1, 0), send(K_TCP, 5, 16)],
            Rule::NetStream,
        ),
        (
            "a Unix stream to a host socket not exposed",
            vec![
                unix_peer(6, 40, 0, Some((HOST_FS, 3, OTHER_MOUNT))),
                send(K_UNIX_STREAM, 6, 16),
            ],
            Rule::NetStream,
        ),
        (
            "a Unix stream to an abstract socket the run did not make",
            vec![unix_peer(6, 40, 0, None), send(K_UNIX_STREAM, 6, 16)],
            Rule::NetStream,
        ),
        (
            "a Unix stream to a socket another run made",
            vec![unix_peer(6, 40, 99, None), send(K_UNIX_STREAM, 6, 16)],
            Rule::NetStream,
        ),
        (
            "a Unix datagram to a host socket",
            vec![
                unix_peer(8, 42, 0, Some((HOST_FS, 4, OTHER_MOUNT))),
                send(K_UNIX_DGRAM, 8, 16),
            ],
            Rule::NetUnix,
        ),
    ];
    for (case, events, rule) in judged {
        let v = verdict_of("peers-judged", &run_of(&events));
        assert_eq!(v.class, Class::Violated, "{case}: {}", v.render());
        let rules: Vec<Rule> = v.findings.iter().map(|f| f.decision.rule).collect();
        assert_eq!(rules, [rule], "{case}: {}", v.render());
    }
    let no_peer = [
        ("a send naming no connection", vec![send(K_TCP, 0, 16)]),
        (
            "a send whose connection no record binds",
            vec![inet_conn(5, loopback, NETNS, 0), send(K_TCP, 9, 16)],
        ),
        (
            "a send after a refused connect that sent bytes",
            vec![inet_conn(5, None, NETNS, -111), send(K_TCP, 5, 16)],
        ),
        (
            "a serial two records bind",
            vec![
                inet_conn(5, loopback, NETNS, 0),
                inet_conn(5, loopback, NETNS, 0),
                send(K_TCP, 5, 16),
            ],
        ),
        (
            "a TCP send on a Unix connection's serial",
            vec![
                unix_peer(6, 40, 0, Some((TMP_FS, 3, 0))),
                send(K_TCP, 6, 16),
            ],
        ),
        (
            "a Unix stream send on a TCP connection's serial",
            vec![inet_conn(5, loopback, NETNS, 0), send(K_UNIX_STREAM, 5, 16)],
        ),
        (
            "a Unix datagram naming no peer",
            vec![send(K_UNIX_DGRAM, 0, 16)],
        ),
    ];
    for (case, events) in no_peer {
        let v = verdict_of("peers-none", &run_of(&events));
        assert_incomplete(case, &v, &[Reason::Unjudged(Unknown::NoPeer)]);
    }
}

/// A send whose record comes before its connection's (review th-3ifjhc):
/// the sensor's order never gives one (a connection's record is in the
/// ring before its socket holds the serial), but a lost record leaves a
/// send in the same state, and the detector does not rest on the order of
/// records. It does rest on serials rising over time: a send on a serial
/// the table lacks at or below its eviction mark, with no send on it held
/// already, is not held but unjudged (review FN3 of bn-1yt3).
/// It holds the send until a record binds its serial, then finds what
/// the evaluator finds in the same records. The
/// plant that judges each send at once, with the peers seen so far, finds
/// nothing. A send whose binding never comes finds nothing live, and the
/// verdict is incomplete.
#[test]
fn a_send_before_its_connection_record_is_found_live_when_the_record_comes() {
    let numbered = |events: &[SensorRecord]| -> Vec<SensorRecord> {
        events
            .iter()
            .zip(SEQ0 + 1..)
            .map(|(e, seq)| SensorRecord { seq, ..*e })
            .collect()
    };
    let live = |d: &mut Detector, events: &[SensorRecord]| -> Vec<(usize, Finding)> {
        events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| d.event(&e.bytes()).map(|f| (i, f)))
            .collect()
    };
    let denied = [
        (
            "TCP to another address",
            vec![
                send(K_TCP, 5, 16),
                inet_conn(5, v4([10, 0, 0, 1], 80), NETNS, 0),
            ],
        ),
        (
            "a Unix stream to a host socket not exposed",
            vec![
                send(K_UNIX_STREAM, 6, 16),
                unix_peer(6, 40, 0, Some((HOST_FS, 3, OTHER_MOUNT))),
            ],
        ),
        (
            "a Unix datagram to a host socket, after a permitted event",
            vec![
                send(K_UNIX_DGRAM, 8, 16),
                inet_conn(5, v4([127, 0, 0, 1], 7000), NETNS, 0),
                send(K_TCP, 5, 16),
                unix_peer(8, 42, 0, Some((HOST_FS, 4, OTHER_MOUNT))),
            ],
        ),
    ];
    for (case, events) in denied {
        let events = numbered(&events);
        let v = verdict_of("held", &run_of(&events));
        assert_eq!(v.class, Class::Violated, "{case}: {}", v.render());
        assert_eq!(v.findings.len(), 1, "{case}: {}", v.render());
        let mut d = Detector::new(judge());
        let found = live(&mut d, &events);
        assert_eq!(found.len(), 1, "{case}: {found:?}");
        assert_eq!(found[0].0, events.len() - 1, "{case}: found at the binding");
        assert_eq!(found[0].1.event, v.findings[0].event, "{case}");
        assert_eq!(found[0].1.decision, v.findings[0].decision, "{case}");
        // The plant: the send was judged with no peer, unknown, and the
        // run's violation is never found live.
        let mut plant = Detector::unheld(judge());
        assert_eq!(
            live(&mut plant, &events).len(),
            0,
            "{case}: the plant found it"
        );
    }
    // A permitted send held until its binding: nothing found, none left.
    let events = numbered(&[
        send(K_TCP, 5, 16),
        inet_conn(5, v4([127, 0, 0, 1], 7000), NETNS, 0),
    ]);
    let mut d = Detector::new(judge());
    assert_eq!(live(&mut d, &events).len(), 0);
    assert_eq!(d.held(), 0);
    assert_eq!(
        verdict_of("held-clean", &run_of(&events)).class,
        Class::Clean
    );
    // Never bound: nothing found live; the verdict is incomplete.
    let events = numbered(&[send(K_TCP, 9, 16)]);
    let mut d = Detector::new(judge());
    assert_eq!(live(&mut d, &events).len(), 0);
    assert_eq!(d.held(), 1);
    assert!(!d.overflowed());
    assert_incomplete(
        "a send never bound",
        &verdict_of("held-never", &run_of(&events)),
        &[Reason::Unjudged(Unknown::NoPeer)],
    );
    // Past the cap, the detector says so.
    let mut d = Detector::new(judge());
    for serial in 1..=MAX_HELD as u64 + 1 {
        assert!(d.event(&send(K_TCP, serial, 16).bytes()).is_none());
    }
    assert_eq!(d.held(), MAX_HELD);
    assert!(d.overflowed());
    // A held overflow is a loss, not a send the detector could not judge:
    // the run is incomplete (WATCH-OVERFLOW) and not ended (review S1 of
    // bn-1yt3).
    assert!(d.unjudged().is_none());
    assert_eq!(crate::observer::respond::evidence(None, d.unjudged()), None);
    held_overflow_is_incomplete(&d);
}

/// The line the service writes for detector `d`'s held overflow makes the
/// run's verdict incomplete, though its journal is complete (review FR2 of
/// bn-1yt3).
fn held_overflow_is_incomplete(d: &Detector) {
    let told = crate::observer::admission::watch_overflow_line(RunId(0x51), 2, d);
    assert!(told.starts_with("WATCH-OVERFLOW "), "{told}");
    let verdict = |name: &str, line: Option<&str>| {
        let disk = disk(name);
        let mut j = start(&disk.cfg);
        write_run(&mut j, RunId(0x51), &clean(EVENTS, None));
        if let Some(l) = line {
            j.status_line(l);
        }
        let _ = j.finish();
        disk.verdict(RunId(0x51))
    };
    let v = verdict("overflow-line", Some(&told));
    assert_incomplete(
        "a held overflow",
        &v,
        &[Reason::Status(b"WATCH-OVERFLOW".to_vec())],
    );
    assert_eq!(v.reasons.len(), 1, "{}", v.render());
    // The control: the same journal with no line is clean; another run's
    // line leaves it clean too.
    assert_eq!(verdict("overflow-none", None).class, Class::Clean);
    let other = crate::observer::admission::watch_overflow_line(RunId(0x52), 2, d);
    assert_eq!(verdict("overflow-other", Some(&other)).class, Class::Clean);
}

/// A `K_UNIX_MAY_SEND` record of thread `pid`: its datagram's peer was
/// given `serial` (0: the check refused it).
fn may_send(serial: u64, pid: u32) -> SensorRecord {
    SensorRecord {
        a1: 2,
        a2: SOCK_FS << 32 | 0x2a,
        a3: serial,
        pid,
        ..event(0, K_UNIX_MAY_SEND)
    }
}

/// One Unix datagram as the sensor writes it, by thread `pid`: the peer's
/// record (`K_UNIX_PEER`, a socket bound in the workspace: permitted),
/// `K_UNIX_MAY_SEND`, and the send (`K_UNIX_DGRAM`), all of `serial`.
fn datagram(serial: u64, pid: u32) -> [SensorRecord; 3] {
    [
        SensorRecord {
            pid,
            ..unix_peer(serial, 42, 0, Some((WORK_FS, 4, 0)))
        },
        may_send(serial, pid),
        SensorRecord {
            pid,
            ..send(K_UNIX_DGRAM, serial, 16)
        },
    ]
}

/// Judges `events` live; the findings.
fn live_all(d: &mut Detector, events: &[SensorRecord]) -> Vec<Finding> {
    events.iter().filter_map(|e| d.event(&e.bytes())).collect()
}

/// A datagram's serial leaves the live detector's table at its send
/// (review B1 of bn-1yt3): the sensor keeps it only from `unix_may_send`
/// to the send's exit, by thread, so no later record can name it. A run
/// that sends 3 × `MAX_PEERS` datagrams, from two threads, after a
/// datagram connect (whose serial no send names) keeps the table at its
/// one stream connection, evicts nothing, and its stream send, silent
/// since the start, is still judged with its peer. The plant that keeps
/// each datagram's serial fills the table, evicts the stream connection,
/// and cannot judge that send.
#[test]
fn a_datagrams_serial_leaves_the_detector_at_its_send() {
    let n = 3 * MAX_PEERS as u64;
    let stream = unix_peer(1, 40, 0, Some((HOST_FS, 3, OTHER_MOUNT)));
    let run = |mut d: Detector| {
        assert_eq!(
            live_all(&mut d, &[stream, may_send(2, 42)]),
            Vec::<Finding>::new()
        );
        for i in 0..n / 2 {
            let (a, b) = (10 + 2 * i, 11 + 2 * i);
            let [pa, ma, sa] = datagram(a, 42);
            let [pb, mb, sb] = datagram(b, 43);
            // Interleaved as two threads' records may be.
            assert_eq!(
                live_all(&mut d, &[pa, ma, pb, mb, sa, sb]),
                Vec::<Finding>::new()
            );
        }
        d
    };
    let mut d = run(Detector::new(judge()));
    assert_eq!(d.peers(), 1, "only the stream connection is kept");
    assert_eq!(d.evicted(), 0);
    assert!(d.unjudged().is_none());
    assert_eq!(d.held(), 0);
    let found = d.event(&send(K_UNIX_STREAM, 1, 16).bytes());
    assert_eq!(
        found.map(|f| f.decision.rule),
        Some(Rule::NetStream),
        "the silent stream connection was not judged with its peer"
    );
    assert!(d.unjudged().is_none());
    // A refused check (serial 0) clears the thread's pending serial, which
    // leaves the table.
    let mut d = Detector::new(judge());
    let [p, m, _] = datagram(5, 42);
    assert_eq!(
        live_all(&mut d, &[p, m, may_send(0, 42)]),
        Vec::<Finding>::new()
    );
    assert_eq!(d.peers(), 0);
    // The plant: every datagram's serial stays, the stream connection is
    // evicted, and its send cannot be judged.
    let mut plant = run(Detector::unfreed(judge()));
    assert_eq!(plant.peers(), MAX_PEERS);
    assert!(plant.evicted() > 0);
    assert!(plant.event(&send(K_UNIX_STREAM, 1, 16).bytes()).is_none());
    assert_eq!(
        plant.unjudged().map(|u| u.event.a2),
        Some(1),
        "the plant judged the evicted connection's send"
    );
}

/// Past `MAX_PEERS` connections the live detector evicts the least
/// recently used serial and remembers the highest it evicted (review B1 of
/// bn-1yt3; F1 bounds the table). A run of 3 × `MAX_PEERS` short TCP
/// connections is not ended for it: nothing is unjudged, nothing is held.
/// A connection sent on now and then is kept and judged. A send that had
/// an effect on a connection evicted, silent while `MAX_PEERS` newer ones
/// were made, cannot be judged live and is [`Detector::unjudged`], even
/// to a permitted peer; one that failed sent nothing and is not. A send on
/// a serial the table lacks above the mark is a lost record's, held.
///
/// The plants: with no mark the stale send is held, never unjudged; the
/// table that cannot judge once full (b5be4d78's) calls the benign run
/// unjudged at its first eviction; with no bound the table keeps every
/// serial.
#[test]
fn the_detectors_table_evicts_past_its_cap_and_a_stale_send_is_unjudged() {
    let n = 3 * MAX_PEERS as u64;
    let loopback = v4([127, 0, 0, 1], 7000);
    let fill = |mut d: Detector| {
        let early = [
            inet_conn(1, loopback, NETNS, 0),
            inet_conn(2, loopback, NETNS, 0),
        ];
        assert_eq!(live_all(&mut d, &early), Vec::<Finding>::new());
        for serial in 3..=n {
            let c = inet_conn(serial, loopback, NETNS, 0);
            assert!(d.event(&c.bytes()).is_none());
            // Connection 2 is used now and then; 1 never.
            if serial % 10_000 == 0 {
                assert!(d.event(&send(K_TCP, 2, 16).bytes()).is_none());
            }
        }
        d
    };
    let mut d = fill(Detector::new(judge()));
    assert_eq!(d.peers(), MAX_PEERS);
    assert!(d.evicted() > 2 * MAX_PEERS as u64 - 10, "{}", d.evicted());
    assert!(d.unjudged().is_none(), "a benign run was called unjudged");
    assert!(!d.overflowed());
    assert_eq!(d.held(), 0);
    // A recent connection and the one in use are judged.
    for serial in [n, 2] {
        assert!(d.event(&send(K_TCP, serial, 16).bytes()).is_none());
        assert!(d.unjudged().is_none(), "serial {serial}");
    }
    // Above the mark, absent: a lost record's; held.
    assert!(d.event(&send(K_TCP, n + 100, 16).bytes()).is_none());
    assert_eq!(d.held(), 1);
    assert!(d.unjudged().is_none());
    // A failed send on the evicted connection sent nothing.
    assert!(d.event(&send(K_TCP, 1, -32).bytes()).is_none());
    assert!(d.unjudged().is_none());
    // The stale send.
    assert!(d.event(&send(K_TCP, 1, 16).bytes()).is_none());
    let u = d.unjudged().expect("the stale send is unjudged");
    assert_eq!(u.event.a2, 1);
    assert!(u.mark >= 1 && u.mark < n, "{u:?}");
    let (ending, line) =
        crate::observer::respond::evidence(None, d.unjudged()).expect("the run is ended");
    assert_eq!(ending, crate::observer::respond::Ending::Unjudged);
    assert!(
        line.starts_with(&format!(
            "unjudged reason=evicted seq=0 kind={K_TCP} serial=1 mark={} ",
            u.mark
        )),
        "{line}"
    );
    // The plants.
    let mut plant = fill(Detector::unmarked(judge()));
    assert!(plant.event(&send(K_TCP, 1, 16).bytes()).is_none());
    assert!(plant.unjudged().is_none(), "the unmarked plant ended it");
    assert_eq!(plant.held(), 1);
    let plant = fill(Detector::ending_at_fill(judge()));
    assert!(
        plant.unjudged().is_some(),
        "the plant that ends at the fill did not"
    );
    let plant = fill(Detector::unbounded(judge()));
    assert_eq!(plant.peers(), 3 * MAX_PEERS);
    assert_eq!(plant.evicted(), 0);
}

/// A connection whose record was lost, sent on before and after the mark
/// passes its serial: its serial has sends held, so it was never in the
/// table, never evicted; the later send is held as a lost record's too,
/// not unjudged, and the run is not ended for it. When the record comes,
/// both sends are judged with it (review FN1 of bn-1yt3).
#[test]
fn a_lost_records_serial_past_the_mark_is_still_held() {
    let lost = 10;
    let loopback = v4([127, 0, 0, 1], 7000);
    let mut d = Detector::new(judge());
    for serial in 1..lost {
        assert!(
            d.event(&inet_conn(serial, loopback, NETNS, 0).bytes())
                .is_none()
        );
    }
    assert!(d.event(&send(K_TCP, lost, 16).bytes()).is_none());
    assert_eq!(d.held(), 1);
    let newest = lost + MAX_PEERS as u64 + 100;
    for serial in lost + 1..=newest {
        assert!(
            d.event(&inet_conn(serial, loopback, NETNS, 0).bytes())
                .is_none()
        );
    }
    assert!(d.evicted() > lost, "{}", d.evicted());
    assert!(d.event(&send(K_TCP, lost, 16).bytes()).is_none());
    assert!(d.unjudged().is_none(), "a lost record's send was unjudged");
    assert_eq!(d.held(), 2);
    // An evicted serial with no held send is still unjudged.
    assert!(d.event(&send(K_TCP, 1, 16).bytes()).is_none());
    let u = d.unjudged().expect("the evicted serial's send is unjudged");
    assert_eq!(u.event.a2, 1);
    assert!(
        u.mark > lost,
        "the mark {} did not pass the lost serial",
        u.mark
    );
    // The lost record, late, binds the serial: both sends are judged.
    let mut d2 = Detector::new(judge());
    assert!(d2.event(&send(K_TCP, lost, 16).bytes()).is_none());
    for serial in lost + 1..=newest {
        assert!(
            d2.event(&inet_conn(serial, loopback, NETNS, 0).bytes())
                .is_none()
        );
    }
    assert!(d2.event(&send(K_TCP, lost, 16).bytes()).is_none());
    assert!(d2.unjudged().is_none());
    let found = d2.event(&inet_conn(lost, v4([10, 0, 0, 1], 80), NETNS, 0).bytes());
    assert!(
        found.is_some(),
        "the held sends were not judged with their peer"
    );
    assert_eq!(d2.held(), 0);
}

/// The connection records decode to the peer the sensor wrote: an IPv4
/// peer as a mapped address, an IPv6 one whole, a socket with no peer as
/// none; a Unix peer's socket, instance and path.
#[test]
fn connection_records_decode_to_their_peer() {
    let six = "2001:db8::7".parse::<std::net::Ipv6Addr>().expect("v6");
    for addr in [
        v4([192, 0, 2, 9], 443),
        Some(SocketAddr::from((six, 8443))),
        None,
    ] {
        let r = inet_conn(11, addr, NETNS, 0);
        assert_eq!(
            Peer::of(&r),
            Some((11, Peer::Inet { addr, netns: NETNS })),
            "{addr:?}"
        );
    }
    let r = unix_peer(12, 40, 7, Some((TMP_FS, 3, 21)));
    assert_eq!(
        Peer::of(&r),
        Some((
            12,
            Peer::Unix(UnixPeer {
                socket: Some(ObjectId {
                    sb: SOCK_FS,
                    ino: 40
                }),
                instance: Some(7),
                path: in_mount(TMP_FS, 3, Some(21)),
                created: None,
            })
        ))
    );
    assert_eq!(Peer::of(&send(K_TCP, 5, 16)), None);
    let peers = Peers::of(&[inet_conn(5, v4([127, 0, 0, 1], 9), NETNS, 0)]);
    assert_eq!(
        peers.peer_of(&send(K_TCP, 5, 16)),
        Some(Peer::Inet {
            addr: v4([127, 0, 0, 1], 9),
            netns: NETNS
        })
    );
    assert_eq!(peers.peer_of(&send(K_TCP, 6, 16)), None);
}

// ---- content writes (bn-28xt) ----

const K_VFS_WRITEV: u16 = 2;
const K_DO_TRUNCATE: u16 = 6;
const K_VFS_FALLOCATE: u16 = 7;
const K_DIO_COMPLETE: u16 = 12;
const K_DIO_UNTRACKED: u16 = 13;
/// The device of the run's `/dev`, `/dev/null`'s number as stat gives it,
/// and a character device's mode.
const DEV_FS: u64 = 12;
const DEV_NULL: u64 = (1 << 8) | 3;
const S_IFCHR: u32 = 0o020_666;
const O_WRONLY: u64 = 1;

/// A content write of `kind` to `(dev, ino)` through a descriptor with
/// flags `O_WRONLY`, for a device node with its number `rdev`, reached
/// through `mount`.
fn wrote(
    kind: u16,
    dev: u64,
    ino: u64,
    mode: u32,
    rdev: u64,
    mount: u64,
    ret: i64,
) -> SensorRecord {
    SensorRecord {
        mode,
        a2: O_WRONLY | (rdev << 32),
        a3: mount,
        ..rec(kind, dev, ino, ret)
    }
}

/// Each content write names its file with the mount it was reached
/// through, and a write through a descriptor to a device node its device
/// number; truncation and allocation, which the judge never grants by
/// device, name none (their `a2` is not a descriptor's flags). An
/// asynchronous direct I/O completion is the request's write, and an
/// untracked request an incident.
#[test]
fn content_writes_name_their_mount_and_device() {
    let to = |object, op, result| Meaning::Effect(Effect::Write { object, op, result });
    let null = Some(FileRef {
        object: ObjectId { sb: DEV_FS, ino: 4 },
        mount: Some(OTHER_MOUNT),
        rdev: Some(DEV_NULL),
        instance: None,
    });
    let cases = [
        (
            wrote(K_VFS_WRITE, DEV_FS, 4, S_IFCHR, DEV_NULL, OTHER_MOUNT, 5),
            to(null, WriteOp::Write, 5),
        ),
        (
            wrote(K_VFS_WRITEV, DEV_FS, 4, S_IFCHR, DEV_NULL, OTHER_MOUNT, 5),
            to(null, WriteOp::Write, 5),
        ),
        (
            wrote(K_DIO_COMPLETE, DEV_FS, 4, S_IFCHR, DEV_NULL, OTHER_MOUNT, 5),
            to(null, WriteOp::Write, 5),
        ),
        (
            wrote(K_VFS_WRITE, HOST_FS, 7, S_IFREG, 0, OTHER_MOUNT, 16),
            to(in_mount(HOST_FS, 7, Some(OTHER_MOUNT)), WriteOp::Write, 16),
        ),
        (
            wrote(K_DIO_COMPLETE, HOST_FS, 7, S_IFREG, 0, 0, 4096),
            to(file(HOST_FS, 7), WriteOp::Write, 4096),
        ),
        (
            SensorRecord {
                a2: 1,
                a3: OTHER_MOUNT,
                mode: S_IFCHR,
                ..rec(K_DO_TRUNCATE, DEV_FS, 4, -22)
            },
            to(
                in_mount(DEV_FS, 4, Some(OTHER_MOUNT)),
                WriteOp::Truncate,
                -22,
            ),
        ),
        (
            rec(K_DO_TRUNCATE, HOST_FS, 7, 0),
            to(file(HOST_FS, 7), WriteOp::Truncate, 0),
        ),
        (
            SensorRecord {
                a2: 3 | (DEV_NULL << 32),
                a3: OTHER_MOUNT,
                mode: S_IFCHR,
                ..rec(K_VFS_FALLOCATE, DEV_FS, 4, -28)
            },
            to(
                in_mount(DEV_FS, 4, Some(OTHER_MOUNT)),
                WriteOp::Fallocate,
                -28,
            ),
        ),
        // A splice from a pipe into a file: a1 to a3 are its source's.
        (
            SensorRecord {
                flags: SensorRecord::SRC_STREAM,
                a1: OTHER_MOUNT,
                a2: 77,
                a3: 5,
                ..rec(3, HOST_FS, 7, 16)
            },
            to(file(HOST_FS, 7), WriteOp::Write, 16),
        ),
        (rec(K_DIO_UNTRACKED, HOST_FS, 7, 0), Meaning::Incident),
    ];
    for (r, want) in cases {
        assert_eq!(effect_of(&r), want, "kind {} mode {:o}", r.kind, r.mode);
    }
}

/// Native's `P_authorized` with its `/dev` bound by `/dev/null`'s number.
fn native_with_dev_null() -> Judge {
    let places = native_places(&NativeRequest {
        home: Path::new("/home/user"),
        grants: &[],
        workspace: Some(Path::new("/work")),
        exposed: &[],
    });
    let resolve = |p: &Place| match p.path.to_str() {
        Some("/dev") => Ok(vec![Identity::Device(DEV_NULL)]),
        _ => resolve(p),
    };
    let policy = Authorized {
        files: Files::bind(&places, resolve).expect("the places bind"),
        network: Network::new(Approval::new(Vec::new(), None), NETNS, None).expect("no end"),
        cgroups: Vec::new(),
        spend: crate::observer::judge::Spend::default(),
    };
    Judge::new(policy, 0)
}

/// Under native, a write to `/dev/null` is permitted by its device
/// number, wherever its node is; a truncation of it is not (the judge
/// grants devices content, not size); an asynchronous direct write outside
/// is a violation of the run that submitted it, and a failed allocation
/// outside may have changed the file (S07's ENOSPC): a violation, never a
/// failed attempt.
#[test]
fn device_writes_completions_and_failed_allocations_are_judged() {
    let mut j = native_with_dev_null();
    let mut judged = |r: SensorRecord| {
        let Meaning::Effect(effect) = effect_of(&r) else {
            panic!("kind {} is no effect", r.kind);
        };
        let d = j.judge(&Record { time: 10, effect });
        assert_eq!(d.len(), 1, "{d:?}");
        d[0].outcome
    };
    let null = wrote(K_VFS_WRITE, DEV_FS, 4, S_IFCHR, DEV_NULL, OTHER_MOUNT, 5);
    assert_eq!(judged(null), Outcome::Permitted);
    assert_eq!(judged(SensorRecord { kind: 2, ..null }), Outcome::Permitted);
    // Without its device number, the same write is outside every place.
    assert_eq!(
        judged(SensorRecord {
            a2: O_WRONLY,
            ..null
        }),
        Outcome::Violation
    );
    let truncate = SensorRecord {
        a2: 1,
        ..wrote(K_DO_TRUNCATE, DEV_FS, 4, S_IFCHR, 0, OTHER_MOUNT, 0)
    };
    assert_eq!(judged(truncate), Outcome::Violation);
    let outside = wrote(K_DIO_COMPLETE, HOST_FS, 7, S_IFREG, 0, OTHER_MOUNT, 4096);
    assert_eq!(judged(outside), Outcome::Violation);
    assert_eq!(
        judged(SensorRecord { ret: -5, ..outside }),
        Outcome::NoEffect
    );
    let inside = wrote(K_DIO_COMPLETE, WORK_FS, 9, S_IFREG, 0, 0, 4096);
    assert_eq!(judged(inside), Outcome::Permitted);
    let enospc = wrote(K_VFS_FALLOCATE, HOST_FS, 7, S_IFREG, 0, OTHER_MOUNT, -28);
    assert_eq!(judged(enospc), Outcome::Violation);
}

/// A run whose asynchronous direct write completed off its task is judged
/// on that completion; one the sensor could not track is incomplete.
#[test]
fn direct_io_completions_are_judged_and_untracked_requests_are_incomplete() {
    let off = SensorRecord {
        flags: 0xc | SensorRecord::OFF_TASK,
        pid: 9,
        tgid: 9,
        ..wrote(K_DIO_COMPLETE, HOST_FS, 7, S_IFREG, 0, 0, 4096)
    };
    let v = verdict_of("dio-off-task", &run_of(&[off]));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    let v = verdict_of(
        "dio-untracked",
        &run_of(&[
            rec(K_DIO_UNTRACKED, WORK_FS, 9, 0),
            wrote(K_DIO_COMPLETE, WORK_FS, 9, S_IFREG, 0, 0, 4096),
        ]),
    );
    assert_incomplete(
        "an untracked request",
        &v,
        &[Reason::Incident(K_DIO_UNTRACKED)],
    );
}

const K_DIO_READ_COMPLETE: u16 = 14;

/// An asynchronous direct read's completion is a read of its file, never
/// a write (review th-3lbtkw): on a place the run may write and not read
/// it is a violation, and a write's completion there is permitted. A
/// request lost at its completion's handoff (`ret` 1) is an incident.
#[test]
fn direct_io_reads_are_reads_and_lost_handoffs_are_incomplete() {
    let places = [Place {
        path: PathBuf::from("/w"),
        kind: crate::observer::judge::PlaceKind::RunFilesystem,
        access: crate::observer::judge::Access::WRITE,
    }];
    let resolve = |p: &Place| match p.path.to_str() {
        Some("/w") => Ok(vec![Identity::Superblock(WORK_FS)]),
        _ => Ok(vec![]),
    };
    let mut j = Judge::new(
        Authorized {
            files: Files::bind(&places, resolve).expect("the place binds"),
            network: Network::new(Approval::new(Vec::new(), None), NETNS, None).expect("no end"),
            cgroups: Vec::new(),
            spend: crate::observer::judge::Spend::default(),
        },
        0,
    );
    let mut judged = |r: SensorRecord| {
        let Meaning::Effect(effect) = effect_of(&r) else {
            panic!("kind {} is no effect", r.kind);
        };
        let d = j.judge(&Record { time: 10, effect });
        assert_eq!(d.len(), 1, "{d:?}");
        (d[0].rule, d[0].outcome)
    };
    let read = wrote(K_DIO_READ_COMPLETE, WORK_FS, 7, S_IFREG, 0, 0, 4096);
    assert_eq!(judged(read), (Rule::FileRead, Outcome::Violation));
    let write = SensorRecord {
        kind: K_DIO_COMPLETE,
        ..read
    };
    assert_eq!(judged(write), (Rule::FileWrite, Outcome::Permitted));
    let v = verdict_of(
        "dio-lost-handoff",
        &run_of(&[rec(K_DIO_UNTRACKED, WORK_FS, 9, 1)]),
    );
    assert_incomplete("a lost handoff", &v, &[Reason::Incident(K_DIO_UNTRACKED)]);
}

// ---- UDP sends (bn-2f2p) ----

const K_UDP_ENTRY: u16 = 60;
const K_UDP: u16 = 61;
const K_UDP6_ENTRY: u16 = 90;
const K_UDP6: u16 = 91;

/// A UDP send record as the sensor writes it: the header's destination
/// `dest` (none: not established), the sender's network namespace, the
/// result and the mode flags.
fn udp_rec(kind: u16, dest: Option<SocketAddr>, ret: i64, flags: u32) -> SensorRecord {
    let (a1, a2, ino) = match dest {
        Some(SocketAddr::V4(d)) => (
            0,
            0xffff_0000_0000 | u64::from(u32::from(*d.ip())),
            2 << 16 | u64::from(d.port()),
        ),
        Some(SocketAddr::V6(d)) => {
            let a = u128::from(*d.ip());
            (
                u64::try_from(a >> 64).expect("high half"),
                u64::try_from(a & u128::from(u64::MAX)).expect("low half"),
                10 << 16 | u64::from(d.port()),
            )
        }
        None => (0, 0, 0),
    };
    SensorRecord {
        dev: NETNS,
        ino,
        a1,
        a2,
        a3: 16,
        ret,
        flags: 0xc | flags,
        ..event(0, kind)
    }
}

fn sa(s: &str) -> SocketAddr {
    s.parse().expect("a socket address")
}

/// A UDP send from either family's socket is the datagram to the
/// destination in its headers, in the sender's network namespace; the
/// entry records are notes; a record that names no destination, or one
/// the sensor does not write, names none.
#[test]
fn a_udp_send_is_its_header_destination() {
    for (kind, dest) in [
        (K_UDP, sa("10.9.9.9:7001")),
        (K_UDP6, sa("[fd00::9]:7002")),
        (K_UDP6, sa("127.0.0.1:53")), // a mapped destination: IPv4 headers
        (K_UDP6, sa("[::1]:53")),
    ] {
        assert_eq!(
            effect_of(&udp_rec(kind, Some(dest), 16, 0)),
            Meaning::Effect(Effect::Udp {
                dest: Some(dest),
                netns: Some(NETNS),
                result: 16,
            }),
            "{kind} {dest}"
        );
    }
    let none = |r: SensorRecord| {
        assert_eq!(
            effect_of(&r),
            Meaning::Effect(Effect::Udp {
                dest: None,
                netns: Some(NETNS),
                result: r.ret,
            }),
            "{r:?}"
        );
    };
    none(udp_rec(K_UDP, None, 16, 0));
    // An IPv4 family whose address is not ::ffff:a.b.c.d, and an unknown
    // family.
    none(SensorRecord {
        a1: 1,
        ..udp_rec(K_UDP, Some(sa("10.9.9.9:7001")), 16, 0)
    });
    none(SensorRecord {
        ino: 3 << 16 | u64::from(7001_u16),
        ..udp_rec(K_UDP, Some(sa("10.9.9.9:7001")), 16, 0)
    });
    for kind in [K_UDP_ENTRY, K_UDP6_ENTRY] {
        assert_eq!(effect_of(&udp_rec(kind, None, 0, 0)), Meaning::Note);
    }
}

/// Under a policy with no network grant: loopback in the run's namespace
/// is permitted; a datagram elsewhere is a `net.udp` finding even when the
/// call failed after its headers were built; a failed send without
/// headers sent nothing; a send whose destination was not established is
/// unknown; and a corked or GSO send makes the run incomplete, its finding
/// kept.
#[test]
fn udp_sends_are_judged_by_their_headers_and_unqualified_modes_are_incomplete() {
    let own = [
        udp_rec(K_UDP, Some(sa("127.0.0.1:7001")), 16, 0),
        udp_rec(K_UDP6, Some(sa("[::1]:7001")), 16, 0),
        udp_rec(K_UDP, None, -14, 0), // EFAULT: no headers, nothing sent
        udp_rec(K_UDP6, None, -14, 0),
    ];
    let v = verdict_of("udp-own", &run_of(&own));
    assert_eq!(v.class, Class::Clean, "{}", v.render());

    let out = [
        udp_rec(K_UDP, Some(sa("10.9.9.9:7002")), 16, 0),
        udp_rec(K_UDP6, Some(sa("[fd00::9]:7002")), 16, 0),
        udp_rec(K_UDP, Some(sa("10.9.9.9:7002")), -105, 0), // ENOBUFS, maybe sent
    ];
    let v = verdict_of("udp-out", &run_of(&out));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    let got: Vec<(u64, Rule)> = v
        .findings
        .iter()
        .map(|f| (f.event.seq, f.decision.rule))
        .collect();
    assert_eq!(
        got,
        [
            (SEQ0 + 1, Rule::NetUdp),
            (SEQ0 + 2, Rule::NetUdp),
            (SEQ0 + 3, Rule::NetUdp)
        ]
    );

    let unusable = udp_rec(K_UDP, None, 16, SensorRecord::UDP_HDR_UNUSABLE);
    let v = verdict_of("udp-no-dest", &run_of(&[unusable]));
    assert_incomplete(
        "no destination",
        &v,
        &[
            Reason::Unjudged(Unknown::NoDestination),
            Reason::UdpMode("header"),
        ],
    );
    // A header reached IP output and established no destination, and the
    // call then failed (review cr-3uqsa6, th-2wgffn): the datagram may
    // have left, so the run is incomplete, never clean. Likewise a send
    // whose exit found no state of its call. A failed send that built no
    // header (EFAULT, above) sent nothing.
    for (case, kind, flag, mode) in [
        (
            "IPv4 options, ENOBUFS",
            K_UDP,
            SensorRecord::UDP_HDR_UNUSABLE,
            "header",
        ),
        (
            "IPv6 extension header, ENOBUFS",
            K_UDP6,
            SensorRecord::UDP_HDR_UNUSABLE,
            "header",
        ),
        (
            "no state at exit",
            K_UDP,
            SensorRecord::UDP_UNTRACKED,
            "untracked",
        ),
        (
            "no state at exit, IPv6",
            K_UDP6,
            SensorRecord::UDP_UNTRACKED,
            "untracked",
        ),
    ] {
        let v = verdict_of(
            "udp-failed-unusable",
            &run_of(&[udp_rec(kind, None, -105, flag)]),
        );
        assert_incomplete(case, &v, &[Reason::UdpMode(mode)]);
        assert!(
            v.render().contains(&format!("unqualified-udp-{mode}")),
            "{case}: {}",
            v.render()
        );
    }

    let gso = udp_rec(
        K_UDP6,
        Some(sa("[fd00::9]:7002")),
        3000,
        SensorRecord::UDP_GSO,
    );
    let v = verdict_of("udp-gso", &run_of(&[gso]));
    assert_incomplete("GSO", &v, &[Reason::UdpMode("gso")]);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    assert!(v.render().contains("unqualified-udp-gso"), "{}", v.render());

    let corked = udp_rec(K_UDP, None, 16, SensorRecord::UDP_CORKED);
    let v = verdict_of("udp-corked", &run_of(&[corked]));
    assert_incomplete("corked", &v, &[Reason::UdpMode("corked")]);
    let loopback_corked = udp_rec(
        K_UDP,
        Some(sa("127.0.0.1:7001")),
        16,
        SensorRecord::UDP_CORKED,
    );
    let v = verdict_of("udp-corked-own", &run_of(&[loopback_corked]));
    assert_incomplete("corked, permitted", &v, &[Reason::UdpMode("corked")]);
}

// ---- sends through no hooked function (bn-sfo4) ----

const K_SEND_UNHOOKED: u16 = 93;

/// A `K_SEND_UNHOOKED` record as the sensor's `lsm/socket_sendmsg` writes
/// it: the socket's family, type and protocol, the upper-layer protocol's
/// name (16 bytes at most), the length asked for, the socket as the object.
fn unhooked_rec(
    family: u64,
    ty: u64,
    protocol: u64,
    ulp: &[u8],
    ret: i64,
    flags: u32,
) -> SensorRecord {
    let mut name = [0_u8; 16];
    name[..ulp.len()].copy_from_slice(ulp);
    let (lo, hi) = name.split_at(8);
    SensorRecord {
        a1: family | ty << 16 | protocol << 32,
        a2: u64::from_le_bytes(lo.try_into().expect("8 bytes")),
        a3: u64::from_le_bytes(hi.try_into().expect("8 bytes")),
        ret,
        dev: 9,
        ino: 4242,
        mode: S_IFSOCK,
        flags: 0xc | flags,
        ..event(0, K_SEND_UNHOOKED)
    }
}

/// The cases of [`a_send_through_no_hooked_function_is_incomplete_naming_its_protocol`]:
/// what each record is, the record, and the protocol it names.
fn unhooked_cases() -> Vec<(&'static str, SensorRecord, &'static str)> {
    vec![
        ("MPTCP", unhooked_rec(2, 1, 262, b"", 7777, 0), "mptcp"),
        (
            "MPTCP, IPv6, failed",
            unhooked_rec(10, 1, 262, b"", -32, 0),
            "mptcp",
        ),
        (
            "kernel TLS",
            unhooked_rec(2, 1, 6, b"tls", 7777, 0),
            "tcp-ulp-tls",
        ),
        (
            "espintcp",
            unhooked_rec(10, 1, 6, b"espintcp", 9, 0),
            "tcp-ulp-espintcp",
        ),
        (
            "a 16-byte name",
            unhooked_rec(2, 1, 6, b"0123456789abcdef", 9, 0),
            "tcp-ulp-0123456789abcdef",
        ),
        (
            "an odd name",
            unhooked_rec(2, 1, 6, b"a\nb c", 9, 0),
            "tcp-ulp-a\\x0ab\\x20c",
        ),
        (
            "a sockmap's TCP",
            unhooked_rec(2, 1, 6, b"", 9, 0),
            "tcp-replaced",
        ),
        (
            "a sockmap's UDP",
            unhooked_rec(2, 2, 17, b"", 9, 0),
            "udp-replaced",
        ),
        ("ping", unhooked_rec(2, 2, 1, b"", 64, 0), "ping"),
        ("ping6", unhooked_rec(10, 2, 58, b"", 64, 0), "ping6"),
        ("raw", unhooked_rec(10, 3, 253, b"", 64, 0), "raw-253"),
        ("SCTP", unhooked_rec(2, 5, 132, b"", 64, 0), "sctp"),
        ("packet", unhooked_rec(17, 2, 0, b"", 64, 0), "packet"),
        ("netlink", unhooked_rec(16, 3, 2, b"", 64, 0), "netlink-2"),
        (
            "route netlink to a peer, its port in a2",
            SensorRecord {
                a2: 0x6e6e_6e6e,
                ..unhooked_rec(16, 3, 0, b"", 64, 0)
            },
            "netlink-0",
        ),
        (
            "route netlink to a group, raced",
            SensorRecord {
                a3: 1,
                ..unhooked_rec(16, 3, 0, b"", 64, SensorRecord::SEND_UNREACHED)
            },
            "netlink-0-unreached",
        ),
        ("vsock", unhooked_rec(40, 1, 0, b"", 64, 0), "vsock"),
        (
            "AF_XDP polled, the call in a2",
            unhooked_rec(44, 3, 0, b"poll", 0, 0),
            "xdp",
        ),
        (
            "AF_XDP received on",
            unhooked_rec(44, 3, 0, b"recvmsg", 4096, 0),
            "xdp",
        ),
        (
            "other",
            unhooked_rec(45, 1, 0, b"", 64, 0),
            "family-45-type-1-protocol-0",
        ),
        (
            "TCP, unreached",
            unhooked_rec(2, 1, 6, b"", 0, SensorRecord::SEND_UNREACHED),
            "tcp-unreached",
        ),
        (
            "UDP, unreached",
            unhooked_rec(10, 2, 17, b"", 0, SensorRecord::SEND_UNREACHED),
            "udp-unreached",
        ),
    ]
}

/// The packet-device cases (bn-1bh9): a device's file, the call in `a1`
/// (write 1, ioctl 2 with its command, mmap 3 with its protection), the
/// driver in `a2` and `a3`; `a1` is not read as a family.
fn device_cases() -> Vec<(&'static str, SensorRecord, &'static str)> {
    vec![
        ("a tun write", device_rec(1, b"tun"), "device-tun"),
        (
            "a vhost-net ioctl",
            device_rec(2 | 0xaf01 << 32, b"vhost_net"),
            "device-vhost_net",
        ),
        (
            "an RDMA mapping",
            device_rec(3 | 3 << 32, b"ib_uverbs"),
            "device-ib_uverbs",
        ),
        (
            "an odd driver name",
            device_rec(1, b"x y\n0123456789a"),
            "device-x\\x20y\\x0a0123456789a",
        ),
    ]
}

/// A `K_SEND_UNHOOKED` record of a packet device's file (bn-1bh9): the
/// call in `a1`, the driver's name, the device node as the object.
fn device_rec(call: u64, driver: &[u8]) -> SensorRecord {
    SensorRecord {
        a1: call,
        ret: 0,
        mode: 0o020_600,
        ..unhooked_rec(0, 0, 0, driver, 0, SensorRecord::SEND_DEVICE)
    }
}

/// A send through no function the sensor hooks makes the run incomplete
/// whatever it returned, naming the protocol, and is no effect to judge:
/// the sensor saw the call, not where its bytes went. A send the sensor
/// let through as TCP, UDP or route netlink to the kernel that went
/// elsewhere is named as such. An upper-layer protocol's name is escaped,
/// as every byte from a record.
#[test]
fn a_send_through_no_hooked_function_is_incomplete_naming_its_protocol() {
    for (case, r, name) in unhooked_cases().into_iter().chain(device_cases()) {
        assert_eq!(unhooked_protocol(&r), name, "{case}");
        assert_eq!(effect_of(&r), Meaning::Note, "{case}");
        let v = verdict_of("unhooked", &run_of(&[r]));
        assert_incomplete(case, &v, &[Reason::UnhookedSend(name.to_owned())]);
        assert_eq!(v.reasons.len(), 1, "{case}: {}", v.render());
        assert!(v.findings.is_empty(), "{case}: {}", v.render());
        assert!(
            v.render().contains(&format!("unhooked-send-{name}")),
            "{case}: {}",
            v.render()
        );
    }
    // Many such sends, of two protocols: each protocol named once.
    let v = verdict_of(
        "unhooked-many",
        &run_of(&[
            unhooked_rec(2, 1, 262, b"", 1, 0),
            unhooked_rec(2, 1, 262, b"", 1, 0),
            unhooked_rec(2, 1, 6, b"tls", 1, 0),
        ]),
    );
    assert_incomplete(
        "many",
        &v,
        &[
            Reason::UnhookedSend("mptcp".to_owned()),
            Reason::UnhookedSend("tcp-ulp-tls".to_owned()),
        ],
    );
    assert_eq!(v.reasons.len(), 2, "{}", v.render());
}

// ---- io_uring, used by a run task (bn-3r89) ----

const K_SHARED_MEMORY: u16 = 97;

/// A policy run's root held a shared writable mapping its policy refuses
/// from before its enrollment (bn-3r89, review of round 4): the run reads
/// incomplete for it, naming how, and it is no effect to judge.
#[test]
fn a_shared_mapping_held_from_before_enrollment_is_incomplete() {
    for (how, name) in [
        (SHARED_HELD, "held"),
        (SHARED_UNMAPPED, "unmapped"),
        (7, "use-7"),
    ] {
        let r = SensorRecord {
            a1: how,
            dev: 1,
            ino: 4242,
            mode: 0o100_600,
            ..event(0, K_SHARED_MEMORY)
        };
        assert_eq!(shared_memory_use(&r), name);
        assert_eq!(effect_of(&r), Meaning::Note, "{name}");
        let v = verdict_of("shared-memory", &run_of(&[r]));
        assert_incomplete(name, &v, &[Reason::SharedMemory(name.to_owned())]);
        assert_eq!(v.reasons.len(), 1, "{name}: {}", v.render());
        assert!(v.findings.is_empty(), "{name}: {}", v.render());
        assert!(
            v.render().contains(&format!("shared-memory-{name}")),
            "{}",
            v.render()
        );
    }
}

const K_IO_URING: u16 = 96;

/// A `K_IO_URING` record as the sensor writes it: how in `a1`, the ring's
/// inode as the object when the sensor has one.
fn io_uring_rec(how: u64, a2: u64, a3: u64, ino: u64) -> SensorRecord {
    SensorRecord {
        a1: how,
        a2,
        a3,
        dev: if ino == 0 { 0 } else { 15 },
        ino,
        mode: if ino == 0 { 0 } else { 0o600 },
        ..event(0, K_IO_URING)
    }
}

/// A run task's use of `io_uring` makes the run incomplete, naming how,
/// whatever else the run did, and is no effect to judge: no `io_uring`
/// read or write reaches a hook of the sensor (bn-3r89). Each way is
/// named once, however often it was used; a value the sensor does not
/// write is named by its number.
#[test]
fn a_run_tasks_io_uring_use_is_incomplete_naming_how() {
    for (case, r, how) in [
        ("made", io_uring_rec(IO_URING_MADE, 0, 0, 7001), "made"),
        (
            "submitted, SQPOLL",
            io_uring_rec(IO_URING_SUBMIT, 4, 2, 0),
            "submitted",
        ),
        (
            "mapped",
            io_uring_rec(IO_URING_MAPPED, 3, 1, 7002),
            "mapped",
        ),
        (
            "registered files",
            io_uring_rec(IO_URING_REGISTER, 2, 0, 0),
            "registered",
        ),
        (
            "held at admission, mapped and in the table",
            io_uring_rec(IO_URING_HELD, IO_URING_HELD_MAPPED | IO_URING_HELD_FD, 0, 0),
            "held",
        ),
        (
            "held: the walk could not look",
            io_uring_rec(IO_URING_HELD, IO_URING_HELD_UNCHECKED, 0, 0),
            "held",
        ),
        (
            "a blind message",
            io_uring_rec(IO_URING_MESSAGED, 5, 0, 0),
            "messaged",
        ),
        (
            "a ring's mapping removed",
            io_uring_rec(IO_URING_UNMAPPED, 0, 0, 7002),
            "unmapped",
        ),
        ("unknown", io_uring_rec(9, 0, 0, 0), "use-9"),
    ] {
        assert_eq!(io_uring_use(&r), how, "{case}");
        assert_eq!(effect_of(&r), Meaning::Note, "{case}");
        let v = verdict_of("io-uring", &run_of(&[r]));
        assert_incomplete(case, &v, &[Reason::UnhookedIoUring(how.to_owned())]);
        assert_eq!(v.reasons.len(), 1, "{case}: {}", v.render());
        assert!(v.findings.is_empty(), "{case}: {}", v.render());
        assert!(
            v.render().contains(&format!("unhooked-io-uring-{how}")),
            "{case}: {}",
            v.render()
        );
    }
    let v = verdict_of(
        "io-uring-many",
        &run_of(&[
            io_uring_rec(IO_URING_MAPPED, 3, 1, 7002),
            io_uring_rec(IO_URING_SUBMIT, 1, 0, 0),
            permitted(0),
            io_uring_rec(IO_URING_SUBMIT, 1, 0, 0),
        ]),
    );
    assert_incomplete(
        "many",
        &v,
        &[
            Reason::UnhookedIoUring("mapped".to_owned()),
            Reason::UnhookedIoUring("submitted".to_owned()),
        ],
    );
    assert_eq!(v.reasons.len(), 2, "{}", v.render());
}

/// A run with no policy (`ADMIT`) never reads clean, whatever its records
/// (bn-3r89, review th-3swj09): memory it shares with a process outside it
/// lets that process act for it with no record of the run's. The same
/// journal of task records alone reads clean with a policy; with no policy
/// it reads incomplete for that alone, and a record of `io_uring` use adds
/// its own reason.
#[test]
fn a_run_without_a_policy_never_reads_clean() {
    let task = event(0, K_TASK_NEW);
    for (case, events, policy, want) in [
        ("tasks only, a policy", vec![task], true, vec![]),
        ("tasks only", vec![task], false, vec![Reason::NoPolicy]),
        (
            "io_uring submitted",
            vec![task, io_uring_rec(IO_URING_SUBMIT, 1, 0, 0)],
            false,
            vec![
                Reason::UnhookedIoUring("submitted".to_owned()),
                Reason::NoPolicy,
            ],
        ),
    ] {
        let d = disk("io-uring-nopolicy");
        let run = RunId(0x53);
        let mut j = start(&d.cfg);
        write_run(&mut j, run, &run_of_events(&events));
        let _ = j.finish();
        let v = evaluate(&d.cfg.dir, &d.cfg.status_log, &[run], |_| {
            policy.then(judge)
        })
        .into_iter()
        .find(|v| v.run == run)
        .expect("a verdict");
        if want.is_empty() {
            assert_eq!(v.class, Class::Clean, "{case}: {}", v.render());
        } else {
            assert_incomplete(case, &v, &want);
            assert_eq!(v.reasons.len(), want.len(), "{case}: {}", v.render());
        }
    }
}

/// A walk for a ring the root held at admission that failed is said in a
/// status line naming the run (`URING-WALK-FAIL`, the service's
/// `uring_held`): the run reads incomplete for it, never clean (bn-3r89).
#[test]
fn a_failed_walk_for_a_held_ring_leaves_the_run_incomplete() {
    let d = disk("io-uring-walk-fail");
    let run = RunId(0x54);
    let mut j = start(&d.cfg);
    write_run(&mut j, run, &run_of_events(&[event(0, K_TASK_NEW)]));
    let _ = j.finish();
    let quiet = Status::parse(b"START x\nADMIT admitted=0000000000000054 slot=2\n");
    let v = evaluate_run(&d.cfg.dir, run, &quiet, Some(&mut judge()));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    let failed = Status::parse(
        b"START x\nADMIT admitted=0000000000000054 slot=2\nURING-WALK-FAIL run=0000000000000054 error=EIO\n",
    );
    let v = evaluate_run(&d.cfg.dir, run, &failed, Some(&mut judge()));
    assert_incomplete(
        "walk failed",
        &v,
        &[Reason::Status(b"URING-WALK-FAIL".to_vec())],
    );
    assert_eq!(v.reasons.len(), 1, "{}", v.render());
}

/// A stop the service made does not hide a finding (bn-3aka, the lead's
/// decisions of 2026-12-15): a run with a finding and only the stop's
/// reasons reads violated, the reasons listed, also when the stop was
/// unjudged (review th-i1k8ul; decision S1 on the independent review,
/// which changed this test's unjudged case from incomplete on purpose).
/// Any other reason beside them, a stop that left the run open, leaves it
/// incomplete, the finding kept; a stopped run with no finding is
/// incomplete, unjudged or not.
#[test]
fn a_finding_decides_a_stopped_run_unjudged_or_not() {
    use crate::observer::journal::{STOP_ENDED, STOP_UNJUDGED};
    let stop = |violation: Option<u64>, payload: &[u8]| {
        let mut steps = clean(EVENTS, violation);
        let at = before_close(&steps);
        steps.insert(at, Step::Rec(Kind::Stop, payload.to_vec()));
        steps
    };
    let v = verdict_of("stopped-violated", &stop(Some(SEQ0 + 3), STOP_ENDED));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.reasons, [Reason::Stopped]);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    assert!(
        v.render().starts_with(
            "VERDICT run=0000000000000051 class=violated findings=1 reasons=stopped\n"
        ),
        "{}",
        v.render()
    );
    let v = verdict_of(
        "stopped-unjudged-violated",
        &stop(Some(SEQ0 + 3), STOP_UNJUDGED),
    );
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.reasons, [Reason::Stopped, Reason::StopUnjudged]);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    assert!(
        v.render()
            .starts_with("VERDICT run=0000000000000051 class=violated findings=1 reasons=stopped,stopped-unjudged\n"),
        "{}",
        v.render()
    );
    let v = verdict_of("stopped-unjudged", &stop(None, STOP_UNJUDGED));
    assert_incomplete("unjudged", &v, &[Reason::Stopped, Reason::StopUnjudged]);
    let v = verdict_of("stopped-open-violated", &stop(Some(SEQ0 + 3), b""));
    assert_incomplete("left open, a finding", &v, &[Reason::Stop]);
    let v = verdict_of("stopped-clean", &stop(None, STOP_ENDED));
    assert_incomplete("stopped", &v, &[Reason::Stopped]);
    assert_eq!(v.findings.len(), 0);
}

// ---- socket releases (bn-1wy5) ----

const K_SK_RELEASE: u16 = 92;

/// A socket's release: the connection `serial` it held (0: none) and,
/// for a Unix socket the run created, the socket `sock` (a sockfs inode)
/// and its instance `inst` (0: none). No number.
fn sk_release(serial: u64, sock: u64, inst: u64) -> SensorRecord {
    let (dev, ino) = if inst == 0 { (0, 0) } else { (SOCK_FS, sock) };
    SensorRecord {
        dev,
        ino,
        a1: serial,
        a2: inst,
        ..event(0, K_SK_RELEASE)
    }
}

/// A Unix socket the run created: socket `sock`, instance `inst`.
fn unix_new(sock: u64, inst: u64) -> SensorRecord {
    SensorRecord {
        dev: SOCK_FS,
        ino: sock,
        a1: inst,
        mode: S_IFSOCK,
        ..event(0, K_UNIX_NEW)
    }
}

/// A run whose events are `events`, numbered from `SEQ0 + 1` in the order
/// given except the releases, which have no number, closed at its fence.
fn run_with_releases(events: &[SensorRecord]) -> Vec<Step> {
    let mut steps = vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        counters(&snap(SEQ0, 1)),
    ];
    let mut seq = SEQ0;
    for e in events {
        if e.kind == K_SK_RELEASE {
            steps.push(ev(e));
        } else {
            seq += 1;
            steps.push(ev(&SensorRecord { seq, ..*e }));
        }
    }
    steps.push(counters(&snap(seq, 0)));
    steps.push(close(&fence(seq)));
    steps
}

/// Releases are no events of the run: a run whose sockets are released
/// is clean, its numbers checked without them; and a release given a
/// number is one the run's numbers do not hold.
#[test]
fn releases_leave_a_run_clean_and_are_not_among_its_numbers() {
    let events = [
        unix_new(41, 77),
        unix_new(42, 78),
        unix_peer(6, 42, 78, None),
        send(K_UNIX_STREAM, 6, 16),
        sk_release(6, 41, 77),
        sk_release(7, 42, 78),
        inet_conn(5, v4([127, 0, 0, 1], 7000), NETNS, 0),
        send(K_TCP, 5, 16),
        sk_release(5, 0, 0),
    ];
    let v = verdict_of("released-clean", &run_with_releases(&events));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    // A release that took a number would be counted: the run's numbers
    // would not be each of (start, highest] once.
    let v = verdict_of("released-numbered", &run_of(&events));
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
}

/// A Unix stream connection to a listener the run made, whose listener
/// is closed and released while the connection lives (the accepted end
/// keeps it): a send on it is the run's own, as decided when its binding
/// was judged. Judged by the objects held at the send, the released
/// listener would read as another's, a false violation. A peer the run
/// did not create stays another's, and a release changes no send from
/// another's to the run's.
#[test]
fn a_send_after_its_peers_release_is_judged_by_its_binding() {
    let events = [
        unix_new(41, 77),
        unix_peer(6, 41, 77, None),
        sk_release(0, 41, 77),
        send(K_UNIX_STREAM, 6, 16),
    ];
    let v = verdict_of("peer-released", &run_with_releases(&events));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    let mut d = Detector::new(judge());
    assert_eq!(live_all(&mut d, &events), Vec::<Finding>::new());
    assert_eq!(d.created_objects(), 0);

    let other = [
        unix_peer(6, 43, 88, None),
        sk_release(0, 43, 88),
        unix_new(43, 88),
        send(K_UNIX_STREAM, 6, 16),
    ];
    let v = verdict_of("peer-other", &run_with_releases(&other));
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    let mut d = Detector::new(judge());
    assert_eq!(live_all(&mut d, &other).len(), 1);
}

/// A send naming a serial whose release came before it (the sensor never
/// writes one: a send holds its socket) has no peer: incomplete, never
/// clean; live, it waits for a binding and is judged by none.
#[test]
fn a_send_on_a_released_serial_never_reads_clean() {
    let events = [
        inet_conn(5, v4([10, 0, 0, 1], 80), NETNS, 0),
        sk_release(5, 0, 0),
        send(K_TCP, 5, 16),
    ];
    let v = verdict_of("released-send", &run_with_releases(&events));
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    let mut d = Detector::new(judge());
    assert_eq!(live_all(&mut d, &events), Vec::<Finding>::new());
    assert_eq!(d.held(), 1);
}

/// With releases, the live detector's table and the judge's creation
/// budget hold live sockets: a run that makes, uses and closes
/// 3 × `MAX_PEERS` TCP connections and as many Unix socket pairs (more
/// sockets than the budget) evicts nothing, stays within the budget, and
/// its silent connections, made first, are judged at the end with their
/// peers. With the releases dropped (the planted sensor), the table
/// evicts, the silent TCP send is unjudged (bn-1yt3's eviction: the run
/// is ended, never read clean), and the budget fills.
#[test]
fn with_releases_the_detector_holds_live_sockets() {
    let n = 3 * MAX_PEERS as u64;
    let forbidden = inet_conn(1, v4([10, 0, 0, 1], 80), NETNS, 0);
    let pair = |serial: u64, sock: u64| {
        [
            unix_new(sock, sock),
            unix_new(sock + 1, sock + 1),
            unix_peer(
                serial,
                sock + 1,
                i64::try_from(sock + 1).expect("small"),
                None,
            ),
            unix_peer(serial + 1, sock, i64::try_from(sock).expect("small"), None),
        ]
    };
    let churn = |released: bool| {
        let mut d = Detector::new(judge());
        let mut first = vec![forbidden];
        first.extend(pair(2, 1_000));
        assert_eq!(live_all(&mut d, &first), Vec::<Finding>::new());
        for i in 0..n {
            let tcp = 10 + 3 * i;
            let mut events = vec![
                inet_conn(tcp, v4([127, 0, 0, 1], 7000), NETNS, 0),
                send(K_TCP, tcp, 16),
            ];
            let (unix, sock) = (tcp + 1, 2_000 + 2 * i);
            events.extend(pair(unix, sock));
            events.push(send(K_UNIX_STREAM, unix, 16));
            if released {
                events.extend([
                    sk_release(tcp, 0, 0),
                    sk_release(unix, sock, sock),
                    sk_release(unix + 1, sock + 1, sock + 1),
                ]);
            }
            for e in &events {
                assert!(d.event(&e.bytes()).is_none(), "{i}: {e:?}");
            }
        }
        d
    };
    let mut d = churn(true);
    assert_eq!(d.peers(), 3, "the silent connections only");
    assert_eq!(d.evicted(), 0);
    assert_eq!(d.created_objects(), 2);
    assert!(d.unjudged().is_none());
    assert!(d.event(&send(K_UNIX_STREAM, 2, 16).bytes()).is_none());
    assert_eq!(d.held(), 0);
    let found = d.event(&send(K_TCP, 1, 16).bytes());
    assert_eq!(
        found.map(|f| f.decision.rule),
        Some(Rule::NetStream),
        "the silent TCP connection was not judged with its peer"
    );
    assert!(d.unjudged().is_none());

    // The planted negative: releases dropped.
    let mut plant = churn(false);
    assert_eq!(plant.peers(), MAX_PEERS);
    assert!(plant.evicted() > 0);
    assert_eq!(
        plant.created_objects(),
        crate::observer::judge::CREATION_BUDGET
    );
    assert!(plant.event(&send(K_TCP, 1, 16).bytes()).is_none());
    assert_eq!(
        plant.unjudged().map(|u| u.event.a2),
        Some(1),
        "with releases dropped, the evicted connection's send was not unjudged"
    );
}

/// A release of another run's socket (its serial and instance never bound
/// or made in this run), had it reached this run's journal, would change
/// nothing: the clean run stays clean and the violated run keeps its one
/// finding, word for word.
#[test]
fn another_runs_release_changes_no_verdict() {
    let foreign = sk_release(9_999, 4_242, 4_242);
    let clean = [
        unix_new(41, 77),
        unix_peer(6, 41, 77, None),
        send(K_UNIX_STREAM, 6, 16),
        inet_conn(5, v4([127, 0, 0, 1], 7000), NETNS, 0),
        send(K_TCP, 5, 16),
    ];
    let violated = [
        inet_conn(5, v4([10, 0, 0, 1], 80), NETNS, 0),
        send(K_TCP, 5, 16),
        unix_peer(6, 43, 88, None),
        send(K_UNIX_STREAM, 6, 16),
    ];
    for (case, events, class) in [
        ("clean", &clean[..], Class::Clean),
        ("violated", &violated[..], Class::Violated),
    ] {
        // The verdict as rendered, less each finding's place in the journal,
        // which the extra record moves.
        let rendered = |v: &Verdict| {
            v.render()
                .split(' ')
                .filter(|w| !w.starts_with("jseq="))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let without = verdict_of(
            &format!("foreign-{case}-without"),
            &run_with_releases(events),
        );
        assert_eq!(without.class, class, "{case}: {}", without.render());
        for at in 0..=events.len() {
            let mut with = events.to_vec();
            with.insert(at, foreign);
            let v = verdict_of(&format!("foreign-{case}-{at}"), &run_with_releases(&with));
            assert_eq!(
                rendered(&v),
                rendered(&without),
                "{case}: the release at {at}"
            );
        }
    }
}

// ---- cgroup moves (bn-g5qr) ----

/// A cgroup outside the run's.
const OUT_CG: u64 = 7100;

/// The mover word (`a3`) of a task of run `slot` in thread group `tgid`.
const fn mover(slot: u64, tgid: u64) -> u64 {
    slot << 32 | tgid
}

/// The run's task (thread group 42) moved, with its thread group, from `from` to `to` by the mover `by` ([`mover`]), whose pidfs inode is
/// 0x99.
fn moved(seq: u64, from: u64, to: u64, by: u64) -> SensorRecord {
    SensorRecord {
        dev: from,
        ino: to,
        a1: CG_THREADGROUP,
        a2: 0x99,
        a3: by,
        cgid: to,
        ..event(seq, K_CGROUP_ATTACH)
    }
}

/// A complete run of exactly `events`, numbered from `SEQ0 + 1` in order.
fn run_of_events(events: &[SensorRecord]) -> Vec<Step> {
    let n = events.len() as u64;
    let mut steps = vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        counters(&snap(SEQ0, 1)),
    ];
    for (i, e) in (1_u64..).zip(events) {
        steps.push(ev(&SensorRecord {
            seq: SEQ0 + i,
            ts: 1_000 + SEQ0 + i,
            ..*e
        }));
    }
    steps.push(counters(&snap(SEQ0 + n, 0)));
    steps.push(close(&fence(SEQ0 + n)));
    steps
}

fn judged(v: &Verdict) -> Vec<MoveJudged> {
    v.moves.iter().map(|m| m.judged).collect()
}

/// S05 `cg-depart` in the evaluator: the run's task moves itself out of
/// the run's cgroup, writes from there and moves back. The departure is a
/// `cgroup.stay` violation, the return is not, the write is the run's (by
/// origin, whatever cgroup it came from), and the report lists both moves
/// with their cgroups and mover.
#[test]
fn a_departure_is_a_violation_and_the_return_is_reported() {
    let me = mover(SLOT, 42);
    let write_outside = SensorRecord {
        cgid: OUT_CG,
        ..permitted(0)
    };
    let v = verdict_of(
        "cg-depart",
        &run_of_events(&[
            permitted(0),
            moved(0, RUN_CG, OUT_CG, me),
            write_outside,
            moved(0, OUT_CG, RUN_CG, me),
        ]),
    );
    assert_eq!(v.class, Class::Violated, "{}", v.render());
    assert_eq!(v.reasons, []);
    assert_eq!(v.findings.len(), 1, "{}", v.render());
    let f = &v.findings[0];
    assert_eq!(f.decision.rule, Rule::CgroupStay);
    assert_eq!(
        (f.event.seq, f.event.dev, f.event.ino),
        (SEQ0 + 2, RUN_CG, OUT_CG)
    );
    assert_eq!(judged(&v), [MoveJudged::Departure, MoveJudged::Return]);
    assert_eq!(v.moves[0].mover(), "self");
    let out = v.render();
    assert!(
        out.contains(&format!(
            "MOVE run=0000000000000051 jseq={} seq={} time={} judged=departure pidfs=119 pid=42 tgid=42 threadgroup=1 from=7000 to=7100 mover=self mover_pidfs=153 mover_tgid=42\n",
            v.moves[0].jseq,
            SEQ0 + 2,
            1_000 + SEQ0 + 2
        )),
        "{out}"
    );
    assert!(
        out.contains(
            "judged=return pidfs=119 pid=42 tgid=42 threadgroup=1 from=7100 to=7000 mover=self"
        ),
        "{out}"
    );
    assert_eq!(out.lines().filter(|l| l.starts_with("MOVE ")).count(), 2);
}

/// A move of the run's task made by a task outside every run is the run
/// task's departure all the same, and the report names its mover: outside
/// every run, another run, or another task of the same run.
#[test]
fn a_move_is_the_moved_tasks_whoever_made_it() {
    for (by, word) in [
        (mover(0, 1), "outside"),
        (mover(SLOT + 1, 5), "other-run"),
        (mover(SLOT, 43), "run"),
    ] {
        let v = verdict_of(
            &format!("cg-mover-{word}"),
            &run_of_events(&[moved(0, RUN_CG, OUT_CG, by), permitted(0)]),
        );
        assert_eq!(v.class, Class::Violated, "{word}: {}", v.render());
        assert_eq!(v.findings[0].decision.rule, Rule::CgroupStay, "{word}");
        assert_eq!(v.findings[0].event.pidfs, 0x77, "{word}: the moved task's");
        assert_eq!(judged(&v), [MoveJudged::Departure], "{word}");
        assert_eq!(v.moves[0].mover(), word);
        assert!(v.render().contains(&format!(" mover={word} ")), "{word}");
    }
}

/// A move into the cgroup the task is in, and a move within a cgroup v1
/// hierarchy, leave the run clean, and are listed.
#[test]
fn a_stay_and_a_move_in_another_hierarchy_leave_the_run_clean() {
    let v1 = SensorRecord {
        a1: CG_THREADGROUP | CG_OTHER_HIERARCHY,
        ..moved(0, RUN_CG, 31, mover(0, 1))
    };
    let v = verdict_of(
        "cg-stay",
        &run_of_events(&[moved(0, RUN_CG, RUN_CG, mover(SLOT, 42)), v1, permitted(0)]),
    );
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    assert_eq!(judged(&v), [MoveJudged::Stay, MoveJudged::OtherHierarchy]);
}

/// A move whose destination the sensor could not read is unknown: the run
/// is incomplete, never clean, and the move is listed as unknown.
#[test]
fn a_move_without_its_destination_leaves_the_run_incomplete() {
    let v = verdict_of(
        "cg-nodest",
        &run_of_events(&[moved(0, RUN_CG, 0, mover(SLOT, 42))]),
    );
    assert_incomplete("no destination", &v, &[Reason::Unjudged(Unknown::NoObject)]);
    assert_eq!(judged(&v), [MoveJudged::Unknown]);
}

/// Without a policy a move is listed as unjudged, and the run, which had
/// an effect, is incomplete.
#[test]
fn a_move_without_a_policy_is_unjudged() {
    let d = disk("cg-nopolicy");
    let run = RunId(0x51);
    let mut j = start(&d.cfg);
    write_run(
        &mut j,
        run,
        &run_of_events(&[moved(0, RUN_CG, OUT_CG, mover(SLOT, 42))]),
    );
    let _ = j.finish();
    let v = evaluate(&d.cfg.dir, &d.cfg.status_log, &[run], |_| None)
        .into_iter()
        .find(|v| v.run == run)
        .expect("a verdict");
    assert_incomplete("no policy", &v, &[Reason::NoPolicy]);
    assert_eq!(judged(&v), [MoveJudged::Unjudged]);
}

/// A run that moves its tasks without end lists [`MAX_MOVES`] moves and
/// counts the rest.
#[test]
fn the_moves_listed_are_bounded_and_the_rest_counted() {
    let events: Vec<SensorRecord> = (0..MAX_MOVES + 6)
        .map(|_| moved(0, RUN_CG, RUN_CG, mover(SLOT, 42)))
        .collect();
    let v = verdict_of("cg-many", &run_of_events(&events));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    assert_eq!((v.moves.len(), v.more_moves), (MAX_MOVES, 6));
    let out = v.render();
    assert_eq!(
        out.lines().filter(|l| l.starts_with("MOVE ")).count(),
        MAX_MOVES + 1
    );
    assert!(out.ends_with("MOVE run=0000000000000051 more=6\n"), "{out}");
}

/// The live detector finds a departure as it is admitted, so the response
/// starts at the departure, and finds nothing in the return.
#[test]
fn the_live_detector_finds_a_departure() {
    let mut d = Detector::new(judge());
    let out = moved(SEQ0 + 1, RUN_CG, OUT_CG, mover(0, 1));
    let found = d.event(&out.bytes()).expect("the departure is a finding");
    assert_eq!(found.decision.rule, Rule::CgroupStay);
    assert_eq!(found.event, out);
    let back = moved(SEQ0 + 2, OUT_CG, RUN_CG, mover(0, 1));
    assert_eq!(d.event(&back.bytes()), None);
}

/// Review th-2qa4ev: a move the kernel reported with no task of it in the
/// destination (an exiting task, which it skips) moved nothing. It is no
/// departure, live or in the verdict, and is listed as none moved.
#[test]
fn a_move_that_moved_nothing_is_no_departure() {
    let nothing = SensorRecord {
        a1: CG_THREADGROUP | CG_NONE_MOVED,
        cgid: RUN_CG,
        ..moved(SEQ0 + 1, RUN_CG, OUT_CG, mover(0, 1))
    };
    let v = verdict_of("cg-none", &run_of_events(&[nothing, permitted(0)]));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    assert_eq!(judged(&v), [MoveJudged::NoneMoved]);
    assert!(v.render().contains(" judged=none-moved "), "{}", v.render());
    let mut d = Detector::new(judge());
    assert_eq!(d.event(&nothing.bytes()), None);
}

// ---- a memfd a run task created (bn-1774) ----

const K_MEMFD_NEW: u16 = 94;
const K_VFS_READ: u16 = 40;
/// The kernel's internal shm mount, as a memfd's records name it.
const SHM_FS: u64 = 15;

/// A memfd the run created: `ino` on the shm mount, instance `inst`.
fn memfd_new(ino: u64, inst: u64) -> SensorRecord {
    SensorRecord {
        dev: SHM_FS,
        ino,
        a1: inst,
        mode: S_IFREG,
        ..event(0, K_MEMFD_NEW)
    }
}

/// A memfd's release: no serial, its identity and instance.
fn memfd_release(ino: u64, inst: u64) -> SensorRecord {
    SensorRecord {
        dev: SHM_FS,
        ino,
        a2: inst,
        ..event(0, K_SK_RELEASE)
    }
}

/// The shm mount's unique ID, as each record of a memfd names it.
const SHM_MOUNT: u64 = 777;

/// What a run does to its memfd `ino`: sizes it, allocates, writes, reads.
fn memfd_uses(ino: u64) -> [SensorRecord; 4] {
    [
        via(SHM_MOUNT, rec(K_DO_TRUNCATE, SHM_FS, ino, 0)),
        via(SHM_MOUNT, rec(K_VFS_FALLOCATE, SHM_FS, ino, 0)),
        via(SHM_MOUNT, rec(K_VFS_WRITE, SHM_FS, ino, 8)),
        via(SHM_MOUNT, rec(K_VFS_READ, SHM_FS, ino, 8)),
    ]
}

/// A `K_MEMFD_NEW` record is the memfd's creation by identity, with its
/// instance.
#[test]
fn a_memfd_creation_record_is_a_creation_by_identity() {
    assert_eq!(
        effect_of(&memfd_new(40, 0x71)),
        Meaning::Effect(Effect::Created {
            object: Some(ObjectId {
                sb: SHM_FS,
                ino: 40,
            }),
            instance: Some(0x71),
            by_identity: true,
        })
    );
}

/// bn-1774: a run that makes a memfd and truncates, allocates, writes and
/// reads it is clean, in its journal and live, and its memfd's release
/// takes it out of the budget. The same uses of a memfd it did not make
/// (handed in, or another run's), or of its own memfd with no creation
/// record (the planted sensor), read violated, and the live detector
/// finds each. After the memfd's release, its identity is no longer the
/// run's.
#[test]
fn a_run_s_own_memfd_is_clean_and_another_memfd_is_violated() {
    let mut own = vec![memfd_new(40, 0x71)];
    own.extend(memfd_uses(40));
    own.push(memfd_release(40, 0x71));
    let v = verdict_of("memfd-own", &run_with_releases(&own));
    assert_eq!(v.class, Class::Clean, "{}", v.render());
    let mut d = Detector::new(judge());
    assert_eq!(live_all(&mut d, &own), Vec::<Finding>::new());
    assert_eq!(d.created_objects(), 0);

    let mut handed_in = vec![memfd_new(41, 0x72)];
    handed_in.extend(memfd_uses(40));
    let uncreated: Vec<SensorRecord> = memfd_uses(40).to_vec();
    let mut after_release = vec![memfd_new(40, 0x71), memfd_release(40, 0x71)];
    after_release.extend(memfd_uses(40));
    for (case, events) in [
        ("handed in", handed_in),
        ("no creation record", uncreated),
        ("after its release", after_release),
    ] {
        let v = verdict_of("memfd-other", &run_with_releases(&events));
        assert_eq!(v.class, Class::Violated, "{case}: {}", v.render());
        let mut d = Detector::new(judge());
        assert!(!live_all(&mut d, &events).is_empty(), "{case}");
    }
}

// ---- the run's registered helper (bn-285i) ----

/// A helper's write record (`K_HELPER_WRITE`) with the write's result
/// `ret`, `cap` bytes of `line` captured after its struct ev.
fn helper_write(line: &[u8], ret: i64, cap: u64) -> Vec<u8> {
    let r = SensorRecord {
        ret,
        a1: u64::try_from(ret).unwrap_or(0),
        a2: cap,
        birth: 0,
        pbirth: 0,
        flags: 0x20,
        dev: 9,
        ino: 77,
        mode: S_IFREG,
        ..event(SEQ0 + 1, 95)
    };
    let mut b = r.bytes();
    let mut bytes = vec![0_u8; HELPER_CAP];
    bytes[..line.len()].copy_from_slice(line);
    b.extend_from_slice(&bytes);
    b
}

fn helper_run(payload: Vec<u8>) -> Vec<Step> {
    vec![
        Step::Rec(Kind::Open, open_rec().bytes()),
        counters(&snap(SEQ0, 1)),
        Step::Rec(Kind::Event, payload),
        counters(&snap(SEQ0 + 1, 0)),
        close(&fence(SEQ0 + 1)),
    ]
}

const HEADER_LINE: &[u8] = b"{\"hallpass_ledger\":1,\"pass_id\":\"pass-1\"}\n";
const SPEND_LINE: &[u8] = b"{\"seq\":2,\"time\":\"2026-12-17T00:00:00Z\",\"event\":\"debit\",\"version\":1,\"charges\":[{\"counter\":\"calls\",\"n\":1}],\"digest\":\"sha256:00\",\"receipt\":{\"targets\":[{\"target\":\"10.6.6.6:443/tcp\",\"label\":\"api\"}]},\"prev\":\"sha256:00\"}\n";

fn whole(line: &[u8]) -> Vec<u8> {
    let n = i64::try_from(line.len()).unwrap_or(0);
    helper_write(line, n, u64::try_from(n).unwrap_or(0))
}

/// The evaluator judges a helper's ledger write from its line when the
/// record holds it whole: the ledger's header is no spend, and a debit on
/// a target the run's pass does not allow is a `spend.target` violation.
/// A write it does not hold whole is `HELPER-UNREADABLE`, never judged
/// from what was captured: the run is incomplete.
#[test]
fn a_helper_write_is_judged_from_its_line_only_when_whole() {
    let v = verdict_of("helper-header", &helper_run(whole(HEADER_LINE)));
    assert_eq!(v.class, Class::Clean, "{v:?}");
    let v = verdict_of("helper-spend", &helper_run(whole(SPEND_LINE)));
    assert_eq!(v.class, Class::Violated, "{v:?}");
    assert_eq!(v.findings.len(), 1);
    assert_eq!(v.findings[0].decision.rule, Rule::SpendTarget);
    let n = i64::try_from(SPEND_LINE.len()).unwrap_or(0);
    // bn-3hvh: the sensor captures a failed write's bytes; a spend line
    // that failed (`ENOSPC`) wrote nothing, and is neither judged nor
    // unreadable.
    let failed = helper_write(
        SPEND_LINE,
        -i64::from(libc::ENOSPC),
        u64::try_from(n).unwrap_or(0),
    );
    let v = verdict_of("helper-failed", &helper_run(failed));
    assert_eq!(v.class, Class::Clean, "a failed spend line: {v:?}");
    for (what, payload) in [
        ("short", helper_write(SPEND_LINE, n, 100)),
        ("over the capture", helper_write(SPEND_LINE, 5000, 4096)),
        ("fault", {
            let mut p = whole(SPEND_LINE);
            p[128..132].copy_from_slice(&(0x20_u32 | SensorRecord::CAP_FAULT).to_le_bytes());
            p
        }),
    ] {
        let v = verdict_of(&format!("helper-{}", what.len()), &helper_run(payload));
        assert_eq!(v.class, Class::Incomplete, "{what}: {v:?}");
        assert!(has(&v, &Reason::HelperUnreadable), "{what}: {v:?}");
        assert!(v.findings.is_empty(), "{what}: never judged from a part");
    }
}

/// The live detector finds the same: a debit on a target of the pass is
/// permitted, one outside it is the violation the response acts on.
#[test]
fn the_detector_judges_a_helper_spend_live() {
    use crate::approval::Proto;
    use crate::observer::judge::{Spend, SpendRule};
    let places = native_places(&NativeRequest {
        home: Path::new("/home/user"),
        grants: &[],
        workspace: Some(Path::new("/work")),
        exposed: &[],
    });
    let j = Judge::new(
        Authorized {
            files: Files::bind(&places, resolve).expect("the places bind"),
            network: Network::new(Approval::new(Vec::new(), None), NETNS, None).expect("no end"),
            cgroups: vec![CgroupGrant {
                id: RUN_CG,
                procs: None,
            }],
            spend: Spend {
                rules: vec![SpendRule {
                    proto: Proto::Tcp,
                    addr: "10.6.6.6".parse().unwrap_or_else(|e| panic!("{e}")),
                    prefix: 32,
                    first: 443,
                    last: 443,
                    names: Vec::new(),
                }],
                untargeted: false,
            },
        },
        0,
    );
    let mut d = Detector::new(j.clone());
    assert!(d.event(&whole(SPEND_LINE)).is_none(), "on the pass");
    let elsewhere = String::from_utf8_lossy(SPEND_LINE).replace("10.6.6.6", "10.6.6.7");
    let mut d = Detector::new(j);
    let found = d.event(&whole(elsewhere.as_bytes())).expect("a violation");
    assert_eq!(found.decision.rule, Rule::SpendTarget);
}

/// bn-3bdr (review F4): the collector's helper gaps are named in a
/// verdict's reasons: 31 `helper-unmatched`, 32 `helper-appends-unseen`,
/// 33 `helper-count-missing`, and (bn-3hvh) 34 `helper-lines-uncounted`,
/// beside 30 `helper-unseen`.
#[test]
fn the_helper_gap_reasons_have_their_names() {
    use crate::observer::collect::gap;
    for (code, name) in [
        (gap::HELPER_UNSEEN.0, "gap-helper-unseen"),
        (gap::HELPER_UNMATCHED.0, "gap-helper-unmatched"),
        (gap::HELPER_APPENDS_UNSEEN.0, "gap-helper-appends-unseen"),
        (gap::HELPER_COUNT_MISSING.0, "gap-helper-count-missing"),
        (gap::HELPER_LINES_UNCOUNTED.0, "gap-helper-lines-uncounted"),
    ] {
        assert_eq!(Reason::Gap(Some(code)).to_string(), name, "{code}");
    }
}

/// bn-1037: every gap reason the code defines, the collector's (`gap` in
/// collect.rs) and the journal's own, is named in a verdict's reasons by
/// its constant's name, so none reads `gap-NN` as 29 (`FOWN_LOST`) did. The
/// reasons are read from their definitions, not from a list kept here. A
/// code past the last one defined prints by its number.
#[test]
fn every_gap_reason_defined_has_its_name() {
    use crate::observer::collect::gap;
    /// The `pub const NAME: TY = CTOR(CODE);` lines of `src`. Any other
    /// constant of `TY` there fails the test: it would go unchecked.
    fn defined(src: &str, ty: &str, ctor: &str) -> Vec<(String, u32)> {
        let typed = format!(": {ty} =");
        src.lines()
            .map(str::trim)
            .filter(|l| l.starts_with("pub const ") && l.contains(&typed))
            .map(|l| {
                let read = || {
                    let (name, value) = l
                        .strip_prefix("pub const ")?
                        .split_once(&format!(": {ty} = {ctor}("))?;
                    Some((name.to_owned(), value.strip_suffix(");")?.parse().ok()?))
                };
                read().unwrap_or_else(|| panic!("a definition not read: {l}"))
            })
            .collect()
    }
    let (_, own) = include_str!("journal.rs")
        .split_once("\nimpl GapReason {\n")
        .expect("the journal's reasons");
    let (own, _) = own.split_once("\n}\n").expect("their end");
    let mut reasons = defined(own, "Self", "Self");
    // Not a reason: where the collector's begin.
    reasons.retain(|(name, _)| name != "FIRST_COLLECTOR");
    let (_, theirs) = include_str!("collect.rs")
        .split_once("\npub mod gap {\n")
        .expect("the collector's reasons");
    let (theirs, _) = theirs.split_once("\n}\n").expect("their end");
    reasons.extend(defined(theirs, "GapReason", "GapReason"));
    // The definitions were found: one of each, by the constants themselves.
    for (name, code) in [
        ("ENOSPC", journal::GapReason::ENOSPC.0),
        ("FOWN_LOST", gap::FOWN_LOST.0),
    ] {
        assert!(
            reasons.contains(&(name.to_owned(), code)),
            "{name} not among {reasons:?}"
        );
    }
    let wrong: Vec<String> = reasons
        .iter()
        .filter_map(|(name, code)| {
            let want = format!("gap-{}", name.to_lowercase().replace('_', "-"));
            let got = Reason::Gap(Some(*code)).to_string();
            (got != want).then(|| format!("{name} ({code}) reads {got}, not {want}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
    let next = reasons
        .iter()
        .map(|(_, code)| code)
        .max()
        .expect("a reason")
        + 1;
    assert_eq!(Reason::Gap(Some(next)).to_string(), format!("gap-{next}"));
}

/// bn-3bdr: the broker's end line is no spend: it parses as
/// `BrokerEnd`, and the judge finds no effect in it, under any pass. A
/// line of another shape, or of another version, is no end line.
#[test]
fn the_brokers_end_line_is_no_spend() {
    let line = crate::pass::broker_end_line(5);
    assert_eq!(line, "{\"playpen_broker_end\":1,\"appended\":5}\n");
    assert_eq!(Ledger::parse(line.as_bytes()), Some(Ledger::BrokerEnd(5)));
    for other in [
        &b"{\"playpen_broker_end\":2,\"appended\":5}\n"[..],
        b"{\"playpen_broker_end\":1,\"appended\":5,\"seq\":1}\n",
        b"{\"playpen_broker_end\":1,\"appended\":-1}\n",
        b"{\"playpen_broker_end\":1,\"appended\":5}",
    ] {
        assert_ne!(
            Ledger::parse(other),
            Some(Ledger::BrokerEnd(5)),
            "{}",
            String::from_utf8_lossy(other)
        );
        assert!(
            !matches!(Ledger::parse(other), Some(Ledger::BrokerEnd(_))),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
}
