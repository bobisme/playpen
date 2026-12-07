//! Rootless tests of the collector against a source the test controls.
//! Each asserts what reached the journal on disk: the events, and the
//! `GAP`, `REJECT` and `ISOLATE` markers that make a run incomplete.
//! (The evaluator, bn-lc3j, will judge these journals; until it merges
//! the tests read the markers themselves.)

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::*;
use crate::observer::journal::{
    self, Config as JournalConfig, DURABLE_FILESYSTEMS, Record, Scan, read_journal,
};

const EPOCH: u64 = 0x1234_5678_9abc_def0;

// ---- directories (as journal_tests.rs: two durable filesystems) ----

const LOGS_BASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/collect-tests");

struct TestDir {
    path: PathBuf,
    logs: PathBuf,
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.logs);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn fs_type(p: &Path) -> i64 {
    let st = nix::sys::statfs::statfs(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    #[allow(
        clippy::useless_conversion,
        reason = "f_type is i64 here, narrower on 32-bit targets"
    )]
    i64::from(st.filesystem_type().0)
}

fn tmpdir(name: &str) -> TestDir {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let base = format!("playpen-collect-{name}-{}", std::process::id());
    let dir = TestDir {
        path: Path::new("/var/tmp").join(&base),
        logs: Path::new(LOGS_BASE).join(&base),
    };
    let _ = std::fs::remove_dir_all(&dir.path);
    let _ = std::fs::remove_dir_all(&dir.logs);
    for p in [&dir.path, &dir.logs] {
        std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert!(
            DURABLE_FILESYSTEMS.iter().any(|&(t, _)| t == fs_type(p)),
            "{} is not on a durable filesystem",
            p.display()
        );
    }
    let dev = |p: &Path| std::fs::metadata(p).map_or_else(|e| panic!("{e}"), |m| m.dev());
    assert_ne!(
        dev(&dir.path),
        dev(&dir.logs),
        "these tests need two filesystems"
    );
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    dir
}

fn journals(dir: &TestDir) -> Journals {
    let mut cfg = JournalConfig::new(dir.path.clone(), dir.logs.join("status.log"));
    cfg.reserve_bytes = 16 * 1024;
    cfg.flush_bytes = 4096;
    Journals::start(cfg).unwrap_or_else(|e| panic!("start: {e}"))
}

// ---- the source ----

#[derive(Default)]
struct Fake {
    ring: VecDeque<Vec<u8>>,
    counters: BTreeMap<u64, RunCounters>,
    misses: Vec<Misses>,
    counters_fail: bool,
    /// A producer that never lets the ring empty: once the ring is empty,
    /// each read issues the next number of this slot, up to `left` more.
    endless: Option<(u64, u64)>,
    /// Records read so far: the consumer position, one unit a record.
    consumed: u64,
    /// The record at the front of the ring is reserved and not yet
    /// committed for this many more reads (`usize::MAX`: never commits).
    busy: usize,
    /// When this many records have been read, slot 1's failed
    /// reservations rise by one (the sensor losing a record meanwhile).
    lose_after: Option<u64>,
}

impl Source for Fake {
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
        if self.ring.is_empty()
            && let Some((slot, left)) = self.endless
            && left > 0
        {
            self.endless = Some((slot, left - 1));
            let s = self.issue(slot);
            self.put(slot, s);
        }
        if self.busy > 0 && !self.ring.is_empty() {
            if self.busy != usize::MAX {
                self.busy -= 1;
            }
            return false;
        }
        self.ring.pop_front().is_some_and(|b| {
            self.consumed += 1;
            if self.lose_after == Some(self.consumed) {
                self.counters.entry(1).or_default().loss_reserve += 1;
            }
            f(&b);
            true
        })
    }

    fn counters(&self, slot: u64) -> io::Result<RunCounters> {
        if self.counters_fail {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(self.counters.get(&slot).copied().unwrap_or_default())
    }

    fn misses(&self) -> io::Result<Vec<Misses>> {
        Ok(self.misses.clone())
    }

    fn positions(&self) -> RingPositions {
        RingPositions {
            consumer: self.consumed,
            producer: self.consumed + self.ring.len() as u64,
        }
    }
}

fn misses(n: u64) -> Vec<Misses> {
    vec![
        Misses {
            name: "task_newtask".to_owned(),
            id: 7,
            misses: n,
        },
        Misses {
            name: "x_vfs_write".to_owned(),
            id: 8,
            misses: 0,
        },
    ]
}

fn counters(seq: u64, live: u64) -> RunCounters {
    let mut c = RunCounters::default();
    c.seq = seq;
    c.live = live;
    c
}

impl Fake {
    /// Issues the run's next number, as the sensor's reserve does, and
    /// returns it.
    fn issue(&mut self, slot: u64) -> u64 {
        let c = self.counters.entry(slot).or_default();
        c.seq = c.seq.wrapping_add(1);
        c.seq
    }

    /// A write record of `slot` with number `seq`, put in the ring.
    fn put(&mut self, slot: u64, seq: u64) -> SensorRecord {
        let r = record(EPOCH, slot, seq);
        self.ring.push_back(r.encode().to_vec());
        r
    }

    /// Issues `n` numbers of `slot` and puts their records in the ring.
    fn writes(&mut self, slot: u64, n: u64) -> Vec<u64> {
        (0..n)
            .map(|_| {
                let s = self.issue(slot);
                self.put(slot, s);
                s
            })
            .collect()
    }

    /// The fence of a run whose tasks all ended.
    fn fence(&mut self, slot: u64) -> RunCounters {
        let c = self.counters.entry(slot).or_default();
        c.live = 0;
        *c
    }
}

fn record(epoch: u64, run: u64, seq: u64) -> SensorRecord {
    SensorRecord {
        kind: 1,
        epoch,
        run,
        seq,
        ts: seq,
        birth: 5,
        pbirth: 0,
        pidfs: 99,
        dev: 8,
        ino: seq.wrapping_add(1000),
        ret: 3,
        a1: 3,
        a2: 0,
        a3: 0,
        cgid: 4,
        pid: 10,
        tgid: 10,
        flags: 2,
        comm: *b"work\0\0\0\0\0\0\0\0\0\0\0\0",
    }
}

/// A collector with run `id` registered on `slot` (counters start at
/// `start`, live 1).
fn with_run(dir: &TestDir, cfg: Config, src: &mut Fake, slot: u64, id: u64) -> Collector {
    let mut c = Collector::new(EPOCH, journals(dir), cfg, &src.misses).expect("collector");
    register(&mut c, src, slot, id, 0);
    c
}

fn register(c: &mut Collector, src: &mut Fake, slot: u64, id: u64, start: u64) {
    let enrolled = counters(start, 1);
    src.counters.insert(slot, enrolled);
    c.register(slot, RunId(id), Role::Run, &enrolled, src, Instant::now())
        .unwrap_or_else(|e| panic!("register {slot}: {e}"));
}

fn read(c: &Collector, id: u64) -> Scan {
    let s = read_journal(&c.journals().path(RunId(id)), RunId(id))
        .unwrap_or_else(|e| panic!("read {id}: {e}"));
    assert_eq!(s.defect, None, "journal {id}: {s:?}");
    s
}

fn events(s: &Scan) -> Vec<u64> {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .map(|r| {
            SensorRecord::decode(&r.payload)
                .expect("an event decodes")
                .seq
        })
        .collect()
}

fn gaps(s: &Scan) -> Vec<(u32, u64)> {
    s.records
        .iter()
        .filter_map(Record::gap)
        .map(|g| (g.reason.0, g.count))
        .collect()
}

fn rejects(s: &Scan) -> Vec<(Reject, u64)> {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::Reject)
        .map(|r| {
            let (why, bytes) = decode_reject(&r.payload).expect("a reject decodes");
            let seq = SensorRecord::decode(bytes).map_or(u64::MAX, |x| x.seq);
            (why, seq)
        })
        .collect()
}

fn isolates(s: &Scan) -> usize {
    s.records.iter().filter(|r| r.kind == Kind::Isolate).count()
}

fn close_of(s: &Scan) -> journal::Close {
    s.records
        .last()
        .and_then(Record::close)
        .unwrap_or_else(|| panic!("no CLOSE last: {:?}", s.records.last()))
}

/// The markers that make a run incomplete, as a reader of the journal
/// sees them: every GAP and REJECT, and a CLOSE that is not complete.
fn incomplete_markers(s: &Scan) -> Vec<String> {
    let mut m: Vec<String> = gaps(s)
        .iter()
        .map(|(r, n)| format!("GAP reason={r} count={n}"))
        .collect();
    m.extend(
        rejects(s)
            .iter()
            .map(|(r, q)| format!("REJECT {r:?} seq={q}")),
    );
    if let Some(c) = s.records.last().and_then(Record::close)
        && !c.complete
    {
        m.push("CLOSE complete=0".to_owned());
    }
    m
}

fn assert_clean(c: &Collector, id: u64, want_events: &[u64]) {
    let s = read(c, id);
    assert_eq!(incomplete_markers(&s), Vec::<String>::new(), "run {id}");
    assert_eq!(isolates(&s), 0, "run {id}");
    let mut got = events(&s);
    got.sort_unstable();
    assert_eq!(got, want_events, "run {id}'s events");
    assert!(close_of(&s).complete, "run {id}");
    let open = Open::decode(&s.records[0].payload).expect("OPEN first");
    assert_eq!(s.records[0].kind, Kind::Open);
    assert_eq!(open.epoch, EPOCH);
}

fn closed(c: &mut Collector, src: &mut Fake, slot: u64, now: Instant) -> Closure {
    let fence = src.fence(slot);
    c.close(slot, &fence, src, now)
        .unwrap_or_else(|e| panic!("close {slot}: {e}"))
}

// ---- decoding ----

#[test]
fn a_record_round_trips_and_malformed_ones_are_named() {
    let r = record(EPOCH, 3, 77);
    let b = r.encode();
    assert_eq!(SensorRecord::decode(&b), Ok(r));
    assert_eq!(
        SensorRecord::decode(&b[..48]),
        Err(DecodeError::Partial(48))
    );
    let mut bad = b;
    bad[0] ^= 1;
    assert!(matches!(
        SensorRecord::decode(&bad),
        Err(DecodeError::Magic(_))
    ));
    let mut bad = b;
    bad[6] = 100;
    assert_eq!(SensorRecord::decode(&bad), Err(DecodeError::Size(100)));
    let mut bad = b;
    bad[4..6].copy_from_slice(&999_u16.to_ne_bytes());
    assert_eq!(SensorRecord::decode(&bad), Err(DecodeError::Kind(999)));
}

#[test]
fn payloads_round_trip() {
    let o = Open {
        epoch: 1,
        slot: 2,
        role: Role::Helper,
        misses: 4,
        counters: counters(5, 6),
    };
    assert_eq!(Open::decode(&o.encode()), Some(o));
    let s = Snapshot {
        epoch: 1,
        misses: 2,
        decoder_errors: 3,
        queue_drops: 4,
        counters: counters(9, 0),
    };
    assert_eq!(Snapshot::decode(&s.encode()), Some(s));
    let b = record(1, 2, 3).encode();
    assert_eq!(
        decode_reject(&encode_reject(Reject::Duplicate, &b)),
        Some((Reject::Duplicate, &b[..]))
    );
}

// ---- the clean run ----

/// Every record of a run, out of order across polls but within the window,
/// is journaled once, and the run closes complete with nothing else.
#[test]
fn a_clean_run_journals_every_record_and_closes_complete() {
    let dir = tmpdir("clean");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    // Numbers 1..=6 issued; 2 and 5 reach the ring late (another CPU).
    let issued: Vec<u64> = (0..6).map(|_| src.issue(1)).collect();
    for &s in &[1, 3, 4, 6] {
        src.put(1, s);
    }
    c.poll(&mut src, t);
    for &s in &[5, 2] {
        src.put(1, s);
    }
    c.poll(&mut src, t + Duration::from_millis(900));
    let closure = closed(&mut c, &mut src, 1, t + Duration::from_millis(950));
    assert!(closure.complete, "{closure:?}");
    assert_clean(&c, 11, &issued);
    assert_eq!(c.take_isolations(), Vec::<RunId>::new());
}

// ---- sequence numbers ----

/// A number missing past the reorder window is a hole, journaled as a gap
/// with the count, and the run is isolated and closes incomplete.
#[test]
fn a_number_missing_past_the_window_is_a_hole() {
    let dir = tmpdir("hole");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let s: Vec<u64> = (0..5).map(|_| src.issue(1)).collect();
    for &n in &[s[0], s[3], s[4]] {
        src.put(1, n);
    }
    c.poll(&mut src, t);
    c.poll(&mut src, t + Duration::from_millis(999));
    assert!(gaps(&read(&c, 11)).is_empty(), "a hole inside the window");
    c.poll(&mut src, t + Duration::from_secs(1));
    assert_eq!(gaps(&read(&c, 11)), [(gap::SEQ_HOLE.0, 2)]);
    // The missing numbers arriving now are settled: rejected.
    src.put(1, s[1]);
    c.poll(&mut src, t + Duration::from_secs(2));
    let closure = closed(&mut c, &mut src, 1, t + Duration::from_secs(2));
    assert!(!closure.complete);
    let j = read(&c, 11);
    assert_eq!(rejects(&j), [(Reject::Settled, s[1])]);
    assert_eq!(isolates(&j), 1, "one isolation request per run");
    assert_eq!(c.take_isolations(), [RunId(11)]);
}

/// Numbers the sensor issued but the ring never delivered are holes at
/// closure, up to the fence's counter: loss at the tail.
#[test]
fn numbers_missing_at_closure_are_holes_up_to_the_fence() {
    let dir = tmpdir("tail");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    src.writes(1, 3);
    src.issue(1);
    src.issue(1);
    c.poll(&mut src, t);
    let closure = closed(&mut c, &mut src, 1, t);
    assert!(!closure.complete);
    let j = read(&c, 11);
    assert_eq!(gaps(&j), [(gap::SEQ_HOLE.0, 2)]);
    assert!(!close_of(&j).complete);
}

// ---- admission ----

/// Records outside the sequence space the sensor issued, seen twice, or of
/// another epoch or an unknown run are rejected with their reason; the ones
/// whose run cannot be trusted go to every open run.
#[test]
fn admission_rejects_replays_and_forgeries() {
    let dir = tmpdir("admit");
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 100);
    register(&mut c, &mut src, 2, 22, 0);
    let t = Instant::now();
    let good = src.writes(1, 2);
    // A genuine record of run 1 relabeled to another epoch.
    src.ring
        .push_back(record(EPOCH ^ 1, 1, good[0]).encode().to_vec());
    // A duplicate of a record admitted.
    src.put(1, good[0]);
    // A forgery with the next number: beyond the counter.
    src.put(1, good[1] + 1);
    // A number at or below the run's start.
    src.put(1, 100);
    // A run nobody registered.
    src.put(9, 1);
    c.poll(&mut src, t);
    let other = src.writes(2, 1);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let j1 = read(&c, 11);
    assert_eq!(events(&j1), good);
    assert_eq!(
        rejects(&j1),
        [
            (Reject::Epoch, good[0]),
            (Reject::Settled, good[0]),
            (Reject::BeyondCounter, good[1] + 1),
            (Reject::BeforeStart, 100),
            (Reject::UnknownRun, 1),
        ]
    );
    let j2 = read(&c, 22);
    assert_eq!(events(&j2), other);
    assert_eq!(
        rejects(&j2),
        [(Reject::Epoch, good[0]), (Reject::UnknownRun, 1)],
        "the untrusted records go to every open run"
    );
    for j in [&j1, &j2] {
        assert!(!close_of(j).complete);
        assert_eq!(isolates(j), 1);
    }
    assert_eq!(c.stats().rejected, 5);
}

/// A run's counter that cannot be read admits nothing: the record is
/// rejected.
#[test]
fn a_record_whose_counter_cannot_be_read_is_rejected() {
    let dir = tmpdir("ctrread");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    src.writes(1, 1);
    src.counters_fail = true;
    let t = Instant::now();
    c.poll(&mut src, t);
    src.counters_fail = false;
    closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert_eq!(rejects(&j), [(Reject::CounterRead, 1)]);
    assert!(
        gaps(&j).contains(&(gap::COUNTER_READ.0, 1)),
        "{:?}",
        gaps(&j)
    );
    assert!(!close_of(&j).complete);
}

// ---- loss counters ----

/// Each per-run loss counter's rise is a gap of that run with the rise; a
/// counter lower than before is a regression; another run is untouched.
#[test]
fn per_run_loss_counters_go_to_their_run() {
    for (name, reason, f) in [
        (
            "reserve",
            gap::RING_RESERVE,
            (|c: &mut RunCounters| c.loss_reserve += 3) as fn(&mut RunCounters),
        ),
        ("insert", gap::LINEAGE_INSERT, |c| c.loss_insert += 3),
        ("stage2", gap::STAGE2_MISSED, |c| c.stage2_missed += 3),
        ("storage", gap::STORAGE_REFUSED, |c| c.refuse_storage += 3),
    ] {
        let dir = tmpdir(name);
        let mut src = Fake::default();
        let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        register(&mut c, &mut src, 1, 11, 0);
        register(&mut c, &mut src, 2, 22, 0);
        let t = Instant::now();
        src.writes(1, 2);
        let b = src.writes(2, 2);
        c.poll(&mut src, t);
        f(src.counters.get_mut(&1).expect("run 1"));
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        closed(&mut c, &mut src, 2, t);
        let j = read(&c, 11);
        assert_eq!(gaps(&j), [(reason.0, 3)], "{name}");
        assert!(!close_of(&j).complete, "{name}");
        assert_clean(&c, 22, &b);
    }
}

/// A sequence counter that wraps, or counters that are reset, are lower
/// than before: the run is incomplete.
#[test]
fn a_wrapped_or_reset_counter_is_a_regression() {
    let dir = tmpdir("wrap");
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, u64::MAX - 2);
    register(&mut c, &mut src, 2, 22, 0);
    register(&mut c, &mut src, 3, 33, 0);
    let t = Instant::now();
    // Run 1 wraps: MAX-1, MAX, 0, 1.
    let w = src.writes(1, 4);
    assert_eq!(w, [u64::MAX - 1, u64::MAX, 0, 1]);
    src.writes(2, 3);
    c.poll(&mut src, t);
    // Run 2's counters are reset.
    let ctr = src.counters.get_mut(&2).expect("run 2");
    *ctr = counters(0, 1);
    src.writes(2, 1);
    let three = src.writes(3, 2);
    c.poll(&mut src, t);
    for slot in 1..=3 {
        closed(&mut c, &mut src, slot, t);
    }
    let j1 = read(&c, 11);
    assert!(
        gaps(&j1).contains(&(gap::COUNTER_REGRESS.0, 1)),
        "{:?}",
        gaps(&j1)
    );
    assert!(!close_of(&j1).complete);
    let j2 = read(&c, 22);
    assert!(
        gaps(&j2).contains(&(gap::COUNTER_REGRESS.0, 1)),
        "{:?}",
        gaps(&j2)
    );
    assert!(!close_of(&j2).complete);
    assert_clean(&c, 33, &three);
}

/// Recursion misses of any tracing program are loss for every open run,
/// the one with no task involved included; a run registered later is
/// clean.
#[test]
fn recursion_misses_go_to_every_open_run() {
    let dir = tmpdir("misses");
    let mut src = Fake {
        misses: misses(10),
        ..Fake::default()
    };
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 0);
    register(&mut c, &mut src, 2, 22, 0);
    let t = Instant::now();
    c.poll(&mut src, t);
    src.misses = misses(14);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    register(&mut c, &mut src, 3, 33, 0);
    let later = src.writes(3, 2);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 3, t);
    for id in [11, 22] {
        let j = read(&c, id);
        assert_eq!(gaps(&j), [(gap::RECURSION.0, 4)], "run {id}");
        assert!(!close_of(&j).complete, "run {id}");
    }
    assert_clean(&c, 33, &later);
}

/// A record that does not decode, or a partial one, is loss for every open
/// run; a later run is clean.
#[test]
fn undecodable_and_partial_records_go_to_every_open_run() {
    for (name, bytes, reason) in [
        (
            "decoder",
            {
                let mut b = record(EPOCH, 1, 1).encode().to_vec();
                b[4..6].copy_from_slice(&999_u16.to_ne_bytes());
                b
            },
            gap::DECODER,
        ),
        (
            "partial",
            record(EPOCH, 1, 1).encode()[..48].to_vec(),
            gap::PARTIAL,
        ),
    ] {
        let dir = tmpdir(name);
        let mut src = Fake::default();
        let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        register(&mut c, &mut src, 1, 11, 0);
        register(&mut c, &mut src, 2, 22, 0);
        let t = Instant::now();
        src.ring.push_back(bytes);
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        closed(&mut c, &mut src, 2, t);
        register(&mut c, &mut src, 3, 33, 0);
        let later = src.writes(3, 1);
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 3, t);
        for id in [11, 22] {
            let j = read(&c, id);
            assert_eq!(gaps(&j), [(reason.0, 1)], "{name}: run {id}");
            assert!(!close_of(&j).complete, "{name}: run {id}");
        }
        assert_clean(&c, 33, &later);
    }
}

/// Records the collector's own queue drops go to their run; drops of an
/// unknown run's records go to every open run.
#[test]
fn queue_drops_go_to_their_run() {
    let dir = tmpdir("queue");
    let mut src = Fake::default();
    let cfg = Config {
        queue: 2,
        ..Config::default()
    };
    let mut c = Collector::new(EPOCH, journals(&dir), cfg, &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 0);
    register(&mut c, &mut src, 2, 22, 0);
    let t = Instant::now();
    src.writes(1, 5);
    // A slow consumer: fill without processing.
    assert_eq!(c.fill(&mut src, 100), 5);
    c.process(&src, 100, t);
    c.check(&src, t);
    let b = src.writes(2, 2);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let j1 = read(&c, 11);
    assert_eq!(events(&j1), [1, 2]);
    assert!(
        gaps(&j1).contains(&(gap::QUEUE_DROP.0, 3)),
        "{:?}",
        gaps(&j1)
    );
    assert!(!close_of(&j1).complete);
    assert_clean(&c, 22, &b);
    assert_eq!(c.stats().queue_drops, 3);

    // Unknown run's records dropped: every open run.
    let dir = tmpdir("queue-unknown");
    let mut src = Fake::default();
    let mut c = Collector::new(EPOCH, journals(&dir), cfg, &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 0);
    register(&mut c, &mut src, 2, 22, 0);
    for s in 1..=4 {
        src.put(9, s);
    }
    c.fill(&mut src, 100);
    c.check(&src, t);
    for id in [11, 22] {
        let j = read(&c, id);
        assert_eq!(gaps(&j), [(gap::QUEUE_DROP.0, 2)], "run {id}");
    }
}

// ---- closure and after ----

/// A fence with a live task is refused and changes nothing; a record of a
/// closed run is a late event: refused by the journal and logged.
#[test]
fn closure_needs_live_0_and_a_later_record_is_late() {
    let dir = tmpdir("late");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let w = src.writes(1, 1);
    let live = counters(1, 1);
    assert_eq!(
        c.close(1, &live, &mut src, t),
        Err(CollectError::Live { slot: 1, live: 1 })
    );
    assert_eq!(c.open_runs(), [(1, RunId(11))]);
    closed(&mut c, &mut src, 1, t);
    assert_clean(&c, 11, &w);
    src.put(1, 1);
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    let log = std::fs::read_to_string(dir.logs.join("status.log")).expect("status log");
    assert!(
        log.lines()
            .any(|l| l.starts_with("LATE-EVENT run=000000000000000b")),
        "{log}"
    );
}

/// With isolation off, losses are journaled but no isolation is requested.
#[test]
fn isolation_none_requests_nothing() {
    let dir = tmpdir("noiso");
    let mut src = Fake::default();
    let cfg = Config {
        isolation: Isolation::None,
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    src.issue(1);
    let t = Instant::now();
    closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert_eq!(gaps(&j), [(gap::SEQ_HOLE.0, 1)]);
    assert_eq!(isolates(&j), 0);
    assert_eq!(c.take_isolations(), Vec::<RunId>::new());
}

/// A run still open when the collector ends gets STOP and no CLOSE.
#[test]
fn finish_stops_open_runs() {
    let dir = tmpdir("stop");
    let mut src = Fake::default();
    let c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let path = c.journals().path(RunId(11));
    c.finish().expect("finish");
    let j = read_journal(&path, RunId(11)).expect("read");
    assert_eq!(j.records.last().map(|r| r.kind), Some(Kind::Stop));
}

/// A number seen twice while a lower one is still missing is a duplicate.
#[test]
fn a_number_seen_twice_above_a_missing_one_is_a_duplicate() {
    let dir = tmpdir("dup");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let first = src.issue(1);
    let second = src.issue(1);
    src.put(1, second);
    src.put(1, second);
    src.put(1, first);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert_eq!(rejects(&j), [(Reject::Duplicate, second)]);
    assert_eq!(events(&j), [second, first]);
    assert_eq!(gaps(&j), []);
    assert!(!close_of(&j).complete);
}

/// Numbers up to the last `u64` are admitted and settled without
/// overflow; the run closes complete at a fence of `u64::MAX`.
#[test]
fn numbers_up_to_the_last_u64_are_admitted_without_overflow() {
    let dir = tmpdir("last");
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, u64::MAX - 3);
    let t = Instant::now();
    let w = src.writes(1, 3);
    assert_eq!(w, [u64::MAX - 2, u64::MAX - 1, u64::MAX]);
    // The last one first, so it waits above a missing number.
    let last = src.ring.pop_back().expect("a record");
    src.ring.push_front(last);
    c.poll(&mut src, t);
    let closure = closed(&mut c, &mut src, 1, t);
    assert!(closure.complete, "{closure:?}");
    assert_clean(&c, 11, &w);
    // And a hole there is counted at the fence.
    register(&mut c, &mut src, 2, 22, u64::MAX - 2);
    src.issue(2);
    src.issue(2);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 2, t);
    assert_eq!(gaps(&read(&c, 22)), [(gap::SEQ_HOLE.0, 2)]);
}

// ---- bounded turns (review th-3tbcrc) ----

#[test]
fn settings_out_of_range_are_refused() {
    let ok = Config::default();
    assert_eq!(ok.validate(), Ok(()));
    for (name, cfg) in [
        ("queue", Config { queue: 0, ..ok }),
        (
            "queue",
            Config {
                queue: MAX_RECORDS + 1,
                ..ok
            },
        ),
        (
            "turn_records",
            Config {
                turn_records: 0,
                ..ok
            },
        ),
        (
            "check_records",
            Config {
                check_records: usize::MAX,
                ..ok
            },
        ),
        (
            "turn_time",
            Config {
                turn_time: Duration::ZERO,
                ..ok
            },
        ),
        (
            "turn_time",
            Config {
                turn_time: Duration::from_secs(5),
                ..ok
            },
        ),
        (
            "reorder_window",
            Config {
                reorder_window: Duration::from_secs(3600),
                ..ok
            },
        ),
        (
            "close_drain",
            Config {
                close_drain: Duration::ZERO,
                ..ok
            },
        ),
    ] {
        assert_eq!(cfg.validate(), Err(CollectError::Config(name)), "{cfg:?}");
    }
    let dir = tmpdir("badcfg");
    let bad = Config { queue: 0, ..ok };
    assert_eq!(
        Collector::new(EPOCH, journals(&dir), bad, &[]).err(),
        Some(CollectError::Config("queue"))
    );
}

/// A ring that never empties: each poll turn returns within its record
/// bound, checks for loss during it, and a loss raised while production
/// goes on is gapped and isolated before the producer stops.
#[test]
fn a_ring_that_never_empties_cannot_starve_the_loss_checks() {
    let dir = tmpdir("endless");
    let mut src = Fake::default();
    let cfg = Config {
        turn_records: 1000,
        check_records: 300,
        turn_time: MAX_TURN_TIME,
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    // Far more than any turn may read, so an unbounded turn shows itself
    // by its count rather than by hanging.
    src.endless = Some((1, 200_000));
    let t = Instant::now();
    let turn = c.poll(&mut src, t);
    assert_eq!(
        turn,
        Turn {
            read: 1000,
            drained: false,
            busy: 0,
            // At 300, 600 and 900 records, and before it returns.
            checks: 4
        }
    );
    // The ring fills: the sensor counts failed reservations while the
    // producer keeps going.
    src.counters.get_mut(&1).expect("run 1").loss_reserve += 7;
    let turn = c.poll(&mut src, t);
    assert!(!turn.drained && turn.read <= 1000, "{turn:?}");
    assert!(
        src.endless.is_some_and(|(_, left)| left > 0),
        "the producer stopped"
    );
    assert_eq!(c.take_isolations(), [RunId(11)]);
    let j = read(&c, 11);
    assert!(
        gaps(&j).contains(&(gap::RING_RESERVE.0, 7)),
        "{:?}",
        gaps(&j)
    );
}

/// The time bound: a turn whose source is slow stops at the turn time.
#[test]
fn a_turn_stops_at_its_time_bound() {
    struct Slow(Fake);
    impl Source for Slow {
        fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
            std::thread::sleep(Duration::from_micros(200));
            self.0.next_record(f)
        }
        fn counters(&self, slot: u64) -> io::Result<RunCounters> {
            self.0.counters(slot)
        }
        fn misses(&self) -> io::Result<Vec<Misses>> {
            self.0.misses()
        }
        fn positions(&self) -> RingPositions {
            self.0.positions()
        }
    }
    let dir = tmpdir("slow");
    let mut fake = Fake::default();
    let cfg = Config {
        turn_time: Duration::from_millis(30),
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut fake, 1, 11);
    // 5000 records at 200 us each: an unbounded turn takes a second or
    // more and then ends, so it fails here rather than hanging.
    fake.endless = Some((1, 5000));
    let mut src = Slow(fake);
    let started = Instant::now();
    let turn = c.poll(&mut src, started);
    let took = started.elapsed();
    // The time bound is checked between batches, so a turn can overrun it
    // by one batch, and by more on a loaded machine: assert the turn ended
    // on it (not by draining) before it read everything, not a wall time.
    assert!(!turn.drained && turn.read < 5000, "{turn:?} in {took:?}");
}

// ---- the misses baseline at registration (review th-331y9e) ----

/// Misses that rose while no run was open are not charged to a run that
/// registers after them.
#[test]
fn misses_before_registration_are_not_the_new_runs() {
    let dir = tmpdir("missbefore");
    let mut src = Fake {
        misses: misses(10),
        ..Fake::default()
    };
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    src.misses = misses(14);
    register(&mut c, &mut src, 1, 11, 0);
    let w = src.writes(1, 2);
    let t = Instant::now();
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    assert_clean(&c, 11, &w);
}

/// Misses that rose while a run was open are that run's when another
/// registers before the next poll, and not the new run's.
#[test]
fn misses_while_a_run_is_open_go_to_it_not_to_a_run_registered_after() {
    let dir = tmpdir("missopen");
    let mut src = Fake {
        misses: misses(10),
        ..Fake::default()
    };
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 0);
    let t = Instant::now();
    c.poll(&mut src, t);
    src.misses = misses(14);
    register(&mut c, &mut src, 2, 22, 0);
    let w = src.writes(2, 2);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let j1 = read(&c, 11);
    assert_eq!(gaps(&j1), [(gap::RECURSION.0, 4)]);
    assert!(!close_of(&j1).complete);
    assert_clean(&c, 22, &w);
}

// ---- closure waits for the ring to empty (review th-2tfocy) ----

/// A record of 48 bytes: the decoder cannot attribute it.
fn partial() -> Vec<u8> {
    record(EPOCH, 1, 1).encode()[..48].to_vec()
}

/// With one record per turn, closure has seen every number of the run
/// after its last record, but a partial record behind it was raised before
/// the fence: the run is incomplete, not complete.
#[test]
fn closure_reads_global_loss_behind_the_runs_last_record() {
    let dir = tmpdir("behind");
    let mut src = Fake::default();
    let cfg = Config {
        turn_records: 1,
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    src.writes(1, 3);
    src.ring.push_back(partial());
    let t = Instant::now();
    let closure = closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert!(!closure.complete, "{:?}", incomplete_markers(&j));
    assert_eq!(gaps(&j), [(gap::PARTIAL.0, 1)]);
    assert_eq!(events(&j).len(), 3);
}

/// The same for a run with no events, whose every number is seen before
/// closure reads anything, and an unknown run's record behind another's.
#[test]
fn closure_of_a_run_without_events_reads_the_ring_to_empty() {
    let dir = tmpdir("noevents");
    let mut src = Fake::default();
    let cfg = Config {
        turn_records: 1,
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    register(&mut c, &mut src, 2, 22, 0);
    src.writes(2, 1);
    src.ring.push_back(record(EPOCH, 9, 1).encode().to_vec());
    let t = Instant::now();
    let closure = closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert!(!closure.complete, "{:?}", incomplete_markers(&j));
    assert_eq!(
        rejects(&j).iter().map(|(why, _)| *why).collect::<Vec<_>>(),
        [Reject::UnknownRun]
    );
}

/// A run closes complete while another run writes without pause: closure
/// drains to the producer position it read, not to an empty ring.
#[test]
fn a_run_closes_complete_while_another_keeps_writing() {
    let dir = tmpdir("busyring");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    register(&mut c, &mut src, 2, 22, 0);
    let w = src.writes(1, 2);
    src.endless = Some((2, u64::MAX));
    let t = Instant::now();
    let started = Instant::now();
    let closure = closed(&mut c, &mut src, 1, t);
    let took = started.elapsed();
    assert!(closure.complete, "{:?}", incomplete_markers(&read(&c, 11)));
    assert_clean(&c, 11, &w);
    assert_eq!(c.stats().close_undrained, 0);
    assert!(took < Duration::from_secs(1), "closure took {took:?}");
}

/// A busy record (reserved, not committed) ahead of a partial record: the
/// ring gives nothing while the producer is ahead, so closure waits; once
/// the record commits, the partial record behind it is read and the run
/// is incomplete.
#[test]
fn a_busy_record_does_not_end_the_drain() {
    let dir = tmpdir("busy");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    register(&mut c, &mut src, 2, 22, 0);
    src.writes(2, 1);
    src.ring.push_back(partial());
    src.busy = 50;
    let t = Instant::now();
    let closure = closed(&mut c, &mut src, 1, t);
    let j = read(&c, 11);
    assert!(!closure.complete, "{:?}", incomplete_markers(&j));
    assert_eq!(gaps(&j), [(gap::PARTIAL.0, 1)]);
    assert!(c.stats().busy >= 50, "{:?}", c.stats());
    assert!(src.ring.is_empty());
}

/// A busy record that never commits: closure stops at its drain time and
/// the run is incomplete, with the reason named.
#[test]
fn a_record_that_stays_busy_leaves_the_closing_run_incomplete() {
    let dir = tmpdir("stuck");
    let mut src = Fake::default();
    let cfg = Config {
        close_drain: Duration::from_millis(50),
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    let w = src.writes(1, 2);
    let t = Instant::now();
    c.poll(&mut src, t);
    src.ring.push_back(partial());
    src.busy = usize::MAX;
    let started = Instant::now();
    let closure = closed(&mut c, &mut src, 1, t);
    let took = started.elapsed();
    let j = read(&c, 11);
    assert!(!closure.complete, "{:?}", incomplete_markers(&j));
    assert_eq!(gaps(&j), [(gap::CLOSE_UNDRAINED.0, 1)]);
    assert_eq!(events(&j).len(), w.len());
    assert_eq!(c.stats().close_undrained, 1);
    assert!(took < Duration::from_secs(1), "closure took {took:?}");
}

// ---- the ring before registration (review th-swmka6) ----

/// A partial record and an unknown run's record in the ring before a run
/// registers, with no run open: they are no run's, and the new run is
/// clean.
#[test]
fn ring_loss_before_registration_with_no_run_open_is_not_the_new_runs() {
    let dir = tmpdir("ringbefore");
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    src.ring.push_back(partial());
    src.ring.push_back(record(EPOCH, 9, 1).encode().to_vec());
    register(&mut c, &mut src, 1, 11, 0);
    let w = src.writes(1, 2);
    let t = Instant::now();
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    assert_clean(&c, 11, &w);
    assert_eq!(c.stats().decoder_errors, 1);
}

/// The same with run 11 open: 11 is charged, and 22, registered after the
/// records, is clean.
#[test]
fn ring_loss_before_registration_goes_to_the_runs_already_open() {
    let dir = tmpdir("ringopen");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    c.poll(&mut src, t);
    src.ring.push_back(partial());
    src.ring.push_back(record(EPOCH, 9, 1).encode().to_vec());
    register(&mut c, &mut src, 2, 22, 0);
    let w = src.writes(2, 2);
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let j1 = read(&c, 11);
    assert_eq!(gaps(&j1), [(gap::PARTIAL.0, 1)]);
    assert_eq!(
        rejects(&j1).iter().map(|(why, _)| *why).collect::<Vec<_>>(),
        [Reject::UnknownRun]
    );
    assert!(!close_of(&j1).complete);
    assert_clean(&c, 22, &w);
}

// ---- the collector's journals through the evaluator (review cr-h2kbc5) ----

/// The evaluator's verdict on run `id`, judged as the evaluator's own tests
/// judge (writes on superblock 8, the fake records' device, are the
/// workspace's).
fn verdict(dir: &TestDir, id: u64) -> crate::observer::evaluate::Verdict {
    crate::observer::evaluate::evaluate(
        &dir.path,
        &dir.logs.join("status.log"),
        &[RunId(id)],
        |_| Some(crate::observer::evaluate::tests::judge()),
    )
    .into_iter()
    .find(|v| v.run == RunId(id))
    .unwrap_or_else(|| panic!("no verdict for {id}"))
}

/// A clean run, as the collector journals it, is clean to the evaluator:
/// its OPEN, counter snapshots and CLOSE detail (drained=1 included) read
/// as the evaluator expects.
#[test]
fn the_collectors_clean_journal_is_clean_to_the_evaluator() {
    let dir = tmpdir("evalclean");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let w = src.writes(1, 5);
    let t = Instant::now();
    c.poll(&mut src, t);
    let closure = closed(&mut c, &mut src, 1, t);
    assert!(closure.complete);
    assert_clean(&c, 11, &w);
    c.finish().expect("finish");
    let v = verdict(&dir, 11);
    assert_eq!(
        v.class,
        crate::observer::evaluate::Class::Clean,
        "{}",
        v.render()
    );
}

/// A slot reused after a lossy run: the sensor's loss counters keep the
/// first run's totals, and enrollment hands them on (as
/// `Origins::enroll` does). The first run is incomplete and the second,
/// clean, run is clean.
#[test]
fn a_clean_run_on_a_slot_reused_after_loss_is_clean_to_the_evaluator() {
    let dir = tmpdir("evalreuse");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    src.writes(1, 3);
    src.counters.get_mut(&1).expect("run 1").loss_reserve += 4;
    let t = Instant::now();
    c.poll(&mut src, t);
    assert!(!closed(&mut c, &mut src, 1, t).complete);
    // The slot's next enrollment: the counters as they are, live 1.
    let mut enrolled = src.counters[&1];
    enrolled.live = 1;
    src.counters.insert(1, enrolled);
    c.register(1, RunId(12), Role::Run, &enrolled, &mut src, t)
        .expect("register 12");
    let w = src.writes(1, 5);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    assert_clean(&c, 12, &w);
    c.finish().expect("finish");
    let first = verdict(&dir, 11);
    assert_eq!(
        first.class,
        crate::observer::evaluate::Class::Incomplete,
        "{}",
        first.render()
    );
    let second = verdict(&dir, 12);
    assert_eq!(
        second.class,
        crate::observer::evaluate::Class::Clean,
        "{}",
        second.render()
    );
}

// ---- a check at or before every check_records records (review th-3l4t9e) ----

/// With `check_records` 3 and a ring that never empties, every turn checks at
/// least once per 3 records read, and a loss the sensor counts after the
/// third record is journaled as a GAP with its isolation request before
/// the seventh record is admitted.
#[test]
fn a_check_runs_at_or_before_every_check_records_records() {
    let dir = tmpdir("checkevery");
    let mut src = Fake::default();
    let cfg = Config {
        check_records: 3,
        turn_records: 30,
        turn_time: MAX_TURN_TIME,
        ..Config::default()
    };
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    src.endless = Some((1, 1000));
    src.lose_after = Some(3);
    let t = Instant::now();
    for _ in 0..4 {
        let turn = c.poll(&mut src, t);
        assert!(turn.read <= 30, "{turn:?}");
        assert!(turn.checks >= turn.read / 3, "{turn:?}");
    }
    assert_eq!(c.take_isolations(), [RunId(11)]);
    let j = read(&c, 11);
    let at = |want: &dyn Fn(&journal::Record) -> bool| {
        j.records
            .iter()
            .position(want)
            .unwrap_or_else(|| panic!("not in the journal"))
    };
    let gap = at(&|r| r.gap().is_some_and(|g| g.reason == gap::RING_RESERVE));
    let isolate = at(&|r| r.kind == Kind::Isolate);
    let seventh = at(&|r| {
        r.kind == Kind::Event && SensorRecord::decode(&r.payload).is_ok_and(|e| e.seq == 7)
    });
    assert!(
        gap < seventh && isolate < seventh,
        "GAP at {gap}, ISOLATE at {isolate}, event 7 at {seventh}"
    );
}
