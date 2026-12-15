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
    /// The epoch the source reads, when not [`EPOCH`].
    other_epoch: Option<u64>,
    /// Each slot's claim, when the test set one: the closure fence is
    /// read only for that holder.
    holders: BTreeMap<u64, u64>,
    /// The guard's lost file-owner records.
    fown_lost: u64,
    /// The lost file-owner records cannot be read.
    fown_lost_fails: bool,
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

    fn fown_lost(&self) -> io::Result<u64> {
        if self.fown_lost_fails {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        Ok(self.fown_lost)
    }

    fn positions(&self) -> RingPositions {
        RingPositions {
            consumer: self.consumed,
            producer: self.consumed + self.ring.len() as u64,
        }
    }

    fn epoch(&self) -> u64 {
        self.other_epoch.unwrap_or(EPOCH)
    }

    fn closure(&self, slot: u64, holder: u64) -> io::Result<Option<RunCounters>> {
        let c = self.counters(slot)?;
        let claim = self.holders.get(&slot).is_none_or(|&h| h == holder);
        Ok((c.live == 0 && claim).then_some(c))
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
        mode: 0o100_644,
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
    c.register(
        slot,
        RunId(id),
        Role::Run,
        holder(slot),
        &enrolled,
        src,
        Instant::now(),
    )
    .unwrap_or_else(|e| panic!("register {slot}: {e}"));
}

/// The claim the tests give slot `slot`'s root.
const fn holder(slot: u64) -> u64 {
    5000 + slot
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
    src.fence(slot);
    c.end(slot).unwrap_or_else(|e| panic!("end {slot}: {e}"));
    c.close(slot, src, now)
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
    assert_eq!(c.close(1, &mut src, t), Err(CollectError::NotEnded(1)));
    c.end(1).expect("end");
    assert_eq!(
        c.close(1, &mut src, t),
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
        fn fown_lost(&self) -> io::Result<u64> {
            self.0.fown_lost()
        }
        fn positions(&self) -> RingPositions {
            self.0.positions()
        }
        fn epoch(&self) -> u64 {
            self.0.epoch()
        }
        fn closure(&self, slot: u64, holder: u64) -> io::Result<Option<RunCounters>> {
            self.0.closure(slot, holder)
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
    c.register(1, RunId(12), Role::Run, holder(1), &enrolled, &mut src, t)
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

// ---- registration, closure and recovery (bn-2g38) ----

use crate::observer::evaluate::{Class, Verdict, evaluate};
use crate::observer::registry::{Registration, State};

/// Every verdict for the journal directory, with no run named by the
/// caller: the runs are those the directory and the status log hold.
fn verdicts(dir: &TestDir) -> Vec<Verdict> {
    evaluate(&dir.path, &dir.logs.join("status.log"), &[], |_| {
        Some(crate::observer::evaluate::tests::judge())
    })
}

fn verdict_of(vs: &[Verdict], id: u64) -> &Verdict {
    vs.iter()
        .find(|v| v.run == RunId(id))
        .unwrap_or_else(|| panic!("no verdict for {id}"))
}

/// The run's reasons, as the evaluator names them.
fn reasons(v: &Verdict) -> Vec<String> {
    v.reasons.iter().map(ToString::to_string).collect()
}

fn status_log(dir: &TestDir) -> String {
    std::fs::read_to_string(dir.logs.join("status.log")).expect("status log")
}

fn registration(dir: &TestDir, id: u64) -> Option<Registration> {
    let path = dir.path.join(format!("run-{}.reg", RunId(id)));
    std::fs::read(&path)
        .ok()
        .map(|b| Registration::decode(&b).unwrap_or_else(|| panic!("{}: {b:?}", path.display())))
}

/// The collector stops as a SIGKILL stops it: whatever it read from the
/// ring or buffered for the journals and did not flush is gone. (Nothing
/// of it runs on drop; the guest tests kill a real collector process.)
fn killed(c: Collector) {
    drop(c);
}

/// The registration is on disk, whole, when register returns, before the
/// journal's first flush; the supervisor's end rewrites it as ended; a run
/// id is never registered twice.
#[test]
fn a_run_is_registered_on_disk_before_register_returns() {
    let dir = tmpdir("reg");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 3, 11);
    assert_eq!(
        registration(&dir, 11),
        Some(Registration {
            run: RunId(11),
            epoch: EPOCH,
            slot: 3,
            role: Role::Run,
            holder: holder(3),
            start: 0,
            pidns: None,
            state: State::Open,
        })
    );
    assert!(
        !dir.path.join(format!("run-{}.reg.tmp", RunId(11))).exists(),
        "no temporary file is left"
    );
    c.end(3).expect("end");
    assert_eq!(registration(&dir, 11).map(|r| r.state), Some(State::Ended));
    let mut again = src.counters[&3];
    again.live = 1;
    assert_eq!(
        c.register(
            4,
            RunId(11),
            Role::Run,
            holder(4),
            &again,
            &mut src,
            Instant::now()
        ),
        Err(CollectError::Journal(Error::Exists(RunId(11))))
    );
    assert_eq!(registration(&dir, 11).map(|r| r.slot), Some(3));
}

/// Closure waits for the supervisor's end and then for a live count of 0
/// in the run's own epoch, under the run's claim; until then nothing is
/// closed. The fence is read after the drain: a record of the run that
/// raised the counter while the drain ran is seen, not a hole.
#[test]
fn closure_needs_the_end_a_live_count_of_0_in_its_epoch_and_its_claim() {
    let dir = tmpdir("fence");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let mut w = src.writes(1, 2);
    c.poll(&mut src, t);
    assert_eq!(c.close(1, &mut src, t), Err(CollectError::NotEnded(1)));
    c.end(1).expect("end");
    // A task of the run lives (one that left the run's cgroup counts
    // as much as one inside it).
    assert_eq!(
        c.close(1, &mut src, t),
        Err(CollectError::Live { slot: 1, live: 1 })
    );
    src.fence(1);
    // The source reads another load: no fence of the run's epoch.
    src.other_epoch = Some(EPOCH ^ 0xff);
    assert_eq!(
        c.close(1, &mut src, t),
        Err(CollectError::Epoch {
            ours: EPOCH,
            source: EPOCH ^ 0xff
        })
    );
    src.other_epoch = None;
    // The slot's claim is another root's.
    src.holders.insert(1, holder(1) + 1);
    assert!(matches!(
        c.close(1, &mut src, t),
        Err(CollectError::Live { slot: 1, .. })
    ));
    src.holders.insert(1, holder(1));
    assert_eq!(c.open_runs(), [(1, RunId(11))]);
    // A last record, already numbered, still in the ring at closure.
    w.extend(src.writes(1, 1));
    src.fence(1);
    let closure = c.close(1, &mut src, t).expect("close");
    assert!(closure.complete);
    assert_clean(&c, 11, &w);
    let j = read(&c, 11);
    let detail = String::from_utf8(close_of(&j).detail).expect("ascii");
    assert!(detail.contains(" seq=3 "), "{detail}");
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    assert_eq!(
        verdict_of(&vs, 11).class,
        Class::Clean,
        "{}",
        verdict_of(&vs, 11).render()
    );
}

/// A record of the run held back past its CLOSE (reserved before the
/// closure and committed after, here a test's delay) is a late event: the
/// journal refuses it, the status log and a marker name the run, and the
/// evaluator turns the run that closed complete into incomplete.
#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "the collector, time, writes, journal, verdict"
)]
fn a_record_held_back_past_close_is_a_late_event_and_the_run_incomplete() {
    let dir = tmpdir("held");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let w = src.writes(1, 3);
    c.poll(&mut src, t);
    let held = record(EPOCH, 1, w[1]).encode().to_vec();
    assert!(closed(&mut c, &mut src, 1, t).complete);
    src.ring.push_back(held);
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    assert!(
        status_log(&dir)
            .lines()
            .any(|l| l == format!("LATE-EVENT run={} kind=Event", RunId(11))),
        "{}",
        status_log(&dir)
    );
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 11);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    let r = reasons(v);
    assert!(r.contains(&"status-LATE-EVENT".to_owned()), "{r:?}");
    assert!(r.contains(&"late-marker".to_owned()), "{r:?}");
}

/// A collector killed with the sensor's maps kept: on restart, recovery
/// cuts the torn tail and appends RESUME, the run of this epoch is open
/// again with the numbers it journaled, the records the dead collector
/// read and never wrote are holes, and the run closes at its fence,
/// incomplete. A run registered after recovery is clean.
#[test]
fn a_collector_killed_with_the_maps_kept_resumes_and_the_run_is_incomplete() {
    let dir = tmpdir("collkill");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let before = src.writes(1, 4);
    c.poll(&mut src, t);
    // Two records read from the ring into the queue, not yet journaled.
    src.writes(1, 2);
    assert_eq!(c.fill(&mut src, 2), 2);
    let path = c.journals().path(RunId(11));
    killed(c);
    // Half a record at the tail, as a kill in the middle of a write
    // leaves it.
    {
        use std::io::Write as _;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("journal");
        f.write_all(&[0x50; 21]).expect("torn bytes");
    }
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.resumed, [RunId(11)]);
    assert_eq!(c.open_runs(), [(1, RunId(11))]);
    assert_eq!(c.take_isolations(), [RunId(11)]);
    let after = src.writes(1, 2);
    c.poll(&mut src, t);
    register(&mut c, &mut src, 2, 22, 0);
    let w2 = src.writes(2, 3);
    c.poll(&mut src, t);
    assert!(!closed(&mut c, &mut src, 1, t).complete);
    assert!(closed(&mut c, &mut src, 2, t).complete);
    let j = read(&c, 11);
    let resume = j
        .records
        .iter()
        .find_map(journal::Record::resume)
        .expect("RESUME");
    assert_eq!(resume.torn_bytes, 21);
    let mut got = events(&j);
    got.sort_unstable();
    assert_eq!(got, [before, after].concat());
    assert!(gaps(&j).contains(&(gap::SEQ_HOLE.0, 2)), "{:?}", gaps(&j));
    assert_clean(&c, 22, &w2);
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 11);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    assert!(
        reasons(v).contains(&"resume".to_owned()),
        "{:?}",
        reasons(v)
    );
    assert_eq!(
        verdict_of(&vs, 22).class,
        Class::Clean,
        "{}",
        verdict_of(&vs, 22).render()
    );
}

/// A load whose maps are lost (a new epoch): recovery resumes the old
/// epoch's open run, marks it EPOCHLOST and closes nothing, since its
/// live count can no longer be read; a planted recovery that closed it
/// anyway would leave a CLOSE here. The slot's number in the new load is
/// a new run, clean. Another restart leaves the lost run as it is.
#[test]
#[allow(
    clippy::many_single_char_names,
    reason = "the collector, time, writes, journal, verdict"
)]
fn a_run_of_a_lost_epoch_is_marked_and_never_closed() {
    let dir = tmpdir("epochlost");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    killed(c);
    let e2 = EPOCH ^ 0x5a5a;
    let mut src = Fake {
        other_epoch: Some(e2),
        ..Fake::default()
    };
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.epoch_lost, [RunId(11)]);
    assert_eq!(c.open_runs(), []);
    assert_eq!(c.take_isolations(), [RunId(11)]);
    assert_eq!(c.close(1, &mut src, t), Err(CollectError::Slot(1)));
    let j = read(&c, 11);
    let kinds: Vec<Kind> = j.records.iter().map(|r| r.kind).collect();
    assert!(!kinds.contains(&Kind::Close), "{kinds:?}");
    let lost = j
        .records
        .iter()
        .find(|r| r.kind == Kind::EpochLost)
        .expect("EPOCHLOST");
    assert_eq!(decode_epoch_lost(&lost.payload), Some((EPOCH, e2)));
    assert!(
        status_log(&dir)
            .lines()
            .any(|l| l.starts_with(&format!("EPOCHLOST run={} ", RunId(11)))),
        "{}",
        status_log(&dir)
    );
    // Slot 1 again in the new load: run 12, its records of epoch e2.
    let enrolled = counters(0, 1);
    src.counters.insert(1, enrolled);
    c.register(1, RunId(12), Role::Run, holder(1), &enrolled, &mut src, t)
        .expect("register 12");
    let w = (0..4)
        .map(|_| {
            let s = src.issue(1);
            src.ring.push_back(record(e2, 1, s).encode().to_vec());
            s
        })
        .collect::<Vec<_>>();
    c.poll(&mut src, t);
    src.fence(1);
    c.end(1).expect("end");
    assert!(c.close(1, &mut src, t).expect("close 12").complete);
    c.finish().expect("finish");
    // Another restart: the lost run is settled; nothing more is written.
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover again");
    assert_eq!(rec.settled, [RunId(11)]);
    assert_eq!(rec.closed, [RunId(12)]);
    assert_eq!(read(&c, 11).records.len(), j.records.len());
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 11);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    let r = reasons(v);
    for want in ["epoch-lost", "resume", "no-close"] {
        assert!(r.contains(&want.to_owned()), "{want}: {r:?}");
    }
    let v12 = verdict_of(&vs, 12);
    assert_eq!(v12.class, Class::Clean, "{}", v12.render());
    let mut got = events(
        &read_journal(
            &dir.path.join(format!("run-{}.journal", RunId(12))),
            RunId(12),
        )
        .expect("12"),
    );
    got.sort_unstable();
    assert_eq!(got, w);
}

/// Records of a lost epoch that name the slot a new run now has are not
/// that run's: the router takes the epoch with the slot, so they are
/// rejected (every open run), never admitted as its events. A router by
/// run number alone would admit them.
#[test]
fn a_stale_record_of_a_lost_epoch_is_never_the_new_runs_event() {
    let dir = tmpdir("stale");
    let e2 = EPOCH ^ 0x77;
    let mut src = Fake {
        other_epoch: Some(e2),
        ..Fake::default()
    };
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 12, 0);
    let t = Instant::now();
    // The new run's numbers 1..=2 are its own; 3 and 4 are issued too,
    // and the stale records of the old epoch carry them.
    let mut own = Vec::new();
    for _ in 0..2 {
        let s = src.issue(1);
        src.ring.push_back(record(e2, 1, s).encode().to_vec());
        own.push(s);
    }
    for _ in 0..2 {
        let s = src.issue(1);
        src.ring.push_back(record(EPOCH, 1, s).encode().to_vec());
    }
    c.poll(&mut src, t);
    src.fence(1);
    c.end(1).expect("end");
    assert!(!c.close(1, &mut src, t).expect("close").complete);
    let j = read(&c, 12);
    assert_eq!(events(&j), own);
    assert_eq!(
        rejects(&j),
        [(Reject::Epoch, 3), (Reject::Epoch, 4)],
        "the stale records are rejected"
    );
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    assert_eq!(verdict_of(&vs, 12).class, Class::Incomplete);
}

/// A registered run whose journal is missing (run 41), or does not read
/// (run 42), is responded to by the boundary its registration recorded
/// (review F11 of bn-1yt3): nothing can observe it now. The status log
/// gets the step's line, naming the run, with the count of its task rows,
/// those past the response's cap included, not the rows (review S3), and
/// the run is incomplete. A run whose response settled it (41: confirmed)
/// is marked answered, and a later start does not respond again; one whose
/// response did not (42: the boot not known) is responded to at the next
/// start, and once that settles it, never again (review th-2prr8u).
#[test]
fn a_registered_run_with_no_journal_is_responded_to_until_settled() {
    use crate::observer::respond::{BootId, Boundary, PidNs};
    let dir = tmpdir("nojournal-respond");
    let src = Fake::default();
    let mut j = journals(&dir);
    let boundary = Boundary {
        ns: PidNs::new(4_026_532_001, 1).expect("a namespace"),
        boot: BootId(0x1234),
    };
    for (run, slot) in [(RunId(41), 6), (RunId(42), 7)] {
        let reg = Registration {
            run,
            epoch: EPOCH ^ 1,
            slot,
            role: Role::Run,
            holder: holder(slot),
            start: 0,
            pidns: Some(boundary),
            state: State::Open,
        };
        j.put_registration(run, &reg.encode()).expect("register");
    }
    // Run 42's journal is there but does not read: a directory in its place.
    std::fs::create_dir(dir.path.join(format!("run-{}.journal", RunId(42))))
        .expect("an unreadable journal");
    // Three task rows for run 41; two and five past the cap for run 42,
    // whose first response finds no boot ID.
    let response = |asked: &mut Vec<RunId>, start: u32, run: RunId| {
        asked.push(run);
        let rows = if run == RunId(41) { 3 } else { 2 };
        let mut lines: Vec<String> = (0..rows)
            .map(|i| format!("pidns-task pid={i} ret=0"))
            .collect();
        if run == RunId(42) {
            lines.push("rows-omitted step=pidns-kill rows=5".to_owned());
        }
        lines.push(if run == RunId(42) && start == 1 {
            "pidns-kill status=unknown reason=boot-unknown".to_owned()
        } else {
            format!("pidns-kill status=confirmed asked={run}")
        });
        lines
    };
    let responded = |log: &str| -> Vec<String> {
        log.lines()
            .filter(|l| l.starts_with("RESPOND-UNJOURNALED "))
            .map(str::to_owned)
            .collect()
    };
    let mut asked = Vec::new();
    for start in 1..=3 {
        let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        let mut now = Vec::new();
        let rec = c
            .recover_with(&src, Instant::now(), &mut |run, b| {
                assert_eq!(b, Some(boundary));
                response(&mut now, start, run)
            })
            .expect("recover");
        assert_eq!(rec.unjournaled, [RunId(41), RunId(42)]);
        c.finish().expect("finish");
        asked.push(now);
    }
    assert_eq!(
        asked,
        [vec![RunId(41), RunId(42)], vec![RunId(42)], vec![]],
        "answered at each start until settled, then never"
    );
    let log = status_log(&dir);
    assert_eq!(
        responded(&log),
        [
            format!(
                "RESPOND-UNJOURNALED run={} pidns-kill status=confirmed asked={} rows=3",
                RunId(41),
                RunId(41)
            ),
            format!(
                "RESPOND-UNJOURNALED run={} pidns-kill status=unknown reason=boot-unknown rows=7",
                RunId(42)
            ),
            format!(
                "RESPOND-UNJOURNALED run={} pidns-kill status=confirmed asked={} rows=7",
                RunId(42),
                RunId(42)
            ),
        ],
        "{log}"
    );
    assert!(!log.contains("pidns-task"), "{log}");
    let vs = verdicts(&dir);
    for run in [RunId(41), RunId(42)] {
        let v = verdict_of(&vs, run.0);
        assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    }
}

/// A run lost at one start whose response there did not settle it (the
/// walk failed) is responded to again at the next, though its journal has
/// `EPOCHLOST` already, its step in the status log (`RESPOND-RETRY`);
/// once a response settles it, later starts leave it be (review th-2prr8u
/// of bn-1yt3). Its journal is not written again, and it stays
/// incomplete.
#[test]
fn a_lost_run_whose_response_did_not_settle_it_is_responded_to_again() {
    let dir = tmpdir("epochlost-retry");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    killed(c);
    let e2 = EPOCH ^ 0x5a5a;
    let src = Fake {
        other_epoch: Some(e2),
        ..Fake::default()
    };
    let mut asked = Vec::new();
    let mut records = 0;
    for start in 1..=4 {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut now = Vec::new();
        let rec = c
            .recover_with(&src, t, &mut |run, _| {
                now.push(run);
                vec![match start {
                    1 => "pidns-kill status=failed pidns=9/1 failed=1".to_owned(),
                    2 => "pidns-kill status=unknown reason=boot-unknown".to_owned(),
                    _ => "pidns-kill status=confirmed pidns=9/1 signalled=0".to_owned(),
                }]
            })
            .expect("recover");
        if start == 1 {
            assert_eq!(rec.epoch_lost, [RunId(11)]);
            records = read(&c, 11).records.len();
        } else {
            assert_eq!(rec.settled, [RunId(11)]);
            assert_eq!(read(&c, 11).records.len(), records, "start {start}");
        }
        c.finish().expect("finish");
        asked.push(now);
    }
    assert_eq!(
        asked,
        [vec![RunId(11)], vec![RunId(11)], vec![RunId(11)], vec![]],
        "responded to at each start until settled, then never"
    );
    let retried: Vec<String> = status_log(&dir)
        .lines()
        .filter(|l| l.starts_with("RESPOND-RETRY "))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        retried,
        [
            format!(
                "RESPOND-RETRY run={} pidns-kill status=unknown reason=boot-unknown rows=0",
                RunId(11)
            ),
            format!(
                "RESPOND-RETRY run={} pidns-kill status=confirmed pidns=9/1 signalled=0 rows=0",
                RunId(11)
            ),
        ]
    );
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 11);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
}

/// The boundary the tests record for a run of theirs.
fn a_boundary() -> Boundary {
    use crate::observer::respond::{BootId, PidNs};
    Boundary {
        ns: PidNs::new(9, 1).expect("a namespace"),
        boot: BootId(0x1234),
    }
}

/// Runs `runs` (slot, id), registered with a boundary and written to, left
/// open by a service that was killed: the next start finds them lost. The
/// source of that start, and the time of the writes.
fn lost_with_boundaries(dir: &TestDir, runs: &[(u64, u64)]) -> (Fake, Instant) {
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(dir), Config::default(), &src.misses).expect("collector");
    for &(slot, id) in runs {
        let enrolled = counters(0, 1);
        src.counters.insert(slot, enrolled);
        c.register_bounded(
            slot,
            RunId(id),
            Role::Run,
            holder(slot),
            Some(a_boundary()),
            &enrolled,
            &mut src,
            Instant::now(),
        )
        .unwrap_or_else(|e| panic!("register {slot}: {e}"));
    }
    let t = Instant::now();
    for &(slot, _) in runs {
        src.writes(slot, 2);
    }
    c.poll(&mut src, t);
    killed(c);
    let next = Fake {
        other_epoch: Some(EPOCH ^ 0x5a5a),
        ..Fake::default()
    };
    (next, t)
}

/// The `Respond` steps of run `run`'s journal.
fn steps(c: &Collector, run: u64) -> Vec<String> {
    read(c, run)
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect()
}

/// Recovery responds to lost runs only until its time for them is over:
/// here run 11's response ends it, so run 12, reached after, gets the
/// deferred step, which settles nothing, and no response is tried for it.
/// The next start responds to run 12 alone, its step in the status log
/// (`RESPOND-RETRY`), and the one after to neither. The service's start,
/// which recovery runs in, has a timeout (review FN7 of bn-1yt3). The time
/// is over by a flag the response sets, not by the clock, so a loaded
/// host cannot use it up first (review R1 of bn-9e1y).
#[test]
fn a_lost_run_reached_after_recoverys_time_is_responded_to_at_the_next_start() {
    use crate::observer::respond::{DEFERRED, settled};
    let dir = tmpdir("epochlost-deferred");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let e2 = EPOCH ^ 0x5a5a;
    let confirmed = "pidns-kill status=confirmed pidns=9/1 signalled=0";
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut asked = Vec::new();
    let over = std::cell::Cell::new(false);
    let rec = c
        .recover_bounded(&src, t, &|| over.get(), &mut |run, _| {
            asked.push(run);
            // Run 11's response uses up the time.
            over.set(true);
            vec![confirmed.to_owned()]
        })
        .expect("recover");
    assert_eq!(rec.epoch_lost, [RunId(11), RunId(12)]);
    assert_eq!(asked, [RunId(11)], "a response after the time");
    assert_eq!(steps(&c, 11), [confirmed]);
    assert_eq!(steps(&c, 12), [DEFERRED]);
    assert!(!settled([DEFERRED]));
    c.finish().expect("finish");
    // The next start responds to run 12; the one after, to neither.
    for (start, want) in [(2, vec![RunId(12)]), (3, vec![])] {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut asked = Vec::new();
        let rec = c
            .recover_bounded(&src, t, &|| false, &mut |run, _| {
                asked.push(run);
                vec![confirmed.to_owned()]
            })
            .expect("recover");
        assert_eq!(rec.settled, [RunId(11), RunId(12)], "start {start}");
        assert_eq!(asked, want, "start {start}");
        c.finish().expect("finish");
    }
    let retried: Vec<String> = status_log(&dir)
        .lines()
        .filter(|l| l.starts_with("RESPOND-RETRY "))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        retried,
        [format!(
            "RESPOND-RETRY run={} {confirmed} rows=0",
            RunId(12)
        )]
    );
    let vs = verdicts(&dir);
    for run in [11, 12] {
        assert_eq!(verdict_of(&vs, run).class, Class::Incomplete, "run {run}");
    }
}

/// A run whose namespace never empties, its response using up recovery's
/// time at every start, does not keep another run from its turn: a start
/// tries first the runs whose last step was no try (deferred), then the
/// ones whose last try did not settle them, so runs 11 and 12 take turns,
/// each start's step kept in the run's retried marker (review R2 of
/// bn-9e1y, its X3).
#[test]
fn runs_that_do_not_settle_take_turns_with_the_others() {
    use crate::observer::respond::DEFERRED;
    let dir = tmpdir("retry-turns");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let e2 = EPOCH ^ 0x5a5a;
    let failed =
        "pidns-kill status=failed pidns=9/1 signalled=1 failed=0 exiting=0 walks=64 left=1";
    let mut all = Vec::new();
    for _ in 1..=6 {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut asked = Vec::new();
        let over = std::cell::Cell::new(false);
        c.recover_bounded(&src, t, &|| over.get(), &mut |run, _| {
            asked.push(run);
            // No namespace empties, and each response uses up the time.
            over.set(true);
            vec![failed.to_owned()]
        })
        .expect("recover");
        c.finish().expect("finish");
        all.push(asked);
    }
    let (a, b) = (vec![RunId(11)], vec![RunId(12)]);
    assert_eq!(all, [a.clone(), b.clone(), a.clone(), b.clone(), a, b]);
    let c = Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    assert_eq!(c.journals().retried(RunId(11)).as_deref(), Some(DEFERRED));
    assert_eq!(c.journals().retried(RunId(12)).as_deref(), Some(failed));
    let lines: Vec<String> = status_log(&dir)
        .lines()
        .filter(|l| l.starts_with("RESPOND-RETRY "))
        .map(|l| l.split(" rows=").next().unwrap_or(l).to_owned())
        .collect();
    let (r11, r12) = (RunId(11), RunId(12));
    assert_eq!(
        lines,
        [
            format!("RESPOND-RETRY run={r12} {failed}"),
            format!("RESPOND-RETRY run={r11} {DEFERRED}"),
            format!("RESPOND-RETRY run={r11} {failed}"),
            format!("RESPOND-RETRY run={r12} {DEFERRED}"),
            format!("RESPOND-RETRY run={r12} {failed}"),
            format!("RESPOND-RETRY run={r11} {DEFERRED}"),
            format!("RESPOND-RETRY run={r11} {failed}"),
            format!("RESPOND-RETRY run={r12} {DEFERRED}"),
            format!("RESPOND-RETRY run={r12} {failed}"),
            format!("RESPOND-RETRY run={r11} {DEFERRED}"),
        ]
    );
}

/// A lost run with no registration is never deferred, even when recovery
/// reaches it after its time: its response has no boundary to act on and
/// settles it (`no-boundary-recorded`), where a deferred step would
/// settle nothing and no start could respond for it. Install's gate,
/// reading the same files, then counts only run 11 open, its namespace
/// not emptied in this boot (review R3 of bn-9e1y, its X2).
#[test]
fn a_lost_run_with_no_registration_is_not_deferred() {
    let dir = tmpdir("no-reg-not-deferred");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    std::fs::remove_file(dir.path.join(format!("run-{}.reg", RunId(12)))).expect("rm");
    let e2 = EPOCH ^ 0x5a5a;
    let failed =
        "pidns-kill status=failed pidns=9/1 signalled=1 failed=0 exiting=0 walks=64 left=1";
    let none = "pidns-kill status=unknown reason=no-boundary-recorded";
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut asked = Vec::new();
    let over = std::cell::Cell::new(false);
    c.recover_bounded(&src, t, &|| over.get(), &mut |run, b| {
        asked.push((run, b.is_some()));
        over.set(true);
        vec![if b.is_some() { failed } else { none }.to_owned()]
    })
    .expect("recover");
    assert_eq!(asked, [(RunId(11), true), (RunId(12), false)]);
    assert_eq!(steps(&c, 12), [none]);
    c.finish().expect("finish");
    let open = crate::observer::install::open_runs(&dir.path, nix::unistd::geteuid().as_raw())
        .expect("the gate lists");
    let seen: Vec<(u64, bool, bool)> = open
        .iter()
        .map(|o| (o.run.0, o.readable, o.reboot))
        .collect();
    assert_eq!(seen, [(11, true, true)], "{open:?}");
}

/// A closed run of a slot that made no record (its fence at its start),
/// then an enrollment of the slot at the same counter refused after it:
/// the refused root's records are the stray's, not late events of the
/// closed run, which stays clean (review R4 of bn-9e1y, its X4).
#[test]
fn a_stray_at_a_closed_runs_counter_is_still_a_stray() {
    let dir = tmpdir("stray-at-closed");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    assert!(closed(&mut c, &mut src, 1, t).complete);
    register(&mut c, &mut src, 2, 22, 0);
    c.stray(1, 0);
    src.counters.insert(1, counters(0, 1));
    src.writes(1, 3);
    let w = src.writes(2, 2);
    c.poll(&mut src, t);
    assert_eq!((c.stats().stray, c.stats().late), (3, 0));
    assert!(closed(&mut c, &mut src, 2, t).complete);
    assert_clean(&c, 22, &w);
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    for run in [11, 22] {
        assert_eq!(verdict_of(&vs, run).class, Class::Clean, "run {run}");
    }
    assert!(
        !status_log(&dir).lines().any(|l| l.starts_with("LATE")),
        "{}",
        status_log(&dir)
    );
}

/// A lost run whose response is not settled, with a `CLOSE` appended to
/// its journal: recovery retries its response unless the `CLOSE` decodes
/// and the journal passes recovery's checks (a file others can read is
/// refused), and install's open-run gate, reading the same files, counts
/// it open in just the same cases (review cr-3ibwhf: a `CLOSE` too short to decode had
/// let a move or an uninstall take the retry away).
#[test]
fn recovery_and_the_install_gate_agree_on_a_lost_runs_close() {
    let failed = "pidns-kill status=failed reason=walk-failed";
    let after_close = |name: &str, close: &[u8], mode: u32| -> (Vec<RunId>, Vec<u64>) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tmpdir(name);
        let mut src = Fake::default();
        let c = with_run(&dir, Config::default(), &mut src, 1, 11);
        killed(c);
        let e2 = EPOCH ^ 0x5a5a;
        let src = Fake {
            other_epoch: Some(e2),
            ..Fake::default()
        };
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let rec = c
            .recover_with(&src, Instant::now(), &mut |_, _| vec![failed.to_owned()])
            .expect("recover");
        assert_eq!(rec.epoch_lost, [RunId(11)], "{name}");
        c.finish().expect("finish");
        let path = dir.path.join(format!("run-{}.journal", RunId(11)));
        let mut bytes = std::fs::read(&path).expect("the journal");
        let scan = journal::scan(&bytes, RunId(11));
        assert_eq!(scan.defect, None, "{name}: {scan:?}");
        bytes.truncate(usize::try_from(scan.valid_len).expect("a length"));
        journal::encode(
            &mut bytes,
            scan.records.len() as u64,
            RunId(11),
            Kind::Close,
            close,
        );
        std::fs::write(&path, &bytes).expect("append the CLOSE");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let gate: Vec<u64> =
            crate::observer::install::open_runs(&dir.path, nix::unistd::geteuid().as_raw())
                .expect("the gate lists")
                .iter()
                .map(|o| o.run.0)
                .collect();
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut asked = Vec::new();
        c.recover_with(&src, Instant::now(), &mut |run, _| {
            asked.push(run);
            vec![failed.to_owned()]
        })
        .expect("recover");
        c.finish().expect("finish");
        (asked, gate)
    };
    let whole = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let short = after_close("close-short", &whole[..8], 0o600);
    assert_eq!(
        short,
        (vec![RunId(11)], vec![11]),
        "a CLOSE too short to decode"
    );
    assert_eq!(
        after_close("close-whole", &whole, 0o600),
        (vec![], vec![]),
        "a well-formed CLOSE"
    );
    // Recovery refuses to read a journal others can read: it responds from
    // the registration, and the gate counts the run open.
    assert_eq!(
        after_close("close-shared", &whole, 0o644),
        (vec![RunId(11)], vec![11]),
        "a well-formed CLOSE in a journal others can read"
    );
}

/// A lost run whose registration is there but does not read at the start
/// that finds its epoch lost (here its mode is wrong) is not responded to
/// as one with no boundary, which would settle it: the step journaled says
/// the registration did not read and settles nothing, and the next start,
/// which reads it, responds by the boundary it recorded; once that settles
/// the run, later starts leave it be (review th-2xbjoc of bn-1yt3).
#[test]
fn a_lost_run_whose_registration_did_not_read_is_responded_to_once_it_reads() {
    use crate::observer::respond::{BootId, Boundary, PidNs, REGISTRATION_UNREAD};
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("epochlost-unread");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 12);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    killed(c);
    // The run's registration, with the boundary admission records.
    let boundary = Boundary {
        ns: PidNs::new(4_026_532_009, 1).expect("a namespace"),
        boot: BootId(0x1234),
    };
    let path = journals(&dir).registration_path(RunId(12));
    let mut reg = Registration::decode(&std::fs::read(&path).expect("read")).expect("whole");
    reg.pidns = Some(boundary);
    std::fs::write(&path, reg.encode()).expect("rewrite the registration");
    let mode = |m: u32| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    let e2 = EPOCH ^ 0x5a5a;
    let src = Fake {
        other_epoch: Some(e2),
        ..Fake::default()
    };
    let mut asked = Vec::new();
    for start in 1..=3 {
        // At the first start the registration does not read.
        mode(if start == 1 { 0o640 } else { 0o600 });
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut now = Vec::new();
        let rec = c
            .recover_with(&src, t, &mut |run, pidns| {
                now.push((run, pidns));
                vec!["pidns-kill status=confirmed pidns=9/1 signalled=1".to_owned()]
            })
            .expect("recover");
        if start == 1 {
            assert_eq!(rec.epoch_lost, [RunId(12)]);
        } else {
            assert_eq!(rec.settled, [RunId(12)]);
        }
        c.finish().expect("finish");
        asked.push(now);
    }
    assert_eq!(
        asked,
        [vec![], vec![(RunId(12), Some(boundary))], vec![]],
        "not responded to while its registration did not read; then by its boundary, once"
    );
    let responded: Vec<String> = read_journal(&journals(&dir).path(RunId(12)), RunId(12))
        .expect("the journal")
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    assert_eq!(responded, [REGISTRATION_UNREAD]);
    assert!(!crate::observer::respond::settled([REGISTRATION_UNREAD]));
    let log = status_log(&dir);
    assert!(
        log.lines().any(|l| l
            == format!(
                "REGISTRATION-UNREADABLE run={} errno={}",
                RunId(12),
                libc::EPERM
            )),
        "{log}"
    );
    let retried: Vec<&str> = log
        .lines()
        .filter(|l| l.starts_with("RESPOND-RETRY "))
        .collect();
    assert_eq!(
        retried,
        [format!(
            "RESPOND-RETRY run={} pidns-kill status=confirmed pidns=9/1 signalled=1 rows=0",
            RunId(12)
        )]
    );
}

/// A registered run with no journal (the service stopped between the two)
/// is found at recovery, named in the status log, and reported incomplete
/// by the evaluator from the journal directory alone.
#[test]
fn a_registered_run_with_no_journal_is_reported_incomplete() {
    let dir = tmpdir("nojournal");
    let src = Fake::default();
    let mut j = journals(&dir);
    let reg = Registration {
        run: RunId(31),
        epoch: EPOCH,
        slot: 5,
        role: Role::Run,
        holder: holder(5),
        start: 0,
        pidns: None,
        state: State::Open,
    };
    j.put_registration(RunId(31), &reg.encode())
        .expect("register");
    let mut c = Collector::new(EPOCH, j, Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, Instant::now()).expect("recover");
    assert_eq!(rec.unjournaled, [RunId(31)]);
    assert_eq!(c.open_runs(), []);
    c.finish().expect("finish");
    assert!(
        status_log(&dir)
            .lines()
            .any(|l| l == format!("NO-JOURNAL run={}", RunId(31))),
        "{}",
        status_log(&dir)
    );
    // The status log lost: the registration alone still names the run.
    std::fs::write(
        dir.logs.join("status.log"),
        "START reserve=0 max_run_bytes=0\n",
    )
    .expect("a status log without the line");
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 31);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    assert!(
        reasons(v).contains(&"no-journal".to_owned()),
        "{:?}",
        reasons(v)
    );
}

/// After a restart, a record of a run closed before it is still a late
/// event (the slot's closed run is read back from the registrations), not
/// a record of an unknown run.
#[test]
fn a_late_record_after_a_restart_is_still_late() {
    let dir = tmpdir("latere");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    let w = src.writes(1, 2);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    c.finish().expect("finish");
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.closed, [RunId(11)]);
    src.ring.push_back(record(EPOCH, 1, w[0]).encode().to_vec());
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    assert_eq!(c.stats().unowned_losses, 0);
    c.finish().expect("finish");
    let vs = verdicts(&dir);
    let v = verdict_of(&vs, 11);
    assert_eq!(v.class, Class::Incomplete, "{}", v.render());
    assert!(
        reasons(v).contains(&"late-marker".to_owned()),
        "{:?}",
        reasons(v)
    );
}

// ---- runs of one slot in one epoch (review th-v2c9s9) ----

/// Run 11 on slot 1 with numbers 1..=3, closed at fence 3, and run 12
/// registered on the slot after it (start 3), open.
fn two_on_one_slot(dir: &TestDir, src: &mut Fake) -> Collector {
    let mut c = with_run(dir, Config::default(), src, 1, 11);
    let t = Instant::now();
    assert_eq!(src.writes(1, 3), [1, 2, 3]);
    c.poll(src, t);
    assert!(closed(&mut c, src, 1, t).complete);
    register(&mut c, src, 1, 12, 3);
    c
}

/// The status-log lines that name run `id`.
fn named(dir: &TestDir, id: u64) -> Vec<String> {
    let word = format!("run={}", RunId(id));
    status_log(dir)
        .lines()
        .filter(|l| l.split(' ').any(|w| w == word))
        .map(str::to_owned)
        .collect()
}

fn class_of(dir: &TestDir, id: u64) -> Class {
    let vs = verdicts(dir);
    let v = verdict_of(&vs, id);
    println!("{}", v.render().trim_end());
    v.class
}

/// A late record of the slot's first run, numbered at its fence (the
/// boundary), arrives while the slot's next run is open: it is the first
/// run's late event, not the open run's rejection. The open run's own first
/// number (the other side of the boundary) is its own.
#[test]
fn a_late_record_of_an_earlier_run_on_the_slot_is_that_runs_while_the_next_is_open() {
    let dir = tmpdir("gen-open");
    let mut src = Fake::default();
    let mut c = two_on_one_slot(&dir, &mut src);
    let t = Instant::now();
    src.put(1, 3);
    let w = src.writes(1, 2);
    assert_eq!(w, [4, 5]);
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    assert_clean(&c, 12, &w);
    c.finish().expect("finish");
    assert_eq!(
        named(&dir, 11),
        [format!("LATE-EVENT run={} kind=Event", RunId(11))]
    );
    assert_eq!(named(&dir, 12), Vec::<String>::new());
    assert_eq!(class_of(&dir, 11), Class::Incomplete);
    assert_eq!(class_of(&dir, 12), Class::Clean);
}

/// After the slot's next run closed too, a late record numbered in the
/// first run's interval is the first run's, not the last run's.
#[test]
fn a_late_record_after_the_next_run_closed_goes_to_the_run_whose_interval_holds_it() {
    let dir = tmpdir("gen-closed");
    let mut src = Fake::default();
    let mut c = two_on_one_slot(&dir, &mut src);
    let t = Instant::now();
    let w = src.writes(1, 2);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    src.put(1, 1);
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    assert_clean(&c, 12, &w);
    c.finish().expect("finish");
    assert_eq!(named(&dir, 11).len(), 1);
    assert_eq!(named(&dir, 12), Vec::<String>::new());
    assert_eq!(class_of(&dir, 11), Class::Incomplete);
    assert_eq!(class_of(&dir, 12), Class::Clean);
}

/// The same after a restart: every closed run of the slot is read back
/// with its interval, from its registration and its CLOSE's fence. The
/// later run's first number, at the boundary, is the later run's.
#[test]
fn a_late_record_after_a_restart_goes_to_the_run_whose_interval_holds_it() {
    let dir = tmpdir("gen-restart");
    let mut src = Fake::default();
    let mut c = two_on_one_slot(&dir, &mut src);
    let t = Instant::now();
    src.writes(1, 2);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    register(&mut c, &mut src, 1, 13, 5);
    src.writes(1, 2);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    c.finish().expect("finish");
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.closed, [RunId(11), RunId(12), RunId(13)]);
    // 4 is run 12's first number; run 11's fence is 3.
    src.put(1, 4);
    c.poll(&mut src, t);
    assert_eq!(c.stats().late, 1);
    c.finish().expect("finish");
    assert_eq!(named(&dir, 11), Vec::<String>::new());
    assert_eq!(named(&dir, 12).len(), 1);
    assert_eq!(named(&dir, 13), Vec::<String>::new());
    assert_eq!(class_of(&dir, 11), Class::Clean);
    assert_eq!(class_of(&dir, 12), Class::Incomplete);
    assert_eq!(class_of(&dir, 13), Class::Clean);
}

/// A number no known run's interval holds (between one run's fence and
/// the next run's start) fails closed: every run of the slot is late and
/// the open one has a rejection. A run registered with no journal may own
/// any number above its start: a record there names it in the status log.
#[test]
fn a_record_no_interval_holds_or_one_of_an_uncertain_run_fails_closed() {
    let dir = tmpdir("gen-gap");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    // Numbers 4 and 5 were issued to nobody the collector knows.
    register(&mut c, &mut src, 1, 12, 5);
    src.put(1, 4);
    c.poll(&mut src, t);
    let w = src.writes(1, 1);
    c.poll(&mut src, t);
    assert!(!closed(&mut c, &mut src, 1, t).complete);
    assert_eq!(rejects(&read(&c, 12)), [(Reject::BeforeStart, 4)]);
    assert_eq!(events(&read(&c, 12)), w);
    // A run of slot 2 registered with no journal.
    let reg = Registration {
        run: RunId(21),
        epoch: EPOCH,
        slot: 2,
        role: Role::Run,
        holder: holder(2),
        start: 0,
        pidns: None,
        state: State::Open,
    };
    c.finish().expect("finish");
    let mut j = journals(&dir);
    j.put_registration(RunId(21), &reg.encode())
        .expect("register");
    let mut c = Collector::new(EPOCH, j, Config::default(), &src.misses).expect("collector");
    assert_eq!(
        c.recover(&src, t).expect("recover").unjournaled,
        [RunId(21)]
    );
    src.put(2, 7);
    c.poll(&mut src, t);
    c.finish().expect("finish");
    assert_eq!(named(&dir, 11).len(), 1, "{:?}", named(&dir, 11));
    assert!(
        named(&dir, 21).contains(&format!("LATE-UNROUTED run={}", RunId(21))),
        "{:?}",
        named(&dir, 21)
    );
    assert_eq!(class_of(&dir, 11), Class::Incomplete);
    assert_eq!(class_of(&dir, 12), Class::Incomplete);
    assert_eq!(class_of(&dir, 21), Class::Incomplete);
}

/// Run 11 closed at fence 3 and run 12 registered at start 3 on slot 1,
/// with a queue of 1 record already holding run 12's first record (4).
fn full_queue_after(dir: &TestDir, restart: bool) -> (Collector, Fake) {
    let cfg = Config {
        queue: 1,
        ..Config::default()
    };
    let mut src = Fake::default();
    let mut c = with_run(dir, cfg, &mut src, 1, 11);
    let t = Instant::now();
    assert_eq!(src.writes(1, 3), [1, 2, 3]);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    if restart {
        c.finish().expect("finish");
        c = Collector::new(EPOCH, journals(dir), cfg, &src.misses).expect("collector");
        assert_eq!(c.recover(&src, t).expect("recover").closed, [RunId(11)]);
    }
    register(&mut c, &mut src, 1, 12, 3);
    assert_eq!(src.writes(1, 1), [4]);
    // A slow consumer: fill without processing.
    assert_eq!(c.fill(&mut src, 1), 1);
    (c, src)
}

/// A delayed record of the slot's closed run that the full queue drops is
/// that run's (a late event), not a drop of the run now open on the slot:
/// at the closed run's fence (3, the boundary) and inside its interval
/// (2); the open run's first number (4) stays its own. The same after a
/// restart, with the closed run's interval read back.
#[test]
fn a_dropped_record_of_a_closed_run_on_the_slot_is_that_runs() {
    for restart in [false, true] {
        let dir = tmpdir(if restart { "drop-restart" } else { "drop-open" });
        let (mut c, mut src) = full_queue_after(&dir, restart);
        let t = Instant::now();
        src.put(1, 3);
        src.put(1, 2);
        assert_eq!(c.fill(&mut src, 100), 2);
        assert_eq!(c.stats().queue_drops, 2);
        assert_eq!(c.stats().late, 2);
        c.process(&src, 100, t);
        c.check(&src, t);
        assert!(closed(&mut c, &mut src, 1, t).complete, "restart {restart}");
        assert_clean(&c, 12, &[4]);
        c.finish().expect("finish");
        assert_eq!(
            named(&dir, 11),
            [format!("LATE-EVENT run={} kind=Event", RunId(11))],
            "restart {restart}"
        );
        assert_eq!(named(&dir, 12), Vec::<String>::new());
        assert_eq!(class_of(&dir, 11), Class::Incomplete);
        assert_eq!(class_of(&dir, 12), Class::Clean);
    }
}

/// A dropped record numbered in the open run's own range is the open run's
/// drop, and the closed run of the slot is not marked.
#[test]
fn a_dropped_record_in_the_open_runs_range_stays_its_own() {
    let dir = tmpdir("drop-own");
    let (mut c, mut src) = full_queue_after(&dir, false);
    let t = Instant::now();
    assert_eq!(src.writes(1, 1), [5]);
    assert_eq!(c.fill(&mut src, 100), 1);
    assert_eq!(c.stats().queue_drops, 1);
    assert_eq!(c.stats().late, 0);
    c.process(&src, 100, t);
    c.check(&src, t);
    assert!(!closed(&mut c, &mut src, 1, t).complete);
    let j = read(&c, 12);
    // The dropped number is also a hole at the fence.
    assert_eq!(
        gaps(&j),
        [(gap::QUEUE_DROP.0, 1), (gap::SEQ_HOLE.0, 1)],
        "{:?}",
        gaps(&j)
    );
    c.finish().expect("finish");
    assert_eq!(named(&dir, 11), Vec::<String>::new());
    assert_eq!(class_of(&dir, 11), Class::Clean);
    assert_eq!(class_of(&dir, 12), Class::Incomplete);
}

/// A dropped record numbered where no known run's interval holds it
/// (between the closed run's fence and the open run's start) fails closed:
/// the closed run gets it as late and the open run a drop.
#[test]
fn a_dropped_record_no_interval_holds_fails_closed() {
    let dir = tmpdir("drop-gap");
    let cfg = Config {
        queue: 1,
        ..Config::default()
    };
    let mut src = Fake::default();
    let mut c = with_run(&dir, cfg, &mut src, 1, 11);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    // Numbers 4 and 5 were issued to nobody the collector knows.
    register(&mut c, &mut src, 1, 12, 5);
    let w = src.writes(1, 1);
    assert_eq!(c.fill(&mut src, 1), 1);
    src.put(1, 4);
    assert_eq!(c.fill(&mut src, 100), 1);
    assert_eq!(c.stats().late, 1);
    c.process(&src, 100, t);
    c.check(&src, t);
    assert!(!closed(&mut c, &mut src, 1, t).complete);
    let j = read(&c, 12);
    assert_eq!(events(&j), w);
    assert_eq!(gaps(&j), [(gap::QUEUE_DROP.0, 1)], "{:?}", gaps(&j));
    c.finish().expect("finish");
    assert_eq!(named(&dir, 11).len(), 1, "{:?}", named(&dir, 11));
    assert_eq!(class_of(&dir, 11), Class::Incomplete);
    assert_eq!(class_of(&dir, 12), Class::Incomplete);
}

/// The guard's lost file-owner records (bn-37h7): a rise is a gap for
/// every open run, a run registered while they are above 0 gets one too,
/// and so does every run when they cannot be read; the evaluator then
/// reports each incomplete with that gap. A run that closed before any
/// loss stays clean.
#[test]
fn lost_file_owner_records_make_every_run_open_while_above_0_incomplete() {
    use crate::observer::evaluate::Reason;
    let dir = tmpdir("fownlost");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 10);
    let t = Instant::now();
    let w = src.writes(1, 2);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    register(&mut c, &mut src, 4, 11, 0);
    src.writes(4, 2);
    c.poll(&mut src, t);
    src.fown_lost = 2;
    c.poll(&mut src, t);
    register(&mut c, &mut src, 2, 22, 0);
    src.writes(2, 2);
    c.poll(&mut src, t);
    assert!(!closed(&mut c, &mut src, 4, t).complete);
    assert!(!closed(&mut c, &mut src, 2, t).complete);
    src.fown_lost_fails = true;
    register(&mut c, &mut src, 3, 33, 0);
    assert!(!closed(&mut c, &mut src, 3, t).complete);
    assert_clean(&c, 10, &w);
    assert_eq!(gaps(&read(&c, 11)), [(gap::FOWN_LOST.0, 2)]);
    assert_eq!(gaps(&read(&c, 22)), [(gap::FOWN_LOST.0, 2)]);
    assert!(
        gaps(&read(&c, 33)).contains(&(gap::FOWN_LOST.0, 1)),
        "{:?}",
        gaps(&read(&c, 33))
    );
    c.finish().expect("finish");
    assert_eq!(verdict(&dir, 10).class, Class::Clean);
    for id in [11, 22, 33] {
        let v = verdict(&dir, id);
        assert_eq!(v.class, Class::Incomplete, "{}", v.render());
        assert!(
            v.reasons.contains(&Reason::Gap(Some(gap::FOWN_LOST.0))),
            "{}",
            v.render()
        );
    }
}

/// A run that filled its journal before it violated (review th-3qksqy):
/// every admitted event is still judged, and the violation and the
/// response's steps are kept and on disk, in the room the bound keeps for
/// them, until that room too is full, which the response is told.
#[test]
fn a_full_journal_keeps_the_violation_and_the_response() {
    let dir = tmpdir("respond-full");
    let mut cfg = JournalConfig::new(dir.path.clone(), dir.logs.join("status.log"));
    cfg.reserve_bytes = 16 * 1024;
    cfg.flush_bytes = 4096;
    cfg.max_run_bytes = 64 * 1024;
    let j = Journals::start(cfg).unwrap_or_else(|e| panic!("start: {e}"));
    let mut src = Fake::default();
    let mut c = Collector::new(EPOCH, j, Config::default(), &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 31, 0);
    c.watch(1, true);
    let issued = src.writes(1, 1000);
    for _ in 0..50 {
        c.poll(&mut src, Instant::now());
    }
    assert_eq!(
        c.take_watched(1).len(),
        issued.len(),
        "every event is judged"
    );
    let line = "violation seq=1000 kind=1 rule=file.write pidfs=99 ts=1000 detect_us=1";
    assert!(c.respond(1, line), "the violation was dropped");
    assert!(c.sync(1));
    assert!(c.respond(1, "freeze status=confirmed"));
    assert!(c.sync(1));
    let s = read(&c, 31);
    assert!(
        (events(&s).len() as u64) < 1000,
        "the bound did not drop events"
    );
    let steps: Vec<&[u8]> = s
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| r.payload.as_slice())
        .collect();
    assert_eq!(steps, [line.as_bytes(), b"freeze status=confirmed"]);
    // The room has a bound of its own, and a step past it is not kept.
    let mut kept = 0;
    while c.respond(1, line) {
        kept += 1;
        assert!(kept < 10_000, "the room has no bound");
    }
    assert!(kept > 0);
}

// ---- enrollments never registered (review FR1 of bn-1yt3) ----

/// The `STRAY` lines of the status log.
fn stray_lines(dir: &TestDir) -> Vec<String> {
    status_log(dir)
        .lines()
        .filter(|l| l.starts_with("STRAY "))
        .map(str::to_owned)
        .collect()
}

/// The records of an enrollment admission refused, which was never
/// registered, are charged to no run: another slot's open run closes
/// clean, the records are counted, and the status log names the
/// enrollment once, by slot, naming no run. Without the mark the same
/// records are of an unknown run, rejected in every open run.
#[test]
fn a_never_registered_enrollments_records_are_charged_to_no_run() {
    let dir = tmpdir("stray");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 2, 22);
    let t = Instant::now();
    c.stray(3, 0);
    src.writes(3, 4);
    let w = src.writes(2, 2);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 4);
    assert_eq!(c.stats().rejected, 0);
    assert!(closed(&mut c, &mut src, 2, t).complete);
    assert_clean(&c, 22, &w);
    c.finish().expect("finish");
    assert_eq!(stray_lines(&dir), ["STRAY slot=3 enrolled=0"]);
    assert_eq!(class_of(&dir, 22), Class::Clean);

    // The control: no mark.
    let dir = tmpdir("stray-control");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 2, 22);
    src.writes(3, 4);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 0);
    assert_eq!(
        rejects(&read(&c, 22)),
        [1, 2, 3, 4].map(|s| (Reject::UnknownRun, s))
    );
    assert!(!closed(&mut c, &mut src, 2, t).complete);
    c.finish().expect("finish");
    assert_eq!(stray_lines(&dir), Vec::<String>::new());
    assert_eq!(class_of(&dir, 22), Class::Incomplete);
}

/// A stray's records that the full queue drops are no open run's drops
/// either.
#[test]
fn a_strays_dropped_records_are_no_runs_drops() {
    let dir = tmpdir("stray-queue");
    let mut src = Fake::default();
    let cfg = Config {
        queue: 2,
        ..Config::default()
    };
    let mut c = Collector::new(EPOCH, journals(&dir), cfg, &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 11, 0);
    c.stray(9, 0);
    src.writes(9, 4);
    let t = Instant::now();
    assert_eq!(c.fill(&mut src, 100), 4);
    c.check(&src, t);
    assert_eq!(c.stats().queue_drops, 2);
    assert_eq!(c.stats().stray, 2);
    c.process(&src, 100, t);
    assert_eq!(c.stats().stray, 4);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    assert_clean(&c, 11, &[]);
}

/// A stray's numbers end where the next enrollment of its slot that was
/// registered starts: a late record of the stray, numbered at or below
/// that run's start, is no run's, while the run is open and after it
/// closed; a number above the run's fence that no interval holds fails
/// closed as before, to the slot's run, though the stray is below it.
#[test]
fn a_strays_numbers_end_where_the_slots_next_run_starts() {
    let dir = tmpdir("stray-next");
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let t = Instant::now();
    c.stray(1, 0);
    assert_eq!(src.writes(1, 2), [1, 2]);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 2);
    // The stray's tasks are gone; the slot is enrolled again, at 2, and
    // registered.
    register(&mut c, &mut src, 1, 11, 2);
    let w = src.writes(1, 2);
    src.put(1, 2);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 3);
    assert!(closed(&mut c, &mut src, 1, t).complete);
    assert_clean(&c, 11, &w);
    src.put(1, 1);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 4);
    assert_eq!(c.stats().late, 0);
    // 5 is above run 11's fence (4): no interval holds it, and the stray
    // at 0 is not its owner, run 11 being enrolled after it.
    src.put(1, 5);
    c.poll(&mut src, t);
    assert_eq!(c.stats().stray, 4);
    assert_eq!(c.stats().late, 1);
    c.finish().expect("finish");
    assert_eq!(stray_lines(&dir), ["STRAY slot=1 enrolled=0"]);
    assert_eq!(class_of(&dir, 11), Class::Incomplete);
}

/// At a stop, every record in the ring is read before the runs are judged
/// (bn-3aka, review th-i1k8ul): one call reads all a watched run's events,
/// though a turn reads fewer.
#[test]
fn the_stops_drain_reads_every_record_reserved_before_it() {
    let dir = tmpdir("stop-drain");
    let mut src = Fake::default();
    let cfg = Config {
        turn_records: 64,
        ..Config::default()
    };
    let mut c = Collector::new(EPOCH, journals(&dir), cfg, &src.misses).expect("collector");
    register(&mut c, &mut src, 1, 41, 0);
    c.watch(1, true);
    let issued = src.writes(1, 1000);
    assert!(
        c.drain_at_stop(&mut src, Instant::now()),
        "the drain did not reach the producer"
    );
    assert!(src.positions().empty());
    assert_eq!(
        c.take_watched(1).len(),
        issued.len(),
        "an event was not read"
    );
}
