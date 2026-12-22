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
    /// Each slot's helper entry as [`Source::helper_matched`] reads it,
    /// when the test set one; any other slot's entry is its holder's, with
    /// one write matched (bn-3bdr).
    helper_entries: BTreeMap<u64, HelperRead>,
}

/// How [`Fake`] reads a slot's helper entry (bn-3bdr).
#[derive(Clone, Copy)]
enum HelperRead {
    /// The holder's, with this many writes matched.
    Matched(u64),
    /// The holder's, with this many writes matched, revoked.
    Revoked(u64),
    /// Another claim's.
    Other,
    /// The read fails.
    Fails,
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
    fn release_lost(&self) -> io::Result<u64> {
        Ok(0)
    }
    fn ring_bytes(&self) -> u64 {
        1 << 24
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

    fn helper_matched(&self, slot: u64, _holder: u64) -> io::Result<Option<HelperState>> {
        let state = |matched, revoked| Ok(Some(HelperState { matched, revoked }));
        match self.helper_entries.get(&slot) {
            None => state(1, false),
            Some(HelperRead::Matched(n)) => state(*n, false),
            Some(HelperRead::Revoked(n)) => state(*n, true),
            Some(HelperRead::Other) => Ok(None),
            Some(HelperRead::Fails) => Err(io::Error::from_raw_os_error(libc::EIO)),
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
    RunCounters {
        seq,
        live,
        ..RunCounters::default()
    }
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
            // A rejected helper's record is cut to the struct ev, which
            // does not decode alone: its number is read where it is.
            let seq = SensorRecord::decode(bytes).map_or_else(
                |_| {
                    bytes
                        .get(24..32)
                        .and_then(|b| b.try_into().ok())
                        .map_or(u64::MAX, u64::from_ne_bytes)
                },
                |x| x.seq,
            );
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
        admit: false,
        misses: 4,
        counters: counters(5, 6),
    };
    assert_eq!(Open::decode(&o.encode()), Some(o));
    // An ADMIT run's (bn-3r89): the flag round-trips, and a payload with a
    // flag this version does not know is refused.
    let admitted = Open { admit: true, ..o };
    let mut bytes = admitted.encode();
    assert_eq!(Open::decode(&bytes), Some(admitted));
    bytes[20] |= 2;
    assert_eq!(Open::decode(&bytes), None);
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

/// bn-1rik: a recursion gap's count is every program's misses summed, so
/// the status log names the programs that moved, and by how much, with the
/// runs charged: each program once for a run, however often it is skipped.
/// The release program's misses are no loss and are not named; nor is any
/// program while no run is open. The line gives no run's verdict a reason.
#[test]
fn a_recursion_gap_s_programs_are_named_in_the_status_log() {
    let count = |name: &str, misses: u64| Misses {
        name: name.to_owned(),
        id: 7,
        misses,
    };
    let now = |newtask: u64, write: u64, release: u64| {
        vec![
            count("task_newtask", newtask),
            count("x_vfs_write", write),
            count(crate::observer::load::RELEASE_PROGRAM, release),
        ]
    };
    let dir = tmpdir("misses-named");
    let named = || -> Vec<String> {
        status_log(&dir)
            .lines()
            .filter(|l| l.starts_with("RECURSION"))
            .map(str::to_owned)
            .collect()
    };
    let mut src = Fake {
        misses: now(10, 0, 0),
        ..Fake::default()
    };
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let t = Instant::now();
    // No run is open: no gap, and no line.
    src.misses = now(12, 0, 0);
    c.poll(&mut src, t);
    register(&mut c, &mut src, 1, 11, 0);
    // The release program alone: no loss.
    src.misses = now(12, 0, 9);
    c.poll(&mut src, t);
    assert_eq!(named(), Vec::<String>::new());
    // One program, then again: named once.
    src.misses = now(12, 4, 9);
    c.poll(&mut src, t);
    src.misses = now(12, 7, 9);
    c.poll(&mut src, t);
    let mut want = vec![format!(
        "RECURSION programs=x_vfs_write:+4 runs={}",
        RunId(11)
    )];
    assert_eq!(named(), want);
    // A second run: both programs are new to it.
    register(&mut c, &mut src, 2, 22, 0);
    src.misses = now(15, 9, 9);
    c.poll(&mut src, t);
    want.push(format!(
        "RECURSION programs=task_newtask:+3,x_vfs_write:+2 runs={},{}",
        RunId(11),
        RunId(22)
    ));
    assert_eq!(named(), want);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    // A count lower than before is a gap too, and named as a fall.
    register(&mut c, &mut src, 3, 33, 0);
    src.misses = now(14, 9, 9);
    c.poll(&mut src, t);
    want.push(format!(
        "RECURSION programs=task_newtask:-1 runs={}",
        RunId(33)
    ));
    assert_eq!(named(), want);
    closed(&mut c, &mut src, 3, t);
    // The gaps are as before, and no line names a run to the evaluator.
    let recursion = gap::RECURSION.0;
    assert_eq!(
        gaps(&read(&c, 11)),
        [(recursion, 4), (recursion, 3), (recursion, 5)]
    );
    assert_eq!(gaps(&read(&c, 22)), [(recursion, 5)]);
    assert_eq!(gaps(&read(&c, 33)), [(recursion, 1)]);
    let status = crate::observer::evaluate::Status::parse(status_log(&dir).as_bytes());
    assert_eq!(status.runs().collect::<Vec<_>>(), Vec::<RunId>::new());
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
        fn release_lost(&self) -> io::Result<u64> {
            self.0.release_lost()
        }
        fn ring_bytes(&self) -> u64 {
            self.0.ring_bytes()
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
        fn helper_matched(&self, slot: u64, holder: u64) -> io::Result<Option<HelperState>> {
            self.0.helper_matched(slot, holder)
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
        // Runs never tried are in an order the epoch draws (turn_order).
        now.sort_unstable();
        asked.push(now);
    }
    assert_eq!(
        asked,
        [vec![RunId(41), RunId(42)], vec![RunId(42)], vec![]],
        "answered at each start until settled, then never"
    );
    let log = status_log(&dir);
    let mut lines = responded(&log);
    lines[..2].sort_unstable();
    assert_eq!(
        lines,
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
            false,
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
        .recover_bounded(
            &src,
            t,
            Some(a_boundary().boot),
            &|| over.get(),
            &mut |run, _| {
                asked.push(run);
                // Run 11's response uses up the time.
                over.set(true);
                vec![confirmed.to_owned()]
            },
        )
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
            .recover_bounded(
                &src,
                t,
                Some(a_boundary().boot),
                &|| false,
                &mut |run, _| {
                    asked.push(run);
                    vec![confirmed.to_owned()]
                },
            )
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

/// Three lost runs whose namespaces never empty (a task outlives
/// `SIGKILL`), with time for one response a start: each start tries the
/// run tried longest ago, so in nine starts each is asked three times, in
/// turn (bn-1rap, review N1 of bn-9e1y's recheck: a deferral had made a
/// run untried again, so runs 11 and 12 took turns and 13 was never
/// asked). A deferral writes nothing (N3): a run's marker keeps its last
/// try, and a run never tried has none.
#[test]
fn every_run_that_does_not_settle_has_its_turn() {
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("retry-turns");
    let runs = [11, 12, 13];
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12), (3, 13)]);
    let e2 = EPOCH ^ 0x5a5a;
    let stays = scripted::step(Task::Stays);
    assert!(
        stays.starts_with("pidns-kill status=unknown ") && stays.contains(" left=1 "),
        "{stays}"
    );
    let marker = |c: &Collector, run: u64| c.journals().retried(RunId(run));
    let mut all = Vec::new();
    for start in 1..=9 {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let before: Vec<_> = runs.iter().map(|&r| marker(&c, r)).collect();
        let mut asked = Vec::new();
        let over = std::cell::Cell::new(false);
        c.recover_bounded(
            &src,
            t,
            Some(a_boundary().boot),
            &|| over.get(),
            &mut |run, _| {
                asked.push(run);
                // No namespace empties, and each response uses up the time.
                over.set(true);
                vec![stays.clone()]
            },
        )
        .expect("recover");
        for (i, &r) in runs.iter().enumerate() {
            if asked.contains(&RunId(r)) {
                let m = marker(&c, r).expect("a marker after a try");
                assert_eq!(m.step, stays, "start {start}, run {r}");
            } else {
                assert_eq!(marker(&c, r), before[i], "start {start}: run {r} deferred");
            }
        }
        if start == 1 {
            for r in [12, 13] {
                assert!(
                    !dir.path.join(format!("run-{}.retried", RunId(r))).exists(),
                    "a deferral wrote run {r}'s marker"
                );
            }
        }
        c.finish().expect("finish");
        all.push(asked);
    }
    // Runs 12 and 13, never tried at start 2, are in an order the epoch
    // draws; from then on each is tried after the other two.
    assert_eq!(all[0], [RunId(11)], "{all:?}");
    let mut second: Vec<RunId> = all[1].iter().chain(&all[2]).copied().collect();
    second.sort_unstable();
    assert_eq!(second, [RunId(12), RunId(13)], "{all:?}");
    for i in 3..9 {
        assert_eq!(all[i], all[i % 3], "each run in turn: {all:?}");
    }
    let c = Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let tried: Vec<u64> = all[6..]
        .iter()
        .map(|a| marker(&c, a[0].0).expect("a marker").tried)
        .collect();
    assert_eq!(tried, [7, 8, 9], "the last tries' numbers, in turn");
    let log = status_log(&dir);
    for (r, n) in [(11, 2), (12, 3), (13, 3)] {
        let retries = log
            .lines()
            .filter(|l| l.starts_with(&format!("RESPOND-RETRY run={} {stays} ", RunId(r))))
            .count();
        assert_eq!(retries, n, "run {r}'s retries\n{log}");
    }
}

/// A retried marker reads back as written, with its try number and step;
/// one of the earlier form (`PPRTY1`, no number), of another run, or with
/// a number that is not one reads as none; and the next try's number is
/// one past the highest of the markers that read (bn-1rap).
#[test]
fn a_retried_marker_reads_back_and_numbers_the_next_try() {
    use crate::observer::journal::Retried;
    let dir = tmpdir("retried-marker");
    let j = journals(&dir);
    let step = "pidns-kill status=unknown pidns=9/1 signalled=1 left=1";
    assert_eq!(j.next_try(&[]), 1, "no marker");
    j.put_retried(RunId(11), 4, step).expect("write");
    j.put_retried(RunId(12), 9, step).expect("write");
    assert_eq!(
        j.retried(RunId(11)),
        Some(Retried {
            tried: 4,
            step: step.to_owned()
        })
    );
    let raw = |run: u64, line: String| {
        std::fs::write(dir.path.join(format!("run-{}.retried", RunId(run))), line).expect("write");
    };
    raw(13, format!("PPRTY1 run={} {step}\n", RunId(13)));
    raw(14, format!("PPRTY2 run={} try=7 {step}\n", RunId(11)));
    raw(15, format!("PPRTY2 run={} try=x7 {step}\n", RunId(15)));
    raw(16, format!("PPRTY2 run={} try= {step}\n", RunId(16)));
    raw(17, format!("PPRTY2 run={} try=20 deferred\n", RunId(17)));
    for r in 13..=17 {
        assert_eq!(j.retried(RunId(r)), None, "run {r}");
    }
    let on_disk = j.on_disk().expect("list").retried;
    assert_eq!(
        on_disk,
        (11..=17)
            .map(RunId)
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert_eq!(j.next_try(&on_disk), 10, "past run 12's 9");
    j.remove_retried(RunId(12)).expect("remove");
    j.remove_retried(RunId(12)).expect("none is no error");
    assert_eq!(j.next_try(&j.on_disk().expect("list").retried), 5);
}

/// A retried marker that cannot be written stops nothing (review N4 of
/// bn-9e1y's recheck): with a directory at run 11's marker's temporary
/// file and at run 12's marker, recovery goes on, logs each, the journals
/// do not fail, and both runs' last tries read as not known
/// ([`journal::Mark::Unknown`]) at the next start, which tries both.
#[test]
fn a_marker_that_cannot_be_written_stops_nothing() {
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("retry-unwritable");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let e2 = EPOCH ^ 0x5a5a;
    std::fs::create_dir(dir.path.join(format!("run-{}.retried.tmp", RunId(11)))).expect("mkdir");
    std::fs::create_dir(dir.path.join(format!("run-{}.retried", RunId(12)))).expect("mkdir");
    let stays = scripted::step(Task::Stays);
    for start in 1..=2 {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut asked = Vec::new();
        c.recover_bounded(
            &src,
            t,
            Some(a_boundary().boot),
            &|| false,
            &mut |run, _| {
                asked.push(run);
                vec![stays.clone()]
            },
        )
        .unwrap_or_else(|e| panic!("start {start}: {e}"));
        asked.sort_unstable();
        assert_eq!(asked, [RunId(11), RunId(12)], "start {start}");
        assert_eq!(c.journals().failure(), None, "start {start}");
        for r in [11, 12] {
            assert_eq!(
                c.journals().retried_mark(RunId(r)),
                journal::Mark::Unknown,
                "start {start}, run {r}"
            );
        }
        c.finish().expect("finish");
    }
    let log = status_log(&dir);
    let unwritten = |r: u64| {
        log.lines()
            .filter(|l| {
                l.starts_with(&format!("RETRIED-UNWRITTEN run={} ", RunId(r)))
                    && l.ends_with(&format!(" errno={}", libc::EISDIR))
            })
            .count()
    };
    assert_eq!((unwritten(11), unwritten(12)), (2, 2), "{log}");
    // A failed write removes nothing: an earlier marker is kept for the
    // gate, and the logged try orders the next start (turn_mark).
    assert!(!log.contains("RETRIED-UNREMOVED"), "{log}");
}

/// A run whose marker cannot be written does not starve the others (review
/// F1 of cr-o2g1f7): with a directory at run 11's marker's temporary file
/// and at run 12's marker, which no start can write, runs 13 and 14,
/// whose markers write, and time for one response a start, every run has
/// its turn about once in four starts, and runs 13 and 14 take theirs in
/// turn. Had a run whose marker is not known read as never tried, run 11
/// or 12 would have been tried at every start.
#[test]
fn a_run_whose_marker_cannot_be_written_does_not_starve_the_others() {
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("retry-fair");
    let (_, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12), (3, 13), (4, 14)]);
    std::fs::create_dir(dir.path.join(format!("run-{}.retried.tmp", RunId(11)))).expect("mkdir");
    std::fs::create_dir(dir.path.join(format!("run-{}.retried", RunId(12)))).expect("mkdir");
    let stays = scripted::step(Task::Stays);
    let mut all = Vec::new();
    for start in 1..=48_u64 {
        // Each start's load draws its own epoch.
        let epoch = EPOCH ^ start.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let src = Fake {
            other_epoch: Some(epoch),
            ..Fake::default()
        };
        let mut c = Collector::new(epoch, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        let mut asked = Vec::new();
        let over = std::cell::Cell::new(false);
        c.recover_bounded(
            &src,
            t,
            Some(a_boundary().boot),
            &|| over.get(),
            &mut |run, _| {
                asked.push(run.0);
                over.set(true);
                vec![stays.clone()]
            },
        )
        .unwrap_or_else(|e| panic!("start {start}: {e}"));
        assert_eq!(asked.len(), 1, "start {start}: {asked:?}");
        assert_eq!(c.journals().failure(), None, "start {start}");
        c.finish().expect("finish");
        all.push(asked[0]);
    }
    let count = |r: u64| all.iter().filter(|&&a| a == r).count();
    for r in 11..=14 {
        assert!(
            (6..=20).contains(&count(r)),
            "run {r} tried {} times of 48: {all:?}",
            count(r)
        );
    }
    let known: Vec<u64> = all.iter().copied().filter(|&a| a >= 13).collect();
    assert!(
        known.windows(2).all(|w| w[0] != w[1]),
        "runs 13 and 14 in turn: {all:?}"
    );
    let src = Fake::default();
    let c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    for r in [11, 12] {
        assert_eq!(c.journals().retried_mark(RunId(r)), journal::Mark::Unknown);
    }
}

/// [`turn_order`] keeps the runs whose last try is known in their turn,
/// those tried longest ago first, and merges in the runs whose last try is
/// not known so that every merge is as likely: of two known runs and three
/// unknown, over 4000 epochs, each unknown run is first about one time in
/// five (between 650 and 950 times), and otherwise the known run tried
/// longest ago, about two in five (1400 to 1800), whose try then sends it
/// behind the other known run; and every order of three unknown runs
/// alone is drawn (review F1 of cr-o2g1f7).
#[test]
fn turn_order_merges_the_runs_not_known_at_random() {
    let id = RunId;
    for nonce in 0..4000_u64 {
        let order = turn_order(vec![(3, id(1)), (0, id(2)), (1, id(3))], Vec::new(), nonce);
        assert_eq!(order, [id(2), id(3), id(1)], "nonce {nonce}");
    }
    let mut first = BTreeMap::new();
    for nonce in 0..4000_u64 {
        let order = turn_order(
            vec![(5, id(1)), (2, id(2))],
            vec![id(7), id(8), id(9)],
            nonce.wrapping_mul(0x2545_f491_4f6c_dd1d),
        );
        assert_eq!(order.len(), 5, "{order:?}");
        let known: Vec<RunId> = order.iter().copied().filter(|r| r.0 < 7).collect();
        assert_eq!(known, [id(2), id(1)], "the known in turn: {order:?}");
        *first.entry(order[0].0).or_insert(0_u32) += 1;
    }
    // Run 2 is the known run tried longest ago; run 1 is never first.
    assert_eq!(first.get(&1), None, "{first:?}");
    for (r, lo, hi) in [(2, 1400, 1800), (7, 650, 950), (8, 650, 950), (9, 650, 950)] {
        let n = first.get(&r).copied().unwrap_or(0);
        assert!((lo..=hi).contains(&n), "run {r} first {n} times: {first:?}");
    }
    let mut orders = std::collections::BTreeSet::new();
    for nonce in 0..600_u64 {
        orders.insert(turn_order(Vec::new(), vec![id(7), id(8), id(9)], nonce));
    }
    assert_eq!(orders.len(), 6, "{orders:?}");
}

/// A marker write that fails is logged with its try number, and the next
/// start reads that line back (review F1 and th-3eg5wc of cr-o2g1f7): the
/// run's last try is then not known until a marker newer than the logged
/// try is written, whether the write failed before it made its temporary
/// file (the earlier marker kept) or after (the temporary file left);
/// the next try's number is past the logged one, so the write that then
/// succeeds is newer. One that fails past its rename leaves that try's
/// marker, as new as its logged try. A response that settles the run
/// removes its marker and a temporary file.
#[test]
fn a_marker_write_that_failed_leaves_what_it_did() {
    use crate::observer::journal::{Mark, Retried, tests::WHOLE_FAULT};
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("retry-faults");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11)]);
    let e2 = EPOCH ^ 0x5a5a;
    let tmp = dir.path.join(format!("run-{}.retried.tmp", RunId(11)));
    // Some(Some(n)): a marker of try n; Some(None): none; None: unknown.
    let short = |m: Mark| match m {
        Mark::Read(Retried { tried, step }) => {
            assert!(step.starts_with("pidns-kill status=unknown "), "{step}");
            Some(Some(tried))
        }
        Mark::None => Some(None),
        Mark::Unknown => None,
    };
    let mut seen = Vec::new();
    for (fault, task) in [
        (None, Task::Stays),
        (Some(("create", libc::EIO)), Task::Stays),
        (Some(("write", libc::ENOSPC)), Task::Stays),
        (None, Task::Stays),
        (Some(("syncdir", libc::EIO)), Task::Stays),
        (Some(("tmp", 0)), Task::Ends),
    ] {
        if fault.is_some_and(|(s, _)| s == "tmp") {
            std::fs::write(&tmp, b"").expect("a temporary file");
        }
        WHOLE_FAULT.with(|f| f.set(fault.map(|(s, e)| (s, None, e))));
        let step = scripted::step(task);
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        c.recover_bounded(&src, t, Some(a_boundary().boot), &|| false, &mut |_, _| {
            vec![step.clone()]
        })
        .expect("recover");
        WHOLE_FAULT.with(|f| f.set(None));
        assert_eq!(c.journals().failure(), None);
        let on_disk = c.journals().retried_mark(RunId(11));
        let unwritten = c
            .journals()
            .unwritten_tries(&std::iter::once(RunId(11)).collect())
            .expect("the status log reads");
        let turn = turn_mark(on_disk.clone(), RunId(11), Some(&unwritten.by_run));
        seen.push((short(on_disk), short(turn), tmp.exists()));
        c.finish().expect("finish");
    }
    assert_eq!(
        seen,
        [
            (Some(Some(1)), Some(Some(1)), false),
            // Try 2 not written: try 1's marker kept, the run not known.
            (Some(Some(1)), None, false),
            // Try 3, numbered past the logged 2, left its temporary file.
            (None, None, true),
            // Try 4 written, newer than the logged 3.
            (Some(Some(4)), Some(Some(4)), false),
            // Try 5's marker renamed in, its directory not synced.
            (Some(Some(5)), Some(Some(5)), false),
            // Settled: no marker, no temporary file; answered, so no start
            // ranks it again (the log's try 5 would make it unknown).
            (Some(None), None, false),
        ]
    );
    let c = Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    assert!(c.journals().answered(RunId(11)).expect("answered"));
    let log = status_log(&dir);
    for want in [
        format!(
            "RETRIED-UNWRITTEN run={} try=2 op=create errno={}",
            RunId(11),
            libc::EIO
        ),
        format!(
            "RETRIED-UNWRITTEN run={} try=3 op=write errno={}",
            RunId(11),
            libc::ENOSPC
        ),
        format!(
            "RETRIED-UNWRITTEN run={} try=5 op=sync-dir errno={}",
            RunId(11),
            libc::EIO
        ),
    ] {
        assert!(log.lines().any(|l| l == want), "{want}\n{log}");
    }
}

/// With time for one response a start, a run whose marker write fails at
/// every start before it makes its temporary file, so that nothing in the
/// journal directory shows it, does not starve the others (review
/// th-3eg5wc of cr-o2g1f7): first for run 11 alone, among four runs, and
/// then, after runs 11 and 12 have markers, for every write, as when the
/// directory takes no new entry. Each run is tried in turn with the
/// others; ranked by its marker, or as never tried, the run whose writes
/// fail took every turn.
#[test]
fn a_marker_write_that_fails_before_its_file_starves_no_run() {
    use crate::observer::journal::tests::WHOLE_FAULT;
    use crate::observer::respond::scripted::{self, Task};
    let stays = scripted::step(Task::Stays);
    let starts = |dir: &TestDir, t: Instant, range: std::ops::Range<u64>| -> Vec<u64> {
        let mut all = Vec::new();
        for start in range {
            let epoch = EPOCH ^ start.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let src = Fake {
                other_epoch: Some(epoch),
                ..Fake::default()
            };
            let mut c = Collector::new(epoch, journals(dir), Config::default(), &src.misses)
                .expect("collector");
            let mut asked = Vec::new();
            let over = std::cell::Cell::new(false);
            c.recover_bounded(
                &src,
                t,
                Some(a_boundary().boot),
                &|| over.get(),
                &mut |run, _| {
                    asked.push(run.0);
                    over.set(true);
                    vec![stays.clone()]
                },
            )
            .unwrap_or_else(|e| panic!("start {start}: {e}"));
            assert_eq!(asked.len(), 1, "start {start}: {asked:?}");
            assert_eq!(c.journals().failure(), None, "start {start}");
            c.finish().expect("finish");
            all.push(asked[0]);
        }
        all
    };
    // Run 11's writes alone fail.
    let dir = tmpdir("retry-precreate-one");
    let (_, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12), (3, 13), (4, 14)]);
    WHOLE_FAULT.with(|f| {
        f.set(Some((
            "create",
            Some("run-000000000000000b.retried"),
            libc::EIO,
        )));
    });
    let all = starts(&dir, t, 1..49);
    WHOLE_FAULT.with(|f| f.set(None));
    let count = |all: &[u64], r: u64| all.iter().filter(|&&a| a == r).count();
    for r in 11..=14 {
        assert!(
            (6..=20).contains(&count(&all, r)),
            "run {r} tried {} times of 48: {all:?}",
            count(&all, r)
        );
    }
    let known: Vec<u64> = all.iter().copied().filter(|&a| a != 11).collect();
    assert!(
        known
            .windows(3)
            .all(|w| w[0] != w[1] && w[1] != w[2] && w[0] != w[2]),
        "runs 12, 13 and 14 in turn: {all:?}"
    );
    assert!(
        !dir.path.join("run-000000000000000b.retried").exists()
            && !dir.path.join("run-000000000000000b.retried.tmp").exists(),
        "nothing on disk shows run 11's tries"
    );
    // Both runs tried and marked; then no write succeeds.
    let dir = tmpdir("retry-precreate-all");
    let (_, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let first = starts(&dir, t, 1..3);
    let mut sorted = first.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [11, 12], "{first:?}");
    WHOLE_FAULT.with(|f| f.set(Some(("create", None, libc::EIO))));
    let all = starts(&dir, t, 3..27);
    WHOLE_FAULT.with(|f| f.set(None));
    for r in [11, 12] {
        assert!(
            (6..=18).contains(&count(&all, r)),
            "run {r} tried {} times of 24: {all:?}",
            count(&all, r)
        );
    }
}

/// A run's mark for its turn is its marker's unless the status log names a
/// newer try of it that was not written, or does not read (review
/// th-3eg5wc of cr-o2g1f7); the log's lines are read whole only, by their
/// run and try words.
#[test]
fn a_turn_goes_by_the_tries_the_status_log_names() {
    use crate::observer::journal::{Mark, Retried};
    let read = |tried| {
        Mark::Read(Retried {
            tried,
            step: "pidns-kill status=unknown".to_owned(),
        })
    };
    let log: BTreeMap<RunId, u64> = [(RunId(1), 5), (RunId(2), 5)].into_iter().collect();
    assert_eq!(turn_mark(read(5), RunId(1), Some(&log)), read(5));
    assert_eq!(turn_mark(read(4), RunId(1), Some(&log)), Mark::Unknown);
    assert_eq!(turn_mark(Mark::None, RunId(2), Some(&log)), Mark::Unknown);
    assert_eq!(turn_mark(Mark::None, RunId(3), Some(&log)), Mark::None);
    assert_eq!(turn_mark(read(9), RunId(3), Some(&log)), read(9));
    assert_eq!(turn_mark(read(9), RunId(3), None), Mark::Unknown);
    assert_eq!(turn_mark(Mark::None, RunId(3), None), Mark::Unknown);
    let dir = tmpdir("unwritten-log");
    let mut j = journals(&dir);
    let id = |r: u64| RunId(r).to_string();
    for line in [
        format!("RETRIED-UNWRITTEN run={} try=3 op=create errno=5", id(1)),
        format!("RETRIED-UNWRITTEN run={} try=7 op=write errno=28", id(1)),
        format!("RETRIED-UNWRITTEN run={} try=4 op=create errno=5", id(1)),
        format!("RETRIED-UNWRITTEN run={} try=x op=create errno=5", id(2)),
        format!("RETRIED-UNWRITTEN run={} op=create errno=5", id(3)),
        format!(
            "RETRIED-UNWRITTEN run={} try=2 op=create errno=5",
            id(0xab).to_uppercase()
        ),
        format!("RESPOND-RETRY run={} try=9", id(5)),
        // Not a run asked for: it counts for the highest try only.
        format!("RETRIED-UNWRITTEN run={} try=12 op=create errno=5", id(9)),
    ] {
        j.status_line(&line);
    }
    j.flush_all();
    let asked: std::collections::BTreeSet<RunId> = [1, 2, 3, 5, 6, 0xab].map(RunId).into();
    let want = crate::observer::journal::Unwritten {
        by_run: std::iter::once((RunId(1), 7)).collect(),
        highest: 12,
    };
    assert_eq!(j.unwritten_tries(&asked), Ok(want.clone()));
    // A line with no newline, as a crash leaves one, is not read.
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.logs.join("status.log"))
        .and_then(|mut f| {
            use std::io::Write as _;
            write!(
                f,
                "RETRIED-UNWRITTEN run={} try=99 op=create errno=5",
                id(6)
            )
        })
        .expect("a torn line");
    assert_eq!(j.unwritten_tries(&asked), Ok(want));
}

/// Recovery reads only the status log's last [`journal::UNWRITTEN_TAIL`]
/// bytes for the marker writes that failed, however long the log is
/// (review th-1h84io of cr-o2g1f7): with a 24 MiB log, a failed try of run
/// 11 at its start and one of run 12 at its end, a start with the bounded
/// callback reads at most the tail, still answers a run, numbers its try
/// past run 12's logged one, and keeps no try of run 11, whose line has
/// left the tail.
#[test]
fn a_long_status_log_is_read_by_its_tail_only() {
    use crate::observer::journal::{UNWRITTEN_TAIL, tests::STATUS_READ};
    use crate::observer::respond::scripted::{self, Task};
    use std::io::Write as _;
    let dir = tmpdir("unwritten-tail");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let path = dir.logs.join("status.log");
    {
        let mut f = std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&path)
                .expect("the status log"),
        );
        writeln!(
            f,
            "RETRIED-UNWRITTEN run={} try=900 op=create errno=5",
            RunId(11)
        )
        .expect("write");
        let pad = format!("RESERVE-RELEASED pad={}", "x".repeat(200));
        while f.get_ref().metadata().expect("stat").len() < 24 << 20 {
            for _ in 0..1024 {
                writeln!(f, "{pad}").expect("write");
            }
            f.flush().expect("flush");
        }
        writeln!(
            f,
            "RETRIED-UNWRITTEN run={} try=40 op=create errno=5",
            RunId(12)
        )
        .expect("write");
    }
    let len = std::fs::metadata(&path).expect("stat").len();
    assert!(len > 6 * UNWRITTEN_TAIL, "{len}");
    let stays = scripted::step(Task::Stays);
    let e2 = EPOCH ^ 0x5a5a;
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let all: std::collections::BTreeSet<RunId> = [RunId(11), RunId(12)].into();
    let got = c
        .journals()
        .unwritten_tries(&all)
        .expect("the status log reads");
    assert_eq!(got.by_run, std::iter::once((RunId(12), 40)).collect());
    assert_eq!(got.highest, 40);
    STATUS_READ.with(|r| r.set(0));
    let mut asked = Vec::new();
    let over = std::cell::Cell::new(false);
    c.recover_bounded(
        &src,
        t,
        Some(a_boundary().boot),
        &|| over.get(),
        &mut |run, _| {
            asked.push(run);
            over.set(true);
            vec![stays.clone()]
        },
    )
    .expect("recover");
    let read = STATUS_READ.with(std::cell::Cell::get);
    assert!(
        read > 0 && read <= UNWRITTEN_TAIL + 1,
        "{read} bytes of {len} read"
    );
    assert_eq!(asked.len(), 1, "{asked:?}");
    let m = c.journals().retried(asked[0]).expect("the try's marker");
    assert_eq!(m.tried, 41, "past run 12's logged try 40, not run 11's 900");
    c.finish().expect("finish");
}

/// The status log's tail is read by whole lines (review th-1h84io of
/// cr-o2g1f7): a line that starts at the tail's first byte is read, and
/// one the tail's start cuts is not, though what is left of it reads as a
/// `RETRIED-UNWRITTEN` line.
#[test]
fn the_status_log_tail_reads_whole_lines_only() {
    use crate::observer::journal::UNWRITTEN_TAIL;
    use std::io::Write as _;
    let tail = usize::try_from(UNWRITTEN_TAIL).expect("a size");
    // The log at `dir`: a line, `target` at the offset the tail starts at
    // plus `cut`, then whole lines to the tail's end.
    let read = |name: &str, target: &str, cut: usize| {
        let dir = tmpdir(name);
        let j = journals(&dir);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.logs.join("status.log"))
            .expect("the status log");
        writeln!(f, "RESERVE-RELEASED before").expect("write");
        let rest = tail - (target.len() + 1 - cut);
        let mut pad = vec![b'y'; rest];
        for i in (999..rest).step_by(1000) {
            pad[i] = b'\n';
        }
        pad[rest - 1] = b'\n';
        writeln!(f, "{target}").expect("write");
        f.write_all(&pad).expect("write");
        drop(f);
        let runs: std::collections::BTreeSet<RunId> = [RunId(0x51), RunId(0x52)].into();
        j.unwritten_tries(&runs)
            .expect("the status log reads")
            .by_run
    };
    let at_start = format!(
        "RETRIED-UNWRITTEN run={} try=55 op=create errno=5",
        RunId(0x52)
    );
    assert_eq!(
        read("tail-line-start", &at_start, 0),
        std::iter::once((RunId(0x52), 55)).collect()
    );
    let cut = format!(
        "ZRETRIED-UNWRITTEN run={} try=77 op=create errno=5",
        RunId(0x51)
    );
    assert_eq!(read("tail-line-cut", &cut, 1), BTreeMap::new());
}

/// A run's retried marker is removed when a response settles it (review
/// N5 of bn-9e1y's recheck): written at the try that left a task, gone
/// once the next start empties the namespace, the run then answered.
#[test]
fn a_settled_runs_marker_is_removed() {
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("retry-settled");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11)]);
    let e2 = EPOCH ^ 0x5a5a;
    let path = dir.path.join(format!("run-{}.retried", RunId(11)));
    let mut seen = Vec::new();
    for task in [Task::Stays, Task::Stays, Task::Ends] {
        let step = scripted::step(task);
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        c.recover_bounded(&src, t, Some(a_boundary().boot), &|| false, &mut |_, _| {
            vec![step.clone()]
        })
        .expect("recover");
        seen.push((
            path.exists(),
            c.journals().answered(RunId(11)).expect("answered"),
        ));
        c.finish().expect("finish");
    }
    assert_eq!(seen, [(true, false), (true, false), (false, true)]);
}

/// A lost run whose boundary is of another boot is not deferred, even when
/// recovery reaches it after its time (review N7 of bn-9e1y's recheck): its
/// response signals nothing and settles it at once; a run of this boot
/// reached after the time is deferred. With this boot not known, no run
/// is deferred: no response signals.
#[test]
fn a_lost_run_of_another_boot_is_not_deferred() {
    use crate::observer::respond::scripted::{self, Task};
    use crate::observer::respond::{BootId, DEFERRED, settled};
    let dir = tmpdir("other-boot-not-deferred");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12), (3, 13)]);
    let path = journals(&dir).registration_path(RunId(12));
    let mut reg = Registration::decode(&std::fs::read(&path).expect("read")).expect("whole");
    let mut other = a_boundary();
    other.boot = BootId(0x9999);
    reg.pidns = Some(other);
    std::fs::write(&path, reg.encode()).expect("rewrite the registration");
    let e2 = EPOCH ^ 0x5a5a;
    let recover = |boot: Option<BootId>| {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        let mut asked = Vec::new();
        let over = std::cell::Cell::new(false);
        c.recover_bounded(&src, t, boot, &|| over.get(), &mut |run, b| {
            asked.push(run);
            over.set(true);
            scripted::lines(Task::Stays, b, boot)
        })
        .expect("recover");
        (c, asked)
    };
    let (c, asked) = recover(Some(a_boundary().boot));
    assert_eq!(asked, [RunId(11), RunId(12)]);
    let step12 = steps(&c, 12);
    assert!(
        step12.len() == 1 && step12[0].starts_with("pidns-kill status=unknown reason=other-boot "),
        "{step12:?}"
    );
    assert!(settled(step12.iter().map(String::as_str)));
    assert_eq!(steps(&c, 13), [DEFERRED]);
    drop(c);
    // This boot not known: the next start defers nothing.
    let (c, asked) = recover(None);
    assert_eq!(asked, [RunId(13), RunId(11)], "never tried, then by try");
    drop(c);
}

/// An answered run's marker, which a crash can bring back (its removal is
/// not synced), is removed by the next start, which asks nothing for the
/// run (review F6 of bn-1rap's Mythos review): it no longer stays for good
/// among the gate's entries.
#[test]
fn an_answered_run_keeps_no_marker() {
    use crate::observer::journal::Mark;
    use crate::observer::respond::scripted::{self, Task};
    let dir = tmpdir("answered-no-marker");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11)]);
    let boot = Some(a_boundary().boot);
    let e2 = EPOCH ^ 0x5a5a;
    // Deferred at its loss, then settled by a retry, which marks it
    // answered.
    for over in [true, false] {
        let mut c =
            Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
        c.recover_bounded(&src, t, boot, &|| over, &mut |_, b| {
            scripted::lines(Task::Ends, b, boot)
        })
        .expect("recover");
        c.finish().expect("finish");
    }
    let j = journals(&dir);
    assert!(j.answered(RunId(11)).expect("answered"));
    assert_eq!(j.retried_mark(RunId(11)), Mark::None);
    // The marker of an earlier try, back after a crash.
    j.put_retried(
        RunId(11),
        1,
        "pidns-kill status=failed pidns=9/1 signalled=1 failed=0",
    )
    .expect("put");
    assert!(matches!(j.retried_mark(RunId(11)), Mark::Read(_)));
    drop(j);
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    c.recover_bounded(&src, t, boot, &|| false, &mut |run, _| {
        panic!("answered run {run} asked again")
    })
    .expect("recover");
    c.finish().expect("finish");
    assert_eq!(journals(&dir).retried_mark(RunId(11)), Mark::None);
    assert!(!status_log(&dir).contains("RETRIED-UNREMOVED"));
}

/// A status log the service can write but not read (mode `0200`, which the
/// start accepts) stops no start (review F4 of bn-1rap's Mythos review):
/// the log is opened to write alone, and recovery, which reads its tail
/// only to order the retries, logs `RETRIED-LOG-UNREAD` and goes on, each
/// retry then of a last try not known, and responds to every run.
#[test]
fn a_status_log_that_cannot_be_read_stops_no_start() {
    use crate::observer::respond::DEFERRED;
    use crate::observer::respond::scripted::{self, Task};
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("status-log-unread");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let boot = Some(a_boundary().boot);
    let e2 = EPOCH ^ 0x5a5a;
    // The start that finds them lost has no time: both are deferred.
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    c.recover_bounded(&src, t, boot, &|| true, &mut |_, _| {
        panic!("a response with no time")
    })
    .expect("recover");
    assert_eq!(steps(&c, 11), [DEFERRED]);
    assert_eq!(steps(&c, 12), [DEFERRED]);
    drop(c);
    let log = dir.logs.join("status.log");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o200)).expect("chmod");
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut asked = Vec::new();
    c.recover_bounded(&src, t, boot, &|| false, &mut |run, b| {
        asked.push(run);
        scripted::lines(Task::Ends, b, boot)
    })
    .expect("recover");
    c.finish().expect("finish");
    asked.sort_unstable();
    assert_eq!(asked, [RunId(11), RunId(12)]);
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let text = status_log(&dir);
    let unread: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("RETRIED-LOG-UNREAD "))
        .collect();
    assert_eq!(
        unread,
        [format!("RETRIED-LOG-UNREAD errno={}", libc::EACCES)]
    );
    for run in [11, 12] {
        let confirmed = format!(
            "RESPOND-RETRY run={} pidns-kill status=confirmed ",
            RunId(run)
        );
        assert!(
            text.lines().any(|l| l.starts_with(&confirmed)),
            "run {run}: {text}"
        );
    }
}

/// The service's own call of recovery (`service::recover`, review F2 of
/// bn-1rap's Mythos review): the deferral and the response go by the boot
/// the service passes. With no time left, two lost runs of this boot are
/// deferred and nothing is walked; at the next start, with time, both are
/// responded to in this boot, their namespaces emptied. Passing no boot to
/// the deferral, or to the response, fails one half.
#[test]
fn the_service_defers_and_responds_by_its_boot() {
    use crate::observer::respond::{DEFERRED, Row, Scope, Walk, flag};
    /// A namespace whose one task ends at its signal; counts its walks.
    struct Ends {
        walks: usize,
        gone: bool,
    }
    impl Walk for Ends {
        fn walk(&mut self, _: Scope, kill: bool) -> std::io::Result<Vec<Row>> {
            self.walks += 1;
            if self.gone {
                return Ok(Vec::new());
            }
            let mut r = Row {
                pid: 100,
                tgid: 100,
                flags: 0,
                err: 0,
                run: 0,
                birth: 0,
                pidfs: 7,
                cgid: 1,
                ns_id: 9,
                level: 1,
                nr: 1,
            };
            if kill {
                r.flags = flag::SIGNAL;
                self.gone = true;
            }
            Ok(vec![r])
        }
    }
    let dir = tmpdir("service-recover-boot");
    let (src, _) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    let boot = Some(a_boundary().boot);
    let e2 = EPOCH ^ 0x5a5a;
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut w = Ends {
        walks: 0,
        gone: false,
    };
    crate::observer::service::recover(&mut c, &src, &mut w, boot, Duration::ZERO).expect("recover");
    assert_eq!(
        w.walks, 0,
        "a run of this boot was walked with no time left"
    );
    assert_eq!(steps(&c, 11), [DEFERRED]);
    assert_eq!(steps(&c, 12), [DEFERRED]);
    drop(c);
    // The next start, with time.
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut w = Ends {
        walks: 0,
        gone: false,
    };
    crate::observer::service::recover(
        &mut c,
        &src,
        &mut w,
        boot,
        crate::observer::service::RECOVERY_RESPONSES,
    )
    .expect("recover");
    assert!(w.walks > 0, "no run was walked with time left");
    let retried: Vec<String> = status_log(&dir)
        .lines()
        .filter(|l| l.starts_with("RESPOND-RETRY "))
        .map(str::to_owned)
        .collect();
    assert_eq!(retried.len(), 2, "{retried:?}");
    for run in [11, 12] {
        let confirmed = format!(
            "RESPOND-RETRY run={} pidns-kill status=confirmed ",
            RunId(run)
        );
        assert!(
            retried.iter().any(|l| l.starts_with(&confirmed)),
            "run {run}: {retried:?}"
        );
    }
    drop(c);
}

/// A lost run with no registration is never deferred, even when recovery
/// reaches it after its time: its response has no boundary to act on and
/// settles it (`no-boundary-recorded`), where a deferred step would
/// settle nothing and no start could respond for it. Install's gate,
/// reading the same files, then counts only run 11 open, its namespace
/// not emptied by its last try, a task left after `SIGKILL`, so a reboot
/// may be needed (review R3 of bn-9e1y, its X2; bn-1rap: that advice had
/// been given for `status=failed` only).
#[test]
fn a_lost_run_with_no_registration_is_not_deferred() {
    let dir = tmpdir("no-reg-not-deferred");
    let (src, t) = lost_with_boundaries(&dir, &[(1, 11), (2, 12)]);
    std::fs::remove_file(dir.path.join(format!("run-{}.reg", RunId(12)))).expect("rm");
    let e2 = EPOCH ^ 0x5a5a;
    let boot = Some(a_boundary().boot);
    let mut c =
        Collector::new(e2, journals(&dir), Config::default(), &src.misses).expect("collector");
    let mut asked = Vec::new();
    let over = std::cell::Cell::new(false);
    c.recover_bounded(&src, t, boot, &|| over.get(), &mut |run, b| {
        asked.push((run, b.is_some()));
        over.set(true);
        // Run 11's task outlives SIGKILL; run 12 has no boundary.
        crate::observer::respond::scripted::lines(
            crate::observer::respond::scripted::Task::Stays,
            b,
            boot,
        )
    })
    .expect("recover");
    assert_eq!(asked, [(RunId(11), true), (RunId(12), false)]);
    assert_eq!(
        steps(&c, 12),
        ["pidns-kill status=unknown reason=no-boundary-recorded"]
    );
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
    let failed = crate::observer::respond::scripted::step(
        crate::observer::respond::scripted::Task::WalkFails,
    );
    let failed = failed.as_str();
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
///
/// The runs are read back by their closed marks, no journal whole; and
/// the same with the marks removed, every journal whole (bn-2wci).
#[test]
fn a_late_record_after_a_restart_goes_to_the_run_whose_interval_holds_it() {
    for unmark in [false, true] {
        late_after_a_restart(unmark);
    }
}

fn late_after_a_restart(unmark: bool) {
    let dir = tmpdir(if unmark {
        "gen-restart-unmarked"
    } else {
        "gen-restart"
    });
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
    if unmark {
        for id in [11, 12, 13] {
            std::fs::remove_file(closed_mark(&dir, id)).expect("unmark");
        }
    }
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    journal::tests::WHOLE_READS.with(|n| n.set(0));
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(
        journal::tests::WHOLE_READS.with(std::cell::Cell::get),
        if unmark { 3 } else { 0 }
    );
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
    assert!(c.latch_evidence(1, line), "the violation was dropped");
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

/// bn-314e: a batch reads each run's sequence counter once (a map lookup,
/// a system call, on a live sensor), not once a record; the counter read
/// after the batch was taken from the ring is at or above every genuine
/// number in it, so a forgery beyond the counter in the same batch is
/// still rejected, and every genuine record admitted.
#[test]
fn a_batch_reads_each_runs_counter_once_and_still_rejects_a_forgery() {
    struct Counted(Fake, std::cell::Cell<u64>);
    impl Source for Counted {
        fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
            self.0.next_record(f)
        }
        fn counters(&self, slot: u64) -> io::Result<RunCounters> {
            self.1.set(self.1.get() + 1);
            self.0.counters(slot)
        }
        fn misses(&self) -> io::Result<Vec<Misses>> {
            self.0.misses()
        }
        fn fown_lost(&self) -> io::Result<u64> {
            self.0.fown_lost()
        }
        fn release_lost(&self) -> io::Result<u64> {
            self.0.release_lost()
        }
        fn ring_bytes(&self) -> u64 {
            self.0.ring_bytes()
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
        fn helper_matched(&self, slot: u64, holder: u64) -> io::Result<Option<HelperState>> {
            self.0.helper_matched(slot, holder)
        }
    }
    let dir = tmpdir("ctronce");
    let mut src = Counted(Fake::default(), std::cell::Cell::new(0));
    let mut c = with_run(&dir, Config::default(), &mut src.0, 1, 11);
    let good = src.0.writes(1, 200);
    let forged = good[199] + 1;
    src.0.put(1, forged);
    assert_eq!(c.fill(&mut src, 256), 201);
    let before = src.1.get();
    assert_eq!(c.process(&src, 256, Instant::now()), 201);
    assert_eq!(src.1.get() - before, 1, "one counter read for the batch");
    let t = Instant::now();
    closed(&mut c, &mut src.0, 1, t);
    let j = read(&c, 11);
    assert_eq!(events(&j), good);
    assert_eq!(rejects(&j), [(Reject::BeyondCounter, forged)]);
    assert!(!close_of(&j).complete);
}

/// A collector whose journals sync at a flush at most once an hour, with
/// runs 11 and 12 on slots 1 and 2, each with `n` events written to its
/// journal and not synced.
fn with_unsynced_runs(dir: &TestDir, src: &mut Fake, n: u64) -> Collector {
    let mut cfg = JournalConfig::new(dir.path.clone(), dir.logs.join("status.log"));
    cfg.reserve_bytes = 16 * 1024;
    cfg.flush_bytes = 4096;
    cfg.sync_every = Duration::from_secs(3600);
    let j = Journals::start(cfg).unwrap_or_else(|e| panic!("start: {e}"));
    let mut c = Collector::new(EPOCH, j, Config::default(), &src.misses).expect("collector");
    register(&mut c, src, 1, 11, 0);
    register(&mut c, src, 2, 12, 0);
    for slot in [1, 2] {
        src.writes(slot, n);
    }
    c.poll(src, Instant::now());
    c
}

/// A pipe in place of run `id`'s journal: it takes the write and refuses
/// the `fsync` (EINVAL), so a sync that was made shows as the journals'
/// failure. The reader is returned, to keep the pipe open.
fn piped(c: &mut Collector, id: u64) -> std::os::fd::OwnedFd {
    let (reader, writer) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    c.journals.adopt(RunId(id), std::fs::File::from(writer));
    reader
}

/// bn-314e review S4: a response begins with every admitted record of every
/// run on disk. Latching the evidence of run 11, or the stop's record,
/// syncs each journal that holds a record not yet synced, one `fsync`
/// each, and a journal with nothing new is not synced again. A journal of
/// another run that cannot be synced leaves the evidence not latched.
#[test]
fn a_response_begins_with_every_journals_records_synced() {
    let dir = tmpdir("latchall");
    let mut src = Fake::default();
    let mut c = with_unsynced_runs(&dir, &mut src, 50);
    let before = c.journals().syncs();
    assert!(c.latch_evidence(1, "violation evidence"));
    assert_eq!(
        c.journals().syncs() - before,
        2,
        "the evidence's journal and the other run's unsynced journal"
    );
    assert_eq!(
        events(&read(&c, 12)).len(),
        50,
        "the other run's records are on disk"
    );
    src.writes(2, 10);
    c.poll(&mut src, Instant::now());
    let before = c.journals().syncs();
    assert!(c.latch_stop(1, false));
    assert_eq!(c.journals().syncs() - before, 2, "the stop's and run 12's");
    let before = c.journals().syncs();
    assert!(c.latch_stop(2, false));
    assert_eq!(c.journals().syncs() - before, 1, "only run 12's is new");

    let dir = tmpdir("latchall-pipe");
    let mut src = Fake::default();
    let mut c = with_unsynced_runs(&dir, &mut src, 5);
    let _reader = piped(&mut c, 12);
    src.writes(2, 5);
    c.poll(&mut src, Instant::now());
    assert_eq!(c.journals().failure(), None, "no sync within the interval");
    assert!(
        !c.latch_evidence(1, "violation evidence"),
        "latched though run 12's records were not synced"
    );
    assert_eq!(
        c.journals().failure().map(|f| (f.op, f.run)),
        Some((journal::Op::Fsync, Some(RunId(12))))
    );
}

/// bn-314e review S5: the evidence of a violation and the stop's record
/// are latched only once synced. With the run's own journal a pipe that
/// refuses the `fsync`, neither reads latched, and the refused sync is the
/// journals' failure: a latch that left the record to a later flush would
/// read latched.
#[test]
fn the_evidence_and_the_stop_record_are_latched_only_once_synced() {
    for stop in [false, true] {
        let dir = tmpdir(if stop { "latch-stop" } else { "latch-evidence" });
        let mut src = Fake::default();
        let mut c = with_unsynced_runs(&dir, &mut src, 0);
        let _reader = piped(&mut c, 11);
        let latched = if stop {
            c.latch_stop(1, false)
        } else {
            c.latch_evidence(1, "violation evidence")
        };
        assert!(!latched, "stop {stop}: latched with no sync");
        assert_eq!(
            c.journals().failure().map(|f| (f.op, f.run)),
            Some((journal::Op::Fsync, Some(RunId(11)))),
            "stop {stop}"
        );
    }
    // On a file that syncs, both are latched and on disk.
    let dir = tmpdir("latch-file");
    let mut src = Fake::default();
    let mut c = with_unsynced_runs(&dir, &mut src, 0);
    assert!(c.latch_evidence(1, "violation evidence"));
    assert!(c.latch_stop(1, false));
    let kinds: Vec<Kind> = read(&c, 11).records.iter().map(|r| r.kind).collect();
    assert!(kinds.ends_with(&[Kind::Respond, Kind::Stop]), "{kinds:?}");
}

/// bn-314e review S5: a step of a response is journaled only once the
/// response was latched. A step before the latch appends nothing and reads
/// dropped, so a response that left out its latch (the evidence appended as
/// a plain step) reads `latched=0` with every step dropped: the guest
/// suites' `latched=1 synced=1 dropped=0` then fails.
#[test]
fn a_step_is_journaled_only_once_its_response_is_latched() {
    let dir = tmpdir("step-latch");
    let mut src = Fake::default();
    let mut c = with_unsynced_runs(&dir, &mut src, 0);
    assert!(
        !c.respond(1, "violation evidence"),
        "a step before the latch"
    );
    assert!(!c.respond(2, "freeze status=confirmed"));
    assert!(c.latch_evidence(1, "violation evidence"));
    assert!(c.respond(1, "freeze status=confirmed"));
    assert!(
        !c.respond(2, "freeze status=confirmed"),
        "run 12 has no response"
    );
    assert!(c.latch_stop(2, false));
    assert!(c.respond(2, "freeze status=confirmed"));
    assert!(c.sync(1) && c.sync(2));
    let steps = |id: u64| -> Vec<Vec<u8>> {
        read(&c, id)
            .records
            .iter()
            .filter(|r| r.kind == Kind::Respond)
            .map(|r| r.payload.clone())
            .collect()
    };
    assert_eq!(
        steps(11),
        [
            b"violation evidence".to_vec(),
            b"freeze status=confirmed".to_vec()
        ]
    );
    assert_eq!(steps(12), [b"freeze status=confirmed".to_vec()]);
}

// ---- socket releases (bn-1wy5) ----

/// A socket's release, as the sensor writes it for `slot`: no number;
/// `given` the slot's sequence counter just after each value it carries
/// was given.
fn release(slot: u64, conn: u64, inst: u64, given: u64) -> SensorRecord {
    release_given(slot, (conn, given), (inst, given))
}

/// A release of serial `conn.0` given at counter `conn.1` and instance
/// `inst.0` given at `inst.1` (each 0 when absent).
fn release_given(slot: u64, conn: (u64, u64), inst: (u64, u64)) -> SensorRecord {
    let (dev, ino) = if inst.0 == 0 {
        (0, 0)
    } else {
        (9, 4000 + inst.0)
    };
    SensorRecord {
        kind: K_SK_RELEASE,
        seq: 0,
        a1: conn.0,
        a2: inst.0,
        a3: if conn.0 == 0 { 0 } else { conn.1 },
        ret: if inst.0 == 0 {
            0
        } else {
            i64::try_from(inst.1).expect("small")
        },
        dev,
        ino,
        pid: 0,
        tgid: 0,
        comm: [0; 16],
        ..record(EPOCH, slot, 0)
    }
}

/// A release of values given at the slot's counter now.
fn put_release(src: &mut Fake, slot: u64, conn: u64, inst: u64) {
    let given = src.counters.get(&slot).map_or(0, |c| c.seq);
    put_given(src, slot, conn, inst, given);
}

fn put_given(src: &mut Fake, slot: u64, conn: u64, inst: u64, given: u64) {
    src.ring
        .push_back(release(slot, conn, inst, given).encode().to_vec());
}

/// The releases a journal holds, as (serial, instance).
fn releases(s: &Scan) -> Vec<(u64, u64)> {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_SK_RELEASE)
        .map(|e| (e.a1, e.a2))
        .collect()
}

/// A release has no number: it goes to the run open on its slot, among
/// the run's numbered events and after its last, is journaled and passed
/// to the live judging, and is not counted among the admitted events. The
/// run closes complete, with the `admitted` its numbers give, and the
/// evaluator reads it clean. Routed by number, as any other record, a
/// release (number 0, at or below every start) would be a late event of
/// the slot and leave the run incomplete.
#[test]
fn a_release_goes_to_the_open_run_without_a_number() {
    let dir = tmpdir("release");
    let mut src = Fake::default();
    let mut col = with_run(&dir, Config::default(), &mut src, 1, 11);
    col.watch(1, true);
    let at = Instant::now();
    let mut want = src.writes(1, 2);
    put_release(&mut src, 1, 7, 0);
    want.extend(src.writes(1, 2));
    put_release(&mut src, 1, 0, 9);
    col.poll(&mut src, at);
    let watched = col.take_watched(1);
    assert_eq!(watched.len(), 6, "the live judging gets the releases");
    // After the run's last task: the socket outlived it.
    put_release(&mut src, 1, 8, 0);
    let closure = closed(&mut col, &mut src, 1, at);
    assert!(closure.complete, "{closure:?}");
    let scan = read(&col, 11);
    assert_eq!(incomplete_markers(&scan), Vec::<String>::new());
    assert_eq!(releases(&scan), [(7, 0), (0, 9), (8, 0)]);
    let mut numbered: Vec<u64> = events(&scan).into_iter().filter(|&n| n != 0).collect();
    numbered.sort_unstable();
    assert_eq!(numbered, want);
    let detail = String::from_utf8(close_of(&scan).detail).expect("ASCII detail");
    assert!(detail.contains(" admitted=4 "), "{detail}");
    assert_eq!(col.stats().releases, 3);
    assert_eq!(col.stats().admitted, 4);
    assert_eq!(col.stats().late, 0);
    col.finish().expect("finish");
    let v = verdict(&dir, 11);
    assert_eq!(
        v.class,
        crate::observer::evaluate::Class::Clean,
        "{}",
        v.render()
    );
}

/// A release on a slot with no run open (its run closed, or none was ever
/// open) is dropped and counted, and is nothing to any run: no
/// `LATE-EVENT`, no reject, no gap. A release only lets go of what its
/// run's serials name, so losing it leaves an entry and cannot make a
/// send read clean. The same holds for a release the full queue drops.
#[test]
fn a_release_with_no_run_open_on_its_slot_is_dropped() {
    let dir = tmpdir("release-none");
    let mut src = Fake::default();
    let mut col =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut col, &mut src, 1, 11, 0);
    register(&mut col, &mut src, 2, 22, 0);
    let at = Instant::now();
    let first = src.writes(1, 2);
    put_release(&mut src, 9, 4, 0);
    col.poll(&mut src, at);
    closed(&mut col, &mut src, 2, at);
    put_release(&mut src, 2, 5, 6);
    col.poll(&mut src, at);
    let second = src.writes(1, 1);
    col.poll(&mut src, at);
    closed(&mut col, &mut src, 1, at);
    assert_eq!(col.stats().releases_dropped, 2);
    assert_eq!(col.stats().releases, 0);
    assert_eq!(col.stats().late, 0);
    let mut want = first;
    want.extend(second);
    assert_clean(&col, 11, &want);
    assert_clean(&col, 22, &[]);
    let log = std::fs::read_to_string(dir.logs.join("status.log")).unwrap_or_default();
    assert!(!log.contains("LATE-EVENT"), "{log}");

    // The full queue drops releases as other records, but charges no run.
    let dir = tmpdir("release-queue");
    let mut src = Fake::default();
    let cfg = Config {
        queue: 2,
        ..Config::default()
    };
    let mut col = with_run(&dir, cfg, &mut src, 1, 11);
    let queued = src.writes(1, 2);
    for n in 0..3 {
        put_release(&mut src, 1, 10 + n, 0);
    }
    assert_eq!(col.fill(&mut src, 100), 5);
    col.process(&src, 100, at);
    col.check(&src, at);
    closed(&mut col, &mut src, 1, at);
    assert_eq!(col.stats().releases_dropped, 3);
    assert_eq!(col.stats().queue_drops, 3, "the queue's own count");
    assert_clean(&col, 11, &queued);
    col.finish().expect("finish");
    let v = verdict(&dir, 11);
    assert_eq!(
        v.class,
        crate::observer::evaluate::Class::Clean,
        "{}",
        v.render()
    );
}

/// The release program's recursion misses are not loss (a release lost
/// leaves an entry, and cannot make a send read clean): a rise in them
/// charges no run, and a rise in any other program's still charges every
/// open run.
#[test]
fn the_release_programs_misses_charge_no_run() {
    let with_release = |release: u64, other: u64| {
        let mut m = misses(other);
        m.push(Misses {
            name: crate::observer::load::RELEASE_PROGRAM.to_owned(),
            id: 9,
            misses: release,
        });
        m
    };
    let dir = tmpdir("release-misses");
    let mut src = Fake {
        misses: with_release(3, 10),
        ..Fake::default()
    };
    let mut col =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    register(&mut col, &mut src, 1, 11, 0);
    let at = Instant::now();
    let written = src.writes(1, 2);
    col.poll(&mut src, at);
    src.misses = with_release(50, 10);
    col.poll(&mut src, at);
    closed(&mut col, &mut src, 1, at);
    assert_clean(&col, 11, &written);
    register(&mut col, &mut src, 2, 22, 0);
    src.misses = with_release(60, 12);
    col.poll(&mut src, at);
    closed(&mut col, &mut src, 2, at);
    let j = read(&col, 22);
    assert_eq!(gaps(&j), [(gap::RECURSION.0, 2)]);
}

/// A socket that outlives its run (a TCP socket still closing, a Unix
/// socket in flight) is released while a later run is open on its slot.
/// Its counter (`a3`) is at or below that run's start, so the collector
/// drops it, counted, and the later run's journal and verdict are as if it
/// had never come; the later run's own release is journaled. Without the
/// check the earlier run's release would take room in the later run's
/// journal.
#[test]
fn an_earlier_runs_release_is_dropped_from_a_later_run_on_its_slot() {
    let at = Instant::now();
    let scenario = |tag: &str, earlier: bool| {
        let dir = tmpdir(tag);
        let mut src = Fake::default();
        let mut col = with_run(&dir, Config::default(), &mut src, 1, 11);
        let first = src.writes(1, 3);
        // The earlier run's socket was given its serial here.
        let given_then = src.counters.get(&1).map_or(0, |c| c.seq);
        col.poll(&mut src, at);
        closed(&mut col, &mut src, 1, at);
        assert_clean(&col, 11, &first);
        let start = src.counters.get(&1).map_or(0, |c| c.seq);
        register(&mut col, &mut src, 1, 22, start);
        let mut want = src.writes(1, 2);
        if earlier {
            put_given(&mut src, 1, 70, 71, given_then);
            put_given(&mut src, 1, 72, 0, start);
        }
        put_release(&mut src, 1, 80, 0);
        want.extend(src.writes(1, 1));
        col.poll(&mut src, at);
        closed(&mut col, &mut src, 1, at);
        let scan = read(&col, 22);
        assert_eq!(incomplete_markers(&scan), Vec::<String>::new(), "{tag}");
        assert_eq!(releases(&scan), [(80, 0)], "{tag}: the later run's journal");
        let mut numbered: Vec<u64> = events(&scan).into_iter().filter(|&n| n != 0).collect();
        numbered.sort_unstable();
        assert_eq!(numbered, want, "{tag}");
        assert_eq!(
            col.stats().releases_earlier,
            if earlier { 2 } else { 0 },
            "{tag}"
        );
        assert_eq!(col.stats().releases, 1, "{tag}");
        col.finish().expect("finish");
        let v = verdict(&dir, 22);
        assert_eq!(
            v.class,
            crate::observer::evaluate::Class::Clean,
            "{tag}: {}",
            v.render()
        );
        v.render()
    };
    assert_eq!(
        scenario("release-earlier", true),
        scenario("release-earlier-none", false),
        "the earlier run's release changed the later run's verdict"
    );
}

/// A Unix socket made in one run of a slot and connected in a later run
/// of the same slot (cr-398j2m): its one release carries the earlier
/// run's instance and the later run's serial, each with its own counter.
/// The later run's journal and live judging get the serial's release and
/// not the instance's (its `dev` and `ino` cleared with it), so the
/// detector lets the serial go; the run reads clean. The same with the
/// values the other way round. Filtered by one counter for both, the
/// serial's release would be dropped with the instance's and the dead
/// serial kept until evicted.
#[test]
fn a_release_keeps_only_the_values_of_the_open_run() {
    let dir = tmpdir("release-mixed");
    let mut src = Fake::default();
    let mut col = with_run(&dir, Config::default(), &mut src, 1, 11);
    let at = Instant::now();
    let first = src.writes(1, 2);
    let old = src.counters.get(&1).map_or(0, |c| c.seq);
    col.poll(&mut src, at);
    closed(&mut col, &mut src, 1, at);
    assert_clean(&col, 11, &first);
    let start = src.counters.get(&1).map_or(0, |c| c.seq);
    register(&mut col, &mut src, 1, 22, start);
    col.watch(1, true);
    let mut want = src.writes(1, 2);
    let new = src.counters.get(&1).map_or(0, |c| c.seq);
    let push = |src: &mut Fake, r: SensorRecord| src.ring.push_back(r.encode().to_vec());
    push(&mut src, release_given(1, (90, new), (71, old)));
    push(&mut src, release_given(1, (91, old), (72, new)));
    push(&mut src, release_given(1, (92, new), (73, start)));
    want.extend(src.writes(1, 1));
    col.poll(&mut src, at);
    let watched: Vec<SensorRecord> = col
        .take_watched(1)
        .iter()
        .filter_map(|b| SensorRecord::decode(b).ok())
        .filter(|e| e.kind == K_SK_RELEASE)
        .collect();
    closed(&mut col, &mut src, 1, at);
    let scan = read(&col, 22);
    assert_eq!(incomplete_markers(&scan), Vec::<String>::new());
    let kept = [(90, 0), (0, 72), (92, 0)];
    assert_eq!(releases(&scan), kept, "the later run's journal");
    assert_eq!(
        watched.iter().map(|e| (e.a1, e.a2)).collect::<Vec<_>>(),
        kept,
        "the live judging"
    );
    for e in &watched {
        let ident = if e.a2 == 0 { (0, 0) } else { (9, 4000 + e.a2) };
        assert_eq!((e.dev, e.ino), ident, "{e:?}");
        assert!(e.a1 == 0 || e.a3 > start, "{e:?}");
        assert!(
            e.a2 == 0 || e.ret > i64::try_from(start).expect("small"),
            "{e:?}"
        );
    }
    let mut numbered: Vec<u64> = events(&scan).into_iter().filter(|&n| n != 0).collect();
    numbered.sort_unstable();
    assert_eq!(numbered, want);
    assert_eq!(col.stats().releases_trimmed, 3);
    assert_eq!(col.stats().releases_earlier, 0);
    assert_eq!(col.stats().releases, 3);
    col.finish().expect("finish");
    let v = verdict(&dir, 22);
    assert_eq!(
        v.class,
        crate::observer::evaluate::Class::Clean,
        "{}",
        v.render()
    );
}

// ---- closed marks (bn-2wci) ----

/// The path of run `id`'s closed mark.
fn closed_mark(dir: &TestDir, id: u64) -> PathBuf {
    dir.path.join(format!("run-{}.closed", RunId(id)))
}

/// Writes run `id`'s closed mark for its journal as it is on disk now,
/// naming its last record, mode 0600: a planted mark.
fn plant_mark(dir: &TestDir, id: u64) {
    use std::os::unix::fs::PermissionsExt as _;
    let run = RunId(id);
    let bytes = std::fs::read(dir.path.join(format!("run-{run}.journal"))).expect("journal");
    let s = journal::scan(&bytes, run);
    let last = s.records.last().expect("a record");
    let len = bytes.len() as u64;
    let at = len - journal::record_len(last.payload.len()) as u64;
    let p = closed_mark(dir, id);
    let _ = std::fs::remove_file(&p);
    std::fs::write(
        &p,
        format!("PPCLS1 run={run} len={len} at={at} jseq={}\n", last.jseq),
    )
    .expect("plant the mark");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
}

/// `n` runs registered on slot 1 one after another, each with `writes`
/// records, closed complete; the collector finished.
fn closed_runs(dir: &TestDir, n: u64, writes: u64) -> Fake {
    let mut src = Fake::default();
    let mut c =
        Collector::new(EPOCH, journals(dir), Config::default(), &src.misses).expect("collector");
    let t = Instant::now();
    let mut start = 0;
    for i in 0..n {
        register(&mut c, &mut src, 1, 100 + i, start);
        src.writes(1, writes);
        c.poll(&mut src, t);
        let closure = closed(&mut c, &mut src, 1, t);
        assert!(closure.complete && closure.marked, "{closure:?}");
        start += writes;
    }
    c.finish().expect("finish");
    src
}

/// Appends to run `id`'s journal an event record with `payload`, the
/// next in its sequence.
fn append_event(dir: &TestDir, id: u64, payload: &[u8]) {
    use std::io::Write as _;
    let run = RunId(id);
    let path = dir.path.join(format!("run-{run}.journal"));
    let bytes = std::fs::read(&path).expect("journal");
    let next = journal::scan(&bytes, run)
        .records
        .last()
        .map_or(0, |r| r.jseq + 1);
    let mut more = Vec::new();
    journal::encode(&mut more, next, run, Kind::Event, payload);
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(&more))
        .expect("append");
}

/// The closed marks in `dir`.
fn marks_in(dir: &TestDir) -> usize {
    std::fs::read_dir(&dir.path)
        .expect("list")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".closed"))
        .count()
}

/// Runs the service's marking turns ([`crate::observer::service::backfill_turn`])
/// on `c`, idle, until `b` has none left; the lines said.
fn backfill_all(c: &Collector, b: &mut journal::Backfill) -> Vec<String> {
    let mut said = 0;
    let mut lines = Vec::new();
    while b.left() > 0 {
        let before = b.left();
        lines.extend(crate::observer::service::backfill_turn(c, b, &mut said));
        assert!(b.left() < before, "an idle turn marked nothing");
    }
    lines
}

/// Recovery reads a marked closed journal by its `CLOSE` and `OPEN` alone,
/// so what it reads of closed runs does not grow with their size; an
/// unmarked closed journal (an earlier version's, or one a crash kept
/// from its mark) is read whole and, after recovery, marked by the
/// service's turns while idle, and the next start reads none whole
/// (bn-2wci). Recovery itself writes no mark (review F1 of bn-2wci's
/// Mythos review).
#[test]
fn recovery_reads_closed_journals_by_their_marks() {
    let dir = tmpdir("marks-recover");
    let n = 300;
    let mut src = closed_runs(&dir, n, 40);
    let mut recover = |want_whole: u64| {
        let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        journal::tests::WHOLE_READS.with(|r| r.set(0));
        journal::tests::JOURNAL_BYTES.with(|r| r.set(0));
        let marks = marks_in(&dir);
        let t = Instant::now();
        let rec = c.recover(&src, t).expect("recover");
        let took = t.elapsed();
        assert_eq!(rec.closed.len() as u64, n);
        assert!(
            rec.resumed.is_empty() && rec.epoch_lost.is_empty(),
            "{rec:?}"
        );
        assert_eq!(
            journal::tests::WHOLE_READS.with(std::cell::Cell::get),
            want_whole
        );
        let bytes = journal::tests::JOURNAL_BYTES.with(std::cell::Cell::get);
        assert_eq!(marks_in(&dir), marks, "recovery wrote marks");
        assert_eq!(rec.to_mark.len() as u64, want_whole);
        // The service's turns, idle once the ring was read.
        c.poll(&mut src, t);
        let mut b = journal::Backfill::new(rec.to_mark);
        let lines = backfill_all(&c, &mut b);
        assert_eq!((b.marked, b.skipped, b.failed), (want_whole, 0, 0));
        if want_whole > 0 {
            assert_eq!(
                lines,
                [format!(
                    "playpen observer: marked {want_whole} closed journal(s); 0 no longer matched their read; 0 could not be marked"
                )]
            );
        }
        c.finish().expect("finish");
        println!(
            "recovery of {n} closed runs, {want_whole} read whole: {bytes} bytes of journals, {took:?}"
        );
        bytes
    };
    let marked = recover(0);
    // Each run: its CLOSE and its OPEN, a few hundred bytes.
    assert!(marked <= n * 400, "{marked} bytes read");
    for i in 0..n {
        std::fs::remove_file(closed_mark(&dir, 100 + i)).expect("unmark");
    }
    let whole = recover(n);
    assert!(whole > 10 * marked, "{whole} bytes read whole");
    for i in 0..n {
        assert!(
            closed_mark(&dir, 100 + i).exists(),
            "run {} not marked",
            100 + i
        );
    }
    assert_eq!(recover(0), marked);
    assert!(
        !status_log(&dir).contains("CLOSED-MARK-BAD"),
        "{}",
        status_log(&dir)
    );
}

/// Review F1 of bn-2wci's Mythos review: unmarked closed journals take no
/// time from recovery's responses to lost runs. Two thousand closed
/// journals with no mark (as an earlier build left them) and one lost run
/// of this boot whose id sorts after theirs, with 2 s for responses: the
/// lost run is responded to, not deferred, and recovery writes no mark
/// (marking each would sync three times, about 5 ms each on this host's
/// disks, 10 s in all). The service marks them after `READY=1`, while idle.
#[test]
fn a_lost_run_is_responded_to_in_time_past_thousands_of_unmarked_journals() {
    use crate::observer::respond::DEFERRED;
    use crate::observer::respond::scripted::{self, Task};
    use std::os::unix::fs::PermissionsExt as _;
    let n = 2000_u64;
    let limit = Duration::from_secs(2);
    let lost = 0xffff_ffff_0000_0001_u64;
    let dir = tmpdir("marks-defer");
    let (mut src, t) = lost_with_boundaries(&dir, &[(1, lost)]);
    // Closed journals as an earlier build wrote them: no mark.
    let close = {
        let mut p = vec![1_u8];
        p.extend_from_slice(&[0; 15]);
        p
    };
    for i in 0..n {
        let run = RunId(100 + i);
        let mut bytes = Vec::new();
        journal::encode(&mut bytes, 0, run, Kind::Event, &[7; 64]);
        journal::encode(&mut bytes, 1, run, Kind::Close, &close);
        let path = dir.path.join(format!("run-{run}.journal"));
        std::fs::write(&path, &bytes).expect("a journal");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    let boot = Some(a_boundary().boot);
    let mut c = Collector::new(
        EPOCH ^ 0x5a5a,
        journals(&dir),
        Config::default(),
        &src.misses,
    )
    .expect("collector");
    let mut asked = Vec::new();
    let began = Instant::now();
    let deadline = began + limit;
    let rec = c
        .recover_bounded(
            &src,
            t,
            boot,
            &|| Instant::now() >= deadline,
            &mut |run, b| {
                asked.push(run);
                scripted::lines(Task::Ends, b, boot)
            },
        )
        .expect("recover");
    let took = began.elapsed();
    println!("recovery of {n} unmarked closed journals and 1 lost run: {took:?}");
    assert_eq!(rec.closed.len() as u64, n);
    assert_eq!(rec.epoch_lost, [RunId(lost)]);
    assert_eq!(asked, [RunId(lost)], "took {took:?}");
    let step = steps(&c, lost);
    assert!(!step.is_empty() && step != [DEFERRED], "{step:?}");
    assert_eq!(marks_in(&dir), 0, "recovery wrote marks");
    assert_eq!(rec.to_mark.len() as u64, n);
    // The service marks them after READY=1: twenty here, which shows the
    // list is good; marking all 2,000 is the bench's subject, not this
    // test's (review N1 of bn-2wci's second Mythos review).
    c.poll(&mut src, t);
    let mut b = journal::Backfill::new(rec.to_mark.into_iter().take(20).collect());
    backfill_all(&c, &mut b);
    assert_eq!(b.marked, 20);
    assert_eq!(marks_in(&dir), 20);
    c.finish().expect("finish");
}

/// The service marks only while idle (review F1 of bn-2wci's Mythos
/// review): no journal while a run is open, so no run's records wait on
/// the marks' syncs; then one a turn. A mark `close` could not write, and
/// one the marking could not write, are said on stderr with their count
/// (review F8), though no status line names their runs.
#[test]
fn the_service_marks_while_idle_and_says_what_it_could_not_mark() {
    let dir = tmpdir("marks-idle");
    let n = 3;
    let mut src = closed_runs(&dir, n, 5);
    for i in 0..n {
        std::fs::remove_file(closed_mark(&dir, 100 + i)).expect("unmark");
    }
    let t = Instant::now();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.to_mark.len() as u64, n);
    let mut b = journal::Backfill::new(rec.to_mark);
    let mut said = 0;
    // Not yet polled: the ring may be behind, so no marking (review R4 of
    // bn-2wci's second Mythos review).
    assert!(c.behind());
    for _ in 0..5 {
        assert_eq!(
            crate::observer::service::backfill_turn(&c, &mut b, &mut said),
            Vec::<String>::new()
        );
    }
    assert_eq!(b.left() as u64, n);
    assert_eq!(marks_in(&dir), 0);
    // A run open: no marking.
    register(&mut c, &mut src, 2, 8, 0);
    c.poll(&mut src, t);
    assert!(!c.behind());
    for _ in 0..5 {
        assert_eq!(
            crate::observer::service::backfill_turn(&c, &mut b, &mut said),
            Vec::<String>::new()
        );
    }
    assert_eq!(b.left() as u64, n);
    // Its close's mark cannot be written: counted, and said once.
    let name: &'static str = Box::leak(format!("run-{}.closed", RunId(8)).into_boxed_str());
    journal::tests::WHOLE_FAULT.with(|f| f.set(Some(("rename", Some(name), libc::EIO))));
    let closure = closed(&mut c, &mut src, 2, t);
    journal::tests::WHOLE_FAULT.with(|f| f.set(None));
    assert!(closure.complete && !closure.marked, "{closure:?}");
    c.poll(&mut src, t);
    let lines = crate::observer::service::backfill_turn(&c, &mut b, &mut said);
    assert_eq!(b.left() as u64, n - 1, "idle: one journal a turn");
    assert_eq!(
        lines,
        [format!(
            "playpen observer: 1 closed mark(s) could not be written since the start (the last: run={} Create errno {}); those journals are read whole until a start marks them",
            RunId(8),
            libc::EIO
        )]
    );
    // The next one's mark cannot be written either.
    let name: &'static str = Box::leak(format!("run-{}.closed", RunId(101)).into_boxed_str());
    journal::tests::WHOLE_FAULT.with(|f| f.set(Some(("create", Some(name), libc::ENOSPC))));
    let lines = crate::observer::service::backfill_turn(&c, &mut b, &mut said);
    journal::tests::WHOLE_FAULT.with(|f| f.set(None));
    assert!(lines.is_empty(), "{lines:?}");
    let lines = crate::observer::service::backfill_turn(&c, &mut b, &mut said);
    assert_eq!(b.left(), 0);
    assert_eq!(
        lines,
        [format!(
            "playpen observer: marked 2 closed journal(s); 0 no longer matched their read; 1 could not be marked (the last: run={} Create errno {}); those are read whole until a start marks them",
            RunId(101),
            libc::ENOSPC
        )]
    );
    assert!(closed_mark(&dir, 100).exists() && closed_mark(&dir, 102).exists());
    assert!(!closed_mark(&dir, 101).exists() && !closed_mark(&dir, 8).exists());
    assert!(named(&dir, 8).is_empty() && named(&dir, 101).is_empty());
    c.finish().expect("finish");
}

/// Review F2 of bn-2wci's Mythos review: the gate's entry bound holds
/// 100,000 closed runs as the service leaves them, each with every file a
/// closed run keeps (its journal, its registration and its mark). Real
/// closed runs pass a bound of their files, and past it the refusal does
/// not say a start helps: a start adds marks, never removes entries.
#[test]
fn the_gates_entry_bound_counts_each_closed_runs_files() {
    use crate::observer::install::{
        FILES_PER_CLOSED_RUN, MAX_JOURNAL_DIR_ENTRIES, MAX_JOURNAL_DIR_RUNS, open_runs_within,
    };
    let dir = tmpdir("marks-entries");
    let n = 40_usize;
    drop(closed_runs(&dir, n as u64, 2));
    let names: Vec<String> = std::fs::read_dir(&dir.path)
        .expect("list")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let of_run = |id: u64| {
        let prefix = format!("run-{}.", RunId(id));
        names.iter().filter(|n| n.starts_with(&prefix)).count()
    };
    for i in 0..n as u64 {
        assert_eq!(of_run(100 + i), FILES_PER_CLOSED_RUN, "{names:?}");
    }
    // The closed runs the gate lists, at the files a real one keeps.
    let files = of_run(100);
    assert!(
        MAX_JOURNAL_DIR_ENTRIES / files >= MAX_JOURNAL_DIR_RUNS.max(100_000),
        "{MAX_JOURNAL_DIR_ENTRIES} entries hold {} closed runs of {files} files",
        MAX_JOURNAL_DIR_ENTRIES / files
    );
    let others = names.len() - n * FILES_PER_CLOSED_RUN;
    let euid = nix::unistd::geteuid().as_raw();
    let max = n * FILES_PER_CLOSED_RUN + others;
    let open = open_runs_within(&dir.path, euid, max, 1 << 30).expect("within the bound");
    assert!(open.is_empty(), "{open:?}");
    let e = open_runs_within(&dir.path, euid, max - 1, 1 << 30).expect_err("past the bound");
    let e = e.to_string();
    assert!(e.contains(&format!("more than {} entries", max - 1)), "{e}");
    assert!(
        e.contains("A start of the service does not lower that"),
        "{e}"
    );
    assert!(!e.contains("systemctl start"), "{e}");
}

/// Plant: a mark is no proof of a close for recovery. A run left open
/// with a mark at its last record, and a closed run whose `CLOSE` is gone
/// from the disk after its mark (what a mark written before the `CLOSE`'s
/// sync leaves after a crash), are resumed as runs with no `CLOSE`, and
/// made `EPOCHLOST` in a new epoch; a `CLOSED-MARK-BAD` line names each,
/// and each reads incomplete (bn-2wci).
#[test]
fn a_mark_without_a_close_never_closes_the_run_in_recovery() {
    for new_epoch in [false, true] {
        let dir = tmpdir(if new_epoch {
            "marks-bad-lost"
        } else {
            "marks-bad"
        });
        let mut src = Fake::default();
        // Run 11, left open with its records on disk.
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        let t = Instant::now();
        src.writes(1, 3);
        c.poll(&mut src, t);
        // Run 22, closed and marked, its CLOSE then cut from the disk.
        register(&mut c, &mut src, 2, 22, 0);
        src.writes(2, 3);
        c.poll(&mut src, t);
        assert!(closed(&mut c, &mut src, 2, t).marked);
        c.finish().expect("finish");
        // A last record as long as a CLOSE can be, so the mark's parser
        // takes it and only the CLOSE check refuses it (review F5 of
        // bn-2wci's Mythos review).
        append_event(&dir, 11, &[0; 16]);
        plant_mark(&dir, 11);
        let path = dir.path.join(format!("run-{}.journal", RunId(22)));
        let bytes = std::fs::read(&path).expect("journal 22");
        let s = journal::scan(&bytes, RunId(22));
        let last = s.records.last().expect("records");
        assert_eq!(last.kind, Kind::Close);
        let cut = bytes.len() - journal::record_len(last.payload.len());
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_len(cut as u64))
            .expect("cut the CLOSE");
        assert!(closed_mark(&dir, 22).exists());
        let epoch = if new_epoch { EPOCH ^ 0x5a5a } else { EPOCH };
        let src = Fake {
            other_epoch: new_epoch.then_some(epoch),
            counters: src.counters.clone(),
            ..Fake::default()
        };
        let mut c = Collector::new(epoch, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        let rec = c.recover(&src, t).expect("recover");
        assert!(rec.closed.is_empty(), "{rec:?}");
        if new_epoch {
            assert_eq!(rec.epoch_lost, [RunId(11), RunId(22)], "{rec:?}");
        } else {
            assert_eq!(rec.resumed, [RunId(11), RunId(22)], "{rec:?}");
        }
        for id in [11, 22] {
            assert!(
                named(&dir, id)
                    .iter()
                    .any(|l| l.starts_with(&format!("CLOSED-MARK-BAD run={} why=", RunId(id)))),
                "{:?}",
                named(&dir, id)
            );
            // The mark stays, as evidence.
            assert!(closed_mark(&dir, id).exists());
        }
        c.finish().expect("finish");
        for id in [11, 22] {
            assert_eq!(class_of(&dir, id), Class::Incomplete);
        }
    }
}

/// A journal damaged before its `CLOSE`, after the `CLOSE` was synced and
/// marked (bn-2wci): recovery takes the run as closed by its mark, where
/// a whole read would stop at the damage and resume the run. The run was
/// closed; the damage is not hidden, because the evaluator reads the
/// journal whole and the run reads incomplete.
#[test]
fn damage_before_a_marked_close_is_not_a_resume_and_reads_incomplete() {
    let dir = tmpdir("marks-damaged");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 33);
    let t = Instant::now();
    src.writes(1, 3);
    c.poll(&mut src, t);
    assert!(closed(&mut c, &mut src, 1, t).marked);
    c.finish().expect("finish");
    let path = dir.path.join(format!("run-{}.journal", RunId(33)));
    let mut bytes = std::fs::read(&path).expect("journal 33");
    let s = journal::scan(&bytes, RunId(33));
    assert!(s.records.len() >= 3, "{:?}", s.records.len());
    // A payload byte of the second record: its CRC no longer matches.
    let second = journal::record_len(s.records[0].payload.len()) + 32;
    bytes[second] ^= 0xff;
    std::fs::write(&path, &bytes).expect("damage");
    let damaged = journal::scan(&bytes, RunId(33));
    assert!(damaged.defect.is_some(), "the damage is a defect");
    assert!(
        damaged
            .records
            .last()
            .and_then(journal::Record::close)
            .is_none()
    );
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.closed, [RunId(33)], "{rec:?}");
    assert!(
        rec.resumed.is_empty() && rec.epoch_lost.is_empty(),
        "{rec:?}"
    );
    c.finish().expect("finish");
    assert_eq!(
        std::fs::read(&path).expect("journal 33"),
        bytes,
        "nothing appended"
    );
    assert_eq!(class_of(&dir, 33), Class::Incomplete);
}

/// Bench (bn-2wci): the open-run gate and recovery over thousands of
/// closed journals, with their marks and read whole, for two journal
/// sizes. Each run is written by the journals as the service writes it
/// (registration, `OPEN`, events, `CLOSE`, mark). The journals are under
/// /var/tmp and stay in the page cache, so the whole reads here are the
/// fastest they can be. Prints one line per case; asserts only what the
/// unit tests assert.
/// The bench's `OPEN` of its run `i`.
fn bench_open(i: u64) -> Open {
    Open {
        epoch: EPOCH,
        slot: 1,
        role: Role::Run,
        admit: false,
        misses: 0,
        counters: counters(i, 1),
    }
}

#[test]
#[ignore = "a bench: up to 1 GiB of journals under /var/tmp; run by hand"]
fn bench_the_gate_and_recovery_over_thousands_of_closed_journals() {
    let euid = nix::unistd::geteuid().as_raw();
    let payload = vec![0x5a_u8; 1024];
    // The least and the middle of `k` timings of `f`.
    let timed = |k: usize, f: &mut dyn FnMut() -> Duration| {
        let mut v: Vec<Duration> = (0..k).map(|_| f()).collect();
        v.sort_unstable();
        (v[0], v[k / 2])
    };
    for (n, events) in [(1000_u64, 7_u64), (1000, 255), (4000, 7), (4000, 255)] {
        let dir = tmpdir(&format!("bench-{n}-{events}"));
        let mut j = journals(&dir);
        let src = Fake::default();
        for i in 0..n {
            let run = RunId(0x1000 + i);
            let reg = Registration {
                run,
                epoch: EPOCH,
                slot: 1,
                role: Role::Run,
                holder: holder(1),
                start: i,
                pidns: None,
                state: State::Ended,
            };
            j.put_registration(run, &reg.encode()).expect("register");
            j.create(run).expect("create");
            j.append(run, Kind::Open, &bench_open(i).encode())
                .expect("open");
            for _ in 0..events {
                j.append(run, Kind::Event, &payload).expect("event");
            }
            let detail = close_detail(EPOCH, i + 1, 0, 0, 0, true);
            assert!(j.close(run, true, detail.as_bytes()).expect("close").marked);
        }
        j.finish().expect("finish");
        let total: u64 = std::fs::read_dir(&dir.path)
            .expect("list")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".journal"))
            .map(|e| e.metadata().map_or(0, |m| m.len()))
            .sum();
        let gate = || {
            journal::tests::JOURNAL_BYTES.with(|r| r.set(0));
            let t = Instant::now();
            let open = crate::observer::install::open_runs(&dir.path, euid).expect("gate");
            assert!(open.is_empty(), "{open:?}");
            (
                t.elapsed(),
                journal::tests::JOURNAL_BYTES.with(std::cell::Cell::get),
            )
        };
        // Recovery's time, its whole reads and bytes, and the time the
        // service's idle turns then take to mark what it read whole.
        let recover = || {
            let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
                .expect("collector");
            journal::tests::WHOLE_READS.with(|r| r.set(0));
            journal::tests::JOURNAL_BYTES.with(|r| r.set(0));
            let t = Instant::now();
            let rec = c.recover(&src, t).expect("recover");
            let took = t.elapsed();
            assert_eq!(rec.closed.len() as u64, n);
            let whole = journal::tests::WHOLE_READS.with(std::cell::Cell::get);
            let bytes = journal::tests::JOURNAL_BYTES.with(std::cell::Cell::get);
            assert_eq!(rec.to_mark.len() as u64, whole);
            let mut b = journal::Backfill::new(rec.to_mark);
            let t = Instant::now();
            while b.step(c.journals()) {}
            let marking = t.elapsed();
            assert_eq!(b.marked, whole);
            c.finish().expect("finish");
            (took, whole, bytes, marking)
        };
        let (_, g_bytes) = gate();
        let g_marked = timed(5, &mut || gate().0);
        let (_, r_whole, r_bytes, _) = recover();
        assert_eq!(r_whole, 0);
        let r_marked = timed(5, &mut || recover().0);
        for i in 0..n {
            std::fs::remove_file(closed_mark(&dir, 0x1000 + i)).expect("unmark");
        }
        let g_unmarked = timed(5, &mut || gate().0);
        // The first start after the marks went: every journal read whole
        // by recovery, then synced and marked by the service's turns.
        let (r_unmarked, r_whole_unmarked, r_bytes_unmarked, marking) = recover();
        assert_eq!(r_whole_unmarked, n);
        let (_, r_whole_again, _, _) = recover();
        assert_eq!(r_whole_again, 0);
        println!(
            "BENCH n={n} mean journal={}B total={total}B | gate (least, middle of 5): marked {:?}, {:?} ({g_bytes}B of journals read), unmarked {:?}, {:?} ({total}B) | recovery: marked {:?}, {:?} (0 whole, {r_bytes}B), first start unmarked {r_unmarked:?} ({r_whole_unmarked} whole, {r_bytes_unmarked}B), then marking them after READY {marking:?}",
            total / n,
            g_marked.0,
            g_marked.1,
            g_unmarked.0,
            g_unmarked.1,
            r_marked.0,
            r_marked.1,
        );
    }
}

/// Review R3 of bn-2wci's second Mythos review (its probe): the marking
/// after READY never marks a journal
/// that is not closed. Three closed runs with no mark, a journal with no
/// CLOSE, one whose CLOSE has a torn tail after it, one with a whole
/// record after its CLOSE, and a closed one with a bad mark: only the
/// three get marks, and the gate still counts the open ones open.
#[test]
fn idle_marking_marks_only_closed_journals() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("marks-only-closed");
    let mut src = closed_runs(&dir, 4, 5);
    for i in 0..3 {
        std::fs::remove_file(closed_mark(&dir, 100 + i)).expect("unmark");
    }
    // Run 103: closed, its mark made bad (another length).
    let run = RunId(103);
    let bad = format!("PPCLS1 run={run} len=9999 at=9951 jseq=1\n");
    std::fs::write(closed_mark(&dir, 103), &bad).expect("bad mark");
    let close = {
        let mut p = vec![1_u8];
        p.extend_from_slice(&[0; 15]);
        p
    };
    let put = |id: u64, bytes: &[u8]| {
        let path = dir.path.join(format!("run-{}.journal", RunId(id)));
        std::fs::write(&path, bytes).expect("a journal");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    };
    // 500: no CLOSE. 501: CLOSE and a torn tail. 502: CLOSE and a record.
    let mut b500 = Vec::new();
    journal::encode(&mut b500, 0, RunId(500), Kind::Event, &[7; 64]);
    journal::encode(&mut b500, 1, RunId(500), Kind::Event, &[0; 16]);
    put(500, &b500);
    let mut b501 = Vec::new();
    journal::encode(&mut b501, 0, RunId(501), Kind::Event, &[7; 64]);
    journal::encode(&mut b501, 1, RunId(501), Kind::Close, &close);
    b501.extend_from_slice(&[0x50; 5]);
    put(501, &b501);
    let mut b502 = Vec::new();
    journal::encode(&mut b502, 0, RunId(502), Kind::Event, &[7; 64]);
    journal::encode(&mut b502, 1, RunId(502), Kind::Close, &close);
    journal::encode(&mut b502, 2, RunId(502), Kind::Event, &[0; 16]);
    put(502, &b502);

    let t = Instant::now();
    let mut c = Collector::new(
        EPOCH ^ 0x5a5a,
        journals(&dir),
        Config::default(),
        &src.misses,
    )
    .expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    let mut listed: Vec<u64> = rec.to_mark.iter().map(|m| m.run.0).collect();
    listed.sort_unstable();
    assert_eq!(listed, [100, 101, 102], "{rec:?}");
    c.poll(&mut src, t);
    let mut b = journal::Backfill::new(rec.to_mark);
    let mut said = 0;
    let mut turns = 0;
    while b.left() > 0 && turns < 100 {
        let _ = crate::observer::service::backfill_turn(&c, &mut b, &mut said);
        turns += 1;
    }
    println!(
        "marked={} skipped={} failed={} turns={turns}",
        b.marked, b.skipped, b.failed
    );
    for id in [500_u64, 501, 502] {
        assert!(!closed_mark(&dir, id).exists(), "run {id} got a mark");
    }
    assert_eq!(
        std::fs::read_to_string(closed_mark(&dir, 103)).expect("mark"),
        bad,
        "the bad mark was rewritten"
    );
    for id in [100_u64, 101, 102] {
        assert!(closed_mark(&dir, id).exists(), "run {id} has no mark");
    }
    let _ = c.finish();
    let euid = nix::unistd::geteuid().as_raw();
    let open = crate::observer::install::open_runs_within(&dir.path, euid, 100_000, 1 << 30)
        .expect("gate");
    let ids: Vec<u64> = open.iter().map(|o| o.run.0).collect();
    println!("gate open: {open:?}");
    for id in [500_u64, 502, 103] {
        assert!(
            ids.contains(&id),
            "run {id} is not open at the gate: {ids:?}"
        );
    }
    for id in [100_u64, 101, 102] {
        assert!(!ids.contains(&id), "run {id} is open at the gate: {ids:?}");
    }
}

/// Review R2 of bn-2wci's second Mythos review (its probe): a journal
/// that changed between recovery's read
/// and its turn to be marked gets no mark: grown, cut, gone, or a link.
#[test]
fn a_journal_changed_since_its_read_is_not_marked() {
    use std::io::Write as _;
    let dir = tmpdir("marks-changed");
    let mut src = closed_runs(&dir, 5, 5);
    for i in 0..5 {
        std::fs::remove_file(closed_mark(&dir, 100 + i)).expect("unmark");
    }
    let t = Instant::now();
    let mut c =
        Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses).expect("collector");
    let rec = c.recover(&src, t).expect("recover");
    assert_eq!(rec.to_mark.len(), 5);
    c.poll(&mut src, t);
    let path = |id: u64| dir.path.join(format!("run-{}.journal", RunId(id)));
    // 100 grows by a whole record, 101 is cut, 102 is gone, 103 is a link
    // to 104's journal (closed, of another run).
    append_event(&dir, 100, &[0; 16]);
    let len = std::fs::metadata(path(101)).expect("len").len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(path(101))
        .and_then(|f| f.set_len(len - 8))
        .expect("cut");
    std::fs::remove_file(path(102)).expect("gone");
    std::fs::remove_file(path(103)).expect("gone");
    std::os::unix::fs::symlink(path(104), path(103)).expect("link");
    let _ = std::io::stdout().flush();
    let mut b = journal::Backfill::new(rec.to_mark);
    let lines = backfill_all(&c, &mut b);
    println!("{lines:?} last={:?}", b.last_failure);
    assert_eq!((b.marked, b.skipped, b.failed), (1, 2, 2), "{lines:?}");
    for id in [100_u64, 101, 102, 103] {
        assert!(!closed_mark(&dir, id).exists(), "run {id} got a mark");
    }
    assert!(closed_mark(&dir, 104).exists());
    let _ = c.finish();
}

// ---- no descriptor for a new run (bn-389u) ----

/// Registers run `id` on `slot`; the error.
fn try_register(c: &mut Collector, src: &mut Fake, slot: u64, id: u64) -> Result<(), CollectError> {
    let enrolled = counters(0, 1);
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
}

/// bn-389u: a new run's journal or registration that cannot be opened for
/// want of a descriptor (`EMFILE`, `ENFILE`) refuses that run only: the
/// journals do not fail, its registration is withdrawn, the slot can be
/// registered again, and the run already open closes complete with every
/// record. Any other errno at the same open is the sticky failure, as it
/// was.
#[test]
fn a_run_with_no_descriptor_for_its_journal_is_refused_and_the_journals_go_on() {
    use crate::observer::journal::tests::{CREATE_FAULT, WHOLE_FAULT};
    for (at, e) in [
        ("journal", libc::EMFILE),
        ("journal", libc::ENFILE),
        ("registration", libc::EMFILE),
        ("registration", libc::ENFILE),
    ] {
        let dir = tmpdir(&format!("nofd-{at}-{e}"));
        let mut src = Fake::default();
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        let t = Instant::now();
        let first: Vec<u64> = (0..3).map(|_| src.issue(1)).collect();
        for &s in &first {
            src.put(1, s);
        }
        c.poll(&mut src, t);
        if at == "journal" {
            CREATE_FAULT.with(|f| f.set(Some(e)));
        } else {
            WHOLE_FAULT.with(|f| f.set(Some(("create", None, e))));
        }
        let r = try_register(&mut c, &mut src, 2, 12);
        CREATE_FAULT.with(|f| f.set(None));
        WHOLE_FAULT.with(|f| f.set(None));
        match r {
            Err(CollectError::Journal(Error::NoDescriptor { errno, .. })) if errno == e => {}
            other => panic!("{at} {e}: {other:?}"),
        }
        assert_eq!(c.journals().failure(), None, "{at} {e}");
        for name in ["run-000000000000000c.reg", "run-000000000000000c.journal"] {
            assert!(!dir.path.join(name).exists(), "{at} {e}: {name} is left");
        }
        // The slot takes a run again, and the open run goes on.
        register(&mut c, &mut src, 2, 13, 0);
        let more: Vec<u64> = (0..3).map(|_| src.issue(1)).collect();
        for &s in &more {
            src.put(1, s);
        }
        c.poll(&mut src, t + Duration::from_millis(10));
        let closure = closed(&mut c, &mut src, 1, t + Duration::from_millis(20));
        assert!(closure.complete, "{at} {e}: {closure:?}");
        let all: Vec<u64> = first.iter().chain(&more).copied().collect();
        assert_clean(&c, 11, &all);
    }
    // Another errno at the journal's open is the journals' failure.
    let dir = tmpdir("nofd-eio");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    CREATE_FAULT.with(|f| f.set(Some(libc::EIO)));
    let r = try_register(&mut c, &mut src, 2, 12);
    CREATE_FAULT.with(|f| f.set(None));
    assert!(
        matches!(r, Err(CollectError::Journal(Error::Failed(_)))),
        "{r:?}"
    );
    assert!(c.journals().failure().is_some());
}

// ---- the run's registered helper (bn-285i) ----

/// A `K_HELPER_WRITE` record of `slot` with number `seq` by the helper
/// whose leader has pidfs inode `pidfs`: the write's result `ret`, `cap`
/// bytes captured of `line`, as the sensor writes it (`struct hev`).
fn helper_record(slot: u64, seq: u64, pidfs: u64, line: &[u8], ret: i64, cap: u64) -> Vec<u8> {
    let mut r = record(EPOCH, slot, seq);
    r.kind = K_HELPER_WRITE;
    r.pidfs = pidfs;
    r.birth = 0;
    // A write the permission check counted (`R_PERMITTED`) unless it failed.
    r.flags = crate::observer::origin::O_HELPER | if ret > 0 { R_PERMITTED } else { 0 };
    r.ret = ret;
    r.a1 = u64::try_from(ret).unwrap_or(0);
    r.a2 = cap;
    let mut b = r.encode().to_vec();
    let mut bytes = vec![0_u8; HELPER_CAP];
    let n = line.len().min(HELPER_CAP);
    bytes[..n].copy_from_slice(&line[..n]);
    b.extend_from_slice(&bytes);
    b
}

/// One whole spend line of hallpass's.
const SPEND: &[u8] = b"{\"seq\":1,\"counter\":\"calls\",\"n\":1}\n";

/// Pushes the broker's end line for `appended` ledger lines, a whole
/// write of the helper `pidfs` of `slot` the kernel counted (bn-3bdr).
fn push_end(src: &mut Fake, slot: u64, pidfs: u64, appended: u64) -> u64 {
    let line = crate::pass::broker_end_line(appended);
    let n = i64::try_from(line.len()).unwrap_or(0);
    let seq = src.issue(slot);
    src.ring.push_back(helper_record(
        slot,
        seq,
        pidfs,
        line.as_bytes(),
        n,
        u64::try_from(n).unwrap_or(0),
    ));
    seq
}

fn unreadable(s: &Scan) -> usize {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::HelperUnreadable)
        .count()
}

/// A helper's record is only ever `HELPER_RECORD_LEN` bytes, and only a
/// helper's record is.
#[test]
fn a_helper_record_has_its_own_length() {
    let whole = helper_record(1, 1, 7, b"x\n", 2, 2);
    assert_eq!(whole.len(), HELPER_RECORD_LEN);
    let r = SensorRecord::decode(&whole).expect("a helper's record decodes");
    assert_eq!((r.kind, r.pidfs, r.a2), (K_HELPER_WRITE, 7, 2));
    assert_eq!(
        SensorRecord::decode(&whole[..RECORD_LEN]),
        Err(DecodeError::Partial(RECORD_LEN))
    );
    let mut other = record(EPOCH, 1, 1).encode().to_vec();
    other.extend_from_slice(&[0; HELPER_CAP]);
    assert_eq!(
        SensorRecord::decode(&other),
        Err(DecodeError::Partial(HELPER_RECORD_LEN))
    );
}

/// The sensor writes a helper's record only for the run's registered
/// helper's threads, naming its leader: one of a run with no helper
/// registered, or naming another leader, is a forgery and rejected, in
/// that run's journal; the registered helper's is admitted.
#[test]
fn a_helper_write_is_admitted_only_from_the_registered_helper() {
    let dir = tmpdir("helper-reg");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    register(&mut c, &mut src, 2, 22, 0);
    let t = Instant::now();
    let line = b"{\"hallpass_ledger\":1,\"pass_id\":\"p\"}\n";
    let len = i64::try_from(line.len()).unwrap_or(0);
    let cap = u64::try_from(line.len()).unwrap_or(0);
    // No helper registered yet.
    let early = src.issue(1);
    src.ring
        .push_back(helper_record(1, early, 77, line, len, cap));
    c.poll(&mut src, t);
    c.helper(1, 77).expect("the run is open");
    assert!(c.helper(9, 77).is_err(), "no run on slot 9");
    let good = src.issue(1);
    src.ring
        .push_back(helper_record(1, good, 77, line, len, cap));
    let forged = src.issue(1);
    src.ring
        .push_back(helper_record(1, forged, 78, line, len, cap));
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let j1 = read(&c, 11);
    assert_eq!(events(&j1), [good]);
    assert_eq!(
        rejects(&j1),
        [(Reject::NotHelper, early), (Reject::NotHelper, forged)]
    );
    assert_eq!(unreadable(&j1), 0);
    assert!(!close_of(&j1).complete);
    assert_clean(&c, 22, &[]);
}

/// The record bytes of each `Reject` of `s`, with its reason.
fn reject_bytes(s: &Scan) -> Vec<(Reject, Vec<u8>)> {
    s.records
        .iter()
        .filter(|r| r.kind == Kind::Reject)
        .map(|r| {
            let (why, b) = decode_reject(&r.payload).expect("a reject decodes");
            (why, b.to_vec())
        })
        .collect()
}

/// bn-x4ly: a helper's record keeps its captured bytes, a broker's ledger
/// line, only in its own run's journal. Rejected into a journal it is not
/// known to be of (another load's, every open run; no known run's, every
/// open run; at or below the open run's start; not the run's helper), it
/// keeps its struct ev alone, which reads back as the record with no
/// capture. Rejected as a replay of the run's own helper's record, it
/// keeps them. The journal of the run that is not the record's holds none
/// of the line's bytes.
#[test]
fn a_rejected_helper_record_keeps_its_capture_only_in_its_own_run() {
    let dir = tmpdir("helper-foreign");
    let mut src = Fake::default();
    let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
    register(&mut c, &mut src, 2, 22, 100);
    c.helper(1, 77).expect("run 11 is open");
    c.helper(2, 88).expect("run 22 is open");
    let t = Instant::now();
    let line = b"{\"seq\":2,\"event\":\"debit\",\"pass_id\":\"secret-pass-of-11\",\"receipt\":{\"targets\":[{\"target\":\"10.9.9.9:443/tcp\"}]},\"note\":\"theirs\"}\n";
    let len = i64::try_from(line.len()).unwrap_or(0);
    let cap = u64::try_from(line.len()).unwrap_or(0);
    // Run 11's broker's spend, admitted to run 11.
    let good = src.issue(1);
    let own = helper_record(1, good, 77, line, len, cap);
    src.ring.push_back(own.clone());
    c.poll(&mut src, t);
    // The same record again: a replay of run 11's own (kept whole).
    src.ring.push_back(own.clone());
    // It, of another load: every open run.
    let mut rec = SensorRecord::decode(&own).expect("decodes");
    rec.epoch ^= 1;
    let mut other_load = rec.encode().to_vec();
    other_load.extend_from_slice(&own[RECORD_LEN..]);
    src.ring.push_back(other_load.clone());
    // It, of slot 9, which no run of this collector holds: every open run.
    let mut rec = SensorRecord::decode(&own).expect("decodes");
    rec.run = 9;
    let mut unknown = rec.encode().to_vec();
    unknown.extend_from_slice(&own[RECORD_LEN..]);
    src.ring.push_back(unknown.clone());
    // On slot 2 at a number not above run 22's start: an earlier run's.
    src.ring.push_back(helper_record(2, 50, 88, line, len, cap));
    // On slot 2 by a leader that is not run 22's helper.
    let nh = src.issue(2);
    src.ring.push_back(helper_record(2, nh, 99, line, len, cap));
    c.poll(&mut src, t);
    closed(&mut c, &mut src, 1, t);
    closed(&mut c, &mut src, 2, t);
    let (j11, j22) = (read(&c, 11), read(&c, 22));
    assert_eq!(events(&j11), [good]);
    let r11 = reject_bytes(&j11);
    let r22 = reject_bytes(&j22);
    let reasons = |v: &[(Reject, Vec<u8>)]| v.iter().map(|(w, _)| *w).collect::<Vec<_>>();
    assert!(
        matches!(
            reasons(&r11)[..],
            [
                Reject::Duplicate | Reject::Settled,
                Reject::Epoch,
                Reject::UnknownRun
            ]
        ),
        "{:?}",
        reasons(&r11)
    );
    assert_eq!(
        reasons(&r22),
        [
            Reject::Epoch,
            Reject::UnknownRun,
            Reject::BeforeStart,
            Reject::NotHelper
        ]
    );
    // Run 22's journal holds no byte run of the line; run 11's does.
    let holds = |id: u64| {
        let raw = std::fs::read(c.journals().path(RunId(id))).expect("the journal");
        let needle = b"secret-pass-of-11";
        raw.windows(needle.len()).any(|w| w == needle)
    };
    assert!(!holds(22), "run 11's ledger line in run 22's journal");
    assert!(holds(11), "the line is run 11's evidence");
    // Run 11's own helper's replay keeps its capture.
    assert_eq!(r11[0].1, own, "the replay of run 11's own record");
    let (whole, cut) = decode_rejected(&r11[0].1).expect("a whole helper record reads back");
    assert_eq!((whole.kind, cut), (K_HELPER_WRITE, false), "kept whole");
    // Every other: the struct ev alone, which reads back as the record,
    // said to be cut (review NIT 1 of bn-x4ly).
    for (why, b) in r11[1..].iter().chain(&r22) {
        assert_eq!(b.len(), RECORD_LEN, "{why:?}");
        let (back, cut) = decode_rejected(b).expect("a cut helper record reads back");
        assert_eq!(
            (back.kind, back.a2, cut),
            (K_HELPER_WRITE, cap, true),
            "{why:?}"
        );
    }
    assert_eq!(r22[0].1, other_load[..RECORD_LEN]);
    assert_eq!(r22[1].1, unknown[..RECORD_LEN]);
    // Each reason's rule, at the payload.
    for (why, keeps) in [
        (Reject::Epoch, false),
        (Reject::UnknownRun, false),
        (Reject::CounterRead, false),
        (Reject::BeforeStart, false),
        (Reject::BeyondCounter, true),
        (Reject::Duplicate, true),
        (Reject::Settled, true),
        (Reject::NotHelper, false),
    ] {
        assert_eq!(why.keeps_capture(), keeps, "{why:?}");
        let b = helper_record(1, 1, 7, b"x\n", 2, 2);
        let p = encode_reject(why, &b);
        let want = if keeps { HELPER_RECORD_LEN } else { RECORD_LEN };
        assert_eq!(p.len(), 8 + want, "{why:?}");
        assert_eq!(decode_reject(&p), Some((why, &b[..want])), "{why:?}");
    }
}

/// A helper's write the record does not hold whole is `HELPER-UNREADABLE`
/// in every open run, which then closes incomplete: more bytes written
/// than captured, a capture that faulted, two lines, no final newline. A
/// failed write and a whole line are not.
/// What, the line, the write's result, the bytes captured, the record's
/// flags, and whether it is whole.
type WholeCase = (&'static str, Vec<u8>, i64, u64, u32, bool);

#[test]
fn a_helper_write_not_held_whole_is_unreadable_in_every_open_run() {
    let len = |l: &[u8]| i64::try_from(l.len()).unwrap_or(0);
    let long = vec![b'a'; HELPER_CAP + 1];
    let long_len = len(&long);
    let spend_len = len(SPEND);
    let spend_cap = u64::try_from(SPEND.len()).unwrap_or(0);
    let cases: Vec<WholeCase> = vec![
        // A spend line (bn-3bdr: only one answers the end line's count).
        ("whole", SPEND.to_vec(), spend_len, spend_cap, 0, true),
        ("failed", Vec::new(), -28, 0, 0, true),
        ("nothing", Vec::new(), 0, 0, 0, true),
        (
            "longer than the capture",
            long,
            long_len,
            u64::try_from(HELPER_CAP).unwrap_or(0),
            0,
            false,
        ),
        ("short capture", b"one line\n".to_vec(), 9, 4, 0, false),
        ("fault", b"one line\n".to_vec(), 9, 9, R_CAP_FAULT, false),
        ("two lines", b"a\nb\n".to_vec(), 4, 4, 0, false),
        ("no newline", b"abc".to_vec(), 3, 3, 0, false),
    ];
    for (what, line, ret, cap, flags, whole) in cases {
        let dir = tmpdir("helper-whole");
        let mut src = Fake::default();
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        register(&mut c, &mut src, 2, 22, 0);
        c.helper(1, 77).expect("the run is open");
        let t = Instant::now();
        let seq = src.issue(1);
        let mut b = helper_record(1, seq, 77, &line, ret, cap);
        let mut r = SensorRecord::decode(&b).expect("decodes");
        r.flags |= flags;
        b[..RECORD_LEN].copy_from_slice(&r.encode());
        assert_eq!(helper_whole(&r, &b), whole, "{what}");
        src.ring.push_back(b);
        let end = push_end(&mut src, 1, 77, u64::from(ret > 0));
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        closed(&mut c, &mut src, 2, t);
        let (j1, j2) = (read(&c, 11), read(&c, 22));
        assert_eq!(events(&j1), [seq, end], "{what}: admitted all the same");
        let want = usize::from(!whole);
        assert_eq!((unreadable(&j1), unreadable(&j2)), (want, want), "{what}");
        assert_eq!(close_of(&j1).complete, whole, "{what}");
        assert_eq!(close_of(&j2).complete, whole, "{what}");
        assert_eq!(isolates(&j2), want, "{what}");
        assert_eq!(
            c.stats().helper_unreadable,
            u64::try_from(want).unwrap_or(0)
        );
    }
}

/// bn-3bdr: a run with a registered helper closes complete only when the
/// sensor matched a write of the helper to its ledger's directory (the
/// broker's probe at least): a `matched` of 0, an entry of another claim,
/// or an entry that cannot be read is a `HELPER_UNMATCHED` gap and the run
/// is incomplete. A run with no helper registered is not asked.
#[test]
fn a_helper_the_sensor_never_matched_is_a_gap_at_closure() {
    for (what, helper, entry, complete) in [
        ("matched", true, HelperRead::Matched(1), true),
        ("never matched", true, HelperRead::Matched(0), false),
        ("another claim's", true, HelperRead::Other, false),
        ("unreadable", true, HelperRead::Fails, false),
        ("no helper", false, HelperRead::Matched(0), true),
    ] {
        let dir = tmpdir("helper-unmatched");
        let mut src = Fake::default();
        src.helper_entries.insert(1, entry);
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        let t = Instant::now();
        if helper {
            c.helper(1, 77).expect("the run is open");
            push_end(&mut src, 1, 77, 0);
            c.poll(&mut src, t);
        }
        closed(&mut c, &mut src, 1, t);
        let j = read(&c, 11);
        let unmatched: Vec<(u32, u64)> = gaps(&j)
            .into_iter()
            .filter(|(r, _)| *r == gap::HELPER_UNMATCHED.0)
            .collect();
        assert_eq!(close_of(&j).complete, complete, "{what}");
        if complete {
            assert!(unmatched.is_empty(), "{what}");
        } else {
            assert_eq!(unmatched, [(gap::HELPER_UNMATCHED.0, 1)], "{what}");
        }
    }
}

/// Review F1 of bn-3bdr: the broker's end line gives the ledger lines it
/// appended, and each must be a record of the run's helper that wrote
/// bytes; the end line itself is not one. Fewer records than appends is a
/// `HELPER_APPENDS_UNSEEN` gap of the difference (a ledger whose writes
/// the sensor did not see while it saw the end line). No end line, with
/// the helper matched and not revoked, is a `HELPER_COUNT_MISSING` gap; a
/// revoked helper's end line was refused, and is not asked. The end line
/// is judged no spend by the evaluator.
/// What, the lines recorded, the end line's appends (none: no end line),
/// the entry, and the gap wanted.
type AppendsCase = (
    &'static str,
    u64,
    Option<u64>,
    HelperRead,
    Option<(u32, u64)>,
);

#[test]
fn the_brokers_appends_must_each_be_a_record_at_closure() {
    let line = b"{\"seq\":1,\"counter\":\"calls\",\"n\":1}\n";
    let n = i64::try_from(line.len()).unwrap_or(0);
    // What, the lines recorded, the end line's appends (none: no end
    // line), the entry, and the gap wanted.
    let cases: [AppendsCase; 7] = [
        ("as many", 2, Some(2), HelperRead::Matched(3), None),
        // More spend lines than the broker counted (bn-3hvh): the count
        // cannot be trusted to cover them.
        (
            "more records",
            3,
            Some(2),
            HelperRead::Matched(4),
            Some((gap::HELPER_LINES_UNCOUNTED.0, 1)),
        ),
        ("no spend", 0, Some(0), HelperRead::Matched(1), None),
        (
            "one unseen",
            1,
            Some(2),
            HelperRead::Matched(2),
            Some((gap::HELPER_APPENDS_UNSEEN.0, 1)),
        ),
        (
            "none seen",
            0,
            Some(3),
            HelperRead::Matched(1),
            Some((gap::HELPER_APPENDS_UNSEEN.0, 3)),
        ),
        (
            "no end line",
            1,
            None,
            HelperRead::Matched(1),
            Some((gap::HELPER_COUNT_MISSING.0, 1)),
        ),
        (
            "no end line, revoked",
            1,
            None,
            HelperRead::Revoked(2),
            None,
        ),
    ];
    for (what, lines, end, entry, want) in cases {
        let dir = tmpdir("helper-appends");
        let mut src = Fake::default();
        src.helper_entries.insert(1, entry);
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        c.helper(1, 77).expect("the run is open");
        let t = Instant::now();
        for _ in 0..lines {
            let seq = src.issue(1);
            src.ring.push_back(helper_record(
                1,
                seq,
                77,
                line,
                n,
                u64::try_from(n).unwrap_or(0),
            ));
        }
        if let Some(a) = end {
            push_end(&mut src, 1, 77, a);
        }
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        let j = read(&c, 11);
        let helper_gaps: Vec<(u32, u64)> = gaps(&j)
            .into_iter()
            .filter(|(r, _)| {
                [
                    gap::HELPER_UNMATCHED.0,
                    gap::HELPER_APPENDS_UNSEEN.0,
                    gap::HELPER_COUNT_MISSING.0,
                    gap::HELPER_LINES_UNCOUNTED.0,
                ]
                .contains(r)
            })
            .collect();
        assert_eq!(helper_gaps, want.into_iter().collect::<Vec<_>>(), "{what}");
        assert_eq!(close_of(&j).complete, want.is_none(), "{what}");
    }
}

/// bn-3bdr (review of 7c5b27c9): only a whole spend line is a record the
/// broker's appends are compared with. hallpass's header, written beside
/// a first spend's line and not counted by the broker, and a line that does
/// not read, stand for no unseen spend: a header and one spend line, under
/// an end line of two appends, is `HELPER_APPENDS_UNSEEN` of 1.
/// What, the lines written, and the gap wanted.
type LinesCase<'a> = (&'static str, Vec<&'a Vec<u8>>, Option<(u32, u64)>);

#[test]
fn only_a_spend_line_answers_the_brokers_appends() {
    let header = b"{\"hallpass_ledger\":1,\"pass_id\":\"p\"}\n".to_vec();
    let spend = b"{\"seq\":1,\"counter\":\"calls\",\"n\":1}\n".to_vec();
    let odd = b"not a ledger line\n".to_vec();
    assert_eq!(
        crate::observer::judge::Ledger::parse(&header),
        Some(crate::observer::judge::Ledger::Header)
    );
    // What, the lines written, and the gap wanted (an end line of 2).
    let cases: [LinesCase; 4] = [
        ("two spends", vec![&header, &spend, &spend], None),
        (
            "a header and one spend",
            vec![&header, &spend],
            Some((gap::HELPER_APPENDS_UNSEEN.0, 1)),
        ),
        (
            "a line that does not read and one spend",
            vec![&spend, &odd],
            Some((gap::HELPER_APPENDS_UNSEEN.0, 1)),
        ),
        (
            "headers only",
            vec![&header, &header],
            Some((gap::HELPER_APPENDS_UNSEEN.0, 2)),
        ),
    ];
    for (what, lines, want) in cases {
        let dir = tmpdir("helper-spend-lines");
        let mut src = Fake::default();
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        c.helper(1, 77).expect("the run is open");
        let t = Instant::now();
        for l in lines {
            let n = i64::try_from(l.len()).unwrap_or(0);
            let seq = src.issue(1);
            src.ring.push_back(helper_record(
                1,
                seq,
                77,
                l,
                n,
                u64::try_from(n).unwrap_or(0),
            ));
        }
        push_end(&mut src, 1, 77, 2);
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        let j = read(&c, 11);
        let unseen: Vec<(u32, u64)> = gaps(&j)
            .into_iter()
            .filter(|(r, _)| *r == gap::HELPER_APPENDS_UNSEEN.0)
            .collect();
        assert_eq!(unseen, want.into_iter().collect::<Vec<_>>(), "{what}");
    }
}

/// A write of the broker's, for [`an_end_line_is_a_count_and_nothing_else_is`].
#[derive(Clone, Copy)]
enum EndWrite {
    /// One whole spend line.
    Spend,
    /// A spend's write that failed for want of room (`ENOSPC`), the
    /// permission check passed: no bytes written, its line captured.
    SpendFailed,
    /// A write of zero bytes asked for none, which an earlier broker made
    /// for an end line of no appends it could not write.
    Empty,
    /// The end line, for this many appends, written.
    End(u64),
    /// The end line, for this many appends, failed for want of room, its
    /// bytes captured whole.
    EndFailed(u64),
    /// The same, its capture short of what it asked to write.
    EndFailedShort(u64),
    /// The same, its record saying one byte fewer than asked was captured
    /// (`a2` = `a1` - 1) while the whole line, newline and all, is in its
    /// bytes: only the `a2 == a1` check tells it (bn-1037).
    EndFailedOneFewer(u64),
    /// The same, its capture faulted.
    EndFailedFault(u64),
    /// The same, refused by the permission check (no `R_PERMITTED`).
    EndRefused(u64),
}

/// What, the helper's writes in ring order, and the helper gap wanted.
type EndCase = (&'static str, Vec<EndWrite>, Option<(u32, u64)>);

/// Pushes a failed write of the broker's end line for `appended`, its
/// capture `cap` bytes of the line, with `flags` beside `O_HELPER`.
fn push_failed_end(src: &mut Fake, appended: u64, cap: usize, flags: u32) {
    let line = crate::pass::broker_end_line(appended);
    let seq = src.issue(1);
    let mut bytes = helper_record(
        1,
        seq,
        77,
        &line.as_bytes()[..cap],
        -i64::from(libc::ENOSPC),
        u64::try_from(cap).unwrap_or(0),
    );
    let mut rec = SensorRecord::decode(&bytes).expect("decodes");
    rec.flags |= flags;
    rec.a1 = u64::try_from(line.len()).unwrap_or(0);
    bytes[..RECORD_LEN].copy_from_slice(&rec.encode());
    src.ring.push_back(bytes);
}

/// Pushes `w`, a write of the helper `77` of slot 1, for
/// [`an_end_line_is_a_count_and_nothing_else_is`].
fn push_end_write(src: &mut Fake, w: EndWrite) {
    use EndWrite::{
        Empty, End, EndFailed, EndFailedFault, EndFailedOneFewer, EndFailedShort, EndRefused,
        Spend, SpendFailed,
    };
    let whole = crate::pass::broker_end_line(0).len();
    match w {
        Spend => {
            let n = i64::try_from(SPEND.len()).unwrap_or(0);
            let seq = src.issue(1);
            src.ring.push_back(helper_record(
                1,
                seq,
                77,
                SPEND,
                n,
                u64::try_from(n).unwrap_or(0),
            ));
        }
        SpendFailed => {
            // Its bytes captured whole, as the sensor captures a failed
            // write's (bn-3hvh): a failed spend line is no spend line.
            let cap = u64::try_from(SPEND.len()).unwrap_or(0);
            let seq = src.issue(1);
            let mut bytes = helper_record(1, seq, 77, SPEND, -i64::from(libc::ENOSPC), cap);
            let mut rec = SensorRecord::decode(&bytes).expect("decodes");
            rec.flags |= R_PERMITTED;
            rec.a1 = cap;
            bytes[..RECORD_LEN].copy_from_slice(&rec.encode());
            src.ring.push_back(bytes);
        }
        Empty => {
            let seq = src.issue(1);
            let mut bytes = helper_record(1, seq, 77, b"", 0, 0);
            let mut rec = SensorRecord::decode(&bytes).expect("decodes");
            rec.flags |= R_PERMITTED;
            bytes[..RECORD_LEN].copy_from_slice(&rec.encode());
            src.ring.push_back(bytes);
        }
        End(n) => {
            push_end(src, 1, 77, n);
        }
        EndFailed(n) => {
            let len = crate::pass::broker_end_line(n).len();
            push_failed_end(src, n, len, R_PERMITTED);
        }
        EndFailedShort(n) => push_failed_end(src, n, whole - 1, R_PERMITTED),
        EndFailedOneFewer(n) => {
            let line = crate::pass::broker_end_line(n);
            let len = u64::try_from(line.len()).unwrap_or(0);
            let seq = src.issue(1);
            let mut bytes = helper_record(
                1,
                seq,
                77,
                line.as_bytes(),
                -i64::from(libc::ENOSPC),
                len - 1,
            );
            let mut rec = SensorRecord::decode(&bytes).expect("decodes");
            rec.flags |= R_PERMITTED;
            rec.a1 = len;
            bytes[..RECORD_LEN].copy_from_slice(&rec.encode());
            src.ring.push_back(bytes);
        }
        EndFailedFault(n) => {
            push_failed_end(src, n, whole, R_PERMITTED | R_CAP_FAULT);
        }
        EndRefused(n) => push_failed_end(src, n, whole, 0),
    }
}

/// The cases of [`an_end_line_is_a_count_and_nothing_else_is`].
fn end_cases() -> Vec<EndCase> {
    use EndWrite::{
        Empty, End, EndFailed, EndFailedFault, EndFailedOneFewer, EndFailedShort, EndRefused,
        Spend, SpendFailed,
    };
    let missing = Some((gap::HELPER_COUNT_MISSING.0, 1));
    vec![
        (
            "a failed spend and a failed end line of 0",
            vec![SpendFailed, EndFailed(0)],
            None,
        ),
        ("a failed end line of 0 alone", vec![EndFailed(0)], None),
        (
            "a spend and a failed end line of 1",
            vec![Spend, EndFailed(1)],
            None,
        ),
        (
            "a spend and a failed end line of 2",
            vec![Spend, EndFailed(2)],
            Some((gap::HELPER_APPENDS_UNSEEN.0, 1)),
        ),
        (
            "a failed end line captured short",
            vec![EndFailedShort(0)],
            missing,
        ),
        (
            "a failed end line whole in its record, which says one byte fewer",
            vec![EndFailedOneFewer(0)],
            missing,
        ),
        (
            "a failed end line whose capture faulted",
            vec![EndFailedFault(0)],
            missing,
        ),
        ("a refused end line", vec![EndRefused(0)], missing),
        // The reviewer's plant: appends all unseen, zero bytes for the line.
        ("a zero-byte write alone", vec![Empty], missing),
        (
            "a failed spend and a zero-byte write",
            vec![SpendFailed, Empty],
            missing,
        ),
        (
            "a spend, then a zero-byte write",
            vec![Spend, Empty],
            missing,
        ),
        (
            "a zero-byte write, then a spend",
            vec![Empty, Spend],
            missing,
        ),
        (
            "a spend, its end line and a zero-byte write",
            vec![Spend, End(1), Empty],
            None,
        ),
        (
            "a spend, a zero-byte write and an end line of 0",
            vec![Spend, Empty, End(0)],
            Some((gap::HELPER_LINES_UNCOUNTED.0, 1)),
        ),
        (
            "two spends, an end line of 1",
            vec![Spend, Spend, End(1)],
            Some((gap::HELPER_LINES_UNCOUNTED.0, 1)),
        ),
        (
            "three spends, a failed end line of 1",
            vec![Spend, EndFailed(1), Spend, Spend],
            Some((gap::HELPER_LINES_UNCOUNTED.0, 2)),
        ),
    ]
}

/// bn-3hvh (N5 of bn-3bdr's independent review of fix round 1, and the
/// BLOCK of cr-2zqx73): only the broker's end line is its count, written
/// or failed. A failed write of it (`ENOSPC` on a full filesystem), which
/// the sensor captures whole, gives its appends as a written one does, so
/// a run with no spend whose line found no room is complete. A write of
/// zero bytes carries no count and is none, whatever else the run holds:
/// with all appends unseen and a zero-byte write in place of the line
/// (the reviewer's plant), the run has no count, `HELPER_COUNT_MISSING`,
/// never clean. So is a failed end line not captured whole, or refused.
/// And more spend lines than the end line gives is
/// `HELPER_LINES_UNCOUNTED` of the difference.
#[test]
fn an_end_line_is_a_count_and_nothing_else_is() {
    for (what, writes, want) in end_cases() {
        let dir = tmpdir("helper-end");
        let mut src = Fake::default();
        src.helper_entries.insert(1, HelperRead::Matched(3));
        let mut c = with_run(&dir, Config::default(), &mut src, 1, 11);
        c.helper(1, 77).expect("the run is open");
        let t = Instant::now();
        for w in writes {
            push_end_write(&mut src, w);
        }
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        let j = read(&c, 11);
        let helper_gaps: Vec<(u32, u64)> = gaps(&j)
            .into_iter()
            .filter(|(r, _)| {
                [
                    gap::HELPER_UNMATCHED.0,
                    gap::HELPER_APPENDS_UNSEEN.0,
                    gap::HELPER_COUNT_MISSING.0,
                    gap::HELPER_LINES_UNCOUNTED.0,
                ]
                .contains(r)
            })
            .collect();
        assert_eq!(helper_gaps, want.into_iter().collect::<Vec<_>>(), "{what}");
        assert_eq!(close_of(&j).complete, want.is_none(), "{what}");
        assert_eq!(unreadable(&j), 0, "{what}");
    }
}

/// bn-1037 (N4 of bn-3hvh's independent review): `failed_end_line` is
/// public, so it asks for `R_PERMITTED` itself: a refused write of a
/// whole end line is no count, whoever calls it.
#[test]
fn a_failed_end_line_the_kernel_refused_is_no_count() {
    for (flags, want) in [(R_PERMITTED, Some(3)), (0, None)] {
        let mut src = Fake::default();
        push_failed_end(&mut src, 3, crate::pass::broker_end_line(3).len(), flags);
        let bytes = src.ring.pop_back().expect("a record");
        let rec = SensorRecord::decode(&bytes).expect("decodes");
        assert_eq!(failed_end_line(&rec, &bytes), want, "flags {flags:#x}");
    }
}

/// Each write of the run's helper that the kernel let through in its
/// ledger's directory (the slot's `helper_writes`, a total across its
/// runs) is one of its records: at closure, more writes than records is a
/// `HELPER_UNSEEN` gap of the difference, and the run is incomplete
/// (review th-3jwom3 of bn-285i). As many, or a rise from a count the
/// slot had before the run, is no gap.
#[test]
fn a_helper_write_no_record_holds_is_a_gap_at_closure() {
    for (writes, records, want) in [(2_u64, 2_u64, 0_u64), (3, 2, 1), (5, 2, 3)] {
        let dir = tmpdir("helper-unseen");
        let mut src = Fake::default();
        let mut c = Collector::new(EPOCH, journals(&dir), Config::default(), &src.misses)
            .expect("collector");
        // The slot counted 7 writes for an earlier run.
        let mut enrolled = counters(0, 1);
        enrolled.helper_writes = 7;
        src.counters.insert(1, enrolled);
        c.register(
            1,
            RunId(11),
            Role::Run,
            holder(1),
            &enrolled,
            &mut src,
            Instant::now(),
        )
        .expect("register");
        c.helper(1, 77).expect("the run is open");
        let t = Instant::now();
        // A spend line (bn-3bdr: only one answers the end line's count).
        let line = SPEND;
        let n = i64::try_from(line.len()).unwrap_or(0);
        for _ in 0..records {
            let seq = src.issue(1);
            src.ring.push_back(helper_record(
                1,
                seq,
                77,
                line,
                n,
                u64::try_from(n).unwrap_or(0),
            ));
        }
        // A write that failed before the permission check (EBADF): a
        // record with no count, which answers none (review th-2ei8w4).
        let seq = src.issue(1);
        src.ring.push_back(helper_record(1, seq, 77, line, -9, 0));
        // The broker's end line, a write the kernel counted too (bn-3bdr).
        push_end(&mut src, 1, 77, records);
        src.counters.entry(1).or_default().helper_writes = 7 + writes + 1;
        c.poll(&mut src, t);
        closed(&mut c, &mut src, 1, t);
        let j = read(&c, 11);
        let unseen: Vec<(u32, u64)> = gaps(&j)
            .into_iter()
            .filter(|(r, _)| *r == gap::HELPER_UNSEEN.0)
            .collect();
        if want == 0 {
            assert!(unseen.is_empty(), "{writes} writes, {records} records");
            assert!(close_of(&j).complete);
        } else {
            assert_eq!(unseen, [(gap::HELPER_UNSEEN.0, want)], "{writes} writes");
            assert!(!close_of(&j).complete);
        }
    }
}
