use super::*;

thread_local! {
    /// The directories `sync_opened_dir` synced on this thread (one test
    /// each).
    pub(super) static DIR_SYNCS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

thread_local! {
    /// A step of `write_whole` that fails on this thread with an errno, by
    /// name: `create` (before the temporary file is made), `write` (once it
    /// is), `rename` (in its place) and `syncdir` (past the rename); for
    /// the file named so only, if a name is given.
    pub(crate) static WHOLE_FAULT: std::cell::Cell<Option<(&'static str, Option<&'static str>, i32)>> =
        const { std::cell::Cell::new(None) };
}

thread_local! {
    /// The errno [`Journals::create`]'s open fails with on this thread
    /// (bn-389u).
    pub(crate) static CREATE_FAULT: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

thread_local! {
    /// The bytes of the status log `unwritten_tries` read on this thread.
    pub(crate) static STATUS_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

thread_local! {
    /// The journals `closed_on_disk` read on this thread (one test each).
    pub(super) static JOURNAL_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

thread_local! {
    /// The journals `read_run` read whole on this thread (one test each).
    pub(crate) static WHOLE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    /// The bytes of journals `read_run`, `closed_mark_at` and
    /// `first_record` read on this thread.
    pub(crate) static JOURNAL_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

thread_local! {
    /// Each `write_whole` begun on this thread: the file's name, and the
    /// journal syncs (`Journals::syncs`) and the backfill's journal syncs
    /// (`BACKFILL_SYNCS`) counted when it began (review F4 of bn-2wci's
    /// Mythos review).
    pub(crate) static WHOLE_BEGUN: std::cell::RefCell<Vec<(String, u64, u64)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// The journal syncs `Journals::mark` made on this thread.
    pub(crate) static BACKFILL_SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

const RUN: RunId = RunId(0x2a);

/// A payload of `n` bytes that differs per record.
fn payload(i: u64, n: usize) -> Vec<u8> {
    (0..n as u64)
        .map(|k| (i * 31 + k).to_le_bytes()[0])
        .collect()
}

/// `n` event records of run `RUN`, with payload lengths 0 to 36.
fn journal_bytes(n: u64) -> (Vec<u8>, Vec<Record>) {
    let mut out = Vec::new();
    let mut want = Vec::new();
    for i in 0..n {
        let p = payload(
            i,
            [0, 7, 14, 21, 28, 35, 1, 8, 15, 22, 29, 36, 2][usize::try_from(i % 13).unwrap_or(0)],
        );
        encode(&mut out, i, RUN, Kind::Event, &p);
        want.push(Record {
            jseq: i,
            run: RUN,
            kind: Kind::Event,
            payload: p,
        });
    }
    (out, want)
}

/// The offset of record `i` in `bytes`.
fn offset_of(bytes: &[u8], i: usize) -> usize {
    let s = scan(bytes, RUN);
    s.records[..i]
        .iter()
        .map(|r| record_len(r.payload.len()))
        .sum()
}

#[test]
fn crc32_is_the_zlib_crc() {
    assert_eq!(crc32(0, b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xCBF4_3926);
}

#[test]
fn records_read_back_whole_with_crc_and_sequence_checked() {
    let (bytes, want) = journal_bytes(50);
    let s = scan(&bytes, RUN);
    assert_eq!(s.defect, None);
    assert_eq!(s.records, want);
    assert_eq!(s.valid_len, bytes.len() as u64);
    assert_eq!(s.tail_len, 0);
    for (i, r) in s.records.iter().enumerate() {
        assert_eq!(r.jseq, i as u64);
    }
}

#[test]
fn a_flipped_bit_anywhere_in_a_record_stops_the_scan_there() {
    let (bytes, _) = journal_bytes(12);
    let at = offset_of(&bytes, 7);
    let end = offset_of(&bytes, 8);
    // Every bit of record 7 except the magic, version, kind, reserved and
    // length fields, whose damage has its own defect: CRC, sequence, run id,
    // payload and padding.
    for byte in (at + 12)..end {
        for bit in 0..8 {
            let mut b = bytes.clone();
            b[byte] ^= 1 << bit;
            let s = scan(&b, RUN);
            assert_eq!(s.records.len(), 7, "byte {} bit {bit}", byte - at);
            assert_eq!(s.defect, Some(Defect::Crc), "byte {} bit {bit}", byte - at);
            assert_eq!(s.valid_len, at as u64);
            assert_eq!(s.tail_len, (bytes.len() - at) as u64);
        }
    }
}

#[test]
fn a_record_out_of_turn_or_of_another_run_stops_the_scan() {
    let (mut bytes, _) = journal_bytes(3);
    // A whole, right record of sequence 5 after 0..2.
    let mut skipped = bytes.clone();
    encode(&mut skipped, 5, RUN, Kind::Event, b"x");
    let s = scan(&skipped, RUN);
    assert_eq!(s.records.len(), 3);
    assert_eq!(s.defect, Some(Defect::Sequence { want: 3, got: 5 }));

    // A replayed record 1 after 0..2.
    let mut replayed = bytes.clone();
    encode(&mut replayed, 1, RUN, Kind::Event, b"x");
    assert_eq!(
        scan(&replayed, RUN).defect,
        Some(Defect::Sequence { want: 3, got: 1 })
    );

    // The next record of another run.
    encode(&mut bytes, 3, RunId(7), Kind::Event, b"x");
    let s = scan(&bytes, RUN);
    assert_eq!(s.records.len(), 3);
    assert_eq!(s.defect, Some(Defect::ForeignRun(RunId(7))));
}

#[test]
fn a_bad_header_field_or_a_short_record_stops_the_scan() {
    let (bytes, _) = journal_bytes(2);
    let at = offset_of(&bytes, 1);
    let cases: [(usize, u8, Defect); 5] = [
        (at, b'X', Defect::Magic),
        (at + 4, 2, Defect::Version(2)),
        (at + 5, 99, Defect::Kind(99)),
        (at + 6, 1, Defect::Reserved),
        (
            at + 10,
            1,
            Defect::Length(0x1_0000 + u32::from(bytes[at + 8])),
        ),
    ];
    for (byte, value, want) in cases {
        let mut b = bytes.clone();
        b[byte] = value;
        let s = scan(&b, RUN);
        assert_eq!(s.records.len(), 1, "{want:?}");
        assert_eq!(s.defect, Some(want));
    }
    for cut in [1, HEADER_LEN - 1, HEADER_LEN + 1] {
        let b = &bytes[..at + cut];
        let s = scan(b, RUN);
        assert_eq!(s.records.len(), 1, "cut {cut}");
        assert_eq!(s.defect, Some(Defect::Short), "cut {cut}");
        assert_eq!(s.tail_len, cut as u64);
    }
}

// ---- the writer ----

/// A test's directories, both on disk filesystems known to be durable and
/// on two devices: `path` in /var/tmp, for journals, and `logs` in
/// [`LOGS_BASE`] under the build's target directory (on /home here), for
/// status logs. Both are removed on drop, a panic included.
pub(in crate::observer) struct TestDir {
    path: PathBuf,
    logs: PathBuf,
}

/// Where status logs go: the target directory, which holds no symbolic link
/// and is the user's, under directories no one else can write.
const LOGS_BASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/journal-tests");

impl std::ops::Deref for TestDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.logs);
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A directory in /dev/shm (a tmpfs, another one than the temporary
/// directory's) named as `dir`'s, removed on drop.
struct ShmDir(PathBuf);

impl ShmDir {
    fn new(dir: &TestDir) -> Self {
        let shm = Path::new("/dev/shm").join(dir.file_name().unwrap_or_else(|| panic!("no name")));
        let _ = std::fs::remove_dir_all(&shm);
        std::fs::create_dir_all(&shm).unwrap_or_else(|e| panic!("{e}"));
        Self(shm)
    }
}

impl Drop for ShmDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path_fs_type(p: &Path) -> i64 {
    let st = nix::sys::statfs::statfs(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    #[allow(
        clippy::useless_conversion,
        reason = "f_type is i64 here, narrower on 32-bit targets"
    )]
    i64::from(st.filesystem_type().0)
}

pub(in crate::observer) fn tmpdir(name: &str) -> TestDir {
    use std::os::unix::fs::MetadataExt as _;
    let base = format!("playpen-journal-{name}-{}", std::process::id());
    let dir = TestDir {
        path: Path::new("/var/tmp").join(&base),
        logs: Path::new(LOGS_BASE).join(&base),
    };
    let _ = std::fs::remove_dir_all(&dir.path);
    let _ = std::fs::remove_dir_all(&dir.logs);
    for p in [&dir.path, &dir.logs] {
        std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }
    let dev = |p: &Path| std::fs::metadata(p).map_or_else(|e| panic!("{e}"), |m| m.dev());
    assert_ne!(
        dev(&dir.logs),
        dev(&dir.path),
        "{} and {} are one filesystem; these tests need two",
        dir.logs.display(),
        dir.path.display()
    );
    for p in [&dir.path, &dir.logs] {
        let t = path_fs_type(p);
        assert!(
            DURABLE_FILESYSTEMS.iter().any(|&(d, _)| d == t),
            "{} is on f_type {t:#x}; these tests need ext4, xfs, btrfs or f2fs",
            p.display()
        );
    }
    dir
}

/// A configuration with the journals in `dir/j` and the status log in
/// `dir.logs`.
pub(in crate::observer) fn config(dir: &TestDir) -> Config {
    let j = dir.join("j");
    mkdir_private(&j);
    let mut cfg = Config::new(j, dir.logs.join("status.log"));
    cfg.reserve_bytes = 64 * 1024;
    cfg.flush_bytes = 4096;
    cfg
}

/// Makes `p` (and its parents), and gives it mode 0700, as a journal
/// directory must have.
fn mkdir_private(p: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
}

pub(in crate::observer) fn start(cfg: &Config) -> Journals {
    Journals::start(cfg.clone()).unwrap_or_else(|e| panic!("start: {e}"))
}

fn read(j: &Journals, run: RunId) -> Scan {
    read_journal(&j.path(run), run).unwrap_or_else(|e| panic!("read {run}: {e}"))
}

pub(in crate::observer) fn status_lines(cfg: &Config) -> Vec<String> {
    std::fs::read_to_string(&cfg.status_log)
        .unwrap_or_else(|e| panic!("status log: {e}"))
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The status-log lines that name `run`.
fn naming(lines: &[String], run: RunId) -> Vec<String> {
    let word = format!("run={run}");
    lines
        .iter()
        .filter(|l| l.split(' ').any(|w| w == word))
        .cloned()
        .collect()
}

fn kinds(s: &Scan) -> Vec<Kind> {
    s.records.iter().map(|r| r.kind).collect()
}

/// Appends `n` events of 100 bytes; returns how many were buffered.
fn events(j: &mut Journals, run: RunId, n: u64) -> u64 {
    let mut buffered = 0;
    for i in 0..n {
        match j.append(run, Kind::Event, &payload(i, 100)) {
            Ok(Appended::Buffered) => buffered += 1,
            Ok(Appended::Dropped) => {}
            Err(e) => panic!("append: {e}"),
        }
    }
    buffered
}

fn count(s: &Scan, kind: Kind) -> u64 {
    s.records.iter().filter(|r| r.kind == kind).count() as u64
}

#[test]
fn a_run_written_and_closed_reads_back_complete_from_disk() {
    let dir = tmpdir("complete");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    assert_eq!(
        std::fs::metadata(cfg.dir.join("reserve"))
            .map(|m| m.len())
            .ok(),
        Some(64 * 1024),
        "the reserve is written"
    );
    let run = RunId(1);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(j.create(run), Err(Error::RunOpen(run)));
    j.append(run, Kind::Open, b"open")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(events(&mut j, run, 500), 500);
    let c = j
        .close(run, true, b"basis")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        c,
        Closure {
            complete: true,
            dropped: 0,
            detail_truncated: false,
            coalesced_gaps: 0,
            marked: true,
        }
    );
    let s = read(&j, run);
    assert_eq!(s.defect, None);
    assert_eq!(s.records.len(), 502);
    assert_eq!(s.records[0].payload, b"open");
    for (i, r) in s.records[1..501].iter().enumerate() {
        assert_eq!(r.kind, Kind::Event);
        assert_eq!(r.payload, payload(i as u64, 100));
    }
    let close = s.records[501].close().unwrap_or_else(|| panic!("no close"));
    assert!(close.complete);
    assert_eq!(close.detail, b"basis");
    assert_eq!(j.finish(), Ok(()));
    assert!(
        !cfg.dir.join("reserve").exists(),
        "the reserve goes at exit"
    );
    let lines = status_lines(&cfg);
    assert!(lines[0].starts_with("START "), "{lines:?}");
    assert_eq!(lines.last().map(String::as_str), Some("EXIT ok"));
    let mut j = start(&cfg);
    assert_eq!(j.create(run), Err(Error::Exists(run)));
    assert_eq!(j.resume(run), Err(Error::AlreadyClosed(run)));
}

#[test]
fn a_torn_record_is_cut_and_marked_and_the_run_is_incomplete() {
    let dir = tmpdir("torn");
    let cfg = config(&dir);
    let run = RunId(2);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    j.append(run, Kind::Open, b"open")
        .unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 149);
    j.flush_all();
    let path = j.path(run);
    // The writer dies in the middle of the 150th record: half of it is on
    // disk, and the journals are dropped without finish.
    let mut rec = Vec::new();
    encode(&mut rec, 150, run, Kind::Event, &payload(149, 100));
    let half = rec.len() / 2;
    OpenOptions::new()
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(&rec[..half]))
        .unwrap_or_else(|e| panic!("{e}"));
    drop(j);
    let before = read_journal(&path, run).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(before.defect, Some(Defect::Short));
    assert_eq!(before.tail_len, half as u64);

    let mut j = start(&cfg);
    let r = j.resume(run).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r.torn_bytes, half as u64);
    assert_eq!(r.records_kept, 150);
    assert_eq!(r.defect, Some(Defect::Short));
    events(&mut j, run, 10);
    let c = j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete, "a resumed run never closes complete");

    let s = read(&j, run);
    assert_eq!(s.defect, None, "the torn bytes are gone");
    assert_eq!(s.tail_len, 0);
    assert_eq!(s.records.len(), 150 + 1 + 10 + 1);
    let resume = s.records[150]
        .resume()
        .unwrap_or_else(|| panic!("record 150 is {:?}", s.records[150].kind));
    assert_eq!(
        resume,
        Resume {
            torn_bytes: half as u64,
            records_kept: 150
        }
    );
    let close = s.records[161].close().unwrap_or_else(|| panic!("no close"));
    assert!(!close.complete);
    let lines = status_lines(&cfg);
    assert_eq!(
        naming(&lines, run),
        [format!("RESUME run={run} torn={half} kept=150")]
    );
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn over_the_size_bound_a_gap_is_written_and_the_run_is_incomplete() {
    let dir = tmpdir("bound");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 32 * 1024;
    let mut j = start(&cfg);
    let (big, small) = (RunId(3), RunId(4));
    j.create(big).unwrap_or_else(|e| panic!("{e}"));
    j.create(small).unwrap_or_else(|e| panic!("{e}"));
    let buffered = events(&mut j, big, 1000);
    assert!(buffered < 1000, "the bound dropped records");
    events(&mut j, small, 20);
    let c = j.close(big, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        c,
        Closure {
            complete: false,
            dropped: 1000 - buffered,
            detail_truncated: false,
            coalesced_gaps: 0,
            marked: true,
        }
    );
    let s = read(&j, big);
    assert_eq!(s.defect, None);
    assert!(
        s.valid_len <= cfg.max_run_bytes,
        "{} bytes over the bound",
        s.valid_len
    );
    assert_eq!(count(&s, Kind::Event), buffered);
    let gaps: Vec<Gap> = s.records.iter().filter_map(Record::gap).collect();
    assert_eq!(
        gaps,
        [Gap {
            reason: GapReason::SIZE_BOUND,
            count: 1
        }]
    );
    let close = s.records.last().and_then(Record::close);
    assert_eq!(
        close.map(|c| (c.complete, c.dropped)),
        Some((false, 1000 - buffered))
    );
    // The bound is per run, and it is not a failure.
    let c = j.close(small, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(c.complete);
    assert_eq!(j.failure(), None);
    assert_eq!(j.finish(), Ok(()));
}

/// Checks the state after the first journal failure `want`: run `bad`'s
/// journal is the failing descriptor, run `good`'s a file that works, with
/// `good_buffered` events appended.
fn check_sticky(mut j: Journals, cfg: &Config, want: Failure, good: RunId, good_buffered: u64) {
    let bad = want.run.unwrap_or_else(|| panic!("a run's failure"));
    assert_eq!(j.failure(), Some(want));
    // Later records are dropped, and no new run starts.
    assert_eq!(j.append(good, Kind::Event, b"late"), Ok(Appended::Dropped));
    assert_eq!(j.create(RunId(99)), Err(Error::Failed(want)));
    // Neither run closes complete, though the collector says they are.
    let c = j.close(good, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete, "the run whose journal works closes incomplete");
    let c = j.close(bad, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete, "the failing run closes incomplete");
    // What reached the good run's disk accounts for every event.
    let s = read(&j, good);
    assert_eq!(s.defect, None);
    let gap = s
        .records
        .iter()
        .find_map(Record::gap)
        .unwrap_or_else(|| panic!("no gap in {:?}", kinds(&s)));
    assert_eq!(gap.reason, GapReason::JOURNAL_FAILED);
    assert_eq!(count(&s, Kind::Event) + gap.count, good_buffered);
    let n = s.records.len();
    assert_eq!(
        kinds(&s)[n - 3..],
        [Kind::Gap, Kind::JournalFail, Kind::Close]
    );
    assert_eq!(
        s.records[n - 2].journal_fail(),
        Some(JournalFail {
            op: want.op,
            errno: want.errno
        })
    );
    assert_eq!(s.records[n - 1].close().map(|c| c.complete), Some(false));
    // The status log names both runs and the failure.
    let lines = status_lines(cfg);
    let first = format!(
        "JOURNAL-FAIL op={} errno={} run={bad}",
        want.op.name(),
        want.errno
    );
    assert!(lines.contains(&first), "{lines:?}");
    assert!(lines.contains(&"RESERVE-RELEASED".to_owned()), "{lines:?}");
    assert!(!naming(&lines, good).is_empty(), "{lines:?}");
    assert!(!cfg.dir.join("reserve").exists());
    // And the service exits non-zero.
    assert_eq!(j.finish(), Err(want));
    let lines = status_lines(cfg);
    assert_eq!(
        lines.last(),
        Some(&format!(
            "EXIT journal-fail op={} errno={}",
            want.op.name(),
            want.errno
        ))
    );
}

#[test]
fn a_failed_fsync_is_sticky_and_no_run_closes_complete() {
    let dir = tmpdir("fsync");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (bad, good) = (RunId(5), RunId(6));
    // fsync of a pipe fails (EINVAL) after the write succeeds: a rootless
    // stand-in for EIO from a disk, through the same path.
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    j.adopt(bad, File::from(w));
    j.create(good).unwrap_or_else(|e| panic!("{e}"));
    let good_buffered = events(&mut j, good, 100);
    events(&mut j, bad, 10);
    j.flush_all();
    drop(r);
    let want = Failure {
        op: Op::Fsync,
        errno: libc::EINVAL,
        run: Some(bad),
    };
    check_sticky(j, &cfg, want, good, good_buffered);
}

#[test]
fn a_failed_write_is_sticky_and_no_run_closes_complete() {
    let dir = tmpdir("write");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (bad, good) = (RunId(7), RunId(8));
    // A pipe whose reader is gone: the write fails with EPIPE.
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    drop(r);
    j.create(good).unwrap_or_else(|e| panic!("{e}"));
    j.adopt(bad, File::from(w));
    let good_buffered = events(&mut j, good, 30);
    events(&mut j, bad, 1);
    j.flush_all();
    let want = Failure {
        op: Op::Write,
        errno: libc::EPIPE,
        run: Some(bad),
    };
    check_sticky(j, &cfg, want, good, good_buffered);
}

#[test]
fn start_syncs_the_status_logs_directory() {
    let dir = tmpdir("status-sync");
    let logs = dir.logs.join("logs");
    std::fs::create_dir(&logs).unwrap_or_else(|e| panic!("{e}"));
    let mut cfg = config(&dir);
    cfg.status_log = logs.join("status.log");
    DIR_SYNCS.with(|s| s.borrow_mut().clear());
    let j = start(&cfg);
    let synced = DIR_SYNCS.with(|s| s.borrow().clone());
    assert!(synced.contains(&logs), "synced only {synced:?}");
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn a_status_log_directory_that_cannot_be_read_fails_start_and_nothing_is_made() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("status-noread");
    let logs = dir.logs.join("logs");
    std::fs::create_dir(&logs).unwrap_or_else(|e| panic!("{e}"));
    // Write and search but no read: the directory cannot be opened to be
    // checked and synced (EACCES), and start stops before it creates the
    // status log.
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o300))
        .unwrap_or_else(|e| panic!("{e}"));
    let mut cfg = config(&dir);
    cfg.status_log = logs.join("status.log");
    let r = Journals::start(cfg.clone());
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let e = r.err().unwrap_or_else(|| panic!("start succeeded"));
    assert_eq!(e.raw_os_error(), Some(libc::EACCES), "{e}");
    assert!(!cfg.status_log.exists(), "the status log was created");
}

fn file_len(j: &Journals, run: RunId) -> u64 {
    std::fs::metadata(j.path(run)).map_or_else(|e| panic!("{e}"), |m| m.len())
}

const LOSS: Gap = Gap {
    reason: GapReason::FIRST_COLLECTOR,
    count: 3,
};

#[test]
fn ten_thousand_gaps_after_the_bound_are_one_coalesced_gap_within_it() {
    let dir = tmpdir("gaps-bound");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 32 * 1024;
    let mut j = start(&cfg);
    let run = RunId(20);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    let buffered = events(&mut j, run, 1000);
    assert!(buffered < 1000, "the bound was reached");
    for _ in 0..10_000 {
        j.gap(run, LOSS).unwrap_or_else(|e| panic!("{e}"));
        assert!(file_len(&j, run) <= cfg.max_run_bytes);
    }
    let c = j
        .close(run, true, &[7; MAX_CLOSE_DETAIL])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        c,
        Closure {
            complete: false,
            dropped: 1000 - buffered,
            detail_truncated: false,
            coalesced_gaps: 10_000,
            marked: true,
        }
    );
    assert!(
        file_len(&j, run) <= cfg.max_run_bytes,
        "{} bytes over the bound {}",
        file_len(&j, run),
        cfg.max_run_bytes
    );
    let s = read(&j, run);
    assert_eq!(s.defect, None);
    let gaps: Vec<Gap> = s.records.iter().filter_map(Record::gap).collect();
    assert_eq!(
        gaps,
        [
            Gap {
                reason: GapReason::SIZE_BOUND,
                count: 1
            },
            Gap {
                reason: GapReason::COALESCED,
                count: 30_000
            }
        ]
    );
    assert_eq!(
        s.records.last().and_then(Record::close).map(|c| c.complete),
        Some(false)
    );
    let lines = status_lines(&cfg);
    assert!(
        lines.contains(&format!("GAP-COALESCED run={run} gaps=10000 lost=30000")),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("OVERFLOW")),
        "{lines:?}"
    );
    assert_eq!(j.finish(), Ok(()));
}

/// A run that filled its journal before it violated still has the
/// violation and the response's steps on disk (review th-3qksqy): the
/// response's records have room the bound keeps from the others, events
/// and gaps alike, and they too stop at the bound.
#[test]
fn the_responses_records_have_room_the_bound_keeps_from_events() {
    let dir = tmpdir("respond-room");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 64 * 1024;
    let mut j = start(&cfg);
    let run = RunId(22);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    let buffered = events(&mut j, run, 2000);
    assert!(buffered < 2000, "the bound was reached");
    for _ in 0..100 {
        j.gap(run, LOSS).unwrap_or_else(|e| panic!("{e}"));
    }
    let step =
        |i: u64| format!("violation seq={i} kind=1 rule=file.write pidfs=7 ts=1 detect_us=1");
    let mut kept = 0_u64;
    for i in 0..10_000 {
        match j.append(run, Kind::Respond, step(i).as_bytes()) {
            Ok(Appended::Buffered) => kept += 1,
            Ok(Appended::Dropped) => break,
            Err(e) => panic!("append: {e}"),
        }
    }
    // The room holds a response's worth of lines, and no more than it.
    let room = respond_room(cfg.max_run_bytes);
    assert!(kept * 60 >= room / 2, "only {kept} lines in {room} bytes");
    assert!(kept < 10_000, "the room has its own bound");
    assert!(j.sync(run));
    let c = j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete);
    assert!(file_len(&j, run) <= cfg.max_run_bytes);
    let s = read(&j, run);
    assert_eq!(s.defect, None);
    assert_eq!(count(&s, Kind::Respond), kept);
    let first = s
        .records
        .iter()
        .find(|r| r.kind == Kind::Respond)
        .map(|r| r.payload.clone());
    assert_eq!(first, Some(step(0).into_bytes()));
    assert_eq!(j.finish(), Ok(()));
}

/// A run that filled its journal before the service was stopped still has
/// the stop's record on disk (bn-3aka): it has the response's room, so the
/// verdict can say the stop ended the run.
#[test]
fn the_stops_record_has_the_responses_room() {
    let dir = tmpdir("stop-room");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 64 * 1024;
    let mut j = start(&cfg);
    let run = RunId(23);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    let buffered = events(&mut j, run, 2000);
    assert!(buffered < 2000, "the bound was reached");
    assert_eq!(
        j.append(run, Kind::Event, b"one more"),
        Ok(Appended::Dropped),
        "the bound holds for events"
    );
    assert_eq!(
        j.append(run, Kind::Stop, STOP_ENDED),
        Ok(Appended::Buffered),
        "the stop's record was dropped at the bound"
    );
    assert!(j.sync(run));
    j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    let s = read(&j, run);
    assert_eq!(s.defect, None);
    assert!(
        s.records
            .iter()
            .any(|r| r.kind == Kind::Stop && r.payload == STOP_ENDED),
        "no stop record on disk"
    );
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn gaps_alone_fill_the_journal_only_up_to_the_bound() {
    let dir = tmpdir("gaps-only");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 2 * TAIL_ROOM;
    let mut j = start(&cfg);
    let run = RunId(21);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..10_000 {
        j.gap(run, LOSS).unwrap_or_else(|e| panic!("{e}"));
    }
    let c = j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete);
    assert!(file_len(&j, run) <= cfg.max_run_bytes);
    let s = read(&j, run);
    let gaps: Vec<Gap> = s.records.iter().filter_map(Record::gap).collect();
    let written = gaps.iter().filter(|g| g.reason == LOSS.reason).count() as u64;
    assert!(written > 0, "gaps before the bound are written one by one");
    assert_eq!(written + c.coalesced_gaps, 10_000);
    assert_eq!(
        gaps.last(),
        Some(&Gap {
            reason: GapReason::COALESCED,
            count: 3 * c.coalesced_gaps
        })
    );
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn resumes_without_end_never_take_the_journal_past_its_bound() {
    let dir = tmpdir("resumes");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 2 * TAIL_ROOM;
    let run = RunId(22);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 1000);
    j.flush_all();
    drop(j);
    // Each restart appends one RESUME, until the bound stops it.
    for _ in 0..300 {
        let mut j = start(&cfg);
        let _ = j.resume(run).unwrap_or_else(|e| panic!("{e}"));
        assert!(file_len(&j, run) <= cfg.max_run_bytes);
        drop(j);
    }
    let mut j = start(&cfg);
    let _ = j.resume(run).unwrap_or_else(|e| panic!("{e}"));
    let c = j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete);
    assert!(file_len(&j, run) <= cfg.max_run_bytes);
    let lines = status_lines(&cfg);
    assert!(
        lines.contains(&format!("OVERFLOW run={run} kind=Resume")),
        "the bound stopped a resume record"
    );
}

#[test]
fn gaps_after_a_failure_are_coalesced() {
    let dir = tmpdir("gaps-failed");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (bad, good) = (RunId(23), RunId(24));
    let (reader, writer) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    j.adopt(bad, File::from(writer));
    j.create(good).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, bad, 1);
    j.flush_all();
    drop(reader);
    assert!(j.failure().is_some());
    let before = file_len(&j, good);
    for _ in 0..1000 {
        j.gap(good, LOSS).unwrap_or_else(|e| panic!("{e}"));
    }
    assert_eq!(
        file_len(&j, good),
        before,
        "no gap written after the failure"
    );
    let c = j.close(good, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((c.complete, c.coalesced_gaps), (false, 1000));
    let s = read(&j, good);
    let n = s.records.len();
    assert_eq!(
        kinds(&s)[n - 4..],
        [Kind::Gap, Kind::JournalFail, Kind::Gap, Kind::Close]
    );
    assert_eq!(
        s.records[n - 2].gap(),
        Some(Gap {
            reason: GapReason::COALESCED,
            count: 3000
        })
    );
    let _ = j.finish();
}

#[test]
fn a_status_log_on_the_journals_filesystem_is_refused() {
    let dir = tmpdir("status-samefs");
    let mut cfg = config(&dir);
    cfg.status_log = dir.join("status.log");
    let e = Journals::start(cfg)
        .err()
        .unwrap_or_else(|| panic!("start succeeded"));
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    assert!(e.to_string().contains("filesystem"), "{e}");
}

#[test]
fn a_status_log_that_is_a_symlink_or_not_a_file_is_refused() {
    let dir = tmpdir("status-kind");
    let mut cfg = config(&dir);
    // A symlink, to a regular file on another filesystem: not followed.
    let target = dir.logs.join("real.log");
    std::fs::write(&target, "").unwrap_or_else(|e| panic!("{e}"));
    let link = dir.logs.join("link.log");
    std::os::unix::fs::symlink(&target, &link).unwrap_or_else(|e| panic!("{e}"));
    cfg.status_log = link;
    let e = Journals::start(cfg.clone())
        .err()
        .unwrap_or_else(|| panic!("start followed a symlink"));
    assert_eq!(e.raw_os_error(), Some(libc::ELOOP), "{e}");
    // A FIFO with a reader, so that opening it to write does not fail
    // (ENXIO) before the check.
    let fifo = dir.logs.join("fifo.log");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let _reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap_or_else(|e| panic!("{e}"));
    cfg.status_log = fifo;
    let e = Journals::start(cfg)
        .err()
        .unwrap_or_else(|| panic!("start took a FIFO"));
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    assert!(e.to_string().contains("regular file"), "{e}");
}

/// `run` has a late marker beside its journal, and the journal directory
/// was synced after it was made (`DIR_SYNCS` cleared before the late
/// record).
fn check_late_marker(j: &Journals, cfg: &Config, run: RunId) {
    let marker = j.late_path(run);
    assert_eq!(marker.parent(), Some(cfg.dir.as_path()));
    assert_eq!(
        std::fs::read_to_string(&marker).ok(),
        Some(format!("LATE-EVENT run={run} kind=Event\n")),
        "{}",
        marker.display()
    );
    let synced = DIR_SYNCS.with(|s| s.borrow().clone());
    assert!(synced.contains(&cfg.dir), "synced only {synced:?}");
}

fn late_lines(cfg: &Config, run: RunId) -> Vec<String> {
    naming(&status_lines(cfg), run)
        .into_iter()
        .filter(|l| l.starts_with("LATE-EVENT "))
        .collect()
}

#[test]
fn a_record_after_a_complete_close_is_refused_and_logged() {
    let dir = tmpdir("late");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (run, never) = (RunId(30), RunId(31));
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 10);
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    let len = file_len(&j, run);
    DIR_SYNCS.with(|s| s.borrow_mut().clear());
    assert_eq!(
        j.append(run, Kind::Event, b"late"),
        Err(Error::LateEvent(run))
    );
    assert_eq!(
        late_lines(&cfg, run),
        [format!("LATE-EVENT run={run} kind=Event")]
    );
    check_late_marker(&j, &cfg, run);
    // Every later record is refused too; the line is not repeated.
    for _ in 0..100 {
        assert_eq!(
            j.append(run, Kind::Event, b"late"),
            Err(Error::LateEvent(run))
        );
    }
    assert_eq!(j.gap(run, LOSS), Err(Error::LateEvent(run)));
    assert_eq!(j.close(run, true, b""), Err(Error::LateEvent(run)));
    assert_eq!(late_lines(&cfg, run).len(), 1);
    assert_eq!(
        std::fs::read_to_string(j.late_path(run)).ok(),
        Some(format!("LATE-EVENT run={run} kind=Event\n")),
        "the marker is written once"
    );
    assert_eq!(file_len(&j, run), len, "the closed journal is unchanged");
    // A run that never had a journal is unknown, not late.
    assert_eq!(
        j.append(never, Kind::Event, b"x"),
        Err(Error::UnknownRun(never))
    );
    assert_eq!(late_lines(&cfg, never), Vec::<String>::new());
    assert!(!j.late_path(never).exists());
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn a_record_for_a_run_closed_before_a_restart_is_refused_and_logged() {
    let dir = tmpdir("late-restart");
    let cfg = config(&dir);
    let run = RunId(32);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 10);
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.finish(), Ok(()));
    let mut j = start(&cfg);
    DIR_SYNCS.with(|s| s.borrow_mut().clear());
    assert_eq!(
        j.append(run, Kind::Event, b"late"),
        Err(Error::LateEvent(run))
    );
    assert_eq!(
        late_lines(&cfg, run),
        [format!("LATE-EVENT run={run} kind=Event")]
    );
    check_late_marker(&j, &cfg, run);
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn a_record_for_a_closed_run_no_longer_remembered_is_found_on_disk() {
    let dir = tmpdir("late-evicted");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let first = RunId(1000);
    for k in 0..=CLOSED_REMEMBERED as u64 {
        let run = RunId(1000 + k);
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    }
    DIR_SYNCS.with(|s| s.borrow_mut().clear());
    assert_eq!(
        j.append(first, Kind::Event, b"late"),
        Err(Error::LateEvent(first))
    );
    assert_eq!(
        late_lines(&cfg, first),
        [format!("LATE-EVENT run={first} kind=Event")]
    );
    check_late_marker(&j, &cfg, first);
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn a_late_marker_that_cannot_be_made_is_a_sticky_failure() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("late-nomark");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (run, open) = (RunId(40), RunId(41));
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    j.create(open).unwrap_or_else(|e| panic!("{e}"));
    j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    // The journal directory takes no new entry: the marker cannot be made.
    std::fs::set_permissions(&cfg.dir, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|e| panic!("{e}"));
    let r = j.append(run, Kind::Event, b"late");
    std::fs::set_permissions(&cfg.dir, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(r, Err(Error::LateEvent(run)));
    assert!(!j.late_path(run).exists());
    let want = Failure {
        op: Op::LateMark,
        errno: libc::EACCES,
        run: Some(run),
    };
    assert_eq!(j.failure(), Some(want));
    let lines = status_lines(&cfg);
    assert!(
        lines.contains(&format!("JOURNAL-FAIL op=late-mark errno=13 run={run}")),
        "{lines:?}"
    );
    let c = j.close(open, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !c.complete,
        "a run closed complete after a lost late marker"
    );
    assert_eq!(j.finish(), Err(want));
}

/// `start` with `cfg` fails with a refusal about another user (or the
/// given kind), and the status log is as it was: `before`, or absent.
fn check_refused(cfg: &Config, kind: io::ErrorKind, what: &str, before: Option<&str>) {
    let e = Journals::start(cfg.clone())
        .err()
        .unwrap_or_else(|| panic!("start took {what}"));
    assert_eq!(e.kind(), kind, "{what}: {e}");
    assert_eq!(
        std::fs::read_to_string(&cfg.status_log).ok().as_deref(),
        before,
        "{what}: the status log changed"
    );
}

#[test]
fn an_existing_status_log_others_can_write_is_refused_and_left_as_it_was() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("status-mode");
    let cfg = config(&dir);
    for mode in [0o666, 0o620, 0o602] {
        std::fs::write(&cfg.status_log, "old\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&cfg.status_log, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
        let what = format!("a status log of mode {mode:o}");
        check_refused(&cfg, io::ErrorKind::PermissionDenied, &what, Some("old\n"));
        let m = std::fs::metadata(&cfg.status_log).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            m.permissions().mode() & 0o7777,
            mode,
            "{what}: mode changed"
        );
    }
    // Of the service's own, and writable by it alone: taken.
    std::fs::set_permissions(&cfg.status_log, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(start(&cfg).finish(), Ok(()));
}

/// A status log owned by another user cannot be made without root; the
/// rule `start` applies to the file's owner and mode is checked here, and
/// the guest test checks a file chowned by root.
#[test]
fn the_ownership_rules_refuse_other_users() {
    let me = 1000;
    assert!(status_file_is_safe(me, 0o100_600, me));
    assert!(status_file_is_safe(me, 0o100_644, me));
    assert!(
        !status_file_is_safe(me + 1, 0o100_600, me),
        "another user's"
    );
    assert!(!status_file_is_safe(0, 0o100_600, me), "root's");
    assert!(!status_file_is_safe(me, 0o100_620, me));
    assert!(!status_file_is_safe(me, 0o100_602, me));
    assert!(dir_is_safe(me, 0o40_755, me));
    assert!(dir_is_safe(0, 0o40_755, me));
    assert!(dir_is_safe(0, 0o41_777, me), "root's and sticky, as /tmp");
    assert!(!dir_is_safe(me + 1, 0o40_755, me), "another user's");
    assert!(!dir_is_safe(me + 1, 0o41_777, me), "another user's, sticky");
    assert!(!dir_is_safe(me, 0o41_777, me), "sticky, but not root's");
    assert!(!dir_is_safe(0, 0o40_777, me), "root's, not sticky");
    assert!(!dir_is_safe(me, 0o40_775, me));
    assert!(!dir_is_safe(me, 0o40_757, me));
}

#[test]
fn a_status_log_directory_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("status-parent");
    let mut cfg = config(&dir);
    let open = dir.logs.join("open");
    let logs = open.join("logs");
    std::fs::create_dir_all(&logs).unwrap_or_else(|e| panic!("{e}"));
    let chmod = |p: &Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
    };
    // The status log's own directory, then one above it.
    cfg.status_log = logs.join("status.log");
    for (p, mode) in [
        (&logs, 0o777),
        (&logs, 0o770),
        (&logs, 0o1777),
        (&open, 0o777),
        (&open, 0o1757),
    ] {
        chmod(p, mode);
        let what = format!("{} at mode {mode:o}", p.display());
        check_refused(&cfg, io::ErrorKind::PermissionDenied, &what, None);
        chmod(p, 0o700);
    }
    assert_eq!(start(&cfg).finish(), Ok(()));
}

#[test]
fn a_journal_directory_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("journal-parent");
    let cfg = config(&dir);
    let chmod = |p: &Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
    };
    for (p, mode) in [
        (cfg.dir.as_path(), 0o777),
        (cfg.dir.as_path(), 0o1777),
        (&*dir, 0o757),
    ] {
        let before = std::fs::metadata(p).map_or_else(|e| panic!("{e}"), |m| m.permissions());
        chmod(p, mode);
        let what = format!("{} at mode {mode:o}", p.display());
        check_refused(&cfg, io::ErrorKind::PermissionDenied, &what, None);
        assert!(
            !cfg.dir.join("reserve").exists(),
            "{what}: a reserve was made"
        );
        std::fs::set_permissions(p, before).unwrap_or_else(|e| panic!("{e}"));
    }
    assert_eq!(start(&cfg).finish(), Ok(()));
}

/// `start` with `cfg` fails because `what` is on the filesystem of
/// `f_type` `t`, and makes neither the status log nor the reserve.
fn check_not_durable(cfg: &Config, what: &str, t: i64) {
    let e = Journals::start(cfg.clone())
        .err()
        .unwrap_or_else(|| panic!("start took {what} on f_type {t:#x}"));
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    let want = format!(
        "{what} {}",
        if what == "the journal directory" {
            cfg.dir.display()
        } else {
            cfg.status_log.display()
        }
    );
    assert!(e.to_string().starts_with(&want), "{e}");
    assert!(
        e.to_string()
            .contains(&format!("not known to be durable (f_type {t:#x})")),
        "{e}"
    );
    assert!(!cfg.status_log.exists(), "the status log was created");
    assert!(!cfg.dir.join("reserve").exists(), "a reserve was made");
}

const TMPFS: i64 = 0x0102_1994;
const FUSE: i64 = 0x6573_5546;

#[test]
fn journals_or_a_status_log_on_tmpfs_are_refused() {
    struct Rm(PathBuf);
    impl Drop for Rm {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let dir = tmpdir("tmpfs");
    // The status log in /dev/shm.
    let mut cfg = config(&dir);
    let shm = ShmDir::new(&dir);
    assert_eq!(path_fs_type(&shm.0), TMPFS, "/dev/shm is not a tmpfs");
    cfg.status_log = shm.0.join("status.log");
    check_not_durable(&cfg, "the status log", TMPFS);
    // The journals in /tmp.
    let mut cfg = config(&dir);
    let tmp = std::env::temp_dir().join(dir.file_name().unwrap_or_else(|| panic!("no name")));
    let _rm = Rm(tmp.clone());
    mkdir_private(&tmp);
    assert_eq!(
        path_fs_type(&tmp),
        TMPFS,
        "{} is not a tmpfs",
        tmp.display()
    );
    cfg.dir = tmp;
    check_not_durable(&cfg, "the journal directory", TMPFS);
}

/// A FUSE filesystem, mounted rootless with `rofiles-fuse` (from ostree)
/// over a directory of the test's, and unmounted on drop.
struct Fuse {
    child: std::process::Child,
    at: PathBuf,
}

impl Fuse {
    fn mount(src: &Path, at: &Path) -> Self {
        let child = std::process::Command::new("rofiles-fuse")
            .arg("-f")
            .arg(src)
            .arg(at)
            .stdin(std::process::Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run rofiles-fuse (this test needs it, from ostree, and fusermount3): {e}"));
        let fs = Self {
            child,
            at: at.to_owned(),
        };
        for _ in 0..100 {
            if path_fs_type(at) == FUSE {
                return fs;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("rofiles-fuse did not mount {}", at.display());
    }
}

impl Drop for Fuse {
    /// Unmounts with `fusermount3 -u`, and when that fails (EBUSY while a
    /// descriptor under the mount is open) detaches it with `-u -z`, before
    /// the daemon is killed: a daemon killed under a live mount leaves a
    /// dead one that outlives the test and blocks every removal of the tree
    /// (bn-3jj4). Each failure is written to stderr, past the test's capture.
    fn drop(&mut self) {
        use std::io::Write as _;
        for args in [&["-u"][..], &["-u", "-z"][..]] {
            let out = std::process::Command::new("fusermount3")
                .args(args)
                .arg(&self.at)
                .stdin(std::process::Stdio::null())
                .output();
            let why = match out {
                Ok(o) if o.status.success() => break,
                Ok(o) => format!(
                    "{}: {}",
                    o.status,
                    String::from_utf8_lossy(&o.stderr).trim_end()
                ),
                Err(e) => e.to_string(),
            };
            let _ = writeln!(
                std::io::stderr(),
                "fusermount3 {} {} failed: {why}",
                args.join(" "),
                self.at.display()
            );
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether `at` is a mount point in this process's mount namespace.
fn mounted_at(at: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    // mountinfo escapes space, tab, newline and backslash in octal.
    let mut want = Vec::new();
    for &b in at.as_os_str().as_bytes() {
        match b {
            b' ' | b'\t' | b'\n' | b'\\' => want.extend(format!("\\{b:03o}").bytes()),
            _ => want.push(b),
        }
    }
    std::fs::read("/proc/self/mountinfo")
        .unwrap_or_else(|e| panic!("/proc/self/mountinfo: {e}"))
        .split(|&b| b == b'\n')
        .any(|l| l.split(|&b| b == b' ').nth(4) == Some(want.as_slice()))
}

#[test]
fn journals_or_a_status_log_on_fuse_are_refused() {
    let dir = tmpdir("fuse");
    for (k, journals) in [false, true].into_iter().enumerate() {
        let src = dir.logs.join(format!("src-{k}"));
        let at = dir.logs.join(format!("fuse-{k}"));
        mkdir_private(&src);
        mkdir_private(&at);
        let fuse = Fuse::mount(&src, &at);
        assert!(mounted_at(&at), "{} is not a mount point", at.display());
        {
            // Whatever the check opens under the mount is dropped before
            // the mount is: an open descriptor makes the unmount EBUSY.
            let mut cfg = config(&dir);
            if journals {
                cfg.dir.clone_from(&at);
                check_not_durable(&cfg, "the journal directory", FUSE);
            } else {
                cfg.status_log = at.join("status.log");
                check_not_durable(&cfg, "the status log", FUSE);
            }
        }
        drop(fuse);
        assert!(
            !mounted_at(&at),
            "{} is still mounted after the FUSE drop",
            at.display()
        );
        assert!(
            std::fs::read_dir(&src).map_or(0, Iterator::count) == 0,
            "something was made through the FUSE mount"
        );
    }
}

#[test]
fn a_path_with_a_symbolic_link_is_refused() {
    let dir = tmpdir("link");
    let base = config(&dir);
    let link = |target: &Path, at: &Path| {
        std::os::unix::fs::symlink(target, at).unwrap_or_else(|e| panic!("{e}"));
    };
    // The status log's directory a link, or a link above it.
    let logs = dir.logs.join("logs");
    std::fs::create_dir_all(logs.join("sub")).unwrap_or_else(|e| panic!("{e}"));
    link(&logs, &dir.logs.join("logs-link"));
    // The journal directory a link, or a link above it.
    let real = dir.join("real");
    mkdir_private(&real.join("j"));
    link(&real, &dir.join("real-link"));
    link(&real.join("j"), &dir.join("j-link"));
    let cases = [
        (
            base.dir.clone(),
            dir.logs.join("logs-link").join("status.log"),
        ),
        (
            base.dir.clone(),
            dir.logs.join("logs-link").join("sub").join("status.log"),
        ),
        (dir.join("j-link"), base.status_log.clone()),
        (dir.join("real-link").join("j"), base.status_log.clone()),
    ];
    for (jdir, status_log) in cases {
        let mut cfg = base.clone();
        cfg.dir.clone_from(&jdir);
        cfg.status_log.clone_from(&status_log);
        let what = format!("{} and {}", jdir.display(), status_log.display());
        let e = Journals::start(cfg)
            .err()
            .unwrap_or_else(|| panic!("start took {what}"));
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{what}: {e}");
        assert!(e.to_string().contains("symbolic link"), "{what}: {e}");
        assert!(!status_log.exists(), "{what}: a status log was made");
        assert!(
            !real.join("j").join("reserve").exists(),
            "{what}: a reserve was made"
        );
    }
    // The same directories by their own paths are taken.
    let mut cfg = base;
    cfg.dir = real.join("j");
    cfg.status_log = logs.join("sub").join("status.log");
    assert_eq!(start(&cfg).finish(), Ok(()));
}

/// A record for `run`, closed and forgotten by `j`, whose journal cannot
/// be read: a sticky late-lookup failure naming the run, a late marker, the
/// next record refused as late, and `finish` returning the failure.
fn check_lookup_failure(mut j: Journals, cfg: &Config, run: RunId) {
    use std::os::unix::fs::PermissionsExt as _;
    let path = j.path(run);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let r = j.append(run, Kind::Event, b"late");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let want = Failure {
        op: Op::LateLookup,
        errno: libc::EACCES,
        run: Some(run),
    };
    assert_eq!(r, Err(Error::Failed(want)));
    assert_eq!(j.failure(), Some(want));
    let named = naming(&status_lines(cfg), run);
    assert!(
        named.contains(&format!("LATE-LOOKUP-FAIL run={run} kind=Event errno=13")),
        "{named:?}"
    );
    assert!(
        named.contains(&format!("JOURNAL-FAIL op=late-lookup errno=13 run={run}")),
        "{named:?}"
    );
    assert_eq!(
        std::fs::read_to_string(j.late_path(run)).ok(),
        Some(format!("LATE-EVENT run={run} kind=Event\n"))
    );
    assert_eq!(
        j.append(run, Kind::Event, b"late"),
        Err(Error::LateEvent(run))
    );
    assert_eq!(j.finish(), Err(want));
}

#[test]
fn an_unreadable_journal_after_a_restart_is_a_sticky_lookup_failure() {
    let dir = tmpdir("lookup-restart");
    let cfg = config(&dir);
    let run = RunId(50);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 10);
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.finish(), Ok(()));
    check_lookup_failure(start(&cfg), &cfg, run);
}

#[test]
fn an_unreadable_journal_no_longer_remembered_is_a_sticky_lookup_failure() {
    let dir = tmpdir("lookup-evicted");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    for k in 0..=CLOSED_REMEMBERED as u64 {
        let run = RunId(2000 + k);
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    }
    check_lookup_failure(j, &cfg, RunId(2000));
}

/// After start, the journal directory is reached only through the
/// descriptor start checked: a directory put at the configured path later
/// gets nothing.
#[test]
fn a_journal_directory_replaced_after_start_is_not_used() {
    let dir = tmpdir("dir-swap");
    let cfg = config(&dir);
    let (closed, unclosed) = (RunId(60), RunId(62));
    let mut j = start(&cfg);
    j.create(closed).unwrap_or_else(|e| panic!("{e}"));
    j.close(closed, true, b"").unwrap_or_else(|e| panic!("{e}"));
    j.create(unclosed).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, unclosed, 5);
    j.flush_all();
    // The writer stops without closing `unclosed`.
    drop(j);
    let mut j = start(&cfg);
    let moved = dir.join("j-checked");
    std::fs::rename(&cfg.dir, &moved).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir(&cfg.dir).unwrap_or_else(|e| panic!("{e}"));
    let r = j.resume(unclosed).unwrap_or_else(|e| panic!("resume: {e}"));
    assert_eq!(r.records_kept, 5);
    j.close(unclosed, true, b"")
        .unwrap_or_else(|e| panic!("{e}"));
    let run = RunId(61);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 10);
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    // Closed before the restart: found closed in the checked directory.
    assert_eq!(
        j.append(closed, Kind::Event, b"late"),
        Err(Error::LateEvent(closed))
    );
    let names = |p: &Path| {
        let mut v: Vec<String> = std::fs::read_dir(p)
            .unwrap_or_else(|e| panic!("{e}"))
            .map(|e| {
                e.unwrap_or_else(|e| panic!("{e}"))
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        names(&moved),
        [
            "reserve".to_owned(),
            format!("run-{closed}.closed"),
            format!("run-{closed}.journal"),
            format!("run-{closed}.late"),
            format!("run-{run}.closed"),
            format!("run-{run}.journal"),
            format!("run-{unclosed}.closed"),
            format!("run-{unclosed}.journal"),
        ],
        "the closed marks too go to the checked directory"
    );
    let s = read_journal(&moved.join(format!("run-{run}.journal")), run)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(count(&s, Kind::Event), 10);
    assert_eq!(
        names(&cfg.dir),
        Vec::<String>::new(),
        "the replacement got files"
    );
    assert_eq!(j.finish(), Ok(()));
    assert!(
        !moved.join("reserve").exists(),
        "finish removed the reserve"
    );
    assert_eq!(
        names(&cfg.dir),
        Vec::<String>::new(),
        "the replacement got files"
    );
}

/// Removes a file on drop, if it was not there when made.
struct RmFile(Option<PathBuf>);

impl RmFile {
    fn new(p: PathBuf) -> Self {
        Self((!p.exists()).then_some(p))
    }
}

impl Drop for RmFile {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// A sticky directory of root's, as /tmp and /var/tmp are, may be above
/// the journals or the status log, but not hold them: another user could
/// make the files' names first.
#[test]
fn a_sticky_directory_of_roots_cannot_hold_the_journals_or_the_status_log() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tmpdir("sticky-leaf");
    for p in ["/tmp", "/var/tmp"] {
        let m = std::fs::metadata(p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((m.uid(), m.mode() & 0o7777), (0, 0o1777), "{p}");
    }
    // The journals in /tmp.
    let mut cfg = config(&dir);
    cfg.dir = PathBuf::from("/tmp");
    let _reserve = RmFile::new(PathBuf::from("/tmp/reserve"));
    check_refused(
        &cfg,
        io::ErrorKind::PermissionDenied,
        "journals in /tmp",
        None,
    );
    // The status log in /var/tmp.
    let mut cfg = config(&dir);
    cfg.status_log = PathBuf::from(format!(
        "/var/tmp/playpen-journal-sticky-{}.status",
        std::process::id()
    ));
    let _status = RmFile::new(cfg.status_log.clone());
    check_refused(
        &cfg,
        io::ErrorKind::PermissionDenied,
        "a status log in /var/tmp",
        None,
    );
    assert!(!cfg.dir.join("reserve").exists());
}

/// Runs `f` on another thread and returns what it returns, or panics if it
/// takes more than ten seconds (a thread blocked in `open` stays blocked).
fn within<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_else(|e| panic!("{what} did not return: {e}"))
}

fn mkfifo(p: &Path) {
    nix::unistd::mkfifo(p, nix::sys::stat::Mode::from_bits_truncate(0o600))
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
}

#[test]
fn a_fifo_named_reserve_fails_start_without_blocking() {
    let dir = tmpdir("fifo-reserve");
    let cfg = config(&dir);
    mkfifo(&cfg.dir.join("reserve"));
    let c = cfg.clone();
    let e = within("start", move || Journals::start(c).err())
        .unwrap_or_else(|| panic!("start took a FIFO as the reserve"));
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
    assert!(e.to_string().contains("reserve"), "{e}");
    // A regular reserve of the service's own, left by an earlier start, is
    // reused.
    std::fs::remove_file(cfg.dir.join("reserve")).unwrap_or_else(|e| panic!("{e}"));
    write_mode(&cfg.dir.join("reserve"), "old", 0o600);
    let j = start(&cfg);
    assert_eq!(
        std::fs::metadata(cfg.dir.join("reserve"))
            .map(|m| m.len())
            .ok(),
        Some(cfg.reserve_bytes)
    );
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn a_fifo_in_place_of_a_journal_or_a_marker_fails_without_blocking() {
    let dir = tmpdir("fifo-files");
    let cfg = config(&dir);
    let (resumed, looked_up, closed) = (RunId(70), RunId(71), RunId(72));
    // Resume.
    let mut j = start(&cfg);
    mkfifo(&j.path(resumed));
    let (j, r) = within("resume", move || {
        let r = j.resume(resumed);
        (j, r)
    });
    let want = Failure {
        op: Op::Read,
        errno: libc::EINVAL,
        run: Some(resumed),
    };
    assert_eq!(r, Err(Error::Failed(want)));
    assert_eq!(j.finish(), Err(want));
    // The late lookup.
    let dir_lookup = tmpdir("fifo-lookup");
    let cfg = config(&dir_lookup);
    let mut j = start(&cfg);
    mkfifo(&j.path(looked_up));
    let (j, r) = within("the late lookup", move || {
        let r = j.append(looked_up, Kind::Event, b"x");
        (j, r)
    });
    let want = Failure {
        op: Op::LateLookup,
        errno: libc::EINVAL,
        run: Some(looked_up),
    };
    assert_eq!(r, Err(Error::Failed(want)));
    assert_eq!(j.finish(), Err(want));
    // The late marker: a FIFO with no reader.
    let dir_marker = tmpdir("fifo-marker");
    let cfg = config(&dir_marker);
    let mut j = start(&cfg);
    j.create(closed).unwrap_or_else(|e| panic!("{e}"));
    j.close(closed, true, b"").unwrap_or_else(|e| panic!("{e}"));
    mkfifo(&j.late_path(closed));
    let (j, r) = within("the late marker", move || {
        let r = j.append(closed, Kind::Event, b"x");
        (j, r)
    });
    assert_eq!(r, Err(Error::LateEvent(closed)));
    let f = j.failure().unwrap_or_else(|| panic!("no failure"));
    assert_eq!((f.op, f.run), (Op::LateMark, Some(closed)));
    assert_eq!(j.finish(), Err(f));
    // Create: a FIFO of the name is an existing journal.
    let dir_create = tmpdir("fifo-create");
    let cfg = config(&dir_create);
    let mut j = start(&cfg);
    mkfifo(&j.path(RunId(73)));
    assert_eq!(j.create(RunId(73)), Err(Error::Exists(RunId(73))));
    assert_eq!(j.finish(), Ok(()));
}

/// Writes `content` to a new file at `p` and gives it `mode`.
fn write_mode(p: &Path, content: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(p, content).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("{e}"));
}

/// The content and mode of `p`.
fn content_and_mode(p: &Path) -> (Vec<u8>, u32) {
    use std::os::unix::fs::PermissionsExt as _;
    let m = std::fs::metadata(p).unwrap_or_else(|e| panic!("{e}"));
    (
        std::fs::read(p).unwrap_or_else(|e| panic!("{e}")),
        m.permissions().mode() & 0o7777,
    )
}

/// Modes that let another user read or write a file.
const OPEN_MODES: [u32; 3] = [0o666, 0o664, 0o604];

#[test]
fn a_journal_directory_others_can_read_or_search_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("journal-dir-mode");
    let cfg = config(&dir);
    for mode in [0o750, 0o705, 0o755] {
        std::fs::set_permissions(&cfg.dir, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("{e}"));
        let what = format!("a journal directory of mode {mode:o}");
        check_refused(&cfg, io::ErrorKind::PermissionDenied, &what, None);
        assert!(
            !cfg.dir.join("reserve").exists(),
            "{what}: a reserve was made"
        );
    }
    std::fs::set_permissions(&cfg.dir, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(start(&cfg).finish(), Ok(()));
}

#[test]
fn files_made_in_the_journal_directory_are_0600() {
    // The test process's umask (022 here) is left alone: it is shared by
    // every test thread. A umask can only clear bits of the 0600 asked
    // for, and every new file is checked after it is made.
    let dir = tmpdir("file-modes");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let run = RunId(80);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(j.append(run, Kind::Event, b"x"), Err(Error::LateEvent(run)));
    for p in [cfg.dir.join("reserve"), j.path(run), j.late_path(run)] {
        assert_eq!(content_and_mode(&p).1, 0o600, "{}", p.display());
    }
    assert_eq!(j.finish(), Ok(()));
}

/// A journal directory with three runs: `UNCLOSED` left open by a writer
/// that stopped, `CLOSED` and `MARKED` closed.
const UNCLOSED: RunId = RunId(90);
const CLOSED: RunId = RunId(91);
const MARKED: RunId = RunId(92);

fn three_runs(name: &str) -> (TestDir, Config) {
    let dir = tmpdir(name);
    let cfg = config(&dir);
    let mut j = start(&cfg);
    for run in [UNCLOSED, CLOSED, MARKED] {
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        events(&mut j, run, 3);
    }
    j.flush_all();
    j.close(CLOSED, true, b"").unwrap_or_else(|e| panic!("{e}"));
    j.close(MARKED, true, b"").unwrap_or_else(|e| panic!("{e}"));
    drop(j);
    (dir, cfg)
}

fn chmod_file(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("{e}"));
}

const fn eperm(op: Op, run: RunId) -> Failure {
    Failure {
        op,
        errno: libc::EPERM,
        run: Some(run),
    }
}

#[test]
fn a_journal_others_can_use_is_not_resumed_and_left_as_it_was() {
    for (k, mode) in OPEN_MODES.into_iter().enumerate() {
        let (_dir, cfg) = three_runs(&format!("open-resume-{k}"));
        let mut j = start(&cfg);
        let p = j.path(UNCLOSED);
        chmod_file(&p, mode);
        let before = content_and_mode(&p);
        let want = eperm(Op::Read, UNCLOSED);
        assert_eq!(
            j.resume(UNCLOSED),
            Err(Error::Failed(want)),
            "mode {mode:o}"
        );
        assert_eq!(content_and_mode(&p), before, "mode {mode:o}");
        assert_eq!(j.finish(), Err(want));
    }
}

#[test]
fn a_journal_others_can_use_fails_the_late_lookup_and_is_left_as_it_was() {
    for (k, mode) in OPEN_MODES.into_iter().enumerate() {
        let (_dir, cfg) = three_runs(&format!("open-lookup-{k}"));
        // After the restart the run is not remembered: it is looked up.
        let mut j = start(&cfg);
        let p = j.path(CLOSED);
        chmod_file(&p, mode);
        let before = content_and_mode(&p);
        let want = eperm(Op::LateLookup, CLOSED);
        assert_eq!(
            j.append(CLOSED, Kind::Event, b"late"),
            Err(Error::Failed(want)),
            "mode {mode:o}"
        );
        assert_eq!(content_and_mode(&p), before, "mode {mode:o}");
        assert_eq!(j.finish(), Err(want));
    }
}

#[test]
fn a_late_marker_others_can_use_is_a_sticky_failure_and_left_as_it_was() {
    for (k, mode) in OPEN_MODES.into_iter().enumerate() {
        let (_dir, cfg) = three_runs(&format!("open-marker-{k}"));
        // After a restart the run is not remembered: the marker is looked
        // up first, fails the checks, and is not taken as logged.
        let mut j = start(&cfg);
        let p = j.late_path(MARKED);
        write_mode(&p, "old\n", mode);
        let before = content_and_mode(&p);
        JOURNAL_READS.with(|n| n.set(0));
        let want = eperm(Op::LateLookup, MARKED);
        assert_eq!(
            j.append(MARKED, Kind::Event, b"late"),
            Err(Error::Failed(want)),
            "mode {mode:o}"
        );
        assert_eq!(JOURNAL_READS.with(std::cell::Cell::get), 0);
        let named = naming(&status_lines(&cfg), MARKED);
        assert!(
            named.contains(&format!("LATE-LOOKUP-FAIL run={MARKED} kind=Event errno=1")),
            "{named:?}"
        );
        assert_eq!(content_and_mode(&p), before, "mode {mode:o}");
        assert_eq!(j.finish(), Err(want));
        // A run still remembered as closed: making its marker meets the
        // bad one.
        std::fs::remove_file(&p).unwrap_or_else(|e| panic!("{e}"));
        let mut j = start(&cfg);
        let run = RunId(93);
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
        let p = j.late_path(run);
        write_mode(&p, "old\n", mode);
        let before = content_and_mode(&p);
        assert_eq!(
            j.append(run, Kind::Event, b"late"),
            Err(Error::LateEvent(run))
        );
        let want = eperm(Op::LateMark, run);
        assert_eq!(j.failure(), Some(want), "mode {mode:o}");
        assert_eq!(content_and_mode(&p), before, "mode {mode:o}");
        assert_eq!(j.finish(), Err(want));
    }
}

#[test]
fn a_reserve_others_can_use_fails_start_and_is_left_as_it_was() {
    for (k, mode) in OPEN_MODES.into_iter().enumerate() {
        let (_dir, cfg) = three_runs(&format!("open-reserve-{k}"));
        let p = cfg.dir.join("reserve");
        std::fs::remove_file(&p).unwrap_or_else(|e| panic!("{e}"));
        write_mode(&p, "old", mode);
        let before = content_and_mode(&p);
        let e = Journals::start(cfg)
            .err()
            .unwrap_or_else(|| panic!("start took a reserve of mode {mode:o}"));
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        assert_eq!(content_and_mode(&p), before, "mode {mode:o}");
    }
}

const OVERLAY: i64 = 0x794c_7630;

/// Set to `JOURNALS:LOGS` for `overlay_refusals_in_a_user_namespace`.
const OVERLAY_ENV: &str = "PLAYPEN_JOURNAL_OVERLAY_DIRS";

/// An overlay with a tmpfs upper layer, as the status log's directory or as
/// the journal directory, is refused: its files would be gone at reboot,
/// and its type does not say where they go. An overlay can be mounted
/// rootless only in a user namespace, so this runs the next test there.
#[test]
fn an_overlay_with_a_tmpfs_upper_layer_is_refused() {
    let dir = tmpdir("overlay");
    let real_j = dir.join("j-real");
    let real_s = dir.logs.join("s-real");
    mkdir_private(&real_j);
    mkdir_private(&real_s);
    mkdir_private(&dir.join("root"));
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let out = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
        ])
        .arg(exe)
        .args([
            "--exact",
            "observer::journal::tests::overlay_refusals_in_a_user_namespace",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(
            OVERLAY_ENV,
            format!("{}:{}", dir.display(), dir.logs.display()),
        )
        .output()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("overlay refused: the status log"),
        "{stdout}"
    );
    assert!(
        stdout.contains("overlay refused: the journal directory"),
        "{stdout}"
    );
    assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
    // Nothing was made in the real directories either.
    assert_eq!(std::fs::read_dir(&real_j).map_or(0, Iterator::count), 0);
    assert_eq!(std::fs::read_dir(&real_s).map_or(0, Iterator::count), 0);
}

/// Run by `an_overlay_with_a_tmpfs_upper_layer_is_refused` as root of a
/// new user and mount namespace. It mounts a tmpfs root (owned by the
/// namespace's root, which is this user) with the real journal and status
/// directories bound in and two overlays whose upper layers are on the
/// tmpfs, enters it with `chroot` so that no path has a link or a directory
/// of another user, and starts the journals with each overlay in turn.
#[test]
#[ignore = "run in a user namespace by an_overlay_with_a_tmpfs_upper_layer_is_refused"]
fn overlay_refusals_in_a_user_namespace() {
    use nix::mount::{MsFlags, mount};
    let dirs = std::env::var(OVERLAY_ENV).unwrap_or_else(|_| panic!("{OVERLAY_ENV} is not set"));
    let (journals, logs) = dirs
        .split_once(':')
        .unwrap_or_else(|| panic!("{OVERLAY_ENV}={dirs}"));
    let root = Path::new(journals).join("root");
    mount(
        Some("tmpfs"),
        &root,
        Some("tmpfs"),
        MsFlags::empty(),
        Some("mode=0755"),
    )
    .unwrap_or_else(|e| panic!("mount the tmpfs root: {e}"));
    for d in [
        "j", "s", "ovl-j", "ovl-s", "l1/lower", "l1/upper", "l1/work", "l2/lower", "l2/upper",
        "l2/work", "proc",
    ] {
        mkdir_private(&root.join(d));
    }
    let bind = |src: &Path, at: &str| {
        mount(
            Some(src),
            &root.join(at),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap_or_else(|e| panic!("bind {}: {e}", src.display()));
    };
    // The start reads /proc/self/mountinfo to tell two filesystems apart
    // (bn-mjx1).
    mount(
        Some("/proc"),
        &root.join("proc"),
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .unwrap_or_else(|e| panic!("bind /proc: {e}"));
    bind(&Path::new(journals).join("j-real"), "j");
    bind(&Path::new(logs).join("s-real"), "s");
    for (at, layers) in [("ovl-s", "l1"), ("ovl-j", "l2")] {
        let l = root.join(layers);
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            l.join("lower").display(),
            l.join("upper").display(),
            l.join("work").display()
        );
        mount(
            Some("overlay"),
            &root.join(at),
            Some("overlay"),
            MsFlags::empty(),
            Some(opts.as_str()),
        )
        .unwrap_or_else(|e| panic!("mount an overlay on {at}: {e}"));
    }
    nix::unistd::chroot(&root).unwrap_or_else(|e| panic!("chroot: {e}"));
    std::env::set_current_dir("/").unwrap_or_else(|e| panic!("{e}"));
    let cfg = |dir: &str, status: &str| {
        let mut c = Config::new(PathBuf::from(dir), PathBuf::from(status));
        c.reserve_bytes = 64 * 1024;
        c
    };
    for path in ["/j", "/s", "/ovl-j", "/ovl-s"] {
        println!("{path}: f_type {:#x}", path_fs_type(Path::new(path)));
    }
    assert_eq!(path_fs_type(Path::new("/ovl-s")), OVERLAY);
    // The baseline: the real directories are taken.
    let c = cfg("/j", "/s/status.log");
    assert_eq!(start(&c).finish(), Ok(()));
    assert!(
        !Path::new("/j/reserve").exists(),
        "finish removes the reserve"
    );
    std::fs::remove_file("/s/status.log").unwrap_or_else(|e| panic!("{e}"));
    check_not_durable(&cfg("/j", "/ovl-s/status.log"), "the status log", OVERLAY);
    println!("overlay refused: the status log");
    check_not_durable(
        &cfg("/ovl-j", "/s/status.log"),
        "the journal directory",
        OVERLAY,
    );
    println!("overlay refused: the journal directory");
    for layers in ["/l1/upper", "/l2/upper"] {
        assert_eq!(
            std::fs::read_dir(layers).map_or(0, Iterator::count),
            0,
            "{layers}"
        );
    }
}

#[test]
fn a_refused_record_for_an_open_run_is_a_gap_and_the_run_closes_incomplete() {
    let dir = tmpdir("refused-open");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let (long, own) = (RunId(100), RunId(101));
    for run in [long, own] {
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        events(&mut j, run, 3);
    }
    let big = vec![1u8; MAX_PAYLOAD + 1];
    assert_eq!(
        j.append(long, Kind::Event, &big),
        Err(Error::TooLong(MAX_PAYLOAD + 1))
    );
    assert_eq!(
        j.append(own, Kind::Close, b""),
        Err(Error::JournalOwnKind(Kind::Close))
    );
    let lines = status_lines(&cfg);
    assert!(
        lines.contains(&format!(
            "RECORD-REFUSED run={long} kind=Event len={}",
            MAX_PAYLOAD + 1
        )),
        "{lines:?}"
    );
    assert!(
        lines.contains(&format!("RECORD-REFUSED run={own} kind=Close len=0")),
        "{lines:?}"
    );
    for run in [long, own] {
        let c = j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
        assert!(!c.complete, "run {run} closed complete");
        assert_eq!(c.dropped, 1, "run {run}");
        let s = read(&j, run);
        let gaps: Vec<Gap> = s.records.iter().filter_map(Record::gap).collect();
        assert_eq!(
            gaps,
            [Gap {
                reason: GapReason::REFUSED,
                count: 1
            }],
            "run {run}"
        );
        let close = s
            .records
            .last()
            .and_then(Record::close)
            .unwrap_or_else(|| panic!("no close"));
        assert_eq!((close.complete, close.dropped), (false, 1), "run {run}");
    }
    assert_eq!(j.finish(), Ok(()));
}

/// An oversized record, or one of the journal's own kinds, for a run that
/// closed complete is late, like any other record for it.
fn check_refusable_records_are_late(j: &mut Journals, cfg: &Config, run: RunId) {
    let big = vec![1u8; MAX_PAYLOAD + 1];
    DIR_SYNCS.with(|s| s.borrow_mut().clear());
    assert_eq!(j.append(run, Kind::Event, &big), Err(Error::LateEvent(run)));
    check_late_marker(j, cfg, run);
    assert_eq!(
        late_lines(cfg, run),
        [format!("LATE-EVENT run={run} kind=Event")]
    );
    assert_eq!(j.append(run, Kind::Close, b""), Err(Error::LateEvent(run)));
    assert_eq!(
        j.close(run, true, &[0u8; MAX_CLOSE_DETAIL + 1]),
        Err(Error::LateEvent(run))
    );
}

#[test]
fn an_oversized_record_after_a_complete_close_is_late() {
    let dir = tmpdir("refused-late");
    let cfg = config(&dir);
    let run = RunId(110);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    check_refusable_records_are_late(&mut j, &cfg, run);
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn an_oversized_record_after_a_restart_is_late() {
    let dir = tmpdir("refused-restart");
    let cfg = config(&dir);
    let run = RunId(111);
    let mut j = start(&cfg);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        j.close(run, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.finish(), Ok(()));
    let mut j = start(&cfg);
    check_refusable_records_are_late(&mut j, &cfg, run);
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn an_oversized_record_for_a_run_no_longer_remembered_is_late() {
    let dir = tmpdir("refused-evicted");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    for k in 0..=CLOSED_REMEMBERED as u64 {
        let run = RunId(3000 + k);
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    }
    check_refusable_records_are_late(&mut j, &cfg, RunId(3000));
    assert_eq!(j.finish(), Ok(()));
}

#[test]
fn an_overlong_close_detail_is_cut_and_the_run_closes_incomplete() {
    let dir = tmpdir("long-detail");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let run = RunId(120);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, run, 3);
    let detail = vec![b'd'; MAX_CLOSE_DETAIL + 500];
    let c = j
        .close(run, true, &detail)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        c,
        Closure {
            complete: false,
            dropped: 0,
            coalesced_gaps: 0,
            detail_truncated: true,
            marked: true,
        }
    );
    let s = read(&j, run);
    let close = s
        .records
        .last()
        .and_then(Record::close)
        .unwrap_or_else(|| panic!("no close"));
    assert!(!close.complete);
    assert_eq!(close.detail.len(), MAX_CLOSE_DETAIL);
    let note = format!(" [detail truncated from {} bytes]", MAX_CLOSE_DETAIL + 500);
    assert!(close.detail.ends_with(note.as_bytes()));
    assert!(
        close.detail[..MAX_CLOSE_DETAIL - note.len()]
            .iter()
            .all(|&b| b == b'd')
    );
    let named = naming(&status_lines(&cfg), run);
    assert!(
        named.contains(&format!(
            "CLOSE-DETAIL-TRUNCATED run={run} len={}",
            MAX_CLOSE_DETAIL + 500
        )),
        "{named:?}"
    );
    // The run is closed: what follows is late.
    assert_eq!(j.append(run, Kind::Event, b"x"), Err(Error::LateEvent(run)));
    assert_eq!(j.finish(), Ok(()));
}

/// Late records cycled over more closed runs than are remembered log each
/// run once, ever: after the first line its checked marker stands for it,
/// so no line is repeated and no journal is read again, also after a
/// restart.
#[test]
fn late_records_cycled_over_more_runs_than_remembered_log_each_run_once() {
    let dir = tmpdir("late-cycle");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let n = CLOSED_REMEMBERED as u64 + 1;
    let runs: Vec<RunId> = (0..n).map(|k| RunId(5000 + k)).collect();
    for &run in &runs {
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
        j.close(run, true, b"").unwrap_or_else(|e| panic!("{e}"));
    }
    let open = RunId(4999);
    j.create(open).unwrap_or_else(|e| panic!("{e}"));
    let cycle = |j: &mut Journals, k: u64| -> u64 {
        JOURNAL_READS.with(|r| r.set(0));
        for &run in &runs {
            assert_eq!(
                j.append(run, Kind::Event, b"late"),
                Err(Error::LateEvent(run)),
                "cycle {k}"
            );
        }
        assert_eq!(
            j.append(open, Kind::Event, b"on time"),
            Ok(Appended::Buffered),
            "cycle {k}"
        );
        JOURNAL_READS.with(std::cell::Cell::get)
    };
    let first = cycle(&mut j, 1);
    // Each run is read at most once: here every one, as each late record
    // pushes the next run out of memory.
    assert!(first <= n, "{first} journal reads for {n} runs");
    assert_eq!(cycle(&mut j, 2), 0, "the second cycle read journals");
    assert_eq!(cycle(&mut j, 3), 0, "the third cycle read journals");
    let check = |j: &Journals| {
        let lines = status_lines(&cfg);
        let late = lines
            .iter()
            .filter(|l| l.starts_with("LATE-EVENT "))
            .count();
        assert_eq!(late as u64, n, "LATE-EVENT lines");
        for &run in &runs {
            assert_eq!(late_lines(&cfg, run).len(), 1, "run {run}");
            assert!(j.late_path(run).exists(), "run {run} has no marker");
        }
        assert_eq!(j.failure(), None);
    };
    check(&j);
    assert!(
        j.close(open, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.finish(), Ok(()));
    // After a restart nothing is remembered: the markers alone answer.
    let mut j = start(&cfg);
    let open = RunId(4998);
    j.create(open).unwrap_or_else(|e| panic!("{e}"));
    let cycle = |j: &mut Journals| -> u64 {
        JOURNAL_READS.with(|r| r.set(0));
        for &run in &runs {
            assert_eq!(
                j.append(run, Kind::Event, b"late"),
                Err(Error::LateEvent(run))
            );
        }
        assert_eq!(
            j.append(open, Kind::Event, b"on time"),
            Ok(Appended::Buffered)
        );
        JOURNAL_READS.with(std::cell::Cell::get)
    };
    assert_eq!(cycle(&mut j), 0, "after the restart, a cycle read journals");
    assert_eq!(cycle(&mut j), 0, "after the restart, a cycle read journals");
    check(&j);
    assert!(
        j.close(open, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.finish(), Ok(()));
}

/// A stream of refused records for an open run, more than its bound's worth,
/// grows the status log by a bounded number of lines for that run: the first
/// [`REFUSED_LINES_PER_RUN`] refusals are named one by one, the rest are
/// counted into one coalesced line at close. Every refusal is still a
/// dropped record, the run closes incomplete, and another open run keeps
/// appending.
#[test]
fn a_stream_of_refused_records_grows_the_status_log_by_a_bounded_amount() {
    let dir = tmpdir("refused-stream");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 32 * 1024;
    let mut j = start(&cfg);
    let (noisy, other) = (RunId(110), RunId(111));
    for run in [noisy, other] {
        j.create(run).unwrap_or_else(|e| panic!("{e}"));
    }
    let big = vec![1u8; MAX_PAYLOAD + 1];
    let n: u64 = 1200;
    for k in 0..n {
        let got = if k % 2 == 0 {
            j.append(noisy, Kind::Event, &big)
        } else {
            j.append(noisy, Kind::Gap, b"")
        };
        assert!(
            matches!(got, Err(Error::TooLong(_) | Error::JournalOwnKind(_))),
            "refusal {k}: {got:?}"
        );
        if k % 100 == 0 {
            assert_eq!(
                j.append(other, Kind::Event, b"on time"),
                Ok(Appended::Buffered),
                "other run at refusal {k}"
            );
        }
    }
    assert!(n * (MAX_PAYLOAD as u64) / 2 > cfg.max_run_bytes);
    let line_budget = |lines: &[String]| -> (usize, usize) {
        let named: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains(&format!("run={noisy}")))
            .collect();
        (named.len(), named.iter().map(|l| l.len() + 1).sum())
    };
    // While the run is open: its refused lines, and the one size-bound
    // gap line.
    let open = status_lines(&cfg);
    let refused_lines = open
        .iter()
        .filter(|l| l.starts_with(&format!("RECORD-REFUSED run={noisy} ")))
        .count() as u64;
    assert_eq!(refused_lines, REFUSED_LINES_PER_RUN, "{open:?}");
    let (lines, bytes) = line_budget(&open);
    let bound_lines = usize::try_from(REFUSED_LINES_PER_RUN).unwrap_or(usize::MAX) + 1;
    assert!(lines <= bound_lines, "{lines} lines for the run while open");
    assert!(
        bytes <= bound_lines * 200,
        "{bytes} status bytes for the run"
    );
    assert_eq!(j.failure(), None);
    let c = j.close(noisy, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.complete);
    assert_eq!(c.dropped, n, "every refusal is a dropped record");
    let closed = status_lines(&cfg);
    let unlogged = n - REFUSED_LINES_PER_RUN;
    assert!(
        closed.contains(&format!(
            "RECORD-REFUSED-COALESCED run={noisy} count={unlogged} refused={n}"
        )),
        "{closed:?}"
    );
    // Closing adds the coalesced refusal and gap lines, no more.
    let (lines, bytes) = line_budget(&closed);
    assert!(lines <= bound_lines + 2, "{lines} lines for the run");
    assert!(bytes <= (bound_lines + 2) * 200, "{bytes} status bytes");
    let s = read(&j, noisy);
    let close = s
        .records
        .last()
        .and_then(Record::close)
        .unwrap_or_else(|| panic!("no close"));
    assert_eq!((close.complete, close.dropped), (false, n));
    assert!(s.valid_len <= cfg.max_run_bytes);
    assert_eq!(
        j.append(other, Kind::Event, b"after"),
        Ok(Appended::Buffered)
    );
    assert!(
        j.close(other, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .complete
    );
    assert_eq!(j.failure(), None);
    assert_eq!(j.finish(), Ok(()));
}

/// A run still open at finish has its uncounted refusals named with `open`.
#[test]
fn refusals_not_named_one_by_one_are_counted_at_finish_for_an_open_run() {
    let dir = tmpdir("refused-finish");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let run = RunId(112);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    for _ in 0..5 {
        assert_eq!(
            j.append(run, Kind::Close, b""),
            Err(Error::JournalOwnKind(Kind::Close))
        );
    }
    assert_eq!(j.finish(), Ok(()));
    let lines = status_lines(&cfg);
    let unlogged = 5 - REFUSED_LINES_PER_RUN;
    assert!(
        lines.contains(&format!(
            "RECORD-REFUSED-COALESCED run={run} count={unlogged} refused=5 open"
        )),
        "{lines:?}"
    );
}

/// With a run still open, the status log does not end `EXIT ok`: it names
/// how many runs were left open (review th-zbpdd7).
#[test]
fn a_finish_with_an_open_run_is_not_exit_ok() {
    let dir = tmpdir("exit-open");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    j.create(RunId(7)).expect("create");
    assert_eq!(j.finish(), Ok(()));
    let lines = status_lines(&cfg);
    assert_eq!(lines.last().map(String::as_str), Some("EXIT open runs=1"));
}

/// bn-314e: a flush writes the buffer at once but syncs a journal at most
/// once per `sync_every`; a sync on request syncs at once, and a sync with
/// nothing written since the last is not made. A sync at every flush (2–4
/// ms each in the guest) held the collector to about 100,000 records a
/// second.
#[test]
fn a_flush_writes_at_once_and_syncs_at_most_once_per_interval() {
    let dir = tmpdir("sync-every");
    let mut cfg = config(&dir);
    cfg.sync_every = std::time::Duration::from_secs(3600);
    let mut j = start(&cfg);
    let run = RunId(31);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    let n = events(&mut j, run, 200);
    j.flush_due();
    assert_eq!(j.syncs(), 0, "no sync within the interval");
    assert_eq!(
        count(&read(&j, run), Kind::Event),
        n,
        "every record written"
    );
    assert!(j.sync(run));
    assert_eq!(j.syncs(), 1, "a sync on request");
    assert!(j.sync(run));
    j.flush_due();
    assert_eq!(j.syncs(), 1, "nothing written since: no sync");
    // With the interval run out, the check's flush syncs.
    let dir2 = tmpdir("sync-every-due");
    let mut cfg2 = config(&dir2);
    cfg2.sync_every = std::time::Duration::ZERO;
    let mut j2 = start(&cfg2);
    j2.create(run).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j2, run, 10);
    j2.flush_due();
    assert_eq!(j2.syncs(), 1, "the interval passed: synced");
    j2.flush_due();
    assert_eq!(j2.syncs(), 1, "nothing written since: no sync");
}

/// bn-ut3f: the longest a record waited for its journal's sync, a wait
/// still running included, is taken and starts over.
#[test]
fn the_longest_wait_for_a_sync_is_taken_and_starts_over() {
    use std::time::{Duration, Instant};
    let dir = tmpdir("sync-wait");
    let mut cfg = config(&dir);
    cfg.sync_every = Duration::from_secs(3600);
    let mut j = start(&cfg);
    let run = RunId(32);
    j.create(run).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        j.take_longest_deferral(Instant::now()),
        Duration::ZERO,
        "nothing waits"
    );
    events(&mut j, run, 10);
    j.flush_due();
    assert_eq!(j.syncs(), 0, "written, not synced");
    let later = Instant::now() + Duration::from_millis(300);
    assert!(
        j.take_longest_deferral(later) >= Duration::from_millis(300),
        "a wait still running"
    );
    std::thread::sleep(Duration::from_millis(40));
    assert!(j.sync(run));
    let waited = j.take_longest_deferral(Instant::now());
    assert!(
        waited >= Duration::from_millis(40) && waited < Duration::from_secs(60),
        "the synced records' wait: {waited:?}"
    );
    assert_eq!(
        j.take_longest_deferral(Instant::now()),
        Duration::ZERO,
        "started over"
    );
}

/// The gap a failure gave `run`'s journal, and its events on disk.
fn failure_gap(j: &Journals, run: RunId) -> (Gap, u64) {
    let scan = read(j, run);
    assert_eq!(scan.defect, None, "run {run}");
    let gap = scan
        .records
        .iter()
        .find_map(Record::gap)
        .unwrap_or_else(|| panic!("no gap in {:?}", kinds(&scan)));
    (gap, count(&scan, Kind::Event))
}

/// bn-314e review S3: at a failure, the journal whose own `fsync` failed
/// is cut back to its last sync and counts what it cut, and a healthy
/// journal is written and synced once and keeps every record: those it
/// had synced, those written and not synced, and those still in its buffer
/// (a violation's event among them).
#[test]
fn at_a_failure_only_the_failed_journal_is_cut_and_a_healthy_one_keeps_its_records() {
    let dir = tmpdir("unsynced");
    let mut cfg = config(&dir);
    cfg.sync_every = std::time::Duration::from_secs(3600);
    let mut j = start(&cfg);
    let (bad, good) = (RunId(41), RunId(42));
    j.create(good).unwrap_or_else(|e| panic!("{e}"));
    let synced = events(&mut j, good, 5);
    assert!(j.sync(good));
    let synced_len = file_len(&j, good);
    let written = events(&mut j, good, 200);
    // A pipe takes the write and refuses the `fsync` (EINVAL).
    let (_reader, writer) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    j.adopt(bad, File::from(writer));
    let bad_written = events(&mut j, bad, 7);
    j.flush_due();
    assert_eq!(j.failure(), None, "no sync within the interval");
    assert!(
        file_len(&j, good) > synced_len,
        "the later records were written"
    );
    let buffered = events(&mut j, good, 3);
    assert!(!j.sync(bad));
    assert_eq!(
        j.failure().map(|f| (f.op, f.run)),
        Some((Op::Fsync, Some(bad)))
    );
    let lines = status_lines(&cfg);
    assert!(
        !lines.iter().any(|l| l.starts_with("KEEP-FAIL")),
        "{lines:?}"
    );
    let closure = j.close(good, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !closure.complete,
        "a run open at a failure closes incomplete"
    );
    assert_eq!(closure.dropped, 0);
    let (gap, on_disk) = failure_gap(&j, good);
    assert_eq!(gap.reason, GapReason::JOURNAL_FAILED);
    assert_eq!(gap.count, 0, "the healthy journal lost nothing");
    assert_eq!(
        on_disk,
        synced + written + buffered,
        "the healthy journal keeps its synced, written and buffered records"
    );
    let closure = j.close(bad, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!closure.complete);
    assert_eq!(
        closure.dropped, bad_written,
        "the failed journal's written, unsynced records are counted"
    );
    let lines = status_lines(&cfg);
    assert!(
        lines.contains(&format!("GAP run={good} reason=journal-failed dropped=0")),
        "{lines:?}"
    );
}

/// bn-314e review S3: a failure of a file that is no open journal (here
/// another run's registration) cuts no journal: each open journal is
/// written and synced, keeps every record, and still reads incomplete.
#[test]
fn a_failure_of_another_file_costs_an_open_journal_none_of_its_records() {
    let dir = tmpdir("other-file");
    let mut cfg = config(&dir);
    cfg.sync_every = std::time::Duration::from_secs(3600);
    let mut j = start(&cfg);
    let (good, other) = (RunId(43), RunId(44));
    j.create(good).unwrap_or_else(|e| panic!("{e}"));
    let written = events(&mut j, good, 200);
    j.flush_due();
    let buffered = events(&mut j, good, 3);
    WHOLE_FAULT.with(|f| f.set(Some(("write", None, libc::EIO))));
    let refused = j.put_registration(other, b"registration");
    WHOLE_FAULT.with(|f| f.set(None));
    assert!(refused.is_err());
    assert_eq!(
        j.failure().map(|f| (f.op, f.run)),
        Some((Op::Write, Some(other)))
    );
    let closure = j.close(good, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!closure.complete);
    assert_eq!(closure.dropped, 0);
    let (gap, on_disk) = failure_gap(&j, good);
    assert_eq!(gap.reason, GapReason::JOURNAL_FAILED);
    assert_eq!(gap.count, 0);
    assert_eq!(on_disk, written + buffered, "every record is kept");
}

/// Review of bn-314e: a journal's own record, a close, a release and the
/// finish sync at once, however long `sync_every` is. A pipe takes the
/// write and refuses the `fsync` (`EINVAL`): a sync that was made shows as
/// the journals' failure, and one left to wait for the interval does not.
/// The close's own record is counted on a file, after everything before it
/// was synced.
#[test]
fn an_own_record_a_close_a_release_and_the_finish_sync_at_once_within_the_interval() {
    const RUN: RunId = RunId(61);
    let piped = |name: &str| {
        let dir = tmpdir(name);
        let mut cfg = config(&dir);
        cfg.sync_every = std::time::Duration::from_secs(3600);
        let mut j = start(&cfg);
        let (r, w) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
        j.adopt(RUN, File::from(w));
        events(&mut j, RUN, 3);
        j.flush_due();
        assert_eq!(
            j.failure(),
            None,
            "{name}: a flush within the interval synced"
        );
        (dir, j, r)
    };
    let refused =
        |f: Option<Failure>| f.map(|f| (f.op, f.errno)) == Some((Op::Fsync, libc::EINVAL));

    let (_dir, mut j, _reader) = piped("at-once-own");
    let gap = Gap {
        reason: GapReason::REFUSED,
        count: 1,
    };
    j.gap(RUN, gap).unwrap_or_else(|e| panic!("{e}"));
    assert!(refused(j.failure()), "a gap was not synced at once");

    let (_dir, mut j, _reader) = piped("at-once-close");
    let closure = j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        refused(j.failure()),
        "a close did not sync the run's records"
    );
    assert!(!closure.complete);

    let (_dir, mut j, _reader) = piped("at-once-release");
    assert!(j.release(RUN).is_err(), "a release did not sync");
    assert!(refused(j.failure()));

    let (_dir, j, _reader) = piped("at-once-finish");
    assert!(
        refused(j.finish().err()),
        "the finish did not sync an open run's records"
    );

    // The close's own record, with nothing before it left to sync.
    let dir = tmpdir("at-once-close-record");
    let mut cfg = config(&dir);
    cfg.sync_every = std::time::Duration::from_secs(3600);
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 3);
    assert!(j.sync(RUN));
    let before = j.syncs();
    let closure = j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(closure.complete);
    assert_eq!(j.syncs(), before + 1, "the close record was not synced");
}

// ---- closed marks (bn-2wci) ----

/// The path of `run`'s closed mark in `cfg`'s journal directory.
fn mark_path(cfg: &Config, run: RunId) -> PathBuf {
    cfg.dir.join(format!("run-{run}.closed"))
}

/// `run`'s closed mark as the gate and recovery read it.
fn mark_of(cfg: &Config, run: RunId) -> ClosedMark {
    let dir = open_dir(&cfg.dir).unwrap_or_else(|e| panic!("{e}"));
    closed_mark_at(&dir, run, nix::unistd::geteuid().as_raw()).0
}

/// Writes `text` as `run`'s closed mark, mode 0600, as a person or a
/// fault could leave one.
fn plant_mark(cfg: &Config, run: RunId, text: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let p = mark_path(cfg, run);
    let _ = std::fs::remove_file(&p);
    std::fs::write(&p, text).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
}

/// A closed journal gets its mark at its close, which names the journal's
/// length and its `CLOSE`'s offset and number, and reads back as that
/// `CLOSE` with only the `CLOSE`'s bytes read, whatever the journal's size.
#[test]
fn a_close_marks_its_journal_and_the_mark_reads_its_close_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("mark");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 2000);
    let closure = j
        .close(RUN, true, b"basis=x")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(closure.marked && closure.complete, "{closure:?}");
    let len = file_len(&j, RUN);
    let s = read(&j, RUN);
    let last = s.records.last().unwrap_or_else(|| panic!("no records"));
    let at = len - record_len(last.payload.len()) as u64;
    let text = std::fs::read_to_string(mark_path(&cfg, RUN)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        text,
        format!("PPCLS1 run={RUN} len={len} at={at} jseq={}\n", last.jseq)
    );
    let mode = std::fs::metadata(mark_path(&cfg, RUN))
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    JOURNAL_BYTES.with(|n| n.set(0));
    let (mark, bytes) = closed_mark_at(
        &open_dir(&cfg.dir).unwrap_or_else(|e| panic!("{e}")),
        RUN,
        nix::unistd::geteuid().as_raw(),
    );
    assert_eq!(
        mark,
        ClosedMark::Closed(last.close().unwrap_or_else(|| panic!("no CLOSE")))
    );
    let close_len = record_len(last.payload.len()) as u64;
    assert_eq!(JOURNAL_BYTES.with(std::cell::Cell::get), close_len);
    assert_eq!(bytes, close_len + text.len() as u64);
    assert!(len > 200_000, "a journal of {len} bytes, read {bytes}");
    // A run with no mark reads unmarked.
    assert_eq!(mark_of(&cfg, RunId(99)), ClosedMark::Unmarked);
}

/// Plant: the mark comes only after the `CLOSE` is synced. A close whose
/// sync fails, or after a failure, or whose `CLOSE` the bound kept out,
/// leaves no mark; a mark written before the sync would be on disk here.
#[test]
fn no_mark_without_a_synced_close() {
    // The CLOSE written and its fsync failed: a pipe takes the write and
    // refuses the fsync (EINVAL).
    let dir = tmpdir("mark-unsynced");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let other = RunId(0x2b);
    j.create(other).unwrap_or_else(|e| panic!("{e}"));
    let (_reader, writer) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    j.adopt(RUN, File::from(writer));
    let closure = j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!closure.marked && !closure.complete, "{closure:?}");
    assert_eq!(j.failure().map(|f| f.op), Some(Op::Fsync));
    assert!(
        !mark_path(&cfg, RUN).exists(),
        "a mark for a CLOSE that was not synced"
    );
    // Another run closed after that failure gets no mark either, though
    // its own CLOSE may have reached the disk.
    let closure = j.close(other, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(!closure.marked);
    assert!(!mark_path(&cfg, other).exists());

    // A CLOSE the size bound kept out (OVERFLOW) is not in the journal:
    // resumes fill it to the bound first.
    let dir = tmpdir("mark-overflow");
    let mut cfg = config(&dir);
    cfg.max_run_bytes = 2 * TAIL_ROOM;
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 1000);
    j.flush_all();
    drop(j);
    for _ in 0..300 {
        let mut j = start(&cfg);
        let _ = j.resume(RUN).unwrap_or_else(|e| panic!("{e}"));
        drop(j);
    }
    let mut j = start(&cfg);
    let _ = j.resume(RUN).unwrap_or_else(|e| panic!("{e}"));
    let closure = j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        status_lines(&cfg).contains(&format!("OVERFLOW run={RUN} kind=Close")),
        "the bound kept the CLOSE out"
    );
    assert_ne!(kinds(&read(&j, RUN)).last(), Some(&Kind::Close));
    assert!(!closure.marked, "{closure:?}");
    assert!(!mark_path(&cfg, RUN).exists());
}

/// A mark that cannot be written is not the journals' failure and names
/// no run in the status log: the journal stays unmarked, and later runs
/// close complete and marked.
#[test]
fn a_mark_that_cannot_be_written_fails_nothing() {
    let dir = tmpdir("mark-fault");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    for step in ["create", "write", "rename", "syncdir"] {
        j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
        events(&mut j, RUN, 3);
        WHOLE_FAULT.with(|f| f.set(Some((step, Some("run-000000000000002a.closed"), libc::EIO))));
        let closure = j.close(RUN, true, b"");
        WHOLE_FAULT.with(|f| f.set(None));
        let closure = closure.unwrap_or_else(|e| panic!("{e}"));
        assert!(closure.complete && !closure.marked, "{step}: {closure:?}");
        assert_eq!(j.failure(), None, "{step}");
        assert!(naming(&status_lines(&cfg), RUN).is_empty(), "{step}");
        // The mark the failed step may have left (past the rename) is
        // removed for the next round.
        let _ = std::fs::remove_file(j.path(RUN));
        let _ = std::fs::remove_file(mark_path(&cfg, RUN));
        let _ = std::fs::remove_file(cfg.dir.join("run-000000000000002a.closed.tmp"));
    }
    // Counted, for the service to say (review F8 of bn-2wci's Mythos
    // review): four marks not written, the last at the rename's sync.
    assert_eq!(
        j.unwritten_marks(),
        (4, Some((RUN, Op::SyncDir, libc::EIO)))
    );
    j.create(RunId(1)).unwrap_or_else(|e| panic!("{e}"));
    let closure = j
        .close(RunId(1), true, b"")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(closure.complete && closure.marked, "{closure:?}");
}

/// Plant: a mark without a `CLOSE` it can find never reads closed. Each
/// of these is [`ClosedMark::Bad`]: a mark beside a journal with no
/// `CLOSE`, at the offset of another record, with another length, after
/// which the journal grew, not well-formed, not the service's private
/// file, or a link; and a mark whose journal is gone.
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one planted mark after another, each checked"
)]
fn a_mark_that_does_not_match_its_journal_is_bad() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("mark-bad");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    // By the check's code, not the wording (review F5 of bn-2wci's
    // Mythos review); a record's defect only as a Record.
    let bad = |cfg: &Config, run: RunId, want: MarkFault| match mark_of(cfg, run) {
        ClosedMark::Bad(fault, why) => {
            let same = match (fault, want) {
                (MarkFault::Record(_), MarkFault::Record(_)) => true,
                (f, w) => f == w,
            };
            assert!(same, "{run}: {fault:?}, not {want:?}: {why}");
        }
        m => panic!("{run}: {m:?}, not bad"),
    };
    let any_record = MarkFault::Record(Defect::Short);
    let line = |run: RunId, len: u64, at: u64, jseq: u64| {
        format!("PPCLS1 run={run} len={len} at={at} jseq={jseq}\n")
    };

    // An open journal, no CLOSE: a mark at its last record's offset.
    let open = RunId(1);
    j.create(open).unwrap_or_else(|e| panic!("{e}"));
    j.append(open, Kind::Event, &[0; 16])
        .unwrap_or_else(|e| panic!("{e}"));
    j.append(open, Kind::Event, &[0; 16])
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(j.sync(open));
    let len = file_len(&j, open);
    let rec = record_len(16) as u64;
    plant_mark(&cfg, open, &line(open, len, len - rec, 1));
    bad(&cfg, open, MarkFault::NotClose);
    // The same with the record's number wrong, and with the length of a
    // record a CLOSE cannot have.
    plant_mark(&cfg, open, &line(open, len, len - rec, 0));
    assert_eq!(
        mark_of(&cfg, open),
        ClosedMark::Bad(
            MarkFault::Record(Defect::Sequence { want: 0, got: 1 }),
            format!("no CLOSE at {}: Sequence {{ want: 0, got: 1 }}", len - rec)
        )
    );
    // Both records at once, and a length no CLOSE has.
    plant_mark(&cfg, open, &line(open, len, 0, 0));
    bad(&cfg, open, MarkFault::NotOneRecord);
    plant_mark(&cfg, open, &line(open, len, len - 8, 1));
    bad(&cfg, open, MarkFault::NotWellFormed);
    // A mark with no journal behind it yet.
    let none = RunId(2);
    plant_mark(&cfg, none, &line(none, 48, 0, 0));
    bad(&cfg, none, MarkFault::JournalUnreadable);

    // A closed journal: its mark is right, then planted wrong.
    let shut = RunId(3);
    j.create(shut).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, shut, 5);
    assert!(
        j.close(shut, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .marked
    );
    let right = std::fs::read_to_string(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(mark_of(&cfg, shut), ClosedMark::Closed(_)));
    let len = file_len(&j, shut);
    let s = read(&j, shut);
    let close = s.records.last().unwrap_or_else(|| panic!("no records"));
    let at = len - record_len(close.payload.len()) as u64;
    plant_mark(&cfg, shut, &line(shut, len + 8, at, close.jseq));
    bad(&cfg, shut, MarkFault::Length);
    plant_mark(&cfg, shut, &line(shut, len, at - 8, close.jseq));
    bad(&cfg, shut, any_record);
    plant_mark(&cfg, shut, &right.replace("PPCLS1", "PPCLS2"));
    bad(&cfg, shut, MarkFault::NotWellFormed);
    plant_mark(&cfg, shut, right.trim_end());
    bad(&cfg, shut, MarkFault::NotWellFormed);
    plant_mark(
        &cfg,
        shut,
        &right.replace(&format!("{shut}"), &format!("{open}")),
    );
    bad(&cfg, shut, MarkFault::NotWellFormed);
    plant_mark(&cfg, shut, &format!("{right}{right}"));
    bad(&cfg, shut, MarkFault::NotWellFormed);
    plant_mark(&cfg, shut, &right.replace(" len=", " len=+"));
    bad(&cfg, shut, MarkFault::NotWellFormed);
    // Others can write it.
    plant_mark(&cfg, shut, &right);
    std::fs::set_permissions(
        mark_path(&cfg, shut),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    bad(&cfg, shut, MarkFault::MarkUnreadable);
    // A link to a mark that matches.
    std::fs::remove_file(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = cfg.dir.join("elsewhere");
    plant_mark(&cfg, RunId(4), &right);
    std::fs::rename(mark_path(&cfg, RunId(4)), &elsewhere).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere, mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    bad(&cfg, shut, MarkFault::MarkUnreadable);
    std::fs::remove_file(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    // Its right mark, and then the journal grew past its CLOSE.
    plant_mark(&cfg, shut, &right);
    assert!(matches!(mark_of(&cfg, shut), ClosedMark::Closed(_)));
    {
        use std::io::Write as _;
        let mut f = OpenOptions::new()
            .append(true)
            .open(j.path(shut))
            .unwrap_or_else(|e| panic!("{e}"));
        f.write_all(&[0; 8]).unwrap_or_else(|e| panic!("{e}"));
    }
    bad(&cfg, shut, MarkFault::Length);
    // Cut back by the CLOSE's last 8 bytes (a torn CLOSE), with its
    // right mark, and with a mark of that length, which no CLOSE has.
    std::fs::OpenOptions::new()
        .write(true)
        .open(j.path(shut))
        .and_then(|f| f.set_len(len - 8))
        .unwrap_or_else(|e| panic!("{e}"));
    plant_mark(&cfg, shut, &right);
    bad(&cfg, shut, MarkFault::Length);
    plant_mark(&cfg, shut, &line(shut, len - 8, at, close.jseq));
    bad(&cfg, shut, MarkFault::NotWellFormed);
    // And a CLOSE of the right length whose last bytes are not the
    // CLOSE's.
    {
        use std::os::unix::fs::FileExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .open(j.path(shut))
            .and_then(|f| f.write_all_at(&[0xff; 8], len - 8))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    plant_mark(&cfg, shut, &right);
    bad(&cfg, shut, any_record);
}

/// Plant (review F5 of bn-2wci's Mythos review): the sequence check and
/// the one-record check of a mark are each the only thing between a bad
/// mark and "closed". A mark that names the run's real `CLOSE` with
/// another sequence number, and a mark whose bytes are the real `CLOSE`
/// and a whole record of the run after it, are each bad, by the result
/// first and then by the check's code.
#[test]
fn a_close_with_another_number_or_a_record_after_it_is_bad() {
    let dir = tmpdir("mark-seq-one");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let shut = RunId(3);
    j.create(shut).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, shut, 5);
    assert!(
        j.close(shut, true, b"")
            .unwrap_or_else(|e| panic!("{e}"))
            .marked
    );
    assert!(matches!(mark_of(&cfg, shut), ClosedMark::Closed(_)));
    let len = file_len(&j, shut);
    let s = read(&j, shut);
    let close = s.records.last().unwrap_or_else(|| panic!("no records"));
    let at = len - record_len(close.payload.len()) as u64;
    for n in [close.jseq + 1, close.jseq - 1] {
        plant_mark(
            &cfg,
            shut,
            &format!("PPCLS1 run={shut} len={len} at={at} jseq={n}\n"),
        );
        match mark_of(&cfg, shut) {
            ClosedMark::Bad(MarkFault::Record(Defect::Sequence { want, got }), _) => {
                assert_eq!((want, got), (n, close.jseq));
            }
            m => panic!("jseq {n}: {m:?}, not bad by its number"),
        }
    }
    // A whole record of the run after its CLOSE, and a mark over both.
    let mut more = Vec::new();
    encode(&mut more, close.jseq + 1, shut, Kind::Event, &[0; 16]);
    {
        use std::io::Write as _;
        let mut f = OpenOptions::new()
            .append(true)
            .open(j.path(shut))
            .unwrap_or_else(|e| panic!("{e}"));
        f.write_all(&more).unwrap_or_else(|e| panic!("{e}"));
    }
    let longer = len + more.len() as u64;
    plant_mark(
        &cfg,
        shut,
        &format!(
            "PPCLS1 run={shut} len={longer} at={at} jseq={}\n",
            close.jseq
        ),
    );
    match mark_of(&cfg, shut) {
        ClosedMark::Bad(MarkFault::NotOneRecord, _) => {}
        m => panic!("a CLOSE and a record after it: {m:?}, not bad as more than one record"),
    }
}

/// Review F4 of bn-2wci's Mythos review: the mark's write begins only
/// once the `CLOSE`'s sync was counted, at a close; and, in the
/// backfill, only once it synced the journal. No test of the files after
/// the fact sees the order: only a power loss between the two would.
#[test]
fn a_mark_is_begun_only_after_its_journal_is_synced() {
    let dir = tmpdir("mark-order");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 20);
    assert!(j.sync(RUN));
    let before = j.syncs();
    WHOLE_BEGUN.with(|c| c.borrow_mut().clear());
    let closure = j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    assert!(closure.marked, "{closure:?}");
    let begun = WHOLE_BEGUN.with(|c| c.borrow().clone());
    let mark: Vec<_> = begun.iter().filter(|w| w.0.ends_with(".closed")).collect();
    assert_eq!(mark.len(), 1, "{begun:?}");
    assert_eq!(
        mark[0].1,
        before + 1,
        "the close's mark was begun before the CLOSE's sync was counted: {begun:?}"
    );

    let shut = RunId(5);
    j.create(shut).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, shut, 7);
    assert!(
        j.close(shut, true, b"basis")
            .unwrap_or_else(|e| panic!("{e}"))
            .marked
    );
    std::fs::remove_file(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    let s = read(&j, shut);
    WHOLE_BEGUN.with(|c| c.borrow_mut().clear());
    BACKFILL_SYNCS.with(|c| c.set(0));
    assert_eq!(j.mark_closed(shut, &s), Ok(true));
    let begun = WHOLE_BEGUN.with(|c| c.borrow().clone());
    let mark: Vec<_> = begun.iter().filter(|w| w.0.ends_with(".closed")).collect();
    assert_eq!(mark.len(), 1, "{begun:?}");
    assert_eq!(
        mark[0].2, 1,
        "the backfill's mark was begun before it synced the journal: {begun:?}"
    );
}

/// Review F3 of bn-2wci's Mythos review: the backfill writes no mark its
/// own reader refuses. A journal whose `CLOSE` holds a detail longer
/// than `close` writes (2,000 bytes; a `CLOSE` past `MAX_CLOSE_RECORD`)
/// reads closed whole, gets no mark, and so stays closed to a whole read
/// rather than open for good by a mark no reader takes.
#[test]
fn a_close_longer_than_a_mark_can_name_is_not_marked() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tmpdir("mark-long-close");
    let cfg = config(&dir);
    let j = start(&cfg);
    let run = RunId(0x77);
    let mut bytes = Vec::new();
    encode(&mut bytes, 0, run, Kind::Event, &[0; 16]);
    let mut close = vec![0_u8; 16];
    close[0] = 1;
    close.extend_from_slice(&[b'x'; 2000]);
    encode(&mut bytes, 1, run, Kind::Close, &close);
    assert!(bytes.len() > MAX_CLOSE_RECORD + record_len(16));
    let path = cfg.dir.join(format!("run-{run}.journal"));
    std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let s = read(&j, run);
    assert!(s.records.last().and_then(Record::close).is_some(), "{s:?}");
    assert_eq!(Journals::to_mark(run, &s), None);
    assert_eq!(j.mark_closed(run, &s), Ok(false));
    assert_eq!(mark_of(&cfg, run), ClosedMark::Unmarked);
    // A closed journal of the longest CLOSE close writes is marked.
    let mut bytes = Vec::new();
    encode(&mut bytes, 0, run, Kind::Event, &[0; 16]);
    let mut close = vec![0_u8; 16];
    close[0] = 1;
    close.extend_from_slice(&vec![b'x'; MAX_CLOSE_DETAIL]);
    encode(&mut bytes, 1, run, Kind::Close, &close);
    std::fs::write(&path, &bytes).unwrap_or_else(|e| panic!("{e}"));
    let s = read(&j, run);
    assert_eq!(j.mark_closed(run, &s), Ok(true));
    assert!(matches!(mark_of(&cfg, run), ClosedMark::Closed(_)));
    j.finish().unwrap_or_else(|e| panic!("{e:?}"));
}

/// A closed journal with no mark (an earlier version's, or one a crash
/// kept from its mark) is marked by `mark_closed` from its whole read,
/// and the mark then reads as its `CLOSE`. A journal that does not end
/// with a `CLOSE`, or has bytes after it, is not marked.
#[test]
fn a_closed_journal_with_no_mark_is_marked_from_its_whole_read() {
    let dir = tmpdir("mark-backfill");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    let shut = RunId(5);
    j.create(shut).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, shut, 7);
    assert!(
        j.close(shut, true, b"basis")
            .unwrap_or_else(|e| panic!("{e}"))
            .marked
    );
    let written = std::fs::read_to_string(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    std::fs::remove_file(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(mark_of(&cfg, shut), ClosedMark::Unmarked);
    let s = j
        .read_run(shut)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("none"));
    assert_eq!(j.mark_closed(shut, &s), Ok(true));
    assert_eq!(
        std::fs::read_to_string(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}")),
        written,
        "the mark recovery writes is the close's"
    );
    assert!(matches!(mark_of(&cfg, shut), ClosedMark::Closed(_)));

    let open = RunId(6);
    j.create(open).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, open, 3);
    assert!(j.sync(open));
    let s = j
        .read_run(open)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("none"));
    assert_eq!(j.mark_closed(open, &s), Ok(false));
    assert!(!mark_path(&cfg, open).exists());

    // A CLOSE with a torn tail after it.
    std::fs::remove_file(mark_path(&cfg, shut)).unwrap_or_else(|e| panic!("{e}"));
    {
        use std::io::Write as _;
        let mut f = OpenOptions::new()
            .append(true)
            .open(j.path(shut))
            .unwrap_or_else(|e| panic!("{e}"));
        f.write_all(&[0x50; 5]).unwrap_or_else(|e| panic!("{e}"));
    }
    let s = j
        .read_run(shut)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("none"));
    assert_eq!(j.mark_closed(shut, &s), Ok(false));
    assert!(!mark_path(&cfg, shut).exists());
}

/// A journal larger than the evaluator reads holds no mark, and gets
/// none from its whole read, though it ends with its `CLOSE` where the
/// mark says (review th-24ba2p). One of exactly that bound does.
#[test]
fn a_journal_past_the_evaluators_bound_is_not_closed_by_a_mark() {
    use std::os::unix::fs::FileExt as _;
    let max = super::super::evaluate::MAX_JOURNAL_BYTES;
    let dir = tmpdir("mark-big");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 3);
    assert!(
        j.close(RUN, true, b"basis")
            .unwrap_or_else(|e| panic!("{e}"))
            .marked
    );
    let s = read(&j, RUN);
    let last = s
        .records
        .last()
        .unwrap_or_else(|| panic!("no records"))
        .clone();
    let close = record_len(last.payload.len());
    let bytes = std::fs::read(j.path(RUN)).unwrap_or_else(|e| panic!("{e}"));
    let tail = bytes[bytes.len() - close..].to_vec();
    for (len, holds) in [(max, true), (max + 1, false)] {
        // A sparse journal of `len` bytes ending with the CLOSE.
        let f = OpenOptions::new()
            .write(true)
            .open(j.path(RUN))
            .unwrap_or_else(|e| panic!("{e}"));
        f.set_len(0).unwrap_or_else(|e| panic!("{e}"));
        let at = len - close as u64;
        f.write_all_at(&tail, at).unwrap_or_else(|e| panic!("{e}"));
        plant_mark(
            &cfg,
            RUN,
            &format!("PPCLS1 run={RUN} len={len} at={at} jseq={}\n", last.jseq),
        );
        match mark_of(&cfg, RUN) {
            ClosedMark::Closed(_) if holds => {}
            ClosedMark::Bad(_, why) if !holds => {
                assert!(why.contains(&format!("past the {max}")), "{why}");
            }
            m => panic!("{len}: {m:?}"),
        }
        // Its whole read, as recovery would have it: the backfill marks
        // it only within the bound.
        std::fs::remove_file(mark_path(&cfg, RUN)).unwrap_or_else(|e| panic!("{e}"));
        let whole = Scan {
            records: vec![last.clone()],
            valid_len: len,
            tail_len: 0,
            defect: None,
        };
        assert_eq!(j.mark_closed(RUN, &whole), Ok(holds), "{len}");
        assert_eq!(mark_path(&cfg, RUN).exists(), holds, "{len}");
        if holds {
            assert!(matches!(mark_of(&cfg, RUN), ClosedMark::Closed(_)));
            std::fs::remove_file(mark_path(&cfg, RUN)).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

/// `first_record` reads the first record alone.
#[test]
fn the_first_record_is_read_alone() {
    let dir = tmpdir("first-record");
    let cfg = config(&dir);
    let mut j = start(&cfg);
    j.create(RUN).unwrap_or_else(|e| panic!("{e}"));
    j.append(RUN, Kind::Open, b"open")
        .unwrap_or_else(|e| panic!("{e}"));
    events(&mut j, RUN, 500);
    j.close(RUN, true, b"").unwrap_or_else(|e| panic!("{e}"));
    JOURNAL_BYTES.with(|n| n.set(0));
    let r = j
        .first_record(RUN)
        .unwrap_or_else(|| panic!("no first record"));
    assert_eq!(
        (r.kind, r.jseq, r.payload.as_slice()),
        (Kind::Open, 0, &b"open"[..])
    );
    assert_eq!(
        JOURNAL_BYTES.with(std::cell::Cell::get),
        record_len(4) as u64
    );
    assert_eq!(j.first_record(RunId(77)), None);
}

/// bn-389u, with the real limit, no fault injected: in a child whose
/// descriptors are all taken, a new run's journal and registration fail
/// with `EMFILE` and are [`Error::NoDescriptor`], the journals have not
/// failed, nothing of the run is on disk, and once a descriptor is free
/// both are made.
#[test]
fn with_every_descriptor_taken_a_new_run_is_not_a_journal_failure() {
    let dir = tmpdir("nofd-real");
    let cfg = config(&dir);
    let jdir = cfg.dir.clone();
    // SAFETY: the child runs only this process's own code and ends with
    // _exit; it uses no lock the harness's other threads may hold but
    // the allocator's, as the other forking tests here do.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let code = std::panic::catch_unwind(|| {
            let mut j = start(&cfg);
            let run = RunId(0x99);
            // Take every descriptor left.
            let mut held = Vec::new();
            while let Ok(fd) = nix::unistd::dup(std::io::stdin()) {
                held.push(fd);
            }
            let reg = j.put_registration(run, b"registration");
            let journal = j.create(run);
            let ok = matches!(
                reg,
                Err(Error::NoDescriptor {
                    errno: libc::EMFILE,
                    ..
                })
            ) && matches!(
                journal,
                Err(Error::NoDescriptor {
                    errno: libc::EMFILE,
                    ..
                })
            ) && j.failure().is_none();
            drop(held.pop());
            let made = j.put_registration(run, b"registration").is_ok() && j.create(run).is_ok();
            i32::from(!(ok && made))
        })
        .unwrap_or(2);
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    let mut st = 0;
    // SAFETY: our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut st, 0) }, pid);
    assert!(libc::WIFEXITED(st), "{st:#x}");
    assert_eq!(libc::WEXITSTATUS(st), 0, "the child's checks failed");
    assert!(jdir.join("run-0000000000000099.journal").exists());
}

/// bn-1q17: a memfd is on a kernel-internal tmpfs mount that no mountinfo
/// lists; `sensor_name` names it by its `st_dev`, which there is the
/// superblock's, so the name does not repeat. A pipe, on pipefs, also
/// missing from mountinfo, is still an error.
#[test]
fn a_memfd_is_named_by_its_st_dev_and_a_pipe_is_refused() {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let fd = nix::sys::memfd::memfd_create(c"sensor-name", nix::sys::memfd::MFdFlags::MFD_CLOEXEC)
        .expect("memfd_create");
    let f = File::from(fd);
    assert!(
        sensor_device(f.as_fd()).is_err(),
        "the memfd's mount is in mountinfo: the case tests nothing"
    );
    let name = sensor_name(f.as_fd()).expect("the memfd's name");
    let m = f.metadata().expect("fstat");
    assert_eq!((name.dev, name.ino), (m.dev(), m.ino()));
    assert!(!name.repeats());
    let (r, _w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
    let e = sensor_name(r.as_fd()).expect_err("a pipe was named");
    assert!(e.to_string().contains("mountinfo"), "{e}");
}

/// bn-axz3: the inode number of a name is `fdinfo`'s `ino:` line, and an
/// `fdinfo` without one (before Linux 5.14) gives none.
#[test]
fn the_kernels_inode_number_is_fdinfos_and_nothing_stands_in_for_it() {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let info = "pos:\t0\nflags:\t012100000\nmnt_id:\t31\nino:\t9223372036854776082\n";
    assert_eq!(kernel_ino(info).expect("a line"), 9_223_372_036_854_776_082);
    let before = "pos:\t0\nflags:\t012100000\nmnt_id:\t31\n";
    let dir = tmpdir("kernel-ino");
    let path = dir.join("f");
    std::fs::write(&path, "").expect("write");
    let f = File::open(&path).expect("open");
    let m = f.metadata().expect("fstat");
    // The test's filesystem gives one number for both.
    assert_eq!(sensor_name(f.as_fd()).expect("the name").ino, m.ino());
    // The name takes the line's number, and without the line there is none.
    let by = |text: &str| sensor_name_by(f.as_fd(), || Ok(text.to_owned()));
    assert_eq!(by(info).expect("the name").ino, 9_223_372_036_854_776_082);
    for none in [before, "ino:\t\n", ""] {
        let e = by(none).expect_err("a name without the kernel's number");
        assert!(e.to_string().contains("needs Linux 5.14 or later"), "{e}");
    }
    // A directory that is no procfs, though it answers with a line; and a
    // directory of procfs that is not its root.
    let fake = dir.join("proc");
    let at = fake.join("thread-self/fdinfo");
    std::fs::create_dir_all(&at).expect("mkdir");
    let n = std::os::fd::AsRawFd::as_raw_fd(&f);
    std::fs::write(at.join(n.to_string()), "ino:\t7\n").expect("the fake fdinfo");
    for not in [fake.as_path(), Path::new("/proc/sys")] {
        let e = fdinfo_in(not, f.as_fd()).expect_err("no procfs root");
        assert!(e.to_string().contains("is not the root of a procfs"), "{e}");
    }
    let e = fdinfo_in(&dir.join("none"), f.as_fd()).expect_err("no /proc");
    assert!(e.to_string().contains("cannot be read from"), "{e}");
}

/// bn-axz3: with the procfs of a PID namespace this process is not in at
/// `/proc`, a file is not named: its number is not read from another
/// process's descriptor of that number, nor taken from `stat(2)`. The
/// process that is in it names the same file there; and, once a directory
/// is mounted over its `fdinfo`, no longer: a number written there is not
/// taken (independent review F5).
#[test]
fn a_procfs_of_another_pid_namespace_names_no_file() {
    use std::os::fd::AsFd as _;
    let dir = File::open("/sys/fs/cgroup").expect("open /sys/fs/cgroup");
    let here = sensor_name(dir.as_fd()).expect("named here");
    // What is mounted over the inner process's fdinfo: a number for `dir`.
    let fake = tmpdir("over-fdinfo");
    let n = std::os::fd::AsRawFd::as_raw_fd(&dir);
    std::fs::write(fake.join(n.to_string()), "ino:\t7\n").expect("the false fdinfo");
    let over = std::ffi::CString::new(fake.as_os_str().as_encoded_bytes()).expect("a path");
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
    let said = |who: &str, dir: &File| match sensor_name(dir.as_fd()) {
        Ok(n) => format!("{who} ok {} {}\n", n.dev, n.ino),
        Err(e) => format!("{who} err {e}\n"),
    };
    // SAFETY: the child and its child make system calls, write their lines
    // and _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        drop(r);
        let mut w = File::from(w);
        let mut say = |l: &str| {
            let _ = io::Write::write_all(&mut w, l.as_bytes());
        };
        // SAFETY: unshare, fork, mount and waitpid with live arguments; each
        // process ends with _exit.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID) != 0 {
                say(&format!("unshare {}\n", io::Error::last_os_error()));
                libc::_exit(0);
            }
            let inner = libc::fork();
            if inner == 0 {
                let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
                if libc::mount(
                    c"proc".as_ptr(),
                    c"/proc".as_ptr(),
                    c"proc".as_ptr(),
                    flags,
                    std::ptr::null(),
                ) != 0
                {
                    say(&format!("mount {}\n", io::Error::last_os_error()));
                } else {
                    say(&said("inside", &dir));
                    if libc::mount(
                        over.as_ptr(),
                        c"/proc/thread-self/fdinfo".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                    {
                        say(&format!("bind {}\n", io::Error::last_os_error()));
                    } else {
                        say(&said("covered", &dir));
                    }
                }
                libc::_exit(0);
            }
            libc::waitpid(inner, std::ptr::null_mut(), 0);
        }
        say(&said("outside", &dir));
        // SAFETY: end the forked child without running the parent's exits.
        unsafe { libc::_exit(0) };
    }
    drop(w);
    let mut text = String::new();
    let _ = io::Read::read_to_string(&mut File::from(r), &mut text);
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "the case tests nothing: {text}");
    assert_eq!(lines[0], format!("inside ok {} {}", here.dev, here.ino));
    assert!(
        lines[1].starts_with("covered err ") && lines[1].contains("something is mounted over it"),
        "{text}"
    );
    assert!(
        lines[2].starts_with("outside err ")
            && lines[2].contains("it is the procfs of another PID namespace"),
        "{text}"
    );
}

/// bn-1q17, independent review F2: the filesystems whose `st_dev` a file
/// missing from mountinfo is named by. btrfs and overlayfs give `stat(2)` a
/// device that is not the superblock's, so naming by it fails open in
/// `guard::protect`; they and anything unknown stay out (plant RP1 adds
/// btrfs and fails this).
#[test]
fn only_filesystems_whose_st_dev_is_the_superblocks_fall_back_to_st_dev() {
    for (magic, fs) in [
        (0x0102_1994, "tmpfs"),
        (0x9584_58f6, "hugetlbfs"),
        (0x6367_7270, "cgroup2"),
        (0xef53, "ext4"),
        (0x5846_5342, "xfs"),
        (0xf2f5_2010, "f2fs"),
    ] {
        assert!(st_dev_is_superblock(magic), "{fs} ({magic:#x}) is refused");
    }
    for (magic, fs) in [
        (0x9123_683e, "btrfs"),
        (0x794c_7630, "overlayfs"),
        (0xca45_1a4e, "bcachefs"),
        (0x00c3_6400, "ceph"),
        (0x6969, "nfs"),
        (0x0102_1997, "9p"),
        (0x6573_5546, "fuse"),
        (0, "unknown"),
    ] {
        assert!(
            !st_dev_is_superblock(magic),
            "{fs} ({magic:#x}) falls back to st_dev"
        );
    }
}

/// bn-1q17, independent review F1 (the reviewer's R3): a cgroup directory
/// opened in one mount namespace and named in another, as the service names
/// the run cgroup's directory a launcher in its own mount namespace passes
/// it. Its mount is not in the other namespace's mountinfo; cgroup2's
/// `st_dev` is the superblock's, so it is named by it, as here. At
/// 74c07a6e this was an error and admission refused every such run.
#[test]
fn a_cgroup_directory_from_another_mount_namespace_is_named() {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;
    let dir = File::open("/sys/fs/cgroup").expect("open /sys/fs/cgroup");
    let here = sensor_name(dir.as_fd()).expect("named here");
    assert_eq!(here.dev, dir.metadata().expect("fstat").dev());
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
    // SAFETY: the child makes system calls, writes one line and _exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        drop(r);
        let mut w = File::from(w);
        // SAFETY: unshare with flags only.
        let line = if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
            format!("unshare {}", io::Error::last_os_error())
        } else if sensor_device(dir.as_fd()).is_ok() {
            "still in mountinfo".to_owned()
        } else {
            match sensor_name(dir.as_fd()) {
                Ok(n) => format!("ok {} {} {}", n.dev, n.ino, n.st_dev),
                Err(e) => format!("err {e}"),
            }
        };
        let _ = io::Write::write_all(&mut w, line.as_bytes());
        // SAFETY: end the forked child without running the parent's exits.
        unsafe { libc::_exit(0) };
    }
    drop(w);
    let mut line = String::new();
    let _ = io::Read::read_to_string(&mut File::from(r), &mut line);
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    assert!(
        !line.starts_with("unshare") && line != "still in mountinfo",
        "the case tests nothing: {line}"
    );
    assert_eq!(
        line,
        format!("ok {} {} {}", here.dev, here.ino, here.st_dev),
        "the cgroup directory was not named in another mount namespace"
    );
}

/// bn-3ckf: a btrfs file is named by its `st_dev` (its subvolume's
/// device) and its subvolume's ID above it when the sensor reads
/// subvolumes, without a mountinfo lookup; by its superblock, a name that
/// repeats and says why, when it does not; not at all when that cannot be
/// told. Other filesystems are as before, and neither the sensor's answer
/// nor a subvolume is asked for them.
#[test]
fn a_btrfs_file_is_named_by_its_subvolume_only_when_the_sensor_reads_subvolumes() {
    let never_bool = || -> io::Result<bool> { panic!("asked whether the sensor reads subvolumes") };
    let never_dev = || -> io::Result<u64> { panic!("looked up the superblock") };
    let never_id = || -> io::Result<u64> { panic!("asked for the subvolume") };
    let a = (0x21, 257);
    let with = name_from(a, BTRFS_SUPER_MAGIC, || Ok(true), || Ok(256), never_dev)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        (with.dev, with.ino, with.btrfs, with.subvol),
        (256 << 32 | 0x21, 257, true, Some(256))
    );
    assert!(!with.repeats());
    let without = name_from(a, BTRFS_SUPER_MAGIC, || Ok(false), never_id, || Ok(0x1f))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((without.dev, without.st_dev), (0x1f, 0x21));
    assert!(without.repeats());
    assert!(
        without.why_repeats().contains("BTF has no btrfs types"),
        "{}",
        without.why_repeats()
    );
    let unknown = name_from(
        a,
        BTRFS_SUPER_MAGIC,
        || Err(io::Error::other("no BTF")),
        never_id,
        || Ok(0x1f),
    );
    assert!(unknown.is_err(), "named by a guess: {unknown:?}");
    let no_id = name_from(
        a,
        BTRFS_SUPER_MAGIC,
        || Ok(true),
        || Err(io::Error::other("no STATX_SUBVOL")),
        never_dev,
    );
    assert!(no_id.is_err(), "named without its subvolume: {no_id:?}");
    // tmpfs: by its st_dev, the superblock's; the sensor's answer not asked.
    let tmp = name_from((0x2b, 9), 0x0102_1994, never_bool, never_id, || Ok(0x2b))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!tmp.repeats() && !tmp.btrfs && tmp.subvol.is_none());
    // An overlay's lower file: the overlay's superblock, repeating.
    let ovl = name_from((0x38, 12), 0x794c_7630, never_bool, never_id, || Ok(0x36))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ovl.dev, 0x36);
    assert!(ovl.repeats());
    assert!(
        ovl.why_repeats().contains("overlay"),
        "{}",
        ovl.why_repeats()
    );
}

/// bn-3ckf, independent review F1 of 653f5446: btrfs frees a deleted
/// subvolume's device at once, even while a file in it is held, and the
/// next subvolume made gets it (`a` deleted, then `c` made: both 0x21).
/// The name carries the subvolume's ID, which is not given again, so `c`'s
/// first file is not named as `a`'s was. A file of a deleted subvolume
/// (device 0) is not named, nor one whose ID or device needs more than 32
/// bits. Plant: a name without the ID names them alike.
#[test]
fn a_btrfs_name_is_not_given_again_when_a_deleted_subvolumes_device_is() {
    let never_dev = || -> io::Result<u64> { panic!("looked up the superblock") };
    let name = |st_dev: u64, id: u64| {
        name_from(
            (st_dev, 257),
            BTRFS_SUPER_MAGIC,
            || Ok(true),
            || Ok(id),
            never_dev,
        )
    };
    let a = name(0x21, 256).unwrap_or_else(|e| panic!("{e}"));
    let c = name(0x21, 258).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!((a.dev, a.ino), (c.dev, c.ino), "{a:?} {c:?}");
    let deleted = name(0, 256).expect_err("a deleted subvolume's file named");
    assert!(deleted.to_string().contains("was deleted"), "{deleted}");
    assert!(name(0x21, 1 << 32).is_err());
    assert!(name(1 << 32, 256).is_err());
    // No subvolume's name is a superblock's: every ID is 5 or above 255.
    for id in [5, 256, u64::from(u32::MAX)] {
        let n = name(0x21, id).unwrap_or_else(|e| panic!("{e}"));
        assert!(n.dev >> 32 != 0, "{n:?}");
    }
}

/// bn-3ckf: the answer this process names btrfs files by is the one the
/// loader gave the sensor, once given; another answer later is an error.
#[test]
fn the_process_names_btrfs_files_by_the_answer_the_sensor_was_loaded_with() {
    let first = sensor_reads_subvolumes();
    if let Ok(a) = first {
        assert!(note_sensor_reads_subvolumes(a).is_ok());
        let e = note_sensor_reads_subvolumes(!a).expect_err("a second answer taken");
        assert!(e.contains("the sensor was loaded with"), "{e}");
        assert_eq!(sensor_reads_subvolumes().ok(), Some(a));
    }
}

/// bn-ke53: a `statx` answer without `STATX_SUBVOL` (a kernel older than
/// 6.10) gives no subvolume, whatever its field holds, and the refusal says
/// which Linux it needs. One with it gives the field.
#[test]
fn a_kernel_that_gives_no_subvolume_is_refused_naming_the_linux_it_needs() {
    let e = subvolume_given(libc::STATX_BASIC_STATS, 256)
        .expect_err("a subvolume the kernel did not give")
        .to_string();
    assert!(e.contains("STATX_SUBVOL"), "{e}");
    assert!(e.contains("needs Linux 6.10 or later"), "{e}");
    assert_eq!(
        subvolume_given(libc::STATX_BASIC_STATS | libc::STATX_SUBVOL, 256).ok(),
        Some(256)
    );
}
