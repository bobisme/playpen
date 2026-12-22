//! The per-run journal: framed records, each with a journal sequence
//! number and a CRC-32 (plan §9.3, §14.14).
//!
//! A journal is one file per run. Each record is a 32-byte header and a
//! payload padded with zeros to a multiple of 8 bytes. All fields are
//! little-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic, `PPJR` |
//! | 4 | 1 | format version, [`VERSION`] |
//! | 5 | 1 | record kind, [`Kind`] |
//! | 6 | 2 | reserved, 0 |
//! | 8 | 4 | payload length, at most [`MAX_PAYLOAD`] |
//! | 12 | 4 | CRC-32 (zlib) of the header with this field 0, the payload and the padding |
//! | 16 | 8 | journal sequence number: 0, 1, 2, ... in each journal |
//! | 24 | 8 | run id |
//!
//! [`scan`] reads a journal and stops at the first record that is not
//! whole and right: a short header or payload, a wrong magic, version,
//! kind, reserved field, length or CRC, a sequence number out of turn, or
//! another run's id. What follows that point is the journal's tail, which
//! an evaluator treats as torn.
//!
//! [`Journals`] writes the journals of one service, one file per run in one
//! directory (plan §14.14, §14.15):
//!
//! - Records are buffered and written when the buffer reaches
//!   [`Config::flush_bytes`] and at each collector check, and a journal is
//!   synced (`fsync`) at most once per [`Config::sync_every`] there
//!   (bn-314e): a sync took 2–4 ms in the guest, and one at every flush
//!   held the collector to about 100,000 records a second while a run
//!   filled the ring at 3 million. A sync on request ([`Journals::sync`],
//!   the response's evidence), a close, the journal's own records, a
//!   release and the finish write and sync at once. What is durable is
//!   what the last successful sync covered. At a failure the journal whose
//!   own write or `fsync` failed is cut back to it, and the records written
//!   or buffered after it count as dropped; every other open journal is
//!   written and synced once first, and keeps what that sync made durable
//!   (bn-314e review S3), so a failure of another file costs a healthy
//!   journal none of its records. A journal's file and the directory entry
//!   are synced when the journal is created.
//! - [`Journals::resume`] reopens the journal of a run the writer did not
//!   close, cuts the tail after the last good record and appends
//!   [`Kind::Resume`] with the number of bytes cut. A resumed run never
//!   closes complete.
//! - Each journal has a size bound, [`Config::max_run_bytes`], and no
//!   journal file ever grows past it. The collector's records and gaps may
//!   fill it up to [`TAIL_ROOM`] and [`respond_room`] before the end. A
//!   record that would go further is dropped (counted in
//!   [`Close::dropped`]); the first one writes a [`GapReason::SIZE_BOUND`]
//!   gap, and the run never closes complete. The response's records
//!   ([`Kind::Respond`]) may also fill the response's room, even after the
//!   bound dropped other records, so a run that filled its journal before
//!   it violated still has the violation and the response's steps on disk
//!   (review th-3qksqy). So may a [`Kind::Stop`], which says why the run
//!   ended or was left open when the service stopped (bn-3aka).
//!   Collector gaps after that point, or after a failure, are not written
//!   one by one: they are counted, and the close writes one
//!   [`GapReason::COALESCED`] gap with the records they lost.
//! - The journal's own records fit in [`TAIL_ROOM`]: each is written at most
//!   once per run (the size-bound gap, the failure's gap and `JOURNAL-FAIL`,
//!   the coalesced gap, `CLOSE`), or once per resume (`RESUME`). Any own
//!   record that would still take the file past the bound is not written; an
//!   `OVERFLOW` status-log line names the run, which closes incomplete.
//! - A reserve file in the directory holds space for the gap records. It is
//!   removed at the first failure.
//! - After [`Journals::start`] checks the journal directory, every access
//!   to it is through the directory descriptor it opened then (`openat`,
//!   `unlinkat`, `fsync`), never by path again: a directory renamed or
//!   replaced at the configured path, or a symbolic link put there, after
//!   the check is not followed. This holds whatever
//!   `fs.protected_symlinks` is set to, so it is not checked. The status
//!   log is likewise opened in its checked directory and kept open.
//! - The journal directory and the status log's directory are the
//!   effective UID's and writable by no one else (a sticky directory such
//!   as `/tmp` may be above them, not be them), and neither path has a
//!   symbolic link in it. So no other user can make either path name
//!   something else later: readers that open [`Journals::path`],
//!   [`Journals::late_path`] or [`Config::status_log`] by path reach the
//!   files the writer wrote.
//! - Every file the journals open in their directory is opened without
//!   following links and without blocking (`O_NONBLOCK`), and must be a
//!   regular file of the effective UID's with no group or other permission
//!   bit (`mode & 0o077 == 0`): a FIFO or device of a journal's, a
//!   marker's or the reserve's name is an error, never a hang, and so is a
//!   file another user could have written. New files are made 0600 and
//!   checked after they are made. A refused file is not written, chmodded
//!   or truncated. On resume the refusal is a sticky `read` failure, on
//!   the late lookup a sticky `late-lookup` failure, for a marker a sticky
//!   `late-mark` failure (errno `EINVAL` for the type or owner, `EPERM` for
//!   the mode), and for the reserve start fails; create meets an existing
//!   file of the name as [`Error::Exists`]. An existing reserve is reused
//!   only when it passes. The journal directory itself must be 0700 or
//!   stricter, so no other user can list or open its entries.
//! - Failures the journals cannot hold go to a status log on another path,
//!   one line each, synced.
//! - Each run's registration (`run-<id>.reg`, [`super::registry`]) is
//!   written beside its journal by [`Journals::put_registration`]: a new
//!   temporary file, synced, renamed over the registration, and the
//!   directory synced, so it is on disk whole or not at all. A registered
//!   run whose journal is missing or does not read, and which recovery
//!   has responded to by its boundary, gets a marker beside it the same
//!   way (`run-<id>.answered`, [`Journals::put_answered`]), so a later
//!   start does not respond again (review S3 of bn-1yt3).
//! - A journal failure is sticky. After any failed write, `fsync`,
//!   truncation, create or directory sync, every open journal gets a gap
//!   and [`Kind::JournalFail`]: the journal whose own file failed is cut
//!   back to its last synced record first, and each other one is written
//!   and synced, and cut back only if that fails (`KEEP-FAIL`); the gap
//!   counts what was cut. Later records are dropped, no run closes complete, no new run starts,
//!   and [`Journals::finish`] returns the failure so the service exits
//!   non-zero ([`Failure::EXIT_CODE`]).
//!
//! - A record for a run whose journal is closed (a late event, a gap or a
//!   second close) cannot be journaled. It is refused with
//!   [`Error::LateEvent`]; the status log gets a synced
//!   `LATE-EVENT run=… kind=…` line, and the journal directory a marker
//!   file `run-<id>.late` ([`Journals::late_path`]) beside the journal,
//!   synced with the directory, so that the journals alone do not read
//!   complete. A marker that cannot be made is a sticky failure
//!   ([`Op::LateMark`]). The journals remember the last
//!   [`CLOSED_REMEMBERED`] closed runs; for any other run, and after a
//!   restart, a journal on disk whose last record is `CLOSE` counts as
//!   closed, and a checked late marker counts as closed and logged. So one
//!   line is written per run, ever, however many runs a stream of late
//!   records cycles over, and the status log cannot grow without bound.
//!
//! - A run's journal gets a closed mark (`run-<id>.closed`,
//!   [`closed_mark_at`]) once its `CLOSE` is synced: one line with the
//!   journal's length and the offset and sequence number of its `CLOSE`,
//!   written whole or not at all as a registration is. Install's open-run
//!   gate and recovery take a journal as closed by its mark after reading
//!   only that `CLOSE` where the mark says, so their cost does not grow
//!   with the bytes of closed runs; a mark that does not match counts as
//!   no proof of a close. A closed journal with no mark (an earlier
//!   version's, or a crash between the `CLOSE`'s sync and the mark) is
//!   read whole, and recovery marks it ([`Journals::mark_closed`];
//!   bn-2wci, plan §14.23).
//!
//! Status-log lines are ASCII words: the first names the event (`START`,
//! `JOURNAL-FAIL`, `GAP`, `RESUME`, `KEEP-FAIL`, `UNRECORDED`, `RESERVE-RELEASED`,
//! `OVERFLOW`, `GAP-COALESCED`, `LATE-EVENT`, `RECORD-REFUSED`, and the
//! collector's recovery lines `NO-JOURNAL`, `RECOVER-UNREADABLE`, `CLOSED-MARK-BAD`,
//! `REGISTRATION-BAD`, `REGISTRATION-UNREADABLE`, `EPOCHLOST`,
//! `RECORD-REFUSED-COALESCED`,
//! `CLOSE-DETAIL-TRUNCATED`, `EXIT`, ...), and a line about
//! one run has the word `run=` and the run id in 16 hex digits.
//!
//! The status log and the journal directory are checked at start (see
//! [`Journals::start`]): no other user may change them or any directory
//! above them, the status log is this service's own regular file, both are
//! on local disk filesystems known to be durable
//! ([`DURABLE_FILESYSTEMS`]: no memory, stacked, network or unknown
//! filesystem), and the status log is not on the journals' filesystem.
//!
//! The evaluator's contract: any status-log line naming a run makes that
//! run incomplete, whatever its journal says, and so does a `run-<id>.late`
//! file in the journal directory. In particular a `LATE-EVENT` line or a
//! late marker makes a run that closed complete incomplete: something of
//! it happened after the close and is in no journal. Either one is enough;
//! the marker keeps the journal directory from reading clean when the
//! status log is lost.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// The first four bytes of every record.
pub const MAGIC: [u8; 4] = *b"PPJR";

/// The format version this code writes and reads.
pub const VERSION: u8 = 1;

/// The length of a record header.
pub const HEADER_LEN: usize = 32;

/// The longest payload a record may have.
pub const MAX_PAYLOAD: usize = 64 * 1024;

/// The id of a run, as the supervisor registered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunId(pub u64);

impl std::fmt::Display for RunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

/// The kind of a record. The journal itself writes [`Kind::Gap`],
/// [`Kind::Resume`], [`Kind::JournalFail`] and [`Kind::Close`]; the
/// collector writes the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// The run is registered and its journal starts.
    Open = 1,
    /// A sensor event of the run.
    Event = 2,
    /// A snapshot of the run's loss counters.
    Counters = 3,
    /// Records that should be here are not.
    Gap = 4,
    /// An isolation request and its result.
    Isolate = 5,
    /// The journal was reopened after the writer stopped without closing it.
    Resume = 6,
    /// The sensor load of the run's epoch is gone.
    EpochLost = 7,
    /// The supervisor ended the run.
    End = 8,
    /// A ring record that failed admission.
    Reject = 9,
    /// A helper write the observer could not read whole.
    HelperUnreadable = 10,
    /// A journal write or fsync failed; no run closes complete after it.
    JournalFail = 11,
    /// The run is closed, complete or not.
    Close = 12,
    /// The collector stopped while the run was open. Its payload is empty
    /// when the run was left open, [`STOP_ENDED`] when the stopping
    /// service ended the run (bn-3aka), or [`STOP_UNJUDGED`] when it ended
    /// the run before every event reserved before the stop was judged.
    Stop = 13,
    /// A step of the response to the run's violation or lost lineage, and
    /// its status (bn-1yt3; [`super::respond`]): ASCII words, the action
    /// first.
    Respond = 14,
}

impl Kind {
    /// The kind with code `code`, if this version defines one.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Open,
            2 => Self::Event,
            3 => Self::Counters,
            4 => Self::Gap,
            5 => Self::Isolate,
            6 => Self::Resume,
            7 => Self::EpochLost,
            8 => Self::End,
            9 => Self::Reject,
            10 => Self::HelperUnreadable,
            11 => Self::JournalFail,
            12 => Self::Close,
            13 => Self::Stop,
            14 => Self::Respond,
            _ => return None,
        })
    }

    /// Whether only the journal writes this kind.
    #[must_use]
    pub const fn is_journal_own(self) -> bool {
        matches!(
            self,
            Self::Gap | Self::Resume | Self::JournalFail | Self::Close
        )
    }
}

/// The length of a record with a payload of `payload_len` bytes.
#[must_use]
pub const fn record_len(payload_len: usize) -> usize {
    HEADER_LEN + payload_len.next_multiple_of(8)
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i: u32 = 0;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 0 {
                c >> 1
            } else {
                0xEDB8_8320 ^ (c >> 1)
            };
            k += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
};

/// Continues the CRC-32 (zlib, IEEE 802.3) `crc` over `bytes`. Start with 0.
#[must_use]
pub fn crc32(crc: u32, bytes: &[u8]) -> u32 {
    let mut c = !crc;
    for &b in bytes {
        c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

/// Appends the record `(jseq, run, kind, payload)` to `out`.
///
/// # Panics
///
/// If `payload` is longer than [`MAX_PAYLOAD`]; callers check first.
pub fn encode(out: &mut Vec<u8>, jseq: u64, run: RunId, kind: Kind, payload: &[u8]) {
    assert!(payload.len() <= MAX_PAYLOAD, "payload over MAX_PAYLOAD");
    let start = out.len();
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(kind as u8);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&jseq.to_le_bytes());
    out.extend_from_slice(&run.0.to_le_bytes());
    out.extend_from_slice(payload);
    out.resize(start + record_len(payload.len()), 0);
    let crc = crc32(0, &out[start..]);
    out[start + 12..start + 16].copy_from_slice(&crc.to_le_bytes());
}

/// One record read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Its journal sequence number.
    pub jseq: u64,
    /// The run it belongs to.
    pub run: RunId,
    /// Its kind.
    pub kind: Kind,
    /// Its payload, without the padding.
    pub payload: Vec<u8>,
}

/// Why [`scan`] stopped before the end of the journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Defect {
    /// Fewer bytes are left than the header or its payload needs.
    Short,
    /// The magic is not [`MAGIC`].
    Magic,
    /// The version is not [`VERSION`].
    Version(u8),
    /// The kind code is not defined in this version.
    Kind(u8),
    /// The reserved field is not 0.
    Reserved,
    /// The payload length is over [`MAX_PAYLOAD`].
    Length(u32),
    /// The CRC does not match.
    Crc,
    /// The journal sequence number is not the next one.
    Sequence {
        /// The number the record should have.
        want: u64,
        /// The number it has.
        got: u64,
    },
    /// The record belongs to another run.
    ForeignRun(RunId),
}

/// What [`scan`] found in a journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    /// The whole, right records from the start, in order.
    pub records: Vec<Record>,
    /// The length of those records in bytes.
    pub valid_len: u64,
    /// The bytes after them.
    pub tail_len: u64,
    /// Why the scan stopped before the end, if it did.
    pub defect: Option<Defect>,
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(a)
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// Decodes the record at the start of `b`, which must have journal
/// sequence number `want` and belong to `run`. Returns it and its length.
fn decode_one(b: &[u8], want: u64, run: RunId) -> Result<(Record, usize), Defect> {
    if b.len() < HEADER_LEN {
        return Err(Defect::Short);
    }
    if b[0..4] != MAGIC {
        return Err(Defect::Magic);
    }
    if b[4] != VERSION {
        return Err(Defect::Version(b[4]));
    }
    let kind = Kind::from_code(b[5]).ok_or(Defect::Kind(b[5]))?;
    if b[6..8] != [0, 0] {
        return Err(Defect::Reserved);
    }
    let len = le_u32(b, 8);
    let plen = usize::try_from(len).map_err(|_| Defect::Length(len))?;
    if plen > MAX_PAYLOAD {
        return Err(Defect::Length(len));
    }
    let total = record_len(plen);
    if b.len() < total {
        return Err(Defect::Short);
    }
    let mut crc = crc32(0, &b[..12]);
    crc = crc32(crc, &[0; 4]);
    crc = crc32(crc, &b[16..total]);
    if crc != le_u32(b, 12) {
        return Err(Defect::Crc);
    }
    let jseq = le_u64(b, 16);
    if jseq != want {
        return Err(Defect::Sequence { want, got: jseq });
    }
    let owner = RunId(le_u64(b, 24));
    if owner != run {
        return Err(Defect::ForeignRun(owner));
    }
    let payload = b[HEADER_LEN..HEADER_LEN + plen].to_vec();
    Ok((
        Record {
            jseq,
            run,
            kind,
            payload,
        },
        total,
    ))
}

/// Reads the journal of `run` in `bytes`: every whole, right record from
/// the start, up to the first that is not.
#[must_use]
pub fn scan(bytes: &[u8], run: RunId) -> Scan {
    let mut records = Vec::new();
    let mut off = 0;
    let mut defect = None;
    while off < bytes.len() {
        match decode_one(&bytes[off..], records.len() as u64, run) {
            Ok((record, n)) => {
                records.push(record);
                off += n;
            }
            Err(d) => {
                defect = Some(d);
                break;
            }
        }
    }
    Scan {
        records,
        valid_len: off as u64,
        tail_len: (bytes.len() - off) as u64,
        defect,
    }
}

/// Reads the journal file at `path` as [`scan`] does.
///
/// # Errors
///
/// When the file cannot be opened or read.
pub fn read_journal(path: &Path, run: RunId) -> io::Result<Scan> {
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .read_to_end(&mut bytes)?;
    Ok(scan(&bytes, run))
}

// ---- the payloads of the journal's own records ----

/// Why records are missing. The journal defines the first three; the
/// collector adds its own above [`GapReason::FIRST_COLLECTOR`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GapReason(pub u32);

impl GapReason {
    /// The disk was full. `count` is the records lost with the unwritten
    /// buffer.
    pub const ENOSPC: Self = Self(1);
    /// The journal reached its size bound. Records after this one are
    /// dropped; [`Close::dropped`] has their number.
    pub const SIZE_BOUND: Self = Self(2);
    /// A journal write or sync failed. `count` is the records lost with
    /// the unwritten buffer.
    pub const JOURNAL_FAILED: Self = Self(3);
    /// Collector gaps after the size bound or a failure, written as one at
    /// the close. `count` is the records they lost, summed; the status log
    /// and [`Closure::coalesced_gaps`] have the number of gaps.
    pub const COALESCED: Self = Self(4);
    /// A record of the collector's that the journal refused for an open
    /// run: a payload over [`MAX_PAYLOAD`], or a kind of the journal's own.
    /// `count` is 1; the record is counted in [`Close::dropped`].
    pub const REFUSED: Self = Self(5);
    /// The first code the collector may use.
    pub const FIRST_COLLECTOR: Self = Self(16);

    const fn name(self) -> &'static str {
        match self.0 {
            1 => "enospc",
            2 => "size-bound",
            3 => "journal-failed",
            4 => "coalesced",
            5 => "refused",
            _ => "collector",
        }
    }
}

/// The payload of a [`Kind::Gap`] record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    /// Why records are missing.
    pub reason: GapReason,
    /// How many, as far as the writer knows.
    pub count: u64,
}

/// The payload of a [`Kind::Resume`] record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resume {
    /// The bytes cut after the last good record.
    pub torn_bytes: u64,
    /// The good records kept before this one.
    pub records_kept: u64,
}

/// The operation that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    /// Creating a journal file.
    Create = 1,
    /// Writing records.
    Write = 2,
    /// `fsync` of a journal.
    Fsync = 3,
    /// Cutting a journal back to its last synced record.
    Truncate = 4,
    /// Syncing the journal directory.
    SyncDir = 5,
    /// Reading a journal to resume it.
    Read = 6,
    /// Writing or syncing the status log.
    StatusLog = 7,
    /// Writing or syncing a run's late-event marker
    /// ([`Journals::late_path`]).
    LateMark = 8,
    /// Looking up whether a run without an open journal has a closed one
    /// on disk, for a record that came for it.
    LateLookup = 9,
}

impl Op {
    const fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Create,
            2 => Self::Write,
            3 => Self::Fsync,
            4 => Self::Truncate,
            5 => Self::SyncDir,
            6 => Self::Read,
            7 => Self::StatusLog,
            8 => Self::LateMark,
            9 => Self::LateLookup,
            _ => return None,
        })
    }

    /// Its name in status-log lines (`op=NAME`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Write => "write",
            Self::Fsync => "fsync",
            Self::Truncate => "truncate",
            Self::SyncDir => "sync-dir",
            Self::Read => "read",
            Self::StatusLog => "status-log",
            Self::LateMark => "late-mark",
            Self::LateLookup => "late-lookup",
        }
    }
}

/// The first journal failure of a service. It is sticky.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    /// What failed.
    pub op: Op,
    /// The error number (`EIO` when the error had none).
    pub errno: i32,
    /// The run whose journal failed, if it was one run's.
    pub run: Option<RunId>,
}

impl Failure {
    /// The exit status of a service whose journal failed.
    pub const EXIT_CODE: u8 = 3;
}

/// The payload of a [`Kind::JournalFail`] record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalFail {
    /// What failed.
    pub op: Op,
    /// The error number.
    pub errno: i32,
}

/// The payload of a [`Kind::Close`] record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Close {
    /// Whether the run closed complete: the collector said so, and the
    /// journal holds every record of the run, synced.
    pub complete: bool,
    /// Records dropped (size bound, or after a failure).
    pub dropped: u64,
    /// The collector's closure basis, opaque here.
    pub detail: Vec<u8>,
}

/// The longest [`Close::detail`].
pub const MAX_CLOSE_DETAIL: usize = 1024;

/// How many closed runs [`Journals`] remembers; older ones are found
/// closed on disk.
pub const CLOSED_REMEMBERED: usize = 4096;

/// The payload of a [`Kind::Stop`] the stopping service journals before it
/// ends the run (bn-3aka): the run is ended by the stop, not seen to end
/// by itself, and reads incomplete.
pub const STOP_ENDED: &[u8] = b"service-stop";

/// The payload of a [`Kind::Stop`] the stopping service journals in place
/// of [`STOP_ENDED`] when its drain of the ring to the stop timed out
/// (review th-i1k8ul).
///
/// The run was ended with events reserved before the
/// stop that the live detector did not judge, so a violation among them
/// may have had no response of its own. The run reads incomplete for that
/// as well as for the stop.
pub const STOP_UNJUDGED: &[u8] = b"service-stop-unjudged";

/// Room kept at the end of each journal's size bound for the journal's own
/// records: gaps, `JOURNAL-FAIL` and `CLOSE`.
pub const TAIL_ROOM: u64 = 8 * 1024;

/// Room kept before [`TAIL_ROOM`] in a journal of bound `max` for the
/// response's records ([`Kind::Respond`]) and the stop's ([`Kind::Stop`]),
/// which other records cannot use.
///
/// A sixteenth of the bound, at most 4 MiB (64 MiB journals). The response
/// journals at most `respond::MAX_ROWS` rows a step, so its records fit.
#[must_use]
pub const fn respond_room(max: u64) -> u64 {
    let r = max / 16;
    if r > 4 * 1024 * 1024 {
        4 * 1024 * 1024
    } else {
        r
    }
}

/// The refused records of one run that each get a `RECORD-REFUSED` status
/// line; the rest are counted in one `RECORD-REFUSED-COALESCED` line (see
/// [`Journals::append`]).
pub const REFUSED_LINES_PER_RUN: u64 = 1;

impl Gap {
    fn encode(self) -> Vec<u8> {
        let mut p = Vec::with_capacity(16);
        p.extend_from_slice(&self.reason.0.to_le_bytes());
        p.extend_from_slice(&[0; 4]);
        p.extend_from_slice(&self.count.to_le_bytes());
        p
    }
}

impl Resume {
    fn encode(self) -> Vec<u8> {
        let mut p = Vec::with_capacity(16);
        p.extend_from_slice(&self.torn_bytes.to_le_bytes());
        p.extend_from_slice(&self.records_kept.to_le_bytes());
        p
    }
}

impl JournalFail {
    fn encode(self) -> Vec<u8> {
        let mut p = Vec::with_capacity(8);
        p.push(self.op as u8);
        p.extend_from_slice(&[0; 3]);
        p.extend_from_slice(&self.errno.to_le_bytes());
        p
    }
}

impl Close {
    fn encode(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(16 + self.detail.len());
        p.push(u8::from(self.complete));
        p.extend_from_slice(&[0; 7]);
        p.extend_from_slice(&self.dropped.to_le_bytes());
        p.extend_from_slice(&self.detail);
        p
    }
}

impl Record {
    /// The gap this record holds, if it is a well-formed [`Kind::Gap`].
    #[must_use]
    pub fn gap(&self) -> Option<Gap> {
        let p = &self.payload;
        (self.kind == Kind::Gap && p.len() == 16 && p[4..8] == [0; 4]).then(|| Gap {
            reason: GapReason(le_u32(p, 0)),
            count: le_u64(p, 8),
        })
    }

    /// The resume this record holds, if it is a well-formed [`Kind::Resume`].
    #[must_use]
    pub fn resume(&self) -> Option<Resume> {
        let p = &self.payload;
        (self.kind == Kind::Resume && p.len() == 16).then(|| Resume {
            torn_bytes: le_u64(p, 0),
            records_kept: le_u64(p, 8),
        })
    }

    /// The failure this record holds, if it is a well-formed
    /// [`Kind::JournalFail`].
    #[must_use]
    pub fn journal_fail(&self) -> Option<JournalFail> {
        let p = &self.payload;
        if self.kind != Kind::JournalFail || p.len() != 8 || p[1..4] != [0; 3] {
            return None;
        }
        Some(JournalFail {
            op: Op::from_code(p[0])?,
            errno: i32::from_le_bytes([p[4], p[5], p[6], p[7]]),
        })
    }

    /// The closure this record holds, if it is a well-formed [`Kind::Close`].
    #[must_use]
    pub fn close(&self) -> Option<Close> {
        let p = &self.payload;
        if self.kind != Kind::Close || p.len() < 16 || p[0] > 1 || p[1..8] != [0; 7] {
            return None;
        }
        Some(Close {
            complete: p[0] == 1,
            dropped: le_u64(p, 8),
            detail: p[16..].to_vec(),
        })
    }
}

// ---- the writer ----

/// Where and how a service keeps its journals.
#[derive(Clone, Debug)]
pub struct Config {
    /// The journal directory. It holds one file per run and the reserve.
    pub dir: PathBuf,
    /// The status log: a regular file on another filesystem than `dir`
    /// (start refuses anything else), so that a full or failing journal
    /// disk does not take it too.
    pub status_log: PathBuf,
    /// The size of the reserve file.
    pub reserve_bytes: u64,
    /// The size bound of one run's journal.
    pub max_run_bytes: u64,
    /// The buffer size at which an append writes the buffer out on its
    /// own.
    pub flush_bytes: usize,
    /// The longest a journal's written records wait for a sync at a flush
    /// that did not ask for one ([`Journals::flush_due`]); at most one sync
    /// a journal in that time there.
    pub sync_every: std::time::Duration,
}

impl Config {
    /// A configuration with the default sizes: a 256 KiB reserve, 64 MiB
    /// per run, a write at 48 KiB and a sync at most every 50 ms.
    #[must_use]
    pub const fn new(dir: PathBuf, status_log: PathBuf) -> Self {
        Self {
            dir,
            status_log,
            reserve_bytes: 256 * 1024,
            max_run_bytes: 64 * 1024 * 1024,
            flush_bytes: 48 * 1024,
            sync_every: std::time::Duration::from_millis(50),
        }
    }
}

/// A refused journal operation.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The journals failed earlier (or this operation failed); the failure
    /// is sticky.
    Failed(Failure),
    /// No open journal for this run.
    UnknownRun(RunId),
    /// The run's journal is already open.
    RunOpen(RunId),
    /// A journal for this run already exists; it cannot be created again.
    Exists(RunId),
    /// The journal of this run is closed; it is not resumed.
    AlreadyClosed(RunId),
    /// Only the journal writes this kind.
    JournalOwnKind(Kind),
    /// The payload is too long.
    TooLong(usize),
    /// The run's journal is closed: the record was not journaled, and a
    /// `LATE-EVENT` status-log line names the run.
    LateEvent(RunId),
    /// No descriptor for a new run's registration or journal (`EMFILE`,
    /// `ENFILE`; bn-389u): nothing of the run is on disk, and this is not
    /// the journals' sticky failure ([`Journals::create`],
    /// [`Journals::put_registration`]).
    NoDescriptor {
        /// The step that had none.
        op: Op,
        /// `EMFILE` or `ENFILE`.
        errno: i32,
    },
}

/// Whether `errno` says there was no descriptor to open a file with: the
/// process's limit (`EMFILE`) or the system's table (`ENFILE`).
#[must_use]
pub const fn no_descriptor(errno: i32) -> bool {
    errno == libc::EMFILE || errno == libc::ENFILE
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(x) => write!(f, "journal failed: {} errno {}", x.op.name(), x.errno),
            Self::UnknownRun(r) => write!(f, "no open journal for run {r}"),
            Self::RunOpen(r) => write!(f, "the journal of run {r} is already open"),
            Self::Exists(r) => write!(f, "a journal for run {r} already exists"),
            Self::AlreadyClosed(r) => write!(f, "the journal of run {r} is closed"),
            Self::JournalOwnKind(k) => write!(f, "only the journal writes {k:?} records"),
            Self::TooLong(n) => write!(f, "payload of {n} bytes is too long"),
            Self::LateEvent(r) => write!(f, "run {r} is closed; the record was not journaled"),
            Self::NoDescriptor { op, errno } => {
                write!(f, "no descriptor for {} errno {errno}", op.name())
            }
        }
    }
}

impl std::error::Error for Error {}

/// What happened to an appended record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appended {
    /// It is in the buffer, to be written at the next flush and synced
    /// when that journal's sync is due or asked for.
    Buffered,
    /// It was dropped and counted (size bound, or after a failure).
    Dropped,
}

/// What [`Journals::resume`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resumed {
    /// The bytes cut after the last good record.
    pub torn_bytes: u64,
    /// The good records kept.
    pub records_kept: u64,
    /// Why the cut was made, if bytes were cut.
    pub defect: Option<Defect>,
}

/// How a run closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closure {
    /// Whether it closed complete.
    pub complete: bool,
    /// Records dropped.
    pub dropped: u64,
    /// Collector gaps not written one by one (see [`GapReason::COALESCED`]).
    pub coalesced_gaps: u64,
    /// The detail given was over [`MAX_CLOSE_DETAIL`] and was cut (see
    /// [`Journals::close`]).
    pub detail_truncated: bool,
    /// The journal got its closed mark ([`closed_mark_at`]; bn-2wci): its
    /// `CLOSE` was synced and the mark written. Without one the journal is
    /// read whole until a start marks it ([`Journals::mark_closed`]).
    pub marked: bool,
}

/// One open journal.
#[derive(Debug)]
struct RunJournal {
    file: File,
    /// Bytes on disk up to the last successful sync.
    synced_len: u64,
    /// The journal sequence number after the last synced record.
    synced_jseq: u64,
    /// Bytes written, synced or not: the file's length.
    written_len: u64,
    /// The last successful sync (or the journal's opening).
    synced_at: std::time::Instant,
    /// When the oldest record not yet synced was appended, while one is
    /// ([`Journals::take_longest_deferral`]; bn-ut3f): taken once per
    /// unsynced stretch, not per record.
    unsynced_since: Option<std::time::Instant>,
    /// The next journal sequence number.
    next_jseq: u64,
    /// Encoded records not yet written.
    buf: Vec<u8>,
    /// Records dropped.
    dropped: u64,
    /// A gap was written: by the collector, the bound or a failure.
    gapped: bool,
    /// The size bound was reached.
    bounded: bool,
    /// The run was resumed after the writer stopped.
    resumed: bool,
    /// Collector gaps counted instead of written, and the records they lost.
    coalesced_gaps: u64,
    coalesced_lost: u64,
    /// Records refused for this run ([`Journals::refuse_record`]), and how
    /// many of them got no `RECORD-REFUSED` line of their own.
    refused: u64,
    refused_unlogged: u64,
}

impl RunJournal {
    fn new(file: File, len: u64, records: u64) -> Self {
        Self {
            file,
            synced_len: len,
            synced_jseq: records,
            written_len: len,
            synced_at: std::time::Instant::now(),
            unsynced_since: None,
            next_jseq: records,
            buf: Vec::new(),
            dropped: 0,
            gapped: false,
            bounded: false,
            resumed: false,
            coalesced_gaps: 0,
            coalesced_lost: 0,
            refused: 0,
            refused_unlogged: 0,
        }
    }

    /// The journal's length with its buffer.
    const fn size(&self) -> u64 {
        self.written_len + self.buf.len() as u64
    }

    fn push(&mut self, run: RunId, kind: Kind, payload: &[u8]) {
        encode(&mut self.buf, self.next_jseq, run, kind, payload);
        self.next_jseq += 1;
        if self.unsynced_since.is_none() {
            self.unsynced_since = Some(std::time::Instant::now());
        }
    }

    /// How long the oldest record not yet synced has waited for its sync,
    /// at `now`; zero when every record is synced.
    fn unsynced_for(&self, now: std::time::Instant) -> std::time::Duration {
        self.unsynced_since.map_or(std::time::Duration::ZERO, |t| {
            now.saturating_duration_since(t)
        })
    }

    /// Writes the buffer, and syncs the journal when `sync` is set and
    /// something was written since the last sync. Returns whether it
    /// synced.
    fn write_out(&mut self, sync: bool) -> Result<bool, (Op, io::Error)> {
        if !self.buf.is_empty() {
            self.file.write_all(&self.buf).map_err(|e| (Op::Write, e))?;
            self.written_len += self.buf.len() as u64;
            self.buf.clear();
        }
        if !sync || self.synced_jseq == self.next_jseq {
            return Ok(false);
        }
        self.file.sync_all().map_err(|e| (Op::Fsync, e))?;
        self.synced_len = self.written_len;
        self.synced_jseq = self.next_jseq;
        self.synced_at = std::time::Instant::now();
        self.unsynced_since = None;
        Ok(true)
    }

    /// Drops the buffer and cuts the file back to the last synced record:
    /// a record written and not synced is not known to be on the disk.
    /// Returns the number of records written or buffered since that sync.
    fn discard(&mut self) -> (u64, io::Result<()>) {
        let n = self.next_jseq - self.synced_jseq;
        self.buf.clear();
        self.next_jseq = self.synced_jseq;
        self.written_len = self.synced_len;
        self.unsynced_since = None;
        (n, self.file.set_len(self.synced_len))
    }
}

/// The directory holding the status log at `path`.
fn status_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// A test's failure of [`Journals::write_whole`]'s step `step`, as `op`
/// (`tests::WHOLE_FAULT`).
#[cfg(test)]
fn whole_fault(name: &str, step: &str, op: Op) -> Result<(), (Op, i32)> {
    match tests::WHOLE_FAULT.with(std::cell::Cell::get) {
        Some((s, only, e)) if s == step && only.is_none_or(|o| o == name) => Err((op, e)),
        _ => Ok(()),
    }
}

/// The errno a test makes [`Journals::create`]'s open fail with
/// (`tests::CREATE_FAULT`).
#[cfg(test)]
fn create_fault() -> Option<i32> {
    tests::CREATE_FAULT.with(std::cell::Cell::get)
}

/// Outside tests, [`Journals::create`]'s open is never made to fail.
#[cfg(not(test))]
const fn create_fault() -> Option<i32> {
    None
}

/// Outside tests, no step of [`Journals::write_whole`] is made to fail.
#[cfg(not(test))]
#[expect(clippy::unnecessary_wraps, reason = "the tests' form fails")]
const fn whole_fault(_name: &str, _step: &str, _op: Op) -> Result<(), (Op, i32)> {
    Ok(())
}

/// The status log `name` in `parent` opened to read, if it is the file
/// `written` describes (the one opened to write); else the errno: of the
/// open (`EACCES` for a log of mode `0200`), or `ESTALE` for another file
/// at the name (review F4 of bn-1rap's Mythos review).
fn open_to_read(
    parent: &File,
    name: &std::ffi::OsStr,
    written: &std::fs::Metadata,
) -> Result<File, i32> {
    let f = File::from(
        nix::fcntl::openat(
            parent,
            name,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_NONBLOCK
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .map_err(|e| e as i32)?,
    );
    let m = f.metadata().map_err(|e| errno(&e))?;
    if m.dev() != written.dev() || m.ino() != written.ino() {
        return Err(libc::ESTALE);
    }
    Ok(f)
}

/// Syncs the directory `dir`, opened at `path`, so that the entries made in
/// it survive a crash.
fn sync_opened_dir(
    dir: &File,
    #[cfg_attr(not(test), expect(unused_variables, reason = "for tests only"))] path: &Path,
) -> io::Result<()> {
    #[cfg(test)]
    tests::DIR_SYNCS.with(|s| s.borrow_mut().push(path.to_owned()));
    dir.sync_all()
}

/// The filesystem types (`statfs` `f_type`) that may hold the journals or
/// the status log: local disk filesystems whose files survive a reboot.
///
/// Anything else is refused, by type, before anything is made:
///
/// - memory filesystems (`tmpfs`, `ramfs`) lose every file at reboot;
/// - stacked filesystems (`overlay`, FUSE, `ecryptfs`) report their own
///   type, and where their files go (a tmpfs upper layer, a process's
///   memory) cannot be told from it;
/// - network filesystems (NFS, SMB, CIFS) keep files on another host, whose
///   `fsync` and failures this service does not see as its own;
/// - kernel interfaces (`proc`, `sysfs`, ...) are not storage;
/// - unknown types are not known to be durable.
///
/// ZFS (`0x2fc12fc1` in `OpenZFS`) is left out until its magic is checked on
/// a host that has it.
pub const DURABLE_FILESYSTEMS: [(i64, &str); 4] = [
    (0xef53, "ext2/ext3/ext4"),
    (0x5846_5342, "xfs"),
    (0x9123_683e, "btrfs"),
    (0xf2f5_2010, "f2fs"),
];

/// The `f_type` of the filesystem holding `f`.
pub(crate) fn fs_type(f: &File) -> io::Result<i64> {
    // f_type's C type differs by libc: signed on glibc x86-64, unsigned on
    // musl. Filesystem magic numbers are 32-bit values, so a lossless
    // conversion exists from either; a value outside i64 cannot be one of
    // DURABLE_FILESYSTEMS and is refused as unknown.
    let raw = nix::sys::statfs::fstatfs(f)?.filesystem_type().0;
    #[allow(
        clippy::useless_conversion,
        clippy::unnecessary_fallible_conversions,
        reason = "f_type is i64 on glibc and u64 on musl"
    )]
    Ok(i64::try_from(raw).unwrap_or(i64::MIN))
}

/// The filesystem `f` is on: the device of its superblock, as
/// `/proc/self/mountinfo` gives it for `f`'s mount (its mount ID from
/// `statx`), `MAJOR:MINOR`.
///
/// Two files are on one filesystem when these are equal (bn-mjx1). Neither
/// `st_dev` nor `statfs`'s `f_fsid` tells it for btrfs: every subvolume
/// has a device number of its own (`btrfs_getattr` gives the subvolume
/// root's anonymous device), and `btrfs_statfs` mixes the subvolume's root
/// ID into `f_fsid`; the subvolumes of one btrfs have one superblock, and
/// mountinfo shows its `s_dev` (Linux v7.3.8, `fs/btrfs/inode.c`,
/// `fs/btrfs/super.c`, `fs/proc_namespace.c`). A bind mount shows the
/// device of the filesystem it is of.
///
/// # Errors
///
/// When the kernel does not give the mount ID, or the mount is not in
/// mountinfo; then whether two files share a filesystem is not known.
pub(crate) fn filesystem_of(f: &File) -> io::Result<(u32, u32)> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor, an empty NUL-terminated path with
    // AT_EMPTY_PATH, and a live struct.
    let r = unsafe {
        libc::statx(
            f.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &raw mut st,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(io::Error::other(
            "the kernel does not say which mount it is on",
        ));
    }
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| io::Error::new(e.kind(), format!("/proc/self/mountinfo: {e}")))?;
    superblock_of(&text, st.stx_mnt_id).ok_or_else(|| {
        io::Error::other(format!(
            "its mount ({}) is not in /proc/self/mountinfo",
            st.stx_mnt_id
        ))
    })
}

/// The superblock device of the filesystem the file open at `fd` is on.
///
/// It is encoded as `stat(2)` encodes a device (`makedev`): what the sensor
/// names a file's device by (`sb_dev` in the sensor, the superblock's
/// `s_dev`). For most filesystems this is the file's `st_dev`; on btrfs it
/// is not, since `st_dev` is the subvolume's anonymous device (see
/// [`filesystem_of`]; review F1 of bn-285i).
///
/// # Errors
///
/// As [`filesystem_of`].
pub fn sensor_device(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<u64> {
    let f = File::from(fd.try_clone_to_owned()?);
    let (major, minor) = filesystem_of(&f)?;
    Ok(libc::makedev(major, minor))
}

/// How the sensor's records name a file: a device and its inode number
/// ([`sensor_name`]), with the `st_dev` `stat(2)` gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorName {
    /// The device: on btrfs, when the sensor reads subvolumes
    /// ([`sensor_reads_subvolumes`]), the subvolume's (its `st_dev`) and
    /// above it, from bit 32, the subvolume's ID ([`Self::subvol`]);
    /// otherwise the superblock's, as [`sensor_device`] gives it.
    pub dev: u64,
    /// The btrfs subvolume's ID (`stx_subvol`), when the name carries it.
    pub subvol: Option<u64>,
    /// The number of the kernel's inode ([`kernel_ino`]), which on an
    /// overlay may not be `stat(2)`'s (bn-axz3).
    pub ino: u64,
    /// The device `stat(2)` gives.
    pub st_dev: u64,
    /// The file is on btrfs.
    pub btrfs: bool,
}

impl SensorName {
    /// Whether another file may have this name: its filesystem gives
    /// `stat(2)` another device than the one it is named by, which a
    /// filesystem does when it numbers inodes in more than one space under
    /// one superblock and the sensor names it by the superblock. An overlay
    /// whose layers are on two filesystems, without `xino`, gives a
    /// non-directory its layer's device and that layer's inode number; btrfs
    /// gives each subvolume its own device and numbers its inodes from 256,
    /// and is named by the subvolume's device unless the kernel's BTF lacks
    /// btrfs's types (bn-1q17, review of cr-3okm7o; bn-3ckf). A name with
    /// the subvolume's ID is that subvolume's, and does not.
    #[must_use]
    pub const fn repeats(&self) -> bool {
        self.subvol.is_none() && self.st_dev != self.dev
    }

    /// Why a name that [`repeats`](Self::repeats) does, for the operator.
    #[must_use]
    pub const fn why_repeats(&self) -> &'static str {
        if self.btrfs {
            "a btrfs subvolume, and this kernel's BTF has no btrfs types (btrfs is built as a module), so the observer names a btrfs file by its filesystem and cannot tell its subvolumes apart"
        } else {
            "an overlay layer, whose inode numbers are its own filesystem's"
        }
    }
}

/// The filesystems (by `statfs` magic) whose `stat(2)` device is always the
/// superblock's (`inode->i_sb->s_dev`), with one inode-number space per
/// superblock. In Linux 7.3: `shmem_getattr` (tmpfs), hugetlbfs and ramfs
/// (`simple_getattr`), kernfs (`kernfs_iop_getattr`: cgroup2, cgroup),
/// `ext4_getattr` and `ext2_getattr` (one magic for ext2, ext3 and ext4)
/// and `f2fs_getattr` all end in `generic_fillattr`, which sets
/// `stat->dev = inode->i_sb->s_dev`; `xfs_vn_getattr` sets it itself. Not
/// btrfs (`btrfs_getattr` gives the subvolume's `anon_dev`), not overlayfs
/// (`ovl_getattr` gives a layer's device), and nothing unlisted.
const ST_DEV_IS_SUPERBLOCK: [(u64, &str); 8] = [
    (0x0102_1994, "tmpfs"),
    (0x9584_58f6, "hugetlbfs"),
    (0x8584_58f6, "ramfs"),
    (0x6367_7270, "cgroup2"),
    (0x0027_e0eb, "cgroup"),
    (0xef53, "ext2/ext3/ext4"),
    (0x5846_5342, "xfs"),
    (0xf2f5_2010, "f2fs"),
];

/// Whether a file on the filesystem of `statfs` magic `magic` is named by
/// its `st_dev` as the sensor names it ([`ST_DEV_IS_SUPERBLOCK`]).
#[must_use]
pub fn st_dev_is_superblock(magic: u64) -> bool {
    ST_DEV_IS_SUPERBLOCK.iter().any(|&(m, _)| m == magic)
}

/// btrfs's `statfs` magic (`BTRFS_SUPER_MAGIC`).
pub const BTRFS_SUPER_MAGIC: u64 = 0x9123_683e;

/// Whether a sensor loaded against kernel BTF `btf` names a btrfs inode by
/// its subvolume's device (`ino_dev` in the sensor; bn-3ckf).
///
/// The loader
/// sets the sensor's `by_subvolume` to this, when `btf` has
/// `struct btrfs_inode` and `struct btrfs_root`, the types `ino_dev` reads.
/// With btrfs built in they are in `vmlinux`'s BTF; with btrfs a module they
/// are not, and the sensor names btrfs inodes by the superblock, as before
/// bn-3ckf.
#[must_use]
pub fn reads_subvolumes(btf: &aya_obj::btf::Btf) -> bool {
    ["btrfs_inode", "btrfs_root"].iter().all(|t| {
        btf.id_by_type_name_kind(t, aya_obj::btf::BtfKind::Struct)
            .is_ok()
    })
}

static READS_SUBVOLUMES: std::sync::OnceLock<Result<bool, String>> = std::sync::OnceLock::new();

/// Records the answer the loader gave the sensor ([`reads_subvolumes`] of
/// the BTF it loaded against), so this process names btrfs files as that
/// sensor does.
///
/// # Errors
/// When this process had already named by another answer.
pub fn note_sensor_reads_subvolumes(answer: bool) -> Result<(), String> {
    match READS_SUBVOLUMES.get_or_init(|| Ok(answer)) {
        Ok(a) if *a == answer => Ok(()),
        other => Err(format!(
            "this process named btrfs files by {other:?}, and the sensor was loaded with {answer}"
        )),
    }
}

/// Whether the sensor names a btrfs inode by its subvolume's device.
///
/// It is the answer the loader gave it, in the process that loaded it
/// ([`note_sensor_reads_subvolumes`]); elsewhere (the launcher)
/// [`reads_subvolumes`] of the kernel's BTF, which is the one the loader
/// reads. Read once per process.
///
/// # Errors
/// When the kernel's BTF cannot be read: a btrfs file is then not named
/// rather than named by a guess.
pub fn sensor_reads_subvolumes() -> io::Result<bool> {
    READS_SUBVOLUMES
        .get_or_init(|| {
            aya_obj::btf::Btf::from_sys_fs()
                .map(|btf| reads_subvolumes(&btf))
                .map_err(|e| {
                    format!("the kernel's BTF, to tell how the sensor names a btrfs file: {e}")
                })
        })
        .clone()
        .map_err(io::Error::other)
}

/// Whether a file on the filesystem of `statfs` magic `magic` is named by
/// its `st_dev` whatever its superblock: btrfs, when `subvolumes` (the
/// sensor names its inodes by the subvolume's device, which is `st_dev`).
#[must_use]
pub const fn named_by_st_dev(magic: u64, subvolumes: bool) -> bool {
    magic == BTRFS_SUPER_MAGIC && subvolumes
}

/// The inode number the kernel's own inode of an open file has (`i_ino`),
/// which is what the sensor reads: the `ino:` line of `info`, the
/// descriptor's `fdinfo` ([`fdinfo_in`]).
///
/// `stat(2)` may give another (bn-axz3): on an overlay without an inode
/// index, a lower file with more than one link that is copied up while its
/// inode is cached keeps the lower file's number there, and `stat(2)` gives
/// the upper file's. A name with `stat(2)`'s number then matches nothing in
/// the sensor, and the guard let a run change the service's configuration.
///
/// The number is the cached inode's. Once nothing holds the file the kernel
/// may let the inode go, and it can come back with the other number: a name
/// is good only while its file is held open.
///
/// # Errors
///
/// When there is no such line. Never `stat(2)`'s number instead.
fn kernel_ino(info: &str) -> io::Result<u64> {
    info.lines()
        .find_map(|l| l.strip_prefix("ino:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| {
            io::Error::other(
                "the kernel does not give the inode number the observer names a file by (its fdinfo has no ino: line, which needs Linux 5.14 or later)",
            )
        })
}

/// The `fdinfo` of this thread's descriptor `fd`, through the procfs at
/// `proc`.
///
/// `proc` must be a procfs root (its filesystem's magic, inode 1), and the
/// entry is opened beneath it with no mount crossed and no magic link
/// followed, as [`crate::packet_device::read_proc_table`] opens its own. It
/// is reached by `thread-self`, which names the calling thread in the PID
/// namespace that procfs is of: in one this process is not in, it names
/// nothing, so another process's descriptor is never read for this one's.
///
/// # Errors
///
/// When `proc` is not that, does not show this process, or cannot be read.
fn fdinfo_in(proc: &Path, fd: std::os::fd::BorrowedFd<'_>) -> io::Result<String> {
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
    use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
    use std::os::fd::AsRawFd as _;
    /// procfs's root directory's inode number (`PROC_ROOT_INO`).
    const PROC_ROOT_INO: u64 = 1;
    let entry = format!("thread-self/fdinfo/{}", fd.as_raw_fd());
    let fail = |why: &dyn std::fmt::Display| {
        io::Error::other(format!(
            "the inode number the observer names a file by cannot be read from {}: {why}",
            proc.join(&entry).display()
        ))
    };
    let root = nix::fcntl::open(
        proc,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| fail(&e))?;
    let magic = fstatfs(&root).map_err(|e| fail(&e))?.filesystem_type();
    let st = nix::sys::stat::fstat(&root).map_err(|e| fail(&e))?;
    if magic != PROC_SUPER_MAGIC || st.st_ino != PROC_ROOT_INO {
        return Err(fail(&format!(
            "{} is not the root of a procfs",
            proc.display()
        )));
    }
    let info = openat2(
        &root,
        entry.as_str(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_XDEV
                    | ResolveFlag::RESOLVE_NO_MAGICLINKS,
            ),
    )
    .map_err(|e| match e {
        nix::errno::Errno::ENOENT => {
            fail(&"this process is not in it: it is the procfs of another PID namespace")
        }
        nix::errno::Errno::EXDEV => fail(&"something is mounted over it"),
        e => fail(&e),
    })?;
    let mut text = String::new();
    File::from(info)
        .read_to_string(&mut text)
        .map_err(|e| fail(&e))?;
    Ok(text)
}

/// The sensor's name of the file open at `fd` ([`SensorName`]).
///
/// Its inode number is the kernel's ([`kernel_ino`]), so the name is good
/// only while the file is held open: whoever hands it to the sensor or the
/// judge keeps a descriptor of the file for as long as it is used.
///
/// A file whose mount is not in this process's mountinfo is named by its
/// `st_dev` when its filesystem is one whose `st_dev` is the superblock's
/// ([`st_dev_is_superblock`]). Two cases reach this:
/// - a kernel-internal mount, which no mountinfo lists: a memfd (tmpfs's
///   `shm_mnt` or hugetlbfs's) or a `SysV` segment (bn-1q17: a memfd handed
///   in as a standard stream was refused at 62071920);
/// - a descriptor opened in another mount namespace and passed in: the run
///   cgroup's directory, or a standard stream, from a launcher in its own
///   namespace (toolbox, flatpak, `unshare -m`) or to a service with
///   `ProtectSystem=` or `PrivateTmp=` (independent review F1 of 74c07a6e).
///
/// Any other filesystem missing from mountinfo (overlayfs, one unknown,
/// btrfs without its types in the kernel's BTF) is an error: its `st_dev`
/// may not be the superblock's.
///
/// A btrfs file, when the sensor reads subvolumes
/// ([`sensor_reads_subvolumes`]), is named by its `st_dev`, its subvolume's
/// device, and its subvolume's ID (`statx`'s `stx_subvol`), which is how
/// the sensor names it (bn-3ckf); its mount is not looked up.
///
/// # Errors
///
/// As [`filesystem_of`], when `fd` cannot be read, or when the kernel's
/// inode number cannot be: `/proc` is not a procfs that shows this process
/// ([`fdinfo_in`]), or gives none ([`kernel_ino`]).
pub fn sensor_name(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<SensorName> {
    sensor_name_by(fd, || fdinfo_in(Path::new("/proc"), fd))
}

/// [`sensor_name`], with the descriptor's `fdinfo` given by `fdinfo`.
fn sensor_name_by(
    fd: std::os::fd::BorrowedFd<'_>,
    fdinfo: impl FnOnce() -> io::Result<String>,
) -> io::Result<SensorName> {
    let st = nix::sys::stat::fstat(fd).map_err(io::Error::from)?;
    let magic = nix::sys::statfs::fstatfs(fd)
        .map(|fs| u64::try_from(fs.filesystem_type().0).unwrap_or(0))
        .map_err(io::Error::from)?;
    name_from(
        (st.st_dev, kernel_ino(&fdinfo()?)?),
        magic,
        sensor_reads_subvolumes,
        || subvolume_of(fd),
        || sensor_device(fd),
    )
}

/// The ID of the btrfs subvolume of the file open at `fd` (`statx`'s
/// `stx_subvol`, Linux 6.10).
///
/// # Errors
/// When `statx` fails or does not give it.
fn subvolume_of(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<u64> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor, an empty NUL-terminated path with
    // AT_EMPTY_PATH, and a live struct.
    let r = unsafe {
        libc::statx(
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_SUBVOL,
            &raw mut st,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    subvolume_given(st.stx_mask, st.stx_subvol)
}

/// The subvolume ID `subvol` of a `statx` answer, when its mask `mask` says
/// the kernel gave it; one older than Linux 6.10 does not.
///
/// # Errors
/// When the kernel did not give it.
fn subvolume_given(mask: u32, subvol: u64) -> io::Result<u64> {
    if mask & libc::STATX_SUBVOL == 0 {
        return Err(io::Error::other(
            "the kernel does not say which btrfs subvolume it is in (statx's STATX_SUBVOL, which needs Linux 6.10 or later)",
        ));
    }
    Ok(subvol)
}

/// [`sensor_name`]'s decision, without system calls.
///
/// For a file of `stat` device `st_dev` and kernel inode number `ino` on the filesystem
/// of `statfs` magic `magic`: `subvolumes`
/// answers [`sensor_reads_subvolumes`], asked only for btrfs, `subvol` the
/// btrfs subvolume's ID, asked only when the sensor reads subvolumes, and
/// `superblock` the device from mountinfo ([`sensor_device`]).
///
/// A btrfs subvolume's name carries its ID above its device: btrfs frees a
/// deleted subvolume's device at once, even while a file in it is open,
/// and a later subvolume can be given it, but never the ID (independent
/// review F1 of 653f5446). A file of a deleted subvolume (`st_dev` 0) is
/// not named: every such file has that device. Nor is one whose ID or
/// device does not fit its 32 bits; the sensor gives it a name no other
/// subvolume's can be, which nothing here makes.
///
/// # Errors
/// As `subvolumes` and `subvol` for btrfs, or when it is not named as
/// above; as `superblock`, unless the filesystem is one whose `st_dev` is
/// its superblock's.
pub fn name_from(
    (st_dev, ino): (u64, u64),
    magic: u64,
    subvolumes: impl FnOnce() -> io::Result<bool>,
    subvol: impl FnOnce() -> io::Result<u64>,
    superblock: impl FnOnce() -> io::Result<u64>,
) -> io::Result<SensorName> {
    let btrfs = magic == BTRFS_SUPER_MAGIC;
    if btrfs && named_by_st_dev(magic, subvolumes()?) {
        if st_dev == 0 {
            return Err(io::Error::other(
                "its btrfs subvolume was deleted (st_dev 0), and every deleted subvolume's files have that device",
            ));
        }
        let id = subvol()?;
        if id > u64::from(u32::MAX) || st_dev > u64::from(u32::MAX) {
            return Err(io::Error::other(format!(
                "its btrfs subvolume's ID {id} or device {st_dev:#x} is above 32 bits, which the sensor's name of it does not carry"
            )));
        }
        return Ok(SensorName {
            dev: st_dev | id << 32,
            subvol: Some(id),
            ino,
            st_dev,
            btrfs,
        });
    }
    let dev = match superblock() {
        Ok(dev) => dev,
        Err(e) => {
            if st_dev_is_superblock(magic) {
                st_dev
            } else {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{e}, and its filesystem (statfs magic {magic:#x}) is not one whose st_dev is its superblock's"
                    ),
                ));
            }
        }
    };
    Ok(SensorName {
        dev,
        subvol: None,
        ino,
        st_dev,
        btrfs,
    })
}

/// The superblock device (`MAJOR:MINOR`, the third field) of mount `id` in
/// the mountinfo text `mountinfo`, if a well-formed line has it.
#[must_use]
pub fn superblock_of(mountinfo: &str, id: u64) -> Option<(u32, u32)> {
    mountinfo.lines().find_map(|line| {
        let mut f = line.split(' ');
        if f.next()?.parse::<u64>().ok()? != id {
            return None;
        }
        let (major, minor) = f.nth(1)?.split_once(':')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    })
}

/// Whether `a` and `b` are on one filesystem ([`filesystem_of`]); a file
/// whose filesystem is not known errs.
///
/// # Errors
///
/// As [`filesystem_of`].
pub(crate) fn one_filesystem(a: &File, b: &File) -> io::Result<bool> {
    Ok(a.metadata()?.dev() == b.metadata()?.dev() || filesystem_of(a)? == filesystem_of(b)?)
}

/// Refuses `f`, the `what` at `path`, unless it is on one of
/// [`DURABLE_FILESYSTEMS`].
pub(crate) fn refuse_not_durable(f: &File, what: &str, path: &Path) -> io::Result<()> {
    let t = fs_type(f)?;
    if DURABLE_FILESYSTEMS.iter().any(|&(magic, _)| magic == t) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{what} {} is on a filesystem not known to be durable (f_type {t:#x}); use ext4, xfs, btrfs or f2fs",
            path.display()
        ),
    ))
}

/// Whether a directory with this owner and mode may be above the journals
/// or the status log: owned by `euid` or root, and writable by no one else
/// unless it is root's and sticky (as `/tmp`). The rule of the scratch base
/// in tests/guest/runner.sh.
pub(crate) const fn dir_is_safe(uid: u32, mode: u32, euid: u32) -> bool {
    (uid == euid || uid == 0) && (mode & 0o022 == 0 || (uid == 0 && mode & 0o1000 != 0))
}

/// Whether a directory with this owner and mode may hold the journals or
/// the status log itself: owned by `euid`, and writable by no one else. A
/// sticky directory is not enough here: another user could make a file of
/// the name the service uses before the service does.
const fn leaf_dir_is_safe(uid: u32, mode: u32, euid: u32) -> bool {
    uid == euid && mode & 0o022 == 0
}

/// Whether the status log, with this owner and mode, may be used: owned by
/// `euid`, and writable by no one else.
const fn status_file_is_safe(uid: u32, mode: u32, euid: u32) -> bool {
    uid == euid && mode & 0o022 == 0
}

pub(crate) fn unsafe_dir(what: &str, path: &Path, m: &std::fs::Metadata) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{what} {} (UID {}, mode {:04o}) can be changed by another user",
            path.display(),
            m.uid(),
            m.mode() & 0o7777
        ),
    )
}

/// Opens the directory at `path` after checking that no other user can
/// change it ([`leaf_dir_is_safe`]) or any directory above it
/// ([`dir_is_safe`]), twice:
///
/// - as named: each prefix of the path from `/` down, none of which may be
///   a symbolic link;
/// - as opened: the directory and each `..` above it up to the root.
///
/// A path with a `..` component is refused. With no link in the path and
/// every component safe, no other user can make the path name another
/// directory later, so readers that open it by path reach the same one.
pub(crate) fn open_safe_dir(path: &Path, euid: u32) -> io::Result<File> {
    use std::path::Component;
    let abs = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    if abs.components().any(|c| c == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has a .. component", path.display()),
        ));
    }
    let mut prefixes: Vec<&Path> = abs.ancestors().collect();
    prefixes.reverse();
    let last = prefixes.len() - 1;
    for (k, p) in prefixes.into_iter().enumerate() {
        let m = std::fs::symlink_metadata(p)?;
        if m.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} is a symbolic link; the paths playpen keeps its state under may have none",
                    p.display()
                ),
            ));
        }
        let safe = if k == last {
            leaf_dir_is_safe(m.uid(), m.mode(), euid)
        } else {
            dir_is_safe(m.uid(), m.mode(), euid)
        };
        if !safe {
            return Err(unsafe_dir("the directory", p, &m));
        }
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&abs)?;
    let mut cur = dir.try_clone()?;
    let mut leaf = true;
    // Far more levels than any path has; the walk ends at the root.
    for _ in 0..4096 {
        let m = cur.metadata()?;
        let safe = if leaf {
            leaf_dir_is_safe(m.uid(), m.mode(), euid)
        } else {
            dir_is_safe(m.uid(), m.mode(), euid)
        };
        leaf = false;
        if !safe {
            return Err(unsafe_dir("a directory at or above", &abs, &m));
        }
        let up = File::from(nix::fcntl::openat(
            &cur,
            "..",
            nix::fcntl::OFlag::O_PATH
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )?);
        let um = up.metadata()?;
        if (um.dev(), um.ino()) == (m.dev(), m.ino()) {
            return Ok(dir);
        }
        cur = up;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is too deep", path.display()),
    ))
}

/// Refuses a journal directory with any group or other permission bit: no
/// other user may list or open the journals.
fn refuse_open_journal_dir(dir: &File, path: &Path) -> io::Result<()> {
    let m = dir.metadata()?;
    if m.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "the journal directory {} (mode {:04o}) is open to other users; make it 0700",
                path.display(),
                m.mode() & 0o7777
            ),
        ));
    }
    Ok(())
}

/// Opens `name` in the directory `dir` with `flags` (and `O_NOFOLLOW`,
/// `O_NONBLOCK`, `O_CLOEXEC`), mode 0600 when it is created, and refuses
/// what is not a regular file owned by `euid` (`EINVAL`) or has any group
/// or other permission bit (`EPERM`: another user could have rewritten
/// it). A new file is checked as well, so a umask can only make it
/// stricter. `O_NONBLOCK` keeps a FIFO or a device of the name from
/// blocking the open; on a regular file it changes nothing. A refused file
/// is neither written nor changed: no flag here truncates or writes on
/// open.
fn open_in(dir: &File, name: &str, flags: nix::fcntl::OFlag, euid: u32) -> io::Result<File> {
    use nix::fcntl::OFlag;
    let f = File::from(nix::fcntl::openat(
        dir,
        name,
        flags | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )?);
    let m = f.metadata()?;
    if !m.file_type().is_file() || m.uid() != euid {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    if m.mode() & 0o077 != 0 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    Ok(f)
}

/// Opens the reserve in `dir` to be written: made anew, or, if a file of
/// the name is there, reused only when it is a regular file of `euid`'s
/// with no group or other permission bit (checked before it is opened and
/// truncated).
fn open_reserve(dir: &File, euid: u32) -> io::Result<File> {
    use nix::fcntl::OFlag;
    match open_in(
        dir,
        RESERVE,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
        euid,
    ) {
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
        r => return r,
    }
    let st = nix::sys::stat::fstatat(dir, RESERVE, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)?;
    let regular = st.st_mode & libc::S_IFMT == libc::S_IFREG;
    if !regular || st.st_uid != euid || st.st_mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the reserve in the journal directory is not a regular file of UID {euid} that only it can use (mode {:o}, UID {})",
                st.st_mode, st.st_uid
            ),
        ));
    }
    open_in(dir, RESERVE, OFlag::O_WRONLY | OFlag::O_TRUNC, euid)
}

/// Opens the journal directory `path` to read its files with
/// [`answered_at`] and [`registration_at`], from outside the service
/// (install and uninstall), without following a link at its last part.
///
/// # Errors
///
/// When it cannot be opened, or is not a directory.
pub fn open_dir(path: &Path) -> io::Result<File> {
    use nix::fcntl::OFlag;
    Ok(File::from(nix::fcntl::open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )?))
}

/// Whether the journal directory `dir` holds `run`'s answered marker.
///
/// It must be a file of `euid`'s that passes the checks of every file
/// there ([`open_in`]). Recovery ([`Journals::answered`]) and install read it
/// with this one check, so a marker recovery refuses settles nothing for
/// either (review cr-3ibwhf).
///
/// # Errors
///
/// When it is there and cannot be opened, or fails the checks.
pub fn answered_at(dir: &File, run: RunId, euid: u32) -> io::Result<bool> {
    match open_in(dir, &answered_name(run), nix::fcntl::OFlag::O_RDONLY, euid) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Opens `run`'s journal in the journal directory `dir` to be read, as a
/// file of `euid`'s that passes the checks of every file there.
///
/// Recovery ([`Journals::read_run`]) and install's open-run gate open it
/// with this one check, so a journal recovery refuses (another UID's, or
/// one others can read or write) is closed for neither (review
/// cr-3ibwhf).
///
/// # Errors
///
/// When it cannot be opened, or fails the checks.
pub fn open_journal_at(dir: &File, run: RunId, euid: u32) -> io::Result<File> {
    open_in(dir, &journal_name(run), nix::fcntl::OFlag::O_RDONLY, euid)
}

/// What a run's retried marker holds ([`Journals::put_retried`]): when
/// recovery last tried the run's response without settling it, and that
/// try's step (bn-1rap).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retried {
    /// The try's number. Each try a start makes gets the next number past
    /// every marker on disk ([`Journals::next_try`]), so a lower number is
    /// a try made longer ago; it reads no clock, which can jump.
    pub tried: u64,
    /// The try's `pidns-kill` step.
    pub step: String,
}

/// `run`'s retried marker in the journal directory `dir`
/// ([`Journals::put_retried`]), a file of `euid`'s that passes the checks
/// of every file there.
///
/// `None` when there is none, or it is not a line of the marker's for this
/// run with a try number and a `pidns-kill` step (a marker of the earlier
/// form `PPRTY1`, which held a deferral too, reads as none). Recovery
/// orders its retries by it, and install's open-run gate gives its advice
/// by its step.
///
/// # Errors
///
/// When it is there and cannot be opened or read, or fails the checks.
pub fn retried_at(dir: &File, run: RunId, euid: u32) -> io::Result<Option<Retried>> {
    let f = match open_in(dir, &retried_name(run), nix::fcntl::OFlag::O_RDONLY, euid) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    f.take(4096).read_to_end(&mut bytes)?;
    let prefix = format!("{RETRIED_TAG} run={run} try=");
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|t| t.strip_suffix('\n'))
        .and_then(|t| t.strip_prefix(prefix.as_str()))
        .and_then(|t| t.split_once(' '))
        .filter(|(n, step)| {
            !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && step.starts_with("pidns-kill ")
                && !step.contains('\n')
        })
        .and_then(|(n, step)| {
            Some(Retried {
                tried: n.parse().ok()?,
                step: step.to_owned(),
            })
        }))
}

/// What a start knows of `run`'s last try by its retried marker in the
/// journal directory `dir` ([`Journals::put_retried`]; review F1 and F2
/// of cr-o2g1f7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mark {
    /// Neither a marker nor its temporary file: never tried, or its last
    /// step no try, unless a marker write failed before it made its file,
    /// which only the status log says ([`Journals::unwritten_tries`]).
    None,
    /// A marker that reads ([`retried_at`]), and no temporary file.
    Read(Retried),
    /// An entry at the marker's name that does not read as one (of another
    /// form, such as `PPRTY1`, or not a file of the service's), or the
    /// temporary file a write that failed left: the run has been tried, and
    /// what its last try did is not known.
    Unknown,
}

/// `run`'s [`Mark`] in the journal directory `dir`, with the checks of
/// every file there for `euid`. An entry that cannot be looked at is
/// [`Mark::Unknown`].
#[must_use]
pub fn retried_mark_at(dir: &File, run: RunId, euid: u32) -> Mark {
    use nix::{errno::Errno, fcntl::AtFlags, sys::stat::fstatat};
    let there = |name: &str| {
        !matches!(
            fstatat(dir, name, AtFlags::AT_SYMLINK_NOFOLLOW),
            Err(Errno::ENOENT)
        )
    };
    if there(&format!("{}.tmp", retried_name(run))) {
        return Mark::Unknown;
    }
    if !there(&retried_name(run)) {
        return Mark::None;
    }
    match retried_at(dir, run, euid) {
        Ok(Some(m)) => Mark::Read(m),
        _ => Mark::Unknown,
    }
}

/// The bytes of `run`'s registration in the journal directory `dir`.
///
/// It must be a file of `euid`'s that passes the checks of every file
/// there; it is read up to one byte past a registration's bound; `None` when there is none. As for
/// [`answered_at`], recovery and install read it with this one check.
///
/// # Errors
///
/// When it is there and cannot be opened or read, or fails the checks.
pub fn registration_at(dir: &File, run: RunId, euid: u32) -> io::Result<Option<Vec<u8>>> {
    let f = match open_in(
        dir,
        &registration_name(run),
        nix::fcntl::OFlag::O_RDONLY,
        euid,
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    f.take(super::registry::MAX_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// The reserve file's name in the journal directory.
pub const RESERVE: &str = "reserve";

fn journal_name(run: RunId) -> String {
    format!("run-{run}.journal")
}

fn late_name(run: RunId) -> String {
    format!("run-{run}.late")
}

fn registration_name(run: RunId) -> String {
    format!("run-{run}.reg")
}

fn answered_name(run: RunId) -> String {
    format!("run-{run}.answered")
}

fn retried_name(run: RunId) -> String {
    format!("run-{run}.retried")
}

fn closed_name(run: RunId) -> String {
    format!("run-{run}.closed")
}

/// The tag of a closed mark's line ([`Journals::close`], bn-2wci).
const CLOSED_TAG: &str = "PPCLS1";

/// The most bytes of a closed mark read: its one line is under 100.
const MAX_CLOSED_MARK: u64 = 256;

/// The longest `CLOSE` record: its 16 bytes and the longest detail.
pub const MAX_CLOSE_RECORD: usize = record_len(16 + MAX_CLOSE_DETAIL);

/// Where a closed mark says its journal's `CLOSE` is (bn-2wci).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClosedAt {
    /// The journal's length, its `CLOSE` the last record.
    len: u64,
    /// The offset of the `CLOSE`.
    at: u64,
    /// The `CLOSE`'s journal sequence number.
    jseq: u64,
}

impl ClosedAt {
    fn line(self, run: RunId) -> String {
        format!(
            "{CLOSED_TAG} run={run} len={} at={} jseq={}\n",
            self.len, self.at, self.jseq
        )
    }

    /// The mark `text` of `run`, if it is exactly one line of the form
    /// [`ClosedAt::line`] writes with a `CLOSE` of a length a `CLOSE`
    /// can have.
    fn parse(text: &[u8], run: RunId) -> Option<Self> {
        let num = |w: &str| {
            (!w.is_empty() && w.len() <= 20 && w.bytes().all(|b| b.is_ascii_digit()))
                .then(|| w.parse::<u64>().ok())
                .flatten()
        };
        let line = std::str::from_utf8(text).ok()?.strip_suffix('\n')?;
        let rest = line.strip_prefix(&format!("{CLOSED_TAG} run={run} len="))?;
        let (len, rest) = rest.split_once(" at=")?;
        let (at, jseq) = rest.split_once(" jseq=")?;
        let c = Self {
            len: num(len)?,
            at: num(at)?,
            jseq: num(jseq)?,
        };
        let size = c.len.checked_sub(c.at)?;
        (size >= record_len(16) as u64 && size <= MAX_CLOSE_RECORD as u64).then_some(c)
    }
}

/// Which check of [`closed_mark_at`] refused a closed mark.
///
/// One code per check ([`ClosedMark::Bad`]; bn-2wci), in the order the
/// checks are made: a test can say which one refused, not only that one
/// did (review F5 of bn-2wci's Mythos review).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkFault {
    /// The mark is not the service's private regular file, or does not
    /// read.
    MarkUnreadable,
    /// The mark is not one well-formed line of this run with a length a
    /// `CLOSE` can have.
    NotWellFormed,
    /// The journal is not the service's private regular file, or does not
    /// read.
    JournalUnreadable,
    /// The journal is longer than the evaluator reads.
    PastBound,
    /// The journal is not as long as the mark says.
    Length,
    /// The bytes at the mark's offset are no whole record of the run with
    /// the mark's number: the defect [`decode_one`] found.
    Record(Defect),
    /// They are one record and more bytes after it.
    NotOneRecord,
    /// They are one record of the run, not a well-formed `CLOSE`.
    NotClose,
}

/// What a run's closed mark says, checked against its journal
/// ([`closed_mark_at`]; bn-2wci).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClosedMark {
    /// No mark: the journal is read whole.
    Unmarked,
    /// A mark, and its journal ends, where the mark says, with this
    /// well-formed `CLOSE` of the run.
    Closed(Close),
    /// A mark that does not match its journal: the check that refused it
    /// and why. The run is not taken as closed by its mark.
    Bad(MarkFault, String),
}

/// `run`'s closed mark (`run-<id>.closed`) in the journal directory
/// `dir`, checked against its journal, with the checks of every file
/// there for `euid`; and the bytes read for it (bn-2wci).
///
/// A mark is a line `PPCLS1 run=<id> len=<L> at=<A> jseq=<N>`
/// ([`Journals::close`] writes it once the `CLOSE` is synced). It holds
/// only when the journal is `L` bytes long and the bytes from `A` to `L`
/// are one whole record of `run` with sequence number `N` that is a
/// well-formed `CLOSE`, and the journal is no longer than the
/// evaluator reads ([`super::evaluate::MAX_JOURNAL_BYTES`]) ([`close_at`]).
/// So at most [`MAX_CLOSE_RECORD`] bytes of the journal are read,
/// whatever its size. Anything else, an entry at the
/// mark's name that is not the service's regular file among them, is
/// [`ClosedMark::Bad`], never closed. No mark ([`ClosedMark::Unmarked`]):
/// the caller reads the journal whole.
#[must_use]
pub fn closed_mark_at(dir: &File, run: RunId, euid: u32) -> (ClosedMark, u64) {
    let bad = |fault: MarkFault, why: String, read: u64| (ClosedMark::Bad(fault, why), read);
    let mark = match open_in(dir, &closed_name(run), nix::fcntl::OFlag::O_RDONLY, euid) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (ClosedMark::Unmarked, 0),
        Err(e) => {
            return bad(
                MarkFault::MarkUnreadable,
                format!("the mark cannot be read: {e}"),
                0,
            );
        }
    };
    let mut text = Vec::new();
    if let Err(e) = mark.take(MAX_CLOSED_MARK + 1).read_to_end(&mut text) {
        return bad(
            MarkFault::MarkUnreadable,
            format!("the mark cannot be read: {e}"),
            0,
        );
    }
    let mut read = text.len() as u64;
    let Some(at) = ClosedAt::parse(&text, run) else {
        return bad(
            MarkFault::NotWellFormed,
            "the mark is not well-formed".to_owned(),
            read,
        );
    };
    let journal = match open_journal_at(dir, run, euid) {
        Ok(j) => j,
        Err(e) => {
            return bad(
                MarkFault::JournalUnreadable,
                format!("the journal cannot be read: {e}"),
                read,
            );
        }
    };
    match close_at(&journal, at, run, &mut read) {
        Ok(close) => (ClosedMark::Closed(close), read),
        Err((fault, why)) => bad(fault, why, read),
    }
}

/// The `CLOSE` the mark `at` says `run`'s journal `journal` ends with,
/// or the check that refuses it and why; the bytes read are added to
/// `read`. The checks of a mark's journal ([`closed_mark_at`]), and of a
/// journal before the backfill marks it ([`Journals::mark`]), so the
/// backfill writes no mark its reader refuses (review F3 of bn-2wci's
/// Mythos review).
fn close_at(
    journal: &File,
    at: ClosedAt,
    run: RunId,
    read: &mut u64,
) -> Result<Close, (MarkFault, String)> {
    use std::os::unix::fs::FileExt as _;
    let unreadable = |e: io::Error| {
        (
            MarkFault::JournalUnreadable,
            format!("the journal cannot be read: {e}"),
        )
    };
    let len = journal.metadata().map_err(unreadable)?.len();
    // The evaluator's bound, as a whole read has it: no mark makes
    // closed a journal no evaluation can read (review th-24ba2p).
    if len > super::evaluate::MAX_JOURNAL_BYTES {
        return Err((
            MarkFault::PastBound,
            format!(
                "the journal is {len} bytes, past the {} a journal can be",
                super::evaluate::MAX_JOURNAL_BYTES
            ),
        ));
    }
    if len != at.len {
        return Err((
            MarkFault::Length,
            format!("the journal is {len} bytes, the mark says {}", at.len),
        ));
    }
    let mut tail = vec![0u8; usize::try_from(at.len - at.at).unwrap_or(0)];
    journal
        .read_exact_at(&mut tail, at.at)
        .map_err(unreadable)?;
    *read += tail.len() as u64;
    #[cfg(test)]
    tests::JOURNAL_BYTES.with(|n| n.set(n.get() + tail.len() as u64));
    match decode_one(&tail, at.jseq, run) {
        Ok((record, used)) if used == tail.len() => record.close().ok_or_else(|| {
            (
                MarkFault::NotClose,
                format!("the record at {} is not a CLOSE", at.at),
            )
        }),
        Ok(_) => Err((
            MarkFault::NotOneRecord,
            format!("more than one record at {}", at.at),
        )),
        Err(defect) => Err((
            MarkFault::Record(defect),
            format!("no CLOSE at {}: {defect:?}", at.at),
        )),
    }
}

/// Syncs the journal `f` before the backfill writes its mark
/// ([`Journals::mark`]); in tests the sync is counted with it, so a test
/// sees whether the mark was begun after it (review F4 of bn-2wci's
/// Mythos review).
fn sync_before_mark(f: &File) -> io::Result<()> {
    f.sync_all()?;
    #[cfg(test)]
    tests::BACKFILL_SYNCS.with(|n| n.set(n.get() + 1));
    Ok(())
}

/// A closed journal with no mark, found by a whole read, and the mark it
/// is to get ([`Journals::to_mark`], [`Journals::mark`]; bn-2wci).
///
/// Recovery collects these and the service marks them after `READY=1`,
/// one at a time while it is idle ([`Backfill`]), so that marking, whose
/// `fsync`s take milliseconds each, takes no time from recovery's
/// responses to lost runs (review F1 of bn-2wci's Mythos review).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ToMark {
    /// The run.
    pub run: RunId,
    at: ClosedAt,
}

/// The marking of the closed journals with no mark a start found.
///
/// It runs after `READY=1` ([`ToMark`]): one journal a [`Backfill::step`],
/// and the service steps only while no run is open and the ring is not
/// behind (bn-2wci; review F1 of bn-2wci's Mythos review). What it did is
/// counted, so that marks that cannot be written are seen (review F8):
/// the service says so on stderr when the last is done.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Backfill {
    left: std::collections::VecDeque<ToMark>,
    /// Journals marked.
    pub marked: u64,
    /// Journals not marked: their journal no longer held the `CLOSE` the
    /// whole read found ([`Journals::mark`] returned `false`).
    pub skipped: u64,
    /// Journals whose mark could not be written, and the last such
    /// failure's run, step and errno. They are read whole again, and
    /// marked, at a later start.
    pub failed: u64,
    /// The last failure.
    pub last_failure: Option<(RunId, Op, i32)>,
}

impl Backfill {
    /// The marking of `to_mark`, in that order.
    #[must_use]
    pub fn new(to_mark: Vec<ToMark>) -> Self {
        Self {
            left: to_mark.into(),
            ..Self::default()
        }
    }

    /// The journals left to mark.
    #[must_use]
    pub fn left(&self) -> usize {
        self.left.len()
    }

    /// Marks the next journal left ([`Journals::mark`]), if there is one;
    /// whether there was.
    pub fn step(&mut self, journals: &Journals) -> bool {
        let Some(m) = self.left.pop_front() else {
            return false;
        };
        match journals.mark(m) {
            Ok(true) => self.marked += 1,
            Ok(false) => self.skipped += 1,
            Err((op, errno)) => {
                self.failed += 1;
                self.last_failure = Some((m.run, op, errno));
            }
        }
        true
    }
}

/// The bytes at the end of the status log that recovery reads for the
/// marker writes that failed ([`Journals::unwritten_tries`]).
///
/// 4 MiB (review th-1h84io of cr-o2g1f7): tens of thousands of its lines
/// (one is 60 to 200 bytes), a read that does not grow with the log. A run
/// whose failed write has left the tail reads by its marker again until
/// its next try, which logs anew if it fails, so it gains at most one turn
/// each time its line leaves the tail. When that happens before every
/// start (more than 4 MiB logged between starts, or the log cut by hand),
/// a run whose marker writes fail before the file is made ranks by its
/// stale marker each time and can take every turn: a limit kept as it is
/// (review F1 of bn-1rap's Mythos review; docs/sandbox-plan.md).
pub const UNWRITTEN_TAIL: u64 = 4 << 20;

/// What the tail of the status log says of the marker writes that failed
/// ([`Journals::unwritten_tries`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unwritten {
    /// The highest try whose marker could not be written, of each run
    /// asked for.
    pub by_run: BTreeMap<RunId, u64>,
    /// The highest such try of any run, 0 with none.
    pub highest: u64,
}

/// The tag of a retried marker's line ([`Journals::put_retried`]).
const RETRIED_TAG: &str = "PPRTY2";

/// The run id of a name's `<16 hex>` part, if it is exactly that (lower
/// case, as [`RunId`] displays).
///
/// Install's open-run gate names runs by it too, so a name recovery does not read as a run's (`run-<16 HEX>`) is
/// no run's for either (review cr-3ibwhf).
#[must_use]
pub fn parse_run_name(id: &[u8]) -> Option<RunId> {
    if id.len() != 16
        || !id
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(id).ok()?, 16)
        .ok()
        .map(RunId)
}

/// What [`Journals::on_disk`] found in the journal directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnDisk {
    /// Runs with a registration (`run-<id>.reg`).
    pub registered: std::collections::BTreeSet<RunId>,
    /// Runs with a journal (`run-<id>.journal`).
    pub journaled: std::collections::BTreeSet<RunId>,
    /// Runs with a retried marker (`run-<id>.retried`).
    pub retried: std::collections::BTreeSet<RunId>,
}

fn errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// The journals of one service. See the module documentation.
#[derive(Debug)]
pub struct Journals {
    cfg: Config,
    /// The effective UID at start, which owns every file the journals use.
    euid: u32,
    dir: File,
    status: File,
    /// The status log opened to read, for [`Journals::unwritten_tries`], or
    /// the errno its open gave: the log is opened to write alone, as a
    /// log the service cannot read (mode `0200`) still serves (review F4
    /// of bn-1rap's Mythos review).
    status_read: Result<File, i32>,
    /// The status log failed; no more lines are tried.
    status_broken: bool,
    /// The reserve file is in the directory.
    reserve: bool,
    failure: Option<Failure>,
    runs: BTreeMap<RunId, RunJournal>,
    /// Recently closed runs, and whether a `LATE-EVENT` line names each.
    closed: BTreeMap<RunId, bool>,
    /// `closed` in closing order, to forget the oldest.
    closed_order: VecDeque<RunId>,
    /// Journal syncs made ([`Journals::syncs`]).
    syncs: u64,
    /// The longest a synced record waited for its sync since
    /// [`Journals::take_longest_deferral`] last took it (bn-ut3f).
    longest_deferral: std::time::Duration,
    /// Closed marks [`Journals::close`] could not write, and the last such
    /// failure ([`Journals::unwritten_marks`]; review F8 of bn-2wci's
    /// Mythos review).
    unwritten_marks: (u64, Option<(RunId, Op, i32)>),
}

impl Journals {
    /// Opens the journal directory and the status log, and writes the
    /// reserve.
    ///
    /// # Errors
    ///
    /// When the configuration is invalid; the journal directory or the
    /// status log's directory is not owned by this service's effective UID
    /// or can be written by another user; a directory above either is not
    /// owned by the effective UID or root or can be written by another
    /// user (unless root's and sticky); the journal directory has any group
    /// or other permission bit; either path has a symbolic link in it;
    /// either cannot be opened; a `reserve` in the journal directory is not
    /// a regular file of the effective UID's with no group or other
    /// permission bit; the journal directory, the status log's directory or
    /// the status log is on a filesystem not in [`DURABLE_FILESYSTEMS`];
    /// the status log is not a regular file (a symlink is not followed), is
    /// not owned by the effective UID, can be written by its group or
    /// others, or is on the journal directory's filesystem; the status log's directory cannot be synced;
    /// or the reserve cannot be written and synced. A refused status log
    /// that existed is left as it was. A service that gets this error must
    /// not start.
    pub fn start(cfg: Config) -> io::Result<Self> {
        if cfg.max_run_bytes < 2 * TAIL_ROOM || cfg.flush_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max_run_bytes below twice TAIL_ROOM, or flush_bytes 0",
            ));
        }
        // No other user may change the journals, the status log, or the
        // directories that hold them: each is checked before anything is
        // created, and an existing status log before anything is written.
        let euid = nix::unistd::geteuid().as_raw();
        let dir = open_safe_dir(&cfg.dir, euid)?;
        refuse_open_journal_dir(&dir, &cfg.dir)?;
        refuse_not_durable(&dir, "the journal directory", &cfg.dir)?;
        let parent_path = status_parent(&cfg.status_log);
        let parent = open_safe_dir(parent_path, euid)?;
        let Some(name) = cfg.status_log.file_name() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the status log's path has no file name",
            ));
        };
        // The status log must be a regular file that survives a reboot, on
        // another filesystem than the journals: a full or failing journal
        // disk must not take the record of its own failure with it.
        refuse_not_durable(&parent, "the status log", &cfg.status_log)?;
        let same_fs = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the status log is on the journals' filesystem",
            )
        };
        // By the filesystem, not the device number: two subvolumes of one
        // btrfs have two (bn-mjx1).
        if one_filesystem(&parent, &dir)? {
            return Err(same_fs());
        }
        let status = File::from(nix::fcntl::openat(
            &parent,
            name,
            nix::fcntl::OFlag::O_WRONLY
                | nix::fcntl::OFlag::O_APPEND
                | nix::fcntl::OFlag::O_CREAT
                | nix::fcntl::OFlag::O_NOFOLLOW
                // No reader needed for a FIFO: it is refused below, not
                // waited on.
                | nix::fcntl::OFlag::O_NONBLOCK
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )?);
        let m = status.metadata()?;
        if !m.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the status log is not a regular file",
            ));
        }
        if !status_file_is_safe(m.uid(), m.mode(), euid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "the status log {} (UID {}, mode {:04o}) is not this service's alone",
                    cfg.status_log.display(),
                    m.uid(),
                    m.mode() & 0o7777
                ),
            ));
        }
        if one_filesystem(&status, &dir)? {
            return Err(same_fs());
        }
        refuse_not_durable(&status, "the status log", &cfg.status_log)?;
        let status_read = open_to_read(&parent, name, &m);
        // The status log's directory entry must survive a crash as well: it
        // holds the failures the journals cannot.
        sync_opened_dir(&parent, parent_path)?;
        {
            let mut f = open_reserve(&dir, euid)?;
            let zeros = vec![0u8; 64 * 1024];
            let mut left = cfg.reserve_bytes;
            while left > 0 {
                let n = usize::try_from(left.min(zeros.len() as u64)).unwrap_or(zeros.len());
                f.write_all(&zeros[..n])?;
                left -= n as u64;
            }
            f.sync_all()?;
        }
        dir.sync_all()?;
        let mut j = Self {
            euid,
            dir,
            status,
            status_read,
            status_broken: false,
            reserve: true,
            failure: None,
            runs: BTreeMap::new(),
            closed: BTreeMap::new(),
            closed_order: VecDeque::new(),
            syncs: 0,
            longest_deferral: std::time::Duration::ZERO,
            unwritten_marks: (0, None),
            cfg,
        };
        j.status(&format!(
            "START reserve={} max_run_bytes={}",
            j.cfg.reserve_bytes, j.cfg.max_run_bytes
        ));
        if let Some(f) = j.failure {
            return Err(io::Error::from_raw_os_error(f.errno));
        }
        Ok(j)
    }

    /// The path of `run`'s journal, for readers. The writer itself opens
    /// the journal in the directory it checked at start.
    #[must_use]
    pub fn path(&self, run: RunId) -> PathBuf {
        self.cfg.dir.join(journal_name(run))
    }

    /// The first failure, if any. It never clears.
    #[must_use]
    pub const fn failure(&self) -> Option<Failure> {
        self.failure
    }

    /// Creates the journal of a new run.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] after a failure, or when creating the file or
    /// syncing the directory fails (which is then the failure);
    /// [`Error::RunOpen`] or [`Error::Exists`] when the run has a journal;
    /// [`Error::NoDescriptor`] when the open had no descriptor (`EMFILE`,
    /// `ENFILE`): the `O_EXCL` open made no file, so nothing of the run is
    /// written, and the failure is not sticky (bn-389u).
    pub fn create(&mut self, run: RunId) -> Result<(), Error> {
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        if self.runs.contains_key(&run) {
            return Err(Error::RunOpen(run));
        }
        let file = match create_fault().map_or_else(
            || {
                open_in(
                    &self.dir,
                    &journal_name(run),
                    nix::fcntl::OFlag::O_WRONLY
                        | nix::fcntl::OFlag::O_APPEND
                        | nix::fcntl::OFlag::O_CREAT
                        | nix::fcntl::OFlag::O_EXCL,
                    self.euid,
                )
            },
            |e| Err(io::Error::from_raw_os_error(e)),
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(Error::Exists(run)),
            Err(e) if no_descriptor(errno(&e)) => {
                return Err(Error::NoDescriptor {
                    op: Op::Create,
                    errno: errno(&e),
                });
            }
            Err(e) => return Err(self.fail(Op::Create, errno(&e), Some(run))),
        };
        self.runs.insert(run, RunJournal::new(file, 0, 0));
        if let Err(e) = self.dir.sync_all() {
            return Err(self.fail(Op::SyncDir, errno(&e), Some(run)));
        }
        Ok(())
    }

    /// Opens the journal of a run the writer did not close: cuts the tail
    /// after the last good record, syncs, and appends a [`Kind::Resume`]
    /// record with the bytes cut. The run will not close complete.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] after a failure, or when reading, cutting or
    /// writing fails; [`Error::RunOpen`] when the journal is open;
    /// [`Error::AlreadyClosed`] when its last good record is a close;
    /// [`Error::UnknownRun`] when it has no journal file.
    pub fn resume(&mut self, run: RunId) -> Result<Resumed, Error> {
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        if self.runs.contains_key(&run) {
            return Err(Error::RunOpen(run));
        }
        let mut file = match open_in(
            &self.dir,
            &journal_name(run),
            nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_APPEND,
            self.euid,
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::UnknownRun(run)),
            Err(e) => return Err(self.fail(Op::Read, errno(&e), Some(run))),
        };
        let mut bytes = Vec::new();
        if let Err(e) = file.read_to_end(&mut bytes) {
            return Err(self.fail(Op::Read, errno(&e), Some(run)));
        }
        let s = scan(&bytes, run);
        if s.records.last().is_some_and(|r| r.kind == Kind::Close) {
            return Err(Error::AlreadyClosed(run));
        }
        if s.tail_len > 0 {
            if let Err(e) = file.set_len(s.valid_len) {
                return Err(self.fail(Op::Truncate, errno(&e), Some(run)));
            }
            if let Err(e) = file.sync_all() {
                return Err(self.fail(Op::Fsync, errno(&e), Some(run)));
            }
        }
        let kept = s.records.len() as u64;
        let mut j = RunJournal::new(file, s.valid_len, kept);
        j.resumed = true;
        self.runs.insert(run, j);
        self.status(&format!("RESUME run={run} torn={} kept={kept}", s.tail_len));
        let rec = Resume {
            torn_bytes: s.tail_len,
            records_kept: kept,
        };
        self.write_own(run, Kind::Resume, &rec.encode());
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        Ok(Resumed {
            torn_bytes: s.tail_len,
            records_kept: kept,
            defect: s.defect,
        })
    }

    /// Appends a record of the collector's to `run`'s journal. It is
    /// written at the next flush; an append flushes on its own when the
    /// buffer reaches [`Config::flush_bytes`].
    ///
    /// The run's state is settled before the record is looked at: a record
    /// for a closed run is late ([`Journals::not_open`]) whatever it is, and
    /// a record the journal refuses for an open run still costs that run
    /// its completeness.
    ///
    /// # Errors
    ///
    /// [`Error::LateEvent`] or [`Error::UnknownRun`] when the run has no
    /// open journal (closed, or never had one); for an open run,
    /// [`Error::JournalOwnKind`] for the journal's own kinds and
    /// [`Error::TooLong`] for a payload over [`MAX_PAYLOAD`]: the record is
    /// counted as dropped and a [`GapReason::REFUSED`] gap goes into its
    /// journal (coalesced past the bound), so it will not close complete.
    /// The first [`REFUSED_LINES_PER_RUN`] refusals of a run each get a
    /// `RECORD-REFUSED` status line naming the run, the kind and the length;
    /// the rest are counted and written as one `RECORD-REFUSED-COALESCED
    /// run=… count=… refused=…` line when the run closes (or at finish,
    /// with `open`), so the status log grows by a bounded number of lines
    /// per run however many records are refused. A record dropped by the bound or after a failure is
    /// not an error.
    pub fn append(&mut self, run: RunId, kind: Kind, payload: &[u8]) -> Result<Appended, Error> {
        if !self.runs.contains_key(&run) {
            return Err(self.not_open(run, kind));
        }
        let refused = if kind.is_journal_own() {
            Some(Error::JournalOwnKind(kind))
        } else if payload.len() > MAX_PAYLOAD {
            Some(Error::TooLong(payload.len()))
        } else {
            None
        };
        if let Some(e) = refused {
            self.refuse_record(run, kind, payload.len());
            return Err(e);
        }
        let failed = self.failure.is_some();
        let (max, flush_bytes) = (self.cfg.max_run_bytes, self.cfg.flush_bytes);
        let j = self.runs.get_mut(&run).ok_or(Error::UnknownRun(run))?;
        // The response's records, and the stop's, have room of their own,
        // which the bound on the others leaves free.
        let respond = matches!(kind, Kind::Respond | Kind::Stop);
        if failed || (j.bounded && !respond) {
            j.dropped += 1;
            return Ok(Appended::Dropped);
        }
        let room = TAIL_ROOM + if respond { 0 } else { respond_room(max) };
        let size = j.size() + record_len(payload.len()) as u64;
        if size + room > max {
            j.dropped += 1;
            if !j.bounded {
                self.hit_bound(run, 1);
            }
            return Ok(Appended::Dropped);
        }
        j.push(run, kind, payload);
        if j.buf.len() >= flush_bytes {
            self.flush_due_run(run);
        }
        Ok(Appended::Buffered)
    }

    /// Writes a gap record of the collector's into `run`'s journal now, if
    /// it fits before [`respond_room`] and [`TAIL_ROOM`]. Past that (the run is then bounded) or
    /// after a failure, the gap is only counted, and the close writes one
    /// [`GapReason::COALESCED`] gap for all of them. The run will not close
    /// complete.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownRun`] when the run has no open journal.
    pub fn gap(&mut self, run: RunId, gap: Gap) -> Result<(), Error> {
        let failed = self.failure.is_some();
        let max = self.cfg.max_run_bytes;
        if !self.runs.contains_key(&run) {
            return Err(self.not_open(run, Kind::Gap));
        }
        let j = self.runs.get_mut(&run).ok_or(Error::UnknownRun(run))?;
        j.gapped = true;
        let fits = j.size() + record_len(16) as u64 + TAIL_ROOM + respond_room(max) <= max;
        if failed || j.bounded || !fits {
            j.coalesced_gaps += 1;
            j.coalesced_lost = j.coalesced_lost.saturating_add(gap.count);
            if !failed && !j.bounded {
                self.hit_bound(run, 0);
            }
            return Ok(());
        }
        self.write_own(run, Kind::Gap, &gap.encode());
        Ok(())
    }

    /// Counts a refused record of open `run` as dropped and records a
    /// [`GapReason::REFUSED`] gap (through [`Journals::gap`], so past the
    /// bound or after a failure it is coalesced). The first
    /// [`REFUSED_LINES_PER_RUN`] refusals of a run each get a
    /// `RECORD-REFUSED` line; later ones are only counted, and close (or
    /// finish, for a run still open) writes one `RECORD-REFUSED-COALESCED`
    /// line with their number, so a stream of refused records cannot grow
    /// the status log without bound.
    fn refuse_record(&mut self, run: RunId, kind: Kind, len: usize) {
        let Some(j) = self.runs.get_mut(&run) else {
            return;
        };
        j.dropped += 1;
        j.refused += 1;
        if j.refused > REFUSED_LINES_PER_RUN {
            j.refused_unlogged += 1;
        } else {
            self.status(&format!("RECORD-REFUSED run={run} kind={kind:?} len={len}"));
        }
        let _ = self.gap(
            run,
            Gap {
                reason: GapReason::REFUSED,
                count: 1,
            },
        );
    }

    /// Marks `run` bounded and writes its one size-bound gap, with the
    /// records dropped at that point.
    fn hit_bound(&mut self, run: RunId, dropped: u64) {
        if let Some(j) = self.runs.get_mut(&run) {
            j.bounded = true;
            j.gapped = true;
        }
        self.status(&format!("GAP run={run} reason=size-bound"));
        let gap = Gap {
            reason: GapReason::SIZE_BOUND,
            count: dropped,
        };
        self.write_own(run, Kind::Gap, &gap.encode());
    }

    /// Writes and syncs `run`'s buffer now: `true` when every record
    /// appended to it is on disk (the response latches its evidence before
    /// it acts, bn-1yt3); `false` after any journal failure, or when the
    /// run has no open journal.
    pub fn sync(&mut self, run: RunId) -> bool {
        if !self.runs.contains_key(&run) {
            return false;
        }
        self.flush_run(run);
        self.failure.is_none()
    }

    /// Writes and syncs every open journal's buffer.
    pub fn flush_all(&mut self) {
        let runs: Vec<RunId> = self.runs.keys().copied().collect();
        for run in runs {
            self.flush_run(run);
        }
    }

    /// Writes every open journal's buffer, and syncs each journal whose
    /// last sync is [`Config::sync_every`] old or older (the collector's
    /// check, bn-314e).
    pub fn flush_due(&mut self) {
        let runs: Vec<RunId> = self.runs.keys().copied().collect();
        for run in runs {
            self.flush_due_run(run);
        }
    }

    /// The journal syncs made since start: each `fsync` of a journal's
    /// file after a write, at a flush or on request.
    #[must_use]
    pub const fn syncs(&self) -> u64 {
        self.syncs
    }

    /// The longest a record waited for its journal's sync (bn-ut3f): over
    /// the syncs made since the last call, and the records of the open
    /// journals still waiting at `now`. Each journal is synced at most
    /// once per [`Config::sync_every`] while the collector writes
    /// (bn-314e), so this is about that much, and more when the
    /// collector's turns or a sync itself take longer. It starts over at
    /// zero.
    pub fn take_longest_deferral(&mut self, now: std::time::Instant) -> std::time::Duration {
        let waiting = self
            .runs
            .values()
            .map(|j| j.unsynced_for(now))
            .max()
            .unwrap_or_default();
        std::mem::take(&mut self.longest_deferral).max(waiting)
    }

    /// The closed marks [`Journals::close`] synced a `CLOSE` for and could
    /// not write since start, and the last such failure: its run, step and
    /// errno (bn-2wci; review F8 of its Mythos review). Their journals are
    /// read whole until a start marks them. No status line names them:
    /// one would make a complete run read incomplete.
    #[must_use]
    pub const fn unwritten_marks(&self) -> (u64, Option<(RunId, Op, i32)>) {
        self.unwritten_marks
    }

    /// Closes `run`'s journal. Every record of the run is written and
    /// synced first; the run closes complete only if `claim_complete` (the
    /// collector's own verdict), that sync and every earlier one succeeded,
    /// no failure happened, nothing was dropped, no gap was written and the
    /// run was not resumed. The close record is written and synced; if
    /// that fails, the run is reported incomplete and the status log names
    /// it. Once the close record is synced, and only then, the journal gets
    /// its closed mark ([`closed_mark_at`], [`Closure::marked`]; bn-2wci),
    /// so the open-run gate and recovery need not read it whole: not after
    /// a failure, nor when the close record was not written.
    ///
    /// A detail over [`MAX_CLOSE_DETAIL`] does not stop the close: it is
    /// cut to fit, ending in `[detail truncated from N bytes]`, a
    /// `CLOSE-DETAIL-TRUNCATED` status line names the run, the run closes
    /// incomplete and [`Closure::detail_truncated`] is set.
    ///
    /// # Errors
    ///
    /// [`Error::LateEvent`] or [`Error::UnknownRun`] when the run has no
    /// open journal (closed, or never had one), whatever the detail.
    pub fn close(
        &mut self,
        run: RunId,
        claim_complete: bool,
        detail: &[u8],
    ) -> Result<Closure, Error> {
        if !self.runs.contains_key(&run) {
            return Err(self.not_open(run, Kind::Close));
        }
        let truncated = detail.len() > MAX_CLOSE_DETAIL;
        let detail = if truncated {
            let note = format!(" [detail truncated from {} bytes]", detail.len());
            self.status(&format!(
                "CLOSE-DETAIL-TRUNCATED run={run} len={}",
                detail.len()
            ));
            let mut d = detail[..MAX_CLOSE_DETAIL - note.len()].to_vec();
            d.extend_from_slice(note.as_bytes());
            d
        } else {
            detail.to_vec()
        };
        self.flush_run(run);
        let j = self.runs.get(&run).ok_or(Error::UnknownRun(run))?;
        let (gaps, lost) = (j.coalesced_gaps, j.coalesced_lost);
        let (refused, unlogged) = (j.refused, j.refused_unlogged);
        if unlogged > 0 {
            self.status(&format!(
                "RECORD-REFUSED-COALESCED run={run} count={unlogged} refused={refused}"
            ));
        }
        if gaps > 0 {
            self.status(&format!("GAP-COALESCED run={run} gaps={gaps} lost={lost}"));
            let gap = Gap {
                reason: GapReason::COALESCED,
                count: lost,
            };
            self.write_own(run, Kind::Gap, &gap.encode());
        }
        let failed = self.failure.is_some();
        let j = self.runs.get_mut(&run).ok_or(Error::UnknownRun(run))?;
        // Where the CLOSE goes: after every record written or buffered.
        let (at, jseq) = (j.size(), j.next_jseq);
        let rec = Close {
            complete: claim_complete
                && !truncated
                && !failed
                && !j.resumed
                && !j.gapped
                && j.dropped == 0,
            dropped: j.dropped,
            detail,
        };
        let payload = rec.encode();
        let written = self.write_own(run, Kind::Close, &payload);
        let complete = rec.complete && written && self.failure.is_none();
        let j = self.runs.remove(&run).ok_or(Error::UnknownRun(run))?;
        self.remember_closed(run, false);
        // The mark only once the CLOSE is on the disk: written, synced
        // through its last byte, and no failure (bn-2wci).
        let end = at + record_len(payload.len()) as u64;
        let synced = written
            && self.failure.is_none()
            && j.synced_jseq == jseq + 1
            && j.synced_len == end
            && j.written_len == end;
        let marked = synced
            && match self.put_closed(run, ClosedAt { len: end, at, jseq }) {
                Ok(()) => true,
                Err((op, errno)) => {
                    self.unwritten_marks.0 += 1;
                    self.unwritten_marks.1 = Some((run, op, errno));
                    false
                }
            };
        Ok(Closure {
            complete,
            dropped: j.dropped,
            coalesced_gaps: j.coalesced_gaps,
            detail_truncated: truncated,
            marked,
        })
    }

    /// Flushes every journal and ends the service's journaling. Journals
    /// still open stay unfinished, for [`Journals::resume`]; the status
    /// log then ends `EXIT open runs=N`, not `EXIT ok`.
    ///
    /// # Errors
    ///
    /// The sticky failure, if one happened; the service then exits with
    /// [`Failure::EXIT_CODE`].
    pub fn finish(mut self) -> Result<(), Failure> {
        self.flush_all();
        let open: Vec<(RunId, u64, u64)> = self
            .runs
            .iter()
            .filter(|(_, j)| j.coalesced_gaps > 0)
            .map(|(&r, j)| (r, j.coalesced_gaps, j.coalesced_lost))
            .collect();
        for (run, gaps, lost) in open {
            self.status(&format!(
                "GAP-COALESCED run={run} gaps={gaps} lost={lost} open"
            ));
        }
        let refused: Vec<(RunId, u64, u64)> = self
            .runs
            .iter()
            .filter(|(_, j)| j.refused_unlogged > 0)
            .map(|(&r, j)| (r, j.refused_unlogged, j.refused))
            .collect();
        for (run, unlogged, total) in refused {
            self.status(&format!(
                "RECORD-REFUSED-COALESCED run={run} count={unlogged} refused={total} open"
            ));
        }
        if let Some(f) = self.failure {
            self.status(&format!(
                "EXIT journal-fail op={} errno={}",
                f.op.name(),
                f.errno
            ));
            return Err(f);
        }
        if std::mem::take(&mut self.reserve) {
            let _ = self.remove_reserve();
            let _ = self.dir.sync_all();
        }
        // `EXIT ok` only when no run is open (review th-zbpdd7): a run left
        // open is named by its journal, which has no CLOSE.
        if self.runs.is_empty() {
            self.status("EXIT ok");
        } else {
            self.status(&format!("EXIT open runs={}", self.runs.len()));
        }
        self.failure.map_or(Ok(()), Err)
    }

    /// The refusal of a record for `run`, which has no open journal. If its
    /// journal is closed (remembered, or on disk with `CLOSE` last), the
    /// first such record writes a `LATE-EVENT` status-log line and the
    /// refusal is [`Error::LateEvent`]; else it is [`Error::UnknownRun`].
    ///
    /// A lookup that fails other than with `ENOENT` on the journal file
    /// cannot tell a closed run from none: it is a sticky failure
    /// ([`Op::LateLookup`]) with a `LATE-LOOKUP-FAIL` line naming the run,
    /// and the run gets a late marker. Later records for it are refused as
    /// late. The refusal is [`Error::Failed`].
    ///
    /// A run that is not remembered is looked up on disk in two steps, at
    /// most one of each per record: its late marker first, and only if
    /// there is none, its journal. A marker that passes the checks of every
    /// file in the directory means the run was closed and its late event
    /// logged already: the record is refused as late with no new line and
    /// no journal read, so a stream of late records over more runs than are
    /// remembered cannot grow the status log. A marker that is there but
    /// fails the checks is a sticky `late-lookup` failure, never taken as
    /// logged.
    fn not_open(&mut self, run: RunId, kind: Kind) -> Error {
        let logged = match self.closed.get(&run) {
            Some(&logged) => logged,
            None => match self.marked_late(run).and_then(|marked| {
                if marked {
                    Ok(Some(true))
                } else {
                    self.closed_on_disk(run)
                        .map(|closed| closed.then_some(false))
                }
            }) {
                Ok(Some(logged)) => {
                    self.remember_closed(run, logged);
                    logged
                }
                Ok(None) => return Error::UnknownRun(run),
                Err(e) => {
                    let n = errno(&e);
                    self.status(&format!(
                        "LATE-LOOKUP-FAIL run={run} kind={kind:?} errno={n}"
                    ));
                    self.remember_closed(run, true);
                    let failed = self.fail(Op::LateLookup, n, Some(run));
                    if let Err(e) = self.mark_late(run, kind) {
                        self.fail(Op::LateMark, errno(&e), Some(run));
                    }
                    return failed;
                }
            },
        };
        if !logged {
            self.status(&format!("LATE-EVENT run={run} kind={kind:?}"));
            self.closed.insert(run, true);
            if let Err(e) = self.mark_late(run, kind) {
                self.fail(Op::LateMark, errno(&e), Some(run));
            }
        }
        Error::LateEvent(run)
    }

    /// The path of `run`'s late-event marker, beside its journal.
    #[must_use]
    pub fn late_path(&self, run: RunId) -> PathBuf {
        self.cfg.dir.join(late_name(run))
    }

    /// The path of `run`'s registration ([`super::registry`]), beside its
    /// journal, for readers.
    #[must_use]
    pub fn registration_path(&self, run: RunId) -> PathBuf {
        self.cfg.dir.join(registration_name(run))
    }

    /// Writes `bytes` as `run`'s registration, `run-<id>.reg`, whole or not
    /// at all: into a new temporary file (one left by a writer that
    /// stopped half way is removed first), synced, renamed over the
    /// registration, and the directory synced. A registration that was
    /// there is replaced.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] after a failure, or when a step fails, which is
    /// then the sticky failure (as [`Op::Create`] for the temporary file
    /// and the rename, [`Op::Write`], [`Op::Fsync`] or [`Op::SyncDir`]):
    /// the registration may be missing or the earlier one, never torn.
    ///
    /// The temporary file's open with no descriptor (`EMFILE`, `ENFILE`)
    /// is [`Error::NoDescriptor`], not sticky: nothing was made (bn-389u).
    pub fn put_registration(&mut self, run: RunId, bytes: &[u8]) -> Result<(), Error> {
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        // Of write_whole's steps only the temporary file's open takes a
        // descriptor: an unlink or a rename never fails so.
        match self.write_whole(&registration_name(run), bytes) {
            Ok(()) => Ok(()),
            Err((Op::Create, e)) if no_descriptor(e) => Err(Error::NoDescriptor {
                op: Op::Create,
                errno: e,
            }),
            Err((op, e)) => Err(self.fail(op, e, Some(run))),
        }
    }

    /// Removes the registration of `run`, which has no journal, and syncs
    /// the directory: its journal could not be made for want of a
    /// descriptor ([`Error::NoDescriptor`]), and the run is refused
    /// (bn-389u). A crash before the removal leaves a registered run with
    /// no journal, which recovery answers and reads incomplete.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] after a failure, or when the removal or the sync
    /// fails, which is then the sticky failure: the registration may
    /// remain.
    pub fn withdraw_registration(&mut self, run: RunId) -> Result<(), Error> {
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        if self.runs.contains_key(&run) {
            return Err(Error::RunOpen(run));
        }
        if let Err(e) = self.unlink_absent_ok(&registration_name(run)) {
            return Err(self.fail(Op::Create, e, Some(run)));
        }
        sync_opened_dir(&self.dir, &self.cfg.dir)
            .map_err(|e| self.fail(Op::SyncDir, errno(&e), Some(run)))
    }

    /// Marks the registered `run`, which has no journal that reads, as
    /// answered by recovery's response (`run-<id>.answered`, holding
    /// `bytes`), whole or not at all as [`Journals::put_registration`]
    /// writes, with its failures.
    ///
    /// # Errors
    ///
    /// As for [`Journals::put_registration`].
    pub fn put_answered(&mut self, run: RunId, bytes: &[u8]) -> Result<(), Error> {
        self.put_whole(run, &answered_name(run), bytes)
    }

    /// Writes `run`'s retried marker: try number `tried`
    /// ([`Journals::next_try`]) and `step`, the step of a response a start
    /// tried for it that did not settle it, so later starts try first the
    /// runs tried longest ago (bn-1rap; review R2 of bn-9e1y). Nothing is
    /// written for a run a start deferred: its marker keeps its last try.
    /// By a temporary file, `fsync`, `renameat` and a directory `fsync`,
    /// over the last one.
    ///
    /// The marker only sets the order of retries and the open-run gate's
    /// advice, so a failure is not the journals' sticky one, and nothing
    /// stops for it (review N4 of bn-9e1y's recheck): the caller logs it
    /// with the try's number (`RETRIED-UNWRITTEN run=… try=…`), which
    /// recovery reads back ([`Journals::unwritten_tries`]). A write that
    /// failed before its rename keeps the last marker, and a temporary
    /// file if it made one (then the run's [`Mark`] is
    /// [`Mark::Unknown`]).
    ///
    /// # Errors
    ///
    /// The step that failed and its errno.
    pub fn put_retried(&self, run: RunId, tried: u64, step: &str) -> Result<(), (Op, i32)> {
        let line = format!("{RETRIED_TAG} run={run} try={tried} {step}\n");
        self.write_whole(&retried_name(run), line.as_bytes())
    }

    /// Writes `run`'s closed mark `c` ([`closed_mark_at`]; bn-2wci) by a
    /// temporary file, `fsync`, `renameat` and a directory `fsync`, so it
    /// is on the disk whole or not at all. The caller has synced the
    /// journal through its `CLOSE` first. A failure is not the journals'
    /// sticky one and gets no status line, which would name the run and so
    /// make it incomplete: the journal is only read whole until a start
    /// marks it.
    fn put_closed(&self, run: RunId, c: ClosedAt) -> Result<(), (Op, i32)> {
        self.write_whole(&closed_name(run), c.line(run).as_bytes())
    }

    /// `run`'s [`ClosedMark`] ([`closed_mark_at`]) with the bytes read for
    /// it.
    #[must_use]
    pub fn closed_mark(&self, run: RunId) -> (ClosedMark, u64) {
        closed_mark_at(&self.dir, run, self.euid)
    }

    /// The mark the journal of `run`, which `scan` read whole and which
    /// has no mark, is to get: a journal of an earlier version, or one
    /// whose mark a crash or a failed write kept from it (bn-2wci). Only
    /// when its last record is a well-formed `CLOSE` with nothing after it,
    /// the journal is no longer than the evaluator reads, and the mark's
    /// line reads back as itself ([`ClosedAt::parse`]: a `CLOSE` longer
    /// than [`MAX_CLOSE_RECORD`], which no `close` writes, would get a mark
    /// its reader refuses; review F3 of bn-2wci's Mythos review). Nothing
    /// is read or written: [`Journals::mark`] writes it.
    #[must_use]
    pub fn to_mark(run: RunId, scan: &Scan) -> Option<ToMark> {
        let last = scan.records.last()?;
        if scan.tail_len != 0 || scan.defect.is_some() || last.close().is_none() {
            return None;
        }
        let len = scan.valid_len;
        let at = ClosedAt {
            len,
            at: len.checked_sub(record_len(last.payload.len()) as u64)?,
            jseq: last.jseq,
        };
        (len <= super::evaluate::MAX_JOURNAL_BYTES
            && ClosedAt::parse(at.line(run).as_bytes(), run) == Some(at))
        .then_some(ToMark { run, at })
    }

    /// Writes the mark `m` ([`Journals::to_mark`]): the journal is opened
    /// again with the checks of every file there and checked as the mark's
    /// reader checks it ([`close_at`]: its length, and its `CLOSE` where
    /// the mark says), then synced, and only then is the mark written
    /// ([`Journals::put_closed`]), so the mark is never on the disk before
    /// the `CLOSE`. Returns whether it wrote the mark: not when the
    /// journal no longer matches.
    ///
    /// # Errors
    ///
    /// The step that failed and its errno; a failure is not the journals'
    /// sticky one.
    pub fn mark(&self, m: ToMark) -> Result<bool, (Op, i32)> {
        let f = open_journal_at(&self.dir, m.run, self.euid).map_err(|e| (Op::Read, errno(&e)))?;
        if close_at(&f, m.at, m.run, &mut 0).is_err() {
            return Ok(false);
        }
        sync_before_mark(&f).map_err(|e| (Op::Fsync, errno(&e)))?;
        self.put_closed(m.run, m.at)?;
        Ok(true)
    }

    /// [`Journals::to_mark`] and [`Journals::mark`] at once: marks closed
    /// the journal of `run`, which `scan` read whole; whether it wrote the
    /// mark.
    ///
    /// # Errors
    ///
    /// As [`Journals::mark`].
    pub fn mark_closed(&self, run: RunId, scan: &Scan) -> Result<bool, (Op, i32)> {
        Self::to_mark(run, scan).map_or(Ok(false), |m| self.mark(m))
    }

    /// The first record of `run`'s journal, if it reads whole as record 0
    /// of the run: its header, then its payload, so at most
    /// [`record_len`] of [`MAX_PAYLOAD`] bytes are read, whatever the
    /// journal's size. Recovery reads a marked run's `OPEN` by it
    /// (bn-2wci). `None` when there is no journal, it cannot be read, or
    /// its first record does not decode.
    #[must_use]
    pub fn first_record(&self, run: RunId) -> Option<Record> {
        use std::os::unix::fs::FileExt as _;
        let f = open_journal_at(&self.dir, run, self.euid).ok()?;
        let mut head = [0u8; HEADER_LEN];
        f.read_exact_at(&mut head, 0).ok()?;
        let plen = usize::try_from(le_u32(&head, 8)).ok()?;
        if plen > MAX_PAYLOAD {
            return None;
        }
        let mut buf = vec![0u8; record_len(plen)];
        f.read_exact_at(&mut buf, 0).ok()?;
        #[cfg(test)]
        tests::JOURNAL_BYTES.with(|n| n.set(n.get() + buf.len() as u64));
        decode_one(&buf, 0, run).ok().map(|(r, _)| r)
    }

    /// Removes `run`'s retried marker and its temporary file, if it has
    /// them, once its run is settled (review N5 of bn-9e1y's recheck). The
    /// directory is not synced: a marker that comes back after a crash
    /// only sets an order, of a run no start retries.
    ///
    /// # Errors
    ///
    /// The errno of the first removal that failed for another reason than
    /// that there was nothing.
    pub fn remove_retried(&self, run: RunId) -> Result<(), i32> {
        let tmp = self.unlink_absent_ok(&format!("{}.tmp", retried_name(run)));
        let marker = self.unlink_absent_ok(&retried_name(run));
        tmp.and(marker)
    }

    fn unlink_absent_ok(&self, name: &str) -> Result<(), i32> {
        match nix::unistd::unlinkat(&self.dir, name, nix::unistd::UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(nix::errno::Errno::ENOENT) => Ok(()),
            Err(e) => Err(e as i32),
        }
    }

    /// `run`'s [`Mark`] ([`retried_mark_at`]).
    #[must_use]
    pub fn retried_mark(&self, run: RunId) -> Mark {
        retried_mark_at(&self.dir, run, self.euid)
    }

    /// The tries whose marker could not be written, as the last
    /// [`UNWRITTEN_TAIL`] bytes of the status log have them: its
    /// `RETRIED-UNWRITTEN run=<id> try=<n> …` lines (review th-3eg5wc of
    /// cr-o2g1f7). The status log is the one record of them that a start
    /// which goes on has made, since a status-log line that fails is the
    /// journals' sticky failure. Only its tail is read, so the read is
    /// bounded however long the log grows (review th-1h84io), and a run is
    /// kept only if it is one of `runs`, the runs on disk; the highest try
    /// counts every run. A line not whole (no newline, or cut by the
    /// tail's start) is not read.
    ///
    /// # Errors
    ///
    /// The errno of a read of the status log that failed.
    pub fn unwritten_tries(&self, runs: &BTreeSet<RunId>) -> Result<Unwritten, i32> {
        use std::os::unix::fs::FileExt as _;
        const PREFIX: &[u8] = b"RETRIED-UNWRITTEN run=";
        let mut out = Unwritten::default();
        let mut take = |line: &[u8]| {
            let Some(rest) = line.strip_prefix(PREFIX) else {
                return;
            };
            let mut words = rest.split(|&b| b == b' ');
            let id = words.next();
            let tried = words
                .next()
                .and_then(|w| w.strip_prefix(b"try="))
                .and_then(|w| std::str::from_utf8(w).ok())
                .filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|w| w.parse::<u64>().ok());
            if let (Some(run), Some(tried)) = (id.and_then(parse_run_name), tried) {
                out.highest = out.highest.max(tried);
                if runs.contains(&run) {
                    let e = out.by_run.entry(run).or_insert(tried);
                    *e = (*e).max(tried);
                }
            }
        };
        let status = self.status_read.as_ref().map_err(|&e| e)?;
        let len = status.metadata().map_err(|e| errno(&e))?.len();
        // From the byte before the tail: up to the first newline is a line
        // the tail's start cuts (empty when it starts a line), not read.
        let mut at = len.saturating_sub(UNWRITTEN_TAIL + 1);
        let mut whole = at == 0;
        let mut buf = vec![0u8; 64 * 1024];
        let mut line: Vec<u8> = Vec::new();
        while at < len {
            let want = usize::try_from((len - at).min(buf.len() as u64)).unwrap_or(buf.len());
            let n = match status.read_at(&mut buf[..want], at) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(errno(&e)),
            };
            #[cfg(test)]
            tests::STATUS_READ.with(|r| r.set(r.get() + n as u64));
            at += n as u64;
            for &b in &buf[..n] {
                if b == b'\n' {
                    if whole {
                        take(&line);
                    }
                    whole = true;
                    line.clear();
                } else if line.len() < 4096 {
                    line.push(b);
                }
            }
        }
        Ok(out)
    }

    /// `run`'s retried marker ([`retried_at`]); `None` when there is none
    /// or it cannot be read or is not well-formed.
    #[must_use]
    pub fn retried(&self, run: RunId) -> Option<Retried> {
        retried_at(&self.dir, run, self.euid).ok().flatten()
    }

    /// The number the next try gets: one past the highest of the markers
    /// of `runs` (the runs with one on disk, [`OnDisk::retried`]), 1 when
    /// there is none. Markers removed since only lower the highest, and a
    /// marker that does not read counts for nothing, so a run's number is
    /// above that of every run with a marker tried before it.
    #[must_use]
    pub fn next_try<'a>(&self, runs: impl IntoIterator<Item = &'a RunId>) -> u64 {
        runs.into_iter()
            .filter_map(|&r| self.retried(r))
            .map(|m| m.tried)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Whether `run` has the marker [`Journals::put_answered`] writes.
    /// Opened in the checked directory with the checks of every file
    /// there.
    ///
    /// # Errors
    ///
    /// When it is there and cannot be opened, or fails the checks.
    pub fn answered(&self, run: RunId) -> io::Result<bool> {
        answered_at(&self.dir, run, self.euid)
    }

    /// Writes `bytes` as the file `name` of `run` in the journal
    /// directory, by a temporary file, `fsync`, `renameat` and a directory
    /// `fsync`.
    fn put_whole(&mut self, run: RunId, name: &str, bytes: &[u8]) -> Result<(), Error> {
        if let Some(f) = self.failure {
            return Err(Error::Failed(f));
        }
        self.write_whole(name, bytes)
            .map_err(|(op, e)| self.fail(op, e, Some(run)))
    }

    /// [`Journals::put_whole`]'s write, its failure returned and not made
    /// the journals' sticky one.
    fn write_whole(&self, name: &str, bytes: &[u8]) -> Result<(), (Op, i32)> {
        use nix::fcntl::OFlag;
        let tmp = format!("{name}.tmp");
        #[cfg(test)]
        tests::WHOLE_BEGUN.with(|c| {
            c.borrow_mut().push((
                name.to_owned(),
                self.syncs,
                tests::BACKFILL_SYNCS.with(std::cell::Cell::get),
            ));
        });
        match nix::unistd::unlinkat(
            &self.dir,
            tmp.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        ) {
            Ok(()) | Err(nix::errno::Errno::ENOENT) => {}
            Err(e) => return Err((Op::Create, e as i32)),
        }
        whole_fault(name, "create", Op::Create)?;
        let mut f = open_in(
            &self.dir,
            &tmp,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL,
            self.euid,
        )
        .map_err(|e| (Op::Create, errno(&e)))?;
        whole_fault(name, "write", Op::Write)?;
        f.write_all(bytes).map_err(|e| (Op::Write, errno(&e)))?;
        f.sync_all().map_err(|e| (Op::Fsync, errno(&e)))?;
        drop(f);
        whole_fault(name, "rename", Op::Create)?;
        nix::fcntl::renameat(&self.dir, tmp.as_str(), &self.dir, name)
            .map_err(|e| (Op::Create, e as i32))?;
        whole_fault(name, "syncdir", Op::SyncDir)?;
        sync_opened_dir(&self.dir, &self.cfg.dir).map_err(|e| (Op::SyncDir, errno(&e)))
    }

    /// `run`'s registration as it is on disk (at most
    /// [`super::registry::MAX_LEN`] + 1 bytes of it), or `None` when it
    /// has none. Opened in the checked directory with the checks of every
    /// file there.
    ///
    /// # Errors
    ///
    /// When it is there and cannot be opened or read, or fails the checks.
    pub fn registration(&self, run: RunId) -> io::Result<Option<Vec<u8>>> {
        registration_at(&self.dir, run, self.euid)
    }

    /// `run`'s journal as it is on disk, scanned, or `None` when it has
    /// none. Opened in the checked directory with the checks of every file
    /// there.
    ///
    /// # Errors
    ///
    /// When it is there and cannot be opened or read, or fails the checks.
    pub fn read_run(&self, run: RunId) -> io::Result<Option<Scan>> {
        let mut f = match open_journal_at(&self.dir, run, self.euid) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        #[cfg(test)]
        {
            tests::WHOLE_READS.with(|n| n.set(n.get() + 1));
            tests::JOURNAL_BYTES.with(|n| n.set(n.get() + bytes.len() as u64));
        }
        Ok(Some(scan(&bytes, run)))
    }

    /// The runs with a registration and the runs with a journal in the
    /// journal directory, by name, listed through the checked directory.
    ///
    /// # Errors
    ///
    /// When the directory cannot be listed.
    pub fn on_disk(&self) -> io::Result<OnDisk> {
        use std::os::unix::ffi::OsStrExt as _;
        let mut d = nix::dir::Dir::openat(
            &self.dir,
            ".",
            nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY,
            nix::sys::stat::Mode::empty(),
        )?;
        let mut found = OnDisk::default();
        for e in d.iter() {
            let e = e?;
            let name = std::ffi::OsStr::from_bytes(e.file_name().to_bytes());
            let Some(rest) = name.as_bytes().strip_prefix(b"run-") else {
                continue;
            };
            let (id, set) = if let Some(id) = rest.strip_suffix(b".reg") {
                (id, &mut found.registered)
            } else if let Some(id) = rest.strip_suffix(b".journal") {
                (id, &mut found.journaled)
            } else if let Some(id) = rest.strip_suffix(b".retried") {
                (id, &mut found.retried)
            } else {
                continue;
            };
            if let Some(run) = parse_run_name(id) {
                set.insert(run);
            }
        }
        Ok(found)
    }

    /// Writes `line` to the status log, synced, for a finding of the
    /// service's own that no journal can hold (recovery's `NO-JOURNAL`,
    /// `EPOCHLOST`, ...). A line about one run must hold `run=<16 hex>`.
    pub(crate) fn status_line(&mut self, line: &str) {
        self.status(line);
    }

    /// Writes out `run`'s journal and lets it go without a `CLOSE`: it
    /// stays unfinished on disk, as recovery leaves a run it cannot fence
    /// (after [`Kind::EpochLost`]). A later record for the run is refused
    /// as for a run that never had a journal.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownRun`] when it has no open journal; [`Error::Failed`]
    /// when the write fails (or failed earlier).
    pub fn release(&mut self, run: RunId) -> Result<(), Error> {
        if !self.runs.contains_key(&run) {
            return Err(Error::UnknownRun(run));
        }
        self.flush_run(run);
        self.runs.remove(&run);
        self.failure.map_or(Ok(()), |f| Err(Error::Failed(f)))
    }

    fn remove_reserve(&self) -> io::Result<()> {
        Ok(nix::unistd::unlinkat(
            &self.dir,
            RESERVE,
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        )?)
    }

    /// Makes `run`'s late-event marker, if it is not there, and syncs it
    /// and the directory.
    fn mark_late(&self, run: RunId, kind: Kind) -> io::Result<()> {
        let mut f = open_in(
            &self.dir,
            &late_name(run),
            nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_APPEND | nix::fcntl::OFlag::O_CREAT,
            self.euid,
        )?;
        if f.metadata()?.len() == 0 {
            f.write_all(format!("LATE-EVENT run={run} kind={kind:?}\n").as_bytes())?;
        }
        f.sync_all()?;
        sync_opened_dir(&self.dir, &self.cfg.dir)
    }

    /// Whether `run` has a late marker that passes the checks of
    /// [`open_in`]: `Ok(false)` when there is none (`ENOENT`), an error when
    /// one is there but fails them or cannot be opened.
    fn marked_late(&self, run: RunId) -> io::Result<bool> {
        match open_in(
            &self.dir,
            &late_name(run),
            nix::fcntl::OFlag::O_RDONLY,
            self.euid,
        ) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Whether `run`'s journal on disk ends with `CLOSE`: `Ok(false)` when
    /// it has no journal file (`ENOENT`), an error when it cannot be read.
    fn closed_on_disk(&self, run: RunId) -> io::Result<bool> {
        #[cfg(test)]
        tests::JOURNAL_READS.with(|n| n.set(n.get() + 1));
        let mut f = match open_in(
            &self.dir,
            &journal_name(run),
            nix::fcntl::OFlag::O_RDONLY,
            self.euid,
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)?;
        Ok(scan(&bytes, run)
            .records
            .last()
            .is_some_and(|r| r.kind == Kind::Close))
    }

    /// Remembers `run` as closed, forgetting the oldest past
    /// [`CLOSED_REMEMBERED`].
    fn remember_closed(&mut self, run: RunId, logged: bool) {
        match self.closed.entry(run) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(logged);
                self.closed_order.push_back(run);
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                *e.get_mut() |= logged;
            }
        }
        while self.closed_order.len() > CLOSED_REMEMBERED {
            if let Some(old) = self.closed_order.pop_front() {
                self.closed.remove(&old);
            }
        }
    }

    /// Writes one of the journal's own records into `run`'s journal and
    /// syncs it. After a failure it is still tried, so a close or a gap
    /// reaches the disk where it can. A record that would take the file past
    /// [`Config::max_run_bytes`] is not written: an `OVERFLOW` line names the
    /// run instead, and the run will not close complete. Returns whether the
    /// record was put in the buffer.
    fn write_own(&mut self, run: RunId, kind: Kind, payload: &[u8]) -> bool {
        let max = self.cfg.max_run_bytes;
        let Some(j) = self.runs.get_mut(&run) else {
            return false;
        };
        if j.size() + record_len(payload.len()) as u64 > max {
            j.gapped = true;
            self.status(&format!("OVERFLOW run={run} kind={kind:?}"));
            self.flush_run(run);
            return false;
        }
        j.push(run, kind, payload);
        self.flush_run(run);
        true
    }

    fn flush_run(&mut self, run: RunId) {
        self.write_run(run, true);
    }

    /// Writes `run`'s buffer; syncs it when its last sync is
    /// [`Config::sync_every`] old.
    fn flush_due_run(&mut self, run: RunId) {
        let every = self.cfg.sync_every;
        let due = self
            .runs
            .get(&run)
            .is_some_and(|j| j.synced_at.elapsed() >= every);
        self.write_run(run, due);
    }

    fn write_run(&mut self, run: RunId, sync: bool) {
        let Some(j) = self.runs.get_mut(&run) else {
            return;
        };
        let waited = j.unsynced_since;
        let (op, e) = match j.write_out(sync) {
            Ok(synced) => {
                self.syncs += u64::from(synced);
                if let (true, Some(t)) = (synced, waited) {
                    self.longest_deferral = self.longest_deferral.max(t.elapsed());
                }
                return;
            }
            Err(f) => f,
        };
        let first = self.failure.is_none();
        self.fail_at(op, errno(&e), Some(run), Some(run));
        if !first {
            // The first failure cut every journal back already.
            if let Some(j) = self.runs.get_mut(&run) {
                let (_, cut) = j.discard();
                if let Err(e) = cut {
                    let n = errno(&e);
                    self.status(&format!("TRUNCATE-FAIL run={run} errno={n}"));
                }
            }
        }
    }

    /// Records a failure of a file other than an open journal's (a
    /// create, a read, a registration, a marker): a status-log line, and on
    /// the first failure the sticky state, the reserve released and every
    /// open journal marked ([`Journals::mark_failed`]). Returns the sticky
    /// failure.
    fn fail(&mut self, op: Op, errno: i32, run: Option<RunId>) -> Error {
        self.fail_at(op, errno, run, None)
    }

    /// [`Journals::fail`], with `broken` the run whose open journal's own
    /// write or `fsync` failed, if one did.
    fn fail_at(&mut self, op: Op, errno: i32, run: Option<RunId>, broken: Option<RunId>) -> Error {
        let who = run.map_or_else(String::new, |r| format!(" run={r}"));
        self.status(&format!("JOURNAL-FAIL op={} errno={errno}{who}", op.name()));
        self.mark_failed(Failure { op, errno, run }, broken);
        Error::Failed(self.failure.unwrap_or(Failure { op, errno, run }))
    }

    /// The first failure: the sticky state, the reserve released, and each
    /// open journal given a gap and [`Kind::JournalFail`], synced. The
    /// journal of `broken`, whose own file failed, is cut back to its last
    /// sync and counts what it cut. Each other journal is written and
    /// synced once first and keeps its records: a failure of another file
    /// (another run's journal, the status log, a registration) does not
    /// cost it records a sync can keep, a violation's event among them
    /// (bn-314e review S3). Only if that write or sync fails is it cut too,
    /// with a `KEEP-FAIL` line.
    fn mark_failed(&mut self, failure: Failure, broken: Option<RunId>) {
        if self.failure.is_some() {
            return;
        }
        self.failure = Some(failure);
        if std::mem::take(&mut self.reserve) {
            match self.remove_reserve() {
                Ok(()) => self.status("RESERVE-RELEASED"),
                Err(e) => {
                    let n = errno(&e);
                    self.status(&format!("RESERVE-RELEASE-FAIL errno={n}"));
                }
            }
        }
        let reason = if failure.errno == libc::ENOSPC {
            GapReason::ENOSPC
        } else {
            GapReason::JOURNAL_FAILED
        };
        let mark = JournalFail {
            op: failure.op,
            errno: failure.errno,
        };
        let max = self.cfg.max_run_bytes;
        let mut lines = Vec::new();
        let mut synced = 0_u64;
        for (&run, j) in &mut self.runs {
            let keep = if broken == Some(run) {
                Err(None)
            } else {
                j.write_out(true).map_err(Some)
            };
            let count = match keep {
                Ok(s) => {
                    synced += u64::from(s);
                    0
                }
                Err(e) => {
                    if let Some((op, e)) = e {
                        lines.push(format!(
                            "KEEP-FAIL run={run} op={} errno={}",
                            op.name(),
                            errno(&e)
                        ));
                    }
                    let (count, cut) = j.discard();
                    if let Err(e) = cut {
                        lines.push(format!("TRUNCATE-FAIL run={run} errno={}", errno(&e)));
                    }
                    count
                }
            };
            j.dropped += count;
            j.gapped = true;
            lines.push(format!(
                "GAP run={run} reason={} dropped={count}",
                reason.name()
            ));
            if j.size() + (record_len(16) + record_len(8)) as u64 > max {
                lines.push(format!("OVERFLOW run={run} kind=JournalFail"));
                continue;
            }
            j.push(run, Kind::Gap, &Gap { reason, count }.encode());
            j.push(run, Kind::JournalFail, &mark.encode());
            match j.write_out(true) {
                Ok(s) => synced += u64::from(s),
                Err((op, e)) => {
                    lines.push(format!(
                        "UNRECORDED run={run} op={} errno={}",
                        op.name(),
                        errno(&e)
                    ));
                    let (_, cut) = j.discard();
                    if let Err(e) = cut {
                        lines.push(format!("TRUNCATE-FAIL run={run} errno={}", errno(&e)));
                    }
                }
            }
        }
        self.syncs += synced;
        for line in lines {
            self.status(&line);
        }
    }

    /// Appends one line to the status log and syncs it. A status log that
    /// fails is itself a journal failure; no more lines are tried.
    fn status(&mut self, line: &str) {
        if self.status_broken {
            return;
        }
        let mut b = Vec::with_capacity(line.len() + 1);
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        let r = self
            .status
            .write_all(&b)
            .and_then(|()| self.status.sync_all());
        if let Err(e) = r {
            self.status_broken = true;
            self.mark_failed(
                Failure {
                    op: Op::StatusLog,
                    errno: errno(&e),
                    run: None,
                },
                None,
            );
        }
    }

    /// Takes `file` as the open journal of `run`, as if created: a test
    /// puts a descriptor that fails (a pipe) in a journal's place.
    #[cfg(test)]
    pub(in crate::observer) fn adopt(&mut self, run: RunId, file: File) {
        self.runs.insert(run, RunJournal::new(file, 0, 0));
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
pub(super) mod tests;
