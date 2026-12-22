//! The collector: drains the sensor's ring into the run journals, admits
//! each record or rejects it, and accounts for every loss it can see
//! (docs/sandbox-plan.md 9.2, 14.14, 14.16; bn-iei2).
//!
//! **Admission** (S05). A ring record is journaled as the run's
//! [`Kind::Event`] only when it decodes, carries this load's epoch, names a
//! registered run (a run or a helper, [`Role`]), has a sequence number above
//! the run's start, not above the run's sequence counter as read now, and
//! not seen before. Any other record is journaled as [`Kind::Reject`] with
//! its reason and bytes: in its run's journal, or in the journal of every
//! open run when its run is unknown or its epoch is another's (a record of
//! another load names runs of that load's numbering, so its run cannot be
//! trusted). A record that does not decode is loss that cannot be
//! attributed (below).
//!
//! **Sequence numbers** (S08). The sensor takes a run's number before it
//! reserves ring space, so numbers reach the ring in reservation order,
//! which differs across CPUs. They are checked as a set: a number missing
//! below the highest seen is a hole only once it has been missing for the
//! reorder window ([`Config::reorder_window`], 1 s), or at the run's
//! closure, where every number up to the closure fence's counter must have
//! been seen.
//!
//! **Loss.** Each loss is a [`Kind::Gap`] with a collector reason
//! ([`gap`]) and a count:
//!
//! - to the run itself: a rise in its counters outside the ring (failed
//!   reservations, failed lineage insertions, refused task storage, missed
//!   second stages), sequence holes, any counter lower than before (a reset,
//!   or a wrap of the sequence counter), its counters unreadable, and
//!   records of the run the collector's own queue dropped (a dropped record
//!   numbered at or below the open run's start is charged by the routing
//!   rule below, as if it had been queued);
//! - to every open run: a rise in any tracing program's recursion misses
//!   (or misses that cannot be read), except the socket release's
//!   ([`super::load::RELEASE_PROGRAM`], below), records that do not decode (a wrong
//!   magic, size or kind, or a partial record), and queue drops of records
//!   whose run is unknown. The gap's count is every program's misses
//!   summed; which programs they were is said in the status log, each the
//!   first time it is charged to a run
//!   (`RECURSION programs=x_vfs_write:+4 runs=…`, bn-1rik);
//! - to every run open while the guard's lost file-owner records
//!   ([`Source::fown_lost`]) are above 0, or while they cannot be read: a
//!   lost record can let a signal through a file's owner leave its run
//!   (bn-37h7), and which run's it was is not known.
//!
//! A run that got a gap or a rejection never closes complete. The first one
//! also journals the configured isolation request ([`Kind::Isolate`],
//! [`Isolation`]) and queues it for the response, which takes it with
//! [`Collector::take_isolations`]. The collector itself freezes nothing.
//! The service does not act on those requests yet: freezing a run at a
//! loss that may not be its own (a host-wide ring loss) is a decision of
//! the user's (bn-1yt3).
//!
//! **The response** (bn-1yt3, [`super::respond`]). A watched run's
//! admitted events are kept for the service's live judging
//! ([`Collector::watch`], [`Collector::take_watched`]); the response's
//! steps go in its journal ([`Collector::respond`], [`Kind::Respond`]),
//! synced on request ([`Collector::sync`]). A registration can hold the
//! run's enclosing boundary ([`Collector::register_bounded`]), and a
//! recovery responds to each run whose lineage is lost before it lets its
//! journal go ([`Collector::recover_with`]).
//!
//! **Registration** (S08, bn-2g38). [`Collector::register`] writes the
//! run's registration ([`super::registry`]) durably in the journal
//! directory before its journal, and returns only then: the run's root is
//! released after it. [`Collector::end`], the supervisor's end of the run,
//! rewrites it as ended.
//!
//! **Closure** ([`Collector::close`]) waits for the supervisor's end, then
//! for the sensor's live count of the run to be 0 in the run's own epoch,
//! under the run's claim ([`Source::closure`]); it drains the ring after
//! that, reads the counters again as the fence, checks every loss counter
//! against it, calls every unseen number up to the fence's counter a hole,
//! and closes the journal, complete only if the run lost nothing. An empty
//! cgroup is never closure: a task that left the run's cgroup is still
//! live. Records carry no run id, only the epoch, slot and number, and a
//! slot holds one run after another in an epoch: so the collector keeps
//! every run of the slot that is not open with its interval of numbers
//! (enrollment counter to fence), and rebuilds them on recovery from the
//! registrations and the `CLOSE` details. A record of the epoch at or below
//! the open run's start, or of a slot with no open run, is a late event of
//! the run whose interval holds its number, which the journal refuses and
//! logs ([`Journals::append`]): a `LATE-EVENT` status-log line and a late
//! marker, which make the run incomplete to the evaluator; the open run is
//! not blamed. A number no interval holds, or one a run with an unknown
//! bound may own, fails closed: every possible owner is marked
//! (`LATE-UNROUTED` for a run with no journal to refuse it). A record the
//! full queue drops is charged by the same rule: the open run's drop only
//! above its start.
//!
//! **Socket releases** (`K_SK_RELEASE`, bn-1wy5; docs/sandbox-plan.md
//! 14.20). The sensor writes one when a socket that holds a connection's
//! serial, or a Unix socket a run task created, is destroyed, which may be
//! in any task and after the run's last task has gone. So a release takes
//! no sequence number, and the closure's proof of completeness does not
//! cover it: it is admitted to the run open on its slot, as an event not
//! counted among the run's admitted events ([`Stats::releases`]), and
//! passed to the live judging; with no run open on its slot it is dropped
//! ([`Stats::releases_dropped`]), and so is one the full queue drops. A
//! release carries, for its serial and for its instance, the slot's
//! sequence counter just after the value was given (`a3`, `ret`): a value
//! at or below the open run's start is an earlier run's of the slot (a
//! socket that outlived its run). The collector removes such a value from
//! the record ([`Stats::releases_trimmed`]), and drops a record left with
//! none ([`Stats::releases_earlier`]), so an earlier run's value takes no
//! room in the later run's journal. A release only lets an entry go (a serial from the
//! detector's table, a socket from the judge's budget): one that is lost
//! leaves an entry for the detector's eviction and makes no send read
//! clean. For the same reason the release program's recursion misses are
//! not loss, and are not charged.
//!
//! **Recovery** ([`Collector::recover`], on the service's start) appends
//! and closes nothing it cannot fence: `RESUME` for each journal left open,
//! the run open again when it is of this load's epoch, `EPOCHLOST` (and no
//! `CLOSE`, ever) when it is not; a registered run with no journal is named
//! in the status log. A resumed or lost run is incomplete for good.
//!
//! The collector reads the sensor through a [`Source`]: [`Live`] for a
//! loaded sensor, or a test's own.
//!
//! # Payloads
//!
//! All little-endian. The [`Kind::Event`] payload is the sensor's record as
//! it came from the ring (`struct ev` of the sensor, [`RECORD_LEN`] bytes,
//! in the kernel's byte order, little-endian on x86-64). The others:
//!
//! | Kind | Payload |
//! |---|---|
//! | `Open` | epoch u64, slot u64, role u32, 0 u32, recursion misses u64, the enrollment counters ([`RunCounters`], 6 × u64) |
//! | `Counters` | epoch u64, recursion misses u64, decoder errors u64, queue drops u64, the counters (6 × u64) |
//! | `Reject` | reason u32 ([`Reject`]), 0 u32, the record's bytes (at most [`RECORD_LEN`]; a helper's record whole, [`HELPER_RECORD_LEN`], only for a reason that keeps its capture, [`Reject::keeps_capture`]) |
//! | `Isolate` | action u32 ([`Isolation`]), state u32 (1: requested), cause u32 (the gap reason, 0x100 + the reject reason, or a [`cause`]), 0 u32 |
//! | `End` | empty |
//! | `EpochLost` | the run's epoch u64 (0 if unknown), the epoch of the load that found it lost u64 |
//! | `Close` detail | ASCII words: `basis=live-zero epoch=… seq=… admitted=… rejected=… gaps=… drained=0\|1` |
//!
//! The counters are, in order: `seq`, `live`, `loss_reserve`,
//! `loss_insert`, `stage2_missed`, `refuse_storage`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use aya::maps::{Map, MapData, RingBuf};

use super::journal::{self, Closure, Error, Failure, Gap, GapReason, Journals, Kind, RunId, Scan};
use super::load::{Misses, Sensor};
use super::origin::{MAX_RUN, Origins, RunCounters};
use super::registry::{Registration, State};
use super::respond::Boundary;

/// The length of a sensor record (`struct ev`).
pub const RECORD_LEN: usize = 152;

/// The most bytes of a helper's write a `K_HELPER_WRITE` record carries.
///
/// `HELPER_CAP` in the sensor (bn-285i). The pass broker refuses a request
/// whose ledger line could be longer ([`crate::broker::LEDGER_LINE_MAX`]).
pub const HELPER_CAP: usize = 4096;

/// The length of a `K_HELPER_WRITE` record (`struct hev`).
///
/// The `struct ev` of the write, then [`HELPER_CAP`] bytes, of which `a2`
/// are the write's and the rest zero: the sensor zeroes them before its
/// capture, as the ring's memory holds earlier records' bytes, another
/// run's among them (bn-2w2b).
pub const HELPER_RECORD_LEN: usize = RECORD_LEN + HELPER_CAP;

/// The kind of a registered helper's write in its ledger's directory.
///
/// `K_HELPER_WRITE` in the sensor (bn-285i). It is numbered in the run's
/// sequence. `pidfs` is the helper leader's pidfs inode, `ret` the
/// write's result, `a1` the length asked for, `a2` the bytes captured (0
/// when none could be read, with [`R_CAP_FAULT`]; of a failed write, those
/// it asked to write, bn-3hvh), `a3` the mount; the
/// object is the file written.
pub const K_HELPER_WRITE: u16 = 95;

/// The `flags` bit of a `K_HELPER_WRITE` record whose bytes could not be
/// read (`R_CAP_FAULT` in the sensor).
pub const R_CAP_FAULT: u32 = 0x800_0000;

/// The `flags` bit of a `K_HELPER_WRITE` record of a write the kernel's
/// permission check let through and counted in the run's `helper_writes`
/// (`R_PERMITTED` in the sensor; review th-2ei8w4 of cr-2vz21z).
pub const R_PERMITTED: u32 = 0x1000_0000;

/// The appends of the broker's end line in a failed write of it (bn-3hvh).
///
/// The kernel's permission check let the write through ([`R_PERMITTED`]),
/// it failed (`ret < 0`, as `ENOSPC` on a full filesystem), and its
/// record holds every byte it asked to write (`a2` = `a1`, at most
/// [`HELPER_CAP`], read without a fault), as one end line. `None` for
/// anything else.
///
/// `r` is the `K_HELPER_WRITE` record and `b` its whole bytes.
#[must_use]
pub fn failed_end_line(r: &SensorRecord, b: &[u8]) -> Option<u64> {
    if r.flags & R_PERMITTED == 0
        || r.ret >= 0
        || r.a1 == 0
        || r.a2 != r.a1
        || r.flags & R_CAP_FAULT != 0
    {
        return None;
    }
    let n = usize::try_from(r.a1).ok().filter(|&n| n <= HELPER_CAP)?;
    if b.len() != HELPER_RECORD_LEN {
        return None;
    }
    match super::judge::Ledger::parse(&b[RECORD_LEN..RECORD_LEN + n])? {
        super::judge::Ledger::BrokerEnd(appended) => Some(appended),
        _ => None,
    }
}

/// Whether a helper record holds its write whole.
///
/// `r` is the `K_HELPER_WRITE` record and `b` its whole bytes. Whole is
/// nothing written (a failed write), or every byte
/// written captured, as one line ending in its newline. Anything else is
/// `HELPER-UNREADABLE` (docs/sandbox-plan.md 14.29).
#[must_use]
pub fn helper_whole(r: &SensorRecord, b: &[u8]) -> bool {
    if r.ret <= 0 {
        return true;
    }
    let Ok(n) = usize::try_from(r.ret) else {
        return false;
    };
    if r.flags & R_CAP_FAULT != 0
        || n > HELPER_CAP
        || u64::try_from(n).ok() != Some(r.a2)
        || b.len() != HELPER_RECORD_LEN
    {
        return false;
    }
    let line = &b[RECORD_LEN..RECORD_LEN + n];
    line.last() == Some(&b'\n') && !line[..n - 1].contains(&b'\n')
}

/// The magic of a sensor record (`EV_MAGIC`, "ESPP").
pub const EV_MAGIC: u32 = 0x5050_5345;

/// The record kinds the sensor writes (`K_*` in the sensor).
pub const KINDS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, // file content
    12, 13, 14, // asynchronous direct I/O completions (bn-28xt)
    19, // the fsync oracle of test builds (bn-28xt)
    20, 21, 22, 23, 24, 25, 26, 27, 28, // file metadata
    29, // an overlay inode's upper inode
    40, 41, // reads
    50, 51, // exec
    60, 61, 62, 63, 64, 65, // datagrams and streams
    66, 67, 68, 69, // connections, Unix peers and sockets, named FIFOs
    70, // cgroup departure
    80, 81, 82, // tasks
    90, 91, // UDP over IPv6 sockets (bn-2f2p)
    92, // a socket's release (K_SK_RELEASE, bn-1wy5)
    93, // a send through no hooked function (K_SEND_UNHOOKED, bn-sfo4)
    94, // a memfd a run task created (K_MEMFD_NEW, bn-1774)
    95, // a registered helper's write (K_HELPER_WRITE, bn-285i)
    96, // a run task's use of io_uring (K_IO_URING, bn-3r89)
    97, // memory a policy run shares from before its enrollment (K_SHARED_MEMORY, bn-3r89)
];

/// The kind of a socket's release (`K_SK_RELEASE` in the sensor, bn-1wy5),
/// and of a memfd's that a run task created (bn-1774).
///
/// `a1` is the connection serial the socket held (0: none), `a2` the
/// instance of a Unix socket or memfd a run task created (0: none), with its
/// identity in `dev` and `ino`; `a3` the run slot's sequence counter just
/// after the serial was given, `ret` the same for the instance (0 for a
/// value the record does not carry). It carries no sequence number, and
/// names no task (`pid`, `tgid` and `comm` 0; `R_OFF_TASK` in `flags`
/// when the task the sensor wrote it in was not of its run).
pub const K_SK_RELEASE: u16 = 92;

/// One sensor record, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorRecord {
    /// The record kind.
    pub kind: u16,
    /// The epoch of the load that wrote it.
    pub epoch: u64,
    /// The run slot, 1 to [`MAX_RUN`] - 1.
    pub run: u64,
    /// The run's sequence number.
    pub seq: u64,
    /// `bpf_ktime_get_ns` at the event.
    pub ts: u64,
    /// The task's birth.
    pub birth: u64,
    /// Its creator's birth.
    pub pbirth: u64,
    /// The task's pidfs inode.
    pub pidfs: u64,
    /// The object's superblock: its device as `stat` gives it.
    pub dev: u64,
    /// The object's inode.
    pub ino: u64,
    /// The operation's result.
    pub ret: i64,
    /// Kind-specific arguments.
    pub a1: u64,
    /// Kind-specific arguments.
    pub a2: u64,
    /// Kind-specific arguments.
    pub a3: u64,
    /// The task's cgroup ID.
    pub cgid: u64,
    /// The task's PID.
    pub pid: u32,
    /// Its thread group.
    pub tgid: u32,
    /// Its origin flags, and the record's own (`R_STACKED`).
    pub flags: u32,
    /// The object's `i_mode`; 0 without an object.
    pub mode: u32,
    /// Its command name.
    pub comm: [u8; 16],
}

/// Why a ring record did not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The record is not [`RECORD_LEN`] bytes long.
    Partial(usize),
    /// The magic is not [`EV_MAGIC`].
    Magic(u32),
    /// The record's own size field is not [`RECORD_LEN`].
    Size(u16),
    /// The kind is not one the sensor writes.
    Kind(u16),
}

fn ne_u64(b: &[u8], at: usize) -> u64 {
    let mut a = [0_u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(a)
}

fn ne_u32(b: &[u8], at: usize) -> u32 {
    let mut a = [0_u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_ne_bytes(a)
}

const fn ne_u16(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    let mut a = [0_u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    let mut a = [0_u8; 4];
    a.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(a)
}

impl SensorRecord {
    /// Decodes a ring record.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] found, in the order: length, magic, size
    /// field, kind.
    pub fn decode(b: &[u8]) -> Result<Self, DecodeError> {
        // A helper's record carries its bytes after the struct ev, and is
        // only ever that long (bn-285i).
        let helper = b.len() >= 6 && ne_u16(b, 4) == K_HELPER_WRITE;
        if b.len()
            != if helper {
                HELPER_RECORD_LEN
            } else {
                RECORD_LEN
            }
        {
            return Err(DecodeError::Partial(b.len()));
        }
        let b = &b[..RECORD_LEN];
        let magic = ne_u32(b, 0);
        if magic != EV_MAGIC {
            return Err(DecodeError::Magic(magic));
        }
        let kind = ne_u16(b, 4);
        let size = ne_u16(b, 6);
        if usize::from(size) != RECORD_LEN {
            return Err(DecodeError::Size(size));
        }
        if !KINDS.contains(&kind) {
            return Err(DecodeError::Kind(kind));
        }
        let mut comm = [0_u8; 16];
        comm.copy_from_slice(&b[136..152]);
        Ok(Self {
            kind,
            epoch: ne_u64(b, 8),
            run: ne_u64(b, 16),
            seq: ne_u64(b, 24),
            ts: ne_u64(b, 32),
            birth: ne_u64(b, 40),
            pbirth: ne_u64(b, 48),
            pidfs: ne_u64(b, 56),
            dev: ne_u64(b, 64),
            ino: ne_u64(b, 72),
            ret: i64::from_ne_bytes(b[80..88].try_into().unwrap_or([0; 8])),
            a1: ne_u64(b, 88),
            a2: ne_u64(b, 96),
            a3: ne_u64(b, 104),
            cgid: ne_u64(b, 112),
            pid: ne_u32(b, 120),
            tgid: ne_u32(b, 124),
            flags: ne_u32(b, 128),
            mode: ne_u32(b, 132),
            comm,
        })
    }

    /// The record as the sensor writes it.
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_LEN] {
        let mut b = [0_u8; RECORD_LEN];
        b[0..4].copy_from_slice(&EV_MAGIC.to_ne_bytes());
        b[4..6].copy_from_slice(&self.kind.to_ne_bytes());
        b[6..8].copy_from_slice(&u16::try_from(RECORD_LEN).unwrap_or(0).to_ne_bytes());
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
            b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        }
        for (at, v) in [
            (120, self.pid),
            (124, self.tgid),
            (128, self.flags),
            (132, self.mode),
        ] {
            b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        }
        b[136..152].copy_from_slice(&self.comm);
        b
    }
}

/// The collector's gap reasons, from [`GapReason::FIRST_COLLECTOR`] up.
pub mod gap {
    use super::GapReason;

    /// Sequence numbers of the run missing after the reorder window, or at
    /// closure below the fence's counter. Attributable.
    pub const SEQ_HOLE: GapReason = GapReason(16);
    /// The run's failed ring reservations rose. Attributable.
    pub const RING_RESERVE: GapReason = GapReason(17);
    /// The run's failed lineage insertions rose. Attributable.
    pub const LINEAGE_INSERT: GapReason = GapReason(18);
    /// The run's missed second stages rose. Attributable.
    pub const STAGE2_MISSED: GapReason = GapReason(19);
    /// The run's refused task storage rose. Attributable.
    pub const STORAGE_REFUSED: GapReason = GapReason(20);
    /// A counter of the run is lower than before: a reset, or a wrap of
    /// the sequence counter. Attributable.
    pub const COUNTER_REGRESS: GapReason = GapReason(21);
    /// A tracing program's recursion misses rose (or fell). Every open run.
    pub const RECURSION: GapReason = GapReason(22);
    /// A record that does not decode (magic, size field or kind). Every
    /// open run.
    pub const DECODER: GapReason = GapReason(23);
    /// A record that is not [`super::RECORD_LEN`] bytes. Every open run.
    pub const PARTIAL: GapReason = GapReason(24);
    /// Records the collector's queue dropped: to their run, or to every
    /// open run when their run is unknown.
    pub const QUEUE_DROP: GapReason = GapReason(25);
    /// The run's counters could not be read. Attributable.
    pub const COUNTER_READ: GapReason = GapReason(26);
    /// The recursion misses could not be read. Every open run.
    pub const MISSES_READ: GapReason = GapReason(27);
    /// Closure's drain did not see the ring empty within
    /// [`super::Config::close_drain`]: loss raised before the fence may be
    /// unread, so the run cannot be complete. Attributable.
    pub const CLOSE_UNDRAINED: GapReason = GapReason(28);
    /// The guard's lost file-owner records are above 0 (or rose, or cannot
    /// be read). Every open run, and each run registered while above 0.
    pub const FOWN_LOST: GapReason = GapReason(29);
    /// At closure, the run's helper made more writes in its ledger's
    /// directory than the run has helper records (bn-285i): a write no
    /// record holds. Attributable.
    pub const HELPER_UNSEEN: GapReason = GapReason(30);
    /// At closure, the sensor never matched a write of the run's
    /// registered helper to its ledger's directory (bn-3bdr).
    ///
    /// The helper entry's `matched` is 0, or the entry cannot be read or
    /// is not the run's. The broker makes one write there as it ends
    /// ([`crate::pass::ledger_probe`]), so a directory the sensor does not
    /// match, whose ledger writes no record or count would show, leaves
    /// every run with a broker incomplete. Attributable.
    pub const HELPER_UNMATCHED: GapReason = GapReason(31);
    /// At closure, the broker's end line says it appended more ledger
    /// lines than the run has records of (bn-3bdr, review F1).
    ///
    /// The records counted are its helper's writes that wrote bytes: an
    /// append no record holds, as when the
    /// ledger file is a mount of a file in another directory, or a broker
    /// thread is unmarked. Attributable; its count the difference.
    pub const HELPER_APPENDS_UNSEEN: GapReason = GapReason(32);
    /// At closure, the run's broker matched but sent no end line (bn-3bdr).
    ///
    /// The sensor matched the helper's writes to its ledger's directory,
    /// but the run has no broker end line, and the broker's authority was
    /// not revoked: its appends cannot be
    /// compared with the records (a broker killed, or one whose end line
    /// could not be written). Attributable.
    pub const HELPER_COUNT_MISSING: GapReason = GapReason(33);
    /// At closure, the run has more spend lines of its broker than the
    /// broker's end line says it appended (bn-3hvh).
    ///
    /// The broker counts every spend that may have appended, failing
    /// closed, so it never counts fewer than it appended: a count below
    /// the lines seen is wrong, and cannot show that the sensor saw every
    /// append. Attributable; its count the difference.
    pub const HELPER_LINES_UNCOUNTED: GapReason = GapReason(34);
}

/// Why a record was rejected (the [`Kind::Reject`] payload's reason).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Reject {
    /// Another load's epoch. Every open run.
    Epoch = 1,
    /// A run that is not registered in this load, or out of range. Every
    /// open run.
    UnknownRun = 2,
    /// The run's counter could not be read.
    CounterRead = 3,
    /// A sequence number not above the run's start.
    BeforeStart = 4,
    /// A sequence number above the run's counter as read now.
    BeyondCounter = 5,
    /// A sequence number seen before, above the numbers settled.
    Duplicate = 6,
    /// A sequence number at or below the numbers settled: seen before (a
    /// duplicate), or called a hole after the reorder window and arriving
    /// late.
    Settled = 7,
    /// A helper's write (`K_HELPER_WRITE`) of a run with no helper
    /// registered, or not of the helper registered (its leader's pidfs
    /// inode): the sensor writes one only for the registered helper's
    /// threads (bn-285i).
    NotHelper = 8,
}

impl Reject {
    /// The reason with code `code`.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        Some(match code {
            1 => Self::Epoch,
            2 => Self::UnknownRun,
            3 => Self::CounterRead,
            4 => Self::BeforeStart,
            5 => Self::BeyondCounter,
            6 => Self::Duplicate,
            7 => Self::Settled,
            8 => Self::NotHelper,
            _ => return None,
        })
    }

    /// Whether a helper's record rejected for this reason keeps its
    /// captured bytes in the journal it is rejected into (bn-x4ly): only
    /// when the record is known to be that run's, its number in the run's
    /// interval, and its registered helper's, its leader the run's helper
    /// ([`Collector::admit`] checks the helper before these reasons). A
    /// record of another load ([`Self::Epoch`]) or of no known run
    /// ([`Self::UnknownRun`]) goes to every open run, whoever runs it; one
    /// whose number is not above the run's start ([`Self::BeforeStart`])
    /// is an earlier run's of the slot; one whose counter was not read
    /// ([`Self::CounterRead`]) is rejected before its helper is checked,
    /// and [`Self::NotHelper`]'s writer is not the run's helper. Each of
    /// those keeps the struct ev alone: a broker's ledger line (pass,
    /// targets, amounts, note) reaches no journal but its own run's.
    ///
    /// The three that keep it rest on two facts (review NIT 3 of bn-x4ly).
    /// A registered helper's leader's pidfs inode is unique within a boot,
    /// so `r.helper == rec.pidfs` names this run's broker alone. And a run
    /// with a helper closes, and its slot is given back, only once that
    /// leader has exited and every task the helper made since its
    /// registration has been freed (bn-2nnh), so no leader is the helper
    /// of two runs and nothing of an earlier run's broker writes in a
    /// later run's interval. A broker shared across runs or slots would
    /// break the rule's premise.
    #[must_use]
    pub const fn keeps_capture(self) -> bool {
        matches!(self, Self::BeyondCounter | Self::Duplicate | Self::Settled)
    }
}

/// What the collector asks the response to do with a run that lost
/// evidence (S08's configured action).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Isolation {
    /// Nothing: the loss is journaled only.
    None = 0,
    /// Freeze the run's cgroup.
    Freeze = 1,
}

/// What a registered slot is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Role {
    /// A run.
    Run = 1,
    /// A trusted helper (a broker), whose records are evidence for the runs
    /// it serves (S05).
    Helper = 2,
}

/// The collector's settings.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The most records waiting in the queue; more are dropped and counted.
    pub queue: usize,
    /// How long a number may be missing below the highest seen before it
    /// is a hole.
    pub reorder_window: Duration,
    /// The isolation requested on a run's first loss.
    pub isolation: Isolation,
    /// The most records one [`Collector::poll`] turn reads from the ring.
    pub turn_records: usize,
    /// How long one turn may keep reading: past it, the turn checks and
    /// returns, whatever the ring still holds.
    pub turn_time: Duration,
    /// The most records read between two loss checks within a turn.
    pub check_records: usize,
    /// How long [`Collector::close`] may drain the ring for the run's last
    /// records; numbers still missing then are holes.
    pub close_drain: Duration,
}

/// The largest [`Config::queue`], [`Config::turn_records`] and
/// [`Config::check_records`] accepted.
pub const MAX_RECORDS: usize = 1 << 20;

/// The longest [`Config::turn_time`] accepted.
pub const MAX_TURN_TIME: Duration = Duration::from_secs(1);

/// The longest [`Config::reorder_window`] and [`Config::close_drain`]
/// accepted.
pub const MAX_WINDOW: Duration = Duration::from_secs(60);

/// Records read from the ring in one batch, between which a turn checks its
/// bounds.
const BATCH: usize = 256;

impl Default for Config {
    fn default() -> Self {
        Self {
            queue: 65_536,
            reorder_window: Duration::from_secs(1),
            isolation: Isolation::Freeze,
            turn_records: 16_384,
            turn_time: Duration::from_millis(20),
            check_records: 4096,
            close_drain: Duration::from_secs(2),
        }
    }
}

impl Config {
    /// `Ok` when every setting is in range: each count from 1 to
    /// [`MAX_RECORDS`], the turn time from 1 ms to [`MAX_TURN_TIME`], the
    /// reorder window and the close drain from 1 ms to [`MAX_WINDOW`].
    ///
    /// # Errors
    ///
    /// [`CollectError::Config`] naming the first setting out of range.
    pub fn validate(&self) -> Result<(), CollectError> {
        let ms = Duration::from_millis(1);
        for (name, n) in [
            ("queue", self.queue),
            ("turn_records", self.turn_records),
            ("check_records", self.check_records),
        ] {
            if n == 0 || n > MAX_RECORDS {
                return Err(CollectError::Config(name));
            }
        }
        for (name, d, max) in [
            ("turn_time", self.turn_time, MAX_TURN_TIME),
            ("reorder_window", self.reorder_window, MAX_WINDOW),
            ("close_drain", self.close_drain, MAX_WINDOW),
        ] {
            if d < ms || d > max {
                return Err(CollectError::Config(name));
            }
        }
        Ok(())
    }
}

/// What one [`Collector::poll`] turn did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    /// Records read from the ring.
    pub read: usize,
    /// The consumer position reached the producer position, read after
    /// the ring gave no record: the turn ended by draining the ring, not
    /// by a bound.
    pub drained: bool,
    /// Times the ring gave no record while the producer position was
    /// still ahead of the consumer: a record reserved and not yet
    /// committed (busy) at the consumer position, or one written just
    /// after. The turn read on, within its bounds.
    pub busy: usize,
    /// Loss checks run in the turn (at least the one before it returns).
    pub checks: usize,
}

/// The detail of the `CLOSE` the collector writes at a run's closure.
///
/// The evaluator ([`super::evaluate::CloseDetail::decode`]) reads it: the
/// closure's basis (the live count reaching 0), the epoch, the fence's
/// sequence counter, the events admitted, the records rejected, the gaps
/// recorded, and whether the drain reached the ring's producer position.
#[must_use]
pub fn close_detail(
    epoch: u64,
    seq: u64,
    admitted: u64,
    rejected: u64,
    gaps: u64,
    drained: bool,
) -> String {
    format!(
        "basis=live-zero epoch={epoch:016x} seq={seq} admitted={admitted} rejected={rejected} \
         gaps={gaps} drained={}",
        u8::from(drained)
    )
}

/// Where the collector reads the sensor.
pub trait Source {
    /// Calls `f` with the next record in the ring and returns `true`, or
    /// returns `false` when the ring is empty.
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool;
    /// The counters of run slot `slot` now.
    ///
    /// # Errors
    ///
    /// When they cannot be read.
    fn counters(&self, slot: u64) -> io::Result<RunCounters>;
    /// The recursion misses of every tracing program now.
    ///
    /// # Errors
    ///
    /// When they cannot be read.
    fn misses(&self) -> io::Result<Vec<Misses>>;
    /// The guard's lost file-owner records now (`gc` slot
    /// [`super::guard::G_FOWN_LOST`]).
    ///
    /// # Errors
    ///
    /// When they cannot be read.
    fn fown_lost(&self) -> io::Result<u64>;
    /// The socket releases the sensor had no ring space for (`gc` slot
    /// [`super::guard::G_RELEASE_LOST`]; bn-1wy5): not loss (a lost release
    /// leaves its socket to the detector's eviction), shown in the
    /// service's lag line (bn-ut3f).
    ///
    /// # Errors
    ///
    /// When they cannot be read.
    fn release_lost(&self) -> io::Result<u64>;
    /// The ring's size in bytes, for its fill fraction.
    fn ring_bytes(&self) -> u64;
    /// The ring's positions now, consumer and producer, as the kernel
    /// keeps them: every record reserved before the producer position was
    /// read lies before it, committed or not. `next_record` returning
    /// `false` is not an empty ring: a busy record (reserved, not yet
    /// committed) at the consumer position stops it too.
    fn positions(&self) -> RingPositions;
    /// The epoch of the sensor load this source reads.
    fn epoch(&self) -> u64;
    /// The closure fence of slot `slot`, whose claim `holder` (the root's
    /// pidfs inode) must still hold: its counters read twice under the
    /// enrollment lock, the second returned when both show a live count of
    /// 0 ([`super::origin::Origins::closure_of`]); `None` while a task of
    /// the run lives or the claim is another's.
    ///
    /// # Errors
    ///
    /// When the counters or the claim cannot be read.
    fn closure(&self, slot: u64, holder: u64) -> io::Result<Option<RunCounters>>;
    /// The helper registered for slot `slot`, whose claim `holder` holds:
    /// how many of its writes the sensor has matched to its ledger's
    /// directory (the `helpers` entry's `matched`, bn-3bdr), and whether it
    /// was revoked; `None` when the slot's helper entry is not that
    /// claim's.
    ///
    /// # Errors
    ///
    /// When the entry cannot be read.
    fn helper_matched(&self, slot: u64, holder: u64) -> io::Result<Option<HelperState>>;
}

/// The sensor's helper entry of a run, as [`Source::helper_matched`] reads
/// it (bn-3bdr).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HelperState {
    /// The helper's writes the sensor matched to the ledger's directory.
    pub matched: u64,
    /// The run's broker authority was revoked (by its response).
    pub revoked: bool,
}

/// A ring buffer's consumer and producer positions, in bytes since the
/// map was made. They only grow (modulo 2^64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingPositions {
    /// Where the next record to read starts.
    pub consumer: u64,
    /// Where the next record to reserve starts.
    pub producer: u64,
}

impl RingPositions {
    /// No reserved record lies between the consumer and the producer.
    #[must_use]
    pub const fn empty(self) -> bool {
        self.consumer == self.producer
    }

    /// The consumer has reached `target` (a producer position read
    /// earlier): every record reserved before then has been read.
    #[must_use]
    pub const fn reached(self, target: u64) -> bool {
        // Positions grow modulo 2^64; the consumer is at or past the target
        // when the difference, read as signed, is not negative.
        self.consumer.wrapping_sub(target).cast_signed() >= 0
    }
}

/// A loaded sensor as a [`Source`]: its pinned ring, opened as the
/// collector's own, the counters through the enrollment handle, and the
/// programs' recursion misses.
pub struct Live<'a> {
    ring: RingBuf<MapData>,
    /// The ring's size (its `max_entries`), read once at the open.
    bytes: u64,
    consumer: PosPage,
    producer: PosPage,
    sensor: &'a Sensor,
    origins: &'a Origins,
}

impl std::fmt::Debug for Live<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Live")
            .field("sensor", &self.sensor)
            .finish_non_exhaustive()
    }
}

impl<'a> Live<'a> {
    /// Opens the ring pinned in `sensor`'s pin directory.
    ///
    /// # Errors
    ///
    /// When the pin cannot be opened or is not a ring buffer.
    pub fn open(sensor: &'a Sensor, origins: &'a Origins) -> io::Result<Self> {
        Self::open_pin(&sensor.pin_dir().join("map-rb"), sensor, origins)
    }

    fn open_pin(pin: &Path, sensor: &'a Sensor, origins: &'a Origins) -> io::Result<Self> {
        let data = MapData::from_pin(pin)
            .map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
        let bytes = data
            .info()
            .map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?
            .max_entries();
        let map = Map::from_map_data(data)
            .map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
        let ring: RingBuf<MapData> = RingBuf::try_from(map)
            .map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
        // aya does not expose the positions; map the two pages that hold
        // them again, read-only, from the same map. The kernel's ring
        // buffer layout: the consumer page at offset 0, the producer page
        // at one page.
        let page = page_size()?;
        let consumer = PosPage::map(std::os::fd::AsFd::as_fd(&ring), 0, page)?;
        let producer = PosPage::map(std::os::fd::AsFd::as_fd(&ring), page, page)?;
        Ok(Self {
            ring,
            bytes: u64::from(bytes),
            consumer,
            producer,
            sensor,
            origins,
        })
    }
}

impl Source for Live<'_> {
    fn next_record(&mut self, f: &mut dyn FnMut(&[u8])) -> bool {
        self.ring.next().is_some_and(|item| {
            f(&item);
            true
        })
    }

    fn counters(&self, slot: u64) -> io::Result<RunCounters> {
        self.origins.counters(slot)
    }

    fn misses(&self) -> io::Result<Vec<Misses>> {
        self.sensor
            .recursion_misses()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn fown_lost(&self) -> io::Result<u64> {
        super::guard::fown_lost(self.sensor)
    }

    fn release_lost(&self) -> io::Result<u64> {
        super::guard::release_lost(self.sensor)
    }

    fn ring_bytes(&self) -> u64 {
        self.bytes
    }

    fn epoch(&self) -> u64 {
        self.sensor.epoch()
    }

    fn closure(&self, slot: u64, holder: u64) -> io::Result<Option<RunCounters>> {
        self.origins
            .closure_of(slot, holder)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn helper_matched(&self, slot: u64, holder: u64) -> io::Result<Option<HelperState>> {
        let entry = self.origins.helper_entry(slot)?;
        Ok(
            (entry.root != 0 && entry.root == holder).then_some(HelperState {
                matched: entry.matched,
                revoked: entry.revoked != 0,
            }),
        )
    }

    fn positions(&self) -> RingPositions {
        // The consumer first: it is this collector's own (aya stores it
        // after each record), so it cannot pass the producer read after it.
        let consumer = self.consumer.load();
        let producer = self.producer.load();
        RingPositions { consumer, producer }
    }
}

fn page_size() -> io::Result<usize> {
    // SAFETY: sysconf has no memory effects.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// One page of a ring buffer map, mapped read-only, whose first word is a
/// position the kernel (producer) or the consumer stores.
struct PosPage {
    ptr: std::ptr::NonNull<libc::c_void>,
    len: usize,
}

impl PosPage {
    fn map(fd: std::os::fd::BorrowedFd<'_>, offset: usize, len: usize) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let off = libc::off_t::try_from(offset).map_err(|_| io::Error::other("offset"))?;
        // SAFETY: a new shared read-only mapping of the map fd; the kernel
        // checks the offset and length against the ring's pages.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                off,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = std::ptr::NonNull::new(ptr).ok_or_else(|| io::Error::other("mmap gave null"))?;
        Ok(Self { ptr, len })
    }

    fn load(&self) -> u64 {
        // SAFETY: the page is mapped for the life of self and page aligned,
        // and the kernel and the consumer update the word atomically.
        // Acquire pairs with the kernel's release store of the producer
        // position.
        let word = unsafe { &*self.ptr.as_ptr().cast::<std::sync::atomic::AtomicU64>() };
        word.load(std::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for PosPage {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping made in map.
        unsafe { libc::munmap(self.ptr.as_ptr(), self.len) };
    }
}

// ---- payloads ----

fn put_counters(p: &mut Vec<u8>, c: &RunCounters) {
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

fn get_counters(p: &[u8], at: usize) -> RunCounters {
    RunCounters {
        seq: le_u64(p, at),
        live: le_u64(p, at + 8),
        loss_reserve: le_u64(p, at + 16),
        loss_insert: le_u64(p, at + 24),
        stage2_missed: le_u64(p, at + 32),
        refuse_storage: le_u64(p, at + 40),
        ..RunCounters::default()
    }
}

/// The payload of the collector's [`Kind::Open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Open {
    /// The sensor load's epoch.
    pub epoch: u64,
    /// The run slot.
    pub slot: u64,
    /// What the slot is.
    pub role: Role,
    /// The service admitted the run with no policy (`ADMIT`): it never
    /// reads clean, whatever judge it is given (bn-3r89, the independent
    /// review's finding 6). [`Open::ADMIT`] in the payload.
    pub admit: bool,
    /// Every tracing program's recursion misses, summed, at registration.
    pub misses: u64,
    /// The run's counters at enrollment; its records take numbers above
    /// `counters.seq`.
    pub counters: RunCounters,
}

impl Open {
    /// The length of the payload.
    pub const LEN: usize = 32 + 48;

    /// The payload's flag (bytes 20 to 24, which were zero before it, so an
    /// evaluator that predates it refuses the record): the run was admitted
    /// with no policy.
    pub const ADMIT: u32 = 1;

    /// The payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(Self::LEN);
        p.extend_from_slice(&self.epoch.to_le_bytes());
        p.extend_from_slice(&self.slot.to_le_bytes());
        p.extend_from_slice(&(self.role as u32).to_le_bytes());
        let flags = if self.admit { Self::ADMIT } else { 0 };
        p.extend_from_slice(&flags.to_le_bytes());
        p.extend_from_slice(&self.misses.to_le_bytes());
        put_counters(&mut p, &self.counters);
        p
    }

    /// The payload `p`, if it is a well-formed one.
    #[must_use]
    pub fn decode(p: &[u8]) -> Option<Self> {
        if p.len() != Self::LEN || le_u32(p, 20) & !Self::ADMIT != 0 {
            return None;
        }
        let role = match le_u32(p, 16) {
            1 => Role::Run,
            2 => Role::Helper,
            _ => return None,
        };
        Some(Self {
            epoch: le_u64(p, 0),
            slot: le_u64(p, 8),
            role,
            admit: le_u32(p, 20) & Self::ADMIT != 0,
            misses: le_u64(p, 24),
            counters: get_counters(p, 32),
        })
    }
}

/// The payload of the collector's [`Kind::Counters`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The sensor load's epoch.
    pub epoch: u64,
    /// Every tracing program's recursion misses, summed.
    pub misses: u64,
    /// Records that did not decode, since the collector started.
    pub decoder_errors: u64,
    /// The run's records the queue dropped.
    pub queue_drops: u64,
    /// The run's counters.
    pub counters: RunCounters,
}

impl Snapshot {
    /// The length of the payload.
    pub const LEN: usize = 32 + 48;

    /// The payload.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(Self::LEN);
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

    /// The payload `p`, if it is a well-formed one.
    #[must_use]
    pub fn decode(p: &[u8]) -> Option<Self> {
        (p.len() == Self::LEN).then(|| Self {
            epoch: le_u64(p, 0),
            misses: le_u64(p, 8),
            decoder_errors: le_u64(p, 16),
            queue_drops: le_u64(p, 24),
            counters: get_counters(p, 32),
        })
    }
}

/// The payload of a [`Kind::Reject`]: the reason and the record's bytes.
#[must_use]
pub fn encode_reject(reason: Reject, bytes: &[u8]) -> Vec<u8> {
    // A helper's record whole, its captured bytes too (bn-285i), only for a
    // reason that keeps them ([`Reject::keeps_capture`], bn-x4ly); any
    // other at most a struct ev.
    let keep = if reason.keeps_capture()
        && bytes.len() == HELPER_RECORD_LEN
        && SensorRecord::decode(bytes).is_ok()
    {
        HELPER_RECORD_LEN
    } else {
        RECORD_LEN
    };
    let bytes = &bytes[..bytes.len().min(keep)];
    let mut p = Vec::with_capacity(8 + bytes.len());
    p.extend_from_slice(&(reason as u32).to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p.extend_from_slice(bytes);
    p
}

/// The reason and record bytes of a [`Kind::Reject`] payload, if it is a
/// well-formed one.
#[must_use]
pub fn decode_reject(p: &[u8]) -> Option<(Reject, &[u8])> {
    if p.len() < 8 || p.len() > 8 + HELPER_RECORD_LEN || p[4..8] != [0; 4] {
        return None;
    }
    Some((Reject::from_code(le_u32(p, 0))?, &p[8..]))
}

/// The record of a [`Kind::Reject`]'s bytes ([`decode_reject`]), and
/// whether it was cut.
///
/// A whole record is `false`; a helper's record cut to its struct ev
/// ([`Reject::keeps_capture`]) is `true`. A cut record's
/// `a2` is still the count the sensor captured, but its capture was not
/// kept: the record decodes as if the capture were zero, and those zeros
/// are not bytes the helper wrote. No caller may read them as a ledger
/// line (review NIT 1 of bn-x4ly).
///
/// # Errors
///
/// As [`SensorRecord::decode`].
pub fn decode_rejected(b: &[u8]) -> Result<(SensorRecord, bool), DecodeError> {
    if b.len() == RECORD_LEN && ne_u16(b, 4) == K_HELPER_WRITE {
        let mut whole = b.to_vec();
        whole.resize(HELPER_RECORD_LEN, 0);
        return SensorRecord::decode(&whole).map(|r| (r, true));
    }
    SensorRecord::decode(b).map(|r| (r, false))
}

/// The causes of an isolation request that are neither a gap reason nor
/// `0x100` + a reject reason.
pub mod cause {
    /// The run's journal was resumed after the collector stopped
    /// ([`super::Collector::recover`]).
    pub const RESUMED: u32 = 0x200;
    /// The run's epoch is lost ([`super::Collector::recover`]).
    pub const EPOCH_LOST: u32 = 0x201;
    /// A helper's write the collector could not read whole
    /// (`HELPER-UNREADABLE`, bn-285i).
    pub const HELPER_UNREADABLE: u32 = 0x202;
}

/// The payload of a [`Kind::EpochLost`]: the run's epoch (0 when neither
/// its registration nor its `OPEN` could be read) and the epoch of the
/// load that found it lost.
#[must_use]
pub fn encode_epoch_lost(lost: u64, now: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&lost.to_le_bytes());
    p.extend_from_slice(&now.to_le_bytes());
    p
}

/// The two epochs of a [`Kind::EpochLost`] payload, if it is a
/// well-formed one.
#[must_use]
pub fn decode_epoch_lost(p: &[u8]) -> Option<(u64, u64)> {
    (p.len() == 16).then(|| (le_u64(p, 0), le_u64(p, 8)))
}

/// The payload of a [`Kind::Isolate`] request.
#[must_use]
pub fn encode_isolate(action: Isolation, cause: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(&(action as u32).to_le_bytes());
    p.extend_from_slice(&1_u32.to_le_bytes());
    p.extend_from_slice(&cause.to_le_bytes());
    p.extend_from_slice(&[0; 4]);
    p
}

// ---- sequence numbers ----

/// What [`SeqSet::take`] made of a number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    New,
    Duplicate,
    Settled,
}

/// A run's sequence numbers above its start, checked as a set with a
/// reorder window. Every number up to `floor` is settled: seen, or called a
/// hole. `seen` holds the numbers seen above `floor`; `pending` the numbers
/// below the highest seen that were missing when it was seen, with that
/// time, oldest first.
#[derive(Debug)]
struct SeqSet {
    floor: u64,
    max: u64,
    seen: BTreeSet<u64>,
    pending: VecDeque<(u64, Instant)>,
}

impl SeqSet {
    const fn new(start: u64) -> Self {
        Self {
            floor: start,
            max: start,
            seen: BTreeSet::new(),
            pending: VecDeque::new(),
        }
    }

    fn take(&mut self, s: u64, now: Instant) -> Taken {
        if s <= self.floor {
            return Taken::Settled;
        }
        if !self.seen.insert(s) {
            return Taken::Duplicate;
        }
        if s > self.max {
            if s - self.max > 1 {
                self.pending.push_back((s - 1, now));
            }
            self.max = s;
        }
        self.settle();
        Taken::New
    }

    /// Moves `floor` up through the numbers seen in a row.
    fn settle(&mut self) {
        // A floor at u64::MAX has no next number: the counter wraps after
        // it, which the counters check reports.
        while let Some(next) = self.floor.checked_add(1)
            && self.seen.first() == Some(&next)
        {
            self.seen.pop_first();
            self.floor = next;
        }
        while self
            .pending
            .front()
            .is_some_and(|&(upto, _)| upto <= self.floor)
        {
            self.pending.pop_front();
        }
    }

    /// Settles every number up to `upto`; returns how many were not seen.
    fn settle_to(&mut self, upto: u64) -> u64 {
        if upto <= self.floor {
            return 0;
        }
        let rest = upto
            .checked_add(1)
            .map_or_else(BTreeSet::new, |next| self.seen.split_off(&next));
        let seen = self.seen.len() as u64;
        self.seen = rest;
        let missing = upto - self.floor - seen;
        self.floor = upto;
        self.max = self.max.max(upto);
        self.settle();
        missing
    }

    /// The holes of numbers missing for `window` at `now`.
    fn expire(&mut self, now: Instant, window: Duration) -> u64 {
        let mut lost = 0;
        while let Some(&(upto, since)) = self.pending.front() {
            if now.saturating_duration_since(since) < window {
                break;
            }
            self.pending.pop_front();
            lost += self.settle_to(upto);
        }
        lost
    }
}

// ---- the collector ----

/// The sequence counters read in one [`Collector::process`] call, by slot:
/// `None` when the read failed.
#[derive(Default)]
struct Counters(Vec<(u64, Option<u64>)>);

impl Counters {
    /// Slot `slot`'s counter: the one read earlier in the call, or read
    /// now.
    fn seq(&mut self, src: &dyn Source, slot: u64) -> Option<u64> {
        if let Some(&(_, seq)) = self.0.iter().find(|&&(s, _)| s == slot) {
            return seq;
        }
        let seq = src.counters(slot).ok().map(|c| c.seq);
        self.0.push((slot, seq));
        seq
    }
}

/// One registered slot.
#[derive(Debug)]
struct Slot {
    id: RunId,
    role: Role,
    /// The root's pidfs inode: the slot's claim, checked at closure.
    holder: u64,
    /// The supervisor ended the run.
    ended: bool,
    start: u64,
    seq: SeqSet,
    /// The counters last checked (at registration, the enrollment's).
    last: RunCounters,
    /// The last snapshot journaled.
    journaled: Option<Snapshot>,
    /// Records of the run the queue dropped, and those already gapped.
    drops: u64,
    drops_gapped: u64,
    admitted: u64,
    rejected: u64,
    gaps: u64,
    /// The isolation request was made.
    isolated: bool,
    /// The PID namespace whose PID 1 is the run's root, found at
    /// enrollment: the run's enclosing boundary ([`super::respond`]).
    pidns: Option<Boundary>,
    /// The events admitted since the last [`Collector::take_watched`],
    /// while the run is watched ([`Collector::watch`]).
    watched: Option<Vec<Vec<u8>>>,
    /// A response to the run was latched ([`Collector::latch_evidence`],
    /// [`Collector::latch_stop`]): its steps may be journaled.
    latched: bool,
    /// The registered helper's leader, by its pidfs inode
    /// ([`Collector::helper`]; bn-285i).
    helper: Option<u64>,
    /// `HELPER-UNREADABLE` records journaled for the run.
    unreadable: u64,
    /// The run's helper's records admitted (`K_HELPER_WRITE`).
    helper_records: u64,
    /// Of them, the records of writes the kernel counted that are each one
    /// whole spend line (`judge::Ledger::Debits`): not the header, not the
    /// broker's end line, not a line that does not read (bn-3bdr).
    helper_lines: u64,
    /// The appends the broker's end line gives, when the run has one
    /// (the largest, should there be more).
    broker_end: Option<u64>,
    /// The slot's `helper_writes` counter at enrollment: the slot's
    /// counters are totals across its runs.
    helper_start: u64,
    /// The programs a `RECURSION` status line has named for the run
    /// ([`Collector::name_skipped`]).
    skips_named: BTreeSet<String>,
}

/// A run whose response recovery tries again ([`Collector::recover_bounded`]).
struct Retry {
    run: RunId,
    reg: Option<Registration>,
    /// The status log's word for its lines.
    word: &'static str,
}

impl Retry {
    const fn new(run: RunId, reg: Option<Registration>, word: &'static str) -> Self {
        Self { run, reg, word }
    }
}

/// What [`Collector::recover`] found on disk and did, by run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    /// Runs of this load's epoch whose journal was not closed: resumed
    /// (`RESUME`) and open again in this collector, to close at their
    /// fence. None of them closes complete.
    pub resumed: Vec<RunId>,
    /// Runs whose journal was not closed and that cannot be fenced through
    /// this load (another epoch, or no registration to hold the claim):
    /// resumed, marked `EPOCHLOST` and left without `CLOSE`.
    pub epoch_lost: Vec<RunId>,
    /// Registered runs with no journal, or whose journal cannot be read: a
    /// status-log line names each (`NO-JOURNAL`, `RECOVER-UNREADABLE`).
    pub unjournaled: Vec<RunId>,
    /// Runs whose journal is closed: nothing is written.
    pub closed: Vec<RunId>,
    /// Runs an earlier recovery marked `EPOCHLOST`: nothing is written.
    pub settled: Vec<RunId>,
    /// Closed journals with no mark, read whole, to be marked
    /// ([`journal::Backfill`]) after `READY=1`, not by recovery: marking
    /// syncs, and recovery's time is for its responses (bn-2wci; review F1
    /// of its Mythos review).
    pub to_mark: Vec<journal::ToMark>,
}

/// A run of a slot in this epoch that is not open in this collector: its
/// numbers are (`start`, `fence`]. `fence` is `None` when it cannot be
/// known (a run registered with no journal, a lost run, a close detail
/// that does not read): such a run may own any number above its start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Generation {
    id: RunId,
    start: u64,
    fence: Option<u64>,
}

impl Generation {
    fn may_own(&self, seq: u64) -> bool {
        seq > self.start && self.fence.is_none_or(|f| seq <= f)
    }
}

/// Who may own a record that is not the open run's on its slot
/// ([`Collector::owners`]).
#[derive(Debug, PartialEq, Eq)]
enum Owners {
    /// The runs of the slot whose interval may hold its number.
    Held(Vec<RunId>),
    /// No interval holds it: every run of the slot that is not open (and
    /// the open run too) may.
    Unbound(Vec<RunId>),
    /// No run of the slot is known, open or not.
    Unknown,
    /// An enrollment of the slot that was never registered ([`Collector::stray`]):
    /// the latest enrollment of the slot below the number, by its
    /// enrollment counter. It is no run's.
    Stray(u64),
}

/// The fence's sequence counter in a collector `CLOSE` detail
/// ([`close_detail`]), if it reads as one.
fn detail_seq(detail: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(detail).ok()?;
    let mut words = text.split(' ');
    if words.next()? != "basis=live-zero" {
        return None;
    }
    words.find_map(|w| w.strip_prefix("seq=")?.parse().ok())
}

/// What [`Collector::by_mark`] found of a run's closed mark, when
/// it did not find the run closed by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Marked {
    /// No mark, or no journal: read the journal whole, and, if it ends
    /// with a `CLOSE`, have it marked after `READY=1`
    /// ([`Recovery::to_mark`]). So an earlier version's journal, or one a
    /// crash left with its `CLOSE` synced and no mark, is read whole until
    /// the service has marked it; a mark that cannot be written, or a stop
    /// before its turn, costs only that read again at the next start.
    Unmarked,
    /// A mark that does not match: read the journal whole, and mark it not.
    Bad,
}

impl Marked {
    /// The mark the journal of `run`, read whole as `scan`, is to get
    /// after `READY=1` ([`Journals::to_mark`]): only an unmarked one's.
    fn to_mark(self, run: RunId, scan: &Scan) -> Option<journal::ToMark> {
        (self == Self::Unmarked)
            .then(|| Journals::to_mark(run, scan))
            .flatten()
    }
}

/// What the collector counted, for the service's status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Records taken from the ring.
    pub read: u64,
    /// Helper writes admitted that their record did not hold whole
    /// (`HELPER-UNREADABLE`, bn-285i).
    pub helper_unreadable: u64,
    /// Records journaled as events.
    pub admitted: u64,
    /// Records rejected.
    pub rejected: u64,
    /// Records that did not decode (partial ones included).
    pub decoder_errors: u64,
    /// Partial records among them.
    pub partial: u64,
    /// Records the queue dropped.
    pub queue_drops: u64,
    /// Records of closed runs, refused by the journal as late.
    pub late: u64,
    /// Unattributable losses seen while no run was open.
    pub unowned_losses: u64,
    /// Records of an enrollment that was never registered
    /// ([`Collector::stray`]), charged to no run.
    pub stray: u64,
    /// Registrations whose drain of the ring stopped at the turn bound
    /// before the ring was empty (see [`Collector::register`]).
    pub register_undrained: u64,
    /// Closures whose drain did not reach the producer position in time.
    pub close_undrained: u64,
    /// Times the ring gave no record while records were still reserved
    /// before the producer position (see [`Turn::busy`]).
    pub busy: u64,
    /// Socket releases journaled to the run open on their slot
    /// (`K_SK_RELEASE`): not among the admitted events.
    pub releases: u64,
    /// Socket releases dropped: no run open on their slot, or the queue
    /// full.
    pub releases_dropped: u64,
    /// Socket releases dropped as an earlier run's of their slot: the
    /// counter of each value they carry at or below the open run's start.
    pub releases_earlier: u64,
    /// Socket releases journaled without a value of an earlier run of
    /// their slot: a Unix socket made in one run and connected in a later.
    pub releases_trimmed: u64,
}

/// A refused collector operation.
#[derive(Debug, PartialEq, Eq)]
pub enum CollectError {
    /// The slot is out of range, or holds no open run.
    Slot(u64),
    /// The slot holds an open run already.
    SlotOpen(u64),
    /// A closure fence whose live count is not 0.
    Live {
        /// The slot.
        slot: u64,
        /// The fence's live count.
        live: u64,
    },
    /// The journals refused.
    Journal(Error),
    /// A [`Config`] setting out of range (see [`Config::validate`]).
    Config(&'static str),
    /// The recursion misses could not be read at registration.
    MissesRead,
    /// The supervisor has not ended the run: it does not close yet.
    NotEnded(u64),
    /// The source reads another load than the collector's: no fence of
    /// the run's own epoch can be read through it.
    Epoch {
        /// The collector's epoch.
        ours: u64,
        /// The source's.
        source: u64,
    },
    /// The closure fence could not be read.
    Fence(String),
    /// [`Collector::recover`] was called with runs already open.
    Recovered,
    /// The journal directory could not be listed at recovery.
    Listing(String),
}

impl From<Error> for CollectError {
    fn from(e: Error) -> Self {
        Self::Journal(e)
    }
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Slot(s) => write!(f, "no open run on slot {s} (slots are 1..{MAX_RUN})"),
            Self::SlotOpen(s) => write!(f, "slot {s} holds an open run"),
            Self::Live { slot, live } => write!(
                f,
                "slot {slot}: a closure fence with live count {live}; the run closes only at 0"
            ),
            Self::Journal(e) => write!(f, "{e}"),
            Self::Config(name) => write!(f, "collector setting {name} is out of range"),
            Self::MissesRead => write!(f, "the recursion misses could not be read"),
            Self::NotEnded(s) => write!(f, "slot {s}: the supervisor has not ended the run"),
            Self::Epoch { ours, source } => write!(
                f,
                "the collector is of epoch {ours:016x} and the source of {source:016x}"
            ),
            Self::Fence(e) => write!(f, "the closure fence could not be read: {e}"),
            Self::Recovered => write!(f, "recovery runs before any run is registered"),
            Self::Listing(e) => write!(f, "the journal directory cannot be listed: {e}"),
        }
    }
}

impl std::error::Error for CollectError {}

/// The collector of one sensor load. It owns the service's journals.
#[derive(Debug)]
pub struct Collector {
    epoch: u64,
    cfg: Config,
    journals: Journals,
    open: BTreeMap<u64, Slot>,
    /// Every run of this epoch the collector knows that is not open here,
    /// by slot: closed ones with their sequence interval, and those whose
    /// interval is uncertain (see [`Generation`]). Records are routed to
    /// them by sequence number ([`Collector::route_closed`]).
    closed: BTreeMap<u64, Vec<Generation>>,
    /// Enrollments of this epoch that were never registered, by slot: the
    /// enrollment counter of each, and whether a `STRAY` status line has
    /// named it ([`Collector::stray`]).
    strays: BTreeMap<u64, Vec<(u64, bool)>>,
    /// Runs named by a `LATE-UNROUTED` status line already.
    late_unrouted: BTreeSet<RunId>,
    queue: VecDeque<Vec<u8>>,
    misses: BTreeMap<String, u64>,
    /// The guard's lost file-owner records last read.
    fown_lost: u64,
    pending_decoder: u64,
    pending_partial: u64,
    pending_drops: u64,
    isolations: Vec<RunId>,
    stats: Stats,
    /// [`Collector::behind`].
    behind: bool,
    /// [`Collector::lag`].
    lag: Lag,
}

/// How far the collector fell behind the ring since [`Collector::reset_lag`]
/// (bn-ut3f), for the service's lag line ([`super::service::lag_turn`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lag {
    /// The most bytes reserved and not yet read, producer position minus
    /// consumer position, at any [`Collector::poll`] batch: read from the
    /// ring's mapped position pages, so no system call.
    pub peak_used: u64,
    /// [`Collector::poll`] turns that ended at a bound with records left
    /// ([`Collector::behind`]).
    pub behind_turns: u64,
}

/// Every program's misses that are loss, summed.
fn misses_sum(m: &[Misses]) -> u64 {
    m.iter()
        .filter(|x| x.is_loss())
        .fold(0, |a, x| a.saturating_add(x.misses))
}

impl Collector {
    /// The collector of the load with epoch `epoch`, writing into
    /// `journals`, with the programs' recursion misses `misses` now as the
    /// baseline.
    ///
    /// # Errors
    ///
    /// [`CollectError::Config`] when `cfg` does not pass
    /// [`Config::validate`].
    pub fn new(
        epoch: u64,
        journals: Journals,
        cfg: Config,
        misses: &[Misses],
    ) -> Result<Self, CollectError> {
        cfg.validate()?;
        Ok(Self {
            epoch,
            cfg,
            journals,
            open: BTreeMap::new(),
            closed: BTreeMap::new(),
            strays: BTreeMap::new(),
            late_unrouted: BTreeSet::new(),
            queue: VecDeque::new(),
            misses: misses
                .iter()
                .filter(|m| m.is_loss())
                .map(|m| (m.name.clone(), m.misses))
                .collect(),
            fown_lost: 0,
            pending_decoder: 0,
            pending_partial: 0,
            pending_drops: 0,
            isolations: Vec::new(),
            stats: Stats::default(),
            behind: true,
            lag: Lag::default(),
        })
    }

    /// The journals.
    #[must_use]
    pub const fn journals(&self) -> &Journals {
        &self.journals
    }

    /// The load's epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Writes `line` to the status log, synced: a finding of the service
    /// that no run's journal holds (admission's, bn-j1by). A line with a
    /// `run=` word names that run as incomplete to the evaluator.
    pub(crate) fn status_line(&mut self, line: &str) {
        self.journals.status_line(line);
    }

    /// What the collector counted.
    #[must_use]
    pub const fn stats(&self) -> Stats {
        self.stats
    }

    /// The last [`Collector::poll`] turn ended at a bound with records left
    /// in the ring (or none ran yet): the serving loop polls again without
    /// waiting (bn-314e). The loop does not wait on the ring's descriptor
    /// instead: the sensor's submit would wake the service from inside a
    /// run task's tracing program, the scheduler tends to put a woken task
    /// on the waker's CPU, and a service that preempts the run task there
    /// and makes a system call the same program traces is skipped by the
    /// kernel's recursion guard: a miss, charged to every open run. With
    /// that wakeup one benchmark run in 22 closed incomplete on 7 misses
    /// (docs/sandbox-plan.md §14.19).
    #[must_use]
    pub const fn behind(&self) -> bool {
        self.behind
    }

    /// How far the collector fell behind the ring since the last
    /// [`Collector::reset_lag`] (bn-ut3f).
    #[must_use]
    pub const fn lag(&self) -> Lag {
        self.lag
    }

    /// Starts [`Collector::lag`] over.
    pub fn reset_lag(&mut self) {
        self.lag = Lag::default();
    }

    /// The longest a record waited for its journal's sync since this was
    /// last called, the waits still running at `now` included
    /// ([`Journals::take_longest_deferral`]; bn-ut3f).
    pub fn take_longest_deferral(&mut self, now: Instant) -> Duration {
        self.journals.take_longest_deferral(now)
    }

    /// Takes the ring's fill, `p`, into [`Lag::peak_used`]: two loads from
    /// the mapped position pages per batch, not per record.
    const fn sample_fill(&mut self, p: RingPositions) {
        let used = p.producer.wrapping_sub(p.consumer);
        // A consumer ahead of a producer read just before it is no fill.
        if used.cast_signed() > 0 && used > self.lag.peak_used {
            self.lag.peak_used = used;
        }
    }

    /// Whether a run is open now ([`Collector::open_runs`] not empty),
    /// without listing them (review N4 of bn-2wci's second Mythos review).
    #[must_use]
    pub fn has_open_runs(&self) -> bool {
        !self.open.is_empty()
    }

    /// The runs open now: slot and run.
    #[must_use]
    pub fn open_runs(&self) -> Vec<(u64, RunId)> {
        self.open.iter().map(|(&s, r)| (s, r.id)).collect()
    }

    /// Registers run `id` on sensor slot `slot`, enrolled with `enrolled`
    /// (the counters [`super::origin::Enrolled::counters`] returned) and
    /// claimed by the root with pidfs inode `holder`
    /// ([`super::origin::Origin::pidfs`]): writes its registration
    /// ([`super::registry`]) durably, then creates its journal with an
    /// [`Open`] record. Call it before the run's root is released: when it
    /// returns, the run is on disk.
    ///
    /// First it ends the interval before the run: one [`Collector::poll`]
    /// turn drains the ring, so undecodable, partial and unknown-run
    /// records and queue drops already there are charged to the runs open
    /// before this one (or to none), and the recursion misses read now are
    /// charged to those runs and become the baseline. The drain is bounded
    /// like any turn; when the bound stops it before the ring is empty,
    /// what is left is read after the run is added, so loss in it is
    /// charged to the new run too. That can make the new run incomplete
    /// without cause, but never complete with loss unaccounted for.
    ///
    /// # Errors
    ///
    /// [`CollectError::Slot`] for a slot out of range,
    /// [`CollectError::SlotOpen`] when the slot holds an open run,
    /// [`CollectError::MissesRead`] when the recursion misses cannot be
    /// read, [`CollectError::Journal`] with the journal's error
    /// ([`Error::RunOpen`] or [`Error::Exists`] when `id` has a journal or
    /// a registration).
    #[expect(
        clippy::too_many_arguments,
        reason = "the run's identity, claim and enrollment, and the source"
    )]
    pub fn register(
        &mut self,
        slot: u64,
        id: RunId,
        role: Role,
        holder: u64,
        enrolled: &RunCounters,
        src: &mut dyn Source,
        now: Instant,
    ) -> Result<(), CollectError> {
        self.register_bounded(slot, id, role, holder, None, false, enrolled, src, now)
    }

    /// [`Collector::register`], with the run's enclosing boundary: the PID
    /// namespace whose PID 1 is its root ([`super::respond::Walker::boundary`]),
    /// kept in its registration so that a later service can empty it once
    /// the run's lineage is lost ([`Collector::recover_with`]); and with
    /// `admit` when the service admitted it with no policy (`ADMIT`), which
    /// its journal's [`Open`] says.
    ///
    /// # Errors
    ///
    /// As for [`Collector::register`].
    #[expect(
        clippy::too_many_arguments,
        reason = "the run's identity, claim, boundary and enrollment, and the source"
    )]
    pub fn register_bounded(
        &mut self,
        slot: u64,
        id: RunId,
        role: Role,
        holder: u64,
        pidns: Option<Boundary>,
        admit: bool,
        enrolled: &RunCounters,
        src: &mut dyn Source,
        now: Instant,
    ) -> Result<(), CollectError> {
        if slot == 0 || slot >= MAX_RUN {
            return Err(CollectError::Slot(slot));
        }
        if self.open.contains_key(&slot) {
            return Err(CollectError::SlotOpen(slot));
        }
        if let Some(f) = self.journals.failure() {
            return Err(CollectError::Journal(Error::Failed(f)));
        }
        // Ring loss and misses up to now are charged to the runs open
        // before this one, and the misses baseline moves to them: neither
        // is the new run's.
        if !self.drain_to(src, now, self.cfg.turn_time) {
            self.stats.register_undrained += 1;
        }
        let misses = src.misses().map_err(|_| CollectError::MissesRead)?;
        self.check_misses(&misses);
        let lost = src.fown_lost();
        self.check_fown(lost.as_ref().ok().copied());
        // The registration is on disk before the journal: a run whose
        // journal never got made is still known, and reported incomplete.
        let reg = Registration {
            run: id,
            epoch: self.epoch,
            slot,
            role,
            holder,
            start: enrolled.seq,
            pidns,
            state: State::Open,
        };
        // A run id is used once: an earlier run's registration is never
        // overwritten (one that cannot be read counts as there). A look
        // with no descriptor to open them with says nothing of either: the
        // run is refused for that (bn-389u).
        let (registered, journaled) = (self.journals.registration(id), self.journals.read_run(id));
        for e in [registered.as_ref().err(), journaled.as_ref().err()]
            .into_iter()
            .flatten()
        {
            if let Some(n) = e.raw_os_error().filter(|&n| journal::no_descriptor(n)) {
                return Err(CollectError::Journal(Error::NoDescriptor {
                    op: journal::Op::Create,
                    errno: n,
                }));
            }
        }
        if !matches!((registered, journaled), (Ok(None), Ok(None))) {
            return Err(CollectError::Journal(Error::Exists(id)));
        }
        // With no descriptor for its registration or journal, the run is
        // refused, and the journals do not fail: nothing of the run is
        // written but its registration, which is withdrawn (bn-389u). Every
        // open run's journal is open already and needs none to be written.
        self.journals.put_registration(id, &reg.encode())?;
        if let Err(e) = self.journals.create(id) {
            if matches!(e, Error::NoDescriptor { .. }) {
                self.journals.withdraw_registration(id)?;
            }
            return Err(CollectError::Journal(e));
        }
        let open = Open {
            epoch: self.epoch,
            slot,
            role,
            admit,
            misses: misses_sum(&misses),
            counters: *enrolled,
        };
        self.journals.append(id, Kind::Open, &open.encode())?;
        self.open.insert(
            slot,
            Slot {
                id,
                role,
                holder,
                ended: false,
                start: enrolled.seq,
                seq: SeqSet::new(enrolled.seq),
                last: *enrolled,
                journaled: None,
                drops: 0,
                drops_gapped: 0,
                admitted: 0,
                rejected: 0,
                gaps: 0,
                isolated: false,
                pidns,
                watched: None,
                latched: false,
                helper: None,
                unreadable: 0,
                helper_records: 0,
                helper_lines: 0,
                broker_end: None,
                helper_start: enrolled.helper_writes,
                skips_named: BTreeSet::new(),
            },
        );
        // The enrollment is a run's now, not a stray.
        if let Some(v) = self.strays.get_mut(&slot) {
            v.retain(|&(s, _)| s != enrolled.seq);
        }
        // A lost record is no run's in particular: one lost before this
        // run can still let a signal out during it.
        match lost {
            Ok(0) => {}
            Ok(n) => self.gap(slot, gap::FOWN_LOST, n),
            Err(_) => self.gap(slot, gap::FOWN_LOST, 1),
        }
        Ok(())
    }

    /// Moves records from the ring into the queue until the ring is empty
    /// or `max` were read. A record that does not decode is counted for
    /// every open run; one that finds the queue full is dropped and
    /// charged by the rule that routes records ([`Self::drop_record`]).
    /// Returns the records read.
    pub fn fill(&mut self, src: &mut dyn Source, max: usize) -> usize {
        let mut n = 0;
        while n < max {
            let mut got = None;
            if !src.next_record(&mut |b| got = Some(b.to_vec())) {
                break;
            }
            n += 1;
            let Some(bytes) = got else { continue };
            self.stats.read += 1;
            let decoded = SensorRecord::decode(&bytes);
            let rec = match decoded {
                Ok(r) => r,
                Err(e) => {
                    self.stats.decoder_errors += 1;
                    if matches!(e, DecodeError::Partial(_)) {
                        self.stats.partial += 1;
                        self.pending_partial += 1;
                    } else {
                        self.pending_decoder += 1;
                    }
                    continue;
                }
            };
            if self.queue.len() >= self.cfg.queue {
                self.stats.queue_drops += 1;
                self.drop_record(&rec, &bytes);
                continue;
            }
            self.queue.push_back(bytes);
        }
        n
    }

    /// Charges a record the full queue dropped by the rule [`Self::admit`]
    /// routes by. A number above the open run's start is that run's drop.
    /// Otherwise the runs of the slot that may own it get it as a late
    /// event (the record is known, so the run's journal refuses it and
    /// logs it as it would after the queue); when no known run may own it,
    /// every run of the slot gets it and the open run a drop. A record of
    /// another epoch, or of a slot with no run known, is a drop for every
    /// open run.
    fn drop_record(&mut self, rec: &SensorRecord, bytes: &[u8]) {
        if rec.kind == K_SK_RELEASE && rec.epoch == self.epoch {
            self.stats.releases_dropped += 1;
            return;
        }
        if rec.epoch != self.epoch {
            self.pending_drops += 1;
            return;
        }
        if let Some(r) = self.open.get_mut(&rec.run)
            && rec.seq > r.start
        {
            r.drops += 1;
            return;
        }
        match self.owners(rec) {
            Owners::Held(ids) => {
                for id in ids {
                    self.late(id, bytes);
                }
            }
            Owners::Unbound(ids) => {
                for id in ids {
                    self.late(id, bytes);
                }
                if let Some(r) = self.open.get_mut(&rec.run) {
                    r.drops += 1;
                }
            }
            Owners::Unknown => self.pending_drops += 1,
            Owners::Stray(_) => self.stats.stray += 1,
        }
    }

    /// Admits or rejects up to `max` queued records. Returns how many were
    /// taken from the queue.
    ///
    /// A run's sequence counter is read once in a call, when its first
    /// record is admitted, not once a record (bn-314e: a map lookup, a
    /// system call, for each). Every queued record was read from the ring
    /// before the call, and its number was taken before it was reserved
    /// there; the counter only grows, so one read in the call is at or
    /// above the number of every record of the run in the queue, and below
    /// what a read for each later record could give: no record is admitted
    /// that a read for each would reject.
    pub fn process(&mut self, src: &dyn Source, max: usize, now: Instant) -> usize {
        let mut n = 0;
        let mut counters = Counters::default();
        while n < max {
            let Some(bytes) = self.queue.pop_front() else {
                break;
            };
            n += 1;
            self.admit(src, &mut counters, &bytes, now);
        }
        n
    }

    fn admit(&mut self, src: &dyn Source, counters: &mut Counters, bytes: &[u8], now: Instant) {
        let Ok(rec) = SensorRecord::decode(bytes) else {
            // fill queues only records that decode.
            self.pending_decoder += 1;
            return;
        };
        if rec.epoch != self.epoch {
            self.reject_all(Reject::Epoch, bytes);
            return;
        }
        if rec.kind == K_SK_RELEASE {
            self.release(bytes, rec);
            return;
        }
        // A number at or below the open run's start is not that run's: it
        // is routed to the slot's other runs of this epoch by number.
        let open_start = self.open.get(&rec.run).map(|r| r.start);
        if open_start.is_none_or(|start| rec.seq <= start) {
            self.route_closed(&rec, bytes);
            return;
        }
        let Some(counter) = counters.seq(src, rec.run) else {
            self.reject(rec.run, Reject::CounterRead, bytes);
            return;
        };
        let Some(r) = self.open.get_mut(&rec.run) else {
            return;
        };
        let reason = if rec.kind == K_HELPER_WRITE && r.helper != Some(rec.pidfs) {
            Some(Reject::NotHelper)
        } else if rec.seq <= r.start {
            Some(Reject::BeforeStart)
        } else if rec.seq > counter {
            Some(Reject::BeyondCounter)
        } else {
            match r.seq.take(rec.seq, now) {
                Taken::New => None,
                Taken::Duplicate => Some(Reject::Duplicate),
                Taken::Settled => Some(Reject::Settled),
            }
        };
        if let Some(reason) = reason {
            self.reject(rec.run, reason, bytes);
            return;
        }
        r.admitted += 1;
        // Only a record of a write the kernel's permission check counted
        // answers that count (review th-2ei8w4 of cr-2vz21z): a write that
        // failed before the check has a record and no count.
        if rec.kind == K_HELPER_WRITE && rec.flags & R_PERMITTED != 0 {
            r.helper_records += 1;
            // The broker's end line (bn-3bdr) gives its appends, and each
            // spend line (a whole write that reads as one) is a record they
            // are compared with. Nothing else counts as a record: not
            // hallpass's header, which a first spend writes beside its
            // line and which the broker does not count, nor a line that
            // does not read, so no write can stand for an unseen spend
            // (review of 7c5b27c9).
            let line = (rec.ret > 0 && helper_whole(&rec, bytes))
                .then(|| {
                    let n = usize::try_from(rec.ret).unwrap_or(0);
                    bytes.get(RECORD_LEN..RECORD_LEN + n)
                })
                .flatten()
                .and_then(super::judge::Ledger::parse);
            // The end line is the broker's count whether or not its write
            // landed: a line refused for want of room (`ENOSPC`) is still
            // what the broker said, and the sensor captures the bytes a
            // failed write asked to write (bn-3hvh). A failed write is no
            // spend line. No write that carries no count stands for one:
            // a write of zero bytes says nothing of the appends.
            let end = match line {
                Some(super::judge::Ledger::BrokerEnd(n)) => Some(n),
                _ => failed_end_line(&rec, bytes),
            };
            if let Some(n) = end {
                r.broker_end = Some(r.broker_end.map_or(n, |m| m.max(n)));
            } else if matches!(line, Some(super::judge::Ledger::Debits(_))) {
                r.helper_lines += 1;
            }
        }
        if let Some(w) = r.watched.as_mut() {
            w.push(bytes.to_vec());
        }
        let id = r.id;
        self.stats.admitted += 1;
        let _ = self.journals.append(id, Kind::Event, bytes);
        if rec.kind == K_HELPER_WRITE && !helper_whole(&rec, bytes) {
            self.helper_unreadable(&rec);
        }
    }

    /// Registers the helper of the run open on `slot` (bn-285i): its
    /// leader's pidfs inode, as the sensor's records of its writes name
    /// it. Until then, and for any other, a helper's write is rejected
    /// ([`Reject::NotHelper`]).
    ///
    /// # Errors
    ///
    /// [`CollectError::Slot`] when no run is open on `slot`.
    pub fn helper(&mut self, slot: u64, pidfs: u64) -> Result<(), CollectError> {
        let r = self.open.get_mut(&slot).ok_or(CollectError::Slot(slot))?;
        r.helper = Some(pidfs);
        Ok(())
    }

    /// A helper's write the record does not hold whole: journaled as
    /// `HELPER-UNREADABLE` in every open run, which no run survives
    /// complete (14.16: the ledger line cannot be judged, and the line,
    /// not the record, names the run it spends for). Its payload: the
    /// record's slot, sequence number, result and bytes captured, each
    /// u64, and its flags u32 and 0 u32.
    fn helper_unreadable(&mut self, rec: &SensorRecord) {
        self.stats.helper_unreadable += 1;
        let mut p = Vec::with_capacity(40);
        for v in [rec.run, rec.seq, rec.ret.cast_unsigned(), rec.a2] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        p.extend_from_slice(&rec.flags.to_le_bytes());
        p.extend_from_slice(&[0; 4]);
        let slots: Vec<u64> = self.open.keys().copied().collect();
        for slot in slots {
            if let Some(r) = self.open.get_mut(&slot) {
                r.unreadable += 1;
                let id = r.id;
                let _ = self.journals.append(id, Kind::HelperUnreadable, &p);
            }
            self.isolate(slot, cause::HELPER_UNREADABLE);
        }
    }

    /// A socket's release (`K_SK_RELEASE`) of this epoch, for `slot`: it has
    /// no number, so it goes to the run open on the slot, not counted among
    /// its admitted events, and to its live judging; with no run open it is
    /// dropped. A value (the serial, `a1`; the instance, `a2` with `dev`
    /// and `ino`) whose counter (`a3`; `ret`) is at or below the open run's
    /// start is an earlier run's (a socket that outlived its run): it is
    /// removed, and a release left with no value is dropped. Each is safe:
    /// a release only lets go what the run's serials and instances name,
    /// which no other run's do.
    fn release(&mut self, bytes: &[u8], mut rec: SensorRecord) {
        let Some(r) = self.open.get_mut(&rec.run) else {
            self.stats.releases_dropped += 1;
            return;
        };
        let conn = rec.a1 != 0 && rec.a3 > r.start;
        let inst = rec.a2 != 0 && u64::try_from(rec.ret).is_ok_and(|g| g > r.start);
        if !conn && !inst {
            self.stats.releases_earlier += 1;
            return;
        }
        let trimmed = (rec.a1 != 0 && !conn) || (rec.a2 != 0 && !inst);
        let owned;
        let bytes = if trimmed {
            if !conn {
                (rec.a1, rec.a3) = (0, 0);
            }
            if !inst {
                (rec.a2, rec.ret, rec.dev, rec.ino) = (0, 0, 0, 0);
            }
            self.stats.releases_trimmed += 1;
            owned = rec.encode();
            &owned[..]
        } else {
            bytes
        };
        if let Some(w) = r.watched.as_mut() {
            w.push(bytes.to_vec());
        }
        let id = r.id;
        self.stats.releases += 1;
        let _ = self.journals.append(id, Kind::Event, bytes);
    }

    /// The runs that may own a record of this epoch whose number is not
    /// the open run's (if any) on its slot: the runs of the slot whose
    /// interval may hold the number; or, when none may, every run of the
    /// slot (the binding is not known, so all fail); or, with no run of
    /// the slot known and none open, nobody known.
    fn owners(&self, rec: &SensorRecord) -> Owners {
        let gens = self.closed.get(&rec.run).map_or(&[][..], Vec::as_slice);
        let held: Vec<RunId> = gens
            .iter()
            .filter(|g| g.may_own(rec.seq))
            .map(|g| g.id)
            .collect();
        if !held.is_empty() {
            Owners::Held(held)
        } else if let Some(start) = self.stray_of(rec) {
            Owners::Stray(start)
        } else if gens.is_empty() && !self.open.contains_key(&rec.run) {
            Owners::Unknown
        } else {
            Owners::Unbound(gens.iter().map(|g| g.id).collect())
        }
    }

    /// Marks the enrollment of slot `slot` whose sequence counter was
    /// `start` at enrollment as a stray, until [`Collector::register_bounded`]
    /// registers a run from it: an enrollment admission refused, whose root
    /// carries the slot and is the launcher's to end (review FR1 of
    /// bn-1yt3). A record whose number is above `start`, with no run of the
    /// slot known to start at or above `start` and below the number, is the
    /// stray's: it is counted ([`Stats::stray`]), its enrollment is named
    /// once in the status log (`STRAY slot=… enrolled=…`, which names no
    /// run), and no run is charged with it. The slot's counter moves only
    /// for the tasks that carry the slot, and an enrollment needs the
    /// slot's earlier tasks gone; so such a number can be no other run's.
    /// Without the mark the record would be of no known run, and rejected
    /// in every open run.
    pub fn stray(&mut self, slot: u64, start: u64) {
        let v = self.strays.entry(slot).or_default();
        if !v.iter().any(|&(s, _)| s == start) {
            v.push((start, false));
        }
    }

    /// The stray enrollment ([`Collector::stray`]) whose record `rec` is,
    /// by its enrollment counter: the latest stray enrollment of its slot
    /// below its number, when no run of the slot is known to start at or
    /// above that enrollment and below the number.
    fn stray_of(&self, rec: &SensorRecord) -> Option<u64> {
        let start = self
            .strays
            .get(&rec.run)?
            .iter()
            .map(|&(s, _)| s)
            .filter(|&s| s < rec.seq)
            .max()?;
        let gens = self.closed.get(&rec.run).map_or(&[][..], Vec::as_slice);
        let open = self.open.get(&rec.run).map(|r| r.start);
        let later = gens
            .iter()
            .map(|g| g.start)
            .chain(open)
            // Strictly after: a run at the stray's own counter is an earlier
            // run of the slot that closed with no record, as a run
            // registered from the stray's enrollment removed its mark
            // (review R4 of bn-9e1y).
            .any(|g| g > start && g < rec.seq);
        (!later).then_some(start)
    }

    /// A record of the stray enrollment whose counter was `start`: counted,
    /// and the enrollment named in the status log the first time.
    fn stray_record(&mut self, slot: u64, start: u64) {
        self.stats.stray += 1;
        let Some(e) = self
            .strays
            .get_mut(&slot)
            .and_then(|v| v.iter_mut().find(|(s, _)| *s == start))
        else {
            return;
        };
        if !e.1 {
            e.1 = true;
            self.journals
                .status_line(&format!("STRAY slot={slot} enrolled={start}"));
        }
    }

    /// Routes a record of this epoch that is not the open run's (if any)
    /// on its slot, by [`Self::owners`]. The runs that may own its number
    /// get it as a late event: the journal refuses it and logs `LATE-EVENT`
    /// with a marker, and a run whose journal cannot take that (none, or
    /// let go) gets a `LATE-UNROUTED` status line. When no known run may
    /// own it (a number in a gap between runs, or below them all), it fails
    /// closed: every run of the slot gets it as late, and the open run, if
    /// any, a rejection. A number of an enrollment that was never
    /// registered is no run's ([`Self::stray`]). With no run known on the
    /// slot at all, it is a record of an unknown run, rejected in every
    /// open run.
    fn route_closed(&mut self, rec: &SensorRecord, bytes: &[u8]) {
        match self.owners(rec) {
            Owners::Held(ids) => {
                for id in ids {
                    self.late(id, bytes);
                }
            }
            Owners::Unbound(ids) => {
                for id in ids {
                    self.late(id, bytes);
                }
                if self.open.contains_key(&rec.run) {
                    self.reject(rec.run, Reject::BeforeStart, bytes);
                }
            }
            Owners::Unknown => self.reject_all(Reject::UnknownRun, bytes),
            Owners::Stray(start) => self.stray_record(rec.run, start),
        }
    }

    /// A record for run `id`, which is not open here: a late event.
    fn late(&mut self, id: RunId, bytes: &[u8]) {
        self.stats.late += 1;
        match self.journals.append(id, Kind::Event, bytes) {
            // Refused by the journal: a LATE-EVENT line and a marker; or
            // the journals failed, which no run survives complete.
            Err(Error::LateEvent(_) | Error::Failed(_)) => {}
            _ => {
                if self.late_unrouted.insert(id) {
                    self.journals
                        .status_line(&format!("LATE-UNROUTED run={id}"));
                }
            }
        }
    }

    fn reject(&mut self, slot: u64, reason: Reject, bytes: &[u8]) {
        self.stats.rejected += 1;
        let Some(r) = self.open.get_mut(&slot) else {
            return;
        };
        r.rejected += 1;
        let id = r.id;
        let _ = self
            .journals
            .append(id, Kind::Reject, &encode_reject(reason, bytes));
        self.isolate(slot, 0x100 + reason as u32);
    }

    fn reject_all(&mut self, reason: Reject, bytes: &[u8]) {
        self.stats.rejected += 1;
        let slots: Vec<u64> = self.open.keys().copied().collect();
        if slots.is_empty() {
            self.stats.unowned_losses += 1;
        }
        for slot in slots {
            if let Some(r) = self.open.get_mut(&slot) {
                r.rejected += 1;
                let id = r.id;
                let _ = self
                    .journals
                    .append(id, Kind::Reject, &encode_reject(reason, bytes));
            }
            self.isolate(slot, 0x100 + reason as u32);
        }
    }

    /// Journals a gap of `count` for the run on `slot`.
    fn gap(&mut self, slot: u64, reason: GapReason, count: u64) {
        let Some(r) = self.open.get_mut(&slot) else {
            return;
        };
        r.gaps += 1;
        let id = r.id;
        let _ = self.journals.gap(id, Gap { reason, count });
        self.isolate(slot, reason.0);
    }

    /// Journals a gap of `count` for every open run.
    fn gap_all(&mut self, reason: GapReason, count: u64) {
        let slots: Vec<u64> = self.open.keys().copied().collect();
        if slots.is_empty() {
            self.stats.unowned_losses += 1;
        }
        for slot in slots {
            self.gap(slot, reason, count);
        }
    }

    /// The run's first loss or rejection: the configured isolation request,
    /// journaled and queued for the response.
    fn isolate(&mut self, slot: u64, cause: u32) {
        let action = self.cfg.isolation;
        let Some(r) = self.open.get_mut(&slot) else {
            return;
        };
        if r.isolated || action == Isolation::None {
            return;
        }
        r.isolated = true;
        let id = r.id;
        let _ = self
            .journals
            .append(id, Kind::Isolate, &encode_isolate(action, cause));
        self.isolations.push(id);
    }

    /// The isolation requests made since the last call, in order.
    pub fn take_isolations(&mut self) -> Vec<RunId> {
        std::mem::take(&mut self.isolations)
    }

    /// Starts (`on`) or stops keeping the events the run on `slot` is
    /// admitted, for [`Collector::take_watched`]: the response's live
    /// judging (bn-1yt3). Stopping drops what was kept.
    pub fn watch(&mut self, slot: u64, on: bool) {
        if let Some(r) = self.open.get_mut(&slot) {
            r.watched = on.then(Vec::new);
        }
    }

    /// The events admitted to the run on `slot` since the last call, in
    /// the order its journal holds them, while it is watched.
    pub fn take_watched(&mut self, slot: u64) -> Vec<Vec<u8>> {
        self.open
            .get_mut(&slot)
            .and_then(|r| r.watched.as_mut())
            .map_or_default(std::mem::take)
    }

    /// Appends one step of the response to the journal of the run on
    /// `slot` ([`Kind::Respond`]); whether it is in the journal's buffer,
    /// to be written (not dropped by the size bound or a failure). A step
    /// is journaled only once the run's response was latched
    /// ([`Collector::latch_evidence`], [`Collector::latch_stop`]); before
    /// that nothing is appended and the step reads dropped, so a response
    /// that skipped its latch reads `latched=0` with its steps dropped, and
    /// its evidence is missing (bn-314e review S5).
    pub fn respond(&mut self, slot: u64, line: &str) -> bool {
        if !self.open.get(&slot).is_some_and(|r| r.latched) {
            return false;
        }
        self.append_respond(slot, line)
    }

    /// [`Collector::respond`] without the latch's check.
    fn append_respond(&mut self, slot: u64, line: &str) -> bool {
        let Some(r) = self.open.get(&slot) else {
            return false;
        };
        let id = r.id;
        matches!(
            self.journals.append(id, Kind::Respond, line.as_bytes()),
            Ok(journal::Appended::Buffered)
        )
    }

    /// Appends the evidence of a violation (the response's first
    /// [`Kind::Respond`] record) to the journal of the run on `slot`, then
    /// writes and syncs every open journal that holds a record not yet
    /// synced ([`Collector::latch_all`]); whether it is latched: kept (not
    /// dropped by the size bound or a failure) and on disk with every
    /// record admitted before it, of every run. Call it before the response
    /// acts (plan 9.5, bn-1yt3).
    pub fn latch_evidence(&mut self, slot: u64, evidence: &str) -> bool {
        self.mark_latched(slot);
        let kept = self.append_respond(slot, evidence);
        self.latch_all(slot) && kept
    }

    /// Appends the stop's record to the journal of the run on `slot`
    /// ([`Collector::stop_run`]), then writes and syncs every open journal
    /// that holds a record not yet synced; whether it is latched, as for
    /// [`Collector::latch_evidence`]. Call it before the stop's response
    /// acts (bn-3aka).
    pub fn latch_stop(&mut self, slot: u64, unjudged: bool) -> bool {
        self.mark_latched(slot);
        let kept = self.stop_run(slot, unjudged);
        self.latch_all(slot) && kept
    }

    /// The run on `slot` has a response from now on: its steps are
    /// journaled ([`Collector::respond`]).
    fn mark_latched(&mut self, slot: u64) {
        if let Some(r) = self.open.get_mut(&slot) {
            r.latched = true;
        }
    }

    /// Writes and syncs every open journal that holds a record not yet
    /// synced, one `fsync` each, so every admitted record is durable when a
    /// response begins (bn-314e review S4: a journal's sync at a flush may
    /// wait, and no check runs while a response does). Whether the run on
    /// `slot` is open and no journal failed.
    fn latch_all(&mut self, slot: u64) -> bool {
        if !self.open.contains_key(&slot) {
            return false;
        }
        self.journals.flush_all();
        self.journals.failure().is_none()
    }

    /// Appends the stop's record to the journal of the run on `slot`: a
    /// [`Kind::Stop`] holding [`journal::STOP_ENDED`], or with `unjudged`
    /// [`journal::STOP_UNJUDGED`], journaled before the stopping service
    /// ends the run (bn-3aka). Whether it is in the journal's buffer, to be
    /// written. The service appends it only through
    /// [`Collector::latch_stop`].
    fn stop_run(&mut self, slot: u64, unjudged: bool) -> bool {
        let Some(r) = self.open.get(&slot) else {
            return false;
        };
        let id = r.id;
        let payload = if unjudged {
            journal::STOP_UNJUDGED
        } else {
            journal::STOP_ENDED
        };
        matches!(
            self.journals.append(id, Kind::Stop, payload),
            Ok(journal::Appended::Buffered)
        )
    }

    /// Writes the journal of the run on `slot` out and syncs it: whether
    /// every record appended so far is durable.
    pub fn sync(&mut self, slot: u64) -> bool {
        let Some(r) = self.open.get(&slot) else {
            return false;
        };
        let id = r.id;
        self.journals.sync(id)
    }

    /// Accounts for the losses seen since the last check: records that did
    /// not decode and unattributed queue drops (every open run), each run's
    /// queue drops, sequence holes past the reorder window, recursion
    /// misses (every open run) and each run's counters; then writes the
    /// journals out, syncing each whose last sync is the journals'
    /// `sync_every` old ([`Journals::flush_due`]).
    pub fn check(&mut self, src: &dyn Source, now: Instant) {
        self.unattributed();
        match src.misses() {
            Ok(m) => self.check_misses(&m),
            Err(_) => self.gap_all(gap::MISSES_READ, 1),
        }
        self.check_fown(src.fown_lost().ok());
        let slots: Vec<u64> = self.open.keys().copied().collect();
        for slot in slots {
            self.check_drops(slot);
            let window = self.cfg.reorder_window;
            let holes = self
                .open
                .get_mut(&slot)
                .map_or(0, |r| r.seq.expire(now, window));
            if holes > 0 {
                self.gap(slot, gap::SEQ_HOLE, holes);
            }
            match src.counters(slot) {
                Ok(c) => self.check_counters(slot, &c),
                Err(_) => self.gap(slot, gap::COUNTER_READ, 1),
            }
        }
        self.journals.flush_due();
    }

    fn unattributed(&mut self) {
        for (pending, reason) in [
            (std::mem::take(&mut self.pending_decoder), gap::DECODER),
            (std::mem::take(&mut self.pending_partial), gap::PARTIAL),
            (std::mem::take(&mut self.pending_drops), gap::QUEUE_DROP),
        ] {
            if pending > 0 {
                self.gap_all(reason, pending);
            }
        }
    }

    fn check_drops(&mut self, slot: u64) {
        let Some(r) = self.open.get_mut(&slot) else {
            return;
        };
        let new = r.drops - r.drops_gapped;
        r.drops_gapped = r.drops;
        if new > 0 {
            self.gap(slot, gap::QUEUE_DROP, new);
        }
    }

    /// A rise (or fall) in the guard's lost file-owner records, or a read
    /// that failed (`None`): a gap for every open run.
    fn check_fown(&mut self, now: Option<u64>) {
        match now {
            Some(n) if n == self.fown_lost => {}
            Some(n) => {
                let d = n.abs_diff(self.fown_lost).max(1);
                self.fown_lost = n;
                self.gap_all(gap::FOWN_LOST, d);
            }
            None => self.gap_all(gap::FOWN_LOST, 1),
        }
    }

    fn check_misses(&mut self, now: &[Misses]) {
        let mut rose = 0_u64;
        let mut fell = false;
        let mut moved = Vec::new();
        for m in now.iter().filter(|m| m.is_loss()) {
            let before = self.misses.insert(m.name.clone(), m.misses).unwrap_or(0);
            if m.misses > before {
                rose = rose.saturating_add(m.misses - before);
                moved.push((
                    m.name.as_str(),
                    format!("{}:+{}", m.name, m.misses - before),
                ));
            } else if m.misses < before {
                fell = true;
                moved.push((
                    m.name.as_str(),
                    format!("{}:-{}", m.name, before - m.misses),
                ));
            }
        }
        if rose > 0 || fell {
            self.gap_all(gap::RECURSION, rose.max(1));
            self.name_skipped(&moved);
        }
    }

    /// Says in the status log which programs' misses moved, and by how
    /// much, beside the [`gap::RECURSION`] every open run got for them,
    /// whose count is their sum (bn-1rik).
    ///
    /// A program is named the first time it is charged to an open run and
    /// not again, so a storm of misses writes at most one line for each
    /// program and run. The runs are in one `runs=` word, which the
    /// evaluator does not read: a `run=` word would add a reason to the
    /// verdict of a run the gap has made incomplete already.
    fn name_skipped(&mut self, moved: &[(&str, String)]) {
        let mut programs = Vec::new();
        for (name, by) in moved {
            let mut first = false;
            for r in self.open.values_mut() {
                first |= r.skips_named.insert((*name).to_owned());
            }
            if first {
                programs.push(by.as_str());
            }
        }
        if programs.is_empty() {
            return;
        }
        let runs: Vec<String> = self.open.values().map(|r| r.id.to_string()).collect();
        self.journals.status_line(&format!(
            "RECURSION programs={} runs={}",
            programs.join(","),
            runs.join(",")
        ));
    }

    fn check_counters(&mut self, slot: u64, now: &RunCounters) {
        let Some(r) = self.open.get_mut(&slot) else {
            return;
        };
        let last = r.last;
        r.last = *now;
        let mut gaps = Vec::new();
        for (reason, was, is) in [
            (gap::RING_RESERVE, last.loss_reserve, now.loss_reserve),
            (gap::LINEAGE_INSERT, last.loss_insert, now.loss_insert),
            (gap::STAGE2_MISSED, last.stage2_missed, now.stage2_missed),
            (
                gap::STORAGE_REFUSED,
                last.refuse_storage,
                now.refuse_storage,
            ),
        ] {
            if is > was {
                gaps.push((reason, is - was));
            }
        }
        if now.seq < last.seq
            || now.loss_reserve < last.loss_reserve
            || now.loss_insert < last.loss_insert
            || now.stage2_missed < last.stage2_missed
            || now.refuse_storage < last.refuse_storage
        {
            gaps.push((gap::COUNTER_REGRESS, 1));
        }
        let snap = Snapshot {
            epoch: self.epoch,
            misses: self
                .misses
                .values()
                .fold(0_u64, |a, &m| a.saturating_add(m)),
            decoder_errors: self.stats.decoder_errors,
            queue_drops: r.drops,
            counters: *now,
        };
        let id = r.id;
        if r.journaled != Some(snap) {
            r.journaled = Some(snap);
            let _ = self.journals.append(id, Kind::Counters, &snap.encode());
        }
        for (reason, count) in gaps {
            self.gap(slot, reason, count);
        }
    }

    /// One turn of the collector's loop: reads the ring in batches,
    /// admitting what each holds, until the ring is empty, the turn has read
    /// [`Config::turn_records`], or [`Config::turn_time`] has passed; checks
    /// for loss after every [`Config::check_records`] records read and
    /// always before it returns. So a ring that never empties cannot keep
    /// the loss checks, and the isolation requests they make, from running.
    pub fn poll(&mut self, src: &mut dyn Source, now: Instant) -> Turn {
        let started = Instant::now();
        let mut turn = Turn {
            read: 0,
            drained: false,
            busy: 0,
            checks: 0,
        };
        let mut unchecked = 0;
        // Behind until this turn drains the ring.
        self.behind = true;
        while turn.read < self.cfg.turn_records && started.elapsed() < self.cfg.turn_time {
            self.sample_fill(src.positions());
            // No batch reads past the next check or the turn's end: a check
            // runs at or before every check_records records.
            let batch = BATCH
                .min(self.cfg.queue)
                .min(self.cfg.check_records - unchecked)
                .min(self.cfg.turn_records - turn.read);
            let read = self.fill(src, batch);
            let queued = self.queue.len();
            self.process(src, queued, now);
            turn.read += read;
            unchecked += read;
            if read < batch {
                // The ring gave no record. Empty only when the consumer has
                // reached the producer; otherwise a busy record stands at
                // the consumer position, and what lies behind it is read
                // when it commits, within this turn's bounds or the next.
                if src.positions().empty() {
                    turn.drained = true;
                    self.behind = false;
                    break;
                }
                turn.busy += 1;
                self.stats.busy += 1;
                std::thread::yield_now();
            }
            if unchecked >= self.cfg.check_records {
                self.check(src, now);
                turn.checks += 1;
                unchecked = 0;
            }
        }
        if self.behind {
            self.lag.behind_turns += 1;
        }
        self.check(src, now);
        turn.checks += 1;
        turn
    }

    /// At a stop, before the runs are judged and ended (bn-3aka, review
    /// th-i1k8ul): reads the ring until every record reserved before this
    /// call has been read, for at most the close drain; `true` when it did.
    /// So an event that came before the stop, a violation too, is judged
    /// as the run's, not journaled unjudged after the stop's response.
    pub fn drain_at_stop(&mut self, src: &mut dyn Source, now: Instant) -> bool {
        self.drain_to(src, now, self.cfg.close_drain)
    }

    /// Reads the ring until the consumer reaches the producer position read
    /// now, in poll turns (each ends with a check), for at most `limit`;
    /// `true` when it did. Every record reserved before this call, busy or
    /// not, has then been read and checked, however much is written after.
    fn drain_to(&mut self, src: &mut dyn Source, now: Instant, limit: Duration) -> bool {
        let target = src.positions().producer;
        let started = Instant::now();
        loop {
            let turn = self.poll(src, now);
            if turn.drained || src.positions().reached(target) {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
        }
    }

    /// The supervisor's end of the run on `slot`: its root has exited.
    /// The registration is rewritten with `state=ended` (durably) and the
    /// journal gets [`Kind::End`]. A run closes only after it.
    ///
    /// # Errors
    ///
    /// [`CollectError::Slot`] when no run is open on `slot`;
    /// [`CollectError::Journal`] when the registration cannot be written.
    pub fn end(&mut self, slot: u64) -> Result<(), CollectError> {
        let epoch = self.epoch;
        let Some(r) = self.open.get_mut(&slot) else {
            return Err(CollectError::Slot(slot));
        };
        if r.ended {
            return Ok(());
        }
        let reg = Registration {
            run: r.id,
            epoch,
            slot,
            role: r.role,
            holder: r.holder,
            start: r.start,
            pidns: r.pidns,
            state: State::Ended,
        };
        let id = r.id;
        self.journals.put_registration(id, &reg.encode())?;
        if let Some(r) = self.open.get_mut(&slot) {
            r.ended = true;
        }
        let _ = self.journals.append(id, Kind::End, &[]);
        Ok(())
    }

    /// Closes the run on `slot` (S08's closure, §14.14): only after the
    /// supervisor's end ([`Collector::end`]), and only when the sensor's
    /// live count for the run is 0 in the run's own epoch, read through
    /// `src` ([`Source::closure`], with the run's claim). Then it drains
    /// the ring, reads the counters again as the fence (the sequence
    /// counter there is the run's last number), checks every loss counter
    /// against it, calls each number up to the fence's counter that was not
    /// seen a hole, and closes the journal. The run closes complete only
    /// when nothing of it was lost or rejected. An empty cgroup is never
    /// closure: a task that left the run's cgroup still counts as live.
    ///
    /// Until the live count is 0 it returns [`CollectError::Live`] and
    /// changes nothing but what the drain read; the caller polls and tries
    /// again.
    ///
    /// # Errors
    ///
    /// [`CollectError::Slot`] when no run is open on `slot`,
    /// [`CollectError::NotEnded`] before the supervisor's end,
    /// [`CollectError::Epoch`] when `src` reads another load,
    /// [`CollectError::Live`] while a task of the run lives (or the claim
    /// is another's), [`CollectError::Fence`] when the fence cannot be
    /// read, or [`CollectError::Journal`] with the journal's error.
    pub fn close(
        &mut self,
        slot: u64,
        src: &mut dyn Source,
        now: Instant,
    ) -> Result<Closure, CollectError> {
        let Some(r) = self.open.get(&slot) else {
            return Err(CollectError::Slot(slot));
        };
        if !r.ended {
            return Err(CollectError::NotEnded(slot));
        }
        let holder = r.holder;
        if src.epoch() != self.epoch {
            return Err(CollectError::Epoch {
                ours: self.epoch,
                source: src.epoch(),
            });
        }
        let live = |src: &dyn Source| src.counters(slot).map_or(u64::MAX, |c| c.live);
        match src.closure(slot, holder) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(CollectError::Live {
                    slot,
                    live: live(src),
                });
            }
            Err(e) => return Err(CollectError::Fence(e.to_string())),
        }
        // The run's records, and every global loss raised before the live
        // count reached 0 (undecodable, partial and unknown-run records,
        // queue drops, recursion misses), were in the ring or the counters
        // then, so they lie before the producer position read now. Drain
        // until the consumer reaches that position (each turn ends with a
        // check, which charges the pending global losses and the misses),
        // within the close drain. Neither seeing every number of the run
        // nor the ring giving no record is enough: global loss may sit
        // behind the run's last record or behind a busy one. What other
        // runs write after does not hold closure up. When the drain runs
        // out first, the run is incomplete.
        let drained = self.drain_to(src, now, self.cfg.close_drain);
        // The fence: read after the drain, live still 0, the claim still
        // the run's.
        let fence = match src.closure(slot, holder) {
            Ok(Some(f)) => f,
            Ok(None) => {
                return Err(CollectError::Live {
                    slot,
                    live: live(src),
                });
            }
            Err(e) => return Err(CollectError::Fence(e.to_string())),
        };
        if !drained {
            self.stats.close_undrained += 1;
            self.gap(slot, gap::CLOSE_UNDRAINED, 1);
        }
        self.check_counters(slot, &fence);
        let holes = self
            .open
            .get_mut(&slot)
            .map_or(0, |r| r.seq.settle_to(fence.seq));
        if holes > 0 {
            self.gap(slot, gap::SEQ_HOLE, holes);
        }
        // Every write of the run's helper the kernel let through in its
        // ledger's directory is one of its records (bn-285i).
        let unseen = self.open.get(&slot).map_or(0, |r| {
            fence
                .helper_writes
                .saturating_sub(r.helper_start)
                .saturating_sub(r.helper_records)
        });
        if unseen > 0 {
            self.gap(slot, gap::HELPER_UNSEEN, unseen);
        }
        // A run with a registered helper: the kernel must have matched a
        // write of it to the ledger's directory, at least the probe the
        // broker makes as it ends, which comes before the helper's exit
        // and so before this closure (bn-3bdr). Otherwise the sensor was
        // never shown to see the ledger, and no count above could show a
        // spend it missed.
        //
        // And the broker's end line, written with the probe, gives how many
        // ledger lines it appended: each must be a record of the run that
        // wrote bytes (review F1 of bn-3bdr: a ledger file mounted from
        // another directory, whose writes no match sees while the probe's
        // file is matched). A run whose broker was revoked is violated
        // already, and its end line is refused: no line is asked of it.
        //
        // More spend lines seen than the end line gives is a count that
        // cannot be trusted to cover them: a gap too (bn-3hvh).
        let helped = self
            .open
            .get(&slot)
            .and_then(|r| r.helper.is_some().then_some((r.broker_end, r.helper_lines)));
        if let Some((end, lines)) = helped {
            match src.helper_matched(slot, holder) {
                Ok(Some(h)) if h.matched > 0 => match end {
                    Some(n) if n > lines => {
                        self.gap(slot, gap::HELPER_APPENDS_UNSEEN, n - lines);
                    }
                    Some(n) if lines > n => {
                        self.gap(slot, gap::HELPER_LINES_UNCOUNTED, lines - n);
                    }
                    None if !h.revoked => self.gap(slot, gap::HELPER_COUNT_MISSING, 1),
                    _ => {}
                },
                _ => self.gap(slot, gap::HELPER_UNMATCHED, 1),
            }
        }
        let Some(r) = self.open.remove(&slot) else {
            return Err(CollectError::Slot(slot));
        };
        let id = r.id;
        let complete = r.gaps == 0 && r.rejected == 0 && r.unreadable == 0;
        let detail = close_detail(
            self.epoch, fence.seq, r.admitted, r.rejected, r.gaps, drained,
        );
        self.closed.entry(slot).or_default().push(Generation {
            id,
            start: r.start,
            fence: Some(fence.seq),
        });
        Ok(self.journals.close(id, complete, detail.as_bytes())?)
    }

    /// Recovery on the service's start, before any run is registered
    /// (S08's recovery rule, §14.14). It closes nothing and repairs
    /// nothing; it appends. For each run with a registration or a journal
    /// in the journal directory:
    ///
    /// - no journal (or one that cannot be read): a `NO-JOURNAL` (or
    ///   `RECOVER-UNREADABLE`) status-log line names it, so the evaluator
    ///   reports it incomplete;
    /// - a journal ending in `CLOSE`: nothing. A run of this epoch is
    ///   remembered by slot, so a record of it still in the ring is a late
    ///   event, not a rejection in every open run. A journal with a closed
    ///   mark that matches it ([`journal::closed_mark_at`]) is taken as
    ///   closed by its `CLOSE` and `OPEN` alone, not read whole; one with
    ///   no mark is read whole and put in [`Recovery::to_mark`], for the
    ///   service to mark after `READY=1` ([`journal::Backfill`]); one
    ///   whose mark does not match gets a `CLOSED-MARK-BAD` status-log line
    ///   and is read whole as if it had none, but not marked (bn-2wci);
    /// - a journal with `EPOCHLOST` (an earlier recovery's): nothing in
    ///   it; a registered run whose response there did not settle it is
    ///   responded to again ([`Collector::recover_with`]);
    /// - any other journal is resumed: the torn tail cut and `RESUME`
    ///   appended ([`Journals::resume`]). A run of this load's epoch with a
    ///   registration, read through a source of the same epoch, is open
    ///   again: its numbers seen are read back from its journal, so the
    ///   records the stopped collector had read and not written become
    ///   holes, and it closes at its fence, incomplete. Any other run
    ///   cannot be fenced: it gets `EPOCHLOST` and stays without `CLOSE`.
    ///
    /// Each resumed or lost run gets an isolation request (cause
    /// [`cause::RESUMED`] or [`cause::EPOCH_LOST`]), as for a first loss.
    ///
    /// # Errors
    ///
    /// [`CollectError::Recovered`] when a run is open already,
    /// [`CollectError::Listing`] when the directory cannot be listed,
    /// [`CollectError::Journal`] when a journal cannot be resumed or
    /// written (the journals' sticky failure).
    pub fn recover(&mut self, src: &dyn Source, now: Instant) -> Result<Recovery, CollectError> {
        self.recover_with(src, now, &mut |_, _| Vec::new())
    }

    /// [`Collector::recover`], responding to each run whose lineage is
    /// lost: before its journal is let go, `respond` is called with the
    /// run and its enclosing boundary from its registration (`None` when
    /// it has none, or no registration that reads), and each line it
    /// returns is appended as a [`Kind::Respond`] record (the service
    /// empties the boundary, [`super::respond::boundary`]). A registered
    /// run whose journal is missing or does not read is responded to too,
    /// its step in the status log as `RESPOND-UNJOURNALED run=… rows=…`;
    /// and a run lost at an earlier start whose response did not settle it
    /// (the boot not known, a walk that failed) is responded to again, its
    /// step in the status log as `RESPOND-RETRY run=… rows=…`. Each is
    /// answered at every start until a response settles it
    /// ([`super::respond::settled`]), then never again.
    ///
    /// # Errors
    ///
    /// As for [`Collector::recover`].
    pub fn recover_with(
        &mut self,
        src: &dyn Source,
        now: Instant,
        respond: &mut dyn FnMut(RunId, Option<Boundary>) -> Vec<String>,
    ) -> Result<Recovery, CollectError> {
        self.recover_bounded(src, now, None, &|| false, respond)
    }

    /// [`Collector::recover_with`], calling `respond` for a run with a
    /// boundary of this boot, `boot`, only until `over` says the time for
    /// responses is over.
    ///
    /// A run reached after that gets the step [`super::respond::DEFERRED`]
    /// in place of a response, which settles nothing, so a later start
    /// responds to it. The service runs recovery before it tells the
    /// service manager it is ready, under a start timeout, and each
    /// response may wait for its namespace to empty; so the time all of
    /// them take is bounded (review FN7 of bn-1yt3). The service's `over`
    /// reads the clock; a test's can be a flag (review R1 of bn-9e1y). A
    /// run whose response would not act is never deferred: one with no
    /// boundary (review R3 of bn-9e1y), or one whose boundary is of another
    /// boot, or with this boot not known ([`super::respond::acts`]; review
    /// N7 of bn-9e1y's recheck). Its response journals its step at once,
    /// and the first two settle the run.
    ///
    /// The runs whose response a start retries are tried after the runs it
    /// finds lost, in [`turn_order`]: a run with no retried marker (never
    /// tried, or its last step no try) first, then by the marker's try
    /// number, those tried longest ago first. Each try that does not
    /// settle its run, at this start or a later one, writes the run's
    /// marker with the next number past every marker on disk and the try's
    /// step ([`Journals::put_retried`]); a deferral writes nothing, so the
    /// marker keeps the run's last try. A run left behind is therefore
    /// tried before every run tried since, and with time for one response
    /// a start, N runs that do not settle are each tried once in every N
    /// starts (bn-1rap). A marker that cannot be written is logged
    /// with the try's number (`RETRIED-UNWRITTEN run=… try=…`) and stops
    /// nothing. Each start reads those lines back from the status log's
    /// last [`journal::UNWRITTEN_TAIL`] bytes, a read bounded however long
    /// the log grows ([`Journals::unwritten_tries`]; review th-1h84io),
    /// numbers its tries past them too,
    /// and takes a run whose log names a try newer than its marker, or
    /// whose marker does not read, or that has a temporary file a write
    /// left, or every run when the log does not read, as a run whose last
    /// try is not known ([`turn_mark`]). Those runs are merged at random
    /// into that order, by the epoch each start draws, so that no run
    /// whose marker is never written starves the others while the log
    /// holds its failed tries (review F1 and th-3eg5wc of cr-o2g1f7). One
    /// case is not covered: a write that fails before its file is made,
    /// with the log's line gone from the tail before each start, ranks the
    /// run by its stale marker every time ([`journal::UNWRITTEN_TAIL`];
    /// review F1 of bn-1rap's Mythos review). A run's marker and its
    /// temporary file are removed when a response settles it, and when a
    /// start finds it answered.
    ///
    /// # Errors
    ///
    /// As for [`Collector::recover`].
    pub fn recover_bounded(
        &mut self,
        src: &dyn Source,
        now: Instant,
        boot: Option<super::respond::BootId>,
        over: &dyn Fn() -> bool,
        respond_now: &mut dyn FnMut(RunId, Option<Boundary>) -> Vec<String>,
    ) -> Result<Recovery, CollectError> {
        let mut bounded = |run: RunId, b: Option<Boundary>| {
            if b.is_some_and(|b| super::respond::acts(&b, boot)) && over() {
                vec![super::respond::DEFERRED.to_owned()]
            } else {
                respond_now(run, b)
            }
        };
        let respond: &mut dyn FnMut(RunId, Option<Boundary>) -> Vec<String> = &mut bounded;
        if !self.open.is_empty() {
            return Err(CollectError::Recovered);
        }
        let disk = self
            .journals
            .on_disk()
            .map_err(|e| CollectError::Listing(e.to_string()))?;
        let mut out = Recovery::default();
        let mut retries: Vec<Retry> = Vec::new();
        let runs: BTreeSet<RunId> = disk.registered.union(&disk.journaled).copied().collect();
        let (unwritten, mut next_try) = self.tries_so_far(&disk.retried, &runs);
        for run in runs {
            let (reg, unread) = self.registration_of(run);
            let Some(marked) = self.by_mark(run, reg, &disk, &mut out) else {
                continue;
            };
            let scan = match self.journals.read_run(run) {
                Ok(Some(s)) => s,
                missing => {
                    self.journals.status_line(&match missing {
                        Err(e) => format!(
                            "RECOVER-UNREADABLE run={run} errno={}",
                            e.raw_os_error().unwrap_or(libc::EIO)
                        ),
                        Ok(_) => format!("NO-JOURNAL run={run}"),
                    });
                    retries.push(Retry::new(run, reg, "RESPOND-UNJOURNALED"));
                    out.unjournaled.push(run);
                    self.remember(run, reg, None, None);
                    continue;
                }
            };
            let open = scan
                .records
                .first()
                .filter(|r| r.kind == Kind::Open)
                .and_then(|r| Open::decode(&r.payload));
            if let Some(close) = scan.records.last().and_then(journal::Record::close) {
                // Marked after READY=1 (bn-2wci): see Marked::Unmarked.
                out.to_mark.extend(marked.to_mark(run, &scan));
                self.remember(run, reg, open, detail_seq(&close.detail));
                out.closed.push(run);
                continue;
            }
            if scan.records.iter().any(|r| r.kind == Kind::EpochLost) {
                // Lost before: its response is tried again until one
                // settles it (review th-2prr8u).
                let responded: Vec<String> = scan
                    .records
                    .iter()
                    .filter(|r| r.kind == Kind::Respond)
                    .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
                    .collect();
                if !super::respond::settled(responded.iter().map(String::as_str)) {
                    retries.push(Retry::new(run, reg, "RESPOND-RETRY"));
                }
                self.remember(run, reg, open, None);
                out.settled.push(run);
                continue;
            }
            self.journals.resume(run)?;
            let fenceable = reg.filter(|r| {
                r.epoch == self.epoch
                    && src.epoch() == self.epoch
                    && r.slot != 0
                    && r.slot < MAX_RUN
                    && !self.open.contains_key(&r.slot)
                    && open.is_none_or(|o| o.epoch == r.epoch && o.slot == r.slot)
            });
            if let Some(r) = fenceable {
                self.adopt(&r, open.as_ref(), &scan, now);
                self.isolate(r.slot, cause::RESUMED);
                out.resumed.push(run);
            } else {
                let lost = reg
                    .map(|r| r.epoch)
                    .or_else(|| open.map(|o| o.epoch))
                    .unwrap_or(0);
                // A registration that is there but did not read may hold
                // the run's boundary: no response is tried without it, and
                // the step it journals settles nothing, so a later start
                // that reads it responds (review th-2xbjoc).
                let lines = if unread {
                    vec![super::respond::REGISTRATION_UNREAD.to_owned()]
                } else {
                    respond(run, reg.and_then(|r| r.pidns))
                };
                self.lose(run, lost, &lines)?;
                self.note_try(run, &lines, &mut next_try);
                self.remember(run, reg, open, None);
                out.epoch_lost.push(run);
            }
        }
        self.retry_in_turn(retries, unwritten.as_ref(), &mut next_try, respond);
        self.journals.flush_all();
        if let Some(f) = self.journals.failure() {
            return Err(CollectError::Journal(Error::Failed(f)));
        }
        Ok(out)
    }

    /// Recovery of `run` by its journal's closed mark, if it has a journal
    /// on `disk` (bn-2wci). A mark that matches its journal
    /// ([`journal::closed_mark_at`]) is taken as the run's close: the run
    /// is put in `out`'s closed runs and remembered by its registration `reg`, the
    /// `OPEN` (read alone, and only when the run may be of this epoch) and
    /// its `CLOSE`'s fence, its journal is not read whole, and `None` is
    /// returned. A mark that does not match gets a
    /// `CLOSED-MARK-BAD` status-log line, which makes the run incomplete,
    /// and the caller reads the journal whole, as one with no mark: so no
    /// mark keeps a journal with no `CLOSE` from being resumed.
    fn by_mark(
        &mut self,
        run: RunId,
        reg: Option<Registration>,
        disk: &journal::OnDisk,
        out: &mut Recovery,
    ) -> Option<Marked> {
        if !disk.journaled.contains(&run) {
            return Some(Marked::Unmarked);
        }
        match self.journals.closed_mark(run).0 {
            journal::ClosedMark::Closed(close) => {
                let open = if reg.is_none_or(|r| r.epoch == self.epoch) {
                    self.journals
                        .first_record(run)
                        .filter(|r| r.kind == Kind::Open)
                        .and_then(|r| Open::decode(&r.payload))
                } else {
                    None
                };
                self.remember(run, reg, open, detail_seq(&close.detail));
                out.closed.push(run);
                None
            }
            journal::ClosedMark::Bad(_, why) => {
                let why: String = why
                    .chars()
                    .map(|c| if c.is_ascii_graphic() { c } else { '_' })
                    .collect();
                self.journals
                    .status_line(&format!("CLOSED-MARK-BAD run={run} why={why}"));
                Some(Marked::Bad)
            }
            journal::ClosedMark::Unmarked => Some(Marked::Unmarked),
        }
    }

    /// The tries whose marker could not be written of the runs on disk,
    /// `runs`, as the status log's tail has them
    /// ([`Journals::unwritten_tries`]; `None`, and a
    /// `RETRIED-LOG-UNREAD` line, when it does not read), and the number
    /// of this start's first try: past every marker of `retried` and every
    /// logged try, so a marker written later is newer than both (review
    /// th-3eg5wc of cr-o2g1f7).
    fn tries_so_far(
        &mut self,
        retried: &BTreeSet<RunId>,
        runs: &BTreeSet<RunId>,
    ) -> (Option<BTreeMap<RunId, u64>>, u64) {
        let unwritten = match self.journals.unwritten_tries(runs) {
            Ok(u) => Some(u),
            Err(e) => {
                self.journals
                    .status_line(&format!("RETRIED-LOG-UNREAD errno={e}"));
                None
            }
        };
        let logged = unwritten
            .as_ref()
            .map_or(1, |u| u.highest.saturating_add(1));
        (
            unwritten.map(|u| u.by_run),
            self.journals.next_try(retried).max(logged),
        )
    }

    /// Retries the responses of `retries`, after the runs lost at this
    /// start, in [`turn_order`]: the runs whose last try is known
    /// ([`journal::Mark::None`], [`journal::Mark::Read`]) those tried
    /// longest ago first, merged at random with the runs whose last try is
    /// not known ([`turn_mark`]), by this load's epoch, which each start
    /// draws at random ([`Collector::recover_bounded`]; bn-1rap, review F1
    /// and th-3eg5wc of cr-o2g1f7). `unwritten` is the status log's tries
    /// whose marker could not be written, `None` when it did not read.
    fn retry_in_turn(
        &mut self,
        retries: Vec<Retry>,
        unwritten: Option<&BTreeMap<RunId, u64>>,
        next_try: &mut u64,
        respond: &mut dyn FnMut(RunId, Option<Boundary>) -> Vec<String>,
    ) {
        let mut known = Vec::new();
        let mut unknown = Vec::new();
        for r in &retries {
            match turn_mark(self.journals.retried_mark(r.run), r.run, unwritten) {
                journal::Mark::None => known.push((0, r.run)),
                journal::Mark::Read(m) => known.push((m.tried, r.run)),
                journal::Mark::Unknown => unknown.push(r.run),
            }
        }
        let mut retries: BTreeMap<RunId, Retry> = retries.into_iter().map(|r| (r.run, r)).collect();
        for run in turn_order(known, unknown, self.epoch) {
            if let Some(r) = retries.remove(&run) {
                self.respond_unsettled(r.run, r.reg, r.word, next_try, respond);
            }
        }
    }

    /// Keeps what the response `lines` to `run` did, for the order of later
    /// starts ([`Collector::recover_bounded`]; bn-1rap): a try that did not
    /// settle the run writes its retried marker with the try number
    /// `next_try`, which then moves on; a response that settled it removes
    /// its marker; a step that was no try (deferred, a registration that
    /// did not read) writes nothing. A marker that cannot be written or
    /// removed is logged in the status log (`RETRIED-UNWRITTEN run=…
    /// try=…`, `RETRIED-UNREMOVED`), and recovery goes on: a marker sets an
    /// order and the open-run gate's advice only. The earlier marker stays,
    /// its step that of a try that did not settle the run either, for the
    /// gate; the next start's order goes by the logged try ([`turn_mark`]).
    fn note_try(&mut self, run: RunId, lines: &[String], next_try: &mut u64) {
        let step = super::respond::step_of(lines.iter().map(String::as_str));
        if super::respond::settled(step) {
            if let Err(e) = self.journals.remove_retried(run) {
                self.journals
                    .status_line(&format!("RETRIED-UNREMOVED run={run} errno={e}"));
            }
        } else if let Some(step) = step.filter(|s| super::respond::tried(Some(s))) {
            let tried = *next_try;
            *next_try = next_try.saturating_add(1);
            if let Err((op, e)) = self.journals.put_retried(run, tried, step) {
                // Its try number tells a later start that the marker on
                // disk, if any, is older than this try (turn_mark).
                self.journals.status_line(&format!(
                    "RETRIED-UNWRITTEN run={run} try={tried} op={} errno={e}",
                    op.name()
                ));
            }
        }
    }

    /// Responds to a registered run that nothing can observe now and whose
    /// journal cannot take the response, by the boundary its registration
    /// recorded, with the same check of the boot: a run whose journal is
    /// missing or does not read (`RESPOND-UNJOURNALED`, review F11 of
    /// bn-1yt3), or one lost at an earlier start whose response there did
    /// not settle it (`RESPOND-RETRY`, review th-2prr8u). The status log
    /// gets the step's line under `word`, naming the run, with the count of
    /// its task rows (`rows=`), not the rows (review S3); the run is
    /// incomplete already. Once a response settles the run
    /// ([`super::respond::settled`]: the namespace confirmed emptied, or
    /// nothing more to do, in this boot or a later one) it is marked
    /// answered ([`Journals::put_answered`]) and a later start writes
    /// nothing for it but removes its marker, if one is there; until then
    /// each start tries again. A marker that
    /// cannot be read is no marker. A run whose registration did not read
    /// gets nothing and no marker, so a later start that reads it responds
    /// (review th-2xbjoc).
    fn respond_unsettled(
        &mut self,
        run: RunId,
        reg: Option<Registration>,
        word: &str,
        next_try: &mut u64,
        respond: &mut dyn FnMut(RunId, Option<Boundary>) -> Vec<String>,
    ) {
        let Some(r) = reg else {
            return;
        };
        if matches!(self.journals.answered(run), Ok(true)) {
            // Its marker is removed as at its settling: one a crash brought
            // back, the removal not synced, would stay for good, as no start
            // tries the run again (review F6 of bn-1rap's Mythos review).
            if let Err(e) = self.journals.remove_retried(run) {
                self.journals
                    .status_line(&format!("RETRIED-UNREMOVED run={run} errno={e}"));
            }
            return;
        }
        let lines = respond(run, r.pidns);
        let omitted = |l: &str| {
            l.strip_prefix("rows-omitted ")
                .and_then(|w| w.split(' ').find_map(|w| w.strip_prefix("rows=")))
                .and_then(|n| n.parse::<u64>().ok())
        };
        let rows = lines
            .iter()
            .map(|l| {
                if l.starts_with(super::respond::BOUNDARY_ROW) {
                    1
                } else {
                    omitted(l).unwrap_or(0)
                }
            })
            .sum::<u64>();
        for line in lines
            .iter()
            .filter(|l| !l.starts_with(super::respond::BOUNDARY_ROW) && omitted(l).is_none())
        {
            self.journals
                .status_line(&format!("{word} run={run} {line} rows={rows}"));
        }
        if super::respond::settled(lines.iter().map(String::as_str)) {
            // A failure is the journals' sticky one, which recovery returns.
            let _ = self
                .journals
                .put_answered(run, format!("PPANS1 run={run}\n").as_bytes());
        }
        // Which runs had their turn, for the next start's order.
        self.note_try(run, &lines, next_try);
    }

    /// Keeps `run`, not open here, as a run of its slot when it is of this
    /// epoch by its registration or else its `OPEN`, with its numbers from
    /// its start to `fence` (`None`: not known). A run neither names is
    /// incomplete already (a status-log line or its journal says so).
    fn remember(
        &mut self,
        run: RunId,
        reg: Option<Registration>,
        open: Option<Open>,
        fence: Option<u64>,
    ) {
        let (epoch, slot, start) = match (reg, open) {
            (Some(r), _) => (r.epoch, r.slot, r.start),
            (None, Some(o)) => (o.epoch, o.slot, o.counters.seq),
            (None, None) => return,
        };
        // The registration and the OPEN must agree; if not, the bound
        // above is not known.
        let fence = fence.filter(|_| {
            open.is_none_or(|o| o.epoch == epoch && o.slot == slot && o.counters.seq == start)
        });
        if epoch != self.epoch {
            return;
        }
        self.closed.entry(slot).or_default().push(Generation {
            id: run,
            start,
            fence,
        });
    }

    /// `run`'s registration, if it has one that reads whole, and whether
    /// one is there that does not (unreadable, or not whole): a status-log
    /// line names that run. A registration not read is not one with no
    /// boundary: the boundary may be in it (review th-2xbjoc).
    fn registration_of(&mut self, run: RunId) -> (Option<Registration>, bool) {
        match self.journals.registration(run) {
            Ok(None) => (None, false),
            Ok(Some(b)) => {
                let r = Registration::decode(&b).filter(|r| r.run == run);
                if r.is_none() {
                    self.journals
                        .status_line(&format!("REGISTRATION-BAD run={run}"));
                }
                (r, r.is_none())
            }
            Err(e) => {
                self.journals.status_line(&format!(
                    "REGISTRATION-UNREADABLE run={run} errno={}",
                    e.raw_os_error().unwrap_or(libc::EIO)
                ));
                (None, true)
            }
        }
    }

    /// Marks the resumed `run`, of epoch `lost`, as lost: `EPOCHLOST`, a
    /// status-log line, the isolation request, the response's `lines`, and
    /// its journal let go without `CLOSE`.
    fn lose(&mut self, run: RunId, lost: u64, lines: &[String]) -> Result<(), CollectError> {
        self.journals
            .append(run, Kind::EpochLost, &encode_epoch_lost(lost, self.epoch))?;
        self.journals.status_line(&format!(
            "EPOCHLOST run={run} epoch={lost:016x} now={:016x}",
            self.epoch
        ));
        if self.cfg.isolation != Isolation::None {
            self.journals.append(
                run,
                Kind::Isolate,
                &encode_isolate(self.cfg.isolation, cause::EPOCH_LOST),
            )?;
            self.isolations.push(run);
        }
        for line in lines {
            self.journals.append(run, Kind::Respond, line.as_bytes())?;
        }
        self.journals.release(run)?;
        Ok(())
    }

    /// Opens the run of registration `r` again from its resumed journal:
    /// the numbers its events hold are seen, its counters are the last
    /// snapshot's (or its enrollment's), and its markers are counted.
    fn adopt(&mut self, r: &Registration, open: Option<&Open>, scan: &Scan, now: Instant) {
        let mut last = open.map_or_else(
            || RunCounters {
                seq: r.start,
                ..RunCounters::default()
            },
            |o| o.counters,
        );
        let mut seq = SeqSet::new(r.start);
        let (mut admitted, mut rejected, mut gaps) = (0, 0, 0);
        let mut ended = r.state == State::Ended;
        for rec in &scan.records {
            match rec.kind {
                Kind::Event => {
                    if let Ok(e) = SensorRecord::decode(&rec.payload)
                        && e.epoch == self.epoch
                        && e.run == r.slot
                        && seq.take(e.seq, now) == Taken::New
                    {
                        admitted += 1;
                    }
                }
                Kind::Reject => rejected += 1,
                Kind::Gap => gaps += 1,
                Kind::End => ended = true,
                Kind::Counters => {
                    if let Some(snap) = Snapshot::decode(&rec.payload) {
                        last = snap.counters;
                    }
                }
                _ => {}
            }
        }
        self.open.insert(
            r.slot,
            Slot {
                id: r.run,
                role: r.role,
                holder: r.holder,
                ended,
                start: r.start,
                seq,
                last,
                journaled: None,
                drops: 0,
                drops_gapped: 0,
                admitted,
                rejected,
                gaps,
                isolated: false,
                pidns: r.pidns,
                watched: None,
                latched: false,
                helper: None,
                unreadable: 0,
                helper_records: 0,
                helper_lines: 0,
                broker_end: None,
                helper_start: 0,
                skips_named: BTreeSet::new(),
            },
        );
    }

    /// Ends the collector: a [`Kind::Stop`] in every run still open, then
    /// the journals' finish.
    ///
    /// # Errors
    ///
    /// The journals' sticky failure.
    pub fn finish(mut self) -> Result<(), Failure> {
        let open: Vec<RunId> = self.open.values().map(|r| r.id).collect();
        for id in open {
            let _ = self.journals.append(id, Kind::Stop, &[]);
        }
        self.journals.finish()
    }
}

/// What a start knows of `run`'s last try for its turn (review th-3eg5wc of
/// cr-o2g1f7): its marker's [`journal::Mark`], unless the status log names
/// a try of it newer than the marker whose marker could not be written
/// (`unwritten`, [`Journals::unwritten_tries`]), or the status log did not
/// read (`None`): then [`journal::Mark::Unknown`]. So a run whose marker
/// writes fail, however they fail (before the temporary file is made, or
/// with the directory's entries fixed), is not ranked by a marker older
/// than its last try, nor as never tried, while the log's last
/// [`journal::UNWRITTEN_TAIL`] bytes hold that try's line; once the line
/// has left them, it is ranked by its marker again (review F1 of bn-1rap's
/// Mythos review).
#[must_use]
pub(crate) fn turn_mark(
    mark: journal::Mark,
    run: RunId,
    unwritten: Option<&BTreeMap<RunId, u64>>,
) -> journal::Mark {
    let Some(unwritten) = unwritten else {
        return journal::Mark::Unknown;
    };
    match (unwritten.get(&run), mark) {
        (None, mark) => mark,
        (Some(&n), journal::Mark::Read(m)) if m.tried >= n => journal::Mark::Read(m),
        (Some(_), _) => journal::Mark::Unknown,
    }
}

/// The order a start retries its runs in (bn-1rap; review F1 of
/// cr-o2g1f7): `known`, the runs whose last try is known by its number
/// (0: never tried), those tried longest ago first; merged with `unknown`,
/// the runs whose last try is not known, so that every merge of the two is
/// as likely, by `nonce`, the load's epoch, which each start draws at
/// random. Runs of one number, and the runs of `unknown`, are in an order
/// `nonce` draws too.
///
/// A run whose marker cannot be written stays unknown at every start; were
/// it ranked as never tried, it would come first each time, and with time
/// for k responses a start, k such runs would starve every other. Merged at
/// random, of n runs, u unknown, the first turn goes to each unknown run
/// with chance 1 in n, and otherwise to the known run tried longest ago,
/// which its try then sends to the back: so each run, known or not, has
/// the first turn once in n starts on average, whatever the others'
/// markers.
#[must_use]
pub(crate) fn turn_order(
    mut known: Vec<(u64, RunId)>,
    unknown: Vec<RunId>,
    nonce: u64,
) -> Vec<RunId> {
    const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;
    // The splitmix64 finalizer.
    let mix = |z: u64| {
        let z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let tie = |run: RunId| mix(nonce ^ mix(run.0.wrapping_add(GOLDEN)));
    known.sort_by_key(|&(tried, run)| (tried, tie(run), run.0));
    let mut unknown: Vec<(u64, RunId)> = unknown.into_iter().map(|r| (tie(r), r)).collect();
    unknown.sort_by_key(|&(t, run)| (t, run.0));
    let mut known: VecDeque<RunId> = known.into_iter().map(|(_, r)| r).collect();
    let mut unknown: VecDeque<RunId> = unknown.into_iter().map(|(_, r)| r).collect();
    let mut state = mix(nonce ^ 0x7475_726e_6f72_6465);
    let mut out = Vec::with_capacity(known.len() + unknown.len());
    loop {
        let (k, u) = (known.len() as u128, unknown.len() as u128);
        if k + u == 0 {
            return out;
        }
        state = state.wrapping_add(GOLDEN);
        // A draw below u of k + u, each as likely as the next.
        let draw = (u128::from(mix(state)) * (k + u)) >> 64;
        let next = if draw < u {
            unknown.pop_front()
        } else {
            known.pop_front()
        };
        out.extend(next);
    }
}

#[cfg(test)]
#[path = "collect_tests.rs"]
mod tests;
