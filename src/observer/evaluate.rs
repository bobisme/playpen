//! The evaluator: a verdict for each run from what reached the disk, its
//! journal, its late marker and the status log (docs/sandbox-plan.md 9.2,
//! 14.14, 14.16; bn-lc3j).
//!
//! The evaluator is separate from the collector. It reads the journal
//! files the journal writer ([`super::journal`]) left, never the
//! collector's memory, and it gives each run one of three verdicts:
//!
//! - `clean`: the journal proves complete observation, and the judge found
//!   no violation in it;
//! - `violated`: complete observation, and at least one violation (the
//!   findings);
//! - `incomplete`: anything short of proof, with every reason found. The
//!   findings in an incomplete run's journal are still listed: missing
//!   observation never hides a violation that was seen.
//!
//! A run is incomplete when any of these holds (S08's rules, §14.14, and
//! the journal writer's and the collector's contracts):
//!
//! - a record that is not whole and right (magic, version, kind, length,
//!   CRC, journal sequence number, run id), or any byte after the last good
//!   record, unless that record is `CLOSE` (then the bytes are reported
//!   too: the writer never writes after a close). A record kind this
//!   version does not define stops the scan there, so an unknown kind is a
//!   torn journal, never skipped;
//! - no `OPEN` first, a second `OPEN`, no `CLOSE`, or a record after
//!   `CLOSE`; a collector payload that does not decode, or a sensor record
//!   of a kind the sensor does not write;
//! - an event of another epoch or another sensor run; event sequence
//!   numbers that are not each of (start, highest] exactly once, checked as
//!   a set, since a run's records reach the ring out of order (a socket's
//!   release has none, and is not counted);
//! - an incident event (a task refused for want of lineage or storage, a
//!   task freed without its second stage);
//! - any `GAP`, whatever its reason: the journal's own (`COALESCED` and
//!   `REFUSED` included), the collector's (16 to 27), or one no version
//!   names; any `RESUME`, `EPOCHLOST`, `STOP`, `REJECT`, `ISOLATE`,
//!   `HELPER-UNREADABLE` or `JOURNAL-FAIL`. A `STOP` that says the stopping
//!   service ended the run (`stopped`, bn-3aka) makes it incomplete too,
//!   though it then closes: the run was not seen to end by itself. The
//!   sequence numbers inside a
//!   `REJECT`'s record are never counted as seen;
//! - a counter snapshot with a loss counter above its value in `OPEN` (the
//!   sensor's counters are the slot's totals, kept across the runs that
//!   use the slot, so only a rise over the enrollment is this run's loss)
//!   or queue drops above 0, a counter lower than
//!   in the snapshot before or than in `OPEN` (every per-run counter, not
//!   only the sequence counter), a snapshot of another epoch, more
//!   recursion misses than at enrollment, or more decoder errors than in
//!   the run's first snapshot;
//! - a closed journal whose last counter snapshot is missing, is not at
//!   the close's sequence counter, or has live tasks: the collector
//!   journals the fence's counters before it closes, so that snapshot is
//!   the terminal evidence. No `END` is required: neither the journal
//!   writer nor the collector (bn-iei2 at db762bd) writes one; an `END`
//!   that is there is kept and not judged;
//! - a `CLOSE` the writer did not mark complete, with records dropped, with
//!   a detail cut short (`… [detail truncated from N bytes]`), or whose
//!   detail is not the collector's closure on the sensor's live count
//!   reaching 0 in the run's own epoch at the highest event sequence
//!   number, with as many events admitted as the journal holds and none
//!   rejected or lost;
//! - a status-log line naming the run (`run=<16 hex digits>`): `GAP`,
//!   `OVERFLOW`, `GAP-COALESCED`, `LATE-EVENT`, `LATE-LOOKUP-FAIL`,
//!   `RECORD-REFUSED`, `RECORD-REFUSED-COALESCED`, `CLOSE-DETAIL-TRUNCATED`,
//!   `JOURNAL-FAIL`, whatever the word; a status log that cannot be read,
//!   has no `START` line, or has a line with a `run=` word that does not
//!   parse or no final newline makes every run incomplete;
//! - a late marker `run-<id>.late` in the journal directory;
//! - a registered run (one the caller names, or one with a registration
//!   file `run-<id>.reg` in the journal directory), or a run a status line
//!   or marker names, with no journal, or a journal that cannot be read;
//! - an effect record the evaluator cannot turn into a judged effect, an
//!   effect the judge could not decide (unknown), or no policy to judge by
//!   (a run admitted with `ADMIT`, whatever its records: bn-3r89).
//!
//! A `RESPOND` record (the response's steps, bn-1yt3; [`super::respond`])
//! makes no run incomplete and changes no class: the response is its own
//! dimension (9.1). The verdict carries its steps ([`Verdict::response`],
//! `RESPONSE` lines) and counts its per-task rows.
//!
//! # The collector's payloads
//!
//! The collector (bn-iei2, `src/observer/collect.rs`) defines its payloads;
//! this module reads them as its documentation gives them, all
//! little-endian:
//!
//! | Kind | Payload |
//! |---|---|
//! | `Open` | epoch u64, slot u64, role u32, 0 u32, recursion misses u64, the enrollment counters (6 × u64) |
//! | `Event` | the sensor's record (`struct ev`, [`RECORD_LEN`] bytes) |
//! | `Counters` | epoch u64, recursion misses u64, decoder errors u64, queue drops u64, the counters (6 × u64) |
//! | `Close` detail | ASCII words: `basis=live-zero epoch=<16 hex> seq=… admitted=… rejected=… gaps=… drained=0\|1` ([`super::collect::close_detail`]) |
//!
//! The counters are, in order: `seq`, `live`, `loss_reserve`,
//! `loss_insert`, `stage2_missed`, `refuse_storage`. `Reject`, `Isolate`
//! and the gaps are not decoded: their presence is enough.
//!
//! NOTE: the record layouts, [`RECORD_LEN`], [`EV_MAGIC`], [`SENSOR_KINDS`]
//! and the collector's gap reasons are stated here and in collect.rs. Once
//! both bones are on main, they belong in one module both use, so that the
//! writer and this reader cannot drift apart.
//!
//! # Judging
//!
//! An event is judged by [`effect_of`], each on the object the record
//! names by superblock and inode (14.17):
//!
//! - content writes, truncations and allocations (`vfs_write`,
//!   `vfs_writev`, `do_truncate`, `vfs_fallocate`) become [`Effect::Write`]
//!   of the file, with the mount it was reached through (`a3`; none for a
//!   `truncate(2)` by path) and, for a write to a device node, its device
//!   number (the high half of `a2`), by which a write to `/dev/null` is
//!   granted (bn-28xt). A failed truncate or allocation may have changed
//!   the file (S07's `fallocate` left it longer), and the judge decides it
//!   as a change;
//! - an asynchronous `O_DIRECT` completion the sensor bound to its request
//!   (`DIO_COMPLETE`, wherever it ran) is the request's write, and a
//!   read's (`DIO_READ_COMPLETE`) is [`Effect::Read`] of the file; a
//!   request it could not track (`DIO_UNTRACKED`, at submission or at the
//!   completion's handoff) makes the run incomplete;
//! - `do_splice`, `do_splice_direct` (`sendfile`) and `vfs_copy_file_range`
//!   become [`Effect::Copy`]: a read of the source (the record's `a1`, `a2`
//!   and `a3`: its mount, superblock and inode) and a write of the
//!   destination when it is a file. A destination that is a pipe, FIFO or
//!   socket holds no file ([`CopyDest::Elsewhere`]; a socket's own send
//!   record judges the send), and a source that is one (the sensor's
//!   `SRC_STREAM` flag) is no file read, so the copy is the destination
//!   file's write, or nothing;
//! - a `vfs_write`, `vfs_writev`, `vfs_read` or `vfs_readv` on an
//!   anonymous pipe or a socket is kept and not judged: its bytes change
//!   and are no file (review cr-22ydho; before, `native_places`, which
//!   grants no pipe storage and has no record of the pipes a run creates,
//!   judged every write to the run's own pipe a violation);
//! - a named FIFO (the sensor's `NAMED_FIFO` and `SRC_NAMED_FIFO` flags: a
//!   FIFO on a filesystem, not pipefs) is a channel to whatever else opens
//!   it, judged by its inode (14.12, bn-14b9): the sensor writes a
//!   `K_FIFO` record for each end of a read, write, splice or copy that is
//!   one, with the mount it was reached through, just before the call's
//!   own record. Bytes into the FIFO become [`Effect::Write`] of it and
//!   bytes out of it [`Effect::Read`] of it, however the run came to hold
//!   the descriptor (opened, inherited or received). The call's own record
//!   treats the FIFO end as any channel end, above. A call that moved
//!   bytes through a named FIFO with no `K_FIFO` record of that FIFO just
//!   before it, from the same task, leaves the run incomplete
//!   (`unjudged-named-fifo`);
//! - unlink, rename, link, symlink, mknod, mkdir, `notify_change` (mode,
//!   owner, times) and the extended attribute calls become
//!   [`Effect::Metadata`]; for symlink, mknod and mkdir the object is the
//!   directory the node was made in. These calls have no file, so their
//!   records name no mount: under a write domain that grants by mount they
//!   are unknown outside the run's filesystems (`native` grants none);
//! - `vfs_read` and `vfs_readv` become [`Effect::Read`], with the file's
//!   mount (`a3`);
//! - `sched_process_exec`, raised only for an exec that succeeded, gives
//!   one record for each file the exec opened to execute, in order (`a2`):
//!   the target, then a `#!` script's or `binfmt_misc` handler's
//!   interpreter and an ELF image's interpreter. Each becomes
//!   [`Effect::Exec`] of that file, with its mount (`a3`), so a script is
//!   judged as well as the interpreter that replaced it. A record without
//!   an object (the sensor lost the chain) is unknown, and the run
//!   incomplete. A failed `bprm_execve` is an exec that ran nothing, and a
//!   successful one is kept and not judged.
//!
//! - a TCP or Unix stream send and a Unix datagram name the serial of
//!   their connection (bn-14b9), which a `K_INET_CONNECT` or `K_UNIX_PEER`
//!   record of the run binds to its peer ([`Peers`]): a TCP send becomes
//!   [`Effect::StreamSend`] to the address and port the socket was
//!   connected to, with the socket's network namespace; a Unix stream send
//!   [`Effect::StreamSend`] to the socket connected to; a Unix datagram
//!   [`Effect::UnixDatagram`] to the socket `unix_may_send` named for it.
//!   A send whose serial no record of the run binds (a connection no run
//!   task made, or a send that raced a reconnect) has no peer, and is
//!   unknown when it sent bytes. A Unix socket a run task created
//!   (`K_UNIX_NEW`) becomes [`Effect::Created`], so a send to it is the
//!   run's own. Neither proves which process reads the bytes. Whether a
//!   Unix peer is a socket the run created is decided when the record that
//!   binds it is judged, and kept with the binding ([`Peers::decide`]).
//! - a memfd a run task created (`K_MEMFD_NEW`, bn-1774) becomes
//!   [`Effect::Created`] by identity: the kernel's internal shm mount
//!   numbers its inodes so that the identity names the memfd alone for the
//!   boot, so every later write, truncate, allocation, metadata change or
//!   read of a file on it is the run's own, with no instance on its record.
//!   A memfd made outside the run, or by another run, has no such record in
//!   this run, and a write to it is judged as any outside object's.
//! - a socket's release (`K_SK_RELEASE`, bn-1wy5) lets its connection's
//!   serial go and becomes [`Effect::Released`] of the Unix socket a run
//!   task created, so the creation budget counts live sockets; the sensor
//!   writes the same record when a memfd a run task created is freed
//!   (bn-1774), with its instance and identity, so the budget counts live
//!   memfds too. It has no sequence number and is not counted among the
//!   run's events: the sensor writes it wherever and whenever the object is
//!   destroyed (see [`release`]).
//! - a UDP send from an IPv4 or IPv6 socket (`K_UDP`, `K_UDP6`; bn-2f2p)
//!   becomes [`Effect::Udp`] to the destination the sensor read from the
//!   headers of the datagram the call built (`ino` the family and port,
//!   `a1` and `a2` the address as IPv6), in the socket's network namespace
//!   (`dev`); a send with no destination established is unknown when it
//!   may have sent. A corked send or one with a GSO segment size (the
//!   sensor's `UDP_CORKED` and `UDP_GSO` flags) is a mode S05 did not
//!   qualify, and makes the run incomplete (`unqualified-udp-corked`,
//!   `unqualified-udp-gso`); so does a send whose header reached IP output
//!   without establishing one destination (`UDP_HDR_UNUSABLE`:
//!   `unqualified-udp-header`) or whose exit found no state of its call
//!   (`UDP_UNTRACKED`: `unqualified-udp-untracked`), whatever it returned,
//!   since its datagram may have left. Its effect is still judged.
//! - a send through no function the sensor hooks (`K_SEND_UNHOOKED`,
//!   bn-sfo4; docs/sandbox-plan.md 14.21): the sensor's
//!   `lsm/socket_sendmsg` writes one for every send by a run task on a
//!   socket whose send goes elsewhere than `tcp_sendmsg`, `udp_sendmsg`,
//!   `udpv6_sendmsg` or the Unix send functions (MPTCP, a TCP socket with
//!   an upper-layer protocol such as kernel TLS, ping, raw, packet; each
//!   message of `sendmmsg` too, at the entry of `____sys_sendmsg`), for a
//!   send it let through as TCP or UDP that reached none of them
//!   (`SEND_UNREACHED`), and for a bind, ring mapping, poll or receive on
//!   an `AF_XDP` socket, which transmits with no send; and for a write,
//!   ioctl or mapping by a run task of a file of a driver that puts
//!   packets on a network with no send (`SEND_DEVICE`, bn-1bh9: a tun or
//!   tap descriptor, `/dev/vhost-net`, an RDMA device). It makes the run incomplete
//!   (`unhooked-send-<protocol>`, [`unhooked_protocol`]) whatever the send
//!   returned, and is not otherwise judged: no record holds where its
//!   bytes went.
//! - a run task's use of `io_uring` (`K_IO_URING`, bn-3r89;
//!   docs/sandbox-plan.md 14.32): the sensor writes one when a run task
//!   makes an instance, submits requests (on any ring, one made before
//!   admission or inherited included), maps a ring's file, registers
//!   files or buffers with a ring, messages a ring with no ring of its own
//!   or removes a ring's mapping; and when the service's walk of a root
//!   just admitted finds a ring it holds. No `io_uring` read or write
//!   reaches a hook of the sensor, so it makes the run incomplete
//!   (`unhooked-io-uring-made`, `-submitted`, `-mapped`, `-registered`,
//!   `-held`, `-messaged`, `-unmapped`) and is
//!   not otherwise judged: no record holds what the requests did.
//! - a run task's move to another cgroup (`K_CGROUP_ATTACH`, bn-g5qr),
//!   which the sensor writes only after the kernel moved it, becomes
//!   [`Effect::CgroupMove`] to the destination cgroup (`ino`), judged by
//!   `cgroup.stay`: a move out of the cgroups the run may be in is a
//!   departure, whoever made it, and a move back into one a return. The
//!   task moved is the record's (its pidfs inode, by origin); for a move of
//!   a process it is the thread group's leader, and the move is the whole
//!   group's. The record also names the source cgroup (`dev`) and the
//!   mover (`a2` its pidfs inode, `a3` its run slot and thread group), and
//!   the verdict lists every move ([`Move`]). A move within a cgroup v1
//!   hierarchy (`CG_OTHER_HIERARCHY` in `a1`) leaves the task's cgroup on
//!   the default hierarchy, which is the run's, as it was; a move that
//!   left no task of it in the destination (`CG_NONE_MOVED`: the kernel
//!   skips an exiting task and still reports the move, review th-2qa4ev)
//!   moved nothing. Both are kept and not judged.
//!
//! Records that are not effects (fsync, the UDP entries, a new task, a
//! connection's record) are kept and not judged. A write is claimed as
//! written, not as durable; an fsync or fdatasync exit record names a file
//! (`dev`, `ino`) only when the descriptor's file at entry, the file the
//! call wrote back and the descriptor's file at exit agree (bn-28xt), and
//! only such a record, with result 0, is evidence that the file was synced
//! (14.12). A record of a kind given no meaning here would leave the run
//! incomplete (`untranslated-kind-N`); every kind the sensor writes has
//! one.
//!
//! A record the sensor marks stacked was made under overridden credentials:
//! overlayfs makes its own calls on its upper and lower layers that way,
//! inside the task's call on the merged file, and copies a file up before
//! the first write to it. A stacked record is judged as any other. Its
//! violation is not a second effect, and is listed once as the task's own,
//! only when it is paired with the task's next own (unstacked) effect: the
//! same rule, violated by that effect too, on the same object or on the
//! upper inode the sensor names for that effect's overlay inode (a
//! `K_OVL_UPPER` record just before it, 14.12, "Overlay"). Every other
//! stacked violation is listed: a copy-up's write to an upper directory,
//! or one followed by an unrelated effect under the same rule.
//!
//! The rendered report ([`Verdict::render`]) escapes every byte a record or
//! the status log brought in (a task's `comm`, a status word): only
//! printable ASCII other than `\` and `"` is written as is, and everything
//! else as `\xNN`, so no record can add a line, a field or a terminal
//! control sequence to the report.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use super::journal::{self, Defect, Kind, RunId};
use super::judge::{
    CopyDest, CopyOp, Decision, Effect, FileRef, Judge, Ledger, MetaOp, ObjectId, Outcome, Record,
    StreamPeer, UnixPeer, Unknown, WriteOp,
};

// ---- the collector's payloads ----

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

/// A run's counters in the sensor (`struct rcnt`, without its padding).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// The last sequence number given to a record of the run.
    pub seq: u64,
    /// Live tasks.
    pub live: u64,
    /// Records the ring had no room for.
    pub loss_reserve: u64,
    /// Tasks refused for want of a lineage entry.
    pub loss_insert: u64,
    /// Tasks freed without their second stage.
    pub stage2_missed: u64,
    /// Tasks refused for want of task storage.
    pub refuse_storage: u64,
}

impl Counters {
    /// Their length in a payload.
    pub const LEN: usize = 48;

    fn read(p: &[u8], at: usize) -> Self {
        Self {
            seq: le_u64(p, at),
            live: le_u64(p, at + 8),
            loss_reserve: le_u64(p, at + 16),
            loss_insert: le_u64(p, at + 24),
            stage2_missed: le_u64(p, at + 32),
            refuse_storage: le_u64(p, at + 40),
        }
    }
}

/// The payload of `OPEN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenRecord {
    /// The sensor load's epoch; every event of the run carries it.
    pub epoch: u64,
    /// The sensor's run slot; every event of the run carries it.
    pub slot: u64,
    /// What the slot is: 1 a run, 2 a trusted helper.
    pub role: u32,
    /// The service admitted the run with no policy (`ADMIT`; flag 1 in
    /// bytes 20 to 24): it never reads clean (bn-3r89).
    pub admit: bool,
    /// Every tracing program's recursion misses, summed, at enrollment.
    pub misses: u64,
    /// The run's counters at enrollment; its events are numbered from
    /// `counters.seq + 1`.
    pub counters: Counters,
}

impl OpenRecord {
    /// The payload's length.
    pub const LEN: usize = 32 + Counters::LEN;

    /// Decodes a payload of exactly [`OpenRecord::LEN`] bytes.
    #[must_use]
    pub fn decode(p: &[u8]) -> Option<Self> {
        let role = le_u32(p.get(..Self::LEN)?, 16);
        if p.len() != Self::LEN || le_u32(p, 20) & !1 != 0 || !matches!(role, 1 | 2) {
            return None;
        }
        Some(Self {
            epoch: le_u64(p, 0),
            slot: le_u64(p, 8),
            role,
            admit: le_u32(p, 20) & 1 != 0,
            misses: le_u64(p, 24),
            counters: Counters::read(p, 32),
        })
    }
}

/// The payload of `COUNTERS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// The epoch of the sensor load the counters were read from.
    pub epoch: u64,
    /// Every tracing program's recursion misses, summed (global).
    pub misses: u64,
    /// Records that did not decode since the collector started (global).
    pub decoder_errors: u64,
    /// The run's records the collector's queue dropped.
    pub queue_drops: u64,
    /// The run's counters.
    pub counters: Counters,
}

impl Snapshot {
    /// The payload's length.
    pub const LEN: usize = 32 + Counters::LEN;

    /// Decodes a payload of exactly [`Snapshot::LEN`] bytes.
    #[must_use]
    pub fn decode(p: &[u8]) -> Option<Self> {
        (p.len() == Self::LEN).then(|| Self {
            epoch: le_u64(p, 0),
            misses: le_u64(p, 8),
            decoder_errors: le_u64(p, 16),
            queue_drops: le_u64(p, 24),
            counters: Counters::read(p, 32),
        })
    }

    /// The run's loss by name: each loss counter's rise over its value at
    /// enrollment `open` (the sensor's counters are the slot's totals,
    /// kept across runs), and the queue drops, which the collector counts
    /// per run from 0. Each must be 0. A counter below enrollment is a
    /// regress, judged apart.
    const fn losses(&self, open: &Counters) -> [(&'static str, u64); 5] {
        [
            (
                "loss_reserve",
                self.counters.loss_reserve.saturating_sub(open.loss_reserve),
            ),
            (
                "loss_insert",
                self.counters.loss_insert.saturating_sub(open.loss_insert),
            ),
            (
                "stage2_missed",
                self.counters
                    .stage2_missed
                    .saturating_sub(open.stage2_missed),
            ),
            (
                "refuse_storage",
                self.counters
                    .refuse_storage
                    .saturating_sub(open.refuse_storage),
            ),
            ("queue_drops", self.queue_drops),
        ]
    }

    /// The counters that never go down, by name.
    const fn monotonic(&self) -> [(&'static str, u64); 8] {
        [
            ("seq", self.counters.seq),
            ("loss_reserve", self.counters.loss_reserve),
            ("loss_insert", self.counters.loss_insert),
            ("stage2_missed", self.counters.stage2_missed),
            ("refuse_storage", self.counters.refuse_storage),
            ("misses", self.misses),
            ("decoder_errors", self.decoder_errors),
            ("queue_drops", self.queue_drops),
        ]
    }
}

/// The detail of `CLOSE` the collector writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloseDetail {
    /// What the closure is based on; only `live-zero` is closure.
    pub basis: Vec<u8>,
    /// The epoch of the fence.
    pub epoch: u64,
    /// The run's sequence counter at the fence.
    pub seq: u64,
    /// Events the collector journaled for the run.
    pub admitted: u64,
    /// Records of the run it rejected.
    pub rejected: u64,
    /// Gaps it recorded for the run.
    pub gaps: u64,
    /// Its drain reached the ring's producer position as read at the
    /// closure (`drained=1`); `false` when the close drain ran out first.
    pub drained: bool,
}

impl CloseDetail {
    /// The basis of a closure: the sensor's live count for the run reached
    /// 0 in its own epoch, the ring was drained after that, and the
    /// sequence counter was read as the fence (§14.14).
    pub const LIVE_ZERO: &'static [u8] = b"live-zero";

    /// Decodes the detail: exactly the words `basis=`, `epoch=` (16 hex
    /// digits), `seq=`, `admitted=`, `rejected=` and `gaps=` (decimal) and
    /// `drained=` (`0` or `1`), in that order, one space apart, as
    /// [`super::collect::close_detail`] writes them.
    #[must_use]
    pub fn decode(d: &[u8]) -> Option<Self> {
        let mut words = d.split(|&b| b == b' ');
        let mut field = |key: &[u8]| words.next()?.strip_prefix(key);
        let basis = field(b"basis=")?.to_vec();
        let epoch = field(b"epoch=")?;
        let dec = |w: &[u8]| -> Option<u64> {
            if w.is_empty() || !w.iter().all(u8::is_ascii_digit) {
                return None;
            }
            std::str::from_utf8(w).ok()?.parse().ok()
        };
        if epoch.len() != 16 || !epoch.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let epoch = u64::from_str_radix(std::str::from_utf8(epoch).ok()?, 16).ok()?;
        let seq = dec(field(b"seq=")?)?;
        let admitted = dec(field(b"admitted=")?)?;
        let rejected = dec(field(b"rejected=")?)?;
        let gaps = dec(field(b"gaps=")?)?;
        let drained = match field(b"drained=")? {
            b"1" => true,
            b"0" => false,
            _ => return None,
        };
        if words.next().is_some() {
            return None;
        }
        Some(Self {
            basis,
            epoch,
            seq,
            admitted,
            rejected,
            gaps,
            drained,
        })
    }
}

/// The length of a sensor record (`struct ev`).
pub const RECORD_LEN: usize = 152;

/// The magic of a sensor record (`EV_MAGIC`, "ESPP").
pub const EV_MAGIC: u32 = 0x5050_5345;

/// The record kinds the sensor writes (`K_*` in the sensor).
pub const SENSOR_KINDS: &[u16] = &[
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
    92, // a socket's release (bn-1wy5)
    93, // a send through no hooked function (bn-sfo4)
    94, // a memfd a run task created (bn-1774)
    95, // a registered helper's write, with its bytes (bn-285i)
    96, // a run task's use of io_uring (bn-3r89)
    97, // memory a policy run shares from before its enrollment (bn-3r89)
];

/// The bytes a helper's record (`K_HELPER_WRITE`, bn-285i) carries after
/// its `struct ev`: the first ones its write wrote (`HELPER_CAP`).
pub const HELPER_CAP: usize = 4096;

/// A helper's write the record holds whole (bn-285i; 14.29): nothing
/// written, or every byte written in the capture (`a2` = `ret`, at most
/// [`HELPER_CAP`], read without a fault), one line ending in its newline.
/// Returns the line then (empty for nothing written).
fn helper_line<'a>(e: &SensorRecord, payload: &'a [u8]) -> Option<&'a [u8]> {
    if e.ret <= 0 {
        return Some(&[]);
    }
    let n = usize::try_from(e.ret).ok()?;
    if e.flags & SensorRecord::CAP_FAULT != 0
        || n > HELPER_CAP
        || u64::try_from(n).ok()? != e.a2
        || payload.len() != RECORD_LEN + HELPER_CAP
    {
        return None;
    }
    let line = &payload[RECORD_LEN..RECORD_LEN + n];
    (line.last() == Some(&b'\n') && !line[..n - 1].contains(&b'\n')).then_some(line)
}

/// Sensor record kinds the evaluator gives meaning to (`K_*`).
mod k {
    pub const VFS_WRITE: u16 = 1;
    pub const VFS_WRITEV: u16 = 2;
    pub const DO_SPLICE: u16 = 3;
    pub const SPLICE_DIRECT: u16 = 4;
    pub const COPY_FILE_RANGE: u16 = 5;
    pub const DO_TRUNCATE: u16 = 6;
    pub const VFS_FALLOCATE: u16 = 7;
    pub const FSYNC_ENTRY: u16 = 8;
    pub const FSYNC: u16 = 9;
    pub const FDATASYNC_ENTRY: u16 = 10;
    pub const FDATASYNC: u16 = 11;
    /// An asynchronous `O_DIRECT` request's completion, bound to its
    /// request (bn-28xt).
    pub const DIO_COMPLETE: u16 = 12;
    /// An asynchronous `O_DIRECT` request the sensor could not track.
    pub const DIO_UNTRACKED: u16 = 13;
    /// An asynchronous `O_DIRECT` read's completion, bound to its request.
    pub const DIO_READ_COMPLETE: u16 = 14;
    pub const VFS_UNLINK: u16 = 20;
    pub const VFS_RENAME: u16 = 21;
    pub const VFS_LINK: u16 = 22;
    pub const VFS_SYMLINK: u16 = 23;
    pub const VFS_MKNOD: u16 = 24;
    pub const VFS_MKDIR: u16 = 25;
    pub const VFS_SETXATTR: u16 = 26;
    pub const VFS_REMOVEXATTR: u16 = 27;
    pub const NOTIFY_CHANGE: u16 = 28;
    pub const VFS_READ: u16 = 40;
    pub const VFS_READV: u16 = 41;
    pub const BPRM_EXECVE: u16 = 50;
    pub const SCHED_EXEC: u16 = 51;
    /// An overlay inode's upper inode (`a1`, `a2`), before the record that
    /// names the overlay inode.
    pub const OVL_UPPER: u16 = 29;
    pub const UDP_ENTRY: u16 = 60;
    /// A UDP send from an IPv4 socket, with the destination in its
    /// datagram's headers (bn-2f2p).
    pub const UDP: u16 = 61;
    /// The entry of a send from an IPv6 UDP socket.
    pub const UDP6_ENTRY: u16 = 90;
    /// A UDP send from an IPv6 socket, laid out as [`UDP`].
    pub const UDP6: u16 = 91;
    pub const UNIX_MAY_SEND: u16 = 62;
    pub const UNIX_DGRAM: u16 = 63;
    pub const TCP: u16 = 64;
    pub const UNIX_STREAM: u16 = 65;
    /// A TCP connection and its peer (bn-14b9).
    pub const INET_CONNECT: u16 = 66;
    /// A Unix connection's or datagram's peer.
    pub const UNIX_PEER: u16 = 67;
    /// A Unix socket a run task created.
    pub const UNIX_NEW: u16 = 68;
    /// A memfd a run task created (bn-1774): its identity in `dev` and
    /// `ino`, `a1` its instance.
    pub const MEMFD_NEW: u16 = 94;
    pub const HELPER_WRITE: u16 = 95;
    /// One named-FIFO end of a read, write, splice or copy.
    pub const FIFO: u16 = 69;
    /// A socket's release (bn-1wy5): `a1` the connection serial it held,
    /// `a2` the instance of a Unix socket a run task created, with its
    /// identity in `dev` and `ino`; no sequence number.
    pub const SK_RELEASE: u16 = 92;
    /// A send through no function the sensor hooks (bn-sfo4): `a1` the
    /// socket's family, type and protocol, `a2` and `a3` a TCP socket's
    /// upper-layer protocol name.
    pub const SEND_UNHOOKED: u16 = 93;
    /// A run task's use of `io_uring` (bn-3r89): `a1` how
    /// ([`IO_URING_MADE`](super::IO_URING_MADE), `IO_URING_SUBMIT`,
    /// `IO_URING_MAPPED`, `IO_URING_REGISTER`, `IO_URING_HELD`,
    /// `IO_URING_MESSAGED`, `IO_URING_UNMAPPED`), the ring's inode as the
    /// object when it has one.
    pub const IO_URING: u16 = 96;
    /// A shared writable mapping a policy run's root held from before its
    /// enrollment and its policy refuses (bn-3r89): `a1` how
    /// ([`SHARED_HELD`](super::SHARED_HELD), `SHARED_UNMAPPED`), the
    /// mapping's file as the object.
    pub const SHARED_MEMORY: u16 = 97;
    /// A run task's move to another cgroup (bn-g5qr): `dev` the source
    /// cgroup's ID (0 unknown), `ino` the destination's, `a1` the
    /// [`CG_THREADGROUP`](super::CG_THREADGROUP),
    /// [`CG_OTHER_HIERARCHY`](super::CG_OTHER_HIERARCHY) and
    /// [`CG_NONE_MOVED`](super::CG_NONE_MOVED) flags, `a2` the mover's
    /// pidfs inode, `a3` its run slot << 32 | its thread group.
    pub const CGROUP_ATTACH: u16 = 70;
    pub const TASK_NEW: u16 = 80;
    pub const TASK_REFUSED: u16 = 81;
    pub const TASK_UNSTAGED: u16 = 82;
}

/// A `K_IO_URING` record's `a1`: a run task made an `io_uring` instance.
pub const IO_URING_MADE: u64 = 1;
/// A `K_IO_URING` record's `a1`: a run task submitted `io_uring` requests
/// (`a2` how many it asked for, `a3` the ring's setup flags).
pub const IO_URING_SUBMIT: u64 = 2;
/// A `K_IO_URING` record's `a1`: a run task mapped an `io_uring` ring's
/// file (`a2` the protection, `a3` the mmap flags).
pub const IO_URING_MAPPED: u64 = 3;
/// A `K_IO_URING` record's `a1`: a run task registered something with a
/// ring (`a2` the `io_uring_register` opcode, `a3` its result).
pub const IO_URING_REGISTER: u64 = 4;
/// A `K_IO_URING` record's `a1`: the run's root held a ring when it was
/// admitted, or the service's walk could not look.
///
/// `a2` holds the
/// [`IO_URING_HELD_MAPPED`], `IO_URING_HELD_FD`, `IO_URING_HELD_UNCHECKED`
/// and `IO_URING_HELD_TASK` bits).
pub const IO_URING_HELD: u64 = 5;
/// A `K_IO_URING` record's `a1`: a run task posted a completion into a
/// ring with `IORING_REGISTER_SEND_MSG_RING` and no ring of its own (`a2`
/// the target descriptor).
pub const IO_URING_MESSAGED: u64 = 6;
/// A `K_IO_URING` record's `a1`: a run task removed a mapping of a ring's
/// file (`munmap`, `mremap`, its last user's exit or exec).
pub const IO_URING_UNMAPPED: u64 = 7;
/// A `K_SHARED_MEMORY` record's `a1`: the service's walk of the root at
/// its admission found the mapping.
pub const SHARED_HELD: u64 = 1;
/// A `K_SHARED_MEMORY` record's `a1`: a run task removed the mapping.
pub const SHARED_UNMAPPED: u64 = 2;

/// How a `K_SHARED_MEMORY` record (bn-3r89) says the run held the memory,
/// for its reason: `held`, `unmapped`, or `use-N`.
#[must_use]
pub fn shared_memory_use(r: &SensorRecord) -> String {
    match r.a1 {
        SHARED_HELD => "held".to_owned(),
        SHARED_UNMAPPED => "unmapped".to_owned(),
        n => format!("use-{n}"),
    }
}

/// A held record's `a2` bit: a mapping of a ring's file.
pub const IO_URING_HELD_MAPPED: u64 = 1;
/// A held record's `a2` bit: a ring in the descriptor table.
pub const IO_URING_HELD_FD: u64 = 2;
/// A held record's `a2` bit: the walk could not look.
pub const IO_URING_HELD_UNCHECKED: u64 = 4;
/// A held record's `a2` bit: the root has an `io_uring` task context.
///
/// It made, submitted on or registered a ring before its admission, so a request still
/// pending, or a ring held only as a registered descriptor, can act after
/// it (the independent review's finding 1).
pub const IO_URING_HELD_TASK: u64 = 8;

/// How a `K_IO_URING` record (bn-3r89) says the run used `io_uring`, for
/// its reason: `made`, `submitted`, `mapped`, `registered`, `held`,
/// `messaged`, `unmapped`, or `use-N` for a value the
/// sensor does not write.
#[must_use]
pub fn io_uring_use(r: &SensorRecord) -> String {
    match r.a1 {
        IO_URING_MADE => "made".to_owned(),
        IO_URING_SUBMIT => "submitted".to_owned(),
        IO_URING_MAPPED => "mapped".to_owned(),
        IO_URING_REGISTER => "registered".to_owned(),
        IO_URING_HELD => "held".to_owned(),
        IO_URING_MESSAGED => "messaged".to_owned(),
        IO_URING_UNMAPPED => "unmapped".to_owned(),
        n => format!("use-{n}"),
    }
}

/// A cgroup move record's flag (`a1`): the whole thread group moved.
pub const CG_THREADGROUP: u64 = 1;
/// A cgroup move record's flag (`a1`): the move was within a cgroup v1
/// hierarchy, not the default one.
pub const CG_OTHER_HIERARCHY: u64 = 2;
/// A cgroup move record's flag (`a1`): no task of the move is in the
/// destination after it (an exiting task, which the kernel skips).
pub const CG_NONE_MOVED: u64 = 4;

/// One sensor record, the payload of `EVENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SensorRecord {
    /// The record kind.
    pub kind: u16,
    /// The epoch of the load that wrote it.
    pub epoch: u64,
    /// The run slot.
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
    /// Its PID.
    pub pid: u32,
    /// Its thread group.
    pub tgid: u32,
    /// Its origin flags, and the record's own ([`SensorRecord::STACKED`]).
    pub flags: u32,
    /// The object's `i_mode`; 0 without an object.
    pub mode: u32,
    /// Its command name, as the kernel had it: any bytes.
    pub comm: [u8; 16],
}

impl SensorRecord {
    /// The record flag `R_STACKED`: the call was made under overridden
    /// credentials, as overlayfs makes its own calls on its layers inside
    /// the task's call on the merged file.
    pub const STACKED: u32 = 0x1_0000;
    /// The `flags` bit of a splice or copy whose source is a pipe, FIFO or
    /// socket.
    pub const SRC_STREAM: u32 = 0x2_0000;
    /// The `flags` bit of a record whose object is a named FIFO (one on a
    /// filesystem, not pipefs).
    pub const NAMED_FIFO: u32 = 0x4_0000;
    /// The `flags` bit of a splice or copy whose source is a named FIFO.
    pub const SRC_NAMED_FIFO: u32 = 0x8_0000;
    /// The `flags` bit of a completion that ran in a task outside the
    /// submitter's thread group (`R_OFF_TASK`).
    pub const OFF_TASK: u32 = 0x10_0000;
    /// The `flags` bit of a UDP send on a corked socket (`R_UDP_CORKED`:
    /// data pending, `UDP_CORK`, or `MSG_MORE` in the call's flags).
    pub const UDP_CORKED: u32 = 0x20_0000;
    /// The `flags` bit of a UDP send with a GSO segment size
    /// (`R_UDP_GSO`).
    pub const UDP_GSO: u32 = 0x40_0000;
    /// The `flags` bit of a UDP send with a header that did not establish
    /// one destination (`R_UDP_HDR_UNUSABLE`: IPv4 options, an IPv6
    /// extension header, or a second UDP header in the call).
    pub const UDP_HDR_UNUSABLE: u32 = 0x80_0000;
    /// The `flags` bit of a UDP send whose exit found no state of its call
    /// (`R_UDP_UNTRACKED`): whether a header was built is unknown.
    pub const UDP_UNTRACKED: u32 = 0x100_0000;
    /// The `flags` bit of a `K_SEND_UNHOOKED` record for a send the sensor
    /// let through as hooked that reached no hooked function
    /// (`R_SEND_UNREACHED`, bn-sfo4).
    pub const SEND_UNREACHED: u32 = 0x200_0000;
    /// The `flags` bit of a `K_SEND_UNHOOKED` record for a run task's
    /// write, ioctl or mapping of a packet device's file (`R_SEND_DEVICE`,
    /// bn-1bh9): `a2` and `a3` name the driver, `a1` the call.
    pub const SEND_DEVICE: u32 = 0x400_0000;
    /// The `flags` bit of a `K_HELPER_WRITE` record whose bytes the sensor
    /// could not read (`R_CAP_FAULT`, bn-285i).
    pub const CAP_FAULT: u32 = 0x800_0000;

    /// Whether the call was a stacked filesystem's own.
    #[must_use]
    pub const fn stacked(&self) -> bool {
        self.flags & Self::STACKED != 0
    }

    /// Decodes a record of exactly [`RECORD_LEN`] bytes with the sensor's
    /// magic and size and a kind it writes.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        // A helper's record carries the bytes of its write after the
        // struct ev, and is only ever that long (bn-285i).
        let helper = b.len() >= 6 && u16::from_le_bytes([b[4], b[5]]) == k::HELPER_WRITE;
        if b.len()
            != if helper {
                RECORD_LEN + HELPER_CAP
            } else {
                RECORD_LEN
            }
            || le_u32(b, 0) != EV_MAGIC
        {
            return None;
        }
        let b = &b[..RECORD_LEN];
        let kind = u16::from_le_bytes([b[4], b[5]]);
        let size = u16::from_le_bytes([b[6], b[7]]);
        if usize::from(size) != RECORD_LEN || !SENSOR_KINDS.contains(&kind) {
            return None;
        }
        let mut comm = [0_u8; 16];
        comm.copy_from_slice(&b[136..152]);
        Some(Self {
            kind,
            epoch: le_u64(b, 8),
            run: le_u64(b, 16),
            seq: le_u64(b, 24),
            ts: le_u64(b, 32),
            birth: le_u64(b, 40),
            pbirth: le_u64(b, 48),
            pidfs: le_u64(b, 56),
            dev: le_u64(b, 64),
            ino: le_u64(b, 72),
            ret: le_u64(b, 80).cast_signed(),
            a1: le_u64(b, 88),
            a2: le_u64(b, 96),
            a3: le_u64(b, 104),
            cgid: le_u64(b, 112),
            pid: le_u32(b, 120),
            tgid: le_u32(b, 124),
            flags: le_u32(b, 128),
            mode: le_u32(b, 132),
            comm,
        })
    }
}

/// What an event record means to the evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Meaning {
    /// A completed effect, for the judge.
    Effect(Effect),
    /// The sensor could not do its part for a task: the run is incomplete.
    Incident,
    /// Kept as evidence and not judged.
    Note,
    /// An effect this evaluator cannot yet turn into a judged one.
    Untranslated,
}

/// The file type bits of `i_mode`, and a socket's.
const S_IFMT: u32 = 0o170_000;
const S_IFSOCK: u32 = 0o140_000;
const S_IFIFO: u32 = 0o010_000;

const S_IFCHR: u32 = 0o020_000;
const S_IFBLK: u32 = 0o060_000;

/// Whether `mode` is a pipe, FIFO or socket: an end of a channel, whose
/// bytes change no file and are no file's content.
const fn is_stream(mode: u32) -> bool {
    matches!(mode & S_IFMT, S_IFSOCK | S_IFIFO)
}

/// The file a content write names (bn-28xt): its object, the mount it was
/// reached through (`a3`), and for a write through a descriptor to a
/// device node, the device number in the high 32 bits of `a2`.
fn written(r: &SensorRecord) -> Option<FileRef> {
    let through_descriptor = matches!(r.kind, k::VFS_WRITE | k::VFS_WRITEV | k::DIO_COMPLETE);
    let device = matches!(r.mode & S_IFMT, S_IFCHR | S_IFBLK);
    Some(FileRef {
        object: ObjectId {
            sb: r.dev,
            ino: r.ino,
        },
        mount: (r.a3 != 0).then_some(r.a3),
        rdev: (through_descriptor && device).then_some(r.a2 >> 32),
        instance: None,
    })
}

/// The kinds of records that are no effect of their own ([`effect_of`]):
/// `OVL_UPPER` pairs a layer's records with the task's call
/// (`check_event`); the others name a call's entry, a connection or peer,
/// a release, a task, or a use that makes the run incomplete.
const NOTES: &[u16] = &[
    k::OVL_UPPER,
    k::FSYNC_ENTRY,
    k::FSYNC,
    k::FDATASYNC_ENTRY,
    k::FDATASYNC,
    k::UDP_ENTRY,
    k::UDP6_ENTRY,
    k::UNIX_MAY_SEND,
    k::INET_CONNECT,
    k::UNIX_PEER,
    k::SK_RELEASE,
    k::SEND_UNHOOKED,
    k::IO_URING,
    k::SHARED_MEMORY,
    k::TASK_NEW,
];

/// What `r` means: see the module documentation, "Judging".
#[must_use]
pub fn effect_of(r: &SensorRecord) -> Meaning {
    let file = |sb, ino, mount| {
        Some(FileRef {
            object: ObjectId { sb, ino },
            mount: (mount != 0).then_some(mount),
            rdev: None,
            instance: None,
        })
    };
    let object = file(r.dev, r.ino, 0);
    let write = |op| {
        Meaning::Effect(Effect::Write {
            object: written(r),
            op,
            result: r.ret,
        })
    };
    let meta = |op| {
        Meaning::Effect(Effect::Metadata {
            object,
            op,
            result: r.ret,
        })
    };
    // A splice or copy reads its source (a2, a3) and puts the bytes in its
    // destination (the object): a file, judged as a write, or a pipe, FIFO
    // or socket, which no file holds (a socket's own send record judges
    // the send, a named FIFO's K_FIFO record its bytes). A source that is a
    // pipe, FIFO or socket is no file read: the copy is then the
    // destination file's write, or nothing.
    let stream_dest = is_stream(r.mode);
    let copy = |op| match (r.flags & SensorRecord::SRC_STREAM != 0, stream_dest) {
        (true, true) => Meaning::Note,
        (true, false) => Meaning::Effect(Effect::Write {
            object,
            op: WriteOp::Write,
            result: r.ret,
        }),
        (false, _) => Meaning::Effect(Effect::Copy {
            op,
            source: file(r.a2, r.a3, r.a1),
            dest: if stream_dest {
                CopyDest::Elsewhere
            } else {
                CopyDest::File(object)
            },
            result: r.ret,
        }),
    };
    match r.kind {
        // A write to a pipe or socket, or a read from one, changes or reads
        // no file: a socket's own send record judges a send, and a named
        // FIFO's K_FIFO record its bytes.
        k::VFS_WRITE | k::VFS_WRITEV | k::VFS_READ | k::VFS_READV if is_stream(r.mode) => {
            Meaning::Note
        }
        k::VFS_WRITE | k::VFS_WRITEV | k::DIO_COMPLETE => write(WriteOp::Write),
        k::DO_TRUNCATE => write(WriteOp::Truncate),
        k::VFS_FALLOCATE => write(WriteOp::Fallocate),
        k::DO_SPLICE => copy(CopyOp::Splice),
        k::SPLICE_DIRECT => copy(CopyOp::Sendfile),
        k::COPY_FILE_RANGE => copy(CopyOp::CopyFileRange),
        k::VFS_UNLINK => meta(MetaOp::Unlink),
        k::VFS_RENAME => meta(MetaOp::Rename),
        k::VFS_LINK => meta(MetaOp::Link),
        k::VFS_SYMLINK => meta(MetaOp::Symlink),
        k::VFS_MKNOD => meta(MetaOp::Mknod),
        k::VFS_MKDIR => meta(MetaOp::Mkdir),
        k::VFS_SETXATTR | k::VFS_REMOVEXATTR => meta(MetaOp::Xattr),
        k::NOTIFY_CHANGE => meta(MetaOp::Attributes),
        k::VFS_READ | k::VFS_READV | k::DIO_READ_COMPLETE => Meaning::Effect(Effect::Read {
            source: file(r.dev, r.ino, r.a3),
            result: r.ret,
        }),
        // Each file the exec ran is named by a sched_process_exec record,
        // raised only when the exec succeeded; bprm_execve's result tells a
        // failed exec, which ran nothing.
        k::SCHED_EXEC => Meaning::Effect(Effect::Exec {
            image: file(r.dev, r.ino, r.a3),
            result: 0,
        }),
        k::BPRM_EXECVE if r.ret == 0 => Meaning::Note,
        k::BPRM_EXECVE => Meaning::Effect(Effect::Exec {
            image: None,
            result: r.ret,
        }),
        k::FIFO | k::UNIX_NEW => channel_meaning(r),
        k::MEMFD_NEW => memfd_created(r),
        k::UDP | k::UDP6 => Meaning::Effect(Effect::Udp {
            dest: udp_dest(r),
            netns: Some(r.dev),
            result: r.ret,
        }),
        k::CGROUP_ATTACH if r.a1 & (CG_OTHER_HIERARCHY | CG_NONE_MOVED) != 0 => Meaning::Note,
        k::CGROUP_ATTACH => Meaning::Effect(Effect::CgroupMove {
            to: (r.ino != 0).then_some(r.ino),
        }),
        kind if NOTES.contains(&kind) => Meaning::Note,
        k::TASK_REFUSED | k::TASK_UNSTAGED | k::DIO_UNTRACKED => Meaning::Incident,
        _ => Meaning::Untranslated,
    }
}

/// The destination a `K_UDP` or `K_UDP6` record names from its datagram's
/// headers (bn-2f2p): `ino` the family << 16 | the port, `a1` and `a2` the
/// address as an IPv6 address (an IPv4 address as `::ffff:a.b.c.d`).
/// `None` when the sensor established none (family 0), or for a family or
/// an IPv4 address it does not write.
fn udp_dest(r: &SensorRecord) -> Option<SocketAddr> {
    let port = (r.ino & 0xffff) as u16;
    let v6 = std::net::Ipv6Addr::from(u128::from(r.a1) << 64 | u128::from(r.a2));
    match r.ino >> 16 {
        2 => v6.to_ipv4_mapped().map(|v4| SocketAddr::from((v4, port))),
        10 => Some(SocketAddr::from((v6, port))),
        _ => None,
    }
}

/// The UDP sends that make their run incomplete whatever they returned
/// (14.17, bn-2f2p): a corked send, whose datagram may leave in a later
/// call or with others; a send with a GSO segment size, one call that
/// emits several datagrams; a send whose header reached IP output and did
/// not establish one destination (IPv4 options, an IPv6 extension header,
/// a second header), which may have left even when the call then failed;
/// and a send whose exit found no state of its call, so that whether a
/// header was built is unknown.
const fn udp_unqualified(r: &SensorRecord) -> Option<&'static str> {
    if !matches!(r.kind, k::UDP | k::UDP6) {
        return None;
    }
    if r.flags & SensorRecord::UDP_GSO != 0 {
        Some("gso")
    } else if r.flags & SensorRecord::UDP_CORKED != 0 {
        Some("corked")
    } else if r.flags & SensorRecord::UDP_HDR_UNUSABLE != 0 {
        Some("header")
    } else if r.flags & SensorRecord::UDP_UNTRACKED != 0 {
        Some("untracked")
    } else {
        None
    }
}

/// The protocol a `K_SEND_UNHOOKED` record names (bn-sfo4), for its
/// reason.
///
/// It comes from the socket's family, type and protocol (`a1`) and a TCP
/// socket's upper-layer protocol (`a2`, `a3`): `mptcp`, `tcp-ulp-tls`,
/// `tcp-ulp-espintcp`, `ping`, `raw-253`, `packet`, `sctp`, `netlink-2`, …;
/// `tcp-replaced` or `udp-replaced` for a TCP or UDP socket whose send
/// functions are not the kernel's own (a sockmap's); `-unreached` after
/// the name for a send the sensor let through as hooked that reached no
/// hooked function. The upper-layer protocol's name is escaped. A packet
/// device's record (`SEND_DEVICE`) names its driver, escaped: `device-tun`,
/// `device-vhost_net`, `device-ib_uverbs`, ….
#[must_use]
pub fn unhooked_protocol(r: &SensorRecord) -> String {
    let family = r.a1 & 0xffff;
    let ty = (r.a1 >> 16) & 0xffff;
    let protocol = (r.a1 >> 32) & 0xffff;
    let mut ulp = [0_u8; 16];
    ulp[..8].copy_from_slice(&r.a2.to_le_bytes());
    ulp[8..].copy_from_slice(&r.a3.to_le_bytes());
    let ulp = &ulp[..ulp.iter().position(|&b| b == 0).unwrap_or(ulp.len())];
    if r.flags & SensorRecord::SEND_DEVICE != 0 {
        return format!("device-{}", escape(ulp));
    }
    let unreached = r.flags & SensorRecord::SEND_UNREACHED != 0;
    let name = match (family, ty, protocol) {
        (2 | 10, 1, 6) if !ulp.is_empty() => format!("tcp-ulp-{}", escape(ulp)),
        (2 | 10, 1, 6) if unreached => "tcp".to_owned(),
        (2 | 10, 1, 6) => "tcp-replaced".to_owned(),
        (2 | 10, 1, 262) => "mptcp".to_owned(),
        (2 | 10, 2, 17) if unreached => "udp".to_owned(),
        (2 | 10, 2, 17) => "udp-replaced".to_owned(),
        (2 | 10, _, 132) => "sctp".to_owned(),
        (2, 2, 1) => "ping".to_owned(),
        (10, 2, 58) => "ping6".to_owned(),
        (2 | 10, 3, p) => format!("raw-{p}"),
        (1, ..) => "unix-replaced".to_owned(),
        (16, _, p) => format!("netlink-{p}"),
        (17, ..) => "packet".to_owned(),
        (38, ..) => "alg".to_owned(),
        (40, ..) => "vsock".to_owned(),
        (44, ..) => "xdp".to_owned(),
        (f, t, p) => format!("family-{f}-type-{t}-protocol-{p}"),
    };
    if unreached {
        format!("{name}-unreached")
    } else {
        name
    }
}

/// A `K_FIFO` record's `a2`: bytes went into the named FIFO.
const FIFO_IN: u64 = 1;
/// A `K_FIFO` record's `a2`: bytes came out of it.
const FIFO_OUT: u64 = 2;

/// The peer of one connection, as its record names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    /// A TCP connection (`K_INET_CONNECT`).
    Inet {
        /// The address and port connected to; `None` when the socket had no
        /// peer after the call (a refused connect, a disconnect).
        addr: Option<SocketAddr>,
        /// The socket's network namespace (its inode number).
        netns: u64,
    },
    /// A Unix connection's or datagram's peer (`K_UNIX_PEER`).
    Unix(UnixPeer),
}

impl Peer {
    /// The peer a `K_INET_CONNECT` or `K_UNIX_PEER` record names, with its
    /// serial; `None` for any other record.
    #[must_use]
    pub fn of(r: &SensorRecord) -> Option<(u64, Self)> {
        match r.kind {
            k::INET_CONNECT => {
                let family = (r.ino >> 16) & 0xffff;
                let port = (r.ino & 0xffff) as u16;
                let v6 = u128::from(r.a2) << 64 | u128::from(r.a3);
                let addr = match family {
                    2 => Some(SocketAddr::from((
                        std::net::Ipv4Addr::from((r.a3 & 0xffff_ffff) as u32),
                        port,
                    ))),
                    10 => Some(SocketAddr::from((std::net::Ipv6Addr::from(v6), port))),
                    _ => None,
                };
                Some((r.a1, Self::Inet { addr, netns: r.dev }))
            }
            k::UNIX_PEER => {
                let socket = (r.a2 != 0).then_some(ObjectId {
                    sb: r.a2 >> 32,
                    ino: r.a2 & 0xffff_ffff,
                });
                let path = (r.dev != 0 || r.ino != 0).then_some(FileRef {
                    object: ObjectId {
                        sb: r.dev,
                        ino: r.ino,
                    },
                    mount: (r.a3 != 0).then_some(r.a3),
                    rdev: None,
                    instance: None,
                });
                Some((
                    r.a1,
                    Self::Unix(UnixPeer {
                        socket,
                        instance: u64::try_from(r.ret).ok().filter(|&i| i != 0),
                        path,
                        created: None,
                    }),
                ))
            }
            _ => None,
        }
    }
}

/// The connections a run's records bind, by serial (bn-14b9). A serial
/// is given once per sensor load; one that two records bind is bound to
/// neither.
///
/// The evaluator's table has no bound of its own: the journal's size bound
/// bounds its records. The live [`Detector`]'s is [`Peers::capped`], since
/// the detector judges every admitted event, after the journal's bound too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peers {
    by_serial: BTreeMap<u64, Option<Peer>>,
    /// The most serials kept; `None`: no bound.
    cap: Option<usize>,
    /// Capped: each serial's last use ([`Peers::touch`]), and the serials
    /// by it, the least recently used first.
    used: BTreeMap<u64, u64>,
    order: BTreeMap<u64, u64>,
    uses: u64,
    /// The highest serial evicted; 0: none was.
    mark: u64,
    /// How many serials were evicted.
    evicted: u64,
}

impl Peers {
    /// A table that keeps at most `cap` serials. Past them the binding of
    /// a new serial evicts the least recently used one (bound or touched
    /// longest ago), and the table remembers the highest serial it evicted
    /// ([`Peers::mark`]): a send on a serial at or below it that the table
    /// lacks may be on one it evicted, and is not judged with its peer.
    #[must_use]
    pub fn capped(cap: usize) -> Self {
        Self {
            cap: Some(cap),
            ..Self::default()
        }
    }

    /// The highest serial evicted ([`Peers::capped`]); 0 when none was.
    #[must_use]
    pub const fn mark(&self) -> u64 {
        self.mark
    }

    /// How many serials were evicted.
    #[must_use]
    pub const fn evicted(&self) -> u64 {
        self.evicted
    }

    /// How many serials the table keeps.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_serial.len()
    }

    /// Whether the table keeps none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_serial.is_empty()
    }

    /// The connections `records` bind.
    pub fn of<'a>(records: impl IntoIterator<Item = &'a SensorRecord>) -> Self {
        let mut p = Self::default();
        for r in records {
            p.add(r);
        }
        p
    }

    /// Adds the connection `r` binds, if it binds one. In a capped table
    /// the binding is a use of the serial, and a new serial past the cap
    /// evicts the least recently used one.
    pub fn add(&mut self, r: &SensorRecord) {
        let Some((serial, peer)) = Peer::of(r).filter(|(s, _)| *s != 0) else {
            return;
        };
        if let Some(p) = self.by_serial.get_mut(&serial) {
            *p = None;
        } else {
            if self.cap.is_some_and(|cap| self.by_serial.len() >= cap) {
                self.evict();
            }
            self.by_serial.insert(serial, Some(peer));
        }
        self.touch(serial);
    }

    /// Counts a use of `serial`, kept, in a capped table: it is evicted
    /// after every serial used before it.
    pub fn touch(&mut self, serial: u64) {
        if self.cap.is_none() || !self.by_serial.contains_key(&serial) {
            return;
        }
        if let Some(at) = self.used.insert(serial, self.uses) {
            self.order.remove(&at);
        }
        self.order.insert(self.uses, serial);
        self.uses += 1;
    }

    /// Drops `serial` from the table: no later record can name it (a
    /// datagram's, once its send is judged). It is not evicted, and does
    /// not move the mark.
    pub fn forget(&mut self, serial: u64) {
        self.by_serial.remove(&serial);
        if let Some(at) = self.used.remove(&serial) {
            self.order.remove(&at);
        }
    }

    /// Decides, by `judge`, whether the Unix peer a `K_UNIX_PEER` record
    /// binds is a socket the run created, and keeps the answer with the
    /// binding ([`Judge::bind`], bn-1wy5). Called when that record is
    /// judged, in the order of the run's records: the peer may be released
    /// before a send on the binding.
    pub fn decide(&mut self, r: &SensorRecord, judge: &Judge) {
        if r.kind != k::UNIX_PEER || r.a1 == 0 {
            return;
        }
        if let Some(Some(Peer::Unix(p))) = self.by_serial.get_mut(&r.a1) {
            judge.bind(p);
        }
    }

    /// Evicts the least recently used serial.
    fn evict(&mut self) {
        let Some((_, serial)) = self.order.pop_first() else {
            return;
        };
        self.used.remove(&serial);
        self.by_serial.remove(&serial);
        self.mark = self.mark.max(serial);
        self.evicted += 1;
    }

    /// Whether a record has bound `serial`, once or more.
    #[must_use]
    pub fn knows(&self, serial: u64) -> bool {
        self.by_serial.contains_key(&serial)
    }

    /// The peer bound to `serial`.
    #[must_use]
    pub fn get(&self, serial: u64) -> Option<Peer> {
        self.by_serial.get(&serial).copied().flatten()
    }

    /// The peer a send record (TCP, Unix stream, Unix datagram) names by
    /// its serial (`a2`); `None` for any other record, or a send whose
    /// serial no record binds.
    #[must_use]
    pub fn peer_of(&self, r: &SensorRecord) -> Option<Peer> {
        matches!(r.kind, k::TCP | k::UNIX_STREAM | k::UNIX_DGRAM)
            .then(|| self.get(r.a2))
            .flatten()
    }

    /// What a send record means: [`Effect::StreamSend`] or
    /// [`Effect::UnixDatagram`] to the peer its serial is bound to, with no
    /// peer when none is, or a peer of the other kind; `None` for any other
    /// record.
    #[must_use]
    pub fn effect_of(&self, r: &SensorRecord) -> Option<Effect> {
        let peer = self.peer_of(r);
        match r.kind {
            k::TCP => {
                let (peer, netns) = match peer {
                    Some(Peer::Inet { addr, netns }) => (addr.map(StreamPeer::Inet), Some(netns)),
                    _ => (None, None),
                };
                Some(Effect::StreamSend {
                    peer,
                    netns,
                    result: r.ret,
                })
            }
            k::UNIX_STREAM => Some(Effect::StreamSend {
                peer: match peer {
                    Some(Peer::Unix(p)) => Some(StreamPeer::Unix(p)),
                    _ => None,
                },
                netns: None,
                result: r.ret,
            }),
            k::UNIX_DGRAM => Some(Effect::UnixDatagram {
                peer: match peer {
                    Some(Peer::Unix(p)) => Some(p),
                    _ => None,
                },
                result: r.ret,
            }),
            _ => None,
        }
    }
}

/// The named FIFOs a call's record names that bytes went through: its
/// object, with the sensor's `NAMED_FIFO`, and a splice's or copy's
/// source, with `SRC_NAMED_FIFO`. None for a call that moved nothing.
fn named_fifo_ends(r: &SensorRecord) -> Vec<(u64, u64)> {
    let mut ends = Vec::new();
    if r.ret <= 0 || r.kind == k::FIFO {
        return ends;
    }
    if r.flags & SensorRecord::NAMED_FIFO != 0 {
        ends.push((r.dev, r.ino));
    }
    if r.flags & SensorRecord::SRC_NAMED_FIFO != 0
        && matches!(r.kind, k::DO_SPLICE | k::SPLICE_DIRECT | k::COPY_FILE_RANGE)
    {
        ends.push((r.a2, r.a3));
    }
    ends
}

/// What a `K_MEMFD_NEW` record means (bn-1774): the memfd is the run's by
/// its identity, which names it alone for the boot ([`Effect::Created`]),
/// with its instance for its release.
fn memfd_created(r: &SensorRecord) -> Meaning {
    Meaning::Effect(Effect::Created {
        object: Some(ObjectId {
            sb: r.dev,
            ino: r.ino,
        }),
        instance: (r.a1 != 0).then_some(r.a1),
        by_identity: true,
    })
}

/// What a `K_FIFO` or `K_UNIX_NEW` record means (bn-14b9): bytes into a
/// named FIFO are a write of it, bytes out of it a read of it, by its inode
/// and the mount it was reached through; a Unix socket a run task created
/// is the run's ([`Effect::Created`]).
fn channel_meaning(r: &SensorRecord) -> Meaning {
    let object = ObjectId {
        sb: r.dev,
        ino: r.ino,
    };
    if r.kind == k::UNIX_NEW {
        return Meaning::Effect(Effect::Created {
            object: Some(object),
            instance: (r.a1 != 0).then_some(r.a1),
            by_identity: false,
        });
    }
    let fifo = Some(FileRef {
        object,
        mount: (r.a1 != 0).then_some(r.a1),
        rdev: None,
        instance: None,
    });
    match r.a2 {
        FIFO_IN => Meaning::Effect(Effect::Write {
            object: fifo,
            op: WriteOp::Write,
            result: r.ret,
        }),
        FIFO_OUT => Meaning::Effect(Effect::Read {
            source: fifo,
            result: r.ret,
        }),
        _ => Meaning::Untranslated,
    }
}

/// The collector's gap reasons ([`super::collect::gap`]), by name: each
/// constant's, in lower case with dashes.
const fn collector_gap_name(code: u32) -> Option<&'static str> {
    Some(match code {
        16 => "seq-hole",
        17 => "ring-reserve",
        18 => "lineage-insert",
        19 => "stage2-missed",
        20 => "storage-refused",
        21 => "counter-regress",
        22 => "recursion",
        23 => "decoder",
        24 => "partial",
        25 => "queue-drop",
        26 => "counter-read",
        27 => "misses-read",
        28 => "close-undrained",
        29 => "fown-lost",
        30 => "helper-unseen",
        31 => "helper-unmatched",
        32 => "helper-appends-unseen",
        33 => "helper-count-missing",
        34 => "helper-lines-uncounted",
        _ => return None,
    })
}

// ---- the status log ----

/// What the status log says, by run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    /// The words of the lines naming each run, in order, once each.
    named: BTreeMap<RunId, Vec<Vec<u8>>>,
    /// Why no run can be trusted, if the log itself is in doubt.
    doubt: Vec<Reason>,
}

impl Status {
    /// Parses a status log's bytes.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Self {
        let mut s = Self::default();
        let mut started = false;
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            s.doubt.push(Reason::StatusTorn);
        }
        for (k, line) in bytes.split(|&b| b == b'\n').enumerate() {
            let mut words = line.split(|&b| b == b' ').filter(|w| !w.is_empty());
            let Some(word) = words.next() else { continue };
            started |= word == b"START";
            for w in words {
                let Some(id) = w.strip_prefix(b"run=") else {
                    continue;
                };
                if let Some(run) = parse_run_id(id) {
                    let words = s.named.entry(run).or_default();
                    if !words.iter().any(|x| x == word) {
                        words.push(word.to_vec());
                    }
                } else {
                    let r = Reason::StatusUnparsed(k as u64 + 1);
                    if !s.doubt.contains(&r) && s.doubt.len() < MAX_REASONS {
                        s.doubt.push(r);
                    }
                }
            }
        }
        if !started {
            s.doubt.push(Reason::StatusNoStart);
        }
        s
    }

    /// Reads and parses the status log at `path`.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        match read_file(path) {
            Ok(b) => Self::parse(&b),
            Err(errno) => Self {
                named: BTreeMap::new(),
                doubt: vec![Reason::Unreadable {
                    what: "status log",
                    errno,
                }],
            },
        }
    }

    /// The runs the log names.
    pub fn runs(&self) -> impl Iterator<Item = RunId> + '_ {
        self.named.keys().copied()
    }
}

/// A run id in the journal's form: exactly 16 lowercase hex digits.
fn parse_run_id(s: &[u8]) -> Option<RunId> {
    if s.len() != 16 || !s.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(s).ok()?, 16)
        .ok()
        .map(RunId)
}

// ---- verdicts ----

/// The verdict's class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Complete observation, no violation.
    Clean,
    /// Complete observation, with findings.
    Violated,
    /// Observation not proven complete; findings are still listed.
    Incomplete,
}

impl Class {
    /// Its name in the report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Violated => "violated",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Why a run is incomplete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// A file could not be read (`errno`).
    Unreadable {
        /// Which.
        what: &'static str,
        /// The error number.
        errno: i32,
    },
    /// The run has no journal.
    NoJournal,
    /// The journal is larger than [`MAX_JOURNAL_BYTES`].
    TooLarge,
    /// Bytes after the last good record, which is not `CLOSE`.
    Torn {
        /// Why the scan stopped, if a record was bad.
        defect: Option<Defect>,
        /// The bytes after the last good record.
        tail: u64,
    },
    /// Bytes after a `CLOSE`.
    BytesAfterClose(u64),
    /// The first record is not `OPEN`.
    NoOpen,
    /// A second `OPEN`.
    ExtraOpen,
    /// No `CLOSE`.
    NoClose,
    /// A record after `CLOSE`.
    AfterClose(Kind),
    /// A collector payload that does not decode.
    BadPayload(Kind),
    /// An event of another epoch or sensor run.
    ForeignEvent,
    /// An event number at or below the start, or twice.
    SeqRegress,
    /// A number in (start, highest] that no event has.
    SeqHole,
    /// An incident event, with its sensor kind.
    Incident(u16),
    /// An effect record of this sensor kind that the evaluator cannot
    /// judge yet.
    Untranslated(u16),
    /// A `GAP`, with its reason when it decodes.
    Gap(Option<u32>),
    /// An `ISOLATE` request.
    Isolate,
    /// A `RESUME`.
    Resume,
    /// An `EPOCHLOST`.
    EpochLost,
    /// A `STOP` with no payload: the run was open when the collector
    /// stopped.
    Stop,
    /// A `STOP` holding [`journal::STOP_ENDED`]: the stopping service ended
    /// the run (bn-3aka), so it was not seen to end by itself. It does not
    /// hide a finding: a run with findings and no reason but the stop's
    /// (this, and [`Reason::StopUnjudged`]) reads violated, both listed.
    Stopped,
    /// A `STOP` holding [`journal::STOP_UNJUDGED`]: the stopping service
    /// ended the run before its drain read every event reserved before the
    /// stop, so the live detector did not judge them all (review th-i1k8ul).
    /// It comes with [`Reason::Stopped`]. The verdict judges them from the
    /// journal: with no finding the run reads incomplete, with one violated.
    StopUnjudged,
    /// A `REJECT`.
    Reject,
    /// A `HELPER-UNREADABLE`.
    HelperUnreadable,
    /// A `JOURNAL-FAIL`.
    JournalFail,
    /// A loss counter above 0.
    Loss(&'static str),
    /// A counter lower than before or than at enrollment.
    CounterRegress(&'static str),
    /// A snapshot of another epoch.
    OtherEpoch,
    /// More recursion misses than at enrollment.
    RecursionMisses,
    /// More decoder errors than at enrollment.
    DecoderErrors,
    /// The writer did not mark the close complete.
    CloseNotComplete,
    /// The close counts dropped records.
    CloseDropped(u64),
    /// The collector's closure drain did not reach the ring's producer
    /// position in time (`drained=0`): records before the fence may be
    /// unread.
    CloseUndrained,
    /// The close's detail was cut short.
    CloseDetailTruncated,
    /// The close is not based on the live count reaching 0; its basis.
    CloseBasis(Vec<u8>),
    /// The close counts records the collector rejected or gaps it
    /// recorded.
    CloseCount(&'static str, u64),
    /// The close's count of admitted events is not the journal's.
    CloseAdmitted,
    /// A closed journal with no counter snapshot: no fence reached the
    /// disk.
    NoFinalCounters,
    /// The last counter snapshot's sequence counter is not the close's.
    FinalNotFence,
    /// The last counter snapshot has live tasks.
    FinalLive(u64),
    /// The close's sequence counter is not the highest event's.
    CloseNotAtTop,
    /// A status-log line names the run; its first word.
    Status(Vec<u8>),
    /// The status log's last line has no newline.
    StatusTorn,
    /// The status log has no `START` line.
    StatusNoStart,
    /// A status-log line (number) with a `run=` word that does not parse.
    StatusUnparsed(u64),
    /// A late marker names the run.
    LateMarker,
    /// The judge could not decide an effect.
    Unjudged(Unknown),
    /// Bytes went through a named FIFO, and the sensor wrote no `K_FIFO`
    /// record of it just before the call's record.
    NamedFifo,
    /// A UDP send in a mode not qualified (bn-2f2p): `corked` or `gso`.
    UdpMode(&'static str),
    /// A send through no function the sensor hooks (`K_SEND_UNHOOKED`,
    /// bn-sfo4), with its protocol ([`unhooked_protocol`]).
    UnhookedSend(String),
    /// A run task used `io_uring` (`K_IO_URING`, bn-3r89), whose reads and
    /// writes reach no hook of the sensor; how ([`io_uring_use`]).
    UnhookedIoUring(String),
    /// A policy run's root held, from before its enrollment, a shared
    /// writable mapping its policy refuses (`K_SHARED_MEMORY`, bn-3r89): a
    /// process outside the run can act on its stores unseen; how
    /// ([`shared_memory_use`]).
    SharedMemory(String),
    /// No policy to judge by (a run admitted with `ADMIT`): never clean,
    /// whatever the run's records (bn-3r89).
    NoPolicy,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { what, errno } => {
                write!(f, "unreadable-{}-errno-{errno}", what.replace(' ', "-"))
            }
            Self::NoJournal => f.write_str("no-journal"),
            Self::TooLarge => f.write_str("journal-too-large"),
            Self::Torn { defect, tail } => match defect {
                Some(d) => write!(f, "torn-{}-{tail}", defect_name(*d)),
                None => write!(f, "torn-{tail}"),
            },
            Self::BytesAfterClose(n) => write!(f, "bytes-after-close-{n}"),
            Self::NoOpen => f.write_str("no-open"),
            Self::ExtraOpen => f.write_str("second-open"),
            Self::NoClose => f.write_str("no-close"),
            Self::AfterClose(k) => write!(f, "after-close-{k:?}"),
            Self::BadPayload(k) => write!(f, "bad-payload-{k:?}"),
            Self::ForeignEvent => f.write_str("foreign-event"),
            Self::SeqRegress => f.write_str("seq-regress"),
            Self::SeqHole => f.write_str("seq-hole"),
            Self::Incident(c) => write!(f, "incident-kind-{c}"),
            Self::Untranslated(c) => write!(f, "untranslated-kind-{c}"),
            Self::Isolate => f.write_str("isolate"),
            Self::Gap(r) => match r.map(journal::GapReason) {
                Some(journal::GapReason::ENOSPC) => f.write_str("gap-enospc"),
                Some(journal::GapReason::SIZE_BOUND) => f.write_str("gap-size-bound"),
                Some(journal::GapReason::JOURNAL_FAILED) => f.write_str("gap-journal-failed"),
                Some(journal::GapReason::COALESCED) => f.write_str("gap-coalesced"),
                Some(journal::GapReason::REFUSED) => f.write_str("gap-refused"),
                Some(journal::GapReason(n)) => match collector_gap_name(n) {
                    Some(name) => write!(f, "gap-{name}"),
                    None => write!(f, "gap-{n}"),
                },
                None => f.write_str("gap-undecoded"),
            },
            Self::Resume => f.write_str("resume"),
            Self::EpochLost => f.write_str("epoch-lost"),
            Self::Stop => f.write_str("stopped-open"),
            Self::Stopped => f.write_str("stopped"),
            Self::StopUnjudged => f.write_str("stopped-unjudged"),
            Self::Reject => f.write_str("reject"),
            Self::HelperUnreadable => f.write_str("helper-unreadable"),
            Self::JournalFail => f.write_str("journal-fail"),
            Self::Loss(n) => write!(f, "loss-{n}"),
            Self::CounterRegress(n) => write!(f, "counter-regress-{n}"),
            Self::OtherEpoch => f.write_str("counters-other-epoch"),
            Self::RecursionMisses => f.write_str("recursion-misses"),
            Self::DecoderErrors => f.write_str("decoder-errors"),
            Self::CloseNotComplete => f.write_str("close-not-complete"),
            Self::CloseDropped(n) => write!(f, "close-dropped-{n}"),
            Self::CloseDetailTruncated => f.write_str("close-detail-truncated"),
            Self::CloseUndrained => f.write_str("close-undrained"),
            Self::CloseBasis(b) => write!(f, "close-basis-{}", escape(b)),
            Self::CloseCount(what, n) => write!(f, "close-{what}-{n}"),
            Self::CloseAdmitted => f.write_str("close-admitted-mismatch"),
            Self::NoFinalCounters => f.write_str("no-final-counters"),
            Self::FinalNotFence => f.write_str("final-counters-not-fence"),
            Self::FinalLive(n) => write!(f, "final-counters-live-{n}"),
            Self::CloseNotAtTop => f.write_str("close-not-at-top"),
            Self::Status(w) => write!(f, "status-{}", escape(w)),
            Self::StatusTorn => f.write_str("status-log-torn"),
            Self::StatusNoStart => f.write_str("status-log-no-start"),
            Self::StatusUnparsed(n) => write!(f, "status-line-{n}-unparsed"),
            Self::LateMarker => f.write_str("late-marker"),
            Self::Unjudged(u) => write!(f, "unjudged-{u:?}"),
            Self::NamedFifo => f.write_str("unjudged-named-fifo"),
            Self::UdpMode(m) => write!(f, "unqualified-udp-{m}"),
            Self::UnhookedSend(p) => write!(f, "unhooked-send-{p}"),
            Self::UnhookedIoUring(h) => write!(f, "unhooked-io-uring-{h}"),
            Self::SharedMemory(h) => write!(f, "shared-memory-{h}"),
            Self::NoPolicy => f.write_str("no-policy"),
        }
    }
}

const fn defect_name(d: Defect) -> &'static str {
    match d {
        Defect::Short => "short",
        Defect::Magic => "magic",
        Defect::Version(_) => "version",
        Defect::Kind(_) => "kind",
        Defect::Reserved => "reserved",
        Defect::Length(_) => "length",
        Defect::Crc => "crc",
        Defect::Sequence { .. } => "jseq",
        Defect::ForeignRun(_) => "foreign-run",
    }
}

/// One violation the judge found in a run's journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The journal sequence number of the event.
    pub jseq: u64,
    /// The event.
    pub event: SensorRecord,
    /// The judgement.
    pub decision: Decision,
}

/// How the judge took a run task's cgroup move (bn-g5qr).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveJudged {
    /// Out of the cgroups the run may be in: a `cgroup.stay` violation.
    Departure,
    /// Into a cgroup the run may be in, from another cgroup.
    Return,
    /// Into the cgroup the task was in already.
    Stay,
    /// The judge could not decide it; the run is incomplete.
    Unknown,
    /// No policy judged it.
    Unjudged,
    /// Within a cgroup v1 hierarchy: not a move of the run's cgroup.
    OtherHierarchy,
    /// No task of the move ended in the destination: nothing moved.
    NoneMoved,
}

impl MoveJudged {
    /// The word the report uses.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Departure => "departure",
            Self::Return => "return",
            Self::Stay => "stay",
            Self::Unknown => "unknown",
            Self::Unjudged => "unjudged",
            Self::OtherHierarchy => "other-hierarchy",
            Self::NoneMoved => "none-moved",
        }
    }
}

/// One cgroup move of a run task, as the verdict lists it (bn-g5qr): the
/// record ([`k::CGROUP_ATTACH`]) and how it was judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    /// The journal sequence number of the event.
    pub jseq: u64,
    /// The event: the task moved, the source (`dev`) and destination
    /// (`ino`) cgroups and the mover.
    pub event: SensorRecord,
    /// How it was judged.
    pub judged: MoveJudged,
}

impl Move {
    /// Who moved the task: `self` (a task of its own thread group),
    /// `run` (another task of its run), `other-run` or `outside` (a task
    /// of no run).
    #[must_use]
    pub const fn mover(&self) -> &'static str {
        let e = &self.event;
        let slot = e.a3 >> 32;
        if slot == 0 {
            "outside"
        } else if slot != e.run {
            "other-run"
        } else if (e.a3 & 0xffff_ffff) == e.tgid as u64 {
            "self"
        } else {
            "run"
        }
    }
}

/// The most moves a verdict lists; the rest are counted.
pub const MAX_MOVES: usize = 64;

/// A run's verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// The run.
    pub run: RunId,
    /// Its class.
    pub class: Class,
    /// The violations found, whatever the class.
    pub findings: Vec<Finding>,
    /// Why the run is incomplete; empty unless it is.
    pub reasons: Vec<Reason>,
    /// Reasons not kept past [`MAX_REASONS`].
    pub more_reasons: u64,
    /// The response's actions as the journal holds them (bn-1yt3): each
    /// `RESPOND` record but the per-task rows, in order. The response is
    /// its own dimension (9.1): it does not change the class.
    pub response: Vec<String>,
    /// The response's per-task rows the journal holds.
    pub response_rows: u64,
    /// Its tasks' cgroup moves, in journal order (bn-g5qr), up to
    /// [`MAX_MOVES`].
    pub moves: Vec<Move>,
    /// Moves not listed past [`MAX_MOVES`].
    pub more_moves: u64,
}

/// The most distinct reasons kept per run; the rest are counted.
pub const MAX_REASONS: usize = 64;

/// The largest journal the evaluator reads; a larger one is incomplete.
/// The writer's default bound is 64 MiB.
pub const MAX_JOURNAL_BYTES: u64 = 1 << 30;

/// Writes `bytes` for a report: printable ASCII but `\` and `"` as is,
/// every other byte as `\xNN`.
#[must_use]
pub fn escape(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x21..=0x7e).contains(&b) && b != b'\\' && b != b'"' {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s
}

impl Verdict {
    /// The report: one `VERDICT` line, one `RESPONSE` line per action of
    /// the response and one with the number of its per-task rows, one
    /// `FINDING` line per finding, then one `MOVE` line per cgroup move
    /// of a run task and one with the number not listed. Every byte from a
    /// record is escaped ([`escape`]).
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let reasons: Vec<String> = self.reasons.iter().map(ToString::to_string).collect();
        let mut out = format!(
            "VERDICT run={} class={} findings={} reasons={}",
            self.run,
            self.class.name(),
            self.findings.len(),
            if reasons.is_empty() {
                "-".to_owned()
            } else {
                reasons.join(",")
            }
        );
        if self.more_reasons > 0 {
            let _ = write!(out, " more_reasons={}", self.more_reasons);
        }
        out.push('\n');
        for line in &self.response {
            let _ = writeln!(out, "RESPONSE run={} {line}", self.run);
        }
        if self.response_rows > 0 {
            let _ = writeln!(
                out,
                "RESPONSE run={} task-rows={}",
                self.run, self.response_rows
            );
        }
        for f in &self.findings {
            let e = &f.event;
            let comm = e.comm.split(|&b| b == 0).next().unwrap_or_default();
            let _ = writeln!(
                out,
                "FINDING run={} jseq={} seq={} time={} kind={} rule={} generation={} dev={} ino={} result={} pidfs={} pid={} comm=\"{}\"",
                self.run,
                f.jseq,
                e.seq,
                e.ts,
                e.kind,
                f.decision.rule.name(),
                f.decision
                    .generation
                    .map_or_else(|| "-".to_owned(), |g| g.to_string()),
                e.dev,
                e.ino,
                e.ret,
                e.pidfs,
                e.pid,
                escape(comm),
            );
        }
        for m in &self.moves {
            let e = &m.event;
            let _ = writeln!(
                out,
                "MOVE run={} jseq={} seq={} time={} judged={} pidfs={} pid={} tgid={} threadgroup={} from={} to={} mover={} mover_pidfs={} mover_tgid={}",
                self.run,
                m.jseq,
                e.seq,
                e.ts,
                m.judged.name(),
                e.pidfs,
                e.pid,
                e.tgid,
                u8::from(e.a1 & CG_THREADGROUP != 0),
                e.dev,
                e.ino,
                m.mover(),
                e.a2,
                e.a3 & 0xffff_ffff,
            );
        }
        if self.more_moves > 0 {
            let _ = writeln!(out, "MOVE run={} more={}", self.run, self.more_moves);
        }
        out
    }
}

/// Collects reasons, once each, up to [`MAX_REASONS`].
#[derive(Default)]
struct Reasons {
    list: Vec<Reason>,
    more: u64,
}

impl Reasons {
    fn why(&mut self, r: Reason) {
        if self.list.contains(&r) {
            return;
        }
        if self.list.len() < MAX_REASONS {
            self.list.push(r);
        } else {
            self.more += 1;
        }
    }
}

/// Checks one counter snapshot against the run's enrollment, its first
/// snapshot and the snapshot before it.
fn check_snapshot(
    c: &Snapshot,
    first: Option<&Snapshot>,
    last: Option<&Snapshot>,
    open: &OpenRecord,
    why: &mut Reasons,
) {
    if c.epoch != open.epoch {
        why.why(Reason::OtherEpoch);
    }
    for (name, v) in c.losses(&open.counters) {
        if v > 0 {
            why.why(Reason::Loss(name));
        }
    }
    // Every per-run counter at or above its value at enrollment: one
    // below is a reset or a wrap across enrollment.
    for (name, now, at_open) in [
        ("seq", c.counters.seq, open.counters.seq),
        (
            "loss_reserve",
            c.counters.loss_reserve,
            open.counters.loss_reserve,
        ),
        (
            "loss_insert",
            c.counters.loss_insert,
            open.counters.loss_insert,
        ),
        (
            "stage2_missed",
            c.counters.stage2_missed,
            open.counters.stage2_missed,
        ),
        (
            "refuse_storage",
            c.counters.refuse_storage,
            open.counters.refuse_storage,
        ),
    ] {
        if now < at_open {
            why.why(Reason::CounterRegress(name));
        }
    }
    if c.misses > open.misses {
        why.why(Reason::RecursionMisses);
    }
    if c.misses < open.misses {
        why.why(Reason::CounterRegress("misses"));
    }
    if let Some(first) = first
        && c.decoder_errors > first.decoder_errors
    {
        why.why(Reason::DecoderErrors);
    }
    if let Some(last) = last {
        for ((name, now), (_, before)) in c.monotonic().into_iter().zip(last.monotonic()) {
            if now < before {
                why.why(Reason::CounterRegress(name));
            }
        }
    }
}

/// Whether `detail` ends as the writer ends a detail it cut:
/// ` [detail truncated from N bytes]`.
fn truncated_detail(detail: &[u8]) -> bool {
    const HEAD: &[u8] = b" [detail truncated from ";
    const TAIL: &[u8] = b" bytes]";
    let Some(rest) = detail.strip_suffix(TAIL) else {
        return false;
    };
    let digits = rest.iter().rev().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && rest[..rest.len() - digits].ends_with(HEAD)
}

/// The verdict for `run` from what was read for it: its journal's bytes
/// (or why there are none), whether a late marker names it (or why that
/// could not be told), the status log, and its judge.
#[must_use]
pub fn evaluate_journal(
    run: RunId,
    journal: Result<&[u8], Reason>,
    late_marker: Result<bool, Reason>,
    status: &Status,
    mut judge: Option<&mut Judge>,
) -> Verdict {
    let mut why = Reasons::default();
    let mut findings = Vec::new();
    let mut response = Response::default();
    let mut moves = Moves::default();
    match journal {
        Ok(bytes) => {
            check_journal(
                run,
                bytes,
                &mut judge,
                &mut why,
                &mut findings,
                &mut response,
                &mut moves,
            );
        }
        Err(r) => why.why(r),
    }
    match late_marker {
        Ok(true) => why.why(Reason::LateMarker),
        Ok(false) => {}
        Err(r) => why.why(r),
    }
    for r in &status.doubt {
        why.why(r.clone());
    }
    for w in status.named.get(&run).into_iter().flatten() {
        why.why(Reason::Status(w.clone()));
    }
    // A stop the service made ends the run, and cannot undo a violation
    // seen before it: the findings decide, the stop's reasons listed
    // (bn-3aka). An unjudged stop is one of them: it says the live
    // detector had not judged every event when the stop's record was
    // written, and this verdict is written from the whole journal, so
    // those events are judged here (the lead's decision S1 on the
    // independent review of bn-3aka). Any other reason leaves the run
    // incomplete.
    let only_stopped = why.more == 0
        && why
            .list
            .iter()
            .all(|r| matches!(r, Reason::Stopped | Reason::StopUnjudged));
    let class = if findings.is_empty() {
        if why.list.is_empty() {
            Class::Clean
        } else {
            Class::Incomplete
        }
    } else if only_stopped {
        Class::Violated
    } else {
        Class::Incomplete
    };
    Verdict {
        run,
        class,
        findings,
        reasons: why.list,
        more_reasons: why.more,
        response: response.lines,
        response_rows: response.rows,
        moves: moves.list,
        more_moves: moves.more,
    }
}

/// A run's cgroup moves, up to [`MAX_MOVES`], and how many more.
#[derive(Default)]
struct Moves {
    list: Vec<Move>,
    more: u64,
}

impl Moves {
    fn add(&mut self, m: Move) {
        if self.list.len() < MAX_MOVES {
            self.list.push(m);
        } else {
            self.more += 1;
        }
    }
}

/// The response's records of a journal (bn-1yt3).
#[derive(Default)]
struct Response {
    lines: Vec<String>,
    rows: u64,
}

/// The most response lines a verdict carries; the rest are counted as
/// rows.
const MAX_RESPONSE_LINES: usize = 64;

impl Response {
    fn add(&mut self, payload: &[u8]) {
        let row = payload.starts_with(super::respond::TASK_ROW.as_bytes())
            || payload.starts_with(super::respond::BOUNDARY_ROW.as_bytes());
        if row || self.lines.len() >= MAX_RESPONSE_LINES {
            self.rows += 1;
        } else {
            let words: Vec<String> = payload.split(|&b| b == b' ').map(escape).collect();
            self.lines.push(words.join(" "));
        }
    }
}

/// Judges one effect: a violation is a finding, whatever else the run
/// shows; an undecided effect makes the run incomplete.
fn judge_event(
    jseq: u64,
    e: &SensorRecord,
    effect: Effect,
    judge: &mut Judge,
    why: &mut Reasons,
    findings: &mut Vec<Finding>,
) -> Vec<Outcome> {
    let decisions = judge.judge(&Record { time: e.ts, effect });
    let outcomes = decisions.iter().map(|d| d.outcome).collect();
    for d in decisions {
        match d.outcome {
            Outcome::Violation => findings.push(Finding {
                jseq,
                event: *e,
                decision: d,
            }),
            Outcome::Unknown(u) => why.why(Reason::Unjudged(u)),
            Outcome::Permitted | Outcome::NoEffect => {}
        }
    }
    outcomes
}

/// What a `CLOSE` says the fence is: its sequence counter and the events
/// admitted, when its detail decodes.
struct Fence {
    seq: u64,
    admitted: u64,
}

/// Checks a `CLOSE` record.
fn check_close(r: &journal::Record, open: Option<&OpenRecord>, why: &mut Reasons) -> Option<Fence> {
    let Some(c) = r.close() else {
        why.why(Reason::BadPayload(Kind::Close));
        return None;
    };
    if !c.complete {
        why.why(Reason::CloseNotComplete);
    }
    if c.dropped > 0 {
        why.why(Reason::CloseDropped(c.dropped));
    }
    if truncated_detail(&c.detail) {
        why.why(Reason::CloseDetailTruncated);
    }
    let Some(d) = CloseDetail::decode(&c.detail) else {
        why.why(Reason::BadPayload(Kind::Close));
        return None;
    };
    if d.basis != CloseDetail::LIVE_ZERO {
        why.why(Reason::CloseBasis(d.basis.clone()));
    }
    if open.is_some_and(|o| o.epoch != d.epoch) {
        why.why(Reason::OtherEpoch);
    }
    if d.rejected > 0 {
        why.why(Reason::CloseCount("rejected", d.rejected));
    }
    if d.gaps > 0 {
        why.why(Reason::CloseCount("gaps", d.gaps));
    }
    if !d.drained {
        why.why(Reason::CloseUndrained);
    }
    Some(Fence {
        seq: d.seq,
        admitted: d.admitted,
    })
}

/// Checks the event sequence numbers as a set, not a stream: records of
/// one run reach the ring out of order (§14.14). Each of (start, highest]
/// exactly once, the fence at the highest, and as many events admitted as
/// the journal holds.
fn check_sequence(
    open: &OpenRecord,
    seqs: &[u64],
    fence: Option<&Fence>,
    last: Option<&Snapshot>,
    why: &mut Reasons,
) {
    let start = open.counters.seq;
    let top = seqs.iter().copied().max().unwrap_or(start);
    let distinct: BTreeSet<u64> = seqs.iter().copied().collect();
    if seqs.iter().any(|&q| q <= start) || distinct.len() != seqs.len() {
        why.why(Reason::SeqRegress);
    }
    let above = distinct.iter().filter(|&&q| q > start).count() as u64;
    if above != top.saturating_sub(start) {
        why.why(Reason::SeqHole);
    }
    if let Some(f) = fence {
        if f.seq != top {
            why.why(Reason::CloseNotAtTop);
        }
        if f.admitted != seqs.len() as u64 {
            why.why(Reason::CloseAdmitted);
        }
        // The collector journals the fence's counters before it closes
        // (a snapshot equal to the last one journaled is not written
        // again): the last snapshot is the fence, with no task alive.
        match last {
            None => why.why(Reason::NoFinalCounters),
            Some(c) => {
                if c.counters.seq != f.seq {
                    why.why(Reason::FinalNotFence);
                }
                if c.counters.live != 0 {
                    why.why(Reason::FinalLive(c.counters.live));
                }
            }
        }
    }
}

/// The `OPEN` the journal starts with, if it does and it decodes.
fn first_open(records: &[journal::Record], why: &mut Reasons) -> Option<OpenRecord> {
    match records.first() {
        Some(r) if r.kind == Kind::Open => {
            let o = OpenRecord::decode(&r.payload);
            if o.is_none() {
                why.why(Reason::BadPayload(Kind::Open));
            }
            o
        }
        _ => {
            why.why(Reason::NoOpen);
            None
        }
    }
}

/// By the birth of the task: the violations of its stacked records
/// ([`SensorRecord::stacked`]) until its own next effect is judged, and the
/// upper inodes the sensor named for the overlay inode of that effect
/// ([`k::OVL_UPPER`]).
#[derive(Default)]
struct Stacked {
    pending: BTreeMap<u64, Vec<Finding>>,
    uppers: BTreeMap<u64, Vec<(u64, u64)>>,
}

/// The object a finding is on: a copy's source for its read, else the
/// record's object.
const fn finding_object(f: &Finding) -> (u64, u64) {
    let e = &f.event;
    if matches!(f.decision.rule, super::judge::Rule::FileRead)
        && matches!(e.kind, k::DO_SPLICE | k::SPLICE_DIRECT | k::COPY_FILE_RANGE)
    {
        (e.a2, e.a3)
    } else {
        (e.dev, e.ino)
    }
}

/// The channels of a run's scan (bn-14b9): the connections its records
/// bind, read before the scan, and by the birth of the task, the named
/// FIFOs the `K_FIFO` records since its last other record named.
#[derive(Default)]
struct Channels {
    peers: Peers,
    fifo: BTreeMap<u64, Vec<(u64, u64)>>,
}

/// One event record: its run and number, and its meaning.
///
/// A stacked record is judged like any other, so an unknown leaves the
/// run incomplete; its violations wait for the next unstacked effect of
/// the same task. A waiting violation that effect pairs (the same rule
/// violated, on its object or on the upper inode the sensor named for it)
/// is the same effect and is not listed again; the others are listed.
#[expect(
    clippy::too_many_arguments,
    reason = "the scan's state, passed by parts"
)]
fn check_event(
    r: &journal::Record,
    open: Option<&OpenRecord>,
    judge: &mut Option<&mut Judge>,
    seqs: &mut Vec<u64>,
    why: &mut Reasons,
    stacked: &mut Stacked,
    channels: &mut Channels,
    findings: &mut Vec<Finding>,
    moves: &mut Moves,
) {
    let Some(e) = SensorRecord::decode(&r.payload) else {
        why.why(Reason::BadPayload(Kind::Event));
        return;
    };
    if open.is_some_and(|o| (e.epoch, e.run) != (o.epoch, o.slot)) {
        why.why(Reason::ForeignEvent);
    }
    if e.kind == k::SK_RELEASE {
        release(&e, judge, channels);
        return;
    }
    seqs.push(e.seq);
    if e.kind == k::HELPER_WRITE {
        helper_write(r, &e, judge, why, findings);
        return;
    }
    if let Some(j) = judge.as_deref() {
        channels.peers.decide(&e, j);
    }
    if e.kind == k::OVL_UPPER {
        if !e.stacked() {
            stacked
                .uppers
                .entry(e.birth)
                .or_default()
                .push((e.a1, e.a2));
        }
        return;
    }
    // A call that moved bytes through a named FIFO: each such FIFO is
    // judged by the K_FIFO record of it just before the call's record.
    let fifo_seen = if e.kind == k::FIFO {
        channels
            .fifo
            .entry(e.birth)
            .or_default()
            .push((e.dev, e.ino));
        Vec::new()
    } else {
        channels.fifo.remove(&e.birth).unwrap_or_default()
    };
    if named_fifo_ends(&e)
        .iter()
        .any(|end| !fifo_seen.contains(end))
    {
        why.why(Reason::NamedFifo);
    }
    if let Some(mode) = udp_unqualified(&e) {
        why.why(Reason::UdpMode(mode));
    }
    if let Some(note) = note_reason(&e) {
        why.why(note);
    }
    // The upper inodes named for this record, which is the next own
    // record of its task.
    let uppers = if e.stacked() {
        Vec::new()
    } else {
        stacked.uppers.remove(&e.birth).unwrap_or_default()
    };
    let meaning = channels
        .peers
        .effect_of(&e)
        .map_or_else(|| effect_of(&e), Meaning::Effect);
    let mut outcome = None;
    match meaning {
        Meaning::Effect(effect) => {
            if let Some(j) = judge.as_deref_mut() {
                let mut found = Vec::new();
                outcome = judge_event(r.jseq, &e, effect, j, why, &mut found)
                    .first()
                    .copied();
                if e.stacked() {
                    stacked.pending.entry(e.birth).or_default().extend(found);
                } else {
                    let inner = stacked.pending.remove(&e.birth).unwrap_or_default();
                    let paired = |f: &Finding| {
                        let object = finding_object(f);
                        found.iter().any(|o| {
                            o.decision.rule == f.decision.rule
                                && (object == finding_object(o) || uppers.contains(&object))
                        })
                    };
                    findings.extend(inner.into_iter().filter(|f| !paired(f)));
                    findings.extend(found);
                }
            }
        }
        Meaning::Incident => why.why(Reason::Incident(e.kind)),
        Meaning::Untranslated => why.why(Reason::Untranslated(e.kind)),
        Meaning::Note => {}
    }
    if e.kind == k::CGROUP_ATTACH {
        moves.add(Move {
            jseq: r.jseq,
            event: e,
            judged: move_judged(&e, outcome),
        });
    }
}

/// The reason a record that only notes what no hook saw makes its run
/// incomplete: a send through no hooked function (bn-sfo4), a use of
/// `io_uring`, or memory a policy run shared from before its enrollment
/// (bn-3r89).
fn note_reason(e: &SensorRecord) -> Option<Reason> {
    match e.kind {
        k::SEND_UNHOOKED => Some(Reason::UnhookedSend(unhooked_protocol(e))),
        k::IO_URING => Some(Reason::UnhookedIoUring(io_uring_use(e))),
        k::SHARED_MEMORY => Some(Reason::SharedMemory(shared_memory_use(e))),
        _ => None,
    }
}

/// A registered helper's write (`K_HELPER_WRITE`, bn-285i): the ledger
/// line it wrote, judged under `spend.target` when the record holds it
/// whole; otherwise `HELPER-UNREADABLE`, and the judge cannot decide it.
fn helper_write(
    r: &journal::Record,
    e: &SensorRecord,
    judge: &mut Option<&mut Judge>,
    why: &mut Reasons,
    findings: &mut Vec<Finding>,
) {
    let line = helper_line(e, &r.payload);
    if line.is_none() {
        why.why(Reason::HelperUnreadable);
    }
    let effect = Effect::Ledger {
        line: line.and_then(Ledger::parse),
        whole: line.is_some(),
        result: e.ret,
    };
    if let Some(j) = judge.as_deref_mut() {
        judge_event(r.jseq, e, effect, j, why, findings);
    }
}

/// How a cgroup move record was judged, from the judge's outcome (`None`
/// when no judge judged it).
const fn move_judged(e: &SensorRecord, outcome: Option<Outcome>) -> MoveJudged {
    if e.a1 & CG_OTHER_HIERARCHY != 0 {
        return MoveJudged::OtherHierarchy;
    }
    if e.a1 & CG_NONE_MOVED != 0 {
        return MoveJudged::NoneMoved;
    }
    match outcome {
        None => MoveJudged::Unjudged,
        Some(Outcome::Violation) => MoveJudged::Departure,
        Some(Outcome::Permitted) if e.dev == e.ino => MoveJudged::Stay,
        Some(Outcome::Permitted) => MoveJudged::Return,
        Some(Outcome::NoEffect | Outcome::Unknown(_)) => MoveJudged::Unknown,
    }
}

/// A socket's release (`K_SK_RELEASE`, bn-1wy5): the connection serial it
/// held (`a1`) leaves the table, and the Unix socket a run task created
/// (`a2`, with its identity in `dev` and `ino`) the judge's budget
/// ([`Effect::Released`]). A memfd's release (bn-1774) is the same record
/// with its instance and identity and no serial. It has no sequence number and is not one of the
/// run's effects: the sensor writes it wherever the socket is destroyed,
/// maybe after the run's last task, and the collector admits it outside the
/// run's numbers. No send can name the serial after it (the send's record
/// is written in the system call, which holds the socket), and a Unix peer
/// a binding named was decided at that binding ([`Peers::decide`]); so a
/// release only lets go, and one that is lost leaves the entry.
fn release(e: &SensorRecord, judge: &mut Option<&mut Judge>, channels: &mut Channels) {
    if e.a1 != 0 {
        channels.peers.forget(e.a1);
    }
    if e.a2 != 0
        && let Some(j) = judge.as_deref_mut()
    {
        j.judge(&Record {
            time: e.ts,
            effect: Effect::Released {
                object: Some(ObjectId {
                    sb: e.dev,
                    ino: e.ino,
                }),
                instance: Some(e.a2),
            },
        });
    }
}

/// The evaluator's judging of events, one admitted event at a time.
///
/// The response acts on a run's first violation while the run is live
/// (bn-1yt3). It is the code [`evaluate_journal`] runs for each event
/// ([`check_event`]), with its own copy of the run's judge, so it finds
/// what the evaluator finds in the same events.
///
/// The evaluator reads every connection record of the journal before it
/// judges a send. The sensor writes a connection's record before the
/// socket holds its serial, and one ring carries both in the order they
/// were reserved, so a send never comes before the record of its
/// connection; but that record may be lost (the ring full), and then the
/// send names a serial no record binds. Such a send is held, not judged,
/// and is judged if a record binds its serial (review th-3ifjhc): a send
/// judged with no peer is only unknown, and would never be a violation
/// here while the verdict finds one. A send whose binding never comes
/// stays held; the evaluator judges it unknown, and the run is
/// incomplete. At most [`MAX_HELD`] sends are held; past them the
/// detector says it has overflowed ([`Detector::overflowed`]), and the
/// service makes the run incomplete. A lost record does not end a run,
/// since the loss may be another run's (the user's decision of
/// 2026-12-14, review S1 of bn-1yt3).
///
/// The detector judges every admitted event, after the journal's bound
/// too, so its connection table is capped at [`MAX_PEERS`] serials (review
/// F1 of bn-1yt3). A datagram's serial lives only until its send: the
/// sensor keeps it for the thread from `unix_may_send` to the send's exit,
/// and no later record names it. The detector mirrors that, by thread: a
/// `K_UNIX_MAY_SEND` replaces the thread's pending serial (0 clears it),
/// a `K_UNIX_DGRAM` clears it once judged, and the serial replaced or
/// cleared leaves the table. A connection's serial lives as long as its
/// socket, whose release (`K_SK_RELEASE`, bn-1wy5) lets it go, so the
/// table holds live connections; past the cap (more live connections, or
/// releases lost) the table evicts the least recently used one (bound or
/// sent on longest ago) and remembers the highest serial it evicted
/// (review B1 of bn-1yt3). A send
/// that had an effect and names a serial the table lacks at or below that
/// mark cannot be judged live: its binding may be one evicted. The
/// detector says so ([`Detector::unjudged`]), and the service ends the run
/// as at a violation (fail closed: review th-1dwr1k). A serial above the
/// mark that the table lacks is a lost record's, held as above; so is one
/// at or below it with sends held already, which was never in the table
/// (review FN1 of bn-1yt3). The verdict is still the evaluator's, from the
/// journal.
///
/// A stacked filesystem's violation counts as found at once: the
/// evaluator lists it, or the same violation of the task's next call.
pub struct Detector {
    judge: Judge,
    stacked: Stacked,
    channels: Channels,
    events: u64,
    /// Sends waiting for a record to bind their serial, by serial.
    held: BTreeMap<u64, Vec<Vec<u8>>>,
    /// How many sends are held.
    held_len: usize,
    /// A send was not held, because [`MAX_HELD`] were.
    overflowed: bool,
    /// By thread (the sensor's key: its thread group << 32 | its PID), the
    /// serial its last `unix_may_send` was given, until its datagram's
    /// record.
    pending: BTreeMap<u64, u64>,
    /// The first send that could not be judged live.
    unjudged: Option<Unjudged>,
    /// The detector's defect, in tests ([`Plant`]).
    plant: Plant,
}

/// A planted defect of a [`Detector`], for the tests that must catch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plant {
    /// None: the service's detector.
    None,
    /// Sends are judged at once, never held (the detector before
    /// th-3ifjhc).
    Unheld,
    /// A datagram's serial stays in the table after its send.
    Unfreed,
    /// The first eviction is unjudged, as when the table refused past its
    /// cap (b5be4d78).
    EndsAtFill,
    /// No mark: a send on an evicted serial is held as a lost record's.
    Unmarked,
}

/// A send the live detector could not judge ([`Detector::unjudged`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unjudged {
    /// The send's record.
    pub event: SensorRecord,
    /// The highest serial the table had evicted.
    pub mark: u64,
}

/// The most sends a [`Detector`] holds.
pub const MAX_HELD: usize = 4096;

/// The most connections' serials a [`Detector`] keeps: about 14 MiB of a
/// run's (some 213 bytes a peer), and the order of their use.
pub const MAX_PEERS: usize = 65_536;

/// The most threads' pending datagram serials a [`Detector`] keeps.
///
/// The sensor's own map (`unix_peer`) keeps no more for every run. Past
/// it the entry of the lowest thread key (thread group << 32 | PID) is
/// let go, not the oldest, and its serial ages out of the table (review
/// FN2 of bn-1yt3).
pub const MAX_PENDING: usize = 4096;

impl std::fmt::Debug for Detector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Detector")
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

/// Whether the send `e` had an effect, as the judge reads its result: a
/// Unix datagram that returned 0 or more, any other send that sent bytes.
const fn moved(e: &SensorRecord) -> bool {
    if e.kind == k::UNIX_DGRAM {
        e.ret >= 0
    } else {
        e.ret > 0
    }
}

impl Detector {
    /// A detector judging by `judge`.
    #[must_use]
    pub fn new(judge: Judge) -> Self {
        Self {
            judge,
            stacked: Stacked::default(),
            channels: Channels {
                peers: Peers::capped(MAX_PEERS),
                fifo: BTreeMap::new(),
            },
            events: 0,
            held: BTreeMap::new(),
            held_len: 0,
            overflowed: false,
            pending: BTreeMap::new(),
            unjudged: None,
            plant: Plant::None,
        }
    }

    /// The plant: a detector that judges a send at once, with the peers
    /// seen so far, as the first one did.
    #[cfg(test)]
    pub(crate) fn unheld(judge: Judge) -> Self {
        Self {
            plant: Plant::Unheld,
            ..Self::new(judge)
        }
    }

    /// The plant: a detector whose connection table has no bound, as the
    /// first one's (review F1).
    #[cfg(test)]
    pub(crate) fn unbounded(judge: Judge) -> Self {
        let mut d = Self::new(judge);
        d.channels.peers = Peers::default();
        d
    }

    /// The plant: a detector that keeps a datagram's serial after its send
    /// (review B1, step 1.1 undone).
    #[cfg(test)]
    pub(crate) fn unfreed(judge: Judge) -> Self {
        Self {
            plant: Plant::Unfreed,
            ..Self::new(judge)
        }
    }

    /// The plant: a detector that cannot judge the run once its table is
    /// full, as b5be4d78's (review B1).
    #[cfg(test)]
    pub(crate) fn ending_at_fill(judge: Judge) -> Self {
        Self {
            plant: Plant::EndsAtFill,
            ..Self::new(judge)
        }
    }

    /// The plant: a detector with no mark, which holds a send on an
    /// evicted serial as on a lost one (review B1, step 1.3 undone).
    #[cfg(test)]
    pub(crate) fn unmarked(judge: Judge) -> Self {
        Self {
            plant: Plant::Unmarked,
            ..Self::new(judge)
        }
    }

    /// Whether a send could not be held ([`MAX_HELD`]): a judgement may
    /// have been missed live, on a connection whose record was lost.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The first send that had an effect on a serial the table may have
    /// evicted: the detector cannot judge the run from then on.
    #[must_use]
    pub const fn unjudged(&self) -> Option<&Unjudged> {
        self.unjudged.as_ref()
    }

    /// How many connections' serials the detector keeps.
    #[must_use]
    pub fn peers(&self) -> usize {
        self.channels.peers.len()
    }

    /// How many serials the detector's table evicted.
    #[must_use]
    pub const fn evicted(&self) -> u64 {
        self.channels.peers.evicted()
    }

    /// How many sends wait for their serial's binding.
    #[must_use]
    pub const fn held(&self) -> usize {
        self.held_len
    }

    /// How many objects the run created the detector's judge holds: the
    /// creation budget's use (bn-1wy5).
    #[must_use]
    pub fn created_objects(&self) -> usize {
        self.judge.created_objects()
    }

    /// Judges one event, the sensor's record as the collector admitted it,
    /// and the sends it binds the serial of; the first violation found, if
    /// one is. A finding's `jseq` counts the events judged, not the
    /// journal's records. A send that cannot be judged is not a finding:
    /// [`Detector::unjudged`] holds it.
    pub fn event(&mut self, payload: &[u8]) -> Option<Finding> {
        let e = SensorRecord::decode(payload)?;
        self.channels.peers.add(&e);
        if self.plant == Plant::EndsAtFill
            && self.channels.peers.evicted() > 0
            && self.unjudged.is_none()
        {
            self.unjudged = Some(Unjudged {
                event: e,
                mark: self.channels.peers.mark(),
            });
        }
        if e.kind == k::UNIX_MAY_SEND && self.plant != Plant::Unfreed {
            self.pend(&e);
        }
        let send = matches!(e.kind, k::TCP | k::UNIX_STREAM | k::UNIX_DGRAM);
        if send && e.a2 != 0 && !self.channels.peers.knows(e.a2) {
            let mark = self.channels.peers.mark();
            // A serial with sends held already was never in the table: a
            // send is held only on a serial above the mark that the table
            // lacks, its binding releases the held sends, and an eviction
            // moves the mark past the serial. So it is a lost record's
            // whatever the mark, and its send is held too, not unjudged
            // (review FN1 of bn-1yt3).
            if self.plant != Plant::Unmarked && e.a2 <= mark && !self.held.contains_key(&e.a2) {
                if moved(&e) && self.unjudged.is_none() {
                    self.unjudged = Some(Unjudged { event: e, mark });
                }
                self.sent(&e);
                return None;
            }
            if self.plant != Plant::Unheld {
                if self.held_len < MAX_HELD {
                    self.held.entry(e.a2).or_default().push(payload.to_vec());
                    self.held_len += 1;
                } else {
                    self.overflowed = true;
                }
                self.sent(&e);
                return None;
            }
        }
        let found = self.judge_one(&e, payload);
        self.sent(&e);
        if found.is_some() {
            return found;
        }
        let serial = Peer::of(&e).map(|(s, _)| s)?;
        let sends = self.held.remove(&serial)?;
        self.held_len -= sends.len();
        sends.into_iter().find_map(|p| {
            let e = SensorRecord::decode(&p)?;
            let found = self.judge_one(&e, &p);
            self.sent(&e);
            found
        })
    }

    /// A `K_UNIX_MAY_SEND` of a thread: its serial (`a3`) replaces the
    /// thread's pending one, which leaves the table, as the sensor's map
    /// entry is replaced.
    fn pend(&mut self, e: &SensorRecord) {
        let thread = u64::from(e.tgid) << 32 | u64::from(e.pid);
        let old = if e.a3 == 0 {
            self.pending.remove(&thread)
        } else {
            if !self.pending.contains_key(&thread) && self.pending.len() >= MAX_PENDING {
                self.pending.pop_first();
            }
            self.pending.insert(thread, e.a3)
        };
        if let Some(old) = old.filter(|&o| o != 0 && o != e.a3) {
            self.channels.peers.forget(old);
        }
    }

    /// After the send `e` was judged, held or found unjudged: its serial
    /// was used. A datagram's serial, and the thread's pending one, leave
    /// the table, since no later record names them.
    fn sent(&mut self, e: &SensorRecord) {
        if e.kind == k::UNIX_DGRAM && self.plant != Plant::Unfreed {
            if e.a2 != 0 {
                self.channels.peers.forget(e.a2);
            }
            let thread = u64::from(e.tgid) << 32 | u64::from(e.pid);
            if let Some(p) = self.pending.remove(&thread).filter(|&p| p != e.a2) {
                self.channels.peers.forget(p);
            }
        } else if matches!(e.kind, k::TCP | k::UNIX_STREAM | k::UNIX_DGRAM) && e.a2 != 0 {
            self.channels.peers.touch(e.a2);
        }
    }

    /// Judges `e`, whose record is `payload`, now.
    fn judge_one(&mut self, e: &SensorRecord, payload: &[u8]) -> Option<Finding> {
        let r = journal::Record {
            jseq: self.events,
            run: RunId(0),
            kind: Kind::Event,
            payload: payload.to_vec(),
        };
        self.events += 1;
        let pending = |s: &Stacked| s.pending.get(&e.birth).map_or(0, Vec::len);
        let before = pending(&self.stacked);
        let (mut why, mut seqs, mut found) = (Reasons::default(), Vec::new(), Vec::new());
        check_event(
            &r,
            None,
            &mut Some(&mut self.judge),
            &mut seqs,
            &mut why,
            &mut self.stacked,
            &mut self.channels,
            &mut found,
            &mut Moves::default(),
        );
        if let Some(f) = found.into_iter().next() {
            return Some(f);
        }
        (pending(&self.stacked) > before)
            .then(|| {
                self.stacked
                    .pending
                    .get(&e.birth)
                    .and_then(|p| p.last().cloned())
            })
            .flatten()
    }
}

/// The rules on the journal's own bytes.
fn check_journal(
    run: RunId,
    bytes: &[u8],
    judge: &mut Option<&mut Judge>,
    why: &mut Reasons,
    findings: &mut Vec<Finding>,
    response: &mut Response,
    moves: &mut Moves,
) {
    let scan = journal::scan(bytes, run);
    let ends_closed = scan.records.last().is_some_and(|r| r.kind == Kind::Close);
    if scan.tail_len > 0 {
        why.why(if ends_closed {
            Reason::BytesAfterClose(scan.tail_len)
        } else {
            Reason::Torn {
                defect: scan.defect,
                tail: scan.tail_len,
            }
        });
    }
    let open = first_open(&scan.records, why);
    let mut seqs = Vec::new();
    let mut first: Option<Snapshot> = None;
    let mut last: Option<Snapshot> = None;
    let mut fence = None;
    let mut closed = false;
    let mut stacked = Stacked::default();
    let events: Vec<SensorRecord> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload))
        .collect();
    let mut channels = Channels {
        peers: Peers::of(&events),
        fifo: BTreeMap::new(),
    };
    for (k, r) in scan.records.iter().enumerate() {
        if closed {
            why.why(Reason::AfterClose(r.kind));
        }
        match r.kind {
            Kind::Open if k > 0 => why.why(Reason::ExtraOpen),
            Kind::Open | Kind::End => {}
            Kind::Event => check_event(
                r,
                open.as_ref(),
                judge,
                &mut seqs,
                why,
                &mut stacked,
                &mut channels,
                findings,
                moves,
            ),
            Kind::Counters => {
                let Some(c) = Snapshot::decode(&r.payload) else {
                    why.why(Reason::BadPayload(Kind::Counters));
                    continue;
                };
                if let Some(o) = &open {
                    check_snapshot(&c, first.as_ref(), last.as_ref(), o, why);
                }
                first.get_or_insert(c);
                last = Some(c);
            }
            Kind::Gap => why.why(Reason::Gap(r.gap().map(|g| g.reason.0))),
            Kind::Isolate => why.why(Reason::Isolate),
            Kind::Resume => why.why(Reason::Resume),
            Kind::EpochLost => why.why(Reason::EpochLost),
            Kind::Stop if r.payload == journal::STOP_ENDED => why.why(Reason::Stopped),
            Kind::Stop if r.payload == journal::STOP_UNJUDGED => {
                why.why(Reason::Stopped);
                why.why(Reason::StopUnjudged);
            }
            Kind::Stop => why.why(Reason::Stop),
            Kind::Reject => why.why(Reason::Reject),
            Kind::HelperUnreadable => why.why(Reason::HelperUnreadable),
            Kind::JournalFail => why.why(Reason::JournalFail),
            Kind::Respond => response.add(&r.payload),
            Kind::Close => {
                closed = true;
                fence = check_close(r, open.as_ref(), why);
            }
        }
    }
    // Stacked violations no later call of their task accounted for.
    findings.extend(stacked.pending.into_values().flatten());
    findings.sort_by_key(|f| f.jseq);
    if !closed {
        why.why(Reason::NoClose);
    }
    // A run with no policy (one admitted with ADMIT) claims no boundary,
    // and the sensor sees no store through a mapping: memory it shares with
    // a process outside it, from before its admission, lets that process
    // act for it with no record of the run's, as an io_uring ring of the
    // outside process's polled from that memory does (bn-3r89, review
    // th-3swj09). So it never reads clean, whatever its records. Its
    // journal says so (the service's OPEN), so a caller that judges it under
    // a policy, an empty one included, gets the same (the independent
    // review's finding 6).
    if judge.is_none() || open.as_ref().is_some_and(|o| o.admit) {
        why.why(Reason::NoPolicy);
    }
    if let Some(o) = &open {
        check_sequence(o, &seqs, fence.as_ref(), last.as_ref(), why);
    }
}

// ---- reading the disk ----

/// The error number of `e` (`EIO` when it has none).
fn errno(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Reads a regular file without following a link or blocking on a FIFO,
/// up to [`MAX_JOURNAL_BYTES`]; `EFBIG` past that, `EINVAL` for anything
/// but a regular file.
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, i32> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| errno(&e))?;
    let m = f.metadata().map_err(|e| errno(&e))?;
    if !m.file_type().is_file() {
        return Err(libc::EINVAL);
    }
    if m.len() > MAX_JOURNAL_BYTES {
        return Err(libc::EFBIG);
    }
    let mut bytes = Vec::new();
    f.take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| errno(&e))?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(libc::EFBIG);
    }
    Ok(bytes)
}

fn journal_name(run: RunId) -> String {
    format!("run-{run}.journal")
}

fn late_name(run: RunId) -> String {
    format!("run-{run}.late")
}

/// The run a journal directory entry belongs to, if it is a journal, a
/// late marker or a registration (bn-2g38) by name.
fn run_of_entry(name: &[u8]) -> Option<RunId> {
    let rest = name.strip_prefix(b"run-")?;
    let id = rest
        .strip_suffix(b".journal")
        .or_else(|| rest.strip_suffix(b".late"))
        .or_else(|| rest.strip_suffix(b".reg"))?;
    parse_run_id(id)
}

/// The verdict for `run` from the journal directory `dir` and the parsed
/// status log, judged by `judge`.
#[must_use]
pub fn evaluate_run(dir: &Path, run: RunId, status: &Status, judge: Option<&mut Judge>) -> Verdict {
    let bytes = match read_file(&dir.join(journal_name(run))) {
        Ok(b) => Ok(b),
        Err(libc::ENOENT) => Err(Reason::NoJournal),
        Err(libc::EFBIG) => Err(Reason::TooLarge),
        Err(errno) => Err(Reason::Unreadable {
            what: "journal",
            errno,
        }),
    };
    let late = match std::fs::symlink_metadata(dir.join(late_name(run))) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Reason::Unreadable {
            what: "late marker",
            errno: errno(&e),
        }),
    };
    evaluate_journal(
        run,
        bytes.as_deref().map_err(Clone::clone),
        late,
        status,
        judge,
    )
}

/// A verdict for every run of the journal directory `dir`.
///
/// The runs are each one `registered` names, each with a journal, a late
/// marker or a registration ([`super::registry`]) in `dir`, and each the
/// status log at `status_log` names. So a run registered and never
/// journaled is reported, incomplete (no journal).
/// `judge_for` gives each run's judge, or `None` when there is no policy
/// for it.
///
/// A directory that cannot be listed leaves every run incomplete.
#[must_use]
pub fn evaluate(
    dir: &Path,
    status_log: &Path,
    registered: &[RunId],
    mut judge_for: impl FnMut(RunId) -> Option<Judge>,
) -> Vec<Verdict> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut status = Status::read(status_log);
    let mut runs: BTreeSet<RunId> = registered.iter().copied().collect();
    runs.extend(status.runs());
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for e in entries {
                match e {
                    Ok(e) => runs.extend(run_of_entry(e.file_name().as_bytes())),
                    Err(e) => status.doubt.push(Reason::Unreadable {
                        what: "journal directory",
                        errno: errno(&e),
                    }),
                }
            }
        }
        Err(e) => status.doubt.push(Reason::Unreadable {
            what: "journal directory",
            errno: errno(&e),
        }),
    }
    runs.into_iter()
        .map(|run| {
            let mut judge = judge_for(run);
            evaluate_run(dir, run, &status, judge.as_mut())
        })
        .collect()
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
pub(super) mod tests;
