//! Admission: the observer service's shared and operator sockets, and the
//! decision on each request (docs/sandbox-plan.md 14.15, 14.17; S09;
//! bn-j1by).
//!
//! **Sockets.** The service binds them as root, before its drop
//! ([`Listeners::bind`]), since an operator's socket directory (mode 0700,
//! the operator's) is out of the service UID's reach afterwards. It accepts
//! nothing until it has told the service manager `READY=1`: until then a
//! connection waits in the listen backlog, unanswered.
//!
//! - The shared socket, `shared/admit.sock` in the runtime directory (the
//!   service's, mode 0666), where the observed-native launcher enrolls: a
//!   pool of 16 connections, at most 4 for one peer UID, and an operators'
//!   share for connections whose peer UID is a configured operator's: 8
//!   slots, or one for each operator when there are more
//!   ([`PoolRules::for_operators`]) (bn-389u). The peer UID is
//!   `SO_PEERCRED` at accept: a resource hint, never authority. Without
//!   the share, four UIDs holding their 4 each kept every operator out
//!   (bn-389u's first case).
//! - One operator socket per configured operator,
//!   `operator/<uid>/admit.sock` (the operator's, mode 0600, in the
//!   operator's 0700 directory): a pool of 8 with no per-UID cap, since a
//!   connection an operator passes on keeps the operator's `SO_PEERCRED`.
//!
//! When the operators' share or an operator's pool is full, the service
//! first reads what each connection has sent (deciding every complete
//! frame), then evicts a connection without a complete frame: the oldest
//! of the peer UID that holds the most, the new connection counted
//! ([`Evict::LargestHolder`]), so that another operator's connects never
//! evict an operator's last one (bn-389u). The evicted connection is shut
//! for reading first and read once more: an `ADMIT` frame sent before is
//! decided (an `ENROLL` one is refused undecided, [`decided_at_eviction`]),
//! and a sender whose frame comes after finds its send failing (`EPIPE`)
//! and reads `NO evicted by=…` ([`Refusal::Evicted`], [`refusal_after`]).
//! An operator holding the most can so lose a request whose frame it has
//! not yet sent, to its own processes' connects (bn-3pn8: a flood by the
//! operator's own UID evicted a request 109 µs after its connect).
//!
//! A connection that has not delivered its frame 1 s after accept
//! ([`DEADLINE`], by the monotonic clock) is closed with a status-log line.
//!
//! **Descriptors.** The service raises its soft `RLIMIT_NOFILE` to the
//! hard one at start ([`raise_nofile`]), and refuses a run, `NO
//! descriptors …`, when admitting it would leave fewer descriptors free
//! than its pools' empty slots and [`SPARE_DESCRIPTORS`] need
//! ([`RUN_DESCRIPTORS`] counted for the run). Without that, a run admitted
//! near the limit made a later descriptor fail: an operator's pidfd, which
//! the kernel then drops (`NO no-pidfd`), an accept, or a run's journal,
//! which fails the journals and ends the service (bn-389u).
//!
//! **One frame per connection.** A request is one message: the bytes
//! `ADMIT <label>\n` ([`parse_frame`]) with exactly one descriptor passed by
//! `SCM_RIGHTS`, a pidfd of the run's root, parked by its launcher. A
//! malformed or partial frame (the first message on the connection not
//! being one whole frame), a truncated control message or a second
//! descriptor closes the connection; so does the reply to a frame, so no
//! second frame is ever read.
//!
//! **Identity, per message.** The sender is who the `recvmsg` that carried
//! the frame says: its `SCM_CREDENTIALS` and its `SCM_PIDFD`, both of which
//! the kernel attaches (`SO_PASSCRED`, `SO_PASSPIDFD`); nothing from an
//! earlier message or from the connection is kept. The decision, at once
//! (no delay):
//!
//! 1. the journals have not failed ([`super::journal::Journals::failure`]):
//!    once they have, every new run is refused, and the service ends;
//! 2. the credentials' UID is a configured operator's;
//! 3. no thread of the sender's process has an origin in the sensor
//!    ([`group_origin`]: `SCM_PIDFD` names the thread-group leader, whichever
//!    thread sent): a lookup error other than `ENOENT` refuses, and
//!    `ENOENT` counts as "no run" only when the pidfd still shows a live
//!    task after the lookup (an exited task has no origin either);
//! 4. the root is a pidfd of a live task whose real, effective, saved and
//!    filesystem UIDs are all the sender's (an operator enrolls only a
//!    process that it already controls), and that leads its thread group
//!    and has no other thread, so that every task of it carries the run,
//!    and whose memory no process outside its thread group shares (the
//!    sensor's walk, [`respond::flag::MM_SHARED`]; bn-3r89);
//! 5. the root is enrolled on a free slot ([`Origins::enroll`], which also
//!    refuses a root that has an origin already), is checked to be alone
//!    once more, and the run is registered durably
//!    ([`Collector::register`]) and its `ADMIT` status line synced before
//!    the reply `OK`; a journal failure at any point before the reply
//!    makes it `NO journal-failed`.
//!
//! The reply is `OK run=<16 hex> slot=<n>\n` or `NO <reason>\n`. The run
//! ends when its root exits ([`Collector::end`]), and closes when the
//! sensor's live count of the run is 0 ([`Collector::close`]); its slot is
//! released after that.
//!
//! The rules are [`Rules::SERVICE`]: nothing in the service's
//! configuration, command line or environment changes them. The other
//! values a [`Rules`] can hold exist so that tests can build the planted
//! services of S09 and show each check is needed.
//!
//! Status-log lines of admission never carry a `run=` word: the evaluator
//! reads any line naming a run as a defect of that run.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::collect::{CollectError, Collector, Role, Source};
use super::journal::{self, RunId};
use super::judge::{CgroupGrant, Clocks, Judge};
use super::origin::{Disarm, EnrollError, Enrolled, MAX_RUN, Origin, Origins};
use super::respond::{self, Ask, Procedure, Walker};
use super::service::Config;

/// A slot, its root's enrollment, and the run's mapping policy as
/// installed ([`Admission::enroll_free`]).
type Enrolled3 = (u64, Enrolled, Option<super::mappings::Installed>);

/// The file name of each admission socket in its directory.
pub const SOCKET: &str = "admit.sock";

/// The longest frame, newline included: room for `ENROLL`, the longest
/// label and a policy digest.
pub const MAX_FRAME: usize = 128;

/// The descriptors an `ENROLL` frame carries.
///
/// In order: the root's pidfd, the run's cgroup directory, its
/// `cgroup.freeze`, its `cgroup.kill`, and the sealed policy document
/// ([`super::policy`]). An `ENROLL … helper` frame carries one more, last:
/// a pidfd of the run's pass broker, which the service registers as the
/// run's helper (bn-285i).
pub const ENROLL_RIGHTS: usize = 5;

/// The longest label.
pub const MAX_LABEL: usize = 32;

/// How long a connection may take to deliver its frame after accept.
pub const DEADLINE: Duration = Duration::from_secs(1);

/// The listen backlog of each socket.
pub const BACKLOG: i32 = 16;

/// The first slot admission enrolls on: slot 1 is the service's probe
/// ([`super::service::PROBE_SLOT`]).
pub const FIRST_SLOT: u64 = 2;

/// `SO_PASSPIDFD` (Linux 6.5).
const SO_PASSPIDFD: libc::c_int = 76;
/// `SO_PEERPIDFD` (Linux 6.5).
const SO_PEERPIDFD: libc::c_int = 77;
/// `SCM_PIDFD` (Linux 6.5).
const SCM_PIDFD: libc::c_int = 4;

/// Accepts tried on one socket in one turn.
const ACCEPTS_PER_TURN: usize = 64;

/// Status-log lines written per socket, kind and reason; past these the
/// events are counted, and the counts written when the service stops.
const LINES_PER_REASON: u32 = 5;

/// Where a request's identity comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// The `recvmsg` that carried the frame: its `SCM_CREDENTIALS` and
    /// `SCM_PIDFD`. The service's rule.
    Message,
    /// The first message on the connection, kept; a malformed frame does
    /// not close the connection (S09's planted `stickycred`).
    FirstMessage,
    /// The connection's `SO_PEERCRED` and `SO_PEERPIDFD` at accept (S09's
    /// planted `peercred`).
    PeerCred,
}

/// Which connection a full pool evicts for a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evict {
    /// The oldest: a planted service's rule (bn-389u).
    ///
    /// Another operator's connects then evict a genuine operator
    /// connection before its frame is read.
    Oldest,
    /// The oldest of the peer UID that holds the most (bn-389u).
    ///
    /// The new connection is counted for its own UID, and its own UID is
    /// chosen first when it is one of those. So one UID's connects evict
    /// only its own connections once it holds the most, never another
    /// UID's last one; with one UID this is [`Evict::Oldest`].
    LargestHolder,
}

/// One socket's connection pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolRules {
    /// Connections held at once.
    pub slots: usize,
    /// The most connections one peer UID (`SO_PEERCRED`) may hold.
    pub per_uid: Option<usize>,
    /// When the pool is full, evict a connection without a complete frame,
    /// chosen so, after reading what each has sent; `None`: a new
    /// connection is closed at accept.
    pub evict: Option<Evict>,
    /// A connection without its frame this long after accept is closed.
    pub deadline: Option<Duration>,
    /// Slots for each configured operator, when that is more than
    /// [`PoolRules::slots`] ([`PoolRules::for_operators`]; review
    /// th-1gn3wb of bn-389u).
    pub slots_per_operator: usize,
}

impl PoolRules {
    /// These rules for a service with `operators` configured operators:
    /// [`PoolRules::slots`], or [`PoolRules::slots_per_operator`] for each
    /// operator when that is more.
    ///
    /// The operators' share needs a slot for each operator (review
    /// th-1gn3wb of bn-389u). Under [`Evict::LargestHolder`], a full pool
    /// of at least as many slots as the UIDs that may take one never
    /// evicts, for another UID's connect, the connection of a UID that
    /// holds only one: a newcomer whose UID holds one already counts two
    /// and is a largest holder, so it evicts its own; one whose UID holds
    /// none finds the slots held by fewer UIDs than there are slots, so
    /// some UID holds two or more. With fewer slots than operators, each
    /// operator holding one, a further operator's connect evicted the
    /// oldest of them, a genuine request.
    #[must_use]
    pub const fn for_operators(self, operators: usize) -> Self {
        let per = self.slots_per_operator.saturating_mul(operators);
        Self {
            slots: if per > self.slots { per } else { self.slots },
            ..self
        }
    }
}

/// The admission rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Where the identity comes from.
    pub identity: Identity,
    /// Refuse a sender with an origin, or whose origin cannot be looked up.
    pub origin: bool,
    /// Count `ENOENT` as "no run" only for a sender still live.
    pub alive: bool,
    /// Admit only a root that is a thread-group leader with no other
    /// thread, before and after its enrollment.
    pub leader: bool,
    /// The shared socket's pool, for connections whose peer UID is no
    /// operator's (all of them when [`Rules::shared_operators`] is
    /// `None`).
    pub shared: PoolRules,
    /// The shared socket's share for connections whose peer UID
    /// (`SO_PEERCRED` at accept) is an operator's (bn-389u); `None`: they
    /// take slots of [`Rules::shared`] (a planted service).
    pub shared_operators: Option<PoolRules>,
    /// Each operator socket's pool; `None`: no operator sockets.
    pub operator: Option<PoolRules>,
    /// Refuse a run that would leave fewer descriptors free than the
    /// pools' connections need and this many more
    /// ([`Refusal::Descriptors`], bn-389u); `None`: a planted service
    /// that admits until the kernel refuses a descriptor.
    pub spare_descriptors: Option<u64>,
}

impl Rules {
    /// The service's rules (plan 14.15, 14.17).
    pub const SERVICE: Self = Self {
        identity: Identity::Message,
        origin: true,
        alive: true,
        leader: true,
        shared: PoolRules {
            slots: 16,
            per_uid: Some(4),
            evict: None,
            deadline: Some(DEADLINE),
            slots_per_operator: 0,
        },
        shared_operators: Some(PoolRules {
            slots: 8,
            per_uid: None,
            evict: Some(Evict::LargestHolder),
            deadline: Some(DEADLINE),
            slots_per_operator: 1,
        }),
        operator: Some(PoolRules {
            slots: 8,
            per_uid: None,
            evict: Some(Evict::LargestHolder),
            deadline: Some(DEADLINE),
            slots_per_operator: 0,
        }),
        spare_descriptors: Some(SPARE_DESCRIPTORS),
    };
}

/// Descriptors one more run needs free (bn-389u).
///
/// The root's pidfd and the run's journal; an observed run's cgroup
/// directory, `cgroup.freeze`, `cgroup.kill` and launcher connection; and
/// two to spare.
pub const RUN_DESCRIPTORS: u64 = 8;

/// Descriptors kept free beyond the pools' connections (bn-389u).
///
/// So that what the service must open while serving never fails for want
/// of one: a message's (up to six passed and a pidfd), an accept, and what
/// a turn opens (a response's walk, a verdict, a journal's mark, a status
/// line's reopening).
pub const SPARE_DESCRIPTORS: u64 = 64;

// ---- frames and replies ----

/// Why a message is not a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// Longer than [`MAX_FRAME`].
    Oversize,
    /// Does not begin with `ADMIT `.
    Verb,
    /// Does not end with its only newline.
    Newline,
    /// The label is empty, longer than [`MAX_LABEL`], or has a byte other
    /// than `A-Z a-z 0-9 _ . -`.
    Label,
    /// The control message was truncated.
    Control,
    /// No descriptor, or more than one, was passed with it (`ENROLL`:
    /// not exactly [`ENROLL_RIGHTS`]).
    Root,
    /// An `ENROLL` frame's policy digest is not 64 lower-case hex digits.
    Policy,
}

impl Malformed {
    /// The reason's word in replies and status lines.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Oversize => "malformed-oversize",
            Self::Verb => "malformed-verb",
            Self::Newline => "malformed-newline",
            Self::Label => "malformed-label",
            Self::Control => "malformed-control",
            Self::Root => "malformed-root",
            Self::Policy => "malformed-policy",
        }
    }
}

/// The label of a frame's bytes, `ADMIT <label>\n`.
///
/// # Errors
///
/// [`Malformed`] for anything else.
pub fn parse_frame(b: &[u8]) -> Result<&str, Malformed> {
    if b.len() > MAX_FRAME {
        return Err(Malformed::Oversize);
    }
    let Some(rest) = b.strip_prefix(b"ADMIT ") else {
        return Err(Malformed::Verb);
    };
    let Some(label) = rest.strip_suffix(b"\n") else {
        return Err(Malformed::Newline);
    };
    if label.contains(&b'\n') {
        return Err(Malformed::Newline);
    }
    if label.is_empty()
        || label.len() > MAX_LABEL
        || !label
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    {
        return Err(Malformed::Label);
    }
    std::str::from_utf8(label).map_err(|_| Malformed::Label)
}

/// A request's frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    /// `ADMIT <label>\n`: the root's pidfd alone.
    Admit {
        /// The label.
        label: &'a str,
    },
    /// `ENROLL <label> <policy digest>[ helper]\n` (bn-1szh): the root's
    /// pidfd, the run's cgroup directory, its `cgroup.freeze` and
    /// `cgroup.kill`, and the policy document, sealed ([`ENROLL_RIGHTS`]);
    /// with `helper`, a pidfd of the run's pass broker as well (bn-285i).
    Enroll {
        /// The label.
        label: &'a str,
        /// The policy document's SHA-256 ([`super::policy::digest`]).
        policy: &'a str,
        /// The frame names a helper, whose pidfd is passed last.
        helper: bool,
    },
}

impl Frame<'_> {
    /// The label.
    #[must_use]
    pub const fn label(&self) -> &str {
        match self {
            Self::Admit { label } | Self::Enroll { label, .. } => label,
        }
    }

    /// The descriptors the frame must carry.
    #[must_use]
    pub const fn rights(&self) -> usize {
        match self {
            Self::Admit { .. } => 1,
            Self::Enroll { helper: true, .. } => ENROLL_RIGHTS + 1,
            Self::Enroll { helper: false, .. } => ENROLL_RIGHTS,
        }
    }
}

/// The frame in `b`: `ADMIT <label>\n` ([`parse_frame`]) or
/// `ENROLL <label> <digest>\n`.
///
/// # Errors
///
/// [`Malformed`] for anything else.
pub fn parse_request(b: &[u8]) -> Result<Frame<'_>, Malformed> {
    if b.len() > MAX_FRAME {
        return Err(Malformed::Oversize);
    }
    if b.starts_with(b"ADMIT ") {
        return parse_frame(b).map(|label| Frame::Admit { label });
    }
    let Some(rest) = b.strip_prefix(b"ENROLL ") else {
        return Err(Malformed::Verb);
    };
    let Some(rest) = rest.strip_suffix(b"\n") else {
        return Err(Malformed::Newline);
    };
    if rest.contains(&b'\n') {
        return Err(Malformed::Newline);
    }
    let text = std::str::from_utf8(rest).map_err(|_| Malformed::Label)?;
    let (text, helper) = text
        .strip_suffix(" helper")
        .map_or((text, false), |t| (t, true));
    let (label, policy) = text.rsplit_once(' ').ok_or(Malformed::Policy)?;
    if !super::policy::is_digest(policy) {
        return Err(Malformed::Policy);
    }
    if label.is_empty()
        || label.len() > MAX_LABEL
        || !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    {
        return Err(Malformed::Label);
    }
    Ok(Frame::Enroll {
        label,
        policy,
        helper,
    })
}

/// A reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// The run was registered.
    Admitted {
        /// Its id.
        run: RunId,
        /// Its sensor slot.
        slot: u64,
    },
    /// An `ENROLL` request's run was registered (bn-1szh).
    Enrolled {
        /// Its id.
        run: RunId,
        /// Its sensor slot.
        slot: u64,
        /// The sensor load's epoch, which every record of the run carries.
        epoch: u64,
        /// The LSM programs of the sensor the service loaded and attached:
        /// the guard's among them. A launcher compares it with the count in
        /// its own copy of the sensor ([`super::load::programs`]).
        lsm: usize,
    },
    /// Refused, with the reason.
    Refused(String),
}

impl Reply {
    /// The reply's bytes.
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::Admitted { run, slot } => format!("OK run={run} slot={slot}\n"),
            Self::Enrolled {
                run,
                slot,
                epoch,
                lsm,
            } => format!("OK run={run} slot={slot} epoch={epoch:016x} lsm={lsm}\n"),
            Self::Refused(why) => format!("NO {why}\n"),
        }
    }

    /// Parses a reply's bytes; `None` when they are not one.
    #[must_use]
    pub fn parse(b: &[u8]) -> Option<Self> {
        let s = std::str::from_utf8(b.strip_suffix(b"\n")?).ok()?;
        if s.contains('\n') {
            return None;
        }
        if let Some(why) = s.strip_prefix("NO ") {
            return (!why.is_empty()).then(|| Self::Refused(why.to_owned()));
        }
        let hex16 = |w: &str| {
            (w.len() == 16 && w.bytes().all(|c| c.is_ascii_hexdigit()))
                .then(|| u64::from_str_radix(w, 16).ok())
                .flatten()
        };
        let digits = |w: &str| {
            (!w.is_empty() && w.bytes().all(|c| c.is_ascii_digit()))
                .then(|| w.parse::<u64>().ok())
                .flatten()
        };
        let rest = s.strip_prefix("OK run=")?;
        let (run, rest) = rest.split_once(" slot=")?;
        let run = RunId(hex16(run)?);
        match rest.split_once(" epoch=") {
            None => Some(Self::Admitted {
                run,
                slot: digits(rest)?,
            }),
            Some((slot, rest)) => {
                let (epoch, lsm) = rest.split_once(" lsm=")?;
                Some(Self::Enrolled {
                    run,
                    slot: digits(slot)?,
                    epoch: hex16(epoch)?,
                    lsm: usize::try_from(digits(lsm)?).ok()?,
                })
            }
        }
    }
}

/// Sends one request on `stream`, `ADMIT <label>\n` with `root` passed by
/// `SCM_RIGHTS` (the kernel adds the sender's credentials and pidfd), and
/// reads the reply. The stream's read timeout bounds the wait.
///
/// # Errors
///
/// When the request cannot be sent, or no whole reply comes before the
/// stream ends: [`io::ErrorKind::UnexpectedEof`] when the service closed
/// it without one. A connection the service evicted before the frame was
/// sent is not an error: its refusal is returned
/// ([`Refusal::Evicted`], [`refusal_after`]).
pub fn request(stream: &UnixStream, label: &str, root: BorrowedFd<'_>) -> io::Result<Reply> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let frame = format!("ADMIT {label}\n");
    let fds = [root.as_raw_fd()];
    let iov = [io::IoSlice::new(frame.as_bytes())];
    let n = match sendmsg::<()>(
        stream.as_raw_fd(),
        &iov,
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    ) {
        Ok(n) => n,
        Err(e) => return refusal_after(stream, io::Error::from(e)),
    };
    if n != frame.len() {
        return Err(io::Error::other("a short send of the frame"));
    }
    read_reply(stream)
}

/// What a request whose send failed with `sent` gets: the service's
/// refusal when one waits to be read, else `sent` (bn-3pn8).
///
/// A connection the service evicts before its frame arrives has been shut
/// for reading first, so the frame's send fails (`EPIPE`) and the frame is
/// never taken; the refusal ([`Refusal::Evicted`]) was sent before the
/// close. Only a refusal is taken here: no frame was sent, so nothing can
/// have been admitted.
///
/// # Errors
///
/// `sent`, when no refusal waits.
pub fn refusal_after(stream: &UnixStream, sent: io::Error) -> io::Result<Reply> {
    if matches!(sent.raw_os_error(), Some(libc::EPIPE | libc::ECONNRESET))
        && let Ok(refused @ Reply::Refused(_)) = read_reply(stream)
    {
        return Ok(refused);
    }
    Err(sent)
}

/// The descriptors of an `ENROLL` request ([`ENROLL_RIGHTS`]).
#[derive(Clone, Copy, Debug)]
pub struct EnrollFds<'a> {
    /// The root's pidfd, parked by its launcher.
    pub root: BorrowedFd<'a>,
    /// The run's cgroup directory.
    pub cgroup: BorrowedFd<'a>,
    /// Its `cgroup.freeze`, open for writing.
    pub freeze: BorrowedFd<'a>,
    /// Its `cgroup.kill`, open for writing.
    pub kill: BorrowedFd<'a>,
    /// The policy document, a sealed memfd.
    pub policy: BorrowedFd<'a>,
    /// A pidfd of the run's pass broker, to register as its helper
    /// (bn-285i); the policy then names the ledger's directory.
    pub helper: Option<BorrowedFd<'a>>,
}

/// Sends one `ENROLL <label> <policy>` request on `stream` with `fds`
/// (the kernel adds the sender's credentials and pidfd), and reads the
/// reply. The stream's read timeout bounds the wait.
///
/// # Errors
///
/// As [`request`].
pub fn enroll(
    stream: &UnixStream,
    label: &str,
    policy: &str,
    fds: EnrollFds<'_>,
) -> io::Result<Reply> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    let frame = if fds.helper.is_some() {
        format!("ENROLL {label} {policy} helper\n")
    } else {
        format!("ENROLL {label} {policy}\n")
    };
    let mut raw = vec![
        fds.root.as_raw_fd(),
        fds.cgroup.as_raw_fd(),
        fds.freeze.as_raw_fd(),
        fds.kill.as_raw_fd(),
        fds.policy.as_raw_fd(),
    ];
    raw.extend(fds.helper.map(|h| h.as_raw_fd()));
    let iov = [io::IoSlice::new(frame.as_bytes())];
    let n = match sendmsg::<()>(
        stream.as_raw_fd(),
        &iov,
        &[ControlMessage::ScmRights(&raw)],
        MsgFlags::MSG_NOSIGNAL,
        None,
    ) {
        Ok(n) => n,
        Err(e) => return refusal_after(stream, io::Error::from(e)),
    };
    if n != frame.len() {
        return Err(io::Error::other("a short send of the frame"));
    }
    read_reply(stream)
}

/// Reads one reply line from `stream`.
///
/// # Errors
///
/// When the stream ends or fails before a whole reply.
pub fn read_reply(mut stream: &UnixStream) -> io::Result<Reply> {
    let mut got = Vec::new();
    let mut b = [0_u8; 128];
    loop {
        let n = stream.read(&mut b)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "the service closed the connection without a reply (got {:?})",
                    String::from_utf8_lossy(&got)
                ),
            ));
        }
        got.extend_from_slice(&b[..n]);
        if got.contains(&b'\n') || got.len() > 256 {
            return Reply::parse(&got).ok_or_else(|| {
                io::Error::other(format!("not a reply: {:?}", String::from_utf8_lossy(&got)))
            });
        }
    }
}

// ---- the decision ----

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The journals have failed.
    JournalFailed,
    /// The service has been told to stop.
    Stopping,
    /// The message carried no credentials.
    NoCredentials,
    /// The credentials' UID is no operator's.
    Uid(u32),
    /// The message carried no pidfd of the sender.
    NoPidfd,
    /// The sender has an origin: it is a task of the run on this slot.
    Enrolled(u64),
    /// The sender's origin could not be looked up.
    OriginLookup(i32),
    /// The sender's task has exited.
    SenderExited,
    /// The root is not a pidfd of a live task of the sender's UID.
    Root(String),
    /// The root could not be enrolled.
    Enroll(String),
    /// The run could not be registered.
    Register(String),
    /// The service takes no `ENROLL` request: it was not started with what
    /// observing a run needs ([`Observing`]).
    NoEnroll,
    /// An `ENROLL` request's policy document is not usable.
    Policy(String),
    /// An `ENROLL` request's cgroup descriptors are not usable.
    Cgroup(String),
    /// The run's cgroup could not be registered with the guard.
    Guard(String),
    /// An observed run has no boundary to record for its response once
    /// its lineage is lost ([`run_boundary`], review th-q0gtf2).
    Boundary(String),
    /// The run's helper (its pass broker, bn-285i) cannot be registered:
    /// it is not a live child of the sender's process of the sender's UID
    /// with no origin, or its threads cannot be marked.
    Helper(String),
    /// One more run would leave the service fewer descriptors than its
    /// reserve ([`Rules::spare_descriptors`], bn-389u): `open` of `limit`
    /// (`RLIMIT_NOFILE`), and `need` the room one more run needs; `open`
    /// is `None` when the service could not count its own.
    Descriptors {
        /// The descriptors open, if known.
        open: Option<u64>,
        /// The soft limit.
        limit: u64,
        /// Free descriptors one more run needs.
        need: u64,
    },
    /// The run's registration or journal could not be opened for want of
    /// a descriptor (`EMFILE`, `ENFILE`): the run is not registered, and
    /// the journals have not failed (bn-389u).
    NoDescriptor(i32),
    /// The run's mapping policy could not be given to the sensor
    /// ([`super::mappings`], bn-314v).
    Mappings(String),
    /// The connection was evicted for a connect by `by` (bn-3pn8), its
    /// request undecided: before its frame arrived, or with an `ENROLL`
    /// frame read and refused at the eviction (bn-3pn8's independent
    /// review, F2).
    Evicted {
        /// Who connected: the same peer UID (its process ID, as the
        /// service sees it at its connect), or another UID.
        by: EvictedBy,
    },
}

/// Who connected when a connection was evicted ([`Refusal::Evicted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvictedBy {
    /// A process of the evicted connection's own peer UID, with this
    /// process ID.
    SameUid(i32),
    /// A process of another UID: another operator's in the operators'
    /// share, or root's. Its UID and process are not said.
    OtherUid,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::JournalFailed => f.write_str("journal-failed"),
            Self::Stopping => f.write_str("stopping"),
            Self::NoCredentials => f.write_str("no-credentials"),
            Self::Uid(u) => write!(f, "uid={u}"),
            Self::NoPidfd => f.write_str("no-pidfd"),
            Self::Enrolled(slot) => write!(f, "enrolled slot={slot}"),
            Self::OriginLookup(e) => write!(f, "origin-lookup errno={e}"),
            Self::SenderExited => f.write_str("sender-exited"),
            Self::Root(why) => write!(f, "root {}", words(why)),
            Self::Enroll(why) => write!(f, "enroll {}", words(why)),
            Self::Register(why) => write!(f, "register {}", words(why)),
            Self::NoEnroll => f.write_str("enroll-unavailable"),
            Self::Policy(why) => write!(f, "policy {}", words(why)),
            Self::Cgroup(why) => write!(f, "cgroup {}", words(why)),
            Self::Guard(why) => write!(f, "guard {}", words(why)),
            Self::Boundary(why) => write!(f, "boundary {}", words(why)),
            Self::Helper(why) => write!(f, "helper {}", words(why)),
            Self::Descriptors { open, limit, need } => match open {
                Some(n) => write!(f, "descriptors open={n} limit={limit} need={need}"),
                None => write!(f, "descriptors open=unknown limit={limit} need={need}"),
            },
            Self::NoDescriptor(e) => write!(f, "descriptors none-for-journal errno={e}"),
            Self::Mappings(why) => write!(f, "mappings {}", words(why)),
            Self::Evicted {
                by: EvictedBy::SameUid(pid),
            } => write!(f, "evicted by=same-uid pid={pid}"),
            Self::Evicted {
                by: EvictedBy::OtherUid,
            } => f.write_str("evicted by=other-uid"),
        }
    }
}

impl Refusal {
    /// The reason's first word, for counting.
    const fn key(&self) -> &'static str {
        match self {
            Self::JournalFailed => "journal-failed",
            Self::Stopping => "stopping",
            Self::NoCredentials => "no-credentials",
            Self::Uid(_) => "uid",
            Self::NoPidfd => "no-pidfd",
            Self::Enrolled(_) => "enrolled",
            Self::OriginLookup(_) => "origin-lookup",
            Self::SenderExited => "sender-exited",
            Self::Root(_) => "root",
            Self::Enroll(_) => "enroll",
            Self::Register(_) => "register",
            Self::NoEnroll => "enroll-unavailable",
            Self::Policy(_) => "policy",
            Self::Cgroup(_) => "cgroup",
            Self::Guard(_) => "guard",
            Self::Boundary(_) => "boundary",
            Self::Helper(_) => "helper",
            Self::Descriptors { .. } | Self::NoDescriptor(_) => "descriptors",
            Self::Mappings(_) => "mappings",
            Self::Evicted { .. } => "evicted",
        }
    }
}

/// `s` as one line of plain words: no control byte, and no `=` after
/// `run` (a status-log line naming a run is read as that run's defect).
fn words(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace("run=", "run:")
}

/// Who sent a request.
#[derive(Debug, Default)]
pub struct Sender {
    /// The UID of its credentials, if it had any.
    pub uid: Option<u32>,
    /// The PID of its credentials (for display), 0 if none.
    pub pid: i32,
    /// Its pidfd, if it had one.
    pub pidfd: Option<OwnedFd>,
}

/// Checks steps 1 to 3 of the decision (see the module documentation).
///
/// `sender` is checked under `rules`, with `failure` the journals' failure
/// now. `lookup` is the sensor's origin lookup by pidfd
/// ([`Origins::lookup`]), and `alive` whether a pidfd's task still lives.
/// It returns the sender's UID.
///
/// # Errors
///
/// The [`Refusal`] of the first check that fails.
pub fn check_sender(
    rules: &Rules,
    operators: &[u32],
    failure: Option<journal::Failure>,
    sender: &Sender,
    lookup: &dyn Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>>,
    alive: &dyn Fn(BorrowedFd<'_>) -> io::Result<bool>,
) -> Result<u32, Refusal> {
    if failure.is_some() {
        return Err(Refusal::JournalFailed);
    }
    let uid = sender.uid.ok_or(Refusal::NoCredentials)?;
    if !operators.contains(&uid) {
        return Err(Refusal::Uid(uid));
    }
    if !rules.origin {
        return Ok(uid);
    }
    let pidfd = sender.pidfd.as_ref().ok_or(Refusal::NoPidfd)?.as_fd();
    match lookup(pidfd) {
        Ok(Some(o)) if o.run != 0 => return Err(Refusal::Enrolled(o.run)),
        Ok(_) => {}
        Err(e) => return Err(Refusal::OriginLookup(e.raw_os_error().unwrap_or(libc::EIO))),
    }
    // An exited task has no origin either: "no run" holds only for a task
    // that still lives after the lookup.
    if rules.alive && !alive(pidfd).unwrap_or(false) {
        return Err(Refusal::SenderExited);
    }
    Ok(uid)
}

/// Whether the task of `pidfd` still lives: its pidfd is not readable
/// (it becomes readable when the task exits).
///
/// # Errors
///
/// When it cannot be polled.
pub fn alive(pidfd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd without waiting.
    let n = unsafe { libc::poll(&raw mut p, 1, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if p.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(n == 0)
}

/// The value of `field` in a `/proc` text of `Name:\tvalue` lines.
fn proc_field<'a>(text: &'a str, field: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        l.strip_prefix(field)
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
    })
}

/// What the pidfd `root` names, read from `/proc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootTask {
    /// Its real, effective, saved and filesystem UID, which agree.
    pub uid: u32,
    /// Whether it is its thread group's leader (`Tgid` is its `Pid`): a
    /// `PIDFD_THREAD` pidfd of any other thread is not.
    pub leader: bool,
    /// The threads of its group.
    pub threads: u32,
}

/// The live task the pidfd `root` names: its UID, whether it leads its
/// thread group, and the group's threads.
///
/// # Errors
///
/// When `root` is not a pidfd, its task has exited (before or while it was
/// read), or its UIDs differ.
pub fn root_task(root: BorrowedFd<'_>) -> Result<RootTask, String> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", root.as_raw_fd()))
        .map_err(|e| format!("fdinfo: {e}"))?;
    let pid: i64 = proc_field(&info, "Pid")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "not-a-pidfd".to_owned())?;
    if pid <= 0 {
        return Err("exited".to_owned());
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("status: {e}"))?;
    // The PID is the root's only while its pidfd shows it live: checked
    // after the read, so a PID reused in between is not mistaken for it.
    if !alive(root).map_err(|e| format!("poll: {e}"))? {
        return Err("exited".to_owned());
    }
    let ids: Vec<u32> = proc_field(&status, "Uid").map_or_else(Vec::new, |v| {
        v.split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect()
    });
    let uid = match ids.as_slice() {
        [a, b, c, d] if a == b && b == c && c == d => *a,
        _ => return Err(format!("uids={}", ids.len())),
    };
    let tgid: Option<i64> = proc_field(&status, "Tgid").and_then(|v| v.parse().ok());
    let threads: Option<u32> = proc_field(&status, "Threads").and_then(|v| v.parse().ok());
    let (Some(tgid), Some(threads)) = (tgid, threads) else {
        return Err("status-unparsed".to_owned());
    };
    Ok(RootTask {
        uid,
        leader: tgid == pid,
        threads,
    })
}

/// Whether `t` may be a root under `rules`; why not.
fn root_shape(rules: &Rules, t: &RootTask) -> Result<(), String> {
    if !rules.leader {
        return Ok(());
    }
    if !t.leader {
        return Err("not-a-leader".to_owned());
    }
    if t.threads != 1 {
        return Err(format!("threads={}", t.threads));
    }
    Ok(())
}

/// How [`group_origin`] reads `/proc`: [`ProcTasks`] in the service; a
/// test's own, to show what a listing that misses a thread does.
pub trait TaskSource {
    /// The TIDs one pass over `/proc/<pid>/task` lists.
    ///
    /// # Errors
    ///
    /// When the directory cannot be read.
    fn list(&self, pid: i32) -> io::Result<Vec<i32>>;
    /// The text of `/proc/<tid>/status`.
    ///
    /// # Errors
    ///
    /// When it cannot be read.
    fn status(&self, tid: i32) -> io::Result<String>;
}

/// `/proc` itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcTasks;

impl TaskSource for ProcTasks {
    fn list(&self, pid: i32) -> io::Result<Vec<i32>> {
        let mut out = Vec::new();
        for t in std::fs::read_dir(format!("/proc/{pid}/task"))? {
            if let Some(tid) = t?.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) {
                out.push(tid);
            }
        }
        Ok(out)
    }

    fn status(&self, tid: i32) -> io::Result<String> {
        std::fs::read_to_string(format!("/proc/{tid}/status"))
    }
}

/// How many times [`thread_list`] lists a group before it gives up.
pub const LISTINGS: usize = 8;

/// A status text's `name` field as a number.
fn status_number(text: &str, name: &str) -> io::Result<i64> {
    proc_field(text, name)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("a status with no {name}"),
            )
        })
}

/// The threads of the group led by `pid`, sorted: a listing of
/// `/proc/<pid>/task` that the next listing repeats, whose length is the
/// group's `Threads:` count read before the first and after the second.
///
/// One pass can miss a live thread: the directory is read by position in
/// the group's thread list, so a thread before it that exits while it is
/// read moves it back past the reader (review FR3 of bn-1yt3: 4,045 of
/// 7.5 million listings on the host). A thread missed in a listing whose
/// length still matches the count needs another thread listed that the
/// count does not hold, in two listings alike.
///
/// # Errors
///
/// A read's error; `EAGAIN` when no two listings agree with the count in
/// [`LISTINGS`] tries.
fn thread_list(src: &dyn TaskSource, pid: i32) -> io::Result<Vec<i32>> {
    let threads = || status_number(&src.status(pid)?, "Threads");
    let sorted = || {
        src.list(pid).map(|mut v| {
            v.sort_unstable();
            v
        })
    };
    for _ in 0..LISTINGS {
        let before = threads()?;
        let first = sorted()?;
        let second = sorted()?;
        let after = threads()?;
        if first == second
            && before == after
            && i64::try_from(first.len()).is_ok_and(|n| n == before)
        {
            return Ok(first);
        }
    }
    // EAGAIN, so the refusal names it (review R6 of bn-9e1y).
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

/// Whether `helper` may be the run's helper (bn-285i): a live process whose
/// real, effective, saved and filesystem UIDs are all `uid` (the
/// sender's), whose parent is the sender's process (the launcher forks the
/// pass broker before the sandbox), and none of whose threads has an
/// origin (it is no task of any run). Why not, otherwise.
///
/// # Errors
///
/// A word for the refusal.
fn check_helper(
    helper: BorrowedFd<'_>,
    sender: &Sender,
    uid: u32,
    origin: &dyn Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>>,
) -> Result<(), String> {
    let task = root_task(helper)?;
    if task.uid != uid {
        return Err(format!("uid={}", task.uid));
    }
    if !task.leader {
        return Err("not-a-leader".to_owned());
    }
    let pid_of = |fd: BorrowedFd<'_>| -> Result<i64, String> {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
            .map_err(|e| format!("fdinfo: {e}"))?;
        proc_field(&info, "Pid")
            .and_then(|v| v.parse().ok())
            .filter(|&p: &i64| p > 0)
            .ok_or_else(|| "exited".to_owned())
    };
    let pid = pid_of(helper)?;
    let sender_pid = pid_of(
        sender
            .pidfd
            .as_ref()
            .ok_or_else(|| "no-sender-pidfd".to_owned())?
            .as_fd(),
    )?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("status: {e}"))?;
    let parent: Option<i64> = proc_field(&status, "PPid").and_then(|v| v.parse().ok());
    // The PID is the helper's only while its pidfd shows it live.
    if !alive(helper).map_err(|e| format!("poll: {e}"))? {
        return Err("exited".to_owned());
    }
    if parent != Some(sender_pid) {
        return Err(format!(
            "not-the-sender's-child ppid={}",
            parent.unwrap_or(0)
        ));
    }
    match origin(helper) {
        Ok(None) => Ok(()),
        Ok(Some(o)) => Err(format!("enrolled run={}", o.run)),
        Err(e) => Err(format!(
            "origin errno={}",
            e.raw_os_error().unwrap_or(libc::EIO)
        )),
    }
}

/// [`register_helper`], and the handle the response revokes it by: the
/// leader's pidfs inode and the handle.
fn run_helper(
    origins: &Origins,
    enrolled: &super::origin::Enrolled,
    helper: BorrowedFd<'_>,
    dir: (u64, u64),
) -> Result<(u64, super::origin::HelperHandle), String> {
    let leader = register_helper(origins, enrolled, helper, dir)?;
    let handle = origins
        .helper_handle(enrolled)
        .map_err(|e| format!("handle {e}"))?;
    Ok((leader, handle))
}

/// How long a run's helper may outlive the run's last task before the
/// service says so (`HELPER-LIVE`): the launcher ends the broker within
/// about 6 s of the command's end.
const HELPER_LIVE_TOLD: Duration = Duration::from_secs(10);

/// How long a refused registration's disarm may wait for the programs in
/// flight before the service says so (`HELPER-DISARM-SLOW`, bn-36lh). The
/// wait is one RCU grace period: on the test guest 6 to 9 us at the median,
/// 21 to 43 us at the 99th percentile, and 5.4 ms at most with four
/// threads busy in system calls (bn-36lh independent review, run 3).
/// 100 ms is about 18 times that worst case, so a line means a program in
/// flight was held, as by a preempted reader, not a busy host; and it is
/// below the kernel's RCU boost delay (`CONFIG_RCU_BOOST_DELAY`, 500 ms
/// here), so it is said before boosting would act on such a reader.
const DISARM_SLOW: Duration = Duration::from_millis(100);

/// A refused registration's run whose helper's disarm is not done
/// (bn-36lh): kept, with its slot, until it is.
#[derive(Debug)]
struct Armed {
    enrolled: Enrolled,
    /// The disarm's ticket ([`Origins::disarm_start`]); `None` while the
    /// start itself fails, which is tried again each turn.
    ticket: Option<u64>,
    /// The last failure, not yet said.
    error: Option<String>,
    since: Instant,
    /// Whether `HELPER-DISARM-FAIL` or `HELPER-DISARM-SLOW` was said, so
    /// `HELPER-DISARM-DONE` is said too.
    told_fail: bool,
    told_slow: bool,
}

/// Registers `helper` as the helper of the run `enrolled` (bn-285i): the
/// sensor's `helpers` entry at the run's slot, with the ledger's directory
/// `dir`, then the helper's mark in every thread's task storage. The
/// threads are those of [`thread_list`], listed again after each round
/// that marked one, until a round finds none to mark.
///
/// The helper must be in a group stop (the launcher stops it with
/// `SIGSTOP` and waits for the stop before it enrolls), and every thread of
/// the last round must show it (`State: T`). A thread is made in
/// `copy_process`, where the sensor's `task_alloc` decides its mark from
/// its maker's well before the thread joins the list `/proc` shows; a
/// thread made by a maker not yet marked, joining after the last listing,
/// would stay unmarked (review F2 of bn-285i). A thread in a group stop is
/// in no `copy_process`: a clone that had not joined the group when the
/// stop came is restarted after it, by then by a marked maker. So when
/// every thread of the last listing is marked and stopped, and a listing
/// after the states agrees with it, no thread of the helper is unmarked: a
/// clone in flight at the state reads would have shown its maker running,
/// one ended since is in the second listing, and one begun since has a
/// marked maker. Returns the leader's pidfs inode, which the helper's
/// records name.
///
/// # Errors
///
/// A word for the refusal: the helper exited, a map write failed, a thread
/// already has an origin, a thread is not stopped (`not-stopped`), or the
/// threads did not settle in 16 rounds.
fn register_helper(
    origins: &Origins,
    enrolled: &super::origin::Enrolled,
    helper: BorrowedFd<'_>,
    dir: (u64, u64),
) -> Result<u64, String> {
    let run = enrolled.origin().run;
    let leader = nix::sys::stat::fstat(helper)
        .map_err(|e| format!("fstat {e}"))?
        .st_ino;
    origins
        .set_helper(enrolled, dir, leader)
        .map_err(|e| format!("entry {e}"))?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", helper.as_raw_fd()))
        .map_err(|e| format!("fdinfo: {e}"))?;
    let pid: i32 = proc_field(&info, "Pid")
        .and_then(|v| v.parse().ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| "exited".to_owned())?;
    let mut marked = BTreeSet::new();
    for _ in 0..16 {
        let tasks = thread_list(&ProcTasks, pid).map_err(|e| format!("threads {e}"))?;
        if !alive(helper).map_err(|e| format!("poll {e}"))? {
            return Err("exited".to_owned());
        }
        let mut new = false;
        let mut running = None;
        for &tid in &tasks {
            if marked.contains(&tid) {
                continue;
            }
            let owned;
            let fd = if tid == pid {
                helper
            } else {
                // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
                let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
                if r < 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ESRCH) {
                        continue;
                    }
                    return Err(format!("pidfd errno={}", e.raw_os_error().unwrap_or(0)));
                }
                // SAFETY: a new descriptor this process owns.
                owned = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).unwrap_or(-1)) };
                let status = match ProcTasks.status(tid) {
                    Ok(s) => s,
                    Err(_) if !alive(owned.as_fd()).unwrap_or(false) => continue,
                    Err(e) => return Err(format!("status {e}")),
                };
                if status_number(&status, "Tgid").map_err(|e| format!("status {e}"))?
                    != i64::from(pid)
                {
                    continue;
                }
                owned.as_fd()
            };
            origins
                .mark_helper_thread(run, leader, fd)
                .map_err(|e| format!("mark {e}"))?;
            marked.insert(tid);
            new = true;
        }
        if new {
            continue;
        }
        // Every thread is marked: each must be in the group stop.
        for &tid in &tasks {
            let status = match ProcTasks.status(tid) {
                Ok(s) => s,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) => return Err(format!("status {e}")),
            };
            let state = proc_field(&status, "State").unwrap_or_default();
            if !state.starts_with('T') {
                running.get_or_insert_with(|| (tid, state.chars().next().unwrap_or('?')));
            }
        }
        if let Some((tid, state)) = running {
            return Err(format!("not-stopped tid={tid} state={state}"));
        }
        let again = thread_list(&ProcTasks, pid).map_err(|e| format!("threads {e}"))?;
        if again == tasks {
            return Ok(leader);
        }
    }
    Err("threads-unsettled".to_owned())
}

/// The origin of any thread of the process whose pidfd is `pidfd`.
///
/// It asks `lookup` for the leader first, then for each thread of the
/// group, by a `PIDFD_THREAD` pidfd of its own. `SCM_PIDFD` names the
/// thread-group leader whichever thread sent; a worker thread can carry an
/// origin its leader does not (review th-18qxsq). The threads are those of
/// two listings that agree with the group's count ([`thread_list`]); a
/// group whose threads do not settle is refused, not judged by a listing
/// that may have missed one. A thread that exits between the listing and
/// its pidfd is skipped: it can no longer act. A thread whose status
/// cannot be read while it lives is an error.
///
/// # Errors
///
/// A lookup's error, or `/proc` that cannot be read while the process
/// lives, or a thread list that does not settle.
pub fn group_origin(
    pidfd: BorrowedFd<'_>,
    lookup: &dyn Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>>,
) -> io::Result<Option<Origin>> {
    group_origin_in(&ProcTasks, pidfd, lookup)
}

/// [`group_origin`], reading `/proc` through `src`.
///
/// # Errors
///
/// As for [`group_origin`].
pub fn group_origin_in(
    src: &dyn TaskSource,
    pidfd: BorrowedFd<'_>,
    lookup: &dyn Fn(BorrowedFd<'_>) -> io::Result<Option<Origin>>,
) -> io::Result<Option<Origin>> {
    if let Some(o) = lookup(pidfd)?.filter(|o| o.run != 0) {
        return Ok(Some(o));
    }
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
    let pid: i32 = proc_field(&info, "Pid")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
    if pid <= 0 {
        return Ok(None);
    }
    let tasks = match thread_list(src, pid) {
        Ok(t) => t,
        // Gone: the liveness check that follows the decision refuses it.
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) && !alive(pidfd)? => return Ok(None),
        Err(e) => return Err(e),
    };
    // The listing is of the sender's group only while its pidfd is live.
    if !alive(pidfd)? {
        return Ok(None);
    }
    for tid in tasks {
        if tid == pid {
            continue;
        }
        // SAFETY: pidfd_open with PIDFD_THREAD (O_EXCL).
        let r = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ESRCH) {
                continue;
            }
            return Err(e);
        }
        // SAFETY: a new descriptor this process owns.
        let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).unwrap_or(-1)) };
        // A status that cannot be read is an error while the thread lives;
        // a thread that exited can no longer act.
        let status = match src.status(tid) {
            Ok(s) => s,
            Err(_) if !alive(fd.as_fd())? => continue,
            Err(e) => return Err(e),
        };
        // The thread is of this group only while the group lives: a TID
        // reused by another process after it is not the sender's.
        let mine = status_number(&status, "Tgid")? == i64::from(pid);
        if !mine || !alive(pidfd)? {
            continue;
        }
        if let Some(o) = lookup(fd.as_fd())?.filter(|o| o.run != 0) {
            return Ok(Some(o));
        }
    }
    Ok(None)
}

// ---- sockets ----

/// One bound and listening socket.
#[derive(Debug)]
struct Listener {
    fd: OwnedFd,
    /// The socket's name in status lines: `shared` or `operator-<uid>`.
    name: String,
    rules: PoolRules,
    /// The share of connections whose peer UID is an operator's, on the
    /// shared socket ([`Rules::shared_operators`]).
    operators: Option<PoolRules>,
}

/// The admission sockets, bound and listening, accepting nothing yet.
#[derive(Debug)]
pub struct Listeners {
    list: Vec<Listener>,
}

/// The size of `T` as a `socklen_t`.
fn socklen<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(std::mem::size_of::<T>()).unwrap_or(libc::socklen_t::MAX)
}

fn sockopt(fd: BorrowedFd<'_>, name: libc::c_int) -> io::Result<()> {
    let one: libc::c_int = 1;
    // SAFETY: setsockopt with a live descriptor and an int value.
    let r = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw const one).cast(),
            socklen::<libc::c_int>(),
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A `sockaddr_un` naming `path`, or `None` when it is too long.
fn unix_addr(path: &Path) -> Option<libc::sockaddr_un> {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: a zeroed sockaddr_un is a valid empty address.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= sa.sun_path.len() {
        return None;
    }
    sa.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap_or(1);
    for (d, &s) in sa.sun_path.iter_mut().zip(bytes) {
        *d = s.cast_signed();
    }
    Some(sa)
}

/// A directory only its maker can enter, removed with what is left in it
/// when dropped.
struct Stage(PathBuf);

/// What [`bind_at`] binds below its stage: `.b`, 12 hex digits, `/s`.
/// Shorter than `shared/admit.sock`, so every socket path of the service
/// that fits a `sockaddr_un` has a private path that fits too (review
/// th-1r4ap8).
const STAGED_LEN: usize = 16;
const _: () = assert!(STAGED_LEN <= "shared/".len() + SOCKET.len());

impl Stage {
    /// Makes a fresh directory of this process's effective UID, mode 0700,
    /// in `parent`, which only that UID may be able to change.
    fn make(parent: &Path) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        let dir = parent.join(format!(".b{:012x}", fresh_id() & 0xffff_ffff_ffff));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let stage = Self(dir);
        // The umask can only have narrowed 0700; the owner needs all of it.
        std::fs::set_permissions(&stage.0, std::fs::Permissions::from_mode(0o700))?;
        Ok(stage)
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Binds a listening socket at `path`, owned by `uid` and `gid` with mode
/// `mode`. The process-wide umask and filesystem IDs are not touched: other
/// threads create files meanwhile (bn-7xtt). The socket is bound in a
/// fresh directory only this process's UID can enter, made in `stage`
/// (which no other user can change, and on `path`'s filesystem), given its
/// owner and mode there, made to listen, and only then renamed onto
/// `path`. So it is never reachable with another owner or a wider mode,
/// and nothing is changed on `path` but the rename, which replaces
/// whatever was there (never followed) at once. A connect finds the socket
/// by its inode, so the rename keeps it reachable; its bound name (what
/// `getsockname` and `/proc/net/unix` show) stays the private path, which
/// is gone.
fn bind_at(stage: &Path, path: &Path, uid: u32, gid: u32, mode: u32) -> Result<OwnedFd, String> {
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{}: {what}: {e}", path.display());
    if unix_addr(path).is_none() {
        return Err(fail("bind", &"the path is too long for a socket"));
    }
    let dir = Stage::make(stage).map_err(|e| fail("a private directory", &e))?;
    let temp = dir.0.join("s");
    let sa = unix_addr(&temp).ok_or_else(|| {
        fail(
            "bind",
            &format!("{} is too long for a socket", temp.display()),
        )
    })?;
    // SAFETY: socket with constant arguments.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(fail("socket", &io::Error::last_os_error()));
    }
    // SAFETY: a new descriptor this process owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    sockopt(fd.as_fd(), libc::SO_PASSCRED).map_err(|e| fail("SO_PASSCRED", &e))?;
    sockopt(fd.as_fd(), SO_PASSPIDFD).map_err(|e| fail("SO_PASSPIDFD", &e))?;
    // SAFETY: bind with a valid sockaddr_un and its size.
    let r = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            socklen::<libc::sockaddr_un>(),
        )
    };
    if r != 0 {
        return Err(fail("bind", &io::Error::last_os_error()));
    }
    std::os::unix::fs::lchown(&temp, Some(uid), Some(gid)).map_err(|e| fail("chown", &e))?;
    // The directory holds only this socket, so the path is not a link.
    std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode))
        .map_err(|e| fail("chmod", &e))?;
    let m = std::fs::symlink_metadata(&temp).map_err(|e| fail("lstat after bind", &e))?;
    if !m.file_type().is_socket() || m.uid() != uid || m.gid() != gid || m.mode() & 0o7777 != mode {
        return Err(fail(
            "after bind",
            &format!(
                "UID {} GID {} mode {:04o}, not a socket of UID {uid} GID {gid} mode {mode:04o}",
                m.uid(),
                m.gid(),
                m.mode() & 0o7777
            ),
        ));
    }
    // SAFETY: listen on a bound socket.
    if unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) } != 0 {
        return Err(fail("listen", &io::Error::last_os_error()));
    }
    std::fs::rename(&temp, path).map_err(|e| fail("rename into place", &e))?;
    drop(dir);
    Ok(fd)
}

impl Listeners {
    /// Binds and listens on the shared socket (the service's, mode 0666)
    /// and, when `rules` has operator sockets, one per operator (the
    /// operator's, GID 0, mode 0600, in its own directory). Runs as root,
    /// after the service tree is made and before the drop. Each socket is
    /// bound in a private directory of root's in the runtime directory
    /// (root's, mode 0755) and renamed into place. Nothing is accepted
    /// until [`Admission::turn`].
    ///
    /// # Errors
    ///
    /// The first socket that could not be made, named.
    pub fn bind(cfg: &Config, rules: &Rules) -> Result<Self, String> {
        let n = cfg.operators.len();
        let mut list = vec![Listener {
            fd: bind_at(
                &cfg.runtime_dir,
                &cfg.shared_dir().join(SOCKET),
                cfg.service_uid,
                cfg.service_gid,
                0o666,
            )?,
            name: "shared".to_owned(),
            rules: rules.shared.for_operators(n),
            operators: rules.shared_operators.map(|p| p.for_operators(n)),
        }];
        if let Some(op) = rules.operator {
            for &uid in &cfg.operators {
                list.push(Listener {
                    fd: bind_at(
                        &cfg.runtime_dir,
                        &cfg.operator_dir(uid).join(SOCKET),
                        uid,
                        0,
                        0o600,
                    )?,
                    name: format!("operator-{uid}"),
                    rules: op.for_operators(n),
                    operators: None,
                });
            }
        }
        Ok(Self { list })
    }
}

// ---- connections ----

/// One accepted connection.
#[derive(Debug)]
struct Conn {
    fd: OwnedFd,
    /// `SO_PEERCRED` at accept: a resource hint, never authority (but
    /// [`Identity::PeerCred`]).
    peer_uid: u32,
    peer_pid: i32,
    /// `SO_PEERPIDFD` at accept, for [`Identity::PeerCred`] only.
    peer_pidfd: Option<OwnedFd>,
    /// Held in the operators' share of the shared socket
    /// ([`Rules::shared_operators`]).
    operator_share: bool,
    accepted: Instant,
    /// The first message's sender, for [`Identity::FirstMessage`] only.
    first: Option<Sender>,
}

/// One message read from a connection.
#[derive(Debug, Default)]
struct Message {
    bytes: Vec<u8>,
    sender: Sender,
    pidfds: usize,
    rights: Vec<OwnedFd>,
    truncated: bool,
}

enum Got {
    Nothing,
    Gone,
    Message(Message),
}

/// Shuts `fd` for reading, then reads what its peer sent before (bn-3pn8).
///
/// After `shutdown(SHUT_RD)` the peer's sends fail with `EPIPE`, and what
/// was queued before stays readable. So a connection chosen for eviction
/// either holds the frame sent before this call, which is then decided
/// ([`decided_at_eviction`]: an `ENROLL` one is refused undecided), or its
/// sender learns from the failed send that no frame was taken: no frame
/// is lost unanswered between the last read and the close. An empty queue
/// reads as [`Got::Gone`] once shut.
///
/// The second value is the shutdown's errno, 0 when it worked. A shutdown
/// refused (a syscall filter or an LSM of the deployment's) leaves the
/// race this closes open, so the caller says so (review cr-2xnam0); what
/// is queued is read all the same.
fn stop_and_take(fd: BorrowedFd<'_>) -> (Got, i32) {
    // SAFETY: shutdown on a live socket; a failure leaves it as it was.
    let shut = if unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RD) } == 0 {
        0
    } else {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    };
    (recv(fd), shut)
}

/// Whether a message read from a connection shut for eviction
/// ([`stop_and_take`]) is taken as any message is (bn-3pn8): every one
/// but an `ENROLL` frame. An enrolled run keeps its connection as the link
/// on which its launcher answers the service (`RunObserved::link`), and a
/// connection shut for reading cannot carry those answers, so such a frame
/// is refused `NO evicted …` undecided, its descriptors closed: nothing is
/// admitted, and the launcher, refused, ends its root.
#[must_use]
fn decided_at_eviction(bytes: &[u8]) -> bool {
    !bytes.starts_with(b"ENROLL")
}

/// Reads one message, taking every descriptor it carried.
fn recv(fd: BorrowedFd<'_>) -> Got {
    let mut buf = [0_u8; MAX_FRAME + 1];
    // Room for one ucred, one pidfd and 6 descriptors passed, 8-aligned:
    // the root, or an ENROLL's five, and one more, which makes the frame
    // malformed. More than fit truncate the control message, which does
    // too.
    let mut ctrl = [0_u64; 32];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: a zeroed msghdr is valid; its pointers are set below.
    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
    mh.msg_iov = &raw mut iov;
    mh.msg_iovlen = 1;
    mh.msg_control = ctrl.as_mut_ptr().cast();
    // SAFETY: CMSG_SPACE is arithmetic.
    let int = socklen::<libc::c_int>();
    let room = unsafe {
        libc::CMSG_SPACE(socklen::<libc::ucred>())
            + libc::CMSG_SPACE(int)
            + libc::CMSG_SPACE(int * 6)
    } as usize;
    #[allow(
        clippy::useless_conversion,
        reason = "msg_controllen is a size_t on glibc and a socklen_t on musl"
    )]
    {
        mh.msg_controllen = room
            .min(std::mem::size_of_val(&ctrl))
            .try_into()
            .unwrap_or_default();
    }
    // SAFETY: recvmsg into the buffers mh points at, which outlive it.
    let n = unsafe {
        libc::recvmsg(
            fd.as_raw_fd(),
            &raw mut mh,
            libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC,
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
            Got::Nothing
        } else {
            Got::Gone
        };
    }
    let mut m = Message {
        truncated: mh.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0,
        ..Message::default()
    };
    // Every descriptor is owned at once, so each is closed unless kept.
    // SAFETY: walking the control buffer recvmsg filled, within the length
    // it set; each data read is unaligned-safe.
    unsafe {
        let mut h = libc::CMSG_FIRSTHDR(&raw const mh);
        while !h.is_null() {
            let hdr = &*h;
            let data = libc::CMSG_DATA(h);
            let len = (hdr.cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
            if hdr.cmsg_level == libc::SOL_SOCKET {
                match hdr.cmsg_type {
                    libc::SCM_RIGHTS | SCM_PIDFD => {
                        for i in 0..len / std::mem::size_of::<libc::c_int>() {
                            let raw: RawFd = std::ptr::read_unaligned(
                                data.add(i * std::mem::size_of::<libc::c_int>()).cast(),
                            );
                            if raw < 0 {
                                continue;
                            }
                            let owned = OwnedFd::from_raw_fd(raw);
                            if hdr.cmsg_type == SCM_PIDFD {
                                m.pidfds += 1;
                                if m.sender.pidfd.is_none() {
                                    m.sender.pidfd = Some(owned);
                                }
                            } else {
                                m.rights.push(owned);
                            }
                        }
                    }
                    libc::SCM_CREDENTIALS
                        if len == std::mem::size_of::<libc::ucred>() && m.sender.uid.is_none() =>
                    {
                        let c: libc::ucred = std::ptr::read_unaligned(data.cast());
                        m.sender.uid = Some(c.uid);
                        m.sender.pid = c.pid;
                    }
                    _ => {}
                }
            }
            h = libc::CMSG_NXTHDR(&raw const mh, h);
        }
    }
    if n == 0 {
        return Got::Gone;
    }
    m.bytes = buf[..usize::try_from(n).unwrap_or(0)].to_vec();
    Got::Message(m)
}

/// `SO_PEERCRED` of a connection.
fn peer_cred(fd: BorrowedFd<'_>) -> (u32, i32) {
    let mut c = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = socklen::<libc::ucred>();
    // SAFETY: getsockopt into a ucred of the right size.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut c).cast(),
            &raw mut len,
        )
    };
    if r == 0 {
        (c.uid, c.pid)
    } else {
        (u32::MAX, 0)
    }
}

/// `SO_PEERPIDFD` of a connection.
fn peer_pidfd(fd: BorrowedFd<'_>) -> Option<OwnedFd> {
    let mut p: libc::c_int = -1;
    let mut len = socklen::<libc::c_int>();
    // SAFETY: getsockopt into an int.
    let r = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut p).cast(),
            &raw mut len,
        )
    };
    // SAFETY: a new descriptor the kernel gave this process.
    (r == 0 && p >= 0).then(|| unsafe { OwnedFd::from_raw_fd(p) })
}

fn send_reply(fd: BorrowedFd<'_>, reply: &Reply) {
    let s = reply.encode();
    // SAFETY: send from a live buffer; a peer that is gone or full is
    // ignored (no SIGPIPE, no wait).
    unsafe {
        libc::send(
            fd.as_raw_fd(),
            s.as_ptr().cast(),
            s.len(),
            libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
        );
    }
}

/// What an accept on a full or capped pool does.
#[derive(Debug, PartialEq, Eq)]
pub enum OnAccept {
    /// Take the connection.
    Take,
    /// Take it and close the connection at this index.
    Evict(usize),
    /// Close it: the pool is full.
    Full,
    /// Close it: its peer UID holds its share.
    UidCap,
}

/// The pool's choice for a new connection from `peer_uid`.
///
/// `held` are the connections it holds (peer UID and accept time). None of them holds a
/// complete frame: a frame is decided, and its connection closed, as soon
/// as it is read, so the "every slot holds a frame" state of S09 (where a
/// decision waited 200 ms) does not arise. Under eviction, the caller has
/// read what each held connection sent before it asks.
#[must_use]
pub fn on_accept(rules: &PoolRules, held: &[(u32, Instant)], peer_uid: u32) -> OnAccept {
    if held.len() >= rules.slots {
        let oldest_of = |pick: &dyn Fn(u32) -> bool| {
            held.iter()
                .enumerate()
                .filter(|(_, (u, _))| pick(*u))
                .min_by_key(|(_, (_, at))| *at)
                .map_or(OnAccept::Full, |(i, _)| OnAccept::Evict(i))
        };
        return match rules.evict {
            None => OnAccept::Full,
            Some(Evict::Oldest) => oldest_of(&|_| true),
            Some(Evict::LargestHolder) => {
                // Each UID's count, the new connection counted for its own.
                let count = |uid: u32| {
                    held.iter().filter(|(u, _)| *u == uid).count() + usize::from(uid == peer_uid)
                };
                let most = held
                    .iter()
                    .map(|&(u, _)| count(u))
                    .max()
                    .unwrap_or(0)
                    .max(count(peer_uid));
                if count(peer_uid) == most && held.iter().any(|(u, _)| *u == peer_uid) {
                    oldest_of(&|u| u == peer_uid)
                } else {
                    oldest_of(&|u| count(u) == most)
                }
            }
        };
    }
    if let Some(cap) = rules.per_uid
        && held.iter().filter(|(u, _)| *u == peer_uid).count() >= cap
    {
        return OnAccept::UidCap;
    }
    OnAccept::Take
}

// ---- descriptors (bn-389u) ----

/// The soft `RLIMIT_NOFILE`; 0 when it cannot be read, so nothing fits.
#[must_use]
pub fn nofile_limit() -> u64 {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit into a live rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut l) } != 0 {
        return 0;
    }
    l.rlim_cur
}

/// The hard `RLIMIT_NOFILE`; 0 when it cannot be read.
#[must_use]
pub fn nofile_hard() -> u64 {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit into a live rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut l) } != 0 {
        return 0;
    }
    l.rlim_max
}

/// How many runs fit under `limit` descriptors with `open` open, `unheld`
/// pool slots not yet holding a connection and `spare` kept free, each
/// run counted [`RUN_DESCRIPTORS`] ([`Admission::room`]'s rule).
#[must_use]
pub const fn runs_that_fit(open: u64, limit: u64, unheld: u64, spare: u64) -> u64 {
    limit
        .saturating_sub(open)
        .saturating_sub(unheld)
        .saturating_sub(spare)
        / RUN_DESCRIPTORS
}

/// The service's descriptor limit and the runs that fit under it, at
/// start (review F4 of bn-389u).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// The soft `RLIMIT_NOFILE`.
    pub soft: u64,
    /// The hard one.
    pub hard: u64,
    /// The descriptors open, if they could be counted.
    pub open: Option<u64>,
    /// What the first run needs free: its own, the pools' slots and the
    /// spare.
    pub need: u64,
    /// The runs that fit now, none held; 0 when the open descriptors
    /// cannot be counted.
    pub fit: u64,
}

impl Capacity {
    /// `soft=… hard=… open=… need=… fit=…`, for a status line.
    #[must_use]
    pub fn words(&self) -> String {
        format!(
            "soft={} hard={} open={} need={} fit={}",
            self.soft,
            self.hard,
            self.open
                .map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
            self.need,
            self.fit
        )
    }

    /// The sentence the service says when no run fits.
    #[must_use]
    pub fn none_fit_line(&self) -> String {
        format!(
            "RLIMIT_NOFILE {}/{} leaves room for no run ({} descriptors open, {} needed free for the first): every run will be refused (NO descriptors); raise LimitNOFILE",
            self.soft,
            self.hard,
            self.open
                .map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
            self.need
        )
    }
}

/// Raises the soft `RLIMIT_NOFILE` to the hard one; the soft and hard
/// limits after.
///
/// So the service holds as many runs as its slots allow where the hard
/// limit permits (a service manager's soft default is often 1,024).
///
/// # Errors
///
/// When the limits cannot be read or set.
pub fn raise_nofile() -> io::Result<(u64, u64)> {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit into a live rlimit.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut l) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if l.rlim_cur < l.rlim_max {
        l.rlim_cur = l.rlim_max;
        // SAFETY: setrlimit from a live rlimit; a soft limit up to the
        // hard one needs no privilege.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const l) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((l.rlim_cur, l.rlim_max))
}

/// The descriptors this process has open, the one that lists them not
/// counted.
///
/// # Errors
///
/// When `/proc/self/fd` cannot be read.
pub fn open_descriptors() -> io::Result<u64> {
    let mut n = 0_u64;
    for e in std::fs::read_dir("/proc/self/fd")? {
        e?;
        n += 1;
    }
    Ok(n.saturating_sub(1))
}

// ---- the service's side ----

/// A run admission registered.
#[derive(Debug)]
struct Admitted {
    id: RunId,
    enrolled: Enrolled,
    root: OwnedFd,
    ended: bool,
    stuck: bool,
    /// What an `ENROLL` request brought: `None` for `ADMIT`.
    observed: Option<RunObserved>,
}

/// An enrolled run's policy and cgroup (bn-1szh), and its response
/// (bn-1yt3).
#[derive(Debug)]
struct RunObserved {
    judge: Judge,
    policy: String,
    /// The cgroup directory's device and inode, registered with the guard.
    cgroup: (u64, u64),
    /// Its descriptors, kept for the response: the directory,
    /// `cgroup.freeze` and `cgroup.kill`.
    fds: [OwnedFd; 3],
    /// Its mapping policy in the sensor (bn-314v), taken out when it
    /// closes.
    mapped: Option<super::mappings::Installed>,
    /// With a registered helper (bn-285i): the handle by which the
    /// response revokes its broker authority, first.
    helper: Option<super::origin::HelperHandle>,
    /// The helper's pidfd: the run closes only once it shows the helper
    /// exited.
    helper_fd: Option<OwnedFd>,
    /// Since when the run's tasks have ended while its helper lives, and
    /// whether `HELPER-LIVE` is on the status log (review F6 of bn-285i).
    helper_live: Option<(Instant, bool)>,
    /// Since when the helper's leader has exited while a task it made
    /// lives, and whether `HELPER-TASKS-LIVE` is on the status log
    /// (bn-2nnh).
    helper_tasks_live: Option<(Instant, bool)>,
    /// The run's events judged as they are admitted, until the first
    /// violation.
    detector: super::evaluate::Detector,
    /// The response ran.
    responded: bool,
    /// The detector's overflow is on the status log.
    overflow_told: bool,
    /// The `ENROLL` connection, kept open: the launcher writes the run's
    /// cgroup files when the kernel refuses the service ([`LauncherLink`]).
    link: Option<OwnedFd>,
}

/// What the service needs to take `ENROLL` requests (bn-1szh).
///
/// The guard's registry, to register each run's cgroup; the sensor's
/// epoch and LSM programs, for the reply; and where the evaluator reads
/// the journals and writes each run's verdict.
#[derive(Debug)]
pub struct Observing {
    /// The guard's `guard_inodes`, held from before the drop.
    pub guard: super::guard::Registry,
    /// The sensor's mapping policy maps, held from before the drop
    /// (bn-314v).
    pub mappings: super::mappings::Mappings,
    /// The sensor load's epoch.
    pub epoch: u64,
    /// The LSM programs attached.
    pub lsm: usize,
    /// The journal directory.
    pub journal_dir: PathBuf,
    /// The status log.
    pub status_log: PathBuf,
    /// The reports directory, where `run-<id>.verdict` is written
    /// ([`verdict_path`]).
    pub reports_dir: PathBuf,
    /// The sensor's task walk, for the response (bn-1yt3).
    pub walker: Walker,
    /// This boot's ID, recorded with each run's boundary; `None`: not
    /// known, and every `ENROLL` is refused ([`run_boundary`]).
    pub boot: Option<respond::BootId>,
    /// The response's procedure: [`Procedure::SERVICE`] but in tests of
    /// planted responses.
    pub procedure: Procedure,
}

/// The boundary an observed run is registered with: the PID namespace its
/// root is PID 1 of, as `walk` finds it, in this boot (`boot`).
///
/// Once the run's lineage is lost (the service killed, the run's journal
/// unreadable), recovery finds the run's tasks only through this
/// boundary. So an observed run without one is refused before its root
/// is released (review th-q0gtf2): when this boot's ID is not known (the
/// walk is then not tried), when the walk fails, or when the root is not
/// PID 1 of a namespace other than the initial one. The launcher makes
/// each root PID 1 of a new PID namespace ([`crate::hold`]).
///
/// # Errors
///
/// [`Refusal::Boundary`], naming which of the three it was.
pub fn run_boundary(
    boot: Option<respond::BootId>,
    walk: impl FnOnce() -> io::Result<Option<respond::PidNs>>,
) -> Result<respond::Boundary, Refusal> {
    let Some(boot) = boot else {
        return Err(Refusal::Boundary("boot-unknown".to_owned()));
    };
    match walk() {
        Ok(Some(ns)) => Ok(respond::Boundary { ns, boot }),
        Ok(None) => Err(Refusal::Boundary("root-not-pid-1".to_owned())),
        Err(e) => Err(Refusal::Boundary(format!("walk-failed {e}"))),
    }
}

/// The status line of a run whose live detector holds all it can.
///
/// The service writes it once when run `id`'s detector `d`, on slot
/// `slot`, held [`super::evaluate::MAX_HELD`] sends: a send past them goes
/// unjudged live, so the line names the run, which makes its verdict
/// incomplete (review S1 and FR2 of bn-1yt3).
#[must_use]
pub fn watch_overflow_line(id: RunId, slot: u64, d: &super::evaluate::Detector) -> String {
    format!(
        "WATCH-OVERFLOW run={id} slot={slot} held={} peers={} evicted={}",
        d.held(),
        d.peers(),
        d.evicted()
    )
}

/// The first line of a verdict file.
pub const VERDICT_MAGIC: &str = "playpen-verdict 1";

/// Where the service writes the verdict of run `run` in `reports_dir`.
#[must_use]
pub fn verdict_path(reports_dir: &Path, run: RunId) -> PathBuf {
    reports_dir.join(format!("run-{run}.verdict"))
}

/// How long admitted requests waited (bn-389u): each is decided at once,
/// but its registration, journal and `ADMIT` line are synced to disk before
/// the reply, so the bound on an operator's request holds only while those
/// syncs are fast. Said at the stop as an `ADMIT-WAITS` status line.
#[derive(Debug, Default)]
struct Waits {
    /// Requests admitted.
    admitted: u64,
    /// The longest from the decision's start to the `OK`.
    decide_max: Duration,
    /// The longest of that spent registering the run (its registration and
    /// journal made and synced) and writing and syncing its `ADMIT` line.
    disk_max: Duration,
    /// The registration's time of the request being decided.
    registered: Duration,
}

impl Waits {
    fn note(&mut self, decide: Duration, disk: Duration) {
        self.admitted += 1;
        self.decide_max = self.decide_max.max(decide);
        self.disk_max = self.disk_max.max(disk);
    }

    /// `ADMIT-WAITS admitted=N decide_max_us=… disk_max_us=…`.
    fn line(&self) -> String {
        format!(
            "ADMIT-WAITS admitted={} decide_max_us={} disk_max_us={}",
            self.admitted,
            self.decide_max.as_micros(),
            self.disk_max.as_micros()
        )
    }
}

/// Counts of one socket.
#[derive(Debug, Default)]
struct Counts(BTreeMap<String, u64>);

/// One socket and its connections.
#[derive(Debug)]
struct Pool {
    l: Listener,
    conns: Vec<Conn>,
    counts: Counts,
}

/// The admission service: the listeners, their connections, and the runs
/// admitted.
#[derive(Debug)]
pub struct Admission {
    rules: Rules,
    operators: Vec<u32>,
    pools: Vec<Pool>,
    runs: BTreeMap<u64, Admitted>,
    /// Enrollments whose registration failed: released once their run has
    /// no live task.
    orphans: Vec<Enrolled>,
    /// Enrollments whose registration was refused with a helper, whose
    /// disarm ([`Origins::disarm_start`]) is not done: read each turn, and
    /// orphaned only once it is, so the slot is not given back while a
    /// refused broker's work may be in flight (bn-36lh).
    armed: Vec<Armed>,
    lines: BTreeMap<String, u32>,
    observing: Option<Observing>,
    /// The runs a stop's response, or their own before it, has ended: the
    /// ones [`Admission::kill_again`] retries.
    ended: BTreeSet<u64>,
    /// When the stop was taken ([`Admission::end_runs`]).
    stopped: Option<Instant>,
    /// When the service's first response began, a violation's or the
    /// stop's: where a planted [`respond::Forcing`] counts from.
    first_response: Option<Instant>,
    /// Each retried run's last `RESPOND-AGAIN` line, and when it was
    /// written ([`again_line_due`]).
    again_said: BTreeMap<u64, (String, Instant)>,
    /// How long admitted requests waited ([`Waits`]).
    waits: Waits,
}

/// What a turn needs of the service.
pub struct Turn<'a, 'b> {
    /// The collector.
    pub c: &'a mut Collector,
    /// Its source.
    pub src: &'a mut dyn Source,
    /// The enrollment handle.
    pub origins: &'b Origins,
    /// Whether a stop is pending (without taking it): asked before each
    /// decision and before each `OK` (review th-zbpdd7).
    pub stopping: &'b dyn Fn() -> bool,
}

impl Admission {
    /// The admission service over `listeners`, for the operators
    /// `operators`.
    #[must_use]
    pub fn new(listeners: Listeners, rules: Rules, operators: Vec<u32>) -> Self {
        Self {
            rules,
            operators,
            pools: listeners
                .list
                .into_iter()
                .map(|l| Pool {
                    l,
                    conns: Vec::new(),
                    counts: Counts::default(),
                })
                .collect(),
            runs: BTreeMap::new(),
            orphans: Vec::new(),
            armed: Vec::new(),
            lines: BTreeMap::new(),
            observing: None,
            ended: BTreeSet::new(),
            stopped: None,
            first_response: None,
            again_said: BTreeMap::new(),
            waits: Waits::default(),
        }
    }

    /// The response's procedure: the observing service's, or
    /// [`Procedure::SERVICE`] without one.
    #[must_use]
    pub fn procedure(&self) -> Procedure {
        self.observing
            .as_ref()
            .map_or(Procedure::SERVICE, |o| o.procedure)
    }

    /// Takes `ENROLL` requests too, with `o` (bn-1szh). Without it they
    /// are refused (`enroll-unavailable`).
    #[must_use]
    pub fn observing(mut self, o: Observing) -> Self {
        self.observing = Some(o);
        self
    }

    /// The runs admitted and not yet closed: slot and run.
    #[must_use]
    pub fn open(&self) -> Vec<(u64, RunId)> {
        self.runs.iter().map(|(&s, r)| (s, r.id)).collect()
    }

    /// Writes `line` to the status log, unless `key` has had
    /// [`LINES_PER_REASON`] lines already.
    fn line(&mut self, c: &mut Collector, key: &str, line: &str) {
        let n = self.lines.entry(key.to_owned()).or_insert(0);
        if *n < LINES_PER_REASON {
            *n += 1;
            c.status_line(line);
        }
    }

    fn count(&mut self, pool: usize, what: &str) {
        if let Some(p) = self.pools.get_mut(pool) {
            *p.counts.0.entry(what.to_owned()).or_insert(0) += 1;
        }
    }

    /// One turn: waits up to `wait` for a socket to be ready, accepts and
    /// reads, decides every complete frame, and ends and closes the runs
    /// whose time has come.
    pub fn turn(&mut self, t: &mut Turn<'_, '_>, wait: Duration) {
        self.wait(wait);
        // Once a stop is pending nothing more is accepted or read.
        if (t.stopping)() {
            self.lifecycle(t);
            return;
        }
        for i in 0..self.pools.len() {
            self.accept(t, i);
            self.serve(t, i);
        }
        self.lifecycle(t);
    }

    /// Polls every listener and connection for up to `wait`.
    fn wait(&self, wait: Duration) {
        let mut fds: Vec<libc::pollfd> = Vec::new();
        for p in &self.pools {
            fds.push(libc::pollfd {
                fd: p.l.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            for c in &p.conns {
                fds.push(libc::pollfd {
                    fd: c.fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
            }
        }
        for r in self.runs.values().filter(|r| !r.ended) {
            fds.push(libc::pollfd {
                fd: r.root.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let ms = libc::c_int::try_from(wait.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: polling a vector of live pollfds; the result is not
        // needed, each source is tried after.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    }

    /// Accepts on pool `i` what its rules allow.
    fn accept(&mut self, t: &mut Turn<'_, '_>, i: usize) {
        for _ in 0..ACCEPTS_PER_TURN {
            // The choice needs the new peer's UID, so it is accepted
            // first, and closed when the choice is not to take it.
            // SAFETY: accept4 on a live listening socket, no address.
            let raw = unsafe {
                libc::accept4(
                    self.pools[i].l.fd.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                )
            };
            if raw < 0 {
                return;
            }
            // SAFETY: a new descriptor this process owns.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            self.count(i, "accepted");
            let (uid, pid) = peer_cred(fd.as_fd());
            // An operator's connection to the shared socket takes the
            // operators' share, where the other UIDs cannot fill its slots
            // (bn-389u).
            let share = self.pools[i]
                .l
                .operators
                .filter(|_| self.operators.contains(&uid));
            let operator_share = share.is_some();
            let rules = share.unwrap_or(self.pools[i].l.rules);
            let in_share = |c: &Conn| c.operator_share == operator_share;
            if rules.evict.is_some()
                && self.pools[i].conns.iter().filter(|c| in_share(c)).count() >= rules.slots
            {
                // Read what each sent first: a frame already there is
                // decided, not evicted.
                self.serve(t, i);
            }
            let held: Vec<(usize, u32, Instant)> = self.pools[i]
                .conns
                .iter()
                .enumerate()
                .filter(|(_, c)| in_share(c))
                .map(|(k, c)| (k, c.peer_uid, c.accepted))
                .collect();
            let shown: Vec<(u32, Instant)> = held.iter().map(|&(_, u, at)| (u, at)).collect();
            let name = self.pools[i].l.name.clone();
            let label = if operator_share {
                format!("{name} share=operators")
            } else {
                name
            };
            match on_accept(&rules, &shown, uid) {
                OnAccept::Take => {}
                OnAccept::Evict(v) => {
                    // An ADMIT frame sent before the shutdown is decided,
                    // not evicted; after it the sender's send fails, and
                    // it reads why (bn-3pn8).
                    let victim = held[v].0;
                    let (got, shut) = stop_and_take(self.pools[i].conns[victim].fd.as_fd());
                    if shut != 0 {
                        // The frame of a sender that sends now may be
                        // closed unread and unanswered: said, not hidden.
                        self.count(i, "evict-unshut");
                        self.line(
                            t.c,
                            &format!("{label}-evict-unshut"),
                            &format!(
                                "ADMIT-EVICT-UNSHUT socket={label} errno={shut} peer_uid={} peer_pid={}",
                                self.pools[i].conns[victim].peer_uid,
                                self.pools[i].conns[victim].peer_pid
                            ),
                        );
                    }
                    let decide = matches!(&got, Got::Message(m) if decided_at_eviction(&m.bytes));
                    if decide && !self.take(t, i, victim, got) {
                        // Read and closed: its slot is free now.
                        self.count(i, "read-at-eviction");
                    } else {
                        self.evict(t, i, victim, &label, (uid, pid));
                    }
                }
                refuse @ (OnAccept::Full | OnAccept::UidCap) => {
                    let why = if refuse == OnAccept::Full {
                        "pool-full"
                    } else {
                        "uid-cap"
                    };
                    self.count(i, why);
                    self.line(
                        t.c,
                        &format!("{label}-{why}"),
                        &format!(
                            "ADMIT-CONN-REFUSE socket={label} reason={why} peer_uid={uid} peer_pid={pid}"
                        ),
                    );
                    continue;
                }
            }
            let peer_pidfd = if self.rules.identity == Identity::PeerCred {
                peer_pidfd(fd.as_fd())
            } else {
                None
            };
            self.pools[i].conns.push(Conn {
                fd,
                peer_uid: uid,
                peer_pid: pid,
                peer_pidfd,
                operator_share,
                accepted: Instant::now(),
                first: None,
            });
            // Its frame may be there already: decide it now, before a later
            // accept could evict it.
            let last = self.pools[i].conns.len() - 1;
            self.read_one(t, i, last);
        }
    }

    /// Closes expired connections of pool `i` and reads the others.
    fn serve(&mut self, t: &mut Turn<'_, '_>, i: usize) {
        let now = Instant::now();
        let mut k = 0;
        while k < self.pools[i].conns.len() {
            let c = &self.pools[i].conns[k];
            let listener = &self.pools[i].l;
            let deadline = if c.operator_share {
                listener.operators.unwrap_or(listener.rules).deadline
            } else {
                listener.rules.deadline
            };
            if deadline.is_some_and(|d| now.saturating_duration_since(c.accepted) >= d) {
                let gone = self.pools[i].conns.remove(k);
                let name = self.pools[i].l.name.clone();
                self.count(i, "deadline");
                self.line(
                    t.c,
                    &format!("{name}-deadline"),
                    &format!(
                        "ADMIT-CONN-CLOSE socket={name} reason=deadline peer_uid={} peer_pid={}",
                        gone.peer_uid, gone.peer_pid
                    ),
                );
                continue;
            }
            if self.read_one(t, i, k) {
                k += 1;
            }
        }
    }

    /// Closes connection `at` of pool `pool`, evicted for a connect by
    /// `(by_uid, by_pid)` with nothing read from it, telling its sender
    /// why ([`Refusal::Evicted`], bn-3pn8). The caller has shut it for
    /// reading ([`stop_and_take`]), so the sender's frame, if it sends one
    /// now, fails to send and is not taken.
    fn evict(
        &mut self,
        t: &mut Turn<'_, '_>,
        pool: usize,
        at: usize,
        label: &str,
        by_peer: (u32, i32),
    ) {
        let gone = self.pools[pool].conns.remove(at);
        let by = if gone.peer_uid == by_peer.0 {
            EvictedBy::SameUid(by_peer.1)
        } else {
            EvictedBy::OtherUid
        };
        send_reply(
            gone.fd.as_fd(),
            &Reply::Refused(Refusal::Evicted { by }.to_string()),
        );
        self.count(pool, "evicted");
        self.line(
            t.c,
            &format!("{label}-evicted"),
            &format!(
                "ADMIT-CONN-CLOSE socket={label} reason=evicted peer_uid={} peer_pid={} by_uid={} by_pid={}",
                gone.peer_uid, gone.peer_pid, by_peer.0, by_peer.1
            ),
        );
    }

    /// Reads connection `at` of pool `pool` once and acts on what came;
    /// whether the connection is still held.
    fn read_one(&mut self, turn: &mut Turn<'_, '_>, pool: usize, at: usize) -> bool {
        let got = recv(self.pools[pool].conns[at].fd.as_fd());
        self.take(turn, pool, at, got)
    }

    /// Acts on `got`, read from connection `at` of pool `pool`; whether
    /// the connection is still held.
    fn take(&mut self, turn: &mut Turn<'_, '_>, pool: usize, at: usize, got: Got) -> bool {
        let mut msg = match got {
            Got::Nothing => return true,
            Got::Gone => {
                self.pools[pool].conns.remove(at);
                self.count(pool, "closed-by-peer");
                return false;
            }
            Got::Message(msg) => msg,
        };
        let name = self.pools[pool].l.name.clone();
        let sticky = self.rules.identity == Identity::FirstMessage;
        if sticky && self.pools[pool].conns[at].first.is_none() {
            self.pools[pool].conns[at].first = Some(std::mem::take(&mut msg.sender));
        }
        let parsed = if msg.truncated || msg.pidfds > 1 {
            Err(Malformed::Control)
        } else {
            parse_request(&msg.bytes).and_then(|frame| {
                if msg.rights.len() == frame.rights() {
                    Ok(match frame {
                        Frame::Admit { label } => (label.to_owned(), None),
                        Frame::Enroll { label, policy, .. } => {
                            (label.to_owned(), Some(policy.to_owned()))
                        }
                    })
                } else {
                    Err(Malformed::Root)
                }
            })
        };
        let (label, policy) = match parsed {
            Ok(p) => p,
            Err(why) => {
                let conn = &self.pools[pool].conns[at];
                send_reply(conn.fd.as_fd(), &Reply::Refused(why.word().to_owned()));
                let (uid, pid) = (conn.peer_uid, conn.peer_pid);
                self.count(pool, why.word());
                self.line(
                    turn.c,
                    &format!("{name}-{}", why.word()),
                    &format!(
                        "ADMIT-CONN-CLOSE socket={name} reason={} bytes={} peer_uid={uid} peer_pid={pid}",
                        why.word(),
                        msg.bytes.len()
                    ),
                );
                if sticky {
                    return true;
                }
                self.pools[pool].conns.remove(at);
                return false;
            }
        };
        let conn = self.pools[pool].conns.remove(at);
        let sender = match self.rules.identity {
            Identity::Message => msg.sender,
            Identity::FirstMessage => conn.first.unwrap_or_default(),
            Identity::PeerCred => Sender {
                uid: Some(conn.peer_uid),
                pid: conn.peer_pid,
                pidfd: conn.peer_pidfd,
            },
        };
        let mut rights = std::mem::take(&mut msg.rights).into_iter();
        let mut reply = rights.next().map_or_else(
            || Reply::Refused(Malformed::Root.word().to_owned()),
            |root| {
                let extra = policy.map(|p| (p, rights.collect::<Vec<OwnedFd>>()));
                self.decide(turn, &name, &sender, root, &label, extra)
            },
        );
        // No OK leaves once the journals have failed, or once a stop is
        // pending, on any path.
        if matches!(reply, Reply::Admitted { .. } | Reply::Enrolled { .. }) {
            if turn.c.journals().failure().is_some() {
                reply = Reply::Refused(Refusal::JournalFailed.to_string());
            } else if (turn.stopping)() {
                reply = Reply::Refused(Refusal::Stopping.to_string());
            }
        }
        match &reply {
            Reply::Admitted { .. } | Reply::Enrolled { .. } => self.count(pool, "admitted"),
            Reply::Refused(_) => self.count(pool, "refused"),
        }
        send_reply(conn.fd.as_fd(), &reply);
        // An enrolled run's connection stays open for the response's
        // requests to its launcher (bn-1yt3).
        if let Reply::Enrolled { slot, .. } = reply
            && let Some(obs) = self.runs.get_mut(&slot).and_then(|r| r.observed.as_mut())
        {
            obs.link = Some(conn.fd);
        }
        false
    }

    /// Decides one request; registers the run when it is admitted.
    fn decide(
        &mut self,
        t: &mut Turn<'_, '_>,
        socket: &str,
        sender: &Sender,
        root: OwnedFd,
        label: &str,
        enroll: Option<(String, Vec<OwnedFd>)>,
    ) -> Reply {
        let enrolling = enroll.is_some();
        let pidfs = sender
            .pidfd
            .as_ref()
            .and_then(|p| nix::sys::stat::fstat(p.as_fd()).ok())
            .map_or(0, |s| s.st_ino);
        let who = format!(
            "socket={socket} uid={} pid={} pidfs={pidfs} label={label}",
            sender
                .uid
                .map_or_else(|| "none".to_owned(), |u| u.to_string()),
            sender.pid
        );
        let began = Instant::now();
        let decided = self.admit(t, sender, root, enroll);
        match decided {
            Ok((id, slot, root_pidfs)) => {
                let observed = self
                    .runs
                    .get(&slot)
                    .and_then(|r| r.observed.as_ref())
                    .map_or_else(String::new, |o| {
                        format!(
                            " policy={} cgroup_dev={} cgroup_ino={}",
                            o.policy, o.cgroup.0, o.cgroup.1
                        )
                    });
                let line_at = Instant::now();
                t.c.status_line(&format!(
                    "ADMIT admitted={id} slot={slot} root_pidfs={root_pidfs} {who}{observed}"
                ));
                let now = Instant::now();
                self.waits.note(
                    now.saturating_duration_since(began),
                    self.waits.registered + now.saturating_duration_since(line_at),
                );
                // The line is synced or the journals have failed (review
                // th-3aveqe): then the run is refused. It stays registered
                // and enrolled with no CLOSE, so it is never clean; the
                // service ends with exit 3 at its next turn, and the root,
                // never released, is the launcher's to end.
                if t.c.journals().failure().is_some() {
                    return Reply::Refused(Refusal::JournalFailed.to_string());
                }
                // A stop that came while it was decided: the run is
                // refused, and the stop ends it with every other open run
                // (review th-zbpdd7).
                if (t.stopping)() {
                    return Reply::Refused(Refusal::Stopping.to_string());
                }
                match (&self.observing, enrolling) {
                    (Some(o), true) => Reply::Enrolled {
                        run: id,
                        slot,
                        epoch: o.epoch,
                        lsm: o.lsm,
                    },
                    _ => Reply::Admitted { run: id, slot },
                }
            }
            Err(why) => {
                self.line(
                    t.c,
                    &format!("{socket}-refuse-{}", why.key()),
                    &format!(
                        "ADMIT-REFUSE {who} reason={}",
                        words(&why.to_string()).replace(' ', "-")
                    ),
                );
                Reply::Refused(why.to_string())
            }
        }
    }

    /// Enrolls `root` in the first free slot.
    ///
    /// An `ENROLL`ed run's mapping policy (`maps`) is installed at the slot
    /// before the root is enrolled there with [`super::origin::O_POLICY`],
    /// so no task of the run exists without it (bn-314v; the independent
    /// review's S1), and taken out again when that enrollment fails. A slot
    /// whose tag is still set is skipped. Returns the installed policy.
    fn enroll_free(
        &self,
        t: &Turn<'_, '_>,
        root: BorrowedFd<'_>,
        maps: Option<&super::mappings::Entries>,
    ) -> Result<Enrolled3, Refusal> {
        let errno = |e: io::Error| {
            Refusal::Mappings(format!("errno={}", e.raw_os_error().unwrap_or(libc::EIO)))
        };
        let mappings = self
            .observing
            .as_ref()
            .map(|o| (&o.mappings, o.procedure.forced.late_policy));
        let flags = if maps.is_some() {
            super::origin::O_POLICY
        } else {
            0
        };
        let open: Vec<u64> = t.c.open_runs().iter().map(|&(s, _)| s).collect();
        for slot in FIRST_SLOT..MAX_RUN {
            if open.contains(&slot) || self.runs.contains_key(&slot) {
                continue;
            }
            if let Some((m, _)) = mappings
                && m.tag(slot).map_err(errno)? != 0
            {
                continue;
            }
            let installed = match (mappings, maps) {
                (Some((m, late)), Some(e)) if late.is_zero() => {
                    Some(m.install(slot, e).map_err(errno)?)
                }
                _ => None,
            };
            let undo = || {
                if let (Some((m, _)), Some(i)) = (mappings, installed.as_ref()) {
                    m.remove(i);
                }
            };
            match t.origins.enroll_with(slot, root, flags) {
                Ok(e) => {
                    // The planted service's old order: the policy after the
                    // root's enrollment, late.
                    let installed = match (mappings, maps) {
                        (Some((m, late)), Some(ents)) if !late.is_zero() => {
                            std::thread::sleep(late);
                            m.install(slot, ents).ok()
                        }
                        _ => installed,
                    };
                    return Ok((slot, e, installed));
                }
                Err(
                    EnrollError::RunClaimed(_)
                    | EnrollError::RunLive { .. }
                    | EnrollError::HelperLive { .. },
                ) => undo(),
                Err(EnrollError::Origin(e)) => {
                    undo();
                    return Err(Refusal::Enroll(format!(
                        "origin errno={}",
                        e.raw_os_error().unwrap_or(libc::EIO)
                    )));
                }
                Err(e) => {
                    undo();
                    return Err(Refusal::Enroll(e.to_string()));
                }
            }
        }
        Err(Refusal::Enroll("no-free-slot".to_owned()))
    }

    /// Takes a run's mapping policy out of the sensor, if one was
    /// installed.
    fn unmap(&self, installed: Option<&super::mappings::Installed>) {
        if let (Some(o), Some(m)) = (self.observing.as_ref(), installed) {
            o.mappings.remove(m);
        }
    }

    /// An `ENROLL` request's policy and cgroup, checked; `None` for
    /// `ADMIT`. The response freezes and kills the cgroup the launcher
    /// passed, and reports those steps, so it must be the root's (review F3
    /// of bn-1yt3). The run's helper, if any, is checked by `helper_ok`
    /// (bn-285i), all before anything is enrolled.
    fn enrollment(
        &mut self,
        root: BorrowedFd<'_>,
        enroll: Option<(String, Vec<OwnedFd>)>,
        helper_ok: &dyn Fn(BorrowedFd<'_>) -> Result<(), String>,
    ) -> Result<Option<Checked>, Refusal> {
        let Some((digest, fds)) = enroll else {
            return Ok(None);
        };
        let Some(o) = self.observing.as_mut() else {
            return Err(Refusal::NoEnroll);
        };
        let checked = observed_of(&digest, fds)?;
        root_in_cgroup(&mut o.walker, root, checked.fds[0].as_fd())?;
        if let Some((h, _)) = &checked.helper {
            helper_ok(h.as_fd()).map_err(Refusal::Helper)?;
        }
        Ok(Some(checked))
    }

    /// Looks, once the run `id` is registered, for a ring of `io_uring` its
    /// root (pidfs inode `holder`) holds from before its admission
    /// ([`Walker::uring_held`], bn-3r89; plan 14.32): the sensor writes the
    /// run's `K_IO_URING` record when it finds one, and the run reads
    /// incomplete. A walk that fails cannot tell, so it is said in a status
    /// line that names the run, which the evaluator reads as the run's
    /// defect: the run reads incomplete, never clean.
    fn uring_held(&mut self, t: &mut Turn<'_, '_>, id: RunId, holder: u64) {
        let Some(o) = self.observing.as_mut() else {
            return;
        };
        let late = o.procedure.forced.uring_walk_late;
        if !late.is_zero() {
            std::thread::sleep(late);
        }
        if let Err(e) = o.walker.uring_held(holder) {
            t.c.status_line(&format!(
                "URING-WALK-FAIL run={id} error={}",
                words(&e.to_string()).replace(' ', "-")
            ));
        }
    }

    /// The root (pidfs inode `holder`) shares its memory with no process
    /// outside its thread group, by the sensor's walk ([`respond::flag::MM_SHARED`]):
    /// such a process (`clone` with `CLONE_VM` and not `CLONE_THREAD`) can
    /// store into the run's memory and remove its mappings, as no run task,
    /// so a ring's queues or other memory it shares with the run act for the
    /// run unseen (review th-2k8y74 of bn-3r89). Refused `NO root mm-shared`,
    /// as a root with a second thread is. A service without the walk (unit
    /// tests' admissions) does not check; a walk that fails refuses. The
    /// walk makes the root's watch entry, by which the sensor marks it for
    /// every task it makes sharing its memory from then on; one it cannot
    /// make refuses this root alone, `mm-mark-lost` (the independent
    /// review's findings 3 and 4).
    fn mm_alone(&mut self, holder: u64) -> Result<(), Refusal> {
        let leader = self.rules.leader;
        let Some(o) = self.observing.as_mut() else {
            return Ok(());
        };
        match o.walker.task(holder) {
            Ok(Some(r)) if r.flags & respond::flag::MM_MARK_LOST != 0 => {
                Err(Refusal::Root("mm-mark-lost".to_owned()))
            }
            Ok(Some(r)) if r.flags & respond::flag::MM_SHARED != 0 => {
                Err(Refusal::Root("mm-shared".to_owned()))
            }
            // A second thread, read with the watch, under the rule of
            // `root_shape` (review fr1 of bn-3r89, N1).
            Ok(Some(r)) if leader && r.flags & respond::flag::MM_THREADS != 0 => {
                Err(Refusal::Root("mm-shared".to_owned()))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(Refusal::Root(format!(
                "walk-{}",
                e.raw_os_error().unwrap_or(libc::EIO)
            ))),
        }
    }

    /// In a test service, waits the time `late` picks from its forcing
    /// ([`respond::Forcing`]); in the service, nothing.
    fn hold(&self, late: impl Fn(&respond::Forcing) -> Duration) {
        if let Some(o) = self.observing.as_ref() {
            let late = late(&o.procedure.forced);
            if !late.is_zero() {
                std::thread::sleep(late);
            }
        }
    }

    /// The first check of the memory of the root `root`
    /// ([`Admission::mm_alone`]), which starts the sensor's watch of it: the
    /// root's pidfs inode, and the recursion misses of the program that
    /// marks it ([`watch_misses`]) from before the check, for
    /// [`Admission::still_alone`]. In test services it waits
    /// [`respond::Forcing::shape_check_late`] before and
    /// [`respond::Forcing::mm_check_late`] after.
    ///
    /// It follows the check of the root's threads in `/proc`
    /// ([`root_shape`]). A thread the root makes in between is in no count
    /// there and was made before the watch, so its `task_newtask` did not
    /// mark the root: the walk flags a root with a second thread, which
    /// makes this check and the watch one snapshot (review fr1 of bn-3r89,
    /// N1).
    fn mm_first(
        &mut self,
        src: &dyn Source,
        root: BorrowedFd<'_>,
    ) -> Result<(u64, Option<u64>), Refusal> {
        self.hold(|f| f.shape_check_late);
        let holder = nix::sys::stat::fstat(root)
            .map_err(|e| Refusal::Root(format!("fstat {e}")))?
            .st_ino;
        let skips = watch_misses(src);
        self.mm_alone(holder)?;
        self.hold(|f| f.mm_check_late);
        Ok((holder, skips))
    }

    /// The second check of the root `root` (pidfs inode `holder`), after its
    /// enrollment: it still has one thread ([`root_shape`]) and shares its
    /// memory with no other task. The mark of a task the root made sharing
    /// its memory is written by a
    /// tracing program, which the kernel skips when it is already running
    /// on the CPU: a skip between the two checks, `skips` before and now,
    /// may have been the root's mark (the independent review's finding 4),
    /// and refuses it `mm-mark-lost`, as misses that cannot be read do. A
    /// service without the observer does not check. In test services it
    /// waits [`respond::Forcing::alone_check_late`] first.
    fn still_alone(
        &mut self,
        src: &dyn Source,
        root: BorrowedFd<'_>,
        holder: u64,
        skips: Option<u64>,
    ) -> Result<(), Refusal> {
        self.hold(|f| f.alone_check_late);
        root_task(root)
            .and_then(|r| root_shape(&self.rules, &r))
            .map_err(Refusal::Root)?;
        self.mm_alone(holder)?;
        if self.observing.is_some() && (skips.is_none() || skips != watch_misses(src)) {
            return Err(Refusal::Root("mm-mark-lost".to_owned()));
        }
        Ok(())
    }

    /// Registers an enrolled run's cgroup directory with the guard.
    fn guard_cgroup(&mut self, observed: Option<&mut Checked>) -> Result<(), Refusal> {
        if let (Some(o), Some(obs)) = (self.observing.as_mut(), observed) {
            obs.cgroup = o
                .guard
                .protect_dir(obs.fds[0].as_fd())
                .map_err(|e| Refusal::Guard(e.to_string()))?;
        }
        Ok(())
    }

    fn admit(
        &mut self,
        t: &mut Turn<'_, '_>,
        sender: &Sender,
        root: OwnedFd,
        enroll: Option<(String, Vec<OwnedFd>)>,
    ) -> Result<(RunId, u64, u64), Refusal> {
        if (t.stopping)() {
            return Err(Refusal::Stopping);
        }
        let origins = t.origins;
        let origin_of = |fd: BorrowedFd<'_>| group_origin(fd, &|f| origins.lookup(f));
        let uid = check_sender(
            &self.rules,
            &self.operators,
            t.c.journals().failure(),
            sender,
            &origin_of,
            &alive,
        )?;
        if let Some(spare) = self.rules.spare_descriptors {
            self.room(spare)?;
        }
        let task = root_task(root.as_fd()).map_err(Refusal::Root)?;
        if task.uid != uid {
            return Err(Refusal::Root(format!("uid={}", task.uid)));
        }
        root_shape(&self.rules, &task).map_err(Refusal::Root)?;
        let (holder, watch_skips) = self.mm_first(&*t.src, root.as_fd())?;
        // An ENROLL request's policy and cgroup, checked before anything is
        // enrolled.
        let mut observed = self.enrollment(root.as_fd(), enroll, &|h| {
            check_helper(h, sender, uid, &origin_of)
        })?;
        // An observed run's enclosing boundary, for a response once its
        // lineage is lost: the PID namespace its root is PID 1 of
        // (bn-1yt3). Without one the run is refused before the root is
        // enrolled, so a refused root carries no origin, and nothing it does
        // reaches another run (review FR1 of bn-1yt3); and so before the
        // guard takes its cgroup and before anything is registered (review
        // th-q0gtf2). A task's PID namespace, and its number there, never
        // change, so the boundary read now is the enrolled root's.
        let pidns = match (self.observing.as_mut(), observed.is_some()) {
            (Some(o), true) => Some(run_boundary(o.boot, || o.walker.boundary(holder))?),
            _ => None,
        };
        let (slot, enrolled, mut mapped) =
            self.enroll_free(t, root.as_fd(), observed.as_ref().map(|c| &c.maps))?;
        // Until it is registered, what the enrolled root does is no run's:
        // its records are counted, not charged to the open runs (review FR1
        // of bn-1yt3). A refusal from here on leaves it so.
        t.c.stray(slot, enrolled.counters().seq);
        // A thread the root made between the check above and its
        // enrollment carries no origin; one made after carries the run's.
        // So the root and its memory must still be alone now (bn-3r89).
        if let Err(why) = self.still_alone(&*t.src, root.as_fd(), holder, watch_skips) {
            self.orphans.push(enrolled);
            self.unmap(mapped.as_ref());
            return Err(why);
        }
        // The run's cgroup is the guard's before the reply, and so before
        // the launcher releases the root: an enrolled task may not open,
        // make or remove anything in it (comment 2 of bn-1szh).
        if let Err(why) = self.guard_cgroup(observed.as_mut()) {
            self.orphans.push(enrolled);
            self.unmap(mapped.as_ref());
            return Err(why);
        }
        // The helper's threads are marked before the reply, and so before
        // the root is released: every spend the run asks for is a write the
        // sensor captures (bn-285i).
        let helper = observed.as_ref().and_then(|o| o.helper.as_ref());
        let (leader, mut handle) = match helper
            .map(|(h, dir)| run_helper(origins, &enrolled, h.as_fd(), *dir))
            .transpose()
        {
            Ok(h) => h.unzip(),
            Err(why) => {
                self.not_helped(origins, enrolled, observed.as_ref(), mapped.as_ref());
                return Err(Refusal::Helper(why));
            }
        };
        let mut last = None;
        let registering = Instant::now();
        for _ in 0..4 {
            let id = RunId(fresh_id());
            self.waits.registered = registering.elapsed();
            match t.c.register_bounded(
                slot,
                id,
                Role::Run,
                holder,
                pidns,
                observed.is_none(),
                enrolled.counters(),
                &mut *t.src,
                Instant::now(),
            ) {
                Ok(()) => {
                    self.waits.registered = registering.elapsed();
                    // The slot is open: this cannot fail.
                    let _ = leader.map(|l| t.c.helper(slot, l));
                    let observed = observed
                        .take()
                        .map(|o| o.into_run(mapped.take(), handle.take()));
                    if observed.is_some() {
                        t.c.watch(slot, true);
                    }
                    self.uring_held(t, id, holder);
                    self.runs.insert(
                        slot,
                        Admitted {
                            id,
                            enrolled,
                            root,
                            ended: false,
                            stuck: false,
                            observed,
                        },
                    );
                    return Ok((id, slot, holder));
                }
                Err(CollectError::Journal(journal::Error::Exists(_))) => {}
                Err(e) => {
                    last = Some(e);
                    break;
                }
            }
        }
        Err(self.not_registered(origins, enrolled, observed.as_ref(), mapped.as_ref(), last))
    }

    /// A run enrolled whose helper could not be registered (bn-285i): as
    /// [`Admission::not_registered`], before anything was registered.
    fn not_helped(
        &mut self,
        origins: &Origins,
        enrolled: super::origin::Enrolled,
        observed: Option<&Checked>,
        mapped: Option<&super::mappings::Installed>,
    ) {
        if let (Some(o), Some(obs)) = (self.observing.as_mut(), observed) {
            let _ = o.guard.unprotect(obs.cgroup.0, obs.cgroup.1);
        }
        self.orphan(origins, enrolled, observed);
        self.unmap(mapped);
    }

    /// Orphans a run whose registration was refused: once its helper, if
    /// `observed` named one, is disarmed (bn-36lh), so a write or fork its
    /// broker has in flight counts against this run and not the slot's
    /// next; until then it is kept in [`Admission::armed`]. The disarm's
    /// clear and step are made now, before the refusal's reply; its wait is
    /// the waiter's, off this turn ([`Admission::disarm_again`]).
    fn orphan(
        &mut self,
        origins: &Origins,
        enrolled: super::origin::Enrolled,
        observed: Option<&Checked>,
    ) {
        if observed.is_none_or(|o| o.helper.is_none()) {
            self.orphans.push(enrolled);
            return;
        }
        let (ticket, error) = match origins.disarm_start(&enrolled) {
            Ok(t) => (Some(t), None),
            Err(e) => (None, Some(e.to_string())),
        };
        self.armed.push(Armed {
            enrolled,
            ticket,
            error,
            since: Instant::now(),
            told_fail: false,
            told_slow: false,
        });
    }

    /// Reads the disarm of each run in [`Admission::armed`]: one done joins
    /// the orphans; one whose start failed is started again. The first
    /// failure of each is said (`HELPER-DISARM-FAIL`), and a wait longer
    /// than [`DISARM_SLOW`] (`HELPER-DISARM-SLOW`), each once; a disarm
    /// either was said of is said done (`HELPER-DISARM-DONE`).
    fn disarm_again(&mut self, t: &mut Turn<'_, '_>) {
        for mut a in std::mem::take(&mut self.armed) {
            let slot = a.enrolled.origin().run;
            let root = a.enrolled.origin().pidfs;
            let state = match a.ticket {
                Some(ticket) => t.origins.disarmed(ticket),
                None => match t.origins.disarm_start(&a.enrolled) {
                    Ok(ticket) => {
                        a.ticket = Some(ticket);
                        t.origins.disarmed(ticket)
                    }
                    Err(e) => {
                        a.error = Some(e.to_string());
                        Disarm::Waiting
                    }
                },
            };
            if let Disarm::Failed(errno) = state {
                a.error = Some(io::Error::from_raw_os_error(errno).to_string());
            }
            if let Some(e) = a.error.take()
                && !a.told_fail
            {
                a.told_fail = true;
                t.c.status_line(&format!(
                    "HELPER-DISARM-FAIL slot={slot} root_pidfs={root} error={}",
                    words(&e).replace(' ', "-")
                ));
            }
            let waited = a.since.elapsed();
            if state == Disarm::Done {
                if a.told_fail || a.told_slow {
                    t.c.status_line(&format!(
                        "HELPER-DISARM-DONE slot={slot} root_pidfs={root} waited_ms={}",
                        waited.as_millis()
                    ));
                }
                self.orphans.push(a.enrolled);
                continue;
            }
            if !a.told_slow && waited >= DISARM_SLOW {
                a.told_slow = true;
                t.c.status_line(&format!(
                    "HELPER-DISARM-SLOW slot={slot} root_pidfs={root} waited_ms={}",
                    waited.as_millis()
                ));
            }
            self.armed.push(a);
        }
    }

    /// A run enrolled and not registered, for `last` (the registration's
    /// error): its root is the launcher's to end, and the slot is given back
    /// once the run has no live task; its cgroup leaves the guard and its
    /// mapping policy the sensor. The refusal.
    fn not_registered(
        &mut self,
        origins: &Origins,
        enrolled: super::origin::Enrolled,
        observed: Option<&Checked>,
        mapped: Option<&super::mappings::Installed>,
        last: Option<CollectError>,
    ) -> Refusal {
        self.orphan(origins, enrolled, observed);
        if let Some(o) = self.observing.as_mut() {
            if let Some(obs) = observed {
                let _ = o.guard.unprotect(obs.cgroup.0, obs.cgroup.1);
            }
            if let Some(m) = mapped {
                o.mappings.remove(m);
            }
        }
        match last {
            Some(CollectError::Journal(journal::Error::Failed(_))) => Refusal::JournalFailed,
            Some(CollectError::Journal(journal::Error::NoDescriptor { errno, .. })) => {
                Refusal::NoDescriptor(errno)
            }
            Some(e) => Refusal::Register(e.to_string()),
            None => Refusal::Register("no-fresh-id".to_owned()),
        }
    }

    /// Whether the service has descriptors for one more run (bn-389u):
    /// with it, those open now and the run's [`RUN_DESCRIPTORS`] must
    /// leave free the slots its pools do not hold yet and `spare`, under
    /// the soft `RLIMIT_NOFILE`. Otherwise a
    /// run admitted near the limit would make a later descriptor fail:
    /// an accept, which leaves an operator's connect unanswered in the
    /// backlog; a message's pidfd, which the kernel drops; or a run's
    /// journal, which fails the journals and ends the service.
    fn room(&self, spare: u64) -> Result<(), Refusal> {
        let need = RUN_DESCRIPTORS + spare + self.unheld();
        let limit = nofile_limit();
        let open = open_descriptors().ok();
        match open {
            Some(n) if n.saturating_add(need) <= limit => Ok(()),
            _ => Err(Refusal::Descriptors { open, limit, need }),
        }
    }

    /// The pools' slots that hold no connection.
    fn unheld(&self) -> u64 {
        self.pools
            .iter()
            .map(|p| {
                (p.l.rules.slots + p.l.operators.map_or(0, |o| o.slots))
                    .saturating_sub(p.conns.len()) as u64
            })
            .sum()
    }

    /// The descriptor limit and the runs that fit under it now, by
    /// [`Admission::room`]'s rule (review F4 of bn-389u).
    #[must_use]
    pub fn capacity(&self) -> Capacity {
        let spare = self.rules.spare_descriptors.unwrap_or(0);
        let unheld = self.unheld();
        let soft = nofile_limit();
        let open = open_descriptors().ok();
        Capacity {
            soft,
            hard: nofile_hard(),
            open,
            need: RUN_DESCRIPTORS + spare + unheld,
            fit: open.map_or(0, |n| runs_that_fit(n, soft, unheld, spare)),
        }
    }

    /// Ends each run whose root has exited, closes each ended run whose
    /// live count is 0, and gives its slot back.
    fn lifecycle(&mut self, t: &mut Turn<'_, '_>) {
        let slots: Vec<u64> = self.runs.keys().copied().collect();
        for slot in slots {
            self.watch(t, slot);
            let Some(r) = self.runs.get_mut(&slot) else {
                continue;
            };
            if !r.ended && !alive(r.root.as_fd()).unwrap_or(true) {
                match t.c.end(slot) {
                    Ok(()) => r.ended = true,
                    Err(e) => {
                        if !r.stuck {
                            r.stuck = true;
                            let id = r.id;
                            t.c.status_line(&format!(
                                "ADMIT-END-FAIL admitted={id} slot={slot} error={}",
                                words(&e.to_string()).replace(' ', "-")
                            ));
                        }
                        continue;
                    }
                }
            }
            if !r.ended {
                continue;
            }
            // A run with a registered helper closes only once the helper
            // has exited (bn-285i, review th-x97u54 of cr-2vz21z): a spend
            // it serves may still write the ledger after the run's last
            // task, and until the slot is given back that write is the
            // run's record and the revocation reaches it. The launcher ends
            // the broker once the command has ended, before it reads the
            // verdict.
            // A helper that outlives its run by HELPER_LIVE_TOLD holds it
            // open: said once on the status log (review F6 of bn-285i). It
            // holds the service's stop only until the stop's settle and
            // grace have passed: with no live task in the run's origin, the
            // stop then exits with the run open (`EXIT open runs=N`, exit
            // 4), and the next start makes it EPOCHLOST (plan 14.35).
            if let Some(obs) = r.observed.as_mut()
                && let Some(fd) = obs.helper_fd.as_ref()
                && alive(fd.as_fd()).unwrap_or(true)
            {
                let (since, told) = obs
                    .helper_live
                    .get_or_insert_with(|| (Instant::now(), false));
                if !*told && since.elapsed() >= HELPER_LIVE_TOLD {
                    *told = true;
                    let pid =
                        std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
                            .ok()
                            .and_then(|i| proc_field(&i, "Pid").map(str::to_owned))
                            .unwrap_or_default();
                    let id = r.id;
                    t.c.status_line(&format!(
                        "HELPER-LIVE admitted={id} slot={slot} pid={pid} waited_s={}",
                        since.elapsed().as_secs()
                    ));
                }
                continue;
            }
            // Nor while a task the helper made lives (bn-2nnh): a child or
            // thread of the broker that outlives it carries the slot's
            // helper mark, and a write of it after the run's fence would be
            // numbered in the slot's sequence and read as a record of the
            // next run of the slot (docs/sandbox-plan.md 14.35). The fence
            // refuses while the count is above 0 (Origins::closure); this
            // says so once on the status log, as HELPER-LIVE does.
            if let Some(obs) = r.observed.as_mut()
                && obs.helper_fd.is_some()
            {
                let tasks = t.origins.counters(slot).map_or(1, |c| c.helper_live);
                if tasks != 0 {
                    let (since, told) = obs
                        .helper_tasks_live
                        .get_or_insert_with(|| (Instant::now(), false));
                    if !*told && since.elapsed() >= HELPER_LIVE_TOLD {
                        *told = true;
                        let id = r.id;
                        t.c.status_line(&format!(
                            "HELPER-TASKS-LIVE admitted={id} slot={slot} tasks={tasks} waited_s={}",
                            since.elapsed().as_secs()
                        ));
                    }
                    continue;
                }
            }
            match t.c.close(slot, &mut *t.src, Instant::now()) {
                Ok(_) => {
                    if let Some(mut r) = self.runs.remove(&slot) {
                        if let Some(obs) = r.observed.as_mut() {
                            self.conclude(t.c, r.id, obs);
                        }
                        if let Err(u) = t.origins.release(r.enrolled) {
                            self.orphans.push(u.enrolled);
                        }
                    }
                }
                Err(CollectError::Live { .. }) => {}
                Err(e) => {
                    if !r.stuck {
                        r.stuck = true;
                        let id = r.id;
                        t.c.status_line(&format!(
                            "ADMIT-CLOSE-FAIL admitted={id} slot={slot} error={}",
                            words(&e.to_string()).replace(' ', "-")
                        ));
                    }
                }
            }
        }
        self.disarm_again(t);
        let orphans = std::mem::take(&mut self.orphans);
        for e in orphans {
            if let Err(u) = t.origins.release(e) {
                self.orphans.push(u.enrolled);
            }
        }
    }

    /// Judges the events admitted to the enrolled run on `slot` since the
    /// last turn; at its first violation, runs the response (bn-1yt3).
    fn watch(&mut self, t: &mut Turn<'_, '_>, slot: u64) {
        let Some(run) = self.runs.get_mut(&slot) else {
            return;
        };
        let id = run.id;
        let Some(obs) = run.observed.as_mut().filter(|o| !o.responded) else {
            return;
        };
        // The first violation, or the first send the detector could not
        // judge; the events after either are not judged live.
        let found =
            t.c.take_watched(slot)
                .iter()
                .find_map(|p| {
                    obs.detector
                        .event(p)
                        .map(Some)
                        .or_else(|| obs.detector.unjudged().map(|_| None))
                })
                .flatten();
        // Sends past what the detector holds for their connection's lost
        // record may go unjudged live: the run cannot be called complete,
        // and is not ended for it, since the loss may be another run's
        // (review S1 of bn-1yt3).
        if obs.detector.overflowed() && !obs.overflow_told {
            obs.overflow_told = true;
            t.c.status_line(&watch_overflow_line(id, slot, &obs.detector));
        }
        // The evidence first, durable before anything is done (9.5).
        let Some((ending, evidence)) = respond::evidence(found.as_ref(), obs.detector.unjudged())
        else {
            return;
        };
        obs.responded = true;
        t.c.watch(slot, false);
        let Some(observing) = self.observing.as_mut() else {
            return;
        };
        // Latched: the record was kept (not dropped by the journal's bound
        // or a failure) and is on disk, with every record admitted before
        // it, of every run (bn-314e review S4). The response goes on either
        // way.
        let latched = t.c.latch_evidence(slot, &evidence);
        let cg = respond::Cgroup {
            dir: obs.fds[0].as_fd(),
            freeze: obs.fds[1].as_fd(),
            kill: obs.fds[2].as_fd(),
        };
        let mut launcher = obs
            .link
            .as_ref()
            .map(|fd| LauncherLink(fd.as_fd(), LAUNCHER_WAIT));
        // The launcher learns why its run ends before anything ends it.
        let notified = launcher
            .as_ref()
            .is_some_and(|l| l.send(&launcher_notice(ending)).is_ok());
        let c = &mut *t.c;
        let mut dropped = 0_u64;
        let from = *self.first_response.get_or_insert_with(Instant::now);
        let mut forced;
        let walk: &mut dyn respond::Walk = if observing.procedure.forced.walks_as_they_are() {
            &mut observing.walker
        } else {
            forced = respond::Forced::new(&mut observing.walker, &observing.procedure.forced, from);
            &mut forced
        };
        let out = respond::violation(
            &observing.procedure,
            walk,
            slot,
            &cg,
            obs.helper.as_ref(),
            launcher.as_mut().map(|l| l as &mut dyn respond::Launcher),
            &mut |step| {
                if !c.respond(slot, step) {
                    dropped += 1;
                }
            },
        );
        let synced = c.sync(slot) && dropped == 0;
        c.status_line(&format!(
            "RESPOND admitted={id} slot={slot} why={} latched={} synced={} dropped={dropped} notified={} {}",
            ending.word(),
            u8::from(latched),
            u8::from(synced),
            u8::from(notified),
            out.summary()
        ));
    }

    /// An `ENROLL`ed run has closed: its cgroup leaves the guard, and the
    /// evaluator judges its journal, as it reached the disk, against its
    /// policy and writes the verdict ([`write_verdict`]). A failure is a
    /// status line; the launcher then finds no verdict.
    fn conclude(&mut self, c: &mut Collector, id: RunId, obs: &mut RunObserved) {
        let Some(o) = self.observing.as_mut() else {
            return;
        };
        if let Err(e) = o.guard.unprotect(obs.cgroup.0, obs.cgroup.1) {
            c.status_line(&format!(
                "ADMIT-GUARD-REMOVE-FAIL admitted={id} error={}",
                words(&e.to_string()).replace(' ', "-")
            ));
        }
        if let Some(m) = obs.mapped.take() {
            o.mappings.remove(&m);
        }
        let status = super::evaluate::Status::read(&o.status_log);
        let verdict =
            super::evaluate::evaluate_run(&o.journal_dir, id, &status, Some(&mut obs.judge));
        let text = format!(
            "{VERDICT_MAGIC}\nepoch {:016x}\npolicy {}\n{}",
            o.epoch,
            obs.policy,
            verdict.render()
        );
        match write_verdict(&o.reports_dir, id, text.as_bytes()) {
            Ok(()) => c.status_line(&format!(
                "ADMIT-VERDICT admitted={id} class={}",
                verdict.class.name()
            )),
            Err(e) => c.status_line(&format!(
                "ADMIT-VERDICT-FAIL admitted={id} error={}",
                words(&e.to_string()).replace(' ', "-")
            )),
        }
    }

    /// Stops admission: writes each socket's counts ([`Admission::finish`])
    /// and closes every listener and connection, so nothing more is
    /// accepted or answered. A connection still in a backlog is reset.
    pub fn stop(&mut self, c: &mut Collector) {
        self.finish(c);
        self.pools.clear();
    }

    /// Ends and closes the admitted runs whose time has come, and releases
    /// what can be released (one turn's lifecycle, with nothing accepted);
    /// the runs admitted and not yet closed. An enrollment whose run was
    /// never registered is no run: its root was refused, and is its
    /// launcher's to end.
    pub fn settle(&mut self, t: &mut Turn<'_, '_>) -> usize {
        self.lifecycle(t);
        self.runs.len()
    }

    /// Ends every run admitted and not yet closed, because the service is
    /// stopping (bn-3aka; the user's decision of 2026-12-14, which replaced
    /// waiting for the runs). Call it after [`Admission::stop`], with
    /// `stopped`, when the stop was taken.
    ///
    /// For each run in turn, by slot: the events admitted to it so far are
    /// judged first (a violation among them is responded to as one); then
    /// the stop's record ([`Collector::latch_stop`]) is journaled and synced,
    /// with every record admitted before it, of every run,
    /// so the run reads incomplete with the stop as its reason
    /// (`stopped`) whatever comes after; the launcher, when the run has a
    /// connection, is told `RESPONDING stopped`; and the response runs
    /// ([`respond::stop`]): the four steps for a run with its cgroup's
    /// descriptors, kill by origin alone for one admitted without them. Its
    /// steps are journaled and synced, and a `RESPOND … why=stopped` status
    /// line sums them up. The collector is polled after each run.
    ///
    /// Every run gets its response; none is skipped, however long the
    /// others took (review th-1cw7bf). The runs share the procedure's stop
    /// budget instead: each response's waits for confirmation are cut to
    /// what is left of the budget over the runs left
    /// ([`Procedure::within`](respond::Procedure::within)), so the responses
    /// end about the budget after the stop, and each still signals every
    /// task of its origin.
    ///
    /// A run its own response ended before the stop, at a violation or at
    /// a send it could not judge (in this call's judging too), is left as
    /// it is: no stop record and no second response, so it reads violated,
    /// and its launcher's report keeps the violation as its stop reason.
    ///
    /// The runs then close as any run does ([`Admission::settle`]): once
    /// their root has ended and nothing of them is live. Returns how many
    /// runs were responded to and ended already (and, under the planted
    /// [`OnStop::Defer`](respond::OnStop::Defer) only, deferred).
    pub fn end_runs(
        &mut self,
        t: &mut Turn<'_, '_>,
        stopped: Instant,
        why: respond::Ending,
    ) -> Ended {
        let procedure = self.procedure();
        self.stopped = Some(stopped);
        self.first_response.get_or_insert(stopped);
        let until = stopped + procedure.stop_budget;
        // The stop's boundary: every event reserved before now is read, so
        // the judging below sees it (review th-i1k8ul). A drain that did not
        // get there leaves events of the runs unjudged: their stop record
        // says so, and they read incomplete for it.
        let drained = !procedure.forced.no_drain && t.c.drain_at_stop(&mut *t.src, Instant::now());
        let slots: Vec<u64> = self.runs.keys().copied().collect();
        let mut left = slots.len();
        let (mut ended, mut deferred, mut already) = (0, 0, 0);
        for slot in slots {
            self.watch(t, slot);
            if self.ended_already(slot) {
                self.ended.insert(slot);
                already += 1;
                left -= 1;
                continue;
            }
            let rest = until.saturating_duration_since(Instant::now());
            if procedure.on_stop == respond::OnStop::Defer && rest.is_zero() {
                self.defer_stop(t.c, slot);
                deferred += 1;
                left -= 1;
                continue;
            }
            let share = rest / u32::try_from(left).unwrap_or(u32::MAX);
            if self.stop_one(t.c, slot, share, !drained, why) {
                self.ended.insert(slot);
            }
            ended += 1;
            left -= 1;
            t.c.poll(&mut *t.src, Instant::now());
        }
        Ended {
            ended,
            deferred,
            already,
            drained,
        }
    }

    /// While the stop waits for the runs it ended to close
    /// ([`Admission::end_runs`]): kill by origin again for each run still
    /// open whose origin has a live task (review th-24hlay), as a signal
    /// that failed, a walk that failed, or a task born after a walk with
    /// no wait left can leave one. Only a run a response ended is retried
    /// (so not one a planted stop skipped). Each retry is journaled
    /// (`kill-again`) with a `RESPOND-AGAIN` status line; neither is needed
    /// for the kill, which a journal failure does not stop; the line is
    /// written when it changes and each [`AGAIN_LINE_EVERY`] (review N2 of
    /// bn-3aka), so a task that outlives `SIGKILL` for days does not fill
    /// the status log. Returns each run whose origin is not seen empty
    /// after its retry, one with a live task or whose walk failed, and
    /// whether a retry ran ([`Retried::add`]).
    pub fn kill_again(&mut self, turn: &mut Turn<'_, '_>) -> Retried {
        let from = self.first_response.unwrap_or_else(Instant::now);
        let mut out = Retried::default();
        let Some(obs) = self.observing.as_mut() else {
            return out;
        };
        for (&slot, run) in self.runs.iter().filter(|(s, _)| self.ended.contains(s)) {
            let mut dropped = 0_u64;
            let col = &mut *turn.c;
            let procedure = obs.procedure;
            let mut forced;
            let walk: &mut dyn respond::Walk = if procedure.forced.walks_as_they_are() {
                &mut obs.walker
            } else {
                forced = respond::Forced::new(&mut obs.walker, &procedure.forced, from);
                &mut forced
            };
            let again = respond::kill_again(&procedure, walk, slot, &mut |step| {
                if !col.respond(slot, step) {
                    dropped += 1;
                }
            });
            let Some(retry) = again else {
                continue;
            };
            let synced = col.sync(slot) && dropped == 0;
            let step = &retry.tasks;
            let line = format!(
                "RESPOND-AGAIN admitted={} slot={slot} synced={} kill_by_origin={} signalled={} failed={} left={}",
                run.id,
                u8::from(synced),
                step.status.word(),
                step.signalled,
                step.failed,
                step.left
            );
            let now = Instant::now();
            if again_line_due(self.again_said.get(&slot), &line, now) {
                col.status_line(&line);
                self.again_said.insert(slot, (line, now));
            }
            out.add(run.id, slot, &retry);
        }
        out
    }

    /// Whether the run on `slot` was ended by its own response, to a
    /// violation or a send it could not judge, before the stop: the stop
    /// adds nothing to it, so it reads violated, not stopped. Under the
    /// planted [`OnStop::Again`](respond::OnStop::Again), never.
    fn ended_already(&self, slot: u64) -> bool {
        let again = self
            .observing
            .as_ref()
            .is_some_and(|o| o.procedure.on_stop == respond::OnStop::Again);
        !again
            && self
                .runs
                .get(&slot)
                .and_then(|r| r.observed.as_ref())
                .is_some_and(|o| o.responded)
    }

    /// The stop's response to the run on `slot` ([`Admission::end_runs`]),
    /// its waits cut to `share`; whether a response ran. With `undrained`,
    /// the stop's drain did not reach the stop: a run with a live detector
    /// gets the unjudged stop record ([`journal::STOP_UNJUDGED`]). `why`
    /// is the launcher's word for it: a stop, or a journal failure.
    fn stop_one(
        &mut self,
        c: &mut Collector,
        slot: u64,
        share: Duration,
        undrained: bool,
        why: respond::Ending,
    ) -> bool {
        let on_stop = self.procedure().on_stop;
        let Some(run) = self.runs.get_mut(&slot) else {
            return false;
        };
        let id = run.id;
        let unjudged = undrained && run.observed.is_some() && on_stop != respond::OnStop::Unmarked;
        // The stop first, durable before anything is done (9.5), with every
        // record admitted before it.
        let latched = c.latch_stop(slot, unjudged);
        if let Some(obs) = run.observed.as_mut() {
            obs.responded = true;
            c.watch(slot, false);
        }
        let obs = run.observed.as_ref();
        let cg = obs.map(|o| respond::Cgroup {
            dir: o.fds[0].as_fd(),
            freeze: o.fds[1].as_fd(),
            kill: o.fds[2].as_fd(),
        });
        let (procedure, launcher_wait) = self
            .observing
            .as_ref()
            .map_or((respond::Procedure::SERVICE, LAUNCHER_WAIT), |o| {
                o.procedure.within(share, LAUNCHER_WAIT)
            });
        let mut launcher = obs
            .and_then(|o| o.link.as_ref())
            .map(|fd| LauncherLink(fd.as_fd(), launcher_wait));
        // The launcher learns why its run ends before anything ends it.
        let notified = launcher
            .as_ref()
            .is_some_and(|l| l.send(&launcher_notice(why)).is_ok());
        let mut dropped = 0_u64;
        let out = {
            let mut journal = |step: &str| {
                if !c.respond(slot, step) {
                    dropped += 1;
                }
            };
            let from = self.first_response.unwrap_or_else(Instant::now);
            if let Some(o) = self.observing.as_mut() {
                let mut forced;
                let w: &mut dyn respond::Walk = if o.procedure.forced.walks_as_they_are() {
                    &mut o.walker
                } else {
                    forced = respond::Forced::new(&mut o.walker, &o.procedure.forced, from);
                    &mut forced
                };
                respond::stop(
                    &procedure,
                    w,
                    slot,
                    cg.as_ref(),
                    obs.and_then(|o| o.helper.as_ref()),
                    launcher.as_mut().map(|l| l as &mut dyn respond::Launcher),
                    &mut journal,
                )
            } else {
                // Only a test's admission has no walk: nothing can end the
                // run, and the step says so.
                journal("stop-response status=unknown reason=no-walk");
                None
            }
        };
        let synced = c.sync(slot) && dropped == 0;
        c.status_line(&format!(
            "RESPOND admitted={id} slot={slot} why={} latched={} synced={} dropped={dropped} notified={} share_ms={} {}",
            why.word(),
            u8::from(latched),
            u8::from(synced),
            u8::from(notified),
            share.as_millis(),
            out.as_ref()
                .map_or_else(|| "summary none".to_owned(), respond::Outcome::summary)
        ));
        out.is_some()
    }

    /// Under the planted [`OnStop::Defer`](respond::OnStop::Defer), a run
    /// the stop reached once its budget was spent
    /// ([`Admission::end_runs`]): the stop's record, and a status line.
    fn defer_stop(&self, c: &mut Collector, slot: u64) {
        let Some(run) = self.runs.get(&slot) else {
            return;
        };
        let id = run.id;
        let latched = c.latch_stop(slot, false);
        c.status_line(&format!(
            "STOP-DEFERRED admitted={id} slot={slot} latched={}",
            u8::from(latched)
        ));
    }

    /// Writes each socket's counts to the status log; the service is
    /// stopping.
    pub fn finish(&mut self, c: &mut Collector) {
        use std::fmt::Write as _;
        c.status_line(&self.waits.line());
        for p in &self.pools {
            let mut line = format!("ADMIT-STATS socket={}", p.l.name);
            for (k, v) in &p.counts.0 {
                let _ = write!(line, " {k}={v}");
            }
            c.status_line(&line);
        }
    }
}

/// What one round of [`Admission::kill_again`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Retried {
    /// Whether a retry ran: its origin had a live task, or its walk
    /// failed, when it began.
    pub acted: bool,
    /// The runs whose origin is not seen empty after their retry.
    pub survivors: Vec<Survivor>,
}

impl Retried {
    /// Counts the retry of run `id` on `slot`: it acted, whatever it
    /// signalled, so the stop's grace counts from the last retry that saw
    /// a live task (review R5 of the recheck of bn-3aka; N1 counted only a
    /// retry that signalled one, so a task that ended by itself, or whose
    /// signal failed, during a retry that then saw its origin empty left
    /// the grace counting from an earlier one); and the run survives when
    /// its origin is not seen empty after it.
    pub fn add(&mut self, id: RunId, slot: u64, retry: &respond::Again) {
        self.acted = true;
        if retry.survived() {
            self.survivors.push(Survivor {
                id,
                slot,
                live: retry
                    .live
                    .as_ref()
                    .map(|rows| rows.iter().map(|r| r.pid).collect())
                    .map_err(|&e| e),
            });
        }
    }
}

/// How often a retried run's `RESPOND-AGAIN` line is written when it does
/// not change ([`Admission::kill_again`]).
pub const AGAIN_LINE_EVERY: Duration = Duration::from_secs(10);

/// Whether a retry's `RESPOND-AGAIN` `line` is written at `now`, after the
/// run's `last` line and its time: when there is none, when it changed,
/// and each [`AGAIN_LINE_EVERY`] when it did not.
#[must_use]
pub fn again_line_due(last: Option<&(String, Instant)>, line: &str, now: Instant) -> bool {
    last.is_none_or(|(said, at)| {
        said != line || now.saturating_duration_since(*at) >= AGAIN_LINE_EVERY
    })
}

/// A run a stop ended whose origin is not seen empty after a retry of
/// kill by origin ([`Admission::kill_again`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Survivor {
    /// The run.
    pub id: RunId,
    /// Its slot.
    pub slot: u64,
    /// The PIDs of its origin's live tasks, or the errno of the walk that
    /// could not tell.
    pub live: Result<Vec<u32>, i32>,
}

impl Survivor {
    /// The run and what is live of it, in words: `run 7 (slot 2): PID 10 11`,
    /// or `…: its walk failed, errno 5`.
    #[must_use]
    pub fn words(&self) -> String {
        match &self.live {
            Ok(pids) => {
                let pids: Vec<String> = pids.iter().map(ToString::to_string).collect();
                format!(
                    "run {} (slot {}): PID {}",
                    self.id,
                    self.slot,
                    pids.join(" ")
                )
            }
            Err(errno) => format!(
                "run {} (slot {}): its walk failed, errno {errno}",
                self.id, self.slot
            ),
        }
    }
}

/// What [`Admission::end_runs`] did with the runs a stop found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    /// Runs it responded to.
    pub ended: usize,
    /// Runs the planted [`OnStop::Defer`](respond::OnStop::Defer) reached
    /// past the budget: the stop's record only.
    pub deferred: usize,
    /// Runs their own response had ended before the stop.
    pub already: usize,
    /// Whether every event reserved before the stop's judging was read
    /// ([`Collector::drain_at_stop`]).
    pub drained: bool,
}

/// How long the service waits for its launcher's answer to a request.
pub const LAUNCHER_WAIT: Duration = Duration::from_millis(500);

/// The service's request to a launcher on the `ENROLL` connection.
///
/// It is sent only when the kernel refused the service's own write to
/// the run's cgroup: `ASK FREEZE` or `ASK KILL`, a line. The launcher answers `DONE
/// <word> <errno>`, 0 when it wrote the file ([`launcher_answer`]).
#[must_use]
pub fn launcher_request(what: Ask) -> String {
    format!("ASK {}\n", what.word())
}

/// The launcher's answer to `request`: `DONE <word> <errno>`.
#[must_use]
pub fn launcher_answer(what: Ask, errno: i32) -> String {
    format!("DONE {} {errno}\n", what.word())
}

/// The service's notice to a launcher, `RESPONDING <why>`, sent before
/// the response's first step.
///
/// The service found a violation (`violation`), or its detector could not
/// judge a send (`unjudged`, review B1 of bn-1yt3), or it is stopping
/// (`stopped`, bn-3aka), and is ending the run.
/// It asks for nothing; the launcher's report says why the run ended,
/// even when its root was killed before it could report the command's
/// status.
#[must_use]
pub fn launcher_notice(why: respond::Ending) -> String {
    format!("RESPONDING {}\n", why.word())
}

/// A line a launcher was sent on the `ENROLL` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToLauncher {
    /// `ASK FREEZE` or `ASK KILL` ([`launcher_request`]).
    Ask(Ask),
    /// `RESPONDING <why>` ([`launcher_notice`]).
    Responding(respond::Ending),
}

/// Reads a line a launcher was sent, without its newline.
#[must_use]
pub fn parse_launcher_request(line: &[u8]) -> Option<ToLauncher> {
    match line {
        b"ASK FREEZE" => Some(ToLauncher::Ask(Ask::Freeze)),
        b"ASK KILL" => Some(ToLauncher::Ask(Ask::Kill)),
        _ => line
            .strip_prefix(b"RESPONDING ")
            .and_then(respond::Ending::of_word)
            .map(ToLauncher::Responding),
    }
}

/// A run's launcher, through its `ENROLL` connection, and how long a
/// request on it waits for the launcher's answer.
struct LauncherLink<'a>(BorrowedFd<'a>, Duration);

impl LauncherLink<'_> {
    /// Sends `line` whole without waiting; the errno otherwise.
    fn send(&self, line: &str) -> Result<(), i32> {
        // SAFETY: send from a live buffer, no SIGPIPE.
        let n = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                line.as_ptr().cast(),
                line.len(),
                libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
            )
        };
        if usize::try_from(n).ok() == Some(line.len()) {
            Ok(())
        } else {
            Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO))
        }
    }
}

impl respond::Launcher for LauncherLink<'_> {
    fn ask(&mut self, what: Ask) -> Result<(), i32> {
        self.send(&launcher_request(what))?;
        let want = format!("DONE {} ", what.word());
        let until = Instant::now() + self.1;
        let mut got = Vec::new();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(libc::ETIMEDOUT);
            }
            let mut p = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = libc::c_int::try_from(left.as_millis().max(1)).unwrap_or(500);
            // SAFETY: one pollfd.
            if unsafe { libc::poll(&raw mut p, 1, ms) } <= 0 {
                continue;
            }
            let mut b = [0_u8; 64];
            // SAFETY: recv into a live buffer, without waiting.
            let n = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    b.as_mut_ptr().cast(),
                    b.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            let Ok(n) = usize::try_from(n) else {
                let e = io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO);
                if e == libc::EAGAIN || e == libc::EINTR {
                    continue;
                }
                return Err(e);
            };
            if n == 0 {
                return Err(libc::EPIPE);
            }
            got.extend_from_slice(&b[..n]);
            if let Some(end) = got.iter().position(|&c| c == b'\n') {
                let line = String::from_utf8_lossy(&got[..end]).into_owned();
                return match line.strip_prefix(&want).and_then(|e| e.parse::<i32>().ok()) {
                    Some(0) => Ok(()),
                    Some(e) => Err(e),
                    None => Err(libc::EPROTO),
                };
            }
            if got.len() > 64 {
                return Err(libc::EPROTO);
            }
        }
    }
}

/// The policy and cgroup of an `ENROLL` request, checked.
struct Checked {
    /// The run's pass broker to register as its helper, and the ledger's
    /// directory (bn-285i).
    helper: Option<(OwnedFd, (u64, u64))>,
    judge: Judge,
    /// The run's `P_authorized` as the sensor's mapping checks read it.
    maps: super::mappings::Entries,
    policy: String,
    cgroup: (u64, u64),
    fds: [OwnedFd; 3],
}

impl Checked {
    /// The run's observation once it is registered, with its mapping
    /// policy as installed and its helper's handle (bn-285i).
    fn into_run(
        self,
        mapped: Option<super::mappings::Installed>,
        helper: Option<super::origin::HelperHandle>,
    ) -> RunObserved {
        RunObserved {
            detector: super::evaluate::Detector::new(self.judge.clone()),
            judge: self.judge,
            policy: self.policy,
            cgroup: self.cgroup,
            fds: self.fds,
            mapped,
            helper,
            helper_fd: self.helper.map(|(fd, _)| fd),
            helper_live: None,
            helper_tasks_live: None,
            responded: false,
            overflow_told: false,
            link: None,
        }
    }
}

/// Checks an `ENROLL` request's descriptors after the root (the cgroup
/// directory, `cgroup.freeze`, `cgroup.kill`, the policy) against the
/// frame's policy digest, and builds the run's judge, its approval's end
/// placed by the service's own clock reading now (comment 1 of bn-1szh).
fn observed_of(digest: &str, mut fds: Vec<OwnedFd>) -> Result<Checked, Refusal> {
    let helper = (fds.len() == 5).then(|| fds.pop()).flatten();
    let Ok([dir, freeze, kill, policy]) = <[OwnedFd; 4]>::try_from(fds) else {
        return Err(Refusal::Cgroup("descriptors".to_owned()));
    };
    let bytes = read_policy(policy.as_fd()).map_err(Refusal::Policy)?;
    if super::policy::digest(&bytes) != digest {
        return Err(Refusal::Policy("digest-differs".to_owned()));
    }
    let doc = super::policy::PolicyDoc::decode(&bytes).map_err(Refusal::Policy)?;
    // A helper comes with the ledger's directory its writes are captured
    // in, and the directory only with a helper (bn-285i).
    let helper = match (helper, doc.ledger_dir) {
        (Some(h), Some(dir)) => Some((h, dir)),
        (None, None) => None,
        (Some(_), None) => return Err(Refusal::Policy("helper-without-ledger-dir".to_owned())),
        (None, Some(_)) => return Err(Refusal::Policy("ledger-dir-without-helper".to_owned())),
    };
    let clocks = Clocks {
        wall: time::OffsetDateTime::now_utc(),
        mono: monotonic_ns(),
    };
    let mut authorized = doc.authorized(clocks).map_err(Refusal::Policy)?;
    let id = check_cgroup(dir.as_fd(), freeze.as_fd(), kill.as_fd()).map_err(Refusal::Cgroup)?;
    // The run's tasks may be in the run's cgroup and return to it; a move
    // out of it is a departure (bn-g5qr). The run may not move tasks into
    // it itself: no `cgroup.procs` is granted.
    authorized.cgroups.push(CgroupGrant { id, procs: None });
    Ok(Checked {
        helper,
        maps: super::mappings::entries(&authorized.files),
        judge: Judge::new(authorized, 0),
        policy: digest.to_owned(),
        cgroup: (0, 0),
        fds: [dir, freeze, kill],
    })
}

/// `CLOCK_MONOTONIC` now, in ns: the clock of the sensor's records.
fn monotonic_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec it is given.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(t.tv_nsec).unwrap_or(0)
}

/// The bytes of a policy memfd: it must be sealed against writes and
/// resizing, so that what was hashed is what is kept, and no larger than
/// [`super::policy::MAX_BYTES`].
fn read_policy(fd: BorrowedFd<'_>) -> Result<Vec<u8>, String> {
    // SAFETY: F_GET_SEALS on a live descriptor.
    let seals = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 {
        return Err(format!(
            "not-a-memfd errno={}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        ));
    }
    let need = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if seals & need != need {
        return Err(format!("not-sealed seals={seals:#x}"));
    }
    let st = nix::sys::stat::fstat(fd).map_err(|e| format!("fstat {e}"))?;
    let len = usize::try_from(st.st_size).unwrap_or(usize::MAX);
    if len > super::policy::MAX_BYTES {
        return Err(format!("size={len}"));
    }
    let mut buf = vec![0_u8; len];
    let mut at = 0;
    while at < len {
        let n = nix::sys::uio::pread(fd, &mut buf[at..], i64::try_from(at).unwrap_or(0))
            .map_err(|e| format!("read {e}"))?;
        if n == 0 {
            return Err("short".to_owned());
        }
        at += n;
    }
    Ok(buf)
}

/// Whether the root, whose pidfd is `root`, is in the cgroup whose
/// directory is `dir`, by the kernel's own word: the sensor's walk reads
/// the task's cgroup ID, which is that directory's inode number. A
/// launcher that passed another cgroup, an empty decoy say, is refused, so
/// a freeze or `cgroup.kill` confirmed is of the cgroup the run's root was
/// in when it was enrolled.
fn root_in_cgroup(
    w: &mut Walker,
    root: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
) -> Result<(), Refusal> {
    let ino = |fd: BorrowedFd<'_>| {
        nix::sys::stat::fstat(fd)
            .map(|st| st.st_ino)
            .map_err(|e| Refusal::Cgroup(format!("fstat {e}")))
    };
    let (pidfs, cgroup) = (ino(root)?, ino(dir)?);
    match w.task(pidfs) {
        Ok(Some(r)) if r.cgid == cgroup => Ok(()),
        Ok(Some(r)) => Err(Refusal::Cgroup(format!(
            "root-not-in-cgroup root_cgroup={} cgroup={cgroup}",
            r.cgid
        ))),
        Ok(None) => Err(Refusal::Cgroup("root-not-found".to_owned())),
        Err(e) => Err(Refusal::Cgroup(format!(
            "root-walk errno={}",
            e.raw_os_error().unwrap_or(libc::EIO)
        ))),
    }
}

/// The cgroup's ID (its directory's inode number), if `dir` is a
/// directory of the cgroup2 filesystem, and `freeze`
/// and `kill` its `cgroup.freeze` and `cgroup.kill`, each open for
/// writing (kernfs checked the opener's permission at open).
fn check_cgroup(
    dir: BorrowedFd<'_>,
    freeze: BorrowedFd<'_>,
    kill: BorrowedFd<'_>,
) -> Result<u64, String> {
    let cgroup2 = |fd: BorrowedFd<'_>| {
        nix::sys::statfs::fstatfs(fd)
            .is_ok_and(|s| s.filesystem_type() == nix::sys::statfs::CGROUP2_SUPER_MAGIC)
    };
    let st = nix::sys::stat::fstat(dir).map_err(|e| format!("fstat {e}"))?;
    if st.st_mode & libc::S_IFMT != libc::S_IFDIR || !cgroup2(dir) {
        return Err("not-a-cgroup-directory".to_owned());
    }
    let path = |fd: BorrowedFd<'_>| {
        std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .map_err(|e| format!("readlink {e}"))
    };
    let at = path(dir)?;
    for (fd, name) in [(freeze, "cgroup.freeze"), (kill, "cgroup.kill")] {
        // SAFETY: F_GETFL on a live descriptor.
        let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if fl < 0 || fl & libc::O_ACCMODE == libc::O_RDONLY || fl & libc::O_PATH != 0 {
            return Err(format!("{name}-not-writable"));
        }
        if !cgroup2(fd) || path(fd)? != at.join(name) {
            return Err(format!("{name}-not-the-directory's"));
        }
    }
    Ok(st.st_ino)
}

/// Writes `text` as the verdict of run `run` in `reports_dir`.
///
/// To a new temporary file, synced, then renamed into place and the
/// directory synced, so a launcher reads a whole verdict or none. Mode
/// 0644: the launcher, another UID, reads it.
///
/// # Errors
///
/// The first step that failed.
pub fn write_verdict(reports_dir: &Path, run: RunId, text: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let to = verdict_path(reports_dir, run);
    let tmp = reports_dir.join(format!(".run-{run}.verdict.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    f.write_all(text)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, &to)?;
    std::fs::File::open(reports_dir)?.sync_all()
}

/// A random run id, not 0.
fn fresh_id() -> u64 {
    let mut b = [0_u8; 8];
    loop {
        // SAFETY: getrandom fills the 8-byte buffer.
        let n = unsafe { libc::getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
        if n == 8 {
            let v = u64::from_ne_bytes(b);
            if v != 0 {
                return v;
            }
        }
    }
}

/// The path of the shared socket under `cfg`.
#[must_use]
pub fn shared_socket(cfg: &Config) -> PathBuf {
    cfg.shared_dir().join(SOCKET)
}

/// The path of operator `uid`'s socket under `cfg`.
#[must_use]
pub fn operator_socket(cfg: &Config, uid: u32) -> PathBuf {
    cfg.operator_dir(uid).join(SOCKET)
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;

/// The recursion misses of the program that marks a watched root
/// ([`super::load::VM_WATCH_PROGRAM`]), or `None` when they cannot be read.
fn watch_misses(src: &dyn Source) -> Option<u64> {
    src.misses()
        .ok()?
        .iter()
        .find(|m| m.name == super::load::VM_WATCH_PROGRAM)
        .map(|m| m.misses)
}
