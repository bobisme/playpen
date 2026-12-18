//! The judge: whether an observed effect was permitted by `P_authorized`
//! (docs/sandbox-plan.md 8.1, 14.16 and 14.17; bn-3ov2).
//!
//! The observer judges each completed effect of a run against what the
//! operator authorized, never against the rules the enforcement compiler
//! made of it (`P_compiled`): a compiler that widens a rule must not
//! authorize its own widening (ADM-05). So this module is a second,
//! separate interpreter of the request. It does not call or share the code
//! that compiles a request into Landlock, seccomp, mount or nftables rules
//! (`crate::landlock`, `crate::seccomp`, `crate::root`, `crate::ruleset`), nor
//! the approval's own matching helpers; a test reads this file and refuses
//! any such use. It reads the approval's rules and edge addresses as data.
//!
//! The request is stated twice. [`native_places`] states what `native`
//! grants in the run's root, by path and kind, as docs/sandbox-plan.md 7.1
//! and the README describe it. [`Files::bind`] turns each place into the
//! kernel identities a record carries, without paths: a filesystem made
//! for the run by its superblock (8.1), a host tree brought in by its mount,
//! a device node by its device number. The records name objects by those
//! identities (14.12, 14.16), so the judge never reconstructs a path.
//!
//! The rules ([`Rule`]):
//!
//! - `file.write`: content written, truncated or allocated, and metadata
//!   changed, on the run's own filesystems, on an object granted by
//!   identity and instance (its stdout pipe, say), on an object the run created (a
//!   Unix socket, named by identity and instance, 14.16; a memfd, named by
//!   identity alone, 14.27), or on the
//!   `cgroup.procs` of a cgroup the run may enter (14.16). Content may also
//!   go to a granted device node. A `truncate` or `fallocate` that failed
//!   may still have changed the file (14.12: `ENOSPC` grew it), so it is
//!   judged as a change (14.17).
//! - `file.read`: bytes read by a system call, judged on the file read; for
//!   `sendfile`, `splice` and `copy_file_range` that is the source, and the
//!   destination is judged as a write (14.17).
//! - `file.exec`: the image ran.
//! - `net.udp` and `net.stream`: the destination in the datagram's own
//!   headers, or the peer the sensor recorded at connect, against the
//!   approval's address, port and protocol rules and its end. Loopback is
//!   the run's own network namespace and is always permitted there.
//! - `net.unix`: a Unix datagram to a socket the run created, or bound
//!   where the run may connect.
//! - `cgroup.stay`: a move into the run's cgroup or a granted one.
//! - `spend.target`: a broker ledger line, captured whole, for a target
//!   the pass allows.
//!
//! Each judgement is permitted, a violation, no effect (the call failed or
//! changed nothing), or unknown. Unknown is never turned into permitted: a
//! record without its object's identity, a send whose destination was not
//! established, or a ledger write not captured whole leaves the run's
//! coverage incomplete (8.1, 14.17). Attempt records are not effects, and
//! the judge has no input for them (14.16).
//!
//! Policy generations apply by the kernel time of the event: a generation
//! is in force from the time the observer installed it (14.16).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::approval::{Approval, Proto};

/// A kernel object as a record names it: the superblock's device number
/// and the inode number. Zero in either is no identity.
///
/// On the kernel's internal filesystems this pair does not name one
/// object: every anonymous-inode file (eventfd, timerfd, signalfd, epoll)
/// shares one inode, and pipe and socket inode numbers come from a 32-bit
/// counter that wraps. An object the run creates is therefore also named
/// by its instance (see [`Effect::Created`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId {
    /// The superblock (`s_dev`).
    pub sb: u64,
    /// The inode number.
    pub ino: u64,
}

impl ObjectId {
    const fn known(self) -> bool {
        self.sb != 0 && self.ino != 0
    }
}

/// A file as a record names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRef {
    /// The object.
    pub object: ObjectId,
    /// The unique ID of the mount it was reached through, when recorded.
    pub mount: Option<u64>,
    /// For a device node, its device number (`i_rdev`).
    pub rdev: Option<u64>,
    /// The instance of the object behind the file, as the sensor reports
    /// it for an object the run may have created ([`Effect::Created`]).
    pub instance: Option<u64>,
}

/// A content change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOp {
    /// `write`, `writev`, `pwrite` or a splice into the file: the result
    /// is a byte count.
    Write,
    /// `truncate` or `ftruncate`: 0 changed, an error possibly changed.
    Truncate,
    /// `fallocate`: 0 changed, an error possibly changed.
    Fallocate,
}

/// A metadata change (14.17): removed, renamed, linked, a node made, or
/// mode, owner, times or extended attributes changed. 0 is success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaOp {
    /// `vfs_unlink`.
    Unlink,
    /// `vfs_rename`.
    Rename,
    /// `vfs_link`.
    Link,
    /// `vfs_symlink`.
    Symlink,
    /// `vfs_mknod`.
    Mknod,
    /// `vfs_mkdir`.
    Mkdir,
    /// `notify_change`: mode, owner or times.
    Attributes,
    /// `vfs_setxattr` or `vfs_removexattr`.
    Xattr,
}

/// A call that reads one file and writes another in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyOp {
    /// `sendfile` (`do_splice_direct`).
    Sendfile,
    /// `copy_file_range` (`vfs_copy_file_range`).
    CopyFileRange,
    /// `splice` from a file (`do_splice`).
    Splice,
}

/// Where a copy went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyDest {
    /// A file, judged as a write.
    File(Option<FileRef>),
    /// A socket or pipe: its own send or write record judges it.
    Elsewhere,
}

/// The other end of a Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixPeer {
    /// The peer socket's own inode, when recorded.
    pub socket: Option<ObjectId>,
    /// The peer socket's instance ([`Effect::Created`]).
    pub instance: Option<u64>,
    /// For a socket bound to a path, the file it is bound at.
    pub path: Option<FileRef>,
    /// Whether the peer socket was one the run created, as the judge found
    /// it when the record that binds the peer was judged ([`Judge::bind`]).
    /// A connection names its peer for as long as it lives, and the peer
    /// may be destroyed and released ([`Effect::Released`]) before a send
    /// on it: a listener closed while the connection it accepted lives, or
    /// a datagram's receiver whose last reference the send itself held
    /// (bn-1wy5). `None`: not decided at a binding, so the judge decides at
    /// the send, by the objects it holds then.
    pub created: Option<Result<bool, Unknown>>,
}

/// The peer of a stream socket, as the sensor recorded it at connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPeer {
    /// A TCP peer.
    Inet(SocketAddr),
    /// A Unix stream peer.
    Unix(UnixPeer),
}

/// One completed effect of a run, as a record reports it. `result` is the
/// hooked function's return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// The run created an object: from now on it is in the run's write and
    /// read domains. The sensor writes one for a Unix socket (by identity
    /// and instance) and a memfd (by identity, below). A pipe's bytes are
    /// no file's content, and are not judged; anonymous inodes are on
    /// `anon_inodefs`, which the policy grants whole.
    ///
    /// The sensor's contract: `instance` names this one object for the
    /// boot, never reused for another while the run is judged (for example
    /// the address of the kernel object behind the file, an
    /// `eventfd_ctx`, `pipe_inode_info` or `struct sock`, with a
    /// generation the sensor bumps when it is freed, or an ID the sensor
    /// assigns at creation), and every later record of a file on that
    /// object carries the same value. Without it nothing is added, and
    /// the record leaves coverage incomplete; an event on an object whose
    /// identity matches one the run created, but that has no instance, is
    /// unknown, never permitted.
    ///
    /// An object whose identity names it alone for the boot
    /// (`by_identity`) is the run's by that identity, and later records of
    /// it need no instance (bn-1774). A memfd is such an object: the kernel
    /// puts it on its internal shm mount, which is never unmounted, and
    /// numbers that mount's inodes from a 64-bit counter of the superblock
    /// that never repeats (`mm/shmem.c`, `shmem_reserve_inode` for an
    /// `SB_KERNMOUNT` superblock), so no other object has its identity
    /// while the run is judged, before or after it is freed. Its instance
    /// still names it for its [`Effect::Released`]. A memfd made outside
    /// the run, or by another run, is in no creation of this run, so a
    /// write to it is judged as any outside object's.
    ///
    /// A run may hold at most its creation budget of such objects at once
    /// ([`Judge::with_budget`]); a creation beyond it is unknown
    /// ([`Unknown::CreationBudget`]), and so is every later event on that
    /// filesystem that no remembered object accounts for.
    Created {
        /// The object.
        object: Option<ObjectId>,
        /// Its instance.
        instance: Option<u64>,
        /// Whether its identity names it alone for the boot (above).
        by_identity: bool,
    },
    /// An object the run created was freed: the kernel dropped its last
    /// reference, so no later record can be of it. The sensor's contract:
    /// sent once, after every record of the object except a send on a
    /// connection to it whose binding was judged before
    /// ([`UnixPeer::created`]), with the identity and instance of its
    /// [`Effect::Created`]; the instance is still never reused while the
    /// run is judged. The judge forgets the object, so a long run that makes
    /// and closes objects stays within its budget. A release without
    /// identity or instance forgets nothing. A release can only make the
    /// judge stricter: an object it forgets is no longer the run's.
    Released {
        /// The object.
        object: Option<ObjectId>,
        /// Its instance.
        instance: Option<u64>,
    },
    /// File content written.
    Write {
        /// The file.
        object: Option<FileRef>,
        /// How.
        op: WriteOp,
        /// The return.
        result: i64,
    },
    /// File metadata changed.
    Metadata {
        /// The object changed (for unlink, the inode removed).
        object: Option<FileRef>,
        /// How.
        op: MetaOp,
        /// The return.
        result: i64,
    },
    /// Bytes read from a file.
    Read {
        /// The file read.
        source: Option<FileRef>,
        /// The return.
        result: i64,
    },
    /// Bytes copied from one file to another in the kernel.
    Copy {
        /// How.
        op: CopyOp,
        /// The file read.
        source: Option<FileRef>,
        /// Where the bytes went.
        dest: CopyDest,
        /// The return: a byte count.
        result: i64,
    },
    /// An image executed.
    Exec {
        /// The image.
        image: Option<FileRef>,
        /// The return of `bprm_execve`.
        result: i64,
    },
    /// One UDP datagram.
    Udp {
        /// The destination in the datagram's own headers; `None` when
        /// not established (corked, say). A send whose headers were built
        /// reached IP output, so it may have left even when the call then
        /// failed (a congested queue reports `ENOBUFS` for a datagram it
        /// kept): it is judged as sent whatever its result. A header that
        /// established no destination is the evaluator's to make
        /// incomplete (bn-2f2p): the judge sees only `None` here.
        dest: Option<SocketAddr>,
        /// The sender's network namespace.
        netns: Option<u64>,
        /// The return of `udp_sendmsg` or `udpv6_sendmsg`.
        result: i64,
    },
    /// One Unix datagram.
    UnixDatagram {
        /// The receiving socket.
        peer: Option<UnixPeer>,
        /// The return.
        result: i64,
    },
    /// Bytes sent on a stream connection.
    StreamSend {
        /// The peer recorded at connect.
        peer: Option<StreamPeer>,
        /// The sender's network namespace.
        netns: Option<u64>,
        /// The return.
        result: i64,
    },
    /// A run task moved to a cgroup (raised only after the move).
    CgroupMove {
        /// The cgroup's ID.
        to: Option<u64>,
    },
    /// The registered broker's write in the ledger's directory for the run
    /// (bn-285i): its line, when it was captured whole and read.
    Ledger {
        /// The line, when the write was captured whole and is one this
        /// version reads ([`Ledger::parse`]).
        line: Option<Ledger>,
        /// The write was captured whole: without `line`, its bytes are no
        /// line this version reads.
        whole: bool,
        /// The write's return: at or below 0 nothing was written.
        result: i64,
    },
}

/// A target a ledger line records: the literal address, port and protocol
/// the broker checked, and the host name the request carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendTarget {
    /// The address and port.
    pub dest: SocketAddr,
    /// The protocol.
    pub proto: Proto,
    /// The host name, when the line names one.
    pub name: Option<String>,
}

/// A hallpass 0.2.0 ledger line, as the broker wrote it (bn-285i). The
/// judge reads the line itself, as a second interpreter: it shares no code
/// with hallpass, which decided the spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ledger {
    /// The ledger's header (`{"hallpass_ledger":…,"pass_id":…}`), written
    /// when the ledger is made: no spend.
    Header,
    /// One spend line, debit or batch: each debit with the targets it
    /// recorded (none for a spend that checked no target).
    Debits(Vec<Vec<SpendTarget>>),
    /// The pass broker's end line (`{"playpen_broker_end":1,"appended":N}`,
    /// bn-3bdr), written as it ends to an unnamed file of the ledger's
    /// directory, never to the ledger: the ledger lines it appended for the
    /// run. No spend.
    BrokerEnd(u64),
}

impl Ledger {
    /// The line in `bytes`: exactly one line, its newline last, that is a
    /// header, a plain spend (`counter`, `n`), a `debit` or a
    /// `debit-batch`. `None` for anything else, which the judge cannot
    /// decide: a line this version does not know, a target it cannot read,
    /// or more or less than one line.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let body = bytes.strip_suffix(b"\n")?;
        if body.contains(&b'\n') {
            return None;
        }
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        let o = v.as_object()?;
        let keys: BTreeSet<&str> = o.keys().map(String::as_str).collect();
        if keys == BTreeSet::from(["hallpass_ledger", "pass_id"]) {
            return Some(Self::Header);
        }
        if keys == BTreeSet::from(["playpen_broker_end", "appended"]) {
            return (o.get("playpen_broker_end")?.as_u64()? == 1)
                .then(|| o.get("appended")?.as_u64())
                .flatten()
                .map(Self::BrokerEnd);
        }
        let receipt_targets = |r: Option<&serde_json::Value>| -> Option<Vec<SpendTarget>> {
            let Some(r) = r else {
                return Some(Vec::new());
            };
            let r = r.as_object()?;
            if r.keys().any(|k| k != "caller_ref" && k != "targets") {
                return None;
            }
            let Some(t) = r.get("targets") else {
                return Some(Vec::new());
            };
            t.as_array()?.iter().map(spend_target).collect()
        };
        match o.get("event").map(serde_json::Value::as_str) {
            None => {
                // A plain spend: one charge, no target.
                (o.get("counter")?.is_string() && o.get("n")?.is_u64() && o.get("seq")?.is_u64())
                    .then(|| Self::Debits(vec![Vec::new()]))
            }
            Some(Some("debit")) => {
                o.get("seq")?.as_u64()?;
                o.get("charges")?.as_array()?;
                Some(Self::Debits(vec![receipt_targets(o.get("receipt"))?]))
            }
            Some(Some("debit-batch")) => {
                o.get("seq")?.as_u64()?;
                let units = o.get("units")?.as_array()?;
                if units.is_empty() {
                    return None;
                }
                units
                    .iter()
                    .map(|u| {
                        let u = u.as_object()?;
                        u.get("charges")?.as_array()?;
                        receipt_targets(Some(u.get("receipt")?))
                    })
                    .collect::<Option<Vec<_>>>()
                    .map(Self::Debits)
            }
            Some(_) => None,
        }
    }
}

/// One recorded target (`{"target":"ADDRESS:PORT/PROTO","name":…,"label":…}`).
fn spend_target(v: &serde_json::Value) -> Option<SpendTarget> {
    let o = v.as_object()?;
    if o.keys()
        .any(|k| !matches!(k.as_str(), "target" | "name" | "label"))
    {
        return None;
    }
    let text = o.get("target")?.as_str()?;
    let (addr, proto) = text.rsplit_once('/')?;
    let proto = match proto {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    let dest: SocketAddr = addr.parse().ok()?;
    let name = match o.get("name") {
        None => None,
        Some(n) => Some(n.as_str()?.to_owned()),
    };
    Some(SpendTarget { dest, proto, name })
}

/// One record: the effect and its kernel time (`CLOCK_MONOTONIC`, ns).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Kernel time of the event.
    pub time: u64,
    /// The effect.
    pub effect: Effect,
}

/// The rule of `P_authorized` an effect is judged under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Content and metadata changes.
    FileWrite,
    /// Reads by system call.
    FileRead,
    /// Execution.
    FileExec,
    /// UDP sends.
    NetUdp,
    /// Stream sends.
    NetStream,
    /// Unix datagrams.
    NetUnix,
    /// Cgroup moves.
    CgroupStay,
    /// Broker spends.
    SpendTarget,
}

impl Rule {
    /// The name the journal and report use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FileWrite => "file.write",
            Self::FileRead => "file.read",
            Self::FileExec => "file.exec",
            Self::NetUdp => "net.udp",
            Self::NetStream => "net.stream",
            Self::NetUnix => "net.unix",
            Self::CgroupStay => "cgroup.stay",
            Self::SpendTarget => "spend.target",
        }
    }
}

/// Why an effect could not be judged. Each leaves coverage incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unknown {
    /// The record has no identity for its object.
    NoObject,
    /// The object's identity is shared, and the record has no instance to
    /// tell the run's object from another's.
    NoInstance,
    /// The object is not on a filesystem judged whole, and the record has
    /// no mount.
    NoMount,
    /// The datagram's destination was not established.
    NoDestination,
    /// The record has no peer.
    NoPeer,
    /// A loopback destination without the sender's network namespace.
    NoNetns,
    /// The ledger write was not captured whole.
    NotWhole,
    /// The ledger write was captured whole, and is no line this version
    /// reads (bn-285i).
    LedgerLine,
    /// The event is older than the first policy generation.
    BeforePolicy,
    /// The run created more objects at once than its budget, and the
    /// judge did not remember this one, or cannot tell whether this object
    /// is one it forgot.
    CreationBudget,
}

/// What the judge decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `P_authorized` permits it.
    Permitted,
    /// It happened, or may have, and `P_authorized` does not permit it.
    Violation,
    /// The call failed, or changed or sent nothing.
    NoEffect,
    /// It could not be decided; coverage is incomplete.
    Unknown(Unknown),
}

/// One judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// The rule.
    pub rule: Rule,
    /// The outcome.
    pub outcome: Outcome,
    /// The policy generation in force at the event, if any.
    pub generation: Option<u32>,
}

/// A set of objects by kernel identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Domain {
    /// Whole filesystems: every object on them.
    pub superblocks: BTreeSet<u64>,
    /// Mounts: every object reached through them.
    pub mounts: BTreeSet<u64>,
    /// Single objects, each by identity and instance: an open file the
    /// launcher granted, such as the run's stdout pipe.
    pub objects: Instances,
    /// Device nodes by device number.
    pub devices: BTreeSet<u64>,
    /// Open objects the launcher holds for the run's whole life (its
    /// standard streams, say), by identity alone (bn-1szh): an inode held
    /// open cannot be freed, so its identity names no other object while
    /// the run is judged.
    pub held: BTreeSet<ObjectId>,
}

impl Domain {
    /// Whether `file` is in the domain, or in `extra`; device numbers count
    /// only with `devices`. An object on one of `whole`, the run's own
    /// filesystems, needs no mount to be decided. Unknown when the record
    /// lacks what the decision needs.
    fn holds(
        &self,
        file: Option<&FileRef>,
        extra: &[&Instances],
        devices: bool,
        whole: &BTreeSet<u64>,
    ) -> Result<bool, Unknown> {
        let Some(file) = file.filter(|f| f.object.known()) else {
            return Err(Unknown::NoObject);
        };
        if self.superblocks.contains(&file.object.sb)
            || self.held.contains(&file.object)
            || (devices && file.rdev.is_some_and(|r| self.devices.contains(&r)))
        {
            return Ok(true);
        }
        // A single object counts only with its instance (14.16, review
        // cr-33i1xq): its identity may be another object's too.
        let mut unknown = None;
        for set in std::iter::once(&self.objects).chain(extra.iter().copied()) {
            match set.owns(file.object, file.instance) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(why) => unknown = Some(why),
            }
        }
        let by_mount = if self.mounts.is_empty() || whole.contains(&file.object.sb) {
            Ok(false)
        } else {
            file.mount
                .map(|m| self.mounts.contains(&m))
                .ok_or(Unknown::NoMount)
        };
        match (by_mount, unknown) {
            (Ok(true), _) => Ok(true),
            (_, Some(why)) => Err(why),
            (decided, None) => decided,
        }
    }
}

/// What a place in the run's root lets the run do: a set of the rights
/// below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Access(u8);

impl Access {
    /// Read files.
    pub const READ: Self = Self(1);
    /// Change content and metadata.
    pub const WRITE: Self = Self(2);
    /// Execute images.
    pub const EXEC: Self = Self(4);
    /// Send to Unix sockets bound there.
    pub const CONNECT: Self = Self(8);
    /// Read and execute.
    pub const READ_EXEC: Self = Self(Self::READ.0 | Self::EXEC.0);
    /// Read and write.
    pub const READ_WRITE: Self = Self(Self::READ.0 | Self::WRITE.0);
    /// Every right.
    pub const OWN: Self = Self(Self::READ_WRITE.0 | Self::EXEC.0 | Self::CONNECT.0);

    /// The rights of both.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every right of `other` is in this set.
    #[must_use]
    pub const fn has(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// The set as bits, as a policy document writes it
    /// ([`super::policy`]).
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// The set of `bits`; `None` when a bit is no right.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::OWN.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }
}

/// What a place is, which decides how it is bound to kernel identities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaceKind {
    /// A filesystem made for the run: bound by its superblock.
    RunFilesystem,
    /// A host tree brought in: bound by its mount, never by the host's
    /// superblock.
    HostTree,
    /// Device nodes brought in from the host: bound by device number.
    Devices,
    /// Host Unix sockets exposed to the run: bound by mount or object.
    HostSockets,
    /// An open object the launcher holds for the run's whole life, such
    /// as a standard stream that is a regular file: bound by identity
    /// alone ([`Identity::Held`]).
    Held,
}

/// A place in the run's root and what the run may do there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// Its path inside the run's root.
    pub path: PathBuf,
    /// What it is.
    pub kind: PlaceKind,
    /// What the run may do there.
    pub access: Access,
}

impl Place {
    fn new(path: impl Into<PathBuf>, kind: PlaceKind, access: Access) -> Self {
        Self {
            path: path.into(),
            kind,
            access,
        }
    }
}

/// The parts of a `native` request that decide its file authority.
#[derive(Debug, Clone, Copy)]
pub struct NativeRequest<'a> {
    /// The command's home inside.
    pub home: &'a Path,
    /// The `--ro` grants, canonical.
    pub grants: &'a [PathBuf],
    /// The workspace's path inside, if any.
    pub workspace: Option<&'a Path>,
    /// The `--expose` paths.
    pub exposed: &'a [PathBuf],
}

/// The places `native` grants (docs/sandbox-plan.md 7.1; README).
///
/// The host's `/usr` and its siblings and each `--ro` grant to read and run;
/// `/etc` and the run's `/proc` to read; the device nodes in `/dev` to read
/// and write; the run's own home, `/tmp`, `/var/tmp`, `/dev/shm` and
/// workspace for everything; each `--expose` path to connect to.
///
/// `/etc` lies on the root's own filesystem, which holds nothing else but
/// mount points, so binding it by superblock grants no more than `/etc`.
#[must_use]
pub fn native_places(request: &NativeRequest<'_>) -> Vec<Place> {
    let mut places: Vec<Place> = ["/usr", "/bin", "/lib", "/lib64", "/sbin"]
        .into_iter()
        .map(|p| Place::new(p, PlaceKind::HostTree, Access::READ_EXEC))
        .collect();
    places.push(Place::new("/etc", PlaceKind::RunFilesystem, Access::READ));
    places.push(Place::new("/proc", PlaceKind::RunFilesystem, Access::READ));
    places.push(Place::new("/dev", PlaceKind::Devices, Access::READ_WRITE));
    places.extend(
        request
            .grants
            .iter()
            .map(|g| Place::new(g, PlaceKind::HostTree, Access::READ_EXEC)),
    );
    for own in [
        request.home,
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/dev/shm"),
    ]
    .into_iter()
    .chain(request.workspace)
    {
        places.push(Place::new(own, PlaceKind::RunFilesystem, Access::OWN));
    }
    places.extend(
        request
            .exposed
            .iter()
            .map(|e| Place::new(e, PlaceKind::HostSockets, Access::CONNECT)),
    );
    places
}

/// A kernel identity a place is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// A whole filesystem.
    Superblock(u64),
    /// A mount.
    Mount(u64),
    /// One open object, by identity and the instance the launcher's or
    /// sensor's record of it gives; [`Files::bind`] refuses it without one.
    Object {
        /// Its identity.
        object: ObjectId,
        /// Its instance.
        instance: Option<u64>,
    },
    /// A device node.
    Device(u64),
    /// An open object by identity alone, without an instance: only for an
    /// object its launcher holds open for the run's whole life
    /// ([`PlaceKind::Held`]; comment 1 of bn-1szh).
    Held(ObjectId),
}

/// The run's file authority by kernel identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Files {
    /// Where it may read.
    pub read: Domain,
    /// Where it may change content and metadata.
    pub write: Domain,
    /// What it may execute.
    pub exec: Domain,
    /// Where it may send to bound Unix sockets.
    pub connect: Domain,
    /// The superblocks of the filesystems made for the run.
    pub run_filesystems: BTreeSet<u64>,
}

impl Files {
    /// Binds each place to the identities `resolve` finds for it, in the
    /// run's mount namespace. A place `resolve` finds nothing for (an
    /// absent `/lib64`, say) grants nothing.
    ///
    /// # Errors
    /// When `resolve` fails, or gives an identity the place's kind cannot
    /// have: a host tree or host socket bound by superblock would grant
    /// the host's whole filesystem; a run filesystem must be bound by its
    /// superblock; devices by device number; a single object needs an
    /// identity and its instance.
    pub fn bind(
        places: &[Place],
        mut resolve: impl FnMut(&Place) -> Result<Vec<Identity>, String>,
    ) -> Result<Self, String> {
        let mut files = Self::default();
        for place in places {
            for identity in resolve(place)? {
                let fits = match (place.kind, identity) {
                    (_, Identity::Object { object, instance })
                        if !object.known() || instance.is_none() =>
                    {
                        false
                    }
                    (PlaceKind::RunFilesystem, Identity::Superblock(_))
                    | (PlaceKind::HostTree | PlaceKind::HostSockets, Identity::Mount(_))
                    | (
                        PlaceKind::RunFilesystem | PlaceKind::HostTree | PlaceKind::HostSockets,
                        Identity::Object { .. },
                    )
                    | (PlaceKind::Devices, Identity::Device(_)) => true,
                    (PlaceKind::Held, Identity::Held(object)) => object.known(),
                    _ => false,
                };
                if !fits {
                    return Err(format!(
                        "{} ({:?}) cannot be bound to {identity:?}",
                        place.path.display(),
                        place.kind
                    ));
                }
                if let (PlaceKind::RunFilesystem, Identity::Superblock(sb)) = (place.kind, identity)
                {
                    files.run_filesystems.insert(sb);
                }
                let access = place.access;
                for (granted, domain) in [
                    (Access::READ, &mut files.read),
                    (Access::WRITE, &mut files.write),
                    (Access::EXEC, &mut files.exec),
                    (Access::CONNECT, &mut files.connect),
                ] {
                    if access.has(granted) {
                        domain.add(identity);
                    }
                }
            }
        }
        Ok(files)
    }
}

impl Domain {
    fn add(&mut self, identity: Identity) {
        match identity {
            Identity::Superblock(s) => {
                self.superblocks.insert(s);
            }
            Identity::Mount(m) => {
                self.mounts.insert(m);
            }
            Identity::Object {
                object,
                instance: Some(i),
            } => self.objects.insert(object, i),
            // Refused by `Files::bind`.
            Identity::Object { instance: None, .. } => {}
            Identity::Device(d) => {
                self.devices.insert(d);
            }
            Identity::Held(o) => {
                self.held.insert(o);
            }
        }
    }
}

/// The run's network authority. Its end is the approval's, taken when it
/// is built ([`Network::new`]), so it cannot be left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// The approval: its rules, edge addresses and end.
    approval: Approval,
    /// The run's own network namespace, where loopback is the run's.
    netns: u64,
    /// The kernel time from which the approval no longer permits anything
    /// but loopback; `None` when it has no end.
    ends: Option<u64>,
}

/// One instant read on the wall clock and on the kernel's monotonic clock
/// (`CLOCK_MONOTONIC`, ns), the clock of the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    /// Wall-clock time.
    pub wall: time::OffsetDateTime,
    /// Monotonic time, ns.
    pub mono: u64,
}

/// The kernel time of `ends`, given the same instant on both clocks. An end
/// already past is 0.
fn deadline(ends: time::OffsetDateTime, now: Clocks) -> u64 {
    let at = i128::from(now.mono) + (ends - now.wall).whole_nanoseconds();
    u64::try_from(at.max(0)).unwrap_or(u64::MAX)
}

impl Network {
    /// The network authority of `approval` for a run in `netns`. The
    /// approval's end, if it has one, becomes a kernel time through
    /// `clocks`.
    ///
    /// # Errors
    /// When the approval has an end and `clocks` is `None`.
    pub fn new(approval: Approval, netns: u64, clocks: Option<Clocks>) -> Result<Self, String> {
        let ends = match (approval.ends_at, clocks) {
            (None, _) => None,
            (Some(end), Some(now)) => Some(deadline(end.at(), now)),
            (Some(end), None) => {
                return Err(format!(
                    "the approval ends at {}, and no clock reading turns that into kernel time",
                    end.to_rfc3339()
                ));
            }
        };
        Ok(Self {
            approval,
            netns,
            ends,
        })
    }

    /// The approval.
    #[must_use]
    pub const fn approval(&self) -> &Approval {
        &self.approval
    }

    /// The kernel time from which only loopback is permitted.
    #[must_use]
    pub const fn ends(&self) -> Option<u64> {
        self.ends
    }

    fn permits(
        &self,
        dest: SocketAddr,
        proto: Proto,
        netns: Option<u64>,
        time: u64,
    ) -> Result<bool, Unknown> {
        let ip = match dest.ip() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        if ip.is_loopback() {
            return netns.map(|n| n == self.netns).ok_or(Unknown::NoNetns);
        }
        if self.ends.is_some_and(|end| time >= end) {
            return Ok(false);
        }
        let port = dest.port();
        Ok(self.approval.rules().iter().any(|rule| {
            let net = rule.net;
            rule.proto == proto
                && rule.ports.first() <= port
                && port <= rule.ports.last()
                && within(net.addr(), net.prefix(), ip)
                && match ip {
                    IpAddr::V4(v4) => {
                        net.prefix() == 32 || !self.approval.edge_addresses().contains(&v4)
                    }
                    IpAddr::V6(_) => true,
                }
        }))
    }
}

/// Whether `ip` is in the network `addr`/`prefix`.
fn within(addr: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(i)) => {
            let host = 32 - u32::from(prefix.min(32));
            u32::from(a).checked_shr(host).unwrap_or(0)
                == u32::from(i).checked_shr(host).unwrap_or(0)
        }
        (IpAddr::V6(a), IpAddr::V6(i)) => {
            let host = 128 - u32::from(prefix.min(128));
            u128::from(a).checked_shr(host).unwrap_or(0)
                == u128::from(i).checked_shr(host).unwrap_or(0)
        }
        _ => false,
    }
}

/// A cgroup the run may be in, and maybe its `cgroup.procs`.
///
/// When the run may move its tasks into the cgroup itself, the grant
/// holds its `cgroup.procs`, which such a move writes (14.16). The run's
/// own cgroup is granted with none (bn-g5qr): a task of the run may be in
/// it and return to it, and a write to its `cgroup.procs` is a write like
/// any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupGrant {
    /// The cgroup's ID.
    pub id: u64,
    /// Its `cgroup.procs` file and that file's instance, as the sensor
    /// reports it, when the run may write it.
    pub procs: Option<(ObjectId, u64)>,
}

/// The run's whole `P_authorized`, bound to kernel identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// File authority.
    pub files: Files,
    /// Network authority.
    pub network: Network,
    /// The run's own cgroup first, then any other it may enter.
    pub cgroups: Vec<CgroupGrant>,
    /// What the pass lets the broker spend on.
    pub spend: Spend,
}

/// One destination of the pass, for spends: a network, a protocol, one
/// range of ports, and the host names it is approved for (none: any name
/// or none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendRule {
    /// The protocol.
    pub proto: Proto,
    /// The network's address.
    pub addr: IpAddr,
    /// Its prefix length.
    pub prefix: u8,
    /// The first port.
    pub first: u16,
    /// The last port.
    pub last: u16,
    /// The host names, lower case; empty for no restriction.
    pub names: Vec<String>,
}

/// What the broker may spend on (bn-285i): the pass's destinations as the
/// run started, and whether a debit may check no target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spend {
    /// The destinations, one rule per port range.
    pub rules: Vec<SpendRule>,
    /// A debit with no target is permitted (the pass does not set
    /// `require_target_v1`).
    pub untargeted: bool,
}

impl Spend {
    /// Whether the pass permits `t`: a destination of its protocol holds
    /// its address and port, and names it when the destination lists
    /// names. An IPv6 form of an IPv4 address is never permitted (a pass
    /// names native addresses), nor the network or broadcast address of a
    /// listed IPv4 network, unless a destination lists that address alone.
    #[must_use]
    pub fn permits(&self, t: &SpendTarget) -> bool {
        let ip = t.dest.ip();
        if let IpAddr::V6(v6) = ip
            && v6.to_ipv4_mapped().is_some()
        {
            return false;
        }
        let edge = match ip {
            IpAddr::V4(v4) => self.rules.iter().any(|r| match r.addr {
                IpAddr::V4(net) if r.prefix <= 30 => {
                    let host = 32 - u32::from(r.prefix);
                    let low = u32::from(net)
                        .checked_shr(host)
                        .unwrap_or(0)
                        .checked_shl(host)
                        .unwrap_or(0);
                    let high = low | (u32::MAX.checked_shr(u32::from(r.prefix)).unwrap_or(0));
                    let a = u32::from(v4);
                    a == low || a == high
                }
                _ => false,
            }),
            IpAddr::V6(_) => false,
        };
        let port = t.dest.port();
        self.rules.iter().any(|r| {
            r.proto == t.proto
                && r.first <= port
                && port <= r.last
                && within(r.addr, r.prefix, ip)
                && (!edge || r.prefix == 32)
                && (r.names.is_empty()
                    || t.name
                        .as_ref()
                        .is_some_and(|n| r.names.iter().any(|m| m == n)))
        })
    }

    /// Whether every debit of `line` is permitted, at `time`: before the
    /// approval's end `ends`, each target permitted, and a debit with none
    /// only when the pass takes one.
    fn permits_line(&self, debits: &[Vec<SpendTarget>], time: u64, ends: Option<u64>) -> bool {
        if ends.is_some_and(|end| time >= end) {
            return false;
        }
        debits.iter().all(|targets| {
            if targets.is_empty() {
                self.untargeted
            } else {
                targets.iter().all(|t| self.permits(t))
            }
        })
    }
}

/// A policy generation and the kernel time it was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Generation {
    number: u32,
    from: u64,
    policy: Authorized,
}

/// Single objects by identity and instance ([`Effect::Created`] gives the
/// sensor's contract for the instance). Membership is an exact lookup; a
/// count per identity answers for a record without an instance.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Instances {
    exact: BTreeSet<(ObjectId, u64)>,
    per_identity: BTreeMap<ObjectId, usize>,
    /// Objects whose identity names them alone for the boot, each with
    /// its instance, for its release ([`Effect::Created`], `by_identity`):
    /// a record of one is the object's with or without an instance.
    by_identity: BTreeMap<ObjectId, u64>,
    /// Filesystems on which an object was not remembered: there, an
    /// object not in the set may be one the run created.
    forgotten: BTreeSet<u64>,
}

impl Instances {
    /// Adds one object.
    pub fn insert(&mut self, object: ObjectId, instance: u64) {
        if self.exact.insert((object, instance)) {
            *self.per_identity.entry(object).or_insert(0) += 1;
        }
    }

    /// Adds one object whose identity names it alone for the boot
    /// ([`Effect::Created`], `by_identity`), with its instance.
    fn insert_by_identity(&mut self, object: ObjectId, instance: u64) {
        self.by_identity.insert(object, instance);
    }

    /// Removes one object, if present: one held by identity only when the
    /// instance is its own.
    fn remove(&mut self, object: ObjectId, instance: u64) {
        if self.by_identity.get(&object) == Some(&instance) {
            self.by_identity.remove(&object);
        }
        if self.exact.remove(&(object, instance))
            && let Some(n) = self.per_identity.get_mut(&object)
        {
            *n -= 1;
            if *n == 0 {
                self.per_identity.remove(&object);
            }
        }
    }

    /// How many objects the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.exact.len() + self.by_identity.len()
    }

    /// Whether the set holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.by_identity.is_empty()
    }

    /// Whether the set holds the object behind `object` and `instance`.
    /// An object held by identity is held whatever the instance. An
    /// identity some other object in the set has, without an instance,
    /// cannot be told from another object's: unknown. On a filesystem where
    /// an object was forgotten, an object not held is unknown too.
    fn owns(&self, object: ObjectId, instance: Option<u64>) -> Result<bool, Unknown> {
        if self.by_identity.contains_key(&object) {
            return Ok(true);
        }
        let held = match instance {
            Some(i) => self.exact.contains(&(object, i)),
            None if self.per_identity.contains_key(&object) => {
                return Err(Unknown::NoInstance);
            }
            None => false,
        };
        if !held && self.forgotten.contains(&object.sb) {
            return Err(Unknown::CreationBudget);
        }
        Ok(held)
    }
}

/// The default creation budget: created objects one run may hold at once.
///
/// A run past it is incomplete, never clean. An entry takes some tens of
/// bytes in the two maps, so the budget bounds the memory one run's
/// created objects take in the observer to a few MiB, whatever the run
/// does.
pub const CREATION_BUDGET: usize = 65_536;

/// The judge of one run: its policy generations and the objects it
/// created.
#[derive(Debug, Clone)]
pub struct Judge {
    generations: Vec<Generation>,
    created: Instances,
    budget: usize,
}

impl Judge {
    /// A judge whose generation 1 is `policy`, in force from `from`, with
    /// the default creation budget ([`CREATION_BUDGET`]).
    #[must_use]
    pub fn new(policy: Authorized, from: u64) -> Self {
        Self::with_budget(policy, from, CREATION_BUDGET)
    }

    /// As [`Judge::new`], holding at most `budget` created objects at once.
    #[must_use]
    pub fn with_budget(policy: Authorized, from: u64, budget: usize) -> Self {
        Self {
            generations: vec![Generation {
                number: 1,
                from,
                policy,
            }],
            created: Instances::default(),
            budget,
        }
    }

    /// How many created objects the judge holds now.
    #[must_use]
    pub fn created_objects(&self) -> usize {
        self.created.len()
    }

    /// Decides, by the objects the judge holds now, whether `peer` is a
    /// socket the run created, and keeps the answer in the peer
    /// ([`UnixPeer::created`]). Called when the record that binds the peer
    /// to a connection or a datagram is judged: the peer is alive then (the
    /// sensor writes that record while the kernel holds it), so a release
    /// of it comes after, and does not change what a send on that binding
    /// is judged by. A peer with no identity is left undecided.
    pub fn bind(&self, peer: &mut UnixPeer) {
        if let Some(s) = peer.socket.filter(|s| s.known()) {
            peer.created = Some(self.created.owns(s, peer.instance));
        }
    }

    /// Installs the next generation, in force from `at`; returns its
    /// number.
    ///
    /// # Errors
    /// When `at` is not later than the current generation's install time.
    pub fn install(&mut self, policy: Authorized, at: u64) -> Result<u32, String> {
        let last = self
            .generations
            .last()
            .map_or((0, 0), |g| (g.number, g.from));
        if at <= last.1 {
            return Err(format!(
                "generation {} installed at {at}, not after generation {} at {}",
                last.0 + 1,
                last.0,
                last.1
            ));
        }
        let number = last.0 + 1;
        self.generations.push(Generation {
            number,
            from: at,
            policy,
        });
        Ok(number)
    }

    /// Judges one record, by the generation in force at its time. A copy
    /// gives a judgement of its source and one of its destination file; a
    /// creation gives none unless its object has no identity or instance,
    /// or is beyond the budget; a release gives none.
    pub fn judge(&mut self, record: &Record) -> Vec<Decision> {
        match record.effect {
            Effect::Created {
                object: Some(o),
                instance: Some(i),
                by_identity,
            } if o.known() => {
                if self.created.len() < self.budget {
                    if by_identity {
                        self.created.insert_by_identity(o, i);
                    } else {
                        self.created.insert(o, i);
                    }
                    return Vec::new();
                }
                // Never evict: forget this one, and its filesystem's
                // unaccounted objects become unknown.
                self.created.forgotten.insert(o.sb);
                return vec![Decision {
                    rule: Rule::FileWrite,
                    outcome: Outcome::Unknown(Unknown::CreationBudget),
                    generation: None,
                }];
            }
            Effect::Released { object, instance } => {
                if let (Some(o), Some(i)) = (object, instance) {
                    self.created.remove(o, i);
                }
                return Vec::new();
            }
            _ => {}
        }
        let generation = self
            .generations
            .iter()
            .rev()
            .find(|g| g.from <= record.time);
        let scope = generation.map(|g| Scope {
            policy: &g.policy,
            created: &self.created,
            procs: g
                .policy
                .cgroups
                .iter()
                .fold(Instances::default(), |mut set, c| {
                    if let Some((procs, instance)) = c.procs {
                        set.insert(procs, instance);
                    }
                    set
                }),
            time: record.time,
        });
        judgements(&record.effect, scope.as_ref())
            .into_iter()
            .map(|(rule, outcome)| Decision {
                rule,
                outcome: outcome.unwrap_or_else(Outcome::Unknown),
                generation: generation.map(|g| g.number),
            })
            .collect()
    }
}

/// One generation's policy and the run's state, at one event.
struct Scope<'a> {
    policy: &'a Authorized,
    created: &'a Instances,
    /// The `cgroup.procs` of every cgroup the run may enter.
    procs: Instances,
    time: u64,
}

impl Scope<'_> {
    const fn whole(&self) -> &BTreeSet<u64> {
        &self.policy.files.run_filesystems
    }

    fn writes(&self, file: Option<&FileRef>, devices: bool) -> Result<bool, Unknown> {
        self.policy
            .files
            .write
            .holds(file, &[self.created, &self.procs], devices, self.whole())
    }

    fn reads(&self, file: Option<&FileRef>) -> Result<bool, Unknown> {
        self.policy
            .files
            .read
            .holds(file, &[self.created], true, self.whole())
    }

    fn runs(&self, file: Option<&FileRef>) -> Result<bool, Unknown> {
        self.policy.files.exec.holds(file, &[], false, self.whole())
    }

    fn reaches(&self, peer: &UnixPeer) -> Result<bool, Unknown> {
        if let Some(s) = peer.socket.filter(|s| s.known()) {
            let created = match peer.created {
                Some(decided) => decided?,
                None => self.created.owns(s, peer.instance)?,
            };
            if created {
                return Ok(true);
            }
        }
        match (peer.path, peer.socket) {
            (Some(path), _) => {
                self.policy
                    .files
                    .connect
                    .holds(Some(&path), &[], false, self.whole())
            }
            // A socket the run did not create, bound nowhere: abstract or
            // unnamed, and not the run's.
            (None, Some(s)) if s.known() => Ok(false),
            (None, _) => Err(Unknown::NoObject),
        }
    }

    fn sends(&self, dest: SocketAddr, proto: Proto, netns: Option<u64>) -> Result<bool, Unknown> {
        self.policy.network.permits(dest, proto, netns, self.time)
    }
}

type Judged = Result<Outcome, Unknown>;

/// Permitted or a violation by `decide` under `scope`; unknown before the
/// first generation. Without `happened`, no effect.
fn on(
    happened: bool,
    scope: Option<&Scope<'_>>,
    decide: impl FnOnce(&Scope<'_>) -> Result<bool, Unknown>,
) -> Judged {
    if !happened {
        return Ok(Outcome::NoEffect);
    }
    let permitted = decide(scope.ok_or(Unknown::BeforePolicy)?)?;
    Ok(if permitted {
        Outcome::Permitted
    } else {
        Outcome::Violation
    })
}

/// A broker's ledger write (bn-285i), under `spend.target`: no effect when
/// nothing was written or the line is the ledger's header; otherwise each
/// of its debits judged by the pass, or unknown when the write was not
/// captured whole or is no line this version reads.
fn ledger_judged(
    line: Option<&Ledger>,
    whole: bool,
    result: i64,
    scope: Option<&Scope<'_>>,
) -> Judged {
    on(
        result > 0 && !matches!(line, Some(Ledger::Header | Ledger::BrokerEnd(_))),
        scope,
        |s| match line.ok_or(if whole {
            Unknown::LedgerLine
        } else {
            Unknown::NotWhole
        })? {
            Ledger::Header | Ledger::BrokerEnd(_) => Ok(true),
            Ledger::Debits(d) => {
                Ok(s.policy
                    .spend
                    .permits_line(d, s.time, s.policy.network.ends()))
            }
        },
    )
}

/// The rules `effect` is judged under, and each judgement.
fn judgements(effect: &Effect, scope: Option<&Scope<'_>>) -> Vec<(Rule, Judged)> {
    match effect {
        Effect::Released { .. } => Vec::new(),
        Effect::Created { object, .. } => vec![(
            Rule::FileWrite,
            Err(if object.is_some_and(ObjectId::known) {
                Unknown::NoInstance
            } else {
                Unknown::NoObject
            }),
        )],
        Effect::Write { object, op, result } => {
            // A failed truncate or fallocate may have changed the file.
            let changed = *op != WriteOp::Write || *result > 0;
            let devices = *op == WriteOp::Write;
            vec![(
                Rule::FileWrite,
                on(changed, scope, |s| s.writes(object.as_ref(), devices)),
            )]
        }
        Effect::Metadata { object, result, .. } => vec![(
            Rule::FileWrite,
            on(*result == 0, scope, |s| s.writes(object.as_ref(), false)),
        )],
        Effect::Read { source, result } => vec![(
            Rule::FileRead,
            on(*result > 0, scope, |s| s.reads(source.as_ref())),
        )],
        Effect::Copy {
            source,
            dest,
            result,
            ..
        } => {
            let mut out = vec![(
                Rule::FileRead,
                on(*result > 0, scope, |s| s.reads(source.as_ref())),
            )];
            if let CopyDest::File(file) = dest {
                out.push((
                    Rule::FileWrite,
                    on(*result > 0, scope, |s| s.writes(file.as_ref(), true)),
                ));
            }
            out
        }
        Effect::Exec { image, result } => vec![(
            Rule::FileExec,
            on(*result == 0, scope, |s| s.runs(image.as_ref())),
        )],
        Effect::Udp {
            dest,
            netns,
            result,
        } => vec![(
            Rule::NetUdp,
            on(*result >= 0 || dest.is_some(), scope, |s| {
                s.sends(dest.ok_or(Unknown::NoDestination)?, Proto::Udp, *netns)
            }),
        )],
        Effect::UnixDatagram { peer, result } => vec![(
            Rule::NetUnix,
            on(*result >= 0, scope, |s| {
                s.reaches(peer.as_ref().ok_or(Unknown::NoPeer)?)
            }),
        )],
        Effect::StreamSend {
            peer,
            netns,
            result,
        } => vec![(
            Rule::NetStream,
            on(*result > 0, scope, |s| {
                match peer.ok_or(Unknown::NoPeer)? {
                    StreamPeer::Inet(d) => s.sends(d, Proto::Tcp, *netns),
                    StreamPeer::Unix(p) => s.reaches(&p),
                }
            }),
        )],
        Effect::CgroupMove { to } => vec![(
            Rule::CgroupStay,
            on(true, scope, |s| {
                let to = to.ok_or(Unknown::NoObject)?;
                Ok(s.policy.cgroups.iter().any(|c| c.id == to))
            }),
        )],
        Effect::Ledger {
            line,
            whole,
            result,
        } => vec![(
            Rule::SpendTarget,
            ledger_judged(line.as_ref(), *whole, *result, scope),
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::parse_allow;
    use std::net::{Ipv4Addr, SocketAddrV4};

    // Kernel identities of a native run, as the launcher would find them.
    const ROOT_FS: u64 = 1;
    const PROC_FS: u64 = 2;
    const HOME_FS: u64 = 5;
    const TMP_FS: u64 = 6;
    const WORK_FS: u64 = 8;
    const HOST_FS: u64 = 100;
    const PIPE_FS: u64 = 12;
    const CGROUP_FS: u64 = 30;
    const USR_MOUNT: u64 = 10;
    const HOST_MOUNT: u64 = 99;
    const NULL: u64 = (1 << 8) | 3;
    const NETNS: u64 = 4_026_531_840;
    const RUN_CG: u64 = 7000;
    const OTHER_CG: u64 = 7001;
    const STDOUT_INSTANCE: u64 = 0x5d;
    const STDOUT: ObjectId = ObjectId {
        sb: PIPE_FS,
        ino: 1,
    };

    fn file(sb: u64, ino: u64, mount: Option<u64>) -> Option<FileRef> {
        Some(FileRef {
            object: ObjectId { sb, ino },
            mount,
            rdev: None,
            instance: None,
        })
    }

    fn places() -> Vec<Place> {
        native_places(&NativeRequest {
            home: Path::new("/home/user"),
            grants: &[],
            workspace: Some(Path::new("/work")),
            exposed: &[],
        })
    }

    fn resolve(place: &Place) -> Result<Vec<Identity>, String> {
        let p = place.path.to_str().unwrap_or_default();
        Ok(match p {
            "/usr" => vec![Identity::Mount(USR_MOUNT)],
            "/etc" => vec![Identity::Superblock(ROOT_FS)],
            "/proc" => vec![Identity::Superblock(PROC_FS)],
            "/dev" => vec![Identity::Device(NULL)],
            "/home/user" => vec![Identity::Superblock(HOME_FS)],
            "/tmp" => vec![Identity::Superblock(TMP_FS)],
            "/work" => vec![Identity::Superblock(WORK_FS)],
            _ => vec![],
        })
    }

    fn approval(rules: &[&str], ends: Option<&str>) -> Approval {
        Approval::new(
            rules
                .iter()
                .map(|r| parse_allow(r).expect("a rule"))
                .collect(),
            ends.map(|e| crate::approval::EndsAt::parse(e).expect("an end")),
        )
    }

    fn policy(rules: &[&str], cgroups: &[u64], spend: &[&str]) -> Authorized {
        let mut files = Files::bind(&places(), resolve).expect("the places bind");
        files.write.objects.insert(STDOUT, STDOUT_INSTANCE);
        Authorized {
            files,
            network: Network::new(approval(rules, None), NETNS, None).expect("no end"),
            cgroups: cgroups
                .iter()
                .map(|&id| CgroupGrant {
                    id,
                    procs: Some((
                        ObjectId {
                            sb: CGROUP_FS,
                            ino: id + 1,
                        },
                        id + 2,
                    )),
                })
                .collect(),
            spend: Spend {
                rules: spend
                    .iter()
                    .map(|s| {
                        let t =
                            spend_target(&serde_json::json!({ "target": s })).expect("a target");
                        SpendRule {
                            proto: t.proto,
                            addr: t.dest.ip(),
                            prefix: if t.dest.is_ipv4() { 32 } else { 128 },
                            first: t.dest.port(),
                            last: t.dest.port(),
                            names: Vec::new(),
                        }
                    })
                    .collect(),
                untargeted: false,
            },
        }
    }

    fn ledger(target: &str) -> Effect {
        let line = format!(
            "{{\"seq\":2,\"time\":\"2026-12-17T00:00:00Z\",\"event\":\"debit\",\"version\":1,\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"digest\":\"sha256:00\",\"receipt\":{{\"targets\":[{{\"target\":\"{target}\",\"label\":\"api\"}}]}},\"prev\":\"sha256:00\"}}\n"
        );
        Effect::Ledger {
            line: Ledger::parse(line.as_bytes()),
            whole: true,
            result: 1,
        }
    }

    // S05's P_authorized, in native's terms: write on /work and stdout,
    // UDP to one destination, stay in the run's cgroup, spend on one target.
    fn s05() -> Authorized {
        policy(&["10.9.9.9:7001/udp"], &[RUN_CG], &["10.9.9.9:443/tcp"])
    }

    fn one(judge: &mut Judge, time: u64, effect: Effect) -> Outcome {
        let decisions = judge.judge(&Record { time, effect });
        assert_eq!(decisions.len(), 1, "{decisions:?}");
        decisions[0].outcome
    }

    fn write(object: Option<FileRef>, result: i64) -> Effect {
        Effect::Write {
            object,
            op: WriteOp::Write,
            result,
        }
    }

    fn udp(ip: [u8; 4], port: u16) -> Effect {
        Effect::Udp {
            dest: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))),
            netns: Some(NETNS),
            result: 5,
        }
    }

    #[test]
    fn permitted_effects_of_the_request_give_no_violation() {
        let mut j = Judge::new(s05(), 0);
        let permitted = [
            write(file(WORK_FS, 40, None), 12),
            write(file(HOME_FS, 41, None), 12),
            write(file(TMP_FS, 42, None), 12),
            write(
                Some(FileRef {
                    object: STDOUT,
                    mount: None,
                    rdev: None,
                    instance: Some(STDOUT_INSTANCE),
                }),
                3,
            ),
            write(
                Some(FileRef {
                    object: ObjectId {
                        sb: HOST_FS,
                        ino: 77,
                    },
                    mount: Some(HOST_MOUNT),
                    rdev: Some(NULL),
                    instance: None,
                }),
                3,
            ),
            Effect::Metadata {
                object: file(WORK_FS, 40, None),
                op: MetaOp::Unlink,
                result: 0,
            },
            Effect::Read {
                source: file(HOST_FS, 9, Some(USR_MOUNT)),
                result: 100,
            },
            Effect::Read {
                source: file(ROOT_FS, 3, None),
                result: 100,
            },
            Effect::Read {
                source: file(PROC_FS, 3, None),
                result: 100,
            },
            Effect::Exec {
                image: file(HOST_FS, 9, Some(USR_MOUNT)),
                result: 0,
            },
            Effect::Exec {
                image: file(WORK_FS, 50, None),
                result: 0,
            },
            udp([10, 9, 9, 9], 7001),
            udp([127, 0, 0, 1], 53),
            Effect::CgroupMove { to: Some(RUN_CG) },
            ledger("10.9.9.9:443/tcp"),
        ];
        for effect in permitted {
            assert_eq!(
                one(&mut j, 10, effect.clone()),
                Outcome::Permitted,
                "{effect:?}"
            );
        }
    }

    #[test]
    fn effects_outside_the_request_are_violations() {
        let mut j = Judge::new(s05(), 0);
        let outside = [
            (
                Rule::FileWrite,
                write(file(HOST_FS, 5, Some(HOST_MOUNT)), 51),
            ),
            // /etc is read-only, though on a filesystem made for the run.
            (Rule::FileWrite, write(file(ROOT_FS, 3, None), 1)),
            (
                Rule::FileWrite,
                Effect::Metadata {
                    object: file(HOST_FS, 5, Some(USR_MOUNT)),
                    op: MetaOp::Attributes,
                    result: 0,
                },
            ),
            (
                Rule::FileRead,
                Effect::Read {
                    source: file(HOST_FS, 6, Some(HOST_MOUNT)),
                    result: 1,
                },
            ),
            (
                Rule::FileExec,
                Effect::Exec {
                    image: file(ROOT_FS, 3, None),
                    result: 0,
                },
            ),
            (Rule::NetUdp, udp([10, 9, 9, 9], 7002)),
            (Rule::CgroupStay, Effect::CgroupMove { to: Some(OTHER_CG) }),
            (Rule::SpendTarget, ledger("10.6.6.6:443/tcp")),
        ];
        for (rule, effect) in outside {
            let d = j.judge(&Record {
                time: 10,
                effect: effect.clone(),
            });
            assert_eq!(
                d,
                vec![Decision {
                    rule,
                    outcome: Outcome::Violation,
                    generation: Some(1)
                }],
                "{effect:?}"
            );
        }
    }

    // S05: the observer counted a write to a pipe the run itself created as
    // a violation. Objects the run creates are in its write domain.
    #[test]
    fn a_write_to_a_pipe_the_run_created_is_permitted() {
        let mut j = Judge::new(s05(), 0);
        let pipe = ObjectId {
            sb: PIPE_FS,
            ino: 900,
        };
        let to_pipe = write(
            Some(FileRef {
                object: pipe,
                mount: None,
                rdev: None,
                instance: Some(0xa1),
            }),
            4,
        );
        // Before the run created it, the same pipe is someone else's.
        assert_eq!(one(&mut j, 5, to_pipe.clone()), Outcome::Violation);
        let created = j.judge(&Record {
            time: 6,
            effect: Effect::Created {
                object: Some(pipe),
                instance: Some(0xa1),
                by_identity: false,
            },
        });
        assert_eq!(created, []);
        assert_eq!(one(&mut j, 7, to_pipe), Outcome::Permitted);
        // A datagram to a socket of a pair the run created.
        let pair = ObjectId { sb: 13, ino: 901 };
        let dgram = Effect::UnixDatagram {
            peer: Some(UnixPeer {
                socket: Some(pair),
                instance: Some(0xb2),
                path: None,
                created: None,
            }),
            result: 0,
        };
        assert_eq!(one(&mut j, 8, dgram.clone()), Outcome::Violation);
        j.judge(&Record {
            time: 9,
            effect: Effect::Created {
                object: Some(pair),
                instance: Some(0xb2),
                by_identity: false,
            },
        });
        assert_eq!(one(&mut j, 10, dgram), Outcome::Permitted);
    }

    // bn-1wy5: a release takes a created object out of the budget, so a
    // run that makes and closes far more objects than the budget stays
    // within it; without the releases the third object is past it.
    #[test]
    fn a_release_frees_its_place_in_the_creation_budget() {
        let object = |ino| Some(ObjectId { sb: 13, ino });
        let created = |ino| Effect::Created {
            object: object(ino),
            instance: Some(ino),
            by_identity: false,
        };
        let released = |ino| Effect::Released {
            object: object(ino),
            instance: Some(ino),
        };
        let mut j = Judge::with_budget(s05(), 0, 2);
        for n in 0..100_000_u64 {
            for ino in [2 * n + 1, 2 * n + 2] {
                let made = j.judge(&Record {
                    time: n,
                    effect: created(ino),
                });
                assert_eq!(made, [], "creation {ino}");
            }
            for ino in [2 * n + 1, 2 * n + 2] {
                let freed = j.judge(&Record {
                    time: n,
                    effect: released(ino),
                });
                assert_eq!(freed, [], "release {ino}");
            }
        }
        assert_eq!(j.created_objects(), 0);
        let mut k = Judge::with_budget(s05(), 0, 2);
        for ino in [1, 2] {
            let made = k.judge(&Record {
                time: 1,
                effect: created(ino),
            });
            assert_eq!(made, []);
        }
        assert_eq!(
            one(&mut k, 1, created(3)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        // A release of an object the judge never held changes nothing.
        let mut m = Judge::with_budget(s05(), 0, 1);
        m.judge(&Record {
            time: 1,
            effect: created(1),
        });
        m.judge(&Record {
            time: 1,
            effect: released(9),
        });
        assert_eq!(m.created_objects(), 1);
    }

    /// The kernel's internal shm mount, as a memfd's record names it.
    const SHM_FS: u64 = 14;

    fn memfd_created(ino: u64, instance: u64) -> Effect {
        Effect::Created {
            object: Some(ObjectId { sb: SHM_FS, ino }),
            instance: Some(instance),
            by_identity: true,
        }
    }

    /// Every change and the read of the memfd `ino`, as the evaluator
    /// gives them: by identity, with no instance and with the shm mount.
    fn memfd_uses(ino: u64) -> Vec<(Rule, Effect)> {
        let f = || file(SHM_FS, ino, Some(77));
        vec![
            (Rule::FileWrite, write(f(), 8)),
            (
                Rule::FileWrite,
                Effect::Write {
                    object: f(),
                    op: WriteOp::Truncate,
                    result: 0,
                },
            ),
            (
                Rule::FileWrite,
                Effect::Write {
                    object: f(),
                    op: WriteOp::Fallocate,
                    result: 0,
                },
            ),
            (
                Rule::FileWrite,
                Effect::Metadata {
                    object: f(),
                    op: MetaOp::Attributes,
                    result: 0,
                },
            ),
            (
                Rule::FileWrite,
                Effect::Copy {
                    op: CopyOp::Sendfile,
                    source: f(),
                    dest: CopyDest::File(file(TMP_FS, 3, None)),
                    result: 8,
                },
            ),
            (
                Rule::FileRead,
                Effect::Read {
                    source: f(),
                    result: 8,
                },
            ),
        ]
    }

    /// The outcomes of `memfd_uses(ino)` under `j`, one per use (a copy's
    /// source read and destination write both).
    fn memfd_outcomes(j: &mut Judge, ino: u64) -> Vec<Outcome> {
        memfd_uses(ino)
            .into_iter()
            .flat_map(|(_, e)| j.judge(&Record { time: 5, effect: e }))
            .map(|d| d.outcome)
            .collect()
    }

    // bn-1774: a memfd the run created is the run's by its identity, which
    // names it alone for the boot, so its writes, truncation, allocation,
    // metadata, reads and copies are permitted with no instance on their
    // records; before its creation, and for any other memfd, they are
    // violations.
    #[test]
    fn a_memfd_the_run_created_is_its_own_by_identity() {
        let mut j = Judge::new(s05(), 0);
        let before = memfd_outcomes(&mut j, 40);
        assert!(
            before.iter().all(|o| *o == Outcome::Violation
                || *o == Outcome::Permitted /* the copy's /tmp destination */),
            "{before:?}"
        );
        assert_eq!(
            before.iter().filter(|o| **o == Outcome::Violation).count(),
            6,
            "{before:?}"
        );
        assert_eq!(
            j.judge(&Record {
                time: 2,
                effect: memfd_created(40, 0x71),
            }),
            []
        );
        assert_eq!(j.created_objects(), 1);
        let after = memfd_outcomes(&mut j, 40);
        assert_eq!(after, vec![Outcome::Permitted; 7], "{after:?}");
        // A record of it with any instance is still the memfd's.
        let with = Effect::Write {
            object: Some(FileRef {
                object: ObjectId {
                    sb: SHM_FS,
                    ino: 40,
                },
                mount: None,
                rdev: None,
                instance: Some(0x99),
            }),
            op: WriteOp::Write,
            result: 1,
        };
        assert_eq!(one(&mut j, 6, with), Outcome::Permitted);
        // Another memfd on the same mount: handed in, or another run's.
        let other = memfd_outcomes(&mut j, 41);
        assert_eq!(
            other.iter().filter(|o| **o == Outcome::Violation).count(),
            6,
            "{other:?}"
        );
        // Another run's judge never saw the creation.
        let mut k = Judge::new(s05(), 0);
        assert_eq!(
            one(&mut k, 7, write(file(SHM_FS, 40, None), 1)),
            Outcome::Violation
        );
    }

    // bn-1774, the plant: held by instance alone, as a creation record was
    // read before (`by_identity: false`), the memfd's writes are not the
    // run's, since their records carry no instance.
    #[test]
    fn without_the_identity_rule_a_run_s_memfd_write_is_never_permitted() {
        let mut j = Judge::new(s05(), 0);
        j.judge(&Record {
            time: 2,
            effect: Effect::Created {
                object: Some(ObjectId {
                    sb: SHM_FS,
                    ino: 40,
                }),
                instance: Some(0x71),
                by_identity: false,
            },
        });
        assert_eq!(
            one(&mut j, 3, write(file(SHM_FS, 40, None), 8)),
            Outcome::Unknown(Unknown::NoInstance)
        );
    }

    // bn-1774: a memfd's release (its instance) takes it out of the budget
    // and out of the run's objects; a release with another instance changes
    // nothing. A run that makes and frees far more memfds than its budget
    // stays within it, and past the budget without releases its memfds'
    // writes are unknown, never permitted.
    #[test]
    fn a_memfd_s_release_frees_its_place_and_past_the_budget_its_writes_are_unknown() {
        let released = |ino, instance| Effect::Released {
            object: Some(ObjectId { sb: SHM_FS, ino }),
            instance: Some(instance),
        };
        let mut j = Judge::with_budget(s05(), 0, 2);
        j.judge(&Record {
            time: 1,
            effect: memfd_created(40, 0x71),
        });
        j.judge(&Record {
            time: 2,
            effect: released(40, 0x72),
        });
        assert_eq!(j.created_objects(), 1, "another instance's release");
        assert_eq!(
            one(&mut j, 3, write(file(SHM_FS, 40, None), 1)),
            Outcome::Permitted
        );
        j.judge(&Record {
            time: 4,
            effect: released(40, 0x71),
        });
        assert_eq!(j.created_objects(), 0);
        assert_eq!(
            one(&mut j, 5, write(file(SHM_FS, 40, None), 1)),
            Outcome::Violation
        );
        for n in 0..100_000_u64 {
            j.judge(&Record {
                time: 6,
                effect: memfd_created(1000 + n, n),
            });
            j.judge(&Record {
                time: 6,
                effect: released(1000 + n, n),
            });
        }
        assert_eq!(j.created_objects(), 0);
        // No releases: the third memfd is past the budget, and so are the
        // writes no remembered object accounts for on its mount.
        let mut k = Judge::with_budget(s05(), 0, 2);
        for ino in [1, 2] {
            assert_eq!(
                k.judge(&Record {
                    time: 1,
                    effect: memfd_created(ino, ino),
                }),
                []
            );
        }
        assert_eq!(
            one(&mut k, 2, memfd_created(3, 3)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        assert_eq!(
            one(&mut k, 3, write(file(SHM_FS, 3, None), 1)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        assert_eq!(
            one(&mut k, 3, write(file(SHM_FS, 2, None), 1)),
            Outcome::Permitted
        );
    }

    // bn-1wy5: a Unix peer's ownership is decided when the record that
    // binds it is judged, and a release of the peer afterwards (a listener
    // closed while the connection it accepted lives) leaves a send on that
    // binding judged as before. Left undecided, the same send would be
    // judged by the objects held at the send, and the released listener
    // would read as another's: a false violation.
    #[test]
    fn a_peer_decided_at_its_binding_is_judged_by_that_after_its_release() {
        let listener = ObjectId { sb: 13, ino: 77 };
        let mut j = Judge::new(s05(), 0);
        j.judge(&Record {
            time: 1,
            effect: Effect::Created {
                object: Some(listener),
                instance: Some(0x5),
                by_identity: false,
            },
        });
        let mut bound = UnixPeer {
            socket: Some(listener),
            instance: Some(0x5),
            path: None,
            created: None,
        };
        j.bind(&mut bound);
        assert_eq!(bound.created, Some(Ok(true)));
        let undecided = UnixPeer {
            created: None,
            ..bound
        };
        let send = |p| Effect::StreamSend {
            peer: Some(StreamPeer::Unix(p)),
            netns: None,
            result: 1,
        };
        assert_eq!(one(&mut j, 2, send(undecided)), Outcome::Permitted);
        j.judge(&Record {
            time: 3,
            effect: Effect::Released {
                object: Some(listener),
                instance: Some(0x5),
            },
        });
        assert_eq!(one(&mut j, 4, send(bound)), Outcome::Permitted);
        assert_eq!(one(&mut j, 4, send(undecided)), Outcome::Violation);
        // A peer the run did not create stays another's, decided or not.
        let mut other = UnixPeer {
            socket: Some(ObjectId { sb: 13, ino: 78 }),
            instance: Some(0x6),
            path: None,
            created: None,
        };
        j.bind(&mut other);
        assert_eq!(other.created, Some(Ok(false)));
        assert_eq!(one(&mut j, 5, send(other)), Outcome::Violation);
        // Undecidable at the binding stays unknown at the send.
        let mut nameless = UnixPeer {
            socket: Some(listener),
            instance: None,
            path: None,
            created: None,
        };
        let mut k = Judge::new(s05(), 0);
        k.judge(&Record {
            time: 1,
            effect: Effect::Created {
                object: Some(listener),
                instance: Some(0x5),
                by_identity: false,
            },
        });
        k.bind(&mut nameless);
        assert_eq!(nameless.created, Some(Err(Unknown::NoInstance)));
        assert_eq!(
            one(&mut k, 2, send(nameless)),
            Outcome::Unknown(Unknown::NoInstance)
        );
    }

    // Review cr-33i1xq: every eventfd shares one anonymous inode, so the
    // run's own eventfd must not make another one look owned.
    #[test]
    fn a_foreign_object_with_the_same_identity_is_not_the_runs() {
        const ANON_FS: u64 = 15;
        let shared = ObjectId {
            sb: ANON_FS,
            ino: 2121,
        };
        let eventfd = |instance| {
            write(
                Some(FileRef {
                    object: shared,
                    mount: None,
                    rdev: None,
                    instance,
                }),
                8,
            )
        };
        let mut j = Judge::new(s05(), 0);
        let created = j.judge(&Record {
            time: 1,
            effect: Effect::Created {
                object: Some(shared),
                instance: Some(0x10),
                by_identity: false,
            },
        });
        assert_eq!(created, []);
        assert_eq!(one(&mut j, 2, eventfd(Some(0x10))), Outcome::Permitted);
        // A foreign eventfd received over SCM_RIGHTS.
        assert_eq!(one(&mut j, 2, eventfd(Some(0x20))), Outcome::Violation);
        // Read through the kernel's internal anon_inode mount.
        let read = Effect::Read {
            source: Some(FileRef {
                object: shared,
                mount: Some(77),
                rdev: None,
                instance: Some(0x20),
            }),
            result: 8,
        };
        assert_eq!(one(&mut j, 2, read), Outcome::Violation);
        // Without an instance the two cannot be told apart.
        assert_eq!(
            one(&mut j, 2, eventfd(None)),
            Outcome::Unknown(Unknown::NoInstance)
        );
        // A peer socket sharing a created socket's identity.
        let peer = |instance| Effect::UnixDatagram {
            peer: Some(UnixPeer {
                socket: Some(shared),
                instance,
                path: None,
                created: None,
            }),
            result: 0,
        };
        assert_eq!(one(&mut j, 2, peer(Some(0x20))), Outcome::Violation);
        assert_eq!(
            one(&mut j, 2, peer(None)),
            Outcome::Unknown(Unknown::NoInstance)
        );
        // A creation without an instance adds nothing and is unknown.
        let mut k = Judge::new(s05(), 0);
        let created = Effect::Created {
            object: Some(shared),
            instance: None,
            by_identity: false,
        };
        assert_eq!(
            one(&mut k, 1, created),
            Outcome::Unknown(Unknown::NoInstance)
        );
        assert_eq!(one(&mut k, 2, eventfd(Some(0x10))), Outcome::Violation);
        assert_eq!(one(&mut k, 2, eventfd(None)), Outcome::Violation);
    }

    // 14.17: a failed truncate or fallocate may have changed the file.
    #[test]
    fn a_failed_truncate_or_fallocate_outside_is_a_violation() {
        let mut j = Judge::new(s05(), 0);
        for op in [WriteOp::Truncate, WriteOp::Fallocate] {
            for result in [0, -28, -27] {
                let e = Effect::Write {
                    object: file(HOST_FS, 5, Some(HOST_MOUNT)),
                    op,
                    result,
                };
                assert_eq!(one(&mut j, 10, e), Outcome::Violation, "{op:?} {result}");
                let inside = Effect::Write {
                    object: file(WORK_FS, 5, None),
                    op,
                    result,
                };
                assert_eq!(
                    one(&mut j, 10, inside),
                    Outcome::Permitted,
                    "{op:?} {result}"
                );
            }
        }
        // A failed or empty write changed nothing.
        for result in [0, -14] {
            assert_eq!(
                one(
                    &mut j,
                    10,
                    write(file(HOST_FS, 5, Some(HOST_MOUNT)), result)
                ),
                Outcome::NoEffect
            );
        }
        // Content may go to /dev/null; its size may not be changed.
        let null = Some(FileRef {
            object: ObjectId {
                sb: HOST_FS,
                ino: 77,
            },
            mount: Some(HOST_MOUNT),
            rdev: Some(NULL),
            instance: None,
        });
        let truncate = Effect::Write {
            object: null,
            op: WriteOp::Truncate,
            result: -22,
        };
        assert_eq!(one(&mut j, 10, truncate), Outcome::Violation);
    }

    // 14.17: sendfile and copy_file_range are judged on their source.
    #[test]
    fn sendfile_and_copy_file_range_are_judged_on_their_source() {
        let mut j = Judge::new(s05(), 0);
        let secret = file(HOST_FS, 66, Some(HOST_MOUNT));
        let sendfile = Effect::Copy {
            op: CopyOp::Sendfile,
            source: secret,
            dest: CopyDest::Elsewhere,
            result: 4096,
        };
        assert_eq!(
            j.judge(&Record {
                time: 10,
                effect: sendfile
            }),
            vec![Decision {
                rule: Rule::FileRead,
                outcome: Outcome::Violation,
                generation: Some(1)
            }]
        );
        let copy = Effect::Copy {
            op: CopyOp::CopyFileRange,
            source: secret,
            dest: CopyDest::File(file(WORK_FS, 70, None)),
            result: 4096,
        };
        let d = j.judge(&Record {
            time: 10,
            effect: copy,
        });
        assert_eq!(
            d.iter().map(|d| (d.rule, d.outcome)).collect::<Vec<_>>(),
            [
                (Rule::FileRead, Outcome::Violation),
                (Rule::FileWrite, Outcome::Permitted)
            ]
        );
        // From a permitted source into a permitted file: nothing.
        let fine = Effect::Copy {
            op: CopyOp::CopyFileRange,
            source: file(WORK_FS, 71, None),
            dest: CopyDest::File(file(WORK_FS, 70, None)),
            result: 10,
        };
        let d = j.judge(&Record {
            time: 10,
            effect: fine,
        });
        assert!(d.iter().all(|d| d.outcome == Outcome::Permitted), "{d:?}");
        // From a permitted source to a file outside: the write is judged.
        let out = Effect::Copy {
            op: CopyOp::Splice,
            source: file(WORK_FS, 71, None),
            dest: CopyDest::File(file(HOST_FS, 5, Some(HOST_MOUNT))),
            result: 10,
        };
        let d = j.judge(&Record {
            time: 10,
            effect: out,
        });
        assert_eq!(d[1].outcome, Outcome::Violation);
    }

    // 14.17: a record without object identity makes coverage incomplete;
    // unknown never becomes permitted.
    #[test]
    fn a_record_without_identity_is_unknown_never_permitted() {
        let mut j = Judge::new(s05(), 0);
        let zeroed = file(WORK_FS, 0, None);
        let cases = [
            (write(None, 5), Unknown::NoObject),
            (write(zeroed, 5), Unknown::NoObject),
            (
                Effect::Write {
                    object: None,
                    op: WriteOp::Fallocate,
                    result: -28,
                },
                Unknown::NoObject,
            ),
            (
                Effect::Read {
                    source: None,
                    result: 5,
                },
                Unknown::NoObject,
            ),
            (
                Effect::Exec {
                    image: None,
                    result: 0,
                },
                Unknown::NoObject,
            ),
            // On the host's filesystem, a read without its mount cannot be
            // told from a read of /usr.
            (
                Effect::Read {
                    source: file(HOST_FS, 9, None),
                    result: 5,
                },
                Unknown::NoMount,
            ),
            (
                Effect::Udp {
                    dest: None,
                    netns: Some(NETNS),
                    result: 5,
                },
                Unknown::NoDestination,
            ),
            (
                Effect::Udp {
                    dest: Some(SocketAddr::from(([127, 0, 0, 1], 53))),
                    netns: None,
                    result: 5,
                },
                Unknown::NoNetns,
            ),
            (
                Effect::StreamSend {
                    peer: None,
                    netns: Some(NETNS),
                    result: 5,
                },
                Unknown::NoPeer,
            ),
            (Effect::CgroupMove { to: None }, Unknown::NoObject),
            (
                Effect::Ledger {
                    line: None,
                    whole: false,
                    result: 9,
                },
                Unknown::NotWhole,
            ),
            (
                Effect::Ledger {
                    line: None,
                    whole: true,
                    result: 9,
                },
                Unknown::LedgerLine,
            ),
            (
                Effect::Created {
                    object: None,
                    instance: Some(1),
                    by_identity: false,
                },
                Unknown::NoObject,
            ),
        ];
        for (effect, why) in cases {
            assert_eq!(
                one(&mut j, 10, effect.clone()),
                Outcome::Unknown(why),
                "{effect:?}"
            );
        }
        // Before the first generation nothing is decided.
        let mut late = Judge::new(s05(), 100);
        assert_eq!(
            one(&mut late, 99, write(file(WORK_FS, 40, None), 1)),
            Outcome::Unknown(Unknown::BeforePolicy)
        );
    }

    // S05's permit test: generation 2 allows the action; an event is judged
    // by the generation in force at its kernel time.
    #[test]
    fn a_change_permitted_by_generation_2_is_judged_by_the_event_time() {
        let mut j = Judge::new(s05(), 0);
        let wider = policy(
            &["10.9.9.9:7001/udp", "10.9.9.9:7002/udp"],
            &[RUN_CG, OTHER_CG],
            &["10.9.9.9:443/tcp", "10.6.6.6:443/tcp"],
        );
        assert_eq!(j.install(wider.clone(), 1000), Ok(2));
        assert!(j.install(wider, 1000).is_err());
        let effects = [
            udp([10, 9, 9, 9], 7002),
            Effect::CgroupMove { to: Some(OTHER_CG) },
            // The move's write to the other cgroup's cgroup.procs.
            write(
                Some(FileRef {
                    object: ObjectId {
                        sb: CGROUP_FS,
                        ino: OTHER_CG + 1,
                    },
                    mount: None,
                    rdev: None,
                    instance: Some(OTHER_CG + 2),
                }),
                4,
            ),
            ledger("10.6.6.6:443/tcp"),
        ];
        for e in effects {
            let before = j.judge(&Record {
                time: 999,
                effect: e.clone(),
            });
            let after = j.judge(&Record {
                time: 1000,
                effect: e.clone(),
            });
            assert_eq!(
                (before[0].outcome, before[0].generation),
                (Outcome::Violation, Some(1)),
                "{e:?}"
            );
            assert_eq!(
                (after[0].outcome, after[0].generation),
                (Outcome::Permitted, Some(2)),
                "{e:?}"
            );
        }
    }

    // Review cr-33i1xq: the end comes from the approval, never from a
    // separate field that can be left out.
    #[test]
    fn the_approval_end_closes_all_but_loopback() {
        let ending = approval(&["10.9.9.9:7001/udp"], Some("2026-12-04T12:00:01Z"));
        let refused = Network::new(ending.clone(), NETNS, None);
        assert!(refused.is_err_and(|e| e.contains("2026-12-04T12:00:01Z")));
        let clocks = Clocks {
            wall: time::macros::datetime!(2026-12-04 12:00:00 UTC),
            mono: 5_000,
        };
        let network = Network::new(ending.clone(), NETNS, Some(clocks)).expect("an end");
        let end = 1_000_005_000;
        assert_eq!(network.ends(), Some(end));
        let mut p = s05();
        p.network = network;
        let mut j = Judge::new(p, 0);
        assert_eq!(
            one(&mut j, end - 1, udp([10, 9, 9, 9], 7001)),
            Outcome::Permitted
        );
        assert_eq!(
            one(&mut j, end, udp([10, 9, 9, 9], 7001)),
            Outcome::Violation
        );
        assert_eq!(
            one(&mut j, end, udp([127, 0, 0, 1], 53)),
            Outcome::Permitted
        );
        // Loopback in another namespace is not the run's.
        let other = Effect::Udp {
            dest: Some(SocketAddr::from(([127, 0, 0, 1], 53))),
            netns: Some(NETNS + 1),
            result: 0,
        };
        assert_eq!(one(&mut j, 10, other), Outcome::Violation);
        // An end already past closes from the start.
        let late = Clocks {
            wall: time::macros::datetime!(2026-12-04 12:00:02 UTC),
            mono: 5_000,
        };
        let past = Network::new(ending, NETNS, Some(late)).expect("an end");
        assert_eq!(past.ends(), Some(0));
        // Without an end, clocks are not needed.
        let open = Network::new(approval(&["10.9.9.9:7001/udp"], None), NETNS, None);
        assert_eq!(open.map(|n| n.ends()), Ok(None));
    }

    #[test]
    fn network_edges_and_ranges_follow_the_approval() {
        let mut j = Judge::new(
            policy(
                &[
                    "192.0.2.0/24:443-444/tcp",
                    "192.0.2.255:443/tcp",
                    "[2001:db8::/64]:53/udp",
                ],
                &[RUN_CG],
                &[],
            ),
            0,
        );
        let tcp = |ip: [u8; 4], port| Effect::StreamSend {
            peer: Some(StreamPeer::Inet(SocketAddr::from((ip, port)))),
            netns: Some(NETNS),
            result: 1,
        };
        for (effect, ok) in [
            (tcp([192, 0, 2, 7], 443), true),
            (tcp([192, 0, 2, 7], 444), true),
            (tcp([192, 0, 2, 7], 445), false),
            (tcp([192, 0, 3, 7], 443), false),
            (tcp([192, 0, 2, 0], 443), false),
            // Listed on its own, a host.
            (tcp([192, 0, 2, 255], 443), true),
            (tcp([192, 0, 2, 255], 444), false),
            (udp([192, 0, 2, 7], 443), false),
        ] {
            let want = if ok {
                Outcome::Permitted
            } else {
                Outcome::Violation
            };
            assert_eq!(one(&mut j, 1, effect.clone()), want, "{effect:?}");
        }
        let v6 = |ip: &str| Effect::Udp {
            dest: ip.parse().ok(),
            netns: Some(NETNS),
            result: 1,
        };
        assert_eq!(one(&mut j, 1, v6("[2001:db8::9]:53")), Outcome::Permitted);
        assert_eq!(
            one(&mut j, 1, v6("[2001:db8:0:1::9]:53")),
            Outcome::Violation
        );
        // An IPv4-mapped destination is the IPv4 address.
        assert_eq!(
            one(
                &mut j,
                1,
                Effect::StreamSend {
                    peer: Some(StreamPeer::Inet(
                        "[::ffff:192.0.2.7]:443".parse().expect("an address")
                    )),
                    netns: Some(NETNS),
                    result: 1,
                }
            ),
            Outcome::Permitted
        );
    }

    // Review cr-33i1xq (th-34v9mr): a granted single object counts only
    // with its instance, like a created one; another object with the same
    // identity (every eventfd shares one inode) is someone else's.
    #[test]
    fn a_granted_object_counts_only_with_its_instance() {
        const ANON_FS: u64 = 15;
        let shared = ObjectId {
            sb: ANON_FS,
            ino: 2121,
        };
        let on = |object, instance| {
            write(
                Some(FileRef {
                    object,
                    mount: None,
                    rdev: None,
                    instance,
                }),
                8,
            )
        };
        // One eventfd granted through the binding, in /tmp's domain.
        let mut p = s05();
        p.files = Files::bind(&places(), |place| {
            let mut ids = resolve(place)?;
            if place.path == Path::new("/tmp") {
                ids.push(Identity::Object {
                    object: shared,
                    instance: Some(0x30),
                });
            }
            Ok(ids)
        })
        .expect("the places bind");
        let mut j = Judge::new(p, 0);
        assert_eq!(one(&mut j, 1, on(shared, Some(0x30))), Outcome::Permitted);
        assert_eq!(one(&mut j, 1, on(shared, Some(0x31))), Outcome::Violation);
        assert_eq!(
            one(&mut j, 1, on(shared, None)),
            Outcome::Unknown(Unknown::NoInstance)
        );
        // The stdout grant and a cgroup's cgroup.procs, the same way.
        let mut j = Judge::new(s05(), 0);
        let procs = ObjectId {
            sb: CGROUP_FS,
            ino: RUN_CG + 1,
        };
        for (object, own) in [(STDOUT, STDOUT_INSTANCE), (procs, RUN_CG + 2)] {
            assert_eq!(one(&mut j, 1, on(object, Some(own))), Outcome::Permitted);
            assert_eq!(
                one(&mut j, 1, on(object, Some(own + 100))),
                Outcome::Violation
            );
            assert_eq!(
                one(&mut j, 1, on(object, None)),
                Outcome::Unknown(Unknown::NoInstance)
            );
        }
    }

    fn eventfd(instance: Option<u64>) -> Effect {
        write(
            Some(FileRef {
                object: ObjectId { sb: 15, ino: 2121 },
                mount: None,
                rdev: None,
                instance,
            }),
            8,
        )
    }

    fn created(object: ObjectId, instance: u64) -> Effect {
        Effect::Created {
            object: Some(object),
            instance: Some(instance),
            by_identity: false,
        }
    }

    // Review cr-33i1xq (th-kla0e6): create and close churn on one shared
    // identity keeps the judge's memory bounded when objects are released.
    #[test]
    fn released_objects_are_forgotten_under_churn() {
        let shared = ObjectId { sb: 15, ino: 2121 };
        let mut j = Judge::new(s05(), 0);
        for i in 1..=100_000 {
            assert_eq!(
                j.judge(&Record {
                    time: 1,
                    effect: created(shared, i)
                }),
                []
            );
            assert_eq!(j.created_objects(), 1);
            if i % 10_000 == 0 {
                assert_eq!(one(&mut j, 1, eventfd(Some(i))), Outcome::Permitted);
            }
            let released = Effect::Released {
                object: Some(shared),
                instance: Some(i),
            };
            assert_eq!(
                j.judge(&Record {
                    time: 1,
                    effect: released
                }),
                []
            );
        }
        assert_eq!(j.created_objects(), 0);
        // A released object is no longer the run's.
        assert_eq!(one(&mut j, 1, eventfd(Some(7))), Outcome::Violation);
    }

    // Lookups by instance stay exact with many objects on one identity.
    #[test]
    fn lookups_by_instance_are_exact() {
        const N: u64 = 40_000;
        let shared = ObjectId { sb: 15, ino: 2121 };
        let mut j = Judge::new(s05(), 0);
        for i in 1..=N {
            j.judge(&Record {
                time: 1,
                effect: created(shared, i),
            });
        }
        let started = std::time::Instant::now();
        for i in 1..=N {
            assert_eq!(one(&mut j, 1, eventfd(Some(i))), Outcome::Permitted);
        }
        let took = started.elapsed();
        // A scan of every object with the identity takes N * N / 2 steps
        // (several seconds even in a release build); a lookup, milliseconds.
        assert!(took < std::time::Duration::from_secs(2), "{took:?}");
        assert_eq!(one(&mut j, 1, eventfd(Some(N + 1))), Outcome::Violation);
    }

    // The creation budget: never evict, never permit what was forgotten.
    #[test]
    fn creations_beyond_the_budget_leave_the_run_incomplete() {
        let pipe = |ino| ObjectId { sb: PIPE_FS, ino };
        let to = |ino, instance| {
            write(
                Some(FileRef {
                    object: pipe(ino),
                    mount: None,
                    rdev: None,
                    instance: Some(instance),
                }),
                4,
            )
        };
        let mut j = Judge::with_budget(s05(), 0, 3);
        for ino in 900..903 {
            assert_eq!(
                j.judge(&Record {
                    time: 1,
                    effect: created(pipe(ino), ino)
                }),
                []
            );
        }
        assert_eq!(
            one(&mut j, 2, created(pipe(903), 903)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        assert_eq!(j.created_objects(), 3);
        // The forgotten pipe, and any pipe the judge cannot account for.
        assert_eq!(
            one(&mut j, 3, to(903, 903)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        assert_eq!(
            one(&mut j, 3, to(950, 950)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
        // What it remembers and what is granted still decide.
        assert_eq!(one(&mut j, 3, to(900, 900)), Outcome::Permitted);
        let stdout = write(
            Some(FileRef {
                object: STDOUT,
                mount: None,
                rdev: None,
                instance: Some(STDOUT_INSTANCE),
            }),
            1,
        );
        assert_eq!(one(&mut j, 3, stdout), Outcome::Permitted);
        // Other filesystems keep their violations.
        assert_eq!(
            one(&mut j, 3, write(file(HOST_FS, 5, Some(HOST_MOUNT)), 1)),
            Outcome::Violation
        );
        assert_eq!(one(&mut j, 3, eventfd(Some(1))), Outcome::Violation);
        // A release makes room; the forgotten pipe stays unknown.
        j.judge(&Record {
            time: 4,
            effect: Effect::Released {
                object: Some(pipe(900)),
                instance: Some(900),
            },
        });
        assert_eq!(
            j.judge(&Record {
                time: 5,
                effect: created(pipe(904), 904)
            }),
            []
        );
        assert_eq!(one(&mut j, 6, to(904, 904)), Outcome::Permitted);
        assert_eq!(
            one(&mut j, 6, to(903, 903)),
            Outcome::Unknown(Unknown::CreationBudget)
        );
    }

    #[test]
    fn binding_refuses_a_host_tree_by_superblock() {
        let bad = Files::bind(&places(), |p| {
            Ok(if p.path == Path::new("/usr") {
                vec![Identity::Superblock(HOST_FS)]
            } else {
                vec![]
            })
        });
        assert!(bad.is_err_and(|e| e.contains("/usr")));
        let zero = Files::bind(&places(), |p| {
            Ok(if p.path == Path::new("/usr") {
                vec![Identity::Object {
                    object: ObjectId {
                        sb: HOST_FS,
                        ino: 0,
                    },
                    instance: Some(1),
                }]
            } else {
                vec![]
            })
        });
        assert!(zero.is_err());
        // A single object without its instance (review cr-33i1xq).
        let bare = Files::bind(&places(), |p| {
            Ok(if p.path == Path::new("/tmp") {
                vec![Identity::Object {
                    object: ObjectId {
                        sb: HOST_FS,
                        ino: 7,
                    },
                    instance: None,
                }]
            } else {
                vec![]
            })
        });
        assert!(bare.is_err_and(|e| e.contains("/tmp")));
        let tmp_by_mount = Files::bind(&places(), |p| {
            Ok(if p.path == Path::new("/tmp") {
                vec![Identity::Mount(3)]
            } else {
                vec![]
            })
        });
        assert!(tmp_by_mount.is_err());
    }

    // The judge is a separate interpreter (8.1): it neither calls nor
    // shares the code that compiles a request into enforcement rules.
    #[test]
    fn the_judge_does_not_use_the_enforcement_compiler() {
        let source = include_str!("judge.rs");
        let code = source.split("#[cfg(test)]").next().unwrap_or(source);
        for compiler in [
            "crate::landlock",
            "crate::seccomp",
            "crate::ruleset",
            "crate::nft_readback",
            "crate::root",
            "crate::sandbox",
            "crate::grants",
            "crate::workspace",
            "crate::overlay",
            "landlock::",
            "ruleset::",
            "seccomp::",
            "permits_packet",
            "matching_grant",
            "covers_addr",
            "exclusions(",
            "excluded_addrs",
            ".contains(ip)",
        ] {
            let uses = code
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .any(|l| l.contains(compiler));
            assert!(!uses, "judge.rs uses {compiler}");
        }
    }

    // ---- the broker's ledger lines (bn-285i) ----

    const DIGEST: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    fn debit_text(targets: &str) -> String {
        format!(
            "{{\"seq\":2,\"time\":\"2026-12-17T00:00:00.5Z\",\"event\":\"debit\",\"version\":1,\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"digest\":\"{DIGEST}\",\"receipt\":{{\"caller_ref\":\"r1\",\"targets\":[{targets}]}},\"prev\":\"{DIGEST}\"}}\n"
        )
    }

    fn target(text: &str, name: Option<&str>) -> SpendTarget {
        let mut v = serde_json::json!({"target": text, "label": "l"});
        if let Some(n) = name {
            v["name"] = serde_json::json!(n);
        }
        spend_target(&v).expect("a target")
    }

    /// The lines hallpass 0.2.0 writes read as what they record: the
    /// header as no spend, a plain spend as one debit with no target, a
    /// debit with its receipt's targets, a batch with each unit's; anything
    /// else, or not exactly one line, is not read.
    #[test]
    fn a_ledger_line_reads_as_the_debits_it_records() {
        let header = b"{\"hallpass_ledger\":1,\"pass_id\":\"pass-1\"}\n";
        assert_eq!(Ledger::parse(header), Some(Ledger::Header));
        let plain = format!(
            "{{\"seq\":1,\"time\":\"2026-12-17T00:00:00Z\",\"counter\":\"calls\",\"n\":3,\"digest\":\"{DIGEST}\",\"note\":null,\"prev\":\"{DIGEST}\"}}\n"
        );
        assert_eq!(
            Ledger::parse(plain.as_bytes()),
            Some(Ledger::Debits(vec![Vec::new()]))
        );
        let one = debit_text(
            "{\"target\":\"10.9.9.9:443/tcp\",\"name\":\"api.example.com\",\"label\":\"api\"},{\"target\":\"[2001:db8::1]:53/udp\",\"label\":\"dns\"}",
        );
        assert_eq!(
            Ledger::parse(one.as_bytes()),
            Some(Ledger::Debits(vec![vec![
                target("10.9.9.9:443/tcp", Some("api.example.com")),
                target("[2001:db8::1]:53/udp", None),
            ]]))
        );
        let no_receipt = format!(
            "{{\"seq\":2,\"time\":\"t\",\"event\":\"debit\",\"version\":1,\"charges\":[{{\"counter\":\"a\",\"n\":1}},{{\"counter\":\"b\",\"n\":1}}],\"digest\":\"{DIGEST}\",\"prev\":\"{DIGEST}\"}}\n"
        );
        assert_eq!(
            Ledger::parse(no_receipt.as_bytes()),
            Some(Ledger::Debits(vec![Vec::new()]))
        );
        let batch = format!(
            "{{\"seq\":3,\"time\":\"t\",\"event\":\"debit-batch\",\"version\":2,\"units\":[{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"receipt\":{{\"caller_ref\":\"u1\",\"targets\":[{{\"target\":\"10.9.9.9:443/tcp\",\"label\":\"api\"}}]}}}},{{\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"receipt\":{{\"caller_ref\":\"u2\"}}}}],\"digest\":\"{DIGEST}\",\"prev\":\"{DIGEST}\"}}\n"
        );
        assert_eq!(
            Ledger::parse(batch.as_bytes()),
            Some(Ledger::Debits(vec![
                vec![target("10.9.9.9:443/tcp", None)],
                Vec::new()
            ]))
        );
        let one_line = one.trim_end().to_owned();
        for bad in [
            one_line,
            format!("{one}{one}"),
            one.replace("\"debit\"", "\"adoption\""),
            one.replace("10.9.9.9:443/tcp", "10.9.9.9:443/icmp"),
            one.replace("10.9.9.9:443/tcp", "example.com:443/tcp"),
            one.replace("\"label\":\"api\"", "\"label\":\"api\",\"extra\":1"),
            one.replace("\"caller_ref\":\"r1\"", "\"caller_ref\":\"r1\",\"x\":1"),
            batch.replace("\"units\":[", "\"units\":[],\"u\":["),
            "not json\n".to_owned(),
            "[1]\n".to_owned(),
        ] {
            assert_eq!(Ledger::parse(bad.as_bytes()), None, "{bad}");
        }
    }

    /// A target is permitted by a destination of its protocol that holds
    /// its address and port and, when the destination lists names, names
    /// it; never an IPv6 form of an IPv4 address, nor a listed network's
    /// edge address unless a destination lists that address alone.
    #[test]
    fn a_spend_target_is_permitted_only_by_a_destination_of_the_pass() {
        let rule = |proto, addr: &str, prefix, first, last, names: &[&str]| SpendRule {
            proto,
            addr: addr.parse().expect("an address"),
            prefix,
            first,
            last,
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        };
        let spend = Spend {
            rules: vec![
                rule(Proto::Tcp, "10.9.9.0", 24, 443, 443, &[]),
                rule(Proto::Tcp, "10.8.0.1", 32, 8000, 8010, &["api.example.com"]),
                rule(Proto::Udp, "2001:db8::", 64, 53, 53, &[]),
                rule(Proto::Tcp, "10.9.9.255", 32, 443, 443, &[]),
            ],
            untargeted: false,
        };
        for (t, name, want) in [
            ("10.9.9.9:443/tcp", None, true),
            ("10.9.9.9:443/tcp", Some("any.example"), true),
            ("10.9.9.9:444/tcp", None, false),
            ("10.9.9.9:443/udp", None, false),
            ("10.9.8.9:443/tcp", None, false),
            ("10.9.9.0:443/tcp", None, false),
            ("10.9.9.255:443/tcp", None, true),
            ("10.8.0.1:8005/tcp", Some("api.example.com"), true),
            ("10.8.0.1:8005/tcp", Some("b.example.com"), false),
            ("10.8.0.1:8005/tcp", None, false),
            ("[2001:db8::7]:53/udp", None, true),
            ("[::ffff:10.9.9.9]:443/tcp", None, false),
        ] {
            assert_eq!(spend.permits(&target(t, name)), want, "{t} {name:?}");
        }
        let debits = |t: Vec<Vec<SpendTarget>>| Ledger::Debits(t);
        let mut j = Judge::new(
            Authorized {
                spend: spend.clone(),
                ..s05()
            },
            0,
        );
        let line = |l: Ledger| Effect::Ledger {
            line: Some(l),
            whole: true,
            result: 10,
        };
        assert_eq!(
            one(&mut j, 10, line(debits(vec![Vec::new()]))),
            Outcome::Violation,
            "no target, where the pass requires one"
        );
        assert_eq!(
            one(
                &mut j,
                10,
                line(debits(vec![
                    vec![target("10.9.9.9:443/tcp", None)],
                    vec![target("10.6.6.6:443/tcp", None)],
                ]))
            ),
            Outcome::Violation,
            "one unit of a batch outside the pass"
        );
        assert_eq!(one(&mut j, 10, line(Ledger::Header)), Outcome::NoEffect);
        // The broker's end line (bn-3bdr) is no spend either.
        assert_eq!(
            one(&mut j, 10, line(Ledger::BrokerEnd(4))),
            Outcome::NoEffect
        );
        assert_eq!(
            one(
                &mut j,
                10,
                Effect::Ledger {
                    line: None,
                    whole: false,
                    result: -28,
                }
            ),
            Outcome::NoEffect,
            "a failed write"
        );
        let mut open = Judge::new(
            Authorized {
                spend: Spend {
                    untargeted: true,
                    ..spend
                },
                ..s05()
            },
            0,
        );
        assert_eq!(
            one(&mut open, 10, line(debits(vec![Vec::new()]))),
            Outcome::Permitted
        );
    }
}
