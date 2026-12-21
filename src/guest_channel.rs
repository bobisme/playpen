//! The guest's control and export channel over vsock, and the bounded
//! reader of its serial console (docs/sandbox-plan.md 11.1 and 14.18;
//! bn-7d20).
//!
//! Firecracker shares no file system with the host. The guest agent
//! (`packaging/guest/agent.c`, in the read-only root image) reads the run's
//! [`Request`] from a read-only drive that the host wrote, runs the
//! command, and sends everything back over vsock. Firecracker connects a
//! guest's connection to host port P to the Unix socket `<uds_path>_P`;
//! [`Listeners::bind`] makes those for [`CONTROL_PORT`] and
//! [`EXPORT_PORT`] in the run's vsock directory.
//!
//! # The request drive
//!
//! `playpen-request 1\n`, then records `KEY LEN\n`, LEN bytes and `\n`,
//! then `end\n`, padded with zeros to a whole number of 4 KiB blocks.
//! Keys: `arg` (one per argument, at least one), `env` (`NAME=VALUE`, on
//! top of the agent's `PATH`, `HOME` and `LANG`), `cwd` (default `/tmp`),
//! `input` (a guest block device, mounted read-only as ext4 at
//! `/run/input` before the command runs) and `export` (an absolute guest
//! path, one per declared artifact; its index is its order). No value
//! holds a NUL byte. [`Request::encode`] writes it.
//!
//! # The control port
//!
//! One connection in a run. Frames: a type byte, the payload's length as
//! 4 bytes big-endian (at most [`FRAME_MAX`]), the payload. `R` (READY,
//! first), `O` and `E` (the command's standard output and error), `H` (a
//! heartbeat, empty), `X` (how the command ended: `exit N` with N in
//! 0..=255 or `signal N` with N in 1..=64, decimal, nothing else), `M` (a declared export the agent could not send: `INDEX
//! reason`), `A` (the agent failed: text) and `D` (DONE, empty, last). The
//! host answers `D` with `ok\n`.
//!
//! # The export port
//!
//! One connection per artifact: the header line `playpen-export INDEX SIZE
//! SHA256\n` (at most [`EXPORT_HEADER_MAX`] bytes), then exactly SIZE
//! bytes, then the agent closes the connection. The host keeps the export
//! only at that end: a byte past SIZE, however late, is an overflow, and a
//! connection left open past [`Limits::idle`] times out; both fail the run.
//! (Firecracker does not pass a guest's `shutdown(SHUT_WR)` on to the
//! host's socket, so the end is the close.) The host then answers on the
//! control connection: `x INDEX ok\n` for an export kept, `x INDEX no\n`
//! for one refused after its header; the agent waits for it.
//!
//! # Host errors
//!
//! A failure of the host to write, sync or close a stream file, the serial
//! log or an export is recorded in [`Report::host_errors`] and fails the
//! run; a stream's byte count covers only what was written. Each one is
//! counted, and only the first [`HOST_ERRORS_KEPT`] messages are kept.
//!
//! A failed read of a connection (a reset, say) is never taken for its
//! end: it is counted in [`Counts::read_errors`], fails the run, and
//! refuses an export in progress.
//!
//! # Bounds
//!
//! Everything that arrives is guest output and stays untrusted. [`serve`]
//! reads it in one thread with `poll`, and runs in the launcher's `rcv`
//! cgroup leaf ([`make_rcv_leaf`], [`join_leaf`]: `memory.max`
//! [`RCV_MEMORY_MAX`], no swap, `pids.max` [`RCV_PIDS_MAX`]). Nothing the
//! guest sends starts a thread or a process, and [`Limits`] bound the
//! rest, as S16's `ctl.py` and `serial.py` did after review cr-2kzoxh:
//! connections open at once and over the run, a deadline for the first
//! frame or header and for idleness, bytes per stream, exports in size,
//! count and total, and the serial console in bytes per read, per line
//! and in all (past that it is drained, not logged). Every refusal,
//! timeout and overflow is counted in [`Counts`], and any count fails the
//! run ([`Report::failures`]), as does serial output over the cap, even
//! if the guest ends normally afterwards.
//!
//! The guest's words are claims: READY, the exit status, the export
//! sizes and SHA-256s, and the agent's errors are recorded as the
//! guest's ([`Guest`], [`Export::claim`]). The host measures each
//! export's size and SHA-256 itself from the bytes it received
//! ([`Export::host`]), writes them to a file it creates, and never
//! interprets them, mounts them, or mounts or parses a guest file system
//! (plan 11.1). [`mounts_naming`] checks a mount table for that.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The guest's control connection: vsock port 5000 on the host (CID 2).
pub const CONTROL_PORT: u32 = 5000;
/// The guest's export connections: vsock port 5001 on the host.
pub const EXPORT_PORT: u32 = 5001;
/// The largest payload of a control frame.
pub const FRAME_MAX: usize = 65536;
/// The longest export header, its newline included.
pub const EXPORT_HEADER_MAX: usize = 256;
/// The most connections taken from one listener in one poll round.
pub const ACCEPTS_PER_ROUND: usize = 8;
/// The most host output errors kept in [`Report::host_errors`].
pub const HOST_ERRORS_KEPT: usize = 16;
/// The longest text payload (`R`, `X`, `M`, `A`) kept.
const TEXT_MAX: usize = 512;
/// The most `M` and `A` frames kept.
const NOTES_MAX: usize = 64;
/// The request drive's largest size, and its block.
const REQUEST_MAX: usize = 1 << 20;
const REQUEST_BLOCK: usize = 4096;
/// What the agent accepts (packaging/guest/agent.c).
const ARGS_MAX: usize = 4096;
const ENV_MAX: usize = 1024;
const AGENT_EXPORTS_MAX: usize = 16;
/// The serial reader's read size.
const SERIAL_CHUNK: usize = 16 * 1024;
/// The export reader's read size.
const EXPORT_CHUNK: usize = 256 * 1024;

/// The `rcv` leaf's `memory.max` (S16's).
pub const RCV_MEMORY_MAX: u64 = 128 << 20;
/// The `rcv` leaf's `pids.max` (S16's).
pub const RCV_PIDS_MAX: u64 = 32;

/// The receiver's bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Connections open at once; another is closed at once and counted.
    pub active: u64,
    /// Connections accepted over the run.
    pub total: u64,
    /// From a connection's accept to its first frame or its export header.
    pub header: Duration,
    /// The longest silence on an export connection.
    pub idle: Duration,
    /// The longest silence on the control connection (the agent sends a
    /// heartbeat every 5 s).
    pub control_idle: Duration,
    /// The command's standard output, bytes.
    pub stdout_max: u64,
    /// The command's standard error, bytes.
    pub stderr_max: u64,
    /// Exports in a run.
    pub exports_max: usize,
    /// One export's size.
    pub export_max: u64,
    /// The exports' sizes together.
    pub exports_total_max: u64,
    /// Serial bytes logged; past it the console is drained and the run
    /// fails.
    pub serial_total: u64,
    /// The longest serial line kept; the rest of it is discarded and
    /// counted.
    pub serial_line: usize,
    /// After the stop, how long what is already readable may still be read.
    pub drain: Duration,
}

impl Limits {
    /// The hostile preview's bounds: S16's, with stream caps added.
    pub const PREVIEW: Self = Self {
        active: 4,
        total: 32,
        header: Duration::from_secs(5),
        idle: Duration::from_secs(5),
        control_idle: Duration::from_secs(20),
        stdout_max: 16 << 20,
        stderr_max: 16 << 20,
        exports_max: 4,
        export_max: 96 << 20,
        exports_total_max: 256 << 20,
        serial_total: 256 * 1024,
        serial_line: 400,
        drain: Duration::from_secs(2),
    };

    /// All the control bytes a run may send: both streams, and 1 MiB for
    /// frame headers and the rest.
    const fn control_max(&self) -> u64 {
        self.stdout_max
            .saturating_add(self.stderr_max)
            .saturating_add(1 << 20)
    }
}

/// The run's request, as the agent reads it from the request drive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    /// The command and its arguments; at least one.
    pub argv: Vec<Vec<u8>>,
    /// `NAME=VALUE` entries added to the agent's base environment.
    pub env: Vec<Vec<u8>>,
    /// The command's directory in the guest (default `/tmp`).
    pub cwd: Option<Vec<u8>>,
    /// A guest block device (such as `/dev/vdc`) mounted read-only as ext4
    /// at `/run/input`.
    pub input: Option<Vec<u8>>,
    /// The artifacts to export, as absolute guest paths.
    pub exports: Vec<Vec<u8>>,
}

impl Request {
    /// The request drive's bytes.
    ///
    /// # Errors
    /// When the agent would refuse the request, or the receiver would
    /// refuse its exports under `limits`.
    pub fn encode(&self, limits: &Limits) -> Result<Vec<u8>, String> {
        if self.argv.is_empty() {
            return Err("the request names no command".into());
        }
        if self.argv.len() > ARGS_MAX {
            return Err(format!("more than {ARGS_MAX} arguments"));
        }
        if self.env.len() > ENV_MAX {
            return Err(format!("more than {ENV_MAX} environment entries"));
        }
        let most = limits.exports_max.min(AGENT_EXPORTS_MAX);
        if self.exports.len() > most {
            return Err(format!("more than {most} exports"));
        }
        let mut out = b"playpen-request 1\n".to_vec();
        let mut add = |key: &str, value: &[u8]| -> Result<(), String> {
            if value.contains(&0) {
                return Err(format!("a {key} value holds a NUL byte"));
            }
            out.extend_from_slice(format!("{key} {}\n", value.len()).as_bytes());
            out.extend_from_slice(value);
            out.push(b'\n');
            Ok(())
        };
        for a in &self.argv {
            add("arg", a)?;
        }
        for e in &self.env {
            if !e.contains(&b'=') {
                return Err("an environment entry has no '='".into());
            }
            add("env", e)?;
        }
        if let Some(cwd) = &self.cwd {
            add("cwd", cwd)?;
        }
        if let Some(input) = &self.input {
            add("input", input)?;
        }
        for x in &self.exports {
            if x.first() != Some(&b'/') {
                return Err("an export is not an absolute path".into());
            }
            add("export", x)?;
        }
        out.extend_from_slice(b"end\n");
        if out.len() > REQUEST_MAX {
            return Err(format!("the request is over {REQUEST_MAX} bytes"));
        }
        let padded = out.len().div_ceil(REQUEST_BLOCK) * REQUEST_BLOCK;
        out.resize(padded, 0);
        Ok(out)
    }

    /// Writes the request drive at `path`, a new file, read-only.
    ///
    /// # Errors
    /// As [`Request::encode`], or when the file cannot be made.
    pub fn write_drive(&self, path: &Path, limits: &Limits) -> Result<(), String> {
        let bytes = self.encode(limits)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", path.display()))
    }
}

/// Makes the `rcv` leaf in `scope`, the run's delegated cgroup.
///
/// Its `memory.max` is [`RCV_MEMORY_MAX`], `memory.swap.max` 0 and
/// `pids.max` [`RCV_PIDS_MAX`], each read back. The scope must already
/// give its leaves the `memory` and `pids` controllers.
///
/// # Errors
/// When a controller is missing, or a file cannot be written or reads back
/// otherwise.
pub fn make_rcv_leaf(scope: &Path) -> Result<PathBuf, String> {
    let control = fs::read_to_string(scope.join("cgroup.subtree_control")).map_err(|e| {
        format!(
            "cannot read {}/cgroup.subtree_control: {e}",
            scope.display()
        )
    })?;
    for c in ["memory", "pids"] {
        if !control.split_whitespace().any(|w| w == c) {
            return Err(format!(
                "{} does not give its leaves the {c} controller",
                scope.display()
            ));
        }
    }
    let leaf = scope.join("rcv");
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&leaf)
        .map_err(|e| format!("cannot make {}: {e}", leaf.display()))?;
    for (file, value) in [
        ("memory.max", RCV_MEMORY_MAX.to_string()),
        ("memory.swap.max", "0".to_owned()),
        ("pids.max", RCV_PIDS_MAX.to_string()),
    ] {
        let path = leaf.join(file);
        fs::write(&path, &value).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        let back = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if back.trim() != value {
            return Err(format!(
                "{} reads back '{}', not '{value}'",
                path.display(),
                back.trim()
            ));
        }
    }
    Ok(leaf)
}

/// Moves the calling process into `leaf` and checks that it is there.
///
/// # Errors
/// When the kernel refuses, or `/proc/self/cgroup` names another group.
pub fn join_leaf(leaf: &Path) -> Result<(), String> {
    fs::write(leaf.join("cgroup.procs"), "0")
        .map_err(|e| format!("cannot join {}: {e}", leaf.display()))?;
    let own = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("cannot read /proc/self/cgroup: {e}"))?;
    let path = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 line in /proc/self/cgroup")?;
    if Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/')) != leaf {
        return Err(format!(
            "after joining {} the process is in {path}",
            leaf.display()
        ));
    }
    Ok(())
}

/// The two listening sockets in the run's vsock directory.
#[derive(Debug)]
pub struct Listeners {
    control: UnixListener,
    export: UnixListener,
}

impl Listeners {
    /// Binds `DIR/v.sock_5000` and `DIR/v.sock_5001`, where Firecracker
    /// with `uds_path` `DIR/v.sock` connects the guest's connections to
    /// those ports; mode 0600, owned by `owner` (the VMM's IDs) when
    /// given.
    ///
    /// # Errors
    /// When a socket cannot be made.
    pub fn bind(dir: &Path, owner: Option<(u32, u32)>) -> Result<Self, String> {
        let one = |port: u32| -> Result<UnixListener, String> {
            let path = dir.join(format!("v.sock_{port}"));
            let l = UnixListener::bind(&path)
                .map_err(|e| format!("cannot listen on {}: {e}", path.display()))?;
            fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .map_err(|e| format!("chmod {}: {e}", path.display()))?;
            if let Some((uid, gid)) = owner {
                std::os::unix::fs::chown(&path, Some(uid), Some(gid))
                    .map_err(|e| format!("chown {}: {e}", path.display()))?;
            }
            l.set_nonblocking(true)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(l)
        };
        Ok(Self {
            control: one(CONTROL_PORT)?,
            export: one(EXPORT_PORT)?,
        })
    }
}

/// What [`serve`] reads from.
#[derive(Debug)]
pub struct Channel {
    /// The vsock listeners.
    pub listeners: Listeners,
    /// The VMM's standard output (and error): the guest's serial console
    /// and Firecracker's own log.
    pub serial: Option<OwnedFd>,
    /// Readable (a byte, or end of file) when the launcher ends the run,
    /// after the VMM has exited.
    pub stop: OwnedFd,
    /// Written once (one byte) when the control connection ends before the
    /// guest's DONE, whoever ended it: a cap, a bad frame, a deadline or
    /// the guest. The guest can then no longer send its output, its exit
    /// status or DONE, nor get the answers to its exports, so whoever holds
    /// the other end ends the VMM rather than wait for a guest that may
    /// never exit (bn-3ngg: an output flood left the run running). It is
    /// closed when the receiver ends, so its end of file before the stop
    /// says the receiver ended early.
    pub lost: Option<OwnedFd>,
}

/// Every refusal, timeout and overflow, and the connection high-water mark.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Connections accepted from the listeners (refused ones included).
    pub accepted: u64,
    /// Closed at once: [`Limits::active`] were open.
    pub refused_over_active: u64,
    /// Closed at once: [`Limits::total`] had been accepted.
    pub refused_over_total: u64,
    /// Closed at once: a second control connection.
    pub refused_extra_control: u64,
    /// Closed at a header or idle deadline.
    pub timeouts: u64,
    /// Export headers malformed, over [`EXPORT_HEADER_MAX`], or cut short.
    pub bad_headers: u64,
    /// Control frames malformed, over [`FRAME_MAX`], out of order, or cut
    /// short.
    pub bad_frames: u64,
    /// A stream or the control channel over its cap.
    pub stream_overflow: u64,
    /// Exports refused: undeclared, repeated, or over a cap.
    pub refused_exports: u64,
    /// Bytes after an export's claimed size.
    pub export_overflow: u64,
    /// Exports that ended or went idle before their claimed size.
    pub export_incomplete: u64,
    /// Connections whose read failed (a reset, say) rather than ended.
    pub read_errors: u64,
    /// The most connections open at once.
    pub max_active: u64,
    /// Connections still open when the receiver stopped.
    pub open_at_end: u64,
}

impl Counts {
    /// The counts that fail a run, with their names, where not zero.
    #[must_use]
    pub fn abuse(&self) -> Vec<(&'static str, u64)> {
        [
            (
                "connections refused over the open cap",
                self.refused_over_active,
            ),
            (
                "connections refused over the run cap",
                self.refused_over_total,
            ),
            (
                "extra control connections refused",
                self.refused_extra_control,
            ),
            ("connections timed out", self.timeouts),
            ("bad export headers", self.bad_headers),
            ("bad control frames", self.bad_frames),
            ("streams over their cap", self.stream_overflow),
            ("exports refused", self.refused_exports),
            ("exports with bytes past their size", self.export_overflow),
            ("exports cut short", self.export_incomplete),
            ("connection reads failed", self.read_errors),
        ]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .collect()
    }
}

/// What the guest claimed on the control channel (escaped text).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    /// The READY frame's text.
    pub ready: Option<String>,
    /// How the command ended: `exit N` or `signal N`.
    pub exit: Option<String>,
    /// Declared exports the agent says it could not send.
    pub missing: Vec<String>,
    /// The agent's errors.
    pub errors: Vec<String>,
    /// Whether DONE arrived (and was acknowledged).
    pub done: bool,
}

/// One of the command's output streams, as the host received it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stream {
    /// Bytes received and kept.
    pub bytes: u64,
    /// Where they are.
    pub file: PathBuf,
}

/// An export's size and SHA-256.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    /// Bytes.
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
}

/// What the host measured of an export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Measured {
    /// Bytes received.
    pub size: u64,
    /// SHA-256 of those bytes, when they all arrived.
    pub sha256: Option<String>,
    /// The file holding them, when the export was kept.
    pub file: Option<PathBuf>,
}

/// One export connection after its header.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    /// Its declared index.
    pub index: usize,
    /// What the guest's header claimed.
    pub claim: Claim,
    /// What the host measured.
    pub host: Measured,
    /// Why it was refused or not kept, if it was.
    pub refused: Option<String>,
}

impl Export {
    /// Whether the host kept all of it and measured what was claimed.
    #[must_use]
    pub fn verified(&self) -> bool {
        self.refused.is_none()
            && self.host.file.is_some()
            && self.host.size == self.claim.size
            && self.host.sha256.as_deref() == Some(self.claim.sha256.as_str())
    }
}

/// What the serial reader saw.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerialReport {
    /// Bytes read, logged or not.
    pub received: u64,
    /// Bytes of lines over [`Limits::serial_line`], discarded.
    pub line_discarded: u64,
    /// Lines logged.
    pub lines: u64,
    /// Whether more than [`Limits::serial_total`] bytes arrived.
    pub over_total: bool,
    /// The cap.
    pub total_cap: u64,
    /// Whether the console reached end of file.
    pub closed: bool,
    /// The log.
    pub file: PathBuf,
}

/// Everything [`serve`] saw, guest claims apart from host measurements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Exports the request declared.
    pub declared: usize,
    /// Refusals, timeouts and overflows.
    pub counts: Counts,
    /// The guest's claims.
    pub guest: Guest,
    /// The command's standard output.
    pub stdout: Stream,
    /// The command's standard error.
    pub stderr: Stream,
    /// Every export connection that got past its header, in arrival order.
    pub exports: Vec<Export>,
    /// The serial console, when read.
    pub serial: Option<SerialReport>,
    /// The receiver's peak RSS (`VmHWM`, KiB) when it started serving.
    pub vmhwm_kib_start: Option<u64>,
    /// The same when it stopped.
    pub vmhwm_kib_end: Option<u64>,
    /// The host's own failures to keep what it received: writing, syncing
    /// or closing a stream, the serial log or an export (the first
    /// [`HOST_ERRORS_KEPT`]).
    pub host_errors: Vec<String>,
    /// How many there were in all.
    pub host_error_count: u64,
    /// When the host received READY: wall-clock seconds, as the serial
    /// log's lines are stamped. A host observation of when the claim came.
    #[serde(default)]
    pub ready_received_at: Option<String>,
}

impl Report {
    /// Why the run failed; empty when it did not.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .counts
            .abuse()
            .into_iter()
            .map(|(what, n)| format!("{n} {what}"))
            .collect();
        for e in &self.host_errors {
            out.push(format!("the host could not keep the guest's output: {e}"));
        }
        if self.host_error_count > self.host_errors.len() as u64 {
            out.push(format!(
                "{} host output errors in all",
                self.host_error_count
            ));
        }
        if let Some(s) = &self.serial
            && s.over_total
        {
            out.push(format!(
                "the serial console sent {} bytes, over its cap of {}",
                s.received, s.total_cap
            ));
        }
        if self.guest.ready.is_none() {
            out.push("the guest agent never said READY".into());
        }
        for e in &self.guest.errors {
            out.push(format!("the guest agent failed: {e}"));
        }
        if self.guest.exit.is_none() {
            out.push("the guest sent no exit status".into());
        }
        for x in &self.exports {
            if let Some(why) = &x.refused {
                out.push(format!("export {} not kept: {why}", x.index));
            } else if !x.verified() {
                out.push(format!(
                    "export {}: the host measured {} bytes with SHA-256 {}; the guest claimed {} bytes with SHA-256 {}",
                    x.index,
                    x.host.size,
                    x.host.sha256.as_deref().unwrap_or("-"),
                    x.claim.size,
                    x.claim.sha256
                ));
            }
        }
        for i in 0..self.declared {
            if !self.exports.iter().any(|x| x.index == i && x.verified()) {
                out.push(format!("declared export {i} did not arrive verified"));
            }
        }
        for m in &self.guest.missing {
            out.push(format!("the guest says an export is missing: {m}"));
        }
        if !self.guest.done {
            out.push("the guest agent did not finish (no DONE)".into());
        }
        out
    }

    /// The exit code the guest claimed, if it claimed a normal exit.
    #[must_use]
    pub fn exit_code_claimed(&self) -> Option<i32> {
        self.guest
            .exit
            .as_deref()?
            .strip_prefix("exit ")?
            .parse()
            .ok()
    }
}

/// Non-printable bytes and the backslash as `\xNN`.
fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if (32..127).contains(&b) && b != b'\\' {
            s.push(char::from(b));
        } else {
            let _ = write!(s, "\\x{b:02x}");
        }
    }
    s
}

fn wall_clock() -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:06}", t.as_secs(), t.subsec_micros())
}

/// This process's peak RSS in KiB.
fn vmhwm_kib() -> Option<u64> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse()
        .ok()
}

/// A new file in the receiver's output directory: create-only, never
/// through a link.
fn create(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))
}

/// Host errors: every one counted, the first [`HOST_ERRORS_KEPT`] kept,
/// and a message made only for those.
#[derive(Debug, Default)]
struct Errors {
    kept: Vec<String>,
    count: u64,
}

impl Errors {
    fn note(&mut self, why: impl FnOnce() -> String) {
        self.count += 1;
        if self.kept.len() < HOST_ERRORS_KEPT {
            self.kept.push(why());
        }
    }
}

/// Syncs and closes a file the receiver wrote, so that a late write error
/// (`ENOSPC` or `EIO` at writeback) is seen.
fn finish_file(file: File, path: &Path) -> Result<(), String> {
    file.sync_data()
        .map_err(|e| format!("{}: sync: {e}", path.display()))?;
    nix::unistd::close(file).map_err(|e| format!("{}: close: {e}", path.display()))
}

/// The serial console: fixed-size reads, a bounded line, nothing logged
/// past the total cap, but drained to the end.
struct Serial {
    log: File,
    line: Vec<u8>,
    report: SerialReport,
    line_cap: usize,
    /// The log's write errors.
    errors: Errors,
}

impl Serial {
    fn new(log: File, file: PathBuf, limits: &Limits) -> Self {
        Self {
            log,
            line: Vec::with_capacity(limits.serial_line.min(SERIAL_CHUNK)),
            report: SerialReport {
                total_cap: limits.serial_total,
                file,
                ..SerialReport::default()
            },
            line_cap: limits.serial_line,
            errors: Errors::default(),
        }
    }

    /// Writes one line of the log; a failure is recorded.
    fn log_line(&mut self, text: &str) -> bool {
        match writeln!(self.log, "{} {text}", wall_clock()) {
            Ok(()) => true,
            Err(e) => {
                let file = &self.report.file;
                self.errors.note(|| format!("{}: {e}", file.display()));
                false
            }
        }
    }

    fn emit(&mut self) {
        let text = escape(self.line.strip_suffix(b"\r").unwrap_or(&self.line));
        if self.log_line(&text) {
            self.report.lines += 1;
        }
        self.line.clear();
    }

    fn feed(&mut self, chunk: &[u8]) {
        self.report.received = self.report.received.saturating_add(chunk.len() as u64);
        if self.report.over_total {
            return;
        }
        if self.report.received > self.report.total_cap {
            if !self.line.is_empty() {
                self.emit();
            }
            let cap = self.report.total_cap;
            self.log_line(&format!(
                "HOST SERIAL over {cap} bytes; nothing more is logged"
            ));
            self.report.over_total = true;
            return;
        }
        let mut pieces = chunk.split(|&b| b == b'\n').peekable();
        while let Some(piece) = pieces.next() {
            let room = self.line_cap.saturating_sub(self.line.len());
            let keep = piece.len().min(room);
            self.line.extend_from_slice(&piece[..keep]);
            self.report.line_discarded += (piece.len() - keep) as u64;
            if pieces.peek().is_some() {
                self.emit();
            }
        }
    }

    /// One read of at most [`SERIAL_CHUNK`] bytes; false at end of file
    /// or on an error.
    fn read_from(&mut self, fd: &OwnedFd) -> bool {
        let mut chunk = [0u8; SERIAL_CHUNK];
        match nix::unistd::read(fd, &mut chunk) {
            Ok(0) => false,
            Ok(n) => {
                self.feed(&chunk[..n]);
                true
            }
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => true,
            Err(_) => false,
        }
    }

    /// The report and the errors writing, syncing or closing the log.
    fn finish(mut self) -> (SerialReport, Errors) {
        if !self.line.is_empty() && !self.report.over_total {
            self.emit();
        }
        if let Err(e) = finish_file(self.log, &self.report.file) {
            self.errors.note(|| e);
        }
        (self.report, self.errors)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Control,
    Export,
}

struct Body {
    /// Index into [`Report::exports`].
    record: usize,
    file: File,
    path: PathBuf,
    hash: Sha256,
    left: u64,
}

enum State {
    /// Bytes of the current frame.
    Control(Vec<u8>),
    /// Bytes of the header so far.
    Header(Vec<u8>),
    Body(Body),
}

struct Conn {
    sock: UnixStream,
    deadline: Instant,
    state: State,
}

/// What became of a connection after a read.
enum Next {
    Keep,
    Close,
}

struct Receiver<'a> {
    limits: &'a Limits,
    out: PathBuf,
    report: Report,
    stdout: File,
    stderr: File,
    control_seen: bool,
    control_bytes: u64,
    exports_bytes: u64,
    tried: BTreeSet<usize>,
    buf: Vec<u8>,
    /// The control connection, for the answers to exports.
    control: Option<UnixStream>,
    /// [`Channel::lost`], until it has been written.
    lost: Option<OwnedFd>,
}

/// Reads the channel until the stop, within `limits`, into the new
/// directory `out` (`stdout`, `stderr`, `serial.log`, `exports/INDEX.bin`),
/// for a request that declared `declared` exports.
///
/// # Errors
/// Only when the output files cannot be made or `poll` fails; everything
/// the guest does is counted in the [`Report`].
pub fn serve(
    channel: Channel,
    out: &Path,
    declared: usize,
    limits: &Limits,
) -> Result<Report, String> {
    let Channel {
        listeners,
        serial,
        stop,
        lost,
    } = channel;
    let mut rx = Receiver::new(out, declared, limits)?;
    rx.lost = lost;
    let mut console = match serial {
        Some(fd) => {
            let path = out.join("serial.log");
            Some((fd, Serial::new(create(&path)?, path, limits)))
        }
        None => None,
    };
    let mut conns: Vec<Conn> = Vec::new();
    let mut stop_at: Option<Instant> = None;
    loop {
        let ready = match ready(&stop, &listeners, console.as_ref(), &conns, stop_at) {
            Ok(r) => r,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(format!("poll: {e}")),
        };
        if ready[0] && stop_at.is_none() {
            stop_at = Some(Instant::now() + limits.drain);
        }
        let mut busy = false;
        if ready[1] {
            busy = true;
            rx.accept(&listeners.control, Kind::Control, &mut conns);
        }
        if ready[2] {
            busy = true;
            rx.accept(&listeners.export, Kind::Export, &mut conns);
        }
        let mut at = 3;
        if let Some((fd, log)) = console.as_mut() {
            if ready[at] {
                busy = true;
                if !log.read_from(fd) {
                    log.report.closed = true;
                }
            }
            at += 1;
        }
        busy |= rx.read_round(&mut conns, &ready[at..]);
        rx.expire(&mut conns);
        if let Some(when) = stop_at
            && (!busy || Instant::now() >= when)
        {
            break;
        }
    }
    rx.report.counts.open_at_end = conns.len() as u64;
    for c in conns {
        rx.abandon(c, "the receiver stopped");
    }
    if let Some((_, log)) = console {
        let (report, errors) = log.finish();
        rx.report.serial = Some(report);
        rx.merge_errors(errors);
    }
    Ok(rx.into_report())
}

/// One `poll` of the stop, the listeners, the console while it is open,
/// and the connections, in that order: which are readable (or hung up).
/// The wait is at most 200 ms, no later than the next deadline, and zero
/// once the stop has come.
fn ready(
    stop: &OwnedFd,
    listeners: &Listeners,
    console: Option<&(OwnedFd, Serial)>,
    conns: &[Conn],
    stop_at: Option<Instant>,
) -> Result<Vec<bool>, nix::errno::Errno> {
    let now = Instant::now();
    let mut wait = Duration::from_millis(200);
    for c in conns {
        wait = wait.min(c.deadline.saturating_duration_since(now));
    }
    if stop_at.is_some() {
        wait = Duration::ZERO;
    }
    let mut fds = vec![
        PollFd::new(stop.as_fd(), PollFlags::POLLIN),
        PollFd::new(listeners.control.as_fd(), PollFlags::POLLIN),
        PollFd::new(listeners.export.as_fd(), PollFlags::POLLIN),
    ];
    if let Some((fd, log)) = console {
        // A closed console stays in the list, never readable, so the
        // indexes do not move.
        let events = if log.report.closed {
            PollFlags::empty()
        } else {
            PollFlags::POLLIN
        };
        fds.push(PollFd::new(fd.as_fd(), events));
    }
    for c in conns {
        fds.push(PollFd::new(c.sock.as_fd(), PollFlags::POLLIN));
    }
    let closed_console = console.is_some_and(|(_, log)| log.report.closed);
    poll(
        &mut fds,
        PollTimeout::try_from(wait).unwrap_or(PollTimeout::ZERO),
    )?;
    Ok(fds
        .iter()
        .enumerate()
        .map(|(i, f)| {
            !(i == 3 && closed_console)
                && f.revents().is_some_and(|r| {
                    r.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
                })
        })
        .collect())
}

impl<'a> Receiver<'a> {
    /// Makes the new directory `out`, its `exports` directory, and the
    /// stream files.
    fn new(out: &Path, declared: usize, limits: &'a Limits) -> Result<Self, String> {
        for dir in [out.to_owned(), out.join("exports")] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(|e| format!("cannot make {}: {e}", dir.display()))?;
        }
        let stdout_path = out.join("stdout");
        let stderr_path = out.join("stderr");
        Ok(Receiver {
            limits,
            out: out.to_owned(),
            report: Report {
                declared,
                stdout: Stream {
                    bytes: 0,
                    file: stdout_path.clone(),
                },
                stderr: Stream {
                    bytes: 0,
                    file: stderr_path.clone(),
                },
                vmhwm_kib_start: vmhwm_kib(),
                ..Report::default()
            },
            stdout: create(&stdout_path)?,
            stderr: create(&stderr_path)?,
            control_seen: false,
            control_bytes: 0,
            exports_bytes: 0,
            tried: BTreeSet::new(),
            buf: vec![0; EXPORT_CHUNK],
            control: None,
            lost: None,
        })
    }

    /// Syncs and closes the stream files; the report.
    fn into_report(mut self) -> Report {
        let streams = [
            (self.stdout, self.report.stdout.file.clone()),
            (self.stderr, self.report.stderr.file.clone()),
        ];
        let mut errors = Errors::default();
        for (file, path) in streams {
            if let Err(e) = finish_file(file, &path) {
                errors.note(|| e);
            }
        }
        let report = &mut self.report;
        report.host_error_count += errors.count;
        let room = HOST_ERRORS_KEPT.saturating_sub(report.host_errors.len());
        report
            .host_errors
            .extend(errors.kept.into_iter().take(room));
        report.vmhwm_kib_end = vmhwm_kib();
        self.report
    }

    /// At most [`ACCEPTS_PER_ROUND`] connections from `listener`: a guest
    /// that keeps connecting cannot hold the loop away from reads,
    /// deadlines and the stop.
    fn accept(&mut self, listener: &UnixListener, kind: Kind, conns: &mut Vec<Conn>) {
        for _ in 0..ACCEPTS_PER_ROUND {
            let sock = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return,
            };
            let counts = &mut self.report.counts;
            counts.accepted += 1;
            if counts.accepted > self.limits.total {
                counts.refused_over_total += 1;
                continue;
            }
            if conns.len() as u64 >= self.limits.active {
                counts.refused_over_active += 1;
                continue;
            }
            if kind == Kind::Control && self.control_seen {
                counts.refused_extra_control += 1;
                continue;
            }
            if sock.set_nonblocking(true).is_err() {
                continue;
            }
            if kind == Kind::Control {
                self.control_seen = true;
                self.control = sock.try_clone().ok();
            }
            conns.push(Conn {
                sock,
                deadline: Instant::now() + self.limits.header,
                state: match kind {
                    Kind::Control => State::Control(Vec::with_capacity(5)),
                    Kind::Export => State::Header(Vec::with_capacity(EXPORT_HEADER_MAX + 1)),
                },
            });
            counts.max_active = counts.max_active.max(conns.len() as u64);
        }
    }

    /// One read from a readable connection.
    fn on_readable(&mut self, c: &mut Conn) -> Next {
        let want = match &c.state {
            State::Control(frame) => {
                if frame.len() < 5 {
                    5 - frame.len()
                } else {
                    5 + frame_len(frame) - frame.len()
                }
            }
            State::Header(h) => EXPORT_HEADER_MAX.saturating_sub(h.len()).max(1),
            State::Body(b) => usize::try_from(b.left)
                .unwrap_or(usize::MAX)
                .clamp(1, EXPORT_CHUNK),
        };
        let mut buf = std::mem::take(&mut self.buf);
        let n = match c.sock.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                self.buf = buf;
                return Next::Keep;
            }
            Err(e) => {
                self.buf = buf;
                return self.on_read_error(c, &e);
            }
        };
        let data = &buf[..n];
        let next = match c.state {
            State::Control(_) => self.on_control(c, data),
            State::Header(_) => self.on_header(c, data),
            State::Body(_) => self.on_body(c, data),
        };
        self.buf = buf;
        next
    }

    /// A read that failed (not would-block or interrupted): never taken
    /// for the guest's close. It is counted, and an export in progress is
    /// refused and its file removed.
    fn on_read_error(&mut self, c: &mut Conn, e: &std::io::Error) -> Next {
        self.report.counts.read_errors += 1;
        if matches!(c.state, State::Body(_)) {
            self.drop_body(c, &format!("reading the connection failed: {e}"));
        }
        Next::Close
    }

    fn on_control(&mut self, c: &mut Conn, data: &[u8]) -> Next {
        let State::Control(frame) = &mut c.state else {
            return Next::Close;
        };
        if data.is_empty() {
            if !frame.is_empty() {
                self.report.counts.bad_frames += 1;
            }
            return Next::Close;
        }
        frame.extend_from_slice(data);
        self.control_bytes += data.len() as u64;
        if self.control_bytes > self.limits.control_max() {
            self.report.counts.stream_overflow += 1;
            return Next::Close;
        }
        if frame.len() < 5 {
            return Next::Keep;
        }
        let len = frame_len(frame);
        if len > FRAME_MAX {
            self.report.counts.bad_frames += 1;
            return Next::Close;
        }
        if frame.len() < 5 + len {
            return Next::Keep;
        }
        let kind = frame[0];
        let payload = std::mem::take(frame);
        frame.reserve(5);
        c.deadline = Instant::now() + self.limits.control_idle;
        self.on_frame(c, kind, &payload[5..])
    }

    fn on_frame(&mut self, c: &mut Conn, kind: u8, payload: &[u8]) -> Next {
        let g = &mut self.report.guest;
        let text = payload.len() <= TEXT_MAX;
        let ok = match kind {
            _ if g.done => false,
            b'R' => g.ready.is_none() && text,
            _ if g.ready.is_none() => false,
            b'O' | b'E' => {
                return self.on_stream(kind, payload);
            }
            b'H' | b'D' => payload.is_empty(),
            b'X' => g.exit.is_none() && exit_status_ok(payload),
            b'M' => g.missing.len() < NOTES_MAX && text,
            b'A' => g.errors.len() < NOTES_MAX && text,
            _ => false,
        };
        if !ok {
            self.report.counts.bad_frames += 1;
            return Next::Close;
        }
        match kind {
            b'R' => {
                g.ready = Some(escape(payload));
                self.report.ready_received_at = Some(wall_clock());
            }
            b'X' => g.exit = Some(escape(payload)),
            b'M' => g.missing.push(escape(payload)),
            b'A' => g.errors.push(escape(payload)),
            b'D' => {
                g.done = true;
                let _ = c.sock.write(b"ok\n");
            }
            _ => {}
        }
        Next::Keep
    }

    fn on_stream(&mut self, kind: u8, payload: &[u8]) -> Next {
        let (stream, file, cap) = if kind == b'O' {
            (
                &mut self.report.stdout,
                &mut self.stdout,
                self.limits.stdout_max,
            )
        } else {
            (
                &mut self.report.stderr,
                &mut self.stderr,
                self.limits.stderr_max,
            )
        };
        let room = cap.saturating_sub(stream.bytes);
        let keep = usize::try_from(room)
            .unwrap_or(usize::MAX)
            .min(payload.len());
        if keep > 0 {
            match file.write_all(&payload[..keep]) {
                Ok(()) => stream.bytes += keep as u64,
                Err(e) => {
                    let why = format!("{}: {e}", stream.file.display());
                    self.host_error(why);
                }
            }
        }
        if keep < payload.len() {
            self.report.counts.stream_overflow += 1;
            return Next::Close;
        }
        Next::Keep
    }

    fn on_header(&mut self, c: &mut Conn, data: &[u8]) -> Next {
        let State::Header(head) = &mut c.state else {
            return Next::Close;
        };
        if data.is_empty() {
            self.report.counts.bad_headers += 1;
            return Next::Close;
        }
        head.extend_from_slice(data);
        let Some(nl) = head.iter().position(|&b| b == b'\n') else {
            if head.len() >= EXPORT_HEADER_MAX {
                self.report.counts.bad_headers += 1;
                return Next::Close;
            }
            return Next::Keep;
        };
        let rest = head.split_off(nl + 1);
        let Some((index, claim)) = parse_export_header(&head[..nl]) else {
            self.report.counts.bad_headers += 1;
            return Next::Close;
        };
        let refused = if index >= self.report.declared {
            Some(format!(
                "index {index} was not declared ({} were)",
                self.report.declared
            ))
        } else if !self.tried.insert(index) {
            Some(format!("export {index} was sent before"))
        } else if self.tried.len() > self.limits.exports_max {
            Some(format!("more than {} exports", self.limits.exports_max))
        } else if claim.size > self.limits.export_max {
            Some(format!(
                "a claimed size of {} bytes is over the cap of {}",
                claim.size, self.limits.export_max
            ))
        } else if self.exports_bytes.saturating_add(claim.size) > self.limits.exports_total_max {
            Some(format!(
                "the exports would pass their total cap of {} bytes",
                self.limits.exports_total_max
            ))
        } else {
            None
        };
        let record = self.report.exports.len();
        self.report.exports.push(Export {
            index,
            claim: claim.clone(),
            host: Measured::default(),
            refused: refused.clone(),
        });
        if refused.is_some() {
            self.report.counts.refused_exports += 1;
            self.reply(index, false);
            return Next::Close;
        }
        let path = self.out.join("exports").join(format!("{index}.bin"));
        let file = match create(&path) {
            Ok(f) => f,
            Err(e) => {
                self.host_error(e);
                self.report.exports[record].refused =
                    Some("the host could not create its file".into());
                self.reply(index, false);
                return Next::Close;
            }
        };
        self.exports_bytes += claim.size;
        c.state = State::Body(Body {
            record,
            file,
            path,
            hash: Sha256::new(),
            left: claim.size,
        });
        c.deadline = Instant::now() + self.limits.idle;
        if rest.is_empty() {
            return Next::Keep;
        }
        self.on_body(c, &rest)
    }

    /// Bytes of an export, or its end. Exactly the claimed size must come,
    /// and then the end of the connection (the agent closes it): a byte
    /// after the size, however late, is an overflow, and a connection that
    /// stays open past [`Limits::idle`] times out. Only at the end is the
    /// export measured, kept and answered on the control connection.
    fn on_body(&mut self, c: &mut Conn, data: &[u8]) -> Next {
        let State::Body(body) = &mut c.state else {
            return Next::Close;
        };
        let size = self.report.exports[body.record].claim.size;
        if body.left == 0 {
            if data.is_empty() {
                return self.complete(c);
            }
            self.report.counts.export_overflow += 1;
            self.drop_body(c, "more bytes than the size claimed");
            return Next::Close;
        }
        if data.is_empty() {
            self.report.counts.export_incomplete += 1;
            let why = format!(
                "the connection ended after {} of {size} bytes",
                size - body.left
            );
            self.drop_body(c, &why);
            return Next::Close;
        }
        let take = usize::try_from(body.left)
            .unwrap_or(usize::MAX)
            .min(data.len());
        if let Err(e) = body.file.write_all(&data[..take]) {
            let why = format!("{}: {e}", body.path.display());
            self.host_error(why);
            self.drop_body(c, &format!("the host could not write its file: {e}"));
            return Next::Close;
        }
        body.hash.update(&data[..take]);
        body.left -= take as u64;
        self.report.exports[body.record].host.size += take as u64;
        c.deadline = Instant::now() + self.limits.idle;
        if take < data.len() {
            self.report.counts.export_overflow += 1;
            self.drop_body(c, "more bytes than the size claimed");
            return Next::Close;
        }
        Next::Keep
    }

    /// The end of an export connection after exactly its claimed size:
    /// syncs and closes the file, records the host's SHA-256, and answers.
    fn complete(&mut self, c: &mut Conn) -> Next {
        let State::Body(body) = std::mem::replace(&mut c.state, State::Header(Vec::new())) else {
            return Next::Close;
        };
        let sha = hex(&body.hash.finalize());
        let index = self.report.exports[body.record].index;
        if let Err(e) = finish_file(body.file, &body.path) {
            let _ = fs::remove_file(&body.path);
            self.report.exports[body.record].refused =
                Some(format!("the host could not keep its file: {e}"));
            self.host_error(e);
            self.reply(index, false);
            return Next::Close;
        }
        let record = &mut self.report.exports[body.record];
        record.host.sha256 = Some(sha);
        record.host.file = Some(body.path);
        self.reply(index, true);
        Next::Close
    }

    /// Removes an export's partial file, records why, and answers no.
    fn drop_body(&mut self, c: &mut Conn, why: &str) {
        if let State::Body(body) = std::mem::replace(&mut c.state, State::Header(Vec::new())) {
            let _ = fs::remove_file(&body.path);
            self.report.exports[body.record].refused = Some(why.to_owned());
            let index = self.report.exports[body.record].index;
            self.reply(index, false);
        }
    }

    /// `x INDEX ok` (kept) or `x INDEX no` on the control connection, once
    /// an export connection is over. The agent waits for it before it goes
    /// on. Nothing is sent before the control connection; a write that
    /// would block is dropped (the agent then times out).
    fn reply(&mut self, index: usize, ok: bool) {
        if let Some(ctl) = self.control.as_mut() {
            let word = if ok { "ok" } else { "no" };
            let _ = ctl.write(format!("x {index} {word}\n").as_bytes());
        }
    }

    /// Records a failure of the host to keep what it received.
    fn host_error(&mut self, why: String) {
        self.report.host_error_count += 1;
        if self.report.host_errors.len() < HOST_ERRORS_KEPT {
            self.report.host_errors.push(why);
        }
    }

    /// Adds errors counted elsewhere, keeping the sample bounded.
    fn merge_errors(&mut self, errors: Errors) {
        self.report.host_error_count += errors.count;
        let room = HOST_ERRORS_KEPT.saturating_sub(self.report.host_errors.len());
        self.report
            .host_errors
            .extend(errors.kept.into_iter().take(room));
    }

    /// One read from each connection `ready` marks (in the order they were
    /// polled; those accepted since are past its end); whether any was.
    fn read_round(&mut self, conns: &mut Vec<Conn>, ready: &[bool]) -> bool {
        let mut busy = false;
        let mut i = 0;
        for &readable in ready {
            if i >= conns.len() {
                break;
            }
            if !readable {
                i += 1;
                continue;
            }
            busy = true;
            match self.on_readable(&mut conns[i]) {
                Next::Keep => i += 1,
                Next::Close => {
                    let c = conns.remove(i);
                    self.ended(&c);
                }
            }
        }
        busy
    }

    /// Closes and counts every connection past its deadline.
    fn expire(&mut self, conns: &mut Vec<Conn>) {
        let now = Instant::now();
        let mut i = 0;
        while i < conns.len() {
            if now >= conns[i].deadline {
                self.report.counts.timeouts += 1;
                let c = conns.remove(i);
                self.ended(&c);
                self.abandon(c, "the deadline passed");
            } else {
                i += 1;
            }
        }
    }

    /// A connection is over while the channel is served: if it was the
    /// control connection and the guest had not said DONE, [`Channel::lost`]
    /// is told, once.
    fn ended(&mut self, c: &Conn) {
        if matches!(c.state, State::Control(_))
            && !self.report.guest.done
            && let Some(fd) = self.lost.take()
        {
            let _ = nix::unistd::write(&fd, b"l");
        }
    }

    /// A connection the host closes before it was done: a partial export
    /// is removed and counted.
    fn abandon(&mut self, mut c: Conn, why: &str) {
        match &c.state {
            State::Body(b) if b.left > 0 => {
                self.report.counts.export_incomplete += 1;
                self.drop_body(&mut c, why);
            }
            State::Body(_) => {
                let why = format!("{why} before the guest closed the connection");
                self.drop_body(&mut c, &why);
            }
            _ => {}
        }
    }
}

/// The `X` grammar: `exit N` with N in 0..=255 or `signal N` with N in
/// 1..=64, in decimal without a sign or a leading zero.
fn exit_status_ok(payload: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(payload) else {
        return false;
    };
    let Some((word, n)) = text.split_once(' ') else {
        return false;
    };
    let range = match word {
        "exit" => 0..=255,
        "signal" => 1..=64,
        _ => return false,
    };
    (1..=3).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_digit())
        && (n == "0" || !n.starts_with('0'))
        && n.parse::<u16>().is_ok_and(|v| range.contains(&v))
}

fn frame_len(frame: &[u8]) -> usize {
    usize::try_from(u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]))
        .unwrap_or(usize::MAX)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `playpen-export INDEX SIZE SHA256`: decimal digits only, a lowercase
/// hex SHA-256.
fn parse_export_header(line: &[u8]) -> Option<(usize, Claim)> {
    let text = std::str::from_utf8(line).ok()?;
    let mut words = text.split(' ');
    let (magic, index, size, sha) = (words.next()?, words.next()?, words.next()?, words.next()?);
    let digits = |w: &str| !w.is_empty() && w.len() <= 20 && w.bytes().all(|b| b.is_ascii_digit());
    if words.next().is_some()
        || magic != "playpen-export"
        || !digits(index)
        || !digits(size)
        || sha.len() != 64
        || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    Some((
        index.parse().ok()?,
        Claim {
            size: size.parse().ok()?,
            sha256: sha.to_owned(),
        },
    ))
}

/// The lines of process `pid`'s mount table that name `out` or anything in it.
///
/// [`mounts_naming_in`] finds them in `/proc/PID/mountinfo`, through
/// `/proc/PID/root`. The receiver writes exports there and nothing
/// should ever mount them.
///
/// # Errors
/// As [`mounts_naming_in`].
pub fn mounts_naming(pid: u32, out: &Path) -> Result<Vec<String>, String> {
    mounts_naming_in(
        Path::new(&format!("/proc/{pid}/mountinfo")),
        Path::new(&format!("/proc/{pid}/root")),
        &[out],
    )
}

/// The lines of the mount table `table`, seen from `root` (a process's
/// `/proc/PID/root`), that name any of `dirs` or anything in them.
///
/// That is a mount point at or below one of `dirs` (its canonical path,
/// against the point with mountinfo's `\NNN` escapes undone), or a
/// mount whose root is one of `dirs` or a file or directory below it (a
/// bind mount of it, mounted anywhere), compared by device and inode with
/// what is mounted at the point through `root`.
///
/// # Errors
/// When the table, or one of `dirs` or anything in it, cannot be read:
/// the check did not run.
pub fn mounts_naming_in(table: &Path, root: &Path, dirs: &[&Path]) -> Result<Vec<String>, String> {
    let text =
        fs::read_to_string(table).map_err(|e| format!("cannot read {}: {e}", table.display()))?;
    let mut ids = BTreeSet::new();
    let mut todo: Vec<PathBuf> = dirs.iter().map(|d| d.to_path_buf()).collect();
    while let Some(p) = todo.pop() {
        let m = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        ids.insert((m.dev(), m.ino()));
        if m.is_dir() {
            for e in fs::read_dir(&p).map_err(|e| format!("{}: {e}", p.display()))? {
                todo.push(e.map_err(|e| e.to_string())?.path());
            }
        }
    }
    let canonical: Vec<PathBuf> = dirs
        .iter()
        .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
        .collect();
    let mut found = Vec::new();
    for line in text.lines() {
        let Some(point) = line.split(' ').nth(4).map(unescape_mount) else {
            continue;
        };
        let point = PathBuf::from(std::ffi::OsStr::from_bytes(&point));
        if canonical
            .iter()
            .zip(dirs)
            .any(|(c, d)| point.starts_with(c) || point.starts_with(d))
        {
            found.push(line.to_owned());
            continue;
        }
        let inside = root.join(point.strip_prefix("/").unwrap_or(&point));
        let st = nix::sys::stat::fstatat(
            nix::fcntl::AT_FDCWD,
            &inside,
            nix::fcntl::AtFlags::AT_NO_AUTOMOUNT,
        );
        if let Ok(st) = st
            && ids.contains(&(st.st_dev, st.st_ino))
        {
            found.push(line.to_owned());
        }
    }
    Ok(found)
}

/// A mountinfo field with its `\NNN` octal escapes undone.
fn unescape_mount(field: &str) -> Vec<u8> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// A new scratch directory for one test.
    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "playpen-guest-channel-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch");
        d
    }

    /// A pipe, close-on-exec as the run's own are (`hostile.rs`): the
    /// suite's other tests start processes while a receiver serves, and
    /// each would hold a write end it inherited, so the receiver would not
    /// see the stop (or the reader the loss) until that process ended
    /// (bn-6ynb).
    fn cloexec_pipe() -> (OwnedFd, OwnedFd) {
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe")
    }

    /// A receiver serving `dir` in a thread; the closure stops it.
    struct Served {
        dir: PathBuf,
        stop: Option<OwnedFd>,
        thread: thread::JoinHandle<Result<Report, String>>,
    }

    fn start(name: &str, declared: usize, limits: Limits) -> Served {
        let dir = scratch(name);
        let listeners = Listeners::bind(&dir, None).expect("bind");
        let (stop_r, stop_w) = cloexec_pipe();
        let out = dir.join("out");
        let thread = thread::spawn(move || {
            serve(
                Channel {
                    listeners,
                    serial: None,
                    stop: stop_r,
                    lost: None,
                },
                &out,
                declared,
                &limits,
            )
        });
        Served {
            dir,
            stop: Some(stop_w),
            thread,
        }
    }

    impl Served {
        fn connect(&self, port: u32) -> UnixStream {
            UnixStream::connect(self.dir.join(format!("v.sock_{port}"))).expect("connect")
        }

        fn finish(self) -> Report {
            self.finish_listing().0
        }

        /// The report, and the names of the files left in its exports
        /// directory.
        fn finish_listing(mut self) -> (Report, Vec<String>) {
            drop(self.stop.take());
            let report = self.thread.join().expect("join").expect("serve");
            let files = fs::read_dir(self.dir.join("out/exports"))
                .expect("exports directory")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .collect();
            let _ = fs::remove_dir_all(&self.dir);
            (report, files)
        }
    }

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![kind];
        f.extend_from_slice(&u32::try_from(payload.len()).expect("len").to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn ok(s: &mut UnixStream) -> bool {
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut b = [0u8; 3];
        s.read_exact(&mut b).is_ok() && &b == b"ok\n"
    }

    fn sha(data: &[u8]) -> String {
        hex(&Sha256::digest(data))
    }

    /// One line from the control connection, within `wait`.
    fn answer(ctl: &mut UnixStream, wait: Duration) -> Option<String> {
        ctl.set_read_timeout(Some(wait)).expect("timeout");
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match ctl.read(&mut b) {
                Ok(1) if b[0] == b'\n' => return String::from_utf8(line).ok(),
                Ok(1) => line.push(b[0]),
                _ => return None,
            }
        }
    }

    /// Sends an export as the agent does (header, bytes, close) and
    /// whether the host answered `ok` on `ctl`.
    fn export(
        served: &Served,
        ctl: &mut UnixStream,
        index: usize,
        data: &[u8],
        claimed: &[u8],
    ) -> bool {
        let mut s = served.connect(EXPORT_PORT);
        let head = format!(
            "playpen-export {index} {} {}\n",
            claimed.len(),
            sha(claimed)
        );
        // A refused export is closed after its header, perhaps before
        // the body is written.
        let _ = s
            .write_all(head.as_bytes())
            .and_then(|()| s.write_all(data));
        drop(s);
        answer(ctl, Duration::from_secs(5)) == Some(format!("x {index} ok"))
    }

    /// `/dev/full`: every write fails with `ENOSPC`.
    fn full() -> File {
        OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("/dev/full")
    }

    #[test]
    fn the_request_drive_holds_each_record_and_is_padded() {
        let r = Request {
            argv: vec![b"python3".to_vec(), b"-c".to_vec(), b"print(1)\n".to_vec()],
            env: vec![b"A=b".to_vec()],
            cwd: Some(b"/tmp".to_vec()),
            input: Some(b"/dev/vdc".to_vec()),
            exports: vec![b"/tmp/out.bin".to_vec()],
        };
        let bytes = r.encode(&Limits::PREVIEW).expect("encode");
        let text = b"playpen-request 1\narg 7\npython3\narg 2\n-c\narg 9\nprint(1)\n\nenv 3\nA=b\ncwd 4\n/tmp\ninput 8\n/dev/vdc\nexport 12\n/tmp/out.bin\nend\n";
        assert_eq!(&bytes[..text.len()], text);
        assert_eq!(bytes.len(), 4096);
        assert!(bytes[text.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_request_refuses_what_the_agent_would() {
        let base = Request {
            argv: vec![b"true".to_vec()],
            ..Request::default()
        };
        let cases = [
            Request {
                argv: vec![],
                ..base.clone()
            },
            Request {
                argv: vec![b"a\0b".to_vec()],
                ..base.clone()
            },
            Request {
                env: vec![b"NOEQUALS".to_vec()],
                ..base.clone()
            },
            Request {
                exports: vec![b"relative".to_vec()],
                ..base.clone()
            },
            Request {
                exports: vec![b"/a".to_vec(); 5],
                ..base.clone()
            },
            Request {
                argv: vec![vec![b'x'; REQUEST_MAX]],
                ..base.clone()
            },
        ];
        for (i, c) in cases.iter().enumerate() {
            assert!(c.encode(&Limits::PREVIEW).is_err(), "case {i} was accepted");
        }
        assert!(base.encode(&Limits::PREVIEW).is_ok());
    }

    #[test]
    fn export_headers_are_strict() {
        let s = "a".repeat(64);
        assert_eq!(
            parse_export_header(format!("playpen-export 2 10 {s}").as_bytes()),
            Some((
                2,
                Claim {
                    size: 10,
                    sha256: s.clone()
                }
            ))
        );
        for bad in [
            format!("playpen-export 2 10 {s} x"),
            format!("playpen-export -2 10 {s}"),
            format!("playpen-export 2 +10 {s}"),
            format!("playpen-export 2 10 {}", "A".repeat(64)),
            format!("playpen-export 2 10 {}", "a".repeat(63)),
            format!("playpen-expert 2 10 {s}"),
            format!("playpen-export  2 10 {s}"),
            format!("playpen-export 2 99999999999999999999999 {s}"),
        ] {
            assert_eq!(parse_export_header(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn the_serial_log_keeps_bounded_lines_and_stops_past_the_cap() {
        let dir = scratch("serial");
        let path = dir.join("log");
        let limits = Limits {
            serial_line: 8,
            serial_total: 64,
            ..Limits::PREVIEW
        };
        let mut s = Serial::new(create(&path).expect("log"), path.clone(), &limits);
        // A line split over reads, a long line, a CR and an escape.
        let second: &[u8] = b"de\nlonger than eight\r\nx\\y\x01\n";
        s.feed(b"abc");
        s.feed(second);
        s.feed(b"partial");
        assert!(s.line.capacity() <= SERIAL_CHUNK);
        assert!(s.line.len() <= 8);
        s.feed(&[b'z'; 40]);
        assert!(s.report.over_total);
        s.feed(b"more\n");
        let (r, errors) = s.finish();
        assert_eq!(errors.count, 0, "{errors:?}");
        assert_eq!(r.received, 3 + second.len() as u64 + 7 + 40 + 5);
        assert_eq!(r.line_discarded, "longer than eight\r".len() as u64 - 8);
        assert_eq!(r.lines, 4);
        let log = fs::read_to_string(&path).expect("read");
        let texts: Vec<&str> = log
            .lines()
            .map(|l| l.split_once(' ').map_or("", |(_, t)| t))
            .collect();
        assert_eq!(
            texts,
            [
                "abcde",
                "longer t",
                "x\\x5cy\\x01",
                "partial",
                "HOST SERIAL over 64 bytes; nothing more is logged"
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// [`start`], with [`Channel::lost`]; its read end.
    fn start_lost(name: &str, limits: Limits) -> (Served, OwnedFd) {
        let dir = scratch(name);
        let listeners = Listeners::bind(&dir, None).expect("bind");
        let (stop_r, stop_w) = cloexec_pipe();
        let (lost_r, lost_w) = cloexec_pipe();
        let out = dir.join("out");
        let thread = thread::spawn(move || {
            serve(
                Channel {
                    listeners,
                    serial: None,
                    stop: stop_r,
                    lost: Some(lost_w),
                },
                &out,
                0,
                &limits,
            )
        });
        (
            Served {
                dir,
                stop: Some(stop_w),
                thread,
            },
            lost_r,
        )
    }

    /// The first byte on `fd` within `wait`, if one came.
    fn byte_within(fd: &OwnedFd, wait: Duration) -> Option<u8> {
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        let n = poll(&mut fds, PollTimeout::try_from(wait).expect("wait")).expect("poll");
        let mut b = [0u8; 1];
        (n == 1 && nix::unistd::read(fd, &mut b) == Ok(1)).then_some(b[0])
    }

    /// Everything left on `fd` until its end (its writer is gone).
    fn rest(fd: &OwnedFd) -> Vec<u8> {
        let mut all = Vec::new();
        let mut b = [0u8; 64];
        while let Ok(n @ 1..) = nix::unistd::read(fd, &mut b) {
            all.extend_from_slice(&b[..n]);
        }
        all
    }

    /// bn-3ngg: a control connection that ends before DONE is told on
    /// `lost`, once, whether the host closed it (a stream over its cap) or
    /// the guest did; one that ends after DONE is not. Without it a guest
    /// whose control connection the host had closed kept its run going.
    #[test]
    fn a_control_connection_that_ends_before_done_is_told_once_and_after_done_not() {
        let limits = Limits {
            stdout_max: 10,
            ..Limits::PREVIEW
        };
        let (served, lost) = start_lost("lost-cap", limits);
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'R', b"r")).expect("r");
        ctl.write_all(&frame(b'O', b"0123456789ab")).expect("o");
        assert_eq!(byte_within(&lost, Duration::from_secs(5)), Some(b'l'));
        let _ = ctl.write_all(&frame(b'O', b"more"));
        drop(ctl);
        let r = served.finish();
        assert_eq!(r.counts.stream_overflow, 1, "{:?}", r.counts);
        assert_eq!(rest(&lost), b"");
        // The guest ends it before DONE.
        let (served, lost) = start_lost("lost-eof", Limits::PREVIEW);
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'R', b"r")).expect("r");
        drop(ctl);
        assert_eq!(byte_within(&lost, Duration::from_secs(5)), Some(b'l'));
        let _ = served.finish();
        assert_eq!(rest(&lost), b"");
        // After DONE: nothing.
        let (served, lost) = start_lost("lost-done", Limits::PREVIEW);
        let mut ctl = served.connect(CONTROL_PORT);
        for f in [frame(b'R', b"r"), frame(b'X', b"exit 0"), frame(b'D', b"")] {
            ctl.write_all(&f).expect("frame");
        }
        assert!(ok(&mut ctl));
        drop(ctl);
        assert_eq!(byte_within(&lost, Duration::from_millis(500)), None);
        let r = served.finish();
        assert!(r.guest.done, "{:?}", r.guest);
        assert_eq!(rest(&lost), b"");
    }

    #[test]
    fn a_whole_run_arrives_with_the_guests_claims_apart() {
        let served = start("whole", 1, Limits::PREVIEW);
        let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let mut ctl = served.connect(CONTROL_PORT);
        for f in [
            frame(b'R', b"playpen-agent 1"),
            frame(b'O', b"hello\n"),
            frame(b'E', b"warn\n"),
            frame(b'H', b""),
            frame(b'X', b"exit 3"),
        ] {
            ctl.write_all(&f).expect("frame");
        }
        assert!(export(&served, &mut ctl, 0, &data, &data));
        ctl.write_all(&frame(b'D', b"")).expect("done");
        assert!(ok(&mut ctl));
        let report = served.finish();
        assert_eq!(report.failures(), Vec::<String>::new());
        assert_eq!(report.counts.abuse(), vec![]);
        assert_eq!(report.exit_code_claimed(), Some(3));
        assert_eq!(report.guest.ready.as_deref(), Some("playpen-agent 1"));
        assert_eq!(report.stdout.bytes, 6);
        assert_eq!(report.stderr.bytes, 5);
        let x = &report.exports[0];
        assert!(x.verified());
        assert_eq!(x.host.size, data.len() as u64);
        assert_eq!(x.host.sha256.as_deref(), Some(sha(&data).as_str()));
    }

    #[test]
    fn a_changed_byte_fails_the_claim() {
        let served = start("changed", 1, Limits::PREVIEW);
        let data = vec![7u8; 4096];
        let mut changed = data.clone();
        changed[100] ^= 1;
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'R', b"playpen-agent 1"))
            .expect("ready");
        ctl.write_all(&frame(b'X', b"exit 0")).expect("exit");
        assert!(export(&served, &mut ctl, 0, &changed, &data));
        ctl.write_all(&frame(b'D', b"")).expect("done");
        assert!(ok(&mut ctl));
        let report = served.finish();
        let x = &report.exports[0];
        assert!(!x.verified());
        assert_eq!(x.host.sha256.as_deref(), Some(sha(&changed).as_str()));
        assert_eq!(x.claim.sha256, sha(&data));
        let failures = report.failures();
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("export 0: the host measured")),
            "{failures:?}"
        );
    }

    #[test]
    fn held_connections_are_refused_counted_and_bounded() {
        let limits = Limits {
            total: 8,
            header: Duration::from_millis(300),
            ..Limits::PREVIEW
        };
        let served = start("held", 0, limits);
        // All connect before any sends, so no slot frees before the last
        // is accepted (the first four are kept, in order).
        let mut held: Vec<UnixStream> = (0..12).map(|_| served.connect(EXPORT_PORT)).collect();
        let _ = held[0].write_all(b"playpen-export 0 1");
        let _ = held[1].write_all(&[b'h'; 5000]);
        thread::sleep(Duration::from_millis(800));
        let report = served.finish();
        drop(held);
        let c = &report.counts;
        assert!(c.max_active <= 4, "{c:?}");
        assert_eq!(c.accepted, 12, "{c:?}");
        assert_eq!(c.refused_over_total, 4, "{c:?}");
        assert_eq!(c.refused_over_active, 4, "{c:?}");
        assert_eq!(c.bad_headers, 1, "{c:?}");
        assert_eq!(c.timeouts, 3, "{c:?}");
        assert!(
            report
                .failures()
                .contains(&"3 connections timed out".to_owned())
        );
    }

    #[test]
    fn bad_frames_streams_over_cap_and_extra_control_are_counted() {
        let limits = Limits {
            stdout_max: 10,
            ..Limits::PREVIEW
        };
        // A frame over FRAME_MAX.
        let served = start("bigframe", 0, limits.clone());
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'R', b"r")).expect("ready");
        let mut big = vec![b'O'];
        big.extend_from_slice(&(u32::try_from(FRAME_MAX).expect("max") + 1).to_be_bytes());
        ctl.write_all(&big).expect("big");
        let mut extra = served.connect(CONTROL_PORT);
        let _ = extra.write_all(&frame(b'R', b"r"));
        thread::sleep(Duration::from_millis(300));
        let r = served.finish();
        assert_eq!(r.counts.bad_frames, 1, "{:?}", r.counts);
        assert_eq!(r.counts.refused_extra_control, 1, "{:?}", r.counts);
        // A frame before READY.
        let served = start("order", 0, limits.clone());
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'X', b"exit 0")).expect("x");
        thread::sleep(Duration::from_millis(300));
        let r = served.finish();
        assert_eq!(r.counts.bad_frames, 1, "{:?}", r.counts);
        assert_eq!(r.guest.exit, None);
        // Standard output over its cap: what fits is kept.
        let served = start("stdout", 0, limits);
        let mut ctl = served.connect(CONTROL_PORT);
        ctl.write_all(&frame(b'R', b"r")).expect("r");
        ctl.write_all(&frame(b'O', b"0123456789ab")).expect("o");
        thread::sleep(Duration::from_millis(300));
        let r = served.finish();
        assert_eq!(r.counts.stream_overflow, 1, "{:?}", r.counts);
        assert_eq!(r.stdout.bytes, 10);
    }

    #[test]
    fn exports_over_their_caps_or_undeclared_are_refused() {
        let limits = Limits {
            export_max: 100,
            exports_max: 2,
            ..Limits::PREVIEW
        };
        let served = start("caps", 3, limits);
        let mut ctl = served.connect(CONTROL_PORT);
        assert!(!export(&served, &mut ctl, 0, &[1; 101], &[1; 101]));
        assert!(!export(&served, &mut ctl, 5, &[1; 10], &[1; 10]));
        assert!(export(&served, &mut ctl, 1, &[1; 10], &[1; 10]));
        assert!(!export(&served, &mut ctl, 1, &[1; 10], &[1; 10]));
        assert!(!export(&served, &mut ctl, 2, &[1; 10], &[1; 10]));
        let r = served.finish();
        assert_eq!(r.counts.refused_exports, 4, "{:?}", r.exports);
        let kept: Vec<usize> = r
            .exports
            .iter()
            .filter(|x| x.verified())
            .map(|x| x.index)
            .collect();
        assert_eq!(kept, [1]);
        assert!(
            r.exports
                .iter()
                .all(|x| x.verified() || x.host.file.is_none())
        );
        // Bytes past the claimed size: read with the header, and after
        // the last claimed byte; and an export cut short.
        let served = start("overflow", 3, Limits::PREVIEW);
        let mut s = served.connect(EXPORT_PORT);
        let head = format!("playpen-export 0 4 {}\n", sha(b"abcd"));
        s.write_all(head.as_bytes()).expect("header");
        s.write_all(b"abcdEXTRA").expect("body");
        let mut u = served.connect(EXPORT_PORT);
        let head = format!("playpen-export 2 4 {}\n", sha(b"abcd"));
        u.write_all(head.as_bytes()).expect("header");
        thread::sleep(Duration::from_millis(100));
        u.write_all(b"abcdEXTRA").expect("body");
        let mut t = served.connect(EXPORT_PORT);
        let head = format!("playpen-export 1 4 {}\n", sha(b"abcd"));
        t.write_all(head.as_bytes()).expect("header");
        t.write_all(b"ab").expect("body");
        drop(t);
        thread::sleep(Duration::from_millis(300));
        let (r, files) = served.finish_listing();
        assert_eq!(r.counts.export_overflow, 2, "{:?}", r.counts);
        assert_eq!(r.counts.export_incomplete, 1, "{:?}", r.counts);
        assert!(r.exports.iter().all(|x| x.host.file.is_none()));
        assert_eq!(files, Vec::<String>::new());
    }

    #[test]
    fn an_export_is_kept_only_at_the_guests_end() {
        let limits = Limits {
            idle: Duration::from_millis(600),
            ..Limits::PREVIEW
        };
        let served = start("eof", 2, limits);
        let mut ctl = served.connect(CONTROL_PORT);
        let head = |i: usize| format!("playpen-export {i} 4 {}\n", sha(b"abcd"));
        // One byte past the size, sent after a pause longer than a poll
        // round, then the close: the host still reads until the close.
        let mut late = served.connect(EXPORT_PORT);
        late.write_all(head(0).as_bytes()).expect("header");
        late.write_all(b"abcd").expect("body");
        thread::sleep(Duration::from_millis(250));
        // (A host that stopped reading at the size has closed by now.)
        let _ = late.write_all(b"X");
        drop(late);
        let wait = Duration::from_secs(5);
        assert_eq!(answer(&mut ctl, wait).as_deref(), Some("x 0 no"));
        // Exactly the size, never closed: no answer until the deadline.
        let mut open = served.connect(EXPORT_PORT);
        open.write_all(head(1).as_bytes()).expect("header");
        open.write_all(b"abcd").expect("body");
        let early = answer(&mut ctl, Duration::from_millis(300));
        assert_eq!(early, None, "answered before the close");
        assert_eq!(answer(&mut ctl, wait).as_deref(), Some("x 1 no"));
        let (r, files) = served.finish_listing();
        drop(open);
        assert_eq!(r.counts.export_overflow, 1, "{:?}", r.counts);
        assert_eq!(r.counts.timeouts, 1, "{:?}", r.counts);
        assert!(r.exports.iter().all(|x| !x.verified()), "{:?}", r.exports);
        assert_eq!(files, Vec::<String>::new());
        let failures = r.failures();
        for i in 0..2 {
            assert!(
                failures.contains(&format!("declared export {i} did not arrive verified")),
                "{failures:?}"
            );
        }
    }

    #[test]
    fn host_write_errors_fail_the_run() {
        let dir = scratch("hosterr");
        let limits = Limits::PREVIEW;
        let mut rx = Receiver::new(&dir.join("out"), 1, &limits).expect("receiver");
        // Standard output to a full device: nothing is counted as kept,
        // and the run fails.
        rx.stdout = full();
        assert!(matches!(rx.on_stream(b'O', b"hello\n"), Next::Keep));
        assert_eq!(rx.report.stdout.bytes, 0);
        assert_eq!(rx.report.host_error_count, 1);
        // An export's file on a full device.
        let (sock, _peer) = UnixStream::pair().expect("pair");
        rx.report.exports.push(Export {
            index: 0,
            claim: Claim {
                size: 4,
                sha256: sha(b"abcd"),
            },
            host: Measured::default(),
            refused: None,
        });
        let mut c = Conn {
            sock,
            deadline: Instant::now() + limits.idle,
            state: State::Body(Body {
                record: 0,
                file: full(),
                path: dir.join("out/exports/0.bin"),
                hash: Sha256::new(),
                left: 4,
            }),
        };
        assert!(matches!(rx.on_body(&mut c, b"abcd"), Next::Close));
        assert!(rx.report.exports[0].refused.is_some());
        assert_eq!(rx.report.host_error_count, 2);
        // The serial log on a full device: no line is counted, and its
        // writes and its sync fail (`/dev/full` refuses `fdatasync`).
        let mut serial = Serial::new(full(), dir.join("serial.log"), &limits);
        serial.feed(b"one\ntwo\n");
        let (sr, errors) = serial.finish();
        assert_eq!(sr.lines, 0);
        assert_eq!(errors.count, 3, "{errors:?}");
        rx.merge_errors(errors);
        // Closing standard output syncs it: that fails too.
        let report = rx.into_report();
        assert_eq!(report.host_error_count, 6, "{:?}", report.host_errors);
        let failures = report.failures();
        let host: Vec<&String> = failures
            .iter()
            .filter(|f| f.starts_with("the host could not keep the guest's output"))
            .collect();
        assert_eq!(host.len(), 6, "{failures:?}");
        assert!(host.iter().any(|f| f.contains("stdout")), "{failures:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// bn-6ynb: a process started while a receiver serves (as the suite's
    /// other tests start theirs) does not hold back the stop. At main the
    /// test's stop pipe was not close-on-exec, every such process kept a
    /// write end, and the receiver saw the stop only once that process
    /// ended: the flood test's stop then took the 2 s and more of whatever
    /// another test had started. Here the process outlives the stop, so a
    /// held stop cannot pass, whatever the host's load.
    #[test]
    fn a_process_started_while_serving_does_not_hold_back_the_stop() {
        let served = start("stopheld", 0, Limits::PREVIEW);
        let mut other = std::process::Command::new("sleep")
            .arg("5")
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("sleep");
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(served.finish());
        });
        let report = rx.recv_timeout(Duration::from_secs(20));
        let alive = matches!(other.try_wait(), Ok(None));
        let _ = other.kill();
        let _ = other.wait();
        assert!(report.is_ok(), "the stop was not seen in 20 s");
        assert!(
            alive,
            "the stop was seen only once the process started meanwhile had ended"
        );
    }

    #[test]
    fn a_connection_flood_does_not_starve_deadlines_or_the_stop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let limits = Limits {
            header: Duration::from_millis(300),
            drain: Duration::from_millis(200),
            ..Limits::PREVIEW
        };
        let served = start("flood", 0, limits);
        let mut held = served.connect(EXPORT_PORT);
        let path = served.dir.join(format!("v.sock_{EXPORT_PORT}"));
        let flooding = Arc::new(AtomicBool::new(true));
        let mut flood = Vec::new();
        for _ in 0..4 {
            let (path, flooding) = (path.clone(), Arc::clone(&flooding));
            flood.push(thread::spawn(move || {
                let mut n = 0u64;
                while flooding.load(Ordering::Relaxed) {
                    if UnixStream::connect(&path).is_ok() {
                        n += 1;
                    }
                }
                n
            }));
        }
        // The held connection is closed by the host on its deadline.
        let t0 = Instant::now();
        held.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let mut b = [0u8; 1];
        let ended = match held.read(&mut b) {
            Ok(n) => n == 0,
            Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
        };
        let held_for = t0.elapsed();
        if !(ended && held_for < Duration::from_millis(1500)) {
            flooding.store(false, Ordering::Relaxed);
            panic!(
                "the held connection was not closed on its deadline under the flood ({held_for:?})"
            );
        }
        // The stop is honoured while the flood goes on.
        let (tx, rx) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(served.finish_listing());
        });
        let got = rx.recv_timeout(Duration::from_millis(1500));
        flooding.store(false, Ordering::Relaxed);
        let Ok((r, _)) = got else {
            panic!("the stop was not honoured within 1.5 s under the flood");
        };
        let made: u64 = flood.into_iter().map(|t| t.join().expect("flood")).sum();
        assert!(r.counts.timeouts >= 1, "{:?}", r.counts);
        assert!(r.counts.refused_over_total > 0, "{:?}", r.counts);
        assert!(made > 1000, "only {made} connections in the flood");
    }

    #[test]
    fn serial_errors_are_counted_with_a_bounded_sample() {
        let dir = scratch("serialerr");
        let limits = Limits::PREVIEW;
        let mut rx = Receiver::new(&dir.join("out"), 0, &limits).expect("receiver");
        let mut serial = Serial::new(full(), dir.join("serial.log"), &limits);
        // The whole total cap as empty lines, read as the receiver reads.
        let lines = limits.serial_total;
        let newlines = vec![b'\n'; SERIAL_CHUNK];
        for _ in 0..lines / SERIAL_CHUNK as u64 {
            serial.feed(&newlines);
        }
        let (sr, errors) = serial.finish();
        assert!(!sr.over_total);
        assert_eq!(sr.lines, 0);
        // Every line's write failed, and then the sync.
        assert_eq!(errors.count, lines + 1);
        assert!(
            errors.kept.len() <= HOST_ERRORS_KEPT,
            "{} error messages kept for {} errors",
            errors.kept.len(),
            errors.count
        );
        rx.merge_errors(errors);
        let report = rx.into_report();
        assert_eq!(report.host_error_count, lines + 1);
        assert!(report.host_errors.len() <= HOST_ERRORS_KEPT);
        assert!(
            report
                .failures()
                .contains(&format!("{} host output errors in all", lines + 1))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_read_error_after_the_size_refuses_the_export() {
        let dir = scratch("readerr");
        let limits = Limits::PREVIEW;
        let mut rx = Receiver::new(&dir.join("out"), 1, &limits).expect("receiver");
        let (ctl, mut guest_ctl) = UnixStream::pair().expect("control pair");
        rx.control = Some(ctl);
        let (sock, mut guest) = UnixStream::pair().expect("export pair");
        sock.set_nonblocking(true).expect("nonblocking");
        let path = dir.join("out/exports/0.bin");
        rx.report.exports.push(Export {
            index: 0,
            claim: Claim {
                size: 4,
                sha256: sha(b"abcd"),
            },
            host: Measured::default(),
            refused: None,
        });
        let mut conn = Conn {
            sock,
            deadline: Instant::now() + limits.idle,
            state: State::Body(Body {
                record: 0,
                file: create(&path).expect("file"),
                path: path.clone(),
                hash: Sha256::new(),
                left: 4,
            }),
        };
        // Exactly the size, then a reset: the guest's end closes with
        // bytes it never read, so the host's next read fails with
        // ECONNRESET instead of reaching the end.
        guest.write_all(b"abcd").expect("body");
        conn.sock.write_all(b"unread").expect("unread");
        drop(guest);
        assert!(matches!(rx.on_readable(&mut conn), Next::Keep));
        // A test running beside this one may fork while the guest's end is
        // open; the child then holds it and the reset waits until the
        // child execs or exits, so read until the connection ends.
        let until = Instant::now() + Duration::from_secs(10);
        while !matches!(rx.on_readable(&mut conn), Next::Close) {
            assert!(
                Instant::now() < until,
                "the connection did not end within 10 s"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let kept = &rx.report.exports[0];
        assert!(
            kept.refused
                .as_deref()
                .is_some_and(|w| w.starts_with("reading the connection failed")),
            "the export was not refused for the read error: {kept:?}"
        );
        assert!(!kept.verified() && !path.exists(), "the file was kept");
        assert_eq!(rx.report.counts.read_errors, 1);
        let mut said = String::new();
        guest_ctl
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("timeout");
        let mut got = [0u8; 16];
        let n = guest_ctl.read(&mut got).expect("answer");
        said.push_str(std::str::from_utf8(&got[..n]).expect("utf-8"));
        assert_eq!(said, "x 0 no\n");
        let report = rx.into_report();
        assert!(
            report
                .failures()
                .contains(&"1 connection reads failed".to_owned()),
            "{:?}",
            report.failures()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_status_claims_are_strict() {
        for good in ["exit 0", "exit 3", "exit 255", "signal 1", "signal 64"] {
            assert!(exit_status_ok(good.as_bytes()), "{good}");
        }
        for bad in [
            "garbage",
            "exit nope",
            "exit 300",
            "exit 256",
            "exit -1",
            "exit +1",
            "exit 03",
            "exit",
            "exit ",
            "exit 1 ",
            " exit 1",
            "exit 1\n",
            "signal 0",
            "signal 65",
            "Exit 1",
            "exit 1000",
        ] {
            assert!(!exit_status_ok(bad.as_bytes()), "{bad:?}");
        }
        for bad in ["garbage", "exit nope", "exit 300"] {
            let served = start("x", 0, Limits::PREVIEW);
            let mut ctl = served.connect(CONTROL_PORT);
            ctl.write_all(&frame(b'R', b"playpen-agent 1")).expect("R");
            ctl.write_all(&frame(b'X', bad.as_bytes())).expect("X");
            let _ = ctl.write_all(&frame(b'D', b""));
            drop(ctl);
            thread::sleep(Duration::from_millis(200));
            let r = served.finish();
            assert_eq!(r.guest.exit, None, "{bad:?} kept as the claim");
            assert_eq!(r.counts.bad_frames, 1, "{bad:?}: {:?}", r.counts);
            let failures = r.failures();
            assert!(
                failures.contains(&"1 bad control frames".to_owned())
                    && failures.contains(&"the guest sent no exit status".to_owned()),
                "{bad:?}: {failures:?}"
            );
        }
    }

    #[test]
    fn mount_fields_are_unescaped() {
        assert_eq!(unescape_mount(r"/a\040b\134c\011"), b"/a b\\c\t");
        assert_eq!(unescape_mount(r"/end\04"), b"/end\\04");
    }
}
