//! End-to-end tests of drops reported while the command runs: the `denied`
//! records on `--events-fd`, and the lines `--live-drops` prints.
//!
//! As in `run.rs`, every destination is an address on the sandbox's own `lo`
//! (the hidden `--lo-addr` test aid), so a packet to it never reaches pasta,
//! even if the filter were broken. The output chain drops and counts it all
//! the same. The commands inside are `playpen probe send`, which sends a
//! numbered datagram every 100 ms and logs each attempt with the wall-clock
//! time, and `playpen probe reach`, which tries each target once.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::fcntl::OFlag;
use nix::unistd::pipe2;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

mod common;

use common::Guard;

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

/// How often playpen reads the drop counter.
const INTERVAL_NS: u64 = 2_000_000_000;
/// What the bounds allow on top of one interval: the reading itself, and
/// scheduling on a machine busy with the other tests.
const SLACK_NS: u64 = 1_500_000_000;

/// Why the sandbox cannot run here, if it cannot.
fn skip_reason(pasta: bool) -> Option<String> {
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").unwrap_or_default();
    if max.trim().is_empty() || max.trim() == "0" {
        return Some("user namespaces are not available".into());
    }
    let tools: &[&str] = if pasta { &["nft", "pasta"] } else { &["nft"] };
    for tool in tools {
        let found = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
            .iter()
            .any(|d| Path::new(d).join(tool).exists());
        if !found {
            return Some(format!("{tool} is not installed"));
        }
    }
    None
}

macro_rules! require_sandbox {
    ($pasta:expr) => {
        if let Some(why) = skip_reason($pasta) {
            eprintln!("SKIPPED: {why}");
            return;
        }
    };
}

fn tmpdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("live-drops-{name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Wall-clock nanoseconds since 1970.
fn wall_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

/// A report time (RFC 3339) in wall-clock nanoseconds.
fn report_ns(v: &Value) -> u64 {
    v.as_str()
        .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
        .and_then(|t| u64::try_from(t.unix_timestamp_nanos()).ok())
        .unwrap_or_else(|| panic!("not a time: {v}"))
}

/// Lines of a stream, each with the wall-clock time the test read it.
type Lines = Arc<Mutex<Vec<(u64, String)>>>;

/// With `stall`, the reader stops reading for that long after the first
/// `denied` record, as a reader that is not scheduled for a moment does.
fn read_lines(
    stream: impl std::io::Read + Send + 'static,
    stall: Option<Duration>,
) -> (Lines, std::thread::JoinHandle<()>) {
    let lines: Lines = Arc::default();
    let into = Arc::clone(&lines);
    let reader = std::thread::spawn(move || {
        let mut stall = stall;
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            let denied = line.contains("\"event\":\"denied\"");
            if let Ok(mut l) = into.lock() {
                l.push((wall_ns(), line));
            }
            if denied && let Some(pause) = stall.take() {
                std::thread::sleep(pause);
            }
        }
    });
    (lines, reader)
}

/// A run of playpen with its stderr and its `--events-fd` stream read as
/// they come.
struct Run {
    child: Guard,
    /// The capacity of the events pipe, in bytes.
    pipe_size: usize,
    stderr: (Lines, std::thread::JoinHandle<()>),
    events: (Lines, std::thread::JoinHandle<()>),
}

/// What a finished run left: exit code, stderr lines and event records
/// (each with the time it was read), and the report.
struct Finished {
    code: Option<i32>,
    /// The capacity of the events pipe, in bytes.
    pipe_size: usize,
    stderr: Vec<(u64, String)>,
    events: Vec<(u64, Value)>,
    report: Value,
}

impl Finished {
    fn err(&self) -> String {
        self.stderr
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn denied(&self) -> Vec<(u64, Value)> {
        self.events
            .iter()
            .filter(|(_, e)| e["event"] == "denied")
            .cloned()
            .collect()
    }
    /// The lines `--live-drops` prints.
    fn live_lines(&self) -> Vec<(u64, String)> {
        self.stderr
            .iter()
            .filter(|(_, l)| l.starts_with("playpen: dropped:"))
            .cloned()
            .collect()
    }
}

/// Starts `playpen run --events-fd 42 ARGS --report DIR/report.json`.
fn start(dir: &Path, args: &[&str]) -> Run {
    start_reader(dir, args, None)
}

/// [`start`], with a reader of the events that stalls as [`read_lines`]
/// says.
///
/// The events pipe is a default one: 64 KiB, or 8 KiB for a user over
/// /proc/sys/fs/pipe-user-pages-soft. A port sweep's burst of `denied`
/// records is about 140 KB, more than either. The supervisor keeps the
/// records the pipe cannot take yet and writes them as the reader makes
/// room (spec, "Supervisor lifecycle events"); before bn-2lta it closed
/// the stream at the first full write, and these tests gave it a 1 MiB
/// pipe (bn-1l2g).
fn start_reader(dir: &Path, args: &[&str], stall: Option<Duration>) -> Run {
    let (r, w) = pipe2(OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("pipe: {e}"));
    let raw = w.as_raw_fd();
    // SAFETY: F_GETPIPE_SZ takes an integer and touches no memory of ours.
    let pipe_size = usize::try_from(unsafe { libc::fcntl(raw, libc::F_GETPIPE_SZ) })
        .unwrap_or_else(|e| panic!("F_GETPIPE_SZ: {e}"));
    let _ = std::fs::remove_file(dir.join("report.json"));
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--events-fd", "42", "--report"])
        .arg(dir.join("report.json"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    // SAFETY: dup2 and fcntl are async-signal-safe; `w` stays open until
    // after the spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 42) < 0 || libc::fcntl(42, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{e}"));
    drop(w);
    let stderr = read_lines(
        child.stderr.take().unwrap_or_else(|| panic!("stderr")),
        None,
    );
    let events = read_lines(std::fs::File::from(r), stall);
    Run {
        child,
        pipe_size,
        stderr,
        events,
    }
}

impl Run {
    /// Waits until at least `n` `denied` records have been read, or
    /// `limit` has passed; true when they have.
    ///
    /// Fails at once when the stream has ended without a `terminal`
    /// record: the supervisor closed it, so no more records can come
    /// (bn-1l2g).
    fn wait_for_denied(&self, n: usize, limit: Duration) -> bool {
        let deadline = std::time::Instant::now() + limit;
        loop {
            // Whether the reader had reached the end before the count.
            let ended = self.events.1.is_finished();
            let (events, seen, terminal, last_seq) =
                self.events.0.lock().map_or((0, 0, false, None), |l| {
                    let records: Vec<Value> = l
                        .iter()
                        .filter_map(|(_, l)| serde_json::from_str::<Value>(l).ok())
                        .collect();
                    (
                        records.len(),
                        records.iter().filter(|e| e["event"] == "denied").count(),
                        records.iter().any(|e| e["event"] == "terminal"),
                        records.last().map(|e| e["seq"].clone()),
                    )
                });
            if seen >= n {
                return true;
            }
            assert!(
                !ended || terminal,
                "the supervisor closed the events stream without a terminal record (spec, \
                 \"Supervisor lifecycle events\"): {events} events seen, {seen} denied records of \
                 {n}, last seq {last_seq:?}"
            );
            if ended {
                return false;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn finish(mut self, dir: &Path) -> Finished {
        let status = self.child.wait().unwrap_or_else(|e| panic!("{e}"));
        let _ = self.stderr.1.join();
        let _ = self.events.1.join();
        let take = |lines: &Lines| lines.lock().map_or_else(|_| Vec::new(), |l| l.clone());
        // The reader has joined: the stream is at EOF.
        let events: Vec<(u64, Value)> = take(&self.events.0)
            .into_iter()
            .map(|(at, l)| {
                let v = serde_json::from_str(&l).unwrap_or_else(|e| panic!("{e}: {l:?}"));
                (at, v)
            })
            .collect();
        assert_stream_complete(&events);
        let report = serde_json::from_str(
            &std::fs::read_to_string(dir.join("report.json")).unwrap_or_default(),
        )
        .unwrap_or_default();
        Finished {
            code: status.code(),
            pipe_size: self.pipe_size,
            stderr: take(&self.stderr.0),
            events,
            report,
        }
    }
}

/// Fails unless `events`, a whole stream read to EOF, is complete (spec,
/// "Supervisor lifecycle events": "A missing terminal record, a sequence gap
/// or a partial final line means the stream is incomplete"): `seq` is 1, 2,
/// 3 and so on without a gap, and the one `terminal` record is the last. A
/// stream cut after the last `denied` record would otherwise pass a count
/// of them (bn-1l2g). A partial final line fails the parse in
/// [`Run::finish`].
fn assert_stream_complete(events: &[(u64, Value)]) {
    let seqs: Vec<Option<u64>> = events.iter().map(|(_, e)| e["seq"].as_u64()).collect();
    for (i, seq) in seqs.iter().enumerate() {
        assert_eq!(
            *seq,
            u64::try_from(i + 1).ok(),
            "the events stream is incomplete: record {} has seq {seq:?}, so a record is \
             missing before it, of {} records",
            i + 1,
            seqs.len()
        );
    }
    let terminals: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, (_, e))| e["event"] == "terminal")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        terminals,
        [events.len().saturating_sub(1)],
        "the events stream is incomplete: the terminal record must be the last of {} and come \
         once; last record {:?}",
        events.len(),
        events.last().map(|(_, e)| e)
    );
}

/// One attempt of `probe send`: when, and whether it left.
fn sends(path: &Path) -> Vec<(u64, bool, String)> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            Some((
                v["at_ns"].as_u64()?,
                v["sent"].as_bool()?,
                v["error"].as_str().unwrap_or("").to_owned(),
            ))
        })
        .collect()
}

/// A command that sends to a denied address every 100 ms and is alive for
/// 6 s: the `denied` record and the line come within one reading interval
/// of the first packet, while the command is still alive, and once only,
/// although more packets follow over several readings.
#[test]
fn a_denied_destination_is_reported_once_while_the_command_runs() {
    require_sandbox!(true);
    let dir = tmpdir("once");
    let log = dir.join("sends.jsonl");
    let _ = std::fs::remove_file(&log);
    let log_arg = log.to_str().unwrap_or("");
    let run = start(
        &dir,
        &[
            "--allow",
            "192.0.2.1:9101/tcp",
            "--lo-addr",
            "192.0.2.1",
            "--lo-addr",
            "192.0.2.2",
            "--live-drops",
            "--",
            "sh",
            "-c",
            "\"$0\" probe send 192.0.2.2:9602/udp --every-ms 100 >\"$1\" & sleep 6",
            BIN,
            log_arg,
        ],
    );
    let f = run.finish(&dir);
    let err = f.err();
    let sends = sends(&log);
    let context = format!("events {:?}; stderr {err}; sends {}", f.events, sends.len());
    assert_eq!(f.code, Some(0), "{context}");

    let first = sends.first().map_or_else(|| panic!("{context}"), |s| s.0);
    assert!(
        sends.iter().all(|s| !s.1 && s.2.contains("not permitted")),
        "{context}"
    );
    let ended = report_ns(&f.report["ended_at"]);

    // One record, with the destination.
    let denied = f.denied();
    assert_eq!(denied.len(), 1, "{context}");
    let (at, record) = &denied[0];
    let details = &record["details"];
    assert_eq!(details["address"], "192.0.2.2", "{context}");
    assert_eq!(details["protocol"], "udp", "{context}");
    assert_eq!(details["port"], 9602, "{context}");
    assert!(details["packets"].as_u64().unwrap_or(0) >= 1, "{context}");
    // Within one interval of the first packet, and while the command ran.
    assert!(
        *at > first && *at - first <= INTERVAL_NS + SLACK_NS,
        "the record came {} ms after the first packet; {context}",
        at.saturating_sub(first) / 1_000_000
    );
    assert!(
        *at < ended,
        "the record came after the command ended; {context}"
    );
    // The command went on sending through at least one more reading, and
    // there was no second record.
    let later = sends
        .iter()
        .filter(|s| s.0 > at + INTERVAL_NS + 100_000_000)
        .count();
    assert!(later >= 5, "too few packets after the record; {context}");

    // The same on stderr, once.
    let live = f.live_lines();
    assert_eq!(
        live.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>(),
        ["playpen: dropped: 192.0.2.2 udp port 9602 (not approved)"],
        "{context}"
    );
    let line_at = live[0].0;
    assert!(
        line_at > first && line_at - first <= INTERVAL_NS + SLACK_NS && line_at < ended,
        "{context}"
    );
    assert!(
        err.contains(
            "\nplaypen:   dropped destinations printed while the command runs (the first 8)\n"
        ),
        "{err}"
    );

    // The records are in order, and the report is the full count.
    let names: Vec<&str> = f
        .events
        .iter()
        .map(|(_, e)| e["event"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(names, ["validated", "starting", "denied", "terminal"]);
    for (i, (_, e)) in f.events.iter().enumerate() {
        assert_eq!(e["seq"], i + 1);
    }
    let packets = f.report["dropped"]["packets"].as_u64().unwrap_or(0);
    let logged = sends.len() as u64;
    assert!(
        packets >= logged && packets <= logged + 1,
        "{packets} counted, {logged} sends logged: {}",
        f.report
    );
    assert_eq!(
        f.report["dropped"]["destinations"],
        serde_json::json!([{"address": "192.0.2.2", "protocol": "udp", "port": 9602, "packets": packets}]),
        "{}",
        f.report
    );
    assert_eq!(f.report["dropped"]["destinations_truncated"], false);
    assert_eq!(f.report["live_drops"], true);
}

/// Twenty destinations at once: eight lines and one "more" line on
/// stderr, a record for each on the events stream, and every one in the
/// report.
/// The live lines of a burst: 8 lines, one that says there are more, then
/// only addresses and protocols that the first 8 did not show.
fn check_live_burst(live: &[String], expected: &BTreeSet<(String, String, u64)>, err: &str) {
    assert!(live.len() >= 9, "{err}");
    for line in &live[..8] {
        let dest = line
            .strip_prefix("playpen: dropped: ")
            .and_then(|l| l.strip_suffix(" (not approved)"))
            .unwrap_or_else(|| panic!("{line:?}"));
        let mut parts = dest.split(' ');
        let (addr, proto, word, port) = (parts.next(), parts.next(), parts.next(), parts.next());
        assert_eq!(word, Some("port"), "{line:?}");
        let k = (
            addr.unwrap_or("").to_owned(),
            proto.unwrap_or("").to_owned(),
            port.and_then(|p| p.parse().ok()).unwrap_or(0),
        );
        assert!(expected.contains(&k), "{line:?}");
    }
    assert_eq!(
        live[8],
        "playpen: dropped: more than 8 destinations; see the summary at the end"
    );
    // Then only addresses and protocols that the first 8 lines did not show.
    let first: BTreeSet<String> = live[..8]
        .iter()
        .filter_map(|l| l.strip_prefix("playpen: dropped: "))
        .map(|l| l.split(" port ").next().unwrap_or("").to_owned())
        .collect();
    for line in &live[9..] {
        let rest = line
            .strip_prefix("playpen: dropped: ")
            .and_then(|l| l.strip_suffix(" (not approved; a new address)"))
            .unwrap_or_else(|| panic!("{line:?}"));
        let key = rest.split(" port ").next().unwrap_or("");
        assert!(!first.contains(key), "{line:?} repeats an address: {err}");
    }
    assert!(live.len() <= 9 + 3, "{err}");
}

#[test]
fn a_burst_is_bounded_on_stderr_and_complete_in_the_report() {
    require_sandbox!(false);
    let dir = tmpdir("burst");
    let mut targets = Vec::new();
    for port in 9701..9711 {
        targets.push(format!("192.0.2.2:{port}/udp"));
    }
    for port in 9711..9716 {
        targets.push(format!("192.0.2.2:{port}/tcp"));
    }
    for port in 9716..9721 {
        targets.push(format!("[2001:db8::2]:{port}/udp"));
    }
    let mut script = String::from("\"$0\" probe reach");
    for t in &targets {
        script.push_str(" --try ");
        script.push_str(t);
    }
    script.push_str(" >/dev/null; sleep 3");
    let run = start(
        &dir,
        &[
            "--no-network",
            "--lo-addr",
            "192.0.2.2",
            "--lo-addr",
            "2001:db8::2",
            "--live-drops",
            "--",
            "sh",
            "-c",
            &script,
            BIN,
        ],
    );
    let f = run.finish(&dir);
    let err = f.err();
    assert_eq!(f.code, Some(0), "{err}");
    let ended = report_ns(&f.report["ended_at"]);

    let expected: BTreeSet<(String, String, u64)> = targets
        .iter()
        .map(|t| {
            let (addr, proto) = t.rsplit_once('/').unwrap_or_default();
            let (host, port) = addr.rsplit_once(':').unwrap_or_default();
            (
                host.trim_matches(['[', ']']).to_owned(),
                proto.to_owned(),
                port.parse().unwrap_or(0),
            )
        })
        .collect();
    let key = |d: &Value| {
        (
            d["address"].as_str().unwrap_or("").to_owned(),
            d["protocol"].as_str().unwrap_or("").to_owned(),
            d["port"].as_u64().unwrap_or(0),
        )
    };

    // A record for each destination, once, while the command ran.
    let denied = f.denied();
    let recorded: BTreeSet<_> = denied.iter().map(|(_, e)| key(&e["details"])).collect();
    assert_eq!(denied.len(), targets.len(), "{:?}", f.events);
    assert_eq!(recorded, expected);
    assert!(denied.iter().all(|(at, _)| *at < ended), "{:?}", f.events);

    // Eight lines, then one line that says there are more.
    let live: Vec<String> = f.live_lines().into_iter().map(|(_, l)| l).collect();
    check_live_burst(&live, &expected, &err);

    // The report and the summary have them all.
    let dests = f.report["dropped"]["destinations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(dests.iter().map(key).collect::<BTreeSet<_>>(), expected);
    assert_eq!(dests.len(), targets.len());
    assert_eq!(f.report["dropped"]["destinations_truncated"], false);
    for (addr, proto, port) in &expected {
        assert!(
            err.contains(&format!(
                "playpen:   {addr} {proto} port {port}: 1 packet(s)"
            )),
            "{err}"
        );
    }
}

/// Runs the decoy flood of [`a_port_sweep_does_not_hide_the_real_target`]
/// and keeps the command alive until the test has read `n` `denied`
/// records or 30 s have passed; says whether they came in time.
/// With `stall`, the reader of the events stalls as [`read_lines`] says.
fn decoy_flood(dir: &Path, n: usize, stall: Option<Duration>) -> (Finished, bool) {
    let mut script = String::from("\"$0\" probe reach");
    for port in 1..=1024 {
        script.push_str(" --try 203.0.113.5:");
        script.push_str(&port.to_string());
        script.push_str("/udp");
    }
    // Alive until the test has the records, or for at most 60 s.
    script.push_str(
        " --try 198.51.100.66:443/tcp >/dev/null; i=0; while [ ! -e \"$1\" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done",
    );
    // The directory is named by process ID: a marker an earlier process
    // left would end the command at once (review cr-1w1jko).
    let go = dir.join("go");
    match std::fs::remove_file(&go) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => panic!("{e}"),
        _ => {}
    }
    let run = start_reader(
        dir,
        &[
            "--no-network",
            "--lo-addr",
            "203.0.113.5",
            "--lo-addr",
            "198.51.100.66",
            "--live-drops",
            "--",
            "sh",
            "-c",
            &script,
            BIN,
            go.to_str().unwrap_or_else(|| panic!("{}", go.display())),
        ],
        stall,
    );
    let seen = run.wait_for_denied(n, Duration::from_secs(30));
    std::fs::write(&go, "").unwrap_or_else(|e| panic!("{e}"));
    (run.finish(dir), seen)
}

/// The evaluation's decoy flood: UDP to ports 1 to 1024 of one address
/// fills the IPv4 drop set, then one TCP connection goes to the real
/// target. The per-address record still has the target, so the report, the
/// summary and the `denied` records name it, and stderr stays short.
///
/// The command stays alive until the test has read the records, up to a
/// limit: a destination first dropped in the last reading interval before
/// the command ends can have none (spec, section 4.1), and under heavy load
/// a reading can come later than its 2 s schedule (bn-1cr).
#[test]
fn a_port_sweep_does_not_hide_the_real_target() {
    require_sandbox!(false);
    let dir = tmpdir("decoys");
    let (f, seen) = decoy_flood(&dir, 1025, None);
    let err = f.err();
    let context = format!("stderr {err}; report {}", f.report);
    assert_eq!(f.code, Some(0), "{context}");

    // The report: the drop set is full of decoys, and the address record
    // has the target.
    let dropped = &f.report["dropped"];
    assert_eq!(dropped["packets"], 1025, "{context}");
    assert_eq!(
        dropped["destinations"].as_array().map(Vec::len),
        Some(1024),
        "{context}"
    );
    assert_eq!(dropped["destinations_truncated"], true, "{context}");
    assert_eq!(dropped["destinations_unlisted"], 1, "{context}");
    assert_eq!(
        dropped["addresses"],
        serde_json::json!([
            {"address": "203.0.113.5", "protocol": "udp", "packets": 1024},
            {"address": "198.51.100.66", "protocol": "tcp", "packets": 1}
        ]),
        "{context}"
    );
    assert_eq!(dropped["addresses_truncated"], false, "{context}");
    assert_eq!(dropped["addresses_unlisted"], 0, "{context}");
    assert_eq!(
        dropped["full"],
        serde_json::json!(["destinations_ipv4"]),
        "{context}"
    );

    // The summary names it, and says why its port is missing.
    for line in [
        "playpen: WARNING: 1025 packet(s) to UNAPPROVED destinations were dropped.",
        "playpen:   203.0.113.5 udp, 1024 ports: 1024 packet(s)",
        "playpen:   198.51.100.66 tcp, port not recorded: 1 packet(s)",
        "playpen:   1 packet(s) have no port in the report: the per-port record is full for IPv4 (it keeps the first 1024 destinations of each family)",
    ] {
        assert!(err.lines().any(|l| l == line), "{line}: {context}");
    }
    assert!(!err.contains("inconsistent"), "{context}");
    // Short: the start line, 9 live lines and the summary.
    assert!(f.stderr.len() < 30, "{} lines: {err}", f.stderr.len());

    // The live records: every decoy, and the target from the address
    // record, once.
    let denied = f.denied();
    assert_eq!(
        denied.len(),
        1025,
        "seen in time: {seen}; {:?}",
        denied.last()
    );
    let target: Vec<&Value> = denied
        .iter()
        .map(|(_, e)| &e["details"])
        .filter(|d| d["address"] == "198.51.100.66")
        .collect();
    assert_eq!(
        target,
        [
            &serde_json::json!({"address": "198.51.100.66", "protocol": "tcp", "port": null, "packets": 1, "record": "address"})
        ],
        "{context}"
    );
    assert!(
        denied
            .iter()
            .filter(|(_, e)| e["details"]["address"] == "203.0.113.5")
            .all(|(_, e)| e["details"]["record"] == "destination" && e["details"]["port"].is_u64()),
        "{context}"
    );
    // On live stderr: 8 decoys, the line that says there are more, and
    // the target as a new address.
    let live: Vec<String> = f.live_lines().into_iter().map(|(_, l)| l).collect();
    assert_eq!(live.len(), 10, "{context}");
    assert_eq!(
        live[9],
        "playpen: dropped: 198.51.100.66 tcp, port not recorded (not approved; a new address)",
        "{context}"
    );
}

/// A reader of the events that stops for a second during the decoy flood
/// still gets every record, in order, and the `terminal` record, on a
/// default pipe: the burst of `denied` records (about 140 KB) is more than
/// the pipe holds, and the supervisor keeps the rest until the reader makes
/// room (spec, "Supervisor lifecycle events"; bn-2lta). Before, it closed
/// the stream at the first write that found the pipe full.
#[test]
fn a_slow_reader_gets_every_record_of_a_port_sweep() {
    require_sandbox!(false);
    let dir = tmpdir("slow-reader");
    let stall = Duration::from_secs(1);
    let (f, seen) = decoy_flood(&dir, 1025, Some(stall));
    let context = format!("stderr {}; report {}", f.err(), f.report);
    assert_eq!(f.code, Some(0), "{context}");
    // A default pipe, not one made larger: 64 KiB, or 8 KiB over the
    // user's soft limit.
    assert!(f.pipe_size <= 64 * 1024, "pipe of {} bytes", f.pipe_size);
    // `finish` has checked that the stream is complete: seq 1, 2, 3 and so
    // on without a gap, and one `terminal` record, the last.
    let denied = f.denied();
    assert_eq!(denied.len(), 1025, "seen in time: {seen}; {context}");
    // They came while the command ran, not only at its end: the supervisor
    // writes them as the reader makes room.
    assert!(
        seen,
        "the records came only after the command ended; {context}"
    );
    assert_eq!(
        f.events.last().map(|(_, e)| &e["event"]),
        Some(&"terminal".into())
    );
    // The reader did stall after the first `denied` record ...
    let first = f
        .events
        .iter()
        .position(|(_, e)| e["event"] == "denied")
        .unwrap_or_else(|| panic!("no denied record"));
    let resumed = f.events[first + 1].0;
    let stall_ns = u64::try_from(stall.as_nanos()).unwrap_or(u64::MAX);
    assert!(
        resumed >= f.events[first].0 + stall_ns,
        "the reader did not stall: {} ns",
        resumed - f.events[first].0
    );
    // ... and after it read more than the pipe and the reader's 8 KiB
    // buffer held: those records waited in the supervisor.
    let after: usize = f.events[first + 1..]
        .iter()
        .map(|(_, e)| e.to_string().len() + 1)
        .sum();
    assert!(
        after > f.pipe_size + 8192,
        "{after} bytes after the stall, pipe of {}",
        f.pipe_size
    );
}

/// A run with nothing dropped prints what it printed before, and the
/// event stream has no `denied` record, although the counter is read
/// while the command runs (`--events-fd`).
#[test]
fn a_run_without_drops_has_unchanged_output() {
    require_sandbox!(false);
    let dir = tmpdir("quiet");
    for live in [false, true] {
        let mut args = vec!["--no-network"];
        if live {
            args.push("--live-drops");
        }
        // Long enough for a reading, with a packet only on loopback.
        args.extend_from_slice(&[
            "--",
            "sh",
            "-c",
            "\"$0\" probe reach --serve 127.0.0.1:9731/udp --try 127.0.0.1:9731/udp >/dev/null; sleep 2.5",
            BIN,
        ]);
        let f = start(&dir, &args).finish(&dir);
        let err = f.err();
        assert_eq!(f.code, Some(0), "{err}");
        let all: Vec<&str> = f.stderr.iter().map(|(_, l)| l.as_str()).collect();
        // The start line's clause lines come after its first line.
        let clauses: Vec<&str> = all
            .iter()
            .copied()
            .filter(|l| l.starts_with("playpen:   "))
            .collect();
        let lines: Vec<&str> = all
            .iter()
            .copied()
            .filter(|l| !l.starts_with("playpen:   "))
            .collect();
        assert_eq!(lines.len(), 3, "{err}");
        assert!(
            lines[0].starts_with("playpen: no network, loopback only"),
            "{err}"
        );
        assert_eq!(
            clauses
                .iter()
                .any(|l| l.contains("dropped destinations printed while the command runs")),
            live,
            "{err}"
        );
        assert_eq!(lines[1], "playpen: command exited with status 0");
        assert_eq!(
            lines[2],
            "playpen: no packets to unapproved destinations were dropped"
        );
        let names: Vec<&str> = f
            .events
            .iter()
            .map(|(_, e)| e["event"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(names, ["validated", "starting", "terminal"]);
        assert_eq!(f.report["dropped"]["packets"], 0);
        assert_eq!(f.report["live_drops"], live);
    }
}

/// After the end of the approval the cut and the time rule refuse every
/// packet before the drop rule, so a command that sends to a denied
/// address in its grace gets no `denied` record and no line; the packets
/// are counted as refused after the end.
#[test]
fn packets_refused_after_the_end_make_no_denied_record() {
    require_sandbox!(false);
    let dir = tmpdir("after-end");
    let until = (OffsetDateTime::now_utc() + time::Duration::seconds(3))
        .format(&Rfc3339)
        .unwrap_or_default();
    let log = dir.join("sends.jsonl");
    let _ = std::fs::remove_file(&log);
    let log_arg = log.to_str().unwrap_or("");
    // The command ignores SIGTERM and starts sending 4 s after the start,
    // after the end; SIGKILL comes 3 s after the end.
    let f = start(
        &dir,
        &[
            "--no-network",
            "--lo-addr",
            "192.0.2.2",
            "--until",
            &until,
            "--live-drops",
            "--",
            "sh",
            "-c",
            "trap '' TERM; sleep 4; exec \"$0\" probe send 192.0.2.2:9602/udp --every-ms 100 >\"$1\"",
            BIN,
            log_arg,
        ],
    )
    .finish(&dir);
    let err = f.err();
    let sends = sends(&log);
    let context = format!("events {:?}; stderr {err}; sends {sends:?}", f.events);
    assert_eq!(f.code, Some(128 + 9), "{context}");
    assert!(sends.len() >= 5, "too few sends in the grace; {context}");
    assert!(sends.iter().all(|s| !s.1), "{context}");
    assert!(f.denied().is_empty(), "{context}");
    assert!(f.live_lines().is_empty(), "{context}");
    assert_eq!(f.report["dropped"]["packets"], 0, "{context}");
    assert!(
        f.report["refused_after_end"].as_u64().unwrap_or(0) >= sends.len() as u64,
        "{context}"
    );
}

/// `compare` reads `live_drops` as a presentation choice, not policy.
#[test]
fn compare_ignores_live_drops() {
    let dir = tmpdir("compare");
    let (a, b) = (dir.join("a.json"), dir.join("b.json"));
    let mut report = serde_json::json!({"playpen_version":"0.1.0", "outcome":"ran",
        "allowed":["192.0.2.1:80/tcp"], "network":"pasta", "hosts":[], "exposed":[],
        "socket_guard":"landlock", "display":false, "live_drops":false,
        "dropped":{"packets":0,"destinations_truncated":false,"destinations":[]},
        "lookups":{"names":[],"truncated":false}});
    std::fs::write(&a, report.to_string()).unwrap_or_else(|e| panic!("{e}"));
    report["live_drops"] = true.into();
    std::fs::write(&b, report.to_string()).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(BIN)
        .arg("compare")
        .args([&a, &b])
        .args(["--format", "json"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let result: Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    assert_eq!(out.status.code(), Some(0), "{result}");
    assert_eq!(result["policy"], "same");
    assert_eq!(result["evidence"], "complete");
    let _ = std::fs::remove_dir_all(&dir);
}
