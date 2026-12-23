//! A pass whose re-read stalls, and the broker (bn-111o; found by bn-1syg).
//! The pass file is on a filesystem that stops answering ([`fuse_pass`]);
//! each case holds the reads of chosen readers and looks at the spends the
//! broker records and what it tells its clients.
//!
//! playpen's own reads that stall are bn-1syg's, and not here.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::Read as _;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

mod common;
mod fuse_pass;

use common::{Guard, bin};
use fuse_pass::{FusePass, Who, say, threads};

/// The address the pasta wrapper maps to the host's loopback.
const HOST: &str = "198.51.100.1";

/// After this much stall nothing may reach the listener or the ledger.
const REACHES_WITHIN: f64 = 8.0;

/// How long a case watches a run that does not end.
const WATCHED: Duration = Duration::from_secs(30);

macro_rules! require {
    () => {
        for tool in ["nft", "pasta", "python3", "fusermount3"] {
            if !["/usr/bin", "/usr/sbin"]
                .iter()
                .any(|d| Path::new(d).join(tool).exists())
            {
                say(&format!("SKIPPED: {tool} is not installed"));
                return;
            }
        }
        if !playpen::landlock::resolve_unix_supported() {
            say("SKIPPED: Landlock ABI 9 is not available");
            return;
        }
    };
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// What differs between the passes of the cases.
#[derive(Clone)]
struct Pass {
    port: u16,
    owner: &'static str,
    revoked: bool,
    ends: OffsetDateTime,
}

impl Pass {
    fn text(&self) -> String {
        let t = |t: OffsetDateTime| {
            t.replace_nanosecond(0)
                .expect("a time")
                .format(&Rfc3339)
                .expect("a time")
        };
        format!(
            "format = 1\nid = \"stuck-1\"\nname = \"Stuck\"\n\n[approval]\nowner = \"{}\"\nreference = \"r\"\noperator = \"Sam\"\nvalid_from = {}\nvalid_until = {}\nrevoked = {}\n\n[[destination]]\nlabel = \"web\"\naddress = \"{HOST}\"\nprotocol = \"tcp\"\nports = {}\n\n[ceilings]\ncalls = 100000\n",
            self.owner,
            t(OffsetDateTime::now_utc() - time::Duration::hours(1)),
            t(self.ends),
            self.revoked,
            self.port,
        )
    }
}

/// The command: connects to the listener and, with a broker, spends one
/// call, each every 0.1 s, in threads of their own; one JSON line for each
/// that worked or was answered. It ignores SIGTERM.
const JOB: &str = r#"
import json, os, signal, socket, sys, threading, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
port, mode, out = int(sys.argv[1]), sys.argv[2], threading.Lock()
def say(**x):
    with out:
        print(json.dumps(dict(x, t=time.time())), flush=True)
def connects():
    while True:
        try:
            socket.create_connection(("198.51.100.1", port), timeout=1).close()
            say(k="net")
        except OSError as e:
            say(k="neterr", e=str(e))
        time.sleep(0.1)
def client():
    s = socket.socket(socket.AF_UNIX)
    s.connect(os.environ["PLAYPEN_PASS_BROKER"])
    return s, s.makefile("rw")
def spends():
    s, f = client()
    n, to = 0, "198.51.100.1:%d/tcp" % port
    while True:
        say(k="ask")
        if "referenced" in mode:
            ask = {"op": "referenced-spend", "charges": [{"counter": "calls", "n": 1}], "caller_ref": "r%d" % n, "to": to}
        elif "batch" in mode:
            ask = {"op": "spend-batch", "counter": "calls", "units": [{"caller_ref": "b%d-%d" % (n, i), "to": to} for i in range(5)]}
        else:
            ask = {"op": "block-spend", "counter": "calls", "to": to}
        n += 1
        f.write(json.dumps(ask) + "\n"); f.flush()
        r = json.loads(f.readline())
        code = (r.get("refusal") or r.get("error") or {}).get("code")
        say(k="spend", result=r["result"], code=code, committed=r.get("committed"), units=len(r.get("units") or []))
        time.sleep(0.1)
def watches():
    s, f = client()
    f.write(json.dumps({"op": "watch"}) + "\n"); f.flush()
    for line in f:
        e = json.loads(line)
        say(k="event", event=e["event"], message=e.get("message"), digest=e.get("digest"))
def longs():
    # Lines too long that do not end, a byte at a time after the refusal: from it until the broker closes, it reads on.
    while True:
        s = socket.socket(socket.AF_UNIX)
        try:
            s.connect(os.environ["PLAYPEN_PASS_BROKER"])
            s.sendall(b"x" * (1 << 20))
            s.recv(4096)
            a = time.time()
            while True:
                s.send(b"x")
                time.sleep(0.02)
        except OSError:
            say(k="long", a=a)
        s.close()
def asks():
    # Each line of the file, on a connection of its own as soon as it is there.
    seen = 0
    while True:
        lines = open(sys.argv[3]).read().split("\n")[:-1]
        for i in range(seen, len(lines)):
            threading.Thread(target=one, args=(i, lines[i]), daemon=True).start()
        seen = len(lines)
        time.sleep(0.005)
def one(i, line):
    s, f = client()
    a = time.time()
    f.write(line + "\n"); f.flush()
    say(k="reply", i=i, a=a, v=json.loads(f.readline()))
if mode.startswith("long"):
    for _ in range(8): threading.Thread(target=longs, daemon=True).start()
if mode.startswith("events"): threading.Thread(target=watches, daemon=True).start()
threading.Thread(target=connects, daemon=True).start()
if "PLAYPEN_PASS_BROKER" in os.environ:
    threading.Thread(target=asks if "asks" in mode else spends, daemon=True).start()
time.sleep(60)
"#;

struct Case {
    name: &'static str,
    dir: PathBuf,
    pass: Pass,
    fuse: FusePass,
    /// In a case named `moved-`: the pass is given by a path through this.
    link: Option<FusePass>,
    child: Guard,
    /// When each connection reached the listener.
    reached: Arc<Mutex<Vec<f64>>>,
}

/// One line of the command's.
struct Said {
    t: f64,
    k: String,
    v: Value,
}

impl Case {
    /// Starts a run; `before` sets the first stall, before playpen reads.
    fn start(
        name: &'static str,
        valid_for: i64,
        extra: &[&str],
        before: impl Fn(&FusePass),
    ) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("pass-stuck-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["pass", "state"] {
            std::fs::create_dir_all(dir.join(d)).expect("mkdir");
            std::fs::set_permissions(dir.join(d), std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let reached = Arc::new(Mutex::new(Vec::new()));
        let r = Arc::clone(&reached);
        std::thread::spawn(move || {
            for c in listener.incoming() {
                if c.is_ok() {
                    r.lock().expect("reached").push(now());
                }
            }
        });
        let pass = Pass {
            port,
            owner: "Pat",
            revoked: false,
            ends: OffsetDateTime::now_utc() + time::Duration::seconds(valid_for),
        };
        let file = dir.join("pass/test.pass.toml");
        std::fs::write(&file, "").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let fuse = FusePass::mount(&file, &pass.text());
        let pasta = dir.join("pasta");
        std::fs::write(
            &pasta,
            format!("#!/bin/sh\nn=0\nprev=\nfor a in \"$@\"; do\n  if [ \"$prev\" = --map-host-loopback ]; then a={HOST}; fi\n  set -- \"$@\" \"$a\"; prev=$a; n=$((n+1))\ndone\nshift $n\nPATH=/usr/bin:/usr/sbin exec pasta \"$@\"\n"),
        )
        .expect("wrapper");
        std::fs::set_permissions(&pasta, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(dir.join("asks"), "").expect("write");
        let file_out = |n: &str| std::fs::File::create(dir.join(n)).expect("create");
        before(&fuse);
        let link = name.starts_with("moved-").then(|| {
            std::fs::create_dir(dir.join("via")).expect("mkdir");
            FusePass::link(&dir.join("via"), &dir.join("pass"))
        });
        let given = match link {
            Some(_) => dir.join("via/d/test.pass.toml"),
            None => file,
        };
        let mut cmd = Command::new(bin());
        cmd.arg("run")
            .arg("--pass")
            .arg(&given)
            .args(if name.starts_with("slow-") {
                &[][..]
            } else {
                &["--pass-recheck-ms", "200"][..]
            })
            .arg("--report")
            .arg(dir.join("report.json"))
            .args(extra)
            .args(["--", "python3", "-I", "-c", JOB, &port.to_string()])
            .arg(name)
            .arg(dir.join("asks"))
            .env("XDG_STATE_HOME", dir.join("state"))
            .env("PLAYPEN_PASTA", &pasta)
            .stdin(Stdio::null())
            .stdout(file_out("out"))
            .stderr(file_out("err"));
        let child = Guard::spawn(&mut cmd).expect("spawn playpen");
        for f in [Some(&fuse), link.as_ref()].into_iter().flatten() {
            f.playpen(child.id());
        }
        Self {
            name,
            dir,
            pass,
            fuse,
            link,
            child,
            reached,
        }
    }

    fn read(&self, f: &str) -> String {
        std::fs::read_to_string(self.dir.join(f)).unwrap_or_default()
    }

    fn said(&self) -> Vec<Said> {
        self.read("out")
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .map(|v| Said {
                t: v["t"].as_f64().unwrap_or(0.0),
                k: v["k"].as_str().unwrap_or("").to_owned(),
                v,
            })
            .collect()
    }

    /// Waits until the command has connected, and spent if `spends`, 5 times.
    /// A refused spend does not count: the run may have ended (h1 of
    /// bn-2ssq, on a slow host).
    fn running(&mut self, spends: bool) {
        let end = Instant::now() + Duration::from_secs(40);
        loop {
            let net = self.reached.lock().expect("reached").len();
            let spent = (self.said().iter())
                .filter(|s| s.k == "spend" && s.v["result"] == "allowed")
                .count();
            if net >= 5 && (!spends || spent >= 5) {
                return;
            }
            assert!(
                Instant::now() < end && self.child.try_wait().expect("wait").is_none(),
                "{}: never got going: {}\n{}",
                self.name,
                self.read("err"),
                self.read("out")
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits until `done`, for at most 20 s and only while the run goes on;
    /// else fails, saying what there was instead of `what`.
    fn wait_for(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(20);
        while !done(self) {
            let ended = self.child.try_wait().expect("wait");
            if ended.is_none() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let mut asked: Vec<(Who, usize, usize)> = Vec::new();
            for a in self.fuse.asked() {
                match asked.iter_mut().find(|x| x.0 == a.who) {
                    Some(x) => {
                        x.1 += 1;
                        x.2 += usize::from(a.held);
                    }
                    None => asked.push((a.who, 1, usize::from(a.held))),
                }
            }
            let lock = std::fs::File::open(self.dir.join("pass/test.pass.toml.ledger"))
                .map(|f| f.try_lock_shared().is_err());
            let said = self.said();
            let spends: Vec<_> = (said.iter().filter(|s| s.k == "spend"))
                .map(|s| s.v["code"].as_str().or_else(|| s.v["result"].as_str()))
                .collect();
            panic!(
                "{}: not {what}: {}\n  reads of the pass (who, asked, held): {asked:?}\n  the ledger is locked: {lock:?}\n  spends: {spends:?}\n{}",
                self.name,
                ended.map_or_else(
                    || "20 s went by".to_owned(),
                    |st| format!("the run ended, {st}")
                ),
                self.read("err")
            );
        }
    }

    /// Waits until a read of the pass is held.
    fn held(&mut self, whose: &str) {
        self.wait_for(&format!("a read held of {whose}"), |c| c.fuse.held() > 0);
    }

    /// Ends the run now: playpen, and nobody else, reads a pass with another
    /// owner. The broker learns of it by playpen's stop only. A time given
    /// at the start (`--until`) would come too early on a slow host.
    fn end_the_run(&self) {
        let text = Pass {
            owner: "Mallory",
            ..self.pass.clone()
        }
        .text();
        self.fuse.set_for(Who::Playpen, Some(&text));
    }

    /// The broker's PID: playpen's child with a `watch` thread, or, before
    /// it has one, the one whose first read is held.
    fn broker(&self) -> Option<i32> {
        if let Some(a) = self
            .fuse
            .asked()
            .into_iter()
            .find(|a| a.held && a.who == Who::BrokerMain)
        {
            return Some(a.tid);
        }
        let me = self.child.id();
        std::fs::read_to_string(format!("/proc/{me}/task/{me}/children"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|p| p.parse().ok())
            .find(|p| threads(*p).iter().any(|t| t.contains(" watch ")))
    }

    /// Waits up to `limit` for playpen to exit.
    fn exits(&mut self, limit: Duration) -> Option<i32> {
        let end = Instant::now() + limit;
        loop {
            if let Some(st) = self.child.try_wait().expect("wait") {
                return Some(st.code().unwrap_or(-1));
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The times after `from` of the last of: a connection reached, and a
    /// spend allowed; and how many of each came after it.
    fn after(&self, from: f64) -> (Vec<f64>, Vec<f64>) {
        let net = self
            .reached
            .lock()
            .expect("reached")
            .iter()
            .filter(|t| **t > from)
            .map(|t| t - from)
            .collect();
        let spent = self
            .said()
            .iter()
            .filter(|s| s.k == "spend" && s.v["result"] == "allowed" && s.t > from)
            .map(|s| s.t - from)
            .collect();
        (net, spent)
    }

    /// Prints what happened since `from`.
    fn show(&self, from: f64, what: &str) {
        let (net, spent) = self.after(from);
        let last = |v: &[f64]| {
            v.last()
                .map_or_else(|| "-".to_owned(), |t| format!("{t:.2} s"))
        };
        let mut answers: Vec<(String, usize, f64)> = Vec::new();
        for s in self.said().iter().filter(|s| s.k == "spend" && s.t > from) {
            let k = format!("{} {}", s.v["result"], s.v["code"]);
            match answers.iter_mut().find(|a| a.0 == k) {
                Some(a) => {
                    a.1 += 1;
                    a.2 = s.t - from;
                }
                None => answers.push((k, 1, s.t - from)),
            }
        }
        say(&format!(
            "OBS {}: {what}\n  connections reached the listener: {}, last {}\n  spends allowed: {}, last {}\n  spend answers (count, last): {answers:?}",
            self.name,
            net.len(),
            last(&net),
            spent.len(),
            last(&spent),
        ));
        say(&format!(
            "  playpen's threads: {:?}\n  broker's threads: {:?}",
            threads(i32::try_from(self.child.id()).expect("pid")),
            self.broker().map(threads)
        ));
        let report: Value = serde_json::from_str(&self.read("report.json")).unwrap_or_default();
        say(&format!(
            "  report: outcome {} stopped_by_pass {} stopped_by_until {} broker {}\n  stderr:\n{}",
            report["outcome"],
            report["stopped_by_pass"],
            report["stopped_by_until"],
            report["pass"]["broker"]["activity"],
            self.read("err")
        ));
    }

    /// The rule: the run ended in time, and nothing was reached or recorded
    /// late. `code` is playpen's exit, if it had ended.
    fn ended_in_time(&self, from: f64, code: Option<i32>) {
        let (net, spent) = self.after(from);
        assert!(
            code.is_some_and(|c| c != 0),
            "{}: playpen had not ended the run (exit {code:?})",
            self.name
        );
        for (what, at) in [("a connection", net), ("a spend", spent)] {
            assert!(
                at.last().is_none_or(|t| *t < REACHES_WITHIN),
                "{}: {what} {:?} s after the stall",
                self.name,
                at.last()
            );
        }
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        // Before the guard waits for what a held read keeps alive.
        self.fuse.end();
        if let Some(l) = &self.link {
            l.end();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Only the broker's re-read stalls; playpen's sees another owner and stops
/// the run, and tells the broker so. The broker must not record a spend
/// after that, though the command goes on for its grace.
#[test]
fn a_broker_whose_re_read_stalls_takes_no_spend_once_told_to_stop() {
    require!();
    let mut c = Case::start("told", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let from = now();
    c.fuse.stall(|a| a.who == Who::BrokerWatch);
    // Until the watch thread waits, so that it did not see the edit.
    c.held("the broker's re-read");
    c.fuse.set(
        &Pass {
            owner: "Mallory",
            ..c.pass.clone()
        }
        .text(),
    );
    let edited = now();
    let code = c.exits(WATCHED);
    c.show(from, &format!("exit {code:?}"));
    c.ended_in_time(from, code);
    let report: Value = serde_json::from_str(&c.read("report.json")).unwrap_or_default();
    assert!(
        report["pass"]["broker"]["activity"]["recorded"].is_u64(),
        "the broker did not say what it did: {}",
        report["pass"]["broker"]
    );
    // playpen reads every 0.2 s; its stop line is out well within 1 s.
    let (_, late) = c.after(edited + 1.0);
    assert!(
        late.is_empty(),
        "{} spends were recorded more than 1 s after the edit playpen stops for, the last {:.2} s after",
        late.len(),
        late.last().map_or(0.0, |t| t + 1.0)
    );
}

/// A spend whose own read stalls (the `last` one of its reads or the
/// first), while the pass ends by `how`; the read is then answered with
/// what the file held when it was asked for.
fn spend_in_flight(name: &'static str, last: bool, valid_for: i64, revoke: bool) {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(true);
    if !revoke {
        // A harmless edit; from now, not from before a start of unknown length.
        c.pass.ends = OffsetDateTime::now_utc() + time::Duration::seconds(valid_for);
        c.fuse.set(&c.pass.text());
        // Until a whole re-read has judged it (four loads: the one under
        // way, and one more), so that it is the expiry that refuses.
        let was = c.re_read_loads().len();
        c.wait_for("a re-read of the new end", |c| {
            c.re_read_loads().len() >= was + 4
        });
    }
    // How many reads one spend makes: between two of its `offset 0`, by
    // thread, a load reads to the end; a spend loads twice.
    let conn: Vec<_> = c
        .fuse
        .asked()
        .into_iter()
        .filter(|a| a.who == Who::BrokerConn)
        .collect();
    let per_load = conn
        .iter()
        .skip(1)
        .position(|a| a.offset == 0)
        .map_or(1, |n| n + 1);
    let spends = c.said().iter().filter(|s| s.k == "spend").count();
    say(&format!(
        "OBS {name}: {} reads for about {spends} spends, {per_load} a load",
        conn.len()
    ));
    let mut loads = 0_usize;
    // Even loads from the start of the run are a spend's first.
    let done = conn.iter().filter(|a| a.offset == 0).count();
    let mut hit = false;
    c.fuse.stall(move |a| {
        if hit {
            return a.who != Who::BrokerConn;
        }
        if a.who != Who::BrokerConn || a.offset != 0 {
            return false;
        }
        loads += 1;
        let second = (done + loads).is_multiple_of(2);
        hit = second == last;
        hit
    });
    c.held("a spend");
    let from = now();
    let before = c.said().iter().filter(|s| s.k == "spend").count();
    if revoke {
        c.fuse.set(
            &Pass {
                revoked: true,
                ..c.pass.clone()
            }
            .text(),
        );
        std::thread::sleep(Duration::from_secs(2));
    } else {
        let left = c.pass.ends - OffsetDateTime::now_utc();
        std::thread::sleep(
            Duration::try_from(left).unwrap_or_default() + Duration::from_millis(1500),
        );
    }
    say(&format!(
        "OBS {name}: released {:.2} s after the stall",
        now() - from
    ));
    let ledger = c.dir.join("pass/test.pass.toml.ledger");
    let lines = |p: &Path| {
        std::fs::read_to_string(p)
            .unwrap_or_default()
            .lines()
            .count()
    };
    let was = lines(&ledger);
    c.fuse.release(true);
    std::thread::sleep(Duration::from_millis(700));
    let grew = lines(&ledger) - was;
    let answer = c
        .said()
        .into_iter()
        .filter(|s| s.k == "spend")
        .nth(before)
        .map(|s| s.v);
    say(&format!(
        "OBS {name}: the held spend was answered {answer:?}; the ledger grew by {grew} lines"
    ));
    let code = c.exits(WATCHED);
    c.show(from, &format!("exit {code:?}"));
    assert_eq!(grew, 0, "{name}: a spend was recorded after the pass ended");
}

#[test]
fn a_spend_held_at_its_first_read_across_the_expiry_is_not_recorded() {
    require!();
    spend_in_flight("inflight-exp1", false, 9, false);
}

#[test]
fn a_spend_held_at_its_last_read_across_the_expiry_is_not_recorded() {
    require!();
    spend_in_flight("inflight-exp2", true, 9, false);
}

#[test]
fn a_spend_held_at_its_first_read_across_a_revocation_is_not_recorded() {
    require!();
    spend_in_flight("inflight-rev1", false, 3600, true);
}

#[test]
fn a_spend_held_at_its_last_read_across_a_revocation_is_not_recorded() {
    require!();
    spend_in_flight("inflight-rev2", true, 3600, true);
}

/// The server itself: a held read waits, and is answered once released.
#[test]
fn the_server_holds_a_read_until_it_is_released() {
    require!();
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pass-stuck-self-{}", std::process::id()));
    std::fs::write(&file, "").expect("write");
    let f = FusePass::mount(&file, "old\n");
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "old\n");
    f.stall(|_| true);
    let at = file.clone();
    let t = std::thread::spawn(move || {
        let mut s = String::new();
        std::fs::File::open(at)
            .and_then(|mut f| f.read_to_string(&mut s))
            .map(|_| s)
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(!t.is_finished(), "the read was not held");
    f.set("new\n");
    f.release(true);
    assert_eq!(t.join().expect("join").expect("read"), "old\n");
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "new\n");
    drop(f);
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "");
    let _ = std::fs::remove_file(&file);
}

/// Only a spend's own read stalls, the one hallpass makes under the
/// ledger's lock, and the run ends, for a reason only playpen sees:
/// playpen leaves the broker, which `SIGKILL` cannot end while the read
/// waits. Once the read is answered, with a pass that allows the spend, the
/// broker must end without recording it. Says who holds the ledger's lock
/// meanwhile.
#[test]
fn a_broker_left_in_a_spends_read_records_nothing_once_it_is_answered() {
    require!();
    let mut c = Case::start("left", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let ledger = c.dir.join("pass/test.pass.toml.ledger");
    let file = std::fs::File::open(&ledger).expect("the ledger");
    let locked = move || file.try_lock_shared().is_err() || file.unlock().is_err();
    // The spend's second load of the pass: hallpass holds the lock then.
    let own = std::fs::File::open(&ledger).expect("the ledger");
    c.fuse.stall(move |a| {
        a.who == Who::BrokerConn && (own.try_lock_shared().is_err() || own.unlock().is_err())
    });
    c.held("a spend, under the ledger's lock");
    let broker = c.broker().expect("the broker");
    let from = now();
    let during = locked();
    c.end_the_run();
    let code = c.exits(WATCHED);
    let took = now() - from;
    c.show(from, &format!("exit {code:?} {took:.2} s after the stall"));
    let was = std::fs::read(&ledger).expect("the ledger");
    let (left, after) = (threads(broker), locked());
    c.fuse.release(true);
    std::thread::sleep(Duration::from_secs(1));
    let grew = std::fs::read(&ledger).expect("the ledger").len() - was.len();
    say(&format!(
        "OBS left: ledger locked during the stall {during}; after playpen's exit the broker's threads {left:?}, ledger locked {after}; 1 s after the answer: {:?}, locked {}, ledger grew {grew} bytes",
        threads(broker),
        locked()
    ));
    assert!(code.is_some(), "playpen did not exit");
    assert!(!left.is_empty(), "the broker was not left");
    assert_eq!(
        grew, 0,
        "a spend was recorded after playpen had ended the run"
    );
}

/// The codes and results of the spends answered after `from`, in order.
fn answers(c: &Case, from: f64) -> Vec<(f64, String)> {
    c.said()
        .iter()
        .filter(|s| s.k == "spend" && s.t > from)
        .map(|s| {
            let what = s.v["code"].as_str().or_else(|| s.v["result"].as_str());
            (s.t - from, what.unwrap_or("?").to_owned())
        })
        .collect()
}

/// [`answers`], of at least the `least` time after `from`, and until there
/// are `n` or 20 s have gone by: a spend can take 0.6 s on a busy host.
fn answers_of(c: &Case, from: f64, least: f64, n: usize) -> Vec<(f64, String)> {
    let end = Instant::now() + Duration::from_secs(20);
    std::thread::sleep(Duration::from_secs_f64((from + least - now()).max(0.0)));
    while answers(c, from).len() < n && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    answers(c, from)
}

/// Waits until a spend answered after `from` is `what`; how long after.
fn answered(c: &Case, from: f64, what: &str, limit: f64) -> f64 {
    loop {
        if let Some((t, _)) = answers(c, from).iter().find(|a| a.1 == what) {
            return *t;
        }
        assert!(
            now() - from < limit,
            "{}: no spend was {what} within {limit} s: {:?}",
            c.name,
            answers(c, from).last()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The broker's re-read stalls, playpen's does not, so the run goes on:
/// spends are refused once the last good re-read began 7 s ago, with no
/// thread of the broker's able to act, and go on once one is answered.
#[test]
fn a_stale_re_read_refuses_every_spend_until_one_is_answered() {
    require!();
    let mut c = Case::start("stale", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let from = now();
    c.fuse.stall(|a| a.who == Who::BrokerWatch);
    let at = answered(&c, from, "pass-stale", 10.0);
    std::thread::sleep(Duration::from_secs(2));
    let seen = answers(&c, from);
    let late = seen.iter().filter(|a| a.0 > at && a.1 != "pass-stale");
    assert_eq!(late.count(), 0, "a spend was not refused: {seen:?}");
    assert!(
        (6.0..8.0).contains(&at),
        "refused {at:.2} s after the stall"
    );
    let released = now();
    c.fuse.release(false);
    let back = answered(&c, released, "allowed", 3.0);
    say(&format!(
        "OBS stale: refused {at:.2} s after the stall, allowed again {back:.2} s after the answer"
    ));
    std::thread::sleep(Duration::from_secs(1));
    // Five more, however slow the host is.
    let end = Instant::now() + Duration::from_secs(20);
    while answers(&c, released + back).len() < 5 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let after = answers(&c, released + back);
    assert!(
        after.len() >= 5 && after.iter().all(|a| a.1 == "allowed"),
        "{after:?}"
    );
}

/// A re-read that begins, stalls past the 7 s and is then answered, with the
/// pass as it was: it says what the pass was when it began, so it must not
/// make a spend rely on it for 7 s more. The next re-read is held, so
/// nothing else can.
#[test]
fn a_re_read_answered_late_does_not_make_the_pass_fresh() {
    require!();
    let mut c = Case::start("slow-answer", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    stall_first_reads(&c);
    c.held("the broker's re-read");
    let began = now();
    answered(&c, began, "pass-stale", 10.0);
    std::thread::sleep(Duration::from_secs_f64((began + 8.0 - now()).max(0.0)));
    let first = c.fuse.asked().iter().filter(|a| a.held).count();
    let late = now();
    c.fuse.answer_held(true);
    // The re-read after it has begun: the late one is done.
    while c.fuse.asked().iter().filter(|a| a.held).count() == first {
        assert!(now() - late < 5.0, "no re-read after the late one");
        std::thread::sleep(Duration::from_millis(5));
    }
    let done = now();
    let seen = answers_of(&c, done, 3.0, 3);
    say(&format!(
        "OBS slow-answer: answered after {:.2} s; then {seen:?}",
        late - began
    ));
    assert!(
        seen.len() >= 3 && seen.iter().all(|a| a.1 == "pass-stale"),
        "{seen:?}"
    );
    let released = now();
    c.fuse.release(false);
    answered(&c, released, "allowed", 3.0);
}

/// The broker alone sees a pass that ends its spends, and then the good one
/// again; playpen never does, so the run goes on. The broker's re-read finds
/// the pass good (its `pass` event), and every spend is still refused, with
/// the code of the first finding.
fn lasting(name: &'static str, code: &str, event: &str, bad: impl Fn(&Pass) -> String) {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let from = now();
    c.fuse.set_for(Who::BrokerWatch, Some(&bad(&c.pass)));
    answered(&c, from, code, 10.0);
    let restored = now();
    c.fuse.set_for(Who::BrokerWatch, None);
    let events = |c: &Case| -> Vec<String> {
        (c.said().iter())
            .filter(|s| s.k == "event" && s.v["event"] != "current")
            .map(|s| s.v["event"].as_str().unwrap_or("?").to_owned())
            .collect()
    };
    while events(&c).last().is_none_or(|e| e != "pass") {
        assert!(now() - restored < 10.0, "{:?}", events(&c));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(events(&c), [event, "pass"]);
    let good = now();
    let seen = answers_of(&c, good, 2.0, 5);
    say(&format!("OBS {name}: after the good re-read: {seen:?}"));
    assert!(
        seen.len() >= 5 && seen.iter().all(|a| a.1 == code),
        "{seen:?}"
    );
    assert_eq!(c.child.try_wait().expect("wait"), None, "the run ended");
}

#[test]
fn a_good_re_read_does_not_clear_narrowed() {
    require!();
    lasting("events-narrowed", "narrowed", "narrowed", |p| {
        p.text().replace("label = \"web\"", "label = \"other\"")
    });
}

#[test]
fn a_good_re_read_does_not_clear_revoked() {
    require!();
    lasting("events-revoked", "revoked", "revoked", |p| {
        Pass {
            revoked: true,
            ..p.clone()
        }
        .text()
    });
}

#[test]
fn a_good_re_read_does_not_clear_pass_unreadable() {
    require!();
    lasting("events-unreadable", "pass-unreadable", "unreadable", |_| {
        "not a pass".to_owned()
    });
}

/// The broker is stopped (SIGSTOP) for longer than a re-read lasts. With
/// `stall`, its re-reads stall once it goes on: it must refuse until one is
/// answered. Without, it re-reads at once and refuses nothing.
fn stopped_broker(name: &'static str, stall: bool) {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let broker = nix::unistd::Pid::from_raw(c.broker().expect("the broker"));
    let signal = |s| nix::sys::signal::kill(broker, s).expect("signal");
    signal(nix::sys::signal::Signal::SIGSTOP);
    std::thread::sleep(Duration::from_secs(9));
    if stall {
        c.fuse.stall(|a| a.who == Who::BrokerWatch);
    }
    let from = now();
    signal(nix::sys::signal::Signal::SIGCONT);
    let seen = answers_of(&c, from, 2.0, if stall { 2 } else { 5 });
    say(&format!("OBS {name}: after SIGCONT: {seen:?}"));
    if stall {
        // The spend it was stopped in, already past its check, may finish.
        assert!(
            seen.len() >= 2 && seen[1..].iter().all(|a| a.1 == "pass-stale"),
            "{seen:?}"
        );
        let released = now();
        c.fuse.release(false);
        answered(&c, released, "allowed", 3.0);
    } else {
        assert!(
            seen.len() >= 5 && seen.iter().all(|a| a.1 == "allowed"),
            "{seen:?}"
        );
    }
}

#[test]
fn a_broker_that_wakes_stale_refuses_until_it_has_re_read() {
    require!();
    stopped_broker("woke-stalled", true);
}

#[test]
fn a_broker_that_wakes_and_can_re_read_refuses_nothing() {
    require!();
    stopped_broker("woke-answered", false);
}

/// From now on holds the first read of each of the broker's re-reads, and
/// only that. The run re-reads at playpen's own interval (a case named
/// `slow-`), so that the pause between two re-reads shows. How many reads
/// one re-read makes.
fn stall_first_reads(c: &Case) -> usize {
    // How many reads one re-read makes: those between two pauses.
    let end = Instant::now() + Duration::from_secs(60);
    let per_re_read = loop {
        let at: Vec<Instant> = (c.fuse.asked().iter())
            .filter(|a| a.who == Who::BrokerWatch)
            .map(|a| a.at)
            .collect();
        let starts: Vec<usize> = (1..at.len())
            .filter(|i| at[*i] - at[i - 1] > Duration::from_secs(1))
            .collect();
        if let [.., a, b] = starts[..] {
            break b - a;
        }
        assert!(
            Instant::now() < end,
            "{}: no two pauses between re-reads in 60 s: {} reads, pauses after {starts:?}",
            c.name,
            at.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // Between two re-reads: the next read is the first of one.
    std::thread::sleep(Duration::from_millis(500));
    let mut reads = 0;
    c.fuse.stall(move |a| {
        let first = a.who == Who::BrokerWatch && reads % per_re_read == 0;
        reads += usize::from(a.who == Who::BrokerWatch);
        first
    });
    per_re_read
}

/// Every re-read of the broker's takes 2.5 s, at playpen's own interval:
/// it answers, so no spend is refused.
#[test]
fn a_slow_re_read_that_answers_refuses_nothing() {
    require!();
    let mut c = Case::start("slow-reads", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let per_re_read = stall_first_reads(&c);
    let from = now();
    let mut slow = Vec::new();
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if c.fuse.held() == 0 {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }
        let began = now() - from;
        std::thread::sleep(Duration::from_millis(2500));
        slow.push((began, now() - from));
        c.fuse.answer_held(false);
    }
    let seen = answers(&c, from);
    say(&format!(
        "OBS slow-reads: {} re-reads of 2.5 s ({per_re_read} reads each); {} spends answered",
        slow.len(),
        seen.len()
    ));
    // One after the other: 2.5 s each, with no pause between.
    assert!(slow.len() >= 7, "only {} re-reads", slow.len());
    assert!(
        seen.iter().all(|a| a.1 == "allowed"),
        "{:?}",
        seen.iter().find(|a| a.1 != "allowed")
    );
    // Spends went on during each of them.
    for (began, ended) in slow {
        assert!(
            seen.iter().any(|a| a.0 > began && a.0 < ended),
            "no spend was answered from {began:.2} s to {ended:.2} s"
        );
    }
}

/// playpen sees an edit that stops the run before the broker does, whose
/// re-read is held for `held` after that. The watcher's events.
fn stop_events(name: &'static str, held: Duration) -> Vec<(String, String)> {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(true);
    c.fuse.stall(|a| a.who == Who::BrokerWatch);
    c.held("the broker's re-read");
    c.fuse.set(
        &Pass {
            owner: "Mallory",
            ..c.pass.clone()
        }
        .text(),
    );
    let end = Instant::now() + Duration::from_secs(10);
    while !c.read("err").contains("sending SIGTERM") {
        assert!(Instant::now() < end, "playpen did not stop the command");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(held);
    c.fuse.release(false);
    assert!(c.exits(WATCHED).is_some());
    let events = c
        .said()
        .iter()
        .filter(|s| s.k == "event" && s.v["event"] != "current")
        .map(|s| {
            let of = |k: &str| s.v[k].as_str().unwrap_or_default().to_owned();
            (of("event"), of("message"))
        })
        .collect();
    say(&format!("OBS {name}: {events:?}"));
    events
}

/// The order clients have had since the broker's first release.
#[test]
fn a_re_read_that_answers_sends_its_event_before_stopping() {
    require!();
    let e = stop_events("events-answered", Duration::from_millis(100));
    let kinds: Vec<&str> = e.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(kinds, ["narrowed", "stopping"], "{e:?}");
    assert!(e.iter().all(|e| e.1.contains("owner changed")), "{e:?}");
}

/// One that does not is not waited for: `stopping` says why, and the
/// re-read's event follows if it is answered.
#[test]
fn a_re_read_that_stalls_does_not_hold_the_stopping_event() {
    require!();
    let e = stop_events("events-stalled", Duration::from_millis(1500));
    let kinds: Vec<&str> = e.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(kinds, ["stopping", "narrowed"], "{e:?}");
    assert!(e.iter().all(|e| e.1.contains("owner changed")), "{e:?}");
}

/// The time `secs` from now, as `--until` takes it.
fn until(secs: i64) -> String {
    (OffsetDateTime::now_utc() + time::Duration::seconds(secs))
        .replace_nanosecond(0)
        .expect("a time")
        .format(&Rfc3339)
        .expect("a time")
}

/// Waits until playpen says it stops the command.
fn stopped(c: &Case) {
    let end = Instant::now() + Duration::from_secs(15);
    while !c.read("err").contains("sending SIGTERM") {
        assert!(Instant::now() < end, "playpen did not stop the command");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A spend is past the broker's first look, in the check that the pass's
/// path still leads to its directory, when the filesystem that path goes
/// through stops answering, and the stop arrives. Answered, the check finds
/// nothing wrong; the spend, whose request is only then prepared, must still
/// be refused as it is handed to hallpass.
fn stop_before_the_handover(name: &'static str) {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(true);
    c.link
        .as_ref()
        .expect("the link")
        .stall(|a| a.who == Who::BrokerConn);
    c.wait_for("a lookup held of a spend", |c| {
        c.link.as_ref().is_some_and(|l| l.held() > 0)
    });
    let held = now();
    let ledger = c.dir.join("pass/test.pass.toml.ledger");
    let before = std::fs::read(&ledger).expect("the ledger");
    c.end_the_run();
    stopped(&c);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(answers(&c, held), [], "a spend was answered meanwhile");
    c.link.as_ref().expect("the link").release(false);
    assert!(c.exits(WATCHED).is_some());
    let seen = answers(&c, held);
    say(&format!("OBS {name}: {seen:?}"));
    assert!(
        !seen.is_empty() && seen.iter().all(|a| a.1 == "stopping"),
        "{seen:?}"
    );
    assert_eq!(std::fs::read(&ledger).expect("the ledger"), before);
}

#[test]
fn a_stop_before_the_handover_refuses_a_block_spend() {
    require!();
    stop_before_the_handover("moved-block");
}

#[test]
fn a_stop_before_the_handover_refuses_a_referenced_spend() {
    require!();
    stop_before_the_handover("moved-referenced");
}

#[test]
fn a_stop_before_the_handover_refuses_a_batch() {
    require!();
    stop_before_the_handover("moved-batch");
}

/// Connections whose too long line the broker is still reading (bn-1s6n,
/// 1 s each) when the stop arrives do not hold it up: each spend asked for
/// after it is refused, and the broker ends in time and says what it did.
#[test]
fn a_stop_does_not_wait_for_a_line_too_long_being_read() {
    require!();
    let mut c = Case::start(
        "long-stop",
        3600,
        &["--pass-broker", "--until", &until(8)],
        |_| {},
    );
    c.running(true);
    stopped(&c);
    let stop = now();
    std::thread::sleep(Duration::from_millis(1500));
    let seen = answers(&c, stop);
    let said = c.said();
    let reading = said
        .iter()
        .filter(|s| s.k == "long" && s.v["a"].as_f64().is_some_and(|a| a < stop) && s.t > stop)
        .count();
    say(&format!(
        "OBS long-stop: {reading} being read at the stop; {seen:?}"
    ));
    assert!(reading > 0, "no line was being read at the stop");
    // The first may have been asked for before the stop.
    assert!(
        seen.len() >= 5 && seen[1..].iter().all(|a| a.1 == "stopping"),
        "{seen:?}"
    );
    assert!(c.exits(WATCHED).is_some());
    let report: Value = serde_json::from_str(&c.read("report.json")).unwrap_or_default();
    assert!(
        report["pass"]["broker"]["activity"]["recorded"].is_u64(),
        "{}",
        report["pass"]["broker"]
    );
}

/// A spend-batch hallpass has begun when the stop arrives (its read under
/// the ledger's lock is held): once answered it is recorded whole, as one
/// ledger line, and its client is told so. The batches after the stop are
/// refused whole.
#[test]
fn a_batch_in_progress_at_the_stop_is_recorded_whole_and_none_after_it() {
    require!();
    let mut c = Case::start("batch-stop", 3600, &["--pass-broker"], |_| {});
    c.running(true);
    let ledger = c.dir.join("pass/test.pass.toml.ledger");
    let own = std::fs::File::open(&ledger).expect("the ledger");
    c.fuse.stall(move |a| {
        a.who == Who::BrokerConn && (own.try_lock_shared().is_err() || own.unlock().is_err())
    });
    c.held("a spend, under the ledger's lock");
    let held = now();
    let before = std::fs::read_to_string(&ledger).expect("the ledger");
    c.end_the_run();
    stopped(&c);
    std::thread::sleep(Duration::from_millis(800));
    c.fuse.release(true);
    assert!(c.exits(WATCHED).is_some());
    let after = std::fs::read_to_string(&ledger).expect("the ledger");
    let new: Vec<&str> = after
        .strip_prefix(before.as_str())
        .expect("only appended to")
        .lines()
        .collect();
    let replies: Vec<Value> = c
        .said()
        .into_iter()
        .filter(|s| s.k == "spend" && s.t > held)
        .map(|s| s.v)
        .collect();
    say(&format!(
        "OBS batch: {} ledger lines after the stop; replies {replies:?}",
        new.len()
    ));
    assert_eq!(new.len(), 1, "{new:?}");
    assert_eq!(new[0].matches("\"caller_ref\"").count(), 5, "{}", new[0]);
    assert_eq!(replies[0]["result"], "allowed", "{}", replies[0]);
    assert_eq!(replies[0]["units"], 5, "{}", replies[0]);
    assert!(replies.len() > 3, "no batch was tried after the stop");
    for r in &replies[1..] {
        assert_eq!(r["code"], "stopping", "{r}");
        assert_eq!(
            (&r["committed"], &r["units"]),
            (&0.into(), &0.into()),
            "{r}"
        );
    }
}

/// A reply to a line of [`Case::ask`]: when it was asked and answered.
struct Reply {
    asked: f64,
    at: f64,
    v: Value,
}

impl Reply {
    /// The refusal's code, or the result.
    fn code(&self) -> &str {
        (self.v["refusal"]["code"].as_str())
            .or_else(|| self.v["result"].as_str())
            .unwrap_or("?")
    }
}

/// For a case named `asks`: it spends only what the test asks for.
impl Case {
    /// Has the command send each of `requests` at once, each on a
    /// connection of its own; the number of the first.
    fn send(&self, requests: &[Value]) -> usize {
        let path = self.dir.join("asks");
        let mut text = std::fs::read_to_string(&path).expect("asks");
        let first = text.lines().count();
        for r in requests {
            text = format!("{text}{r}\n");
        }
        // Whole at once: the command reads it meanwhile.
        std::fs::write(self.dir.join("asks.new"), &text).expect("write");
        std::fs::rename(self.dir.join("asks.new"), &path).expect("rename");
        first
    }

    /// The replies there are to requests `first..first + n`, in order.
    fn replies(&self, first: usize, n: usize) -> Vec<Reply> {
        let mut all: Vec<_> = (self.said().into_iter())
            .filter(|s| s.k == "reply")
            .filter_map(|s| {
                let i = usize::try_from(s.v["i"].as_u64()?).ok()?;
                let reply = Reply {
                    asked: s.v["a"].as_f64()?,
                    at: s.t,
                    v: s.v["v"].clone(),
                };
                (first..first + n).contains(&i).then_some((i, reply))
            })
            .collect();
        all.sort_by_key(|r| r.0);
        all.into_iter().map(|r| r.1).collect()
    }

    /// Waits for all of them.
    fn replied(&self, first: usize, n: usize) -> Vec<Reply> {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let got = self.replies(first, n);
            if got.len() == n {
                return got;
            }
            assert!(
                Instant::now() < end,
                "{}: {} of {n} answered: {}\n{}",
                self.name,
                got.len(),
                self.read("err"),
                self.read("out")
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn ask(&self, request: &Value) -> Reply {
        let first = self.send(std::slice::from_ref(request));
        self.replied(first, 1).remove(0)
    }

    fn ledger(&self) -> String {
        self.read("pass/test.pass.toml.ledger")
    }

    /// When each of the broker's re-reads' loads began: two a re-read, one
    /// by hallpass and one for the text.
    fn re_read_loads(&self) -> Vec<Instant> {
        (self.fuse.asked().iter())
            .filter(|a| a.who == Who::BrokerWatch && a.offset == 0)
            .map(|a| a.at)
            .collect()
    }

    /// How many of them began before the last read of the pass for a client.
    fn loads_until_decided(&self) -> usize {
        let asked = self.fuse.asked();
        let last = asked.iter().rfind(|a| a.who == Who::BrokerConn);
        let decided = last.expect("a spend's read").at;
        (self.re_read_loads().iter())
            .filter(|at| **at < decided)
            .count()
    }

    /// Returns just after one of the broker's own re-reads, 2 s before the
    /// next (the case's name starts with `slow-`), with playpen's re-reads
    /// held: what follows within that time is the broker's answer to a
    /// spend and nothing else's. Those held before are answered first:
    /// playpen pauses the command when one takes 5 s.
    fn just_re_read(&self) -> Unjudged {
        self.fuse.release(false);
        let was = self.re_read_loads().len();
        let end = Instant::now() + Duration::from_secs(20);
        while self.re_read_loads().len() < was + 2 {
            assert!(Instant::now() < end, "{}: no re-read", self.name);
            std::thread::sleep(Duration::from_millis(2));
        }
        self.fuse.stall(|a| a.who == Who::Playpen);
        std::thread::sleep(Duration::from_millis(100));
        let loads = self.re_read_loads();
        Unjudged {
            at: loads[was],
            loads: loads.len(),
        }
    }
}

/// The broker's own last re-read, and how many loads there were by then.
struct Unjudged {
    at: Instant,
    loads: usize,
}

impl Unjudged {
    /// Fails unless its next one was still to come when a spend that is
    /// recorded was decided: at the last read of the pass for a client. To
    /// record it takes as long as the disk does.
    fn still_when_decided(&self, c: &Case) {
        let asked = c.fuse.asked();
        let last = asked.iter().rfind(|a| a.who == Who::BrokerConn);
        let decided = last.expect("a spend's read").at;
        Self::within(decided.saturating_duration_since(self.at));
    }

    /// Fails unless its next one is still to come.
    fn still(&self) {
        Self::within(self.at.elapsed());
    }

    fn within(ago: Duration) {
        assert!(
            ago < Duration::from_millis(1900),
            "proves nothing: the broker's own re-read came meanwhile ({ago:?}); is the host busy?"
        );
    }
}

const OPS: [&str; 3] = ["block", "referenced", "batch"];

/// A spend of the operation `op`, which names no target.
fn request(op: &str, r: &str) -> Value {
    use serde_json::json;
    match op {
        "block" => json!({"op": "block-spend", "counter": "calls"}),
        "dry" => json!({"op": "block-spend", "counter": "calls", "dry_run": true}),
        "referenced" => json!({
            "op": "referenced-spend", "charges": [{"counter": "calls", "n": 1}],
            "caller_ref": r, "require_new_ref": true,
        }),
        "batch" => json!({
            "op": "spend-batch", "counter": "calls",
            "units": (0..3).map(|i| json!({"caller_ref": format!("{r}-{i}")})).collect::<Vec<_>>(),
        }),
        _ => panic!("{op}"),
    }
}

fn with_digest(mut request: Value, text: &str) -> Value {
    request["digest"] = digest_of(text).into();
    request
}

fn digest_of(text: &str) -> String {
    hallpass::Digest::of(text.as_bytes()).to_string()
}

/// bn-2ssq: an edit that stops the run, made just after a re-read. The next
/// spend, before anything else has seen the edit, is refused with its code
/// and records nothing. With `quoting`, the client gives the edited pass's
/// digest, which it can read as soon as the broker can.
fn stopping_edit(name: &'static str, op: &str, code: &str, quoting: bool, text: &str) {
    let mut c = Case::start(name, 3600, &["--pass-broker"], |_| {});
    c.running(false);
    let text = text.replace("PORT", &c.pass.port.to_string());
    let before = c.ask(&request(op, "a"));
    let allowed = if op == "dry" {
        "would-allow"
    } else {
        "allowed"
    };
    assert_eq!(before.code(), allowed, "{}", before.v);
    let unjudged = c.just_re_read();
    let ledger = c.ledger();
    c.fuse.set(&text);
    let mut ask = request(op, "b");
    if quoting {
        ask = with_digest(ask, &text);
    }
    let r = c.ask(&ask);
    unjudged.still();
    say(&format!(
        "OBS {name}: {} after {:.3} s",
        r.code(),
        r.at - r.asked
    ));
    assert_eq!(r.code(), code, "{}", r.v);
    assert_eq!(r.v["source"], "broker", "{}", r.v);
    assert_eq!(r.v["committed"], 0, "{}", r.v);
    assert_eq!(c.ledger(), ledger, "{name}: recorded after the edit");
    // For the rest of the run.
    let r = c.ask(&request(op, "b"));
    assert_eq!(r.code(), code, "{}", r.v);
    assert_eq!(c.ledger(), ledger, "{name}: recorded after the edit");
}

/// The passes of [`stopping_edit`]; the port is filled in there.
fn edited(change: impl Fn(&mut Pass)) -> String {
    let mut pass = Pass {
        port: 0,
        owner: "Pat",
        revoked: false,
        ends: OffsetDateTime::now_utc() + time::Duration::hours(1),
    };
    change(&mut pass);
    pass.text().replace("ports = 0", "ports = PORT")
}

#[test]
fn no_spend_is_recorded_once_the_owner_is_another() {
    require!();
    let text = edited(|p| p.owner = "Mallory");
    for (name, op) in [
        ("slow-asks-owner-block", "block"),
        ("slow-asks-owner-dry", "dry"),
        ("slow-asks-owner-referenced", "referenced"),
        ("slow-asks-owner-batch", "batch"),
    ] {
        stopping_edit(name, op, "narrowed", false, &text);
    }
}

#[test]
fn no_spend_is_recorded_once_a_destination_in_use_is_gone() {
    require!();
    let text = edited(|_| {}).replace(HOST, "198.51.100.2");
    for (name, op) in [
        ("slow-asks-dest-block", "block"),
        ("slow-asks-dest-referenced", "referenced"),
        ("slow-asks-dest-batch", "batch"),
    ] {
        stopping_edit(name, op, "narrowed", false, &text);
    }
}

/// hallpass refuses these itself; pinned to a digest, it says only that the
/// pass changed, and the broker's re-read says how.
#[test]
fn a_spend_after_a_revocation_is_refused_as_revoked() {
    require!();
    let text = edited(|p| p.revoked = true);
    for (name, op) in [
        ("slow-asks-revoked-block", "block"),
        ("slow-asks-revoked-referenced", "referenced"),
        ("slow-asks-revoked-batch", "batch"),
    ] {
        stopping_edit(name, op, "revoked", false, &text);
    }
}

#[test]
fn a_clients_digest_does_not_stand_in_for_a_re_read() {
    require!();
    let text = edited(|p| p.owner = "Mallory");
    for (name, op) in [
        ("slow-asks-quoted-block", "block"),
        ("slow-asks-quoted-referenced", "referenced"),
        ("slow-asks-quoted-batch", "batch"),
    ] {
        stopping_edit(name, op, "narrowed", true, &text);
    }
}

/// bn-2ssq: an edit that changes nothing in use costs one spend one re-read;
/// it is recorded once, under the edited pass, and its caller references
/// count as used from then on.
#[test]
fn a_spend_after_a_harmless_edit_is_recorded_once() {
    require!();
    let mut c = Case::start("slow-asks-harmless", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    let mut text = c.pass.text();
    let mut spent = 0;
    for op in OPS {
        let unjudged = c.just_re_read();
        let lines = c.ledger().lines().count();
        text = format!("{text}# {op}\n");
        c.fuse.set(&text);
        let r = c.ask(&request(op, op));
        unjudged.still_when_decided(&c);
        let judged = c.loads_until_decided() - unjudged.loads;
        assert_eq!(r.code(), "allowed", "{}", r.v);
        assert_eq!(r.v["digest"], digest_of(&text), "{}", r.v);
        spent += if op == "batch" { 3 } else { 1 };
        assert_eq!(r.v["spent"], spent, "{}", r.v);
        assert_eq!(judged, 2, "one re-read");
        let ledger = c.ledger();
        // The first line of all is the ledger's header.
        let header = usize::from(lines == 0);
        assert_eq!(ledger.lines().count(), lines + header + 1, "{op}: {ledger}");
        if op != "block" {
            let again = c.ask(&request(op, op));
            assert_eq!(again.code(), "duplicate-reference", "{}", again.v);
            assert_eq!(c.ledger(), ledger);
        }
    }
}

/// bn-2ssq: the digest a client gives: the judged one, that of a harmless
/// edit no re-read has seen yet, and an old one.
#[test]
fn a_clients_digest_is_honoured() {
    require!();
    let mut c = Case::start("slow-asks-digests", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    let old = c.fuse.content();
    let new = format!("{old}# a note\n");
    let r = c.ask(&with_digest(request("block", ""), &old));
    assert_eq!(r.code(), "allowed", "{}", r.v);
    let unjudged = c.just_re_read();
    c.fuse.set(&new);
    let r = c.ask(&with_digest(request("block", ""), &new));
    unjudged.still_when_decided(&c);
    assert_eq!(r.code(), "allowed", "{}", r.v);
    assert_eq!(r.v["digest"], digest_of(&new), "{}", r.v);
    let ledger = c.ledger();
    for op in OPS {
        let r = c.ask(&with_digest(request(op, "old"), &old));
        assert_eq!(r.code(), "pass-changed", "{}", r.v);
        assert_eq!(r.v["source"], "broker", "{}", r.v);
    }
    assert_eq!(c.ledger(), ledger);
}

/// bn-2ssq: the re-read that should judge an edit does not answer. The
/// spends that wait for it are refused within its bound. Meanwhile another
/// connection is answered, and another process can take the locks a spend
/// needs. A reference so refused is still new.
#[test]
fn a_spend_whose_edit_is_not_judged_is_refused_and_holds_nothing() {
    require!();
    let mut c = Case::start("slow-asks-stalled", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    assert_eq!(c.ask(&request("block", "")).code(), "allowed");
    let new = format!("{}# a note\n", c.fuse.content());
    let unjudged = c.just_re_read();
    c.fuse
        .stall(|a| matches!(a.who, Who::Playpen | Who::BrokerWatch));
    c.fuse.set(&new);
    let lines = c.ledger().lines().count();
    let first = c.send(&OPS.map(|op| request(op, "s")));
    // The first of them waits for its re-read.
    let end = Instant::now() + Duration::from_secs(10);
    while c.re_read_loads().len() == unjudged.loads {
        assert!(Instant::now() < end, "no re-read was asked for");
        std::thread::sleep(Duration::from_millis(2));
    }
    let hello = c.send(&[serde_json::json!({"op": "hello"})]);
    // Another process can take the locks of a spend, in hallpass's order; a
    // spend's first try holds them for moments. (To record one here would
    // take as long as the disk does.)
    let state = found(&c.dir.join("state"), "stuck-1.lock").expect("hallpass's lock");
    let open = |p: &Path| std::fs::File::options().read(true).write(true).open(p);
    let state = open(&state).expect("hallpass's lock");
    let ledger = open(&c.dir.join("pass/test.pass.toml.ledger")).expect("the ledger");
    let end = Instant::now() + Duration::from_millis(300);
    let free = loop {
        if state.try_lock().is_ok() {
            if ledger.try_lock().is_ok() {
                break true;
            }
            state.unlock().expect("unlock");
        }
        if Instant::now() >= end {
            break false;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(free, "a lock of the ledger is held during the wait");
    ledger.unlock().expect("unlock");
    state.unlock().expect("unlock");
    let spent = now();
    let hello = c.replied(hello, 1).remove(0);
    let refused = c.replied(first, OPS.len());
    unjudged.still();
    for r in &refused {
        let took = r.at - r.asked;
        say(&format!(
            "OBS slow-asks-stalled: {} after {took:.3} s; the locks were free {:.3} s, hello was answered {:.3} s before",
            r.code(),
            r.at - spent,
            r.at - hello.at
        ));
        assert_eq!(r.code(), "pass-changed", "{}", r.v);
        assert!((0.5..1.5).contains(&took), "after {took:.3} s");
        assert!(spent < r.at, "the locks were free only after the wait");
        // Not merely before: a broker that lets go of it as the wait ends
        // answers it a moment before the spend.
        assert!(
            r.at - hello.at > 0.1,
            "the other connection was answered only as the wait ended, {:.3} s before the spend",
            r.at - hello.at
        );
    }
    assert_eq!(
        c.ledger().lines().count(),
        lines,
        "a refused spend was recorded"
    );
    // playpen's own stay held: the run must not be what refuses.
    c.fuse.stall(|a| a.who == Who::Playpen);
    c.fuse.answer_held(false);
    for op in ["referenced", "batch"] {
        assert_eq!(c.ask(&request(op, "s")).code(), "allowed");
        assert_eq!(c.ask(&request(op, "s")).code(), "duplicate-reference");
    }
}

/// bn-2ssq: spends that find the same edit at once share a re-read: the one
/// the first asked for, and one more for those that asked once it had begun.
/// Dry runs: they take the same way, and do not wait for each other and the
/// disk to be recorded.
#[test]
fn spends_that_find_an_edit_together_share_a_re_read() {
    const N: usize = 12;
    require!();
    let mut c = Case::start("slow-asks-shared", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    let conns = |c: &Case| {
        (c.fuse.asked().iter())
            .filter(|a| a.who == Who::BrokerConn && a.offset == 0)
            .count()
    };
    assert_eq!(c.ask(&request("dry", "")).code(), "would-allow");
    let per_try = conns(&c);
    assert!(per_try > 0, "a spend did not read the pass");
    let new = format!("{}# a note\n", c.fuse.content());
    let unjudged = c.just_re_read();
    c.fuse
        .stall(|a| matches!(a.who, Who::Playpen | Who::BrokerWatch));
    c.fuse.set(&new);
    let before = conns(&c);
    let first = c.send(&vec![request("dry", ""); N]);
    let end = Instant::now() + Duration::from_secs(10);
    while c.re_read_loads().len() == unjudged.loads {
        assert!(Instant::now() < end, "no re-read was asked for");
        std::thread::sleep(Duration::from_millis(2));
    }
    // Until each has had its first try; within the 0.5 s.
    let end = Instant::now() + Duration::from_millis(250);
    while conns(&c) - before < per_try * N && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(2));
    }
    let tried = (conns(&c) - before) / per_try;
    c.fuse.stall(|a| a.who == Who::Playpen);
    c.fuse.answer_held(false);
    let replies = c.replied(first, N);
    unjudged.still();
    let loads = c.re_read_loads().len() - unjudged.loads;
    say(&format!(
        "OBS slow-asks-shared: {tried} of {N} had tried when the re-read was answered; {loads} loads"
    ));
    assert!(tried > 4, "proves nothing: only {tried} came together");
    for r in &replies {
        assert_eq!(r.code(), "would-allow", "{}", r.v);
        assert_eq!(r.v["digest"], digest_of(&new), "{}", r.v);
    }
    assert!(loads <= 4, "{loads} loads for {N} spends");
}

/// Holds the second load of the broker's next re-read, the one for the text,
/// and playpen's re-reads. hallpass has read the pass by then. When the
/// re-read began.
fn hold_the_second_load(c: &Case) -> Instant {
    let good = c.just_re_read();
    let mut loads = 0;
    c.fuse.stall(move |a| {
        let load = a.who == Who::BrokerWatch && a.offset == 0;
        loads += usize::from(load);
        a.who == Who::Playpen || (load && loads == 2)
    });
    let end = Instant::now() + Duration::from_secs(20);
    while c.re_read_loads().len() < good.loads + 2 {
        assert!(Instant::now() < end, "no re-read");
        std::thread::sleep(Duration::from_millis(2));
    }
    c.re_read_loads()[good.loads]
}

/// bn-2ssq: a harmless edit between a re-read's two loads does not end the
/// spends: the broker reads the pass again. (At main it was
/// `pass-unreadable` for the rest of the run.)
#[test]
fn an_edit_between_a_re_reads_two_loads_ends_nothing() {
    require!();
    let mut c = Case::start("slow-asks-between", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    let began = hold_the_second_load(&c);
    let new = format!("{}# a note\n", c.fuse.content());
    c.fuse.set(&new);
    c.fuse.answer_held(false);
    std::thread::sleep(Duration::from_millis(200));
    let loads = (c.re_read_loads().iter())
        .filter(|at| **at >= began)
        .count();
    let unjudged = Unjudged { at: began, loads };
    let r = c.ask(&request("block", ""));
    // First, as a refusal here comes before any read for the spend.
    assert_eq!(r.code(), "allowed", "{}", r.v);
    unjudged.still_when_decided(&c);
    assert_eq!(r.v["digest"], digest_of(&new), "{}", r.v);
    assert_eq!(loads, 4, "two loads, and two more");
}

/// The file `name` under `dir`.
fn found(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let path = e.path();
        if path.is_dir() {
            found(&path, name)
        } else {
            path.ends_with(name).then_some(path)
        }
    })
}

/// bn-2ssq: `lock_timeout_ms` is for both tries of a spend, and the wait
/// for the re-read between them counts: 0.4 s of 1 s go to the re-read, and
/// the second try, which finds the lock taken, waits for the rest only.
#[test]
fn the_lock_timeout_is_for_both_tries_and_the_re_read() {
    require!();
    let mut c = Case::start("slow-asks-budget", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    assert_eq!(c.ask(&request("block", "")).code(), "allowed");
    let lock = found(&c.dir.join("state"), "stuck-1.lock").expect("hallpass's lock");
    let lock = std::fs::File::options()
        .write(true)
        .open(lock)
        .expect("the lock");
    let new = format!("{}# a note\n", c.fuse.content());
    let unjudged = c.just_re_read();
    c.fuse
        .stall(|a| matches!(a.who, Who::Playpen | Who::BrokerWatch));
    c.fuse.set(&new);
    let ledger = c.ledger();
    let mut ask = request("block", "");
    ask["lock_timeout_ms"] = 1000.into();
    let first = c.send(&[ask]);
    let end = Instant::now() + Duration::from_secs(10);
    while c.re_read_loads().len() == unjudged.loads {
        assert!(Instant::now() < end, "no re-read was asked for");
        std::thread::sleep(Duration::from_millis(1));
    }
    // The first try is over, and has let go of the lock.
    let waits = Instant::now();
    lock.lock().expect("lock");
    std::thread::sleep(Duration::from_millis(400).saturating_sub(waits.elapsed()));
    c.fuse.stall(|a| a.who == Who::Playpen);
    c.fuse.answer_held(false);
    let r = c.replied(first, 1).remove(0);
    unjudged.still();
    let took = r.at - r.asked;
    say(&format!("OBS slow-asks-budget: {took:.3} s: {}", r.v));
    assert_eq!(r.v["error"]["code"], "lock-timeout", "{}", r.v);
    assert_eq!(r.v["error"]["recording"], "not-recorded", "{}", r.v);
    // 1.4 s if the second try had the whole limit again.
    assert!((0.95..1.3).contains(&took), "after {took:.3} s");
    assert_eq!(c.ledger(), ledger);
    lock.unlock().expect("unlock");
    assert_eq!(c.ask(&request("block", "")).code(), "allowed");
}

/// bn-2ssq: a re-read reads the pass as it was, and the edit that stops the
/// run lands before it is done. Its verdict is about what it read: the spend
/// is pinned to that digest, not to the one of the pass there is now.
#[test]
fn a_verdict_is_kept_with_the_digest_it_was_on() {
    require!();
    let mut c = Case::start("slow-asks-pair", 3600, &["--pass-broker"], |_| {});
    c.running(false);
    assert_eq!(c.ask(&request("block", "")).code(), "allowed");
    let began = hold_the_second_load(&c);
    let held = c.re_read_loads().len();
    let ledger = c.ledger();
    // The whole load is of the old pass: the edit comes at its last read, the
    // one at the end of the file.
    c.fuse
        .stall(|a| matches!(a.who, Who::Playpen | Who::BrokerWatch));
    let old = c.fuse.content();
    let len = u64::try_from(old.len()).expect("a length");
    let end = Instant::now() + Duration::from_secs(5);
    while (c.fuse.asked().iter())
        .rfind(|a| a.who == Who::BrokerWatch)
        .is_none_or(|a| a.offset < len)
    {
        assert!(Instant::now() < end, "the load did not come to its end");
        c.fuse.answer_held(false);
        std::thread::sleep(Duration::from_millis(1));
    }
    c.fuse
        .set(&old.replace("owner = \"Pat\"", "owner = \"Mat\""));
    c.fuse.stall(|a| a.who == Who::Playpen);
    c.fuse.answer_held(false);
    std::thread::sleep(Duration::from_millis(200));
    let unjudged = Unjudged {
        at: began,
        loads: c.re_read_loads().len(),
    };
    let r = c.ask(&request("block", ""));
    unjudged.still();
    assert_eq!(r.code(), "narrowed", "{}", r.v);
    assert_eq!(c.ledger(), ledger);
    // Else it was a later re-read, of the edited pass, that refused.
    assert_eq!(unjudged.loads, held, "the re-read began again");
}
