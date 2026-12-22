//! `playpen run --profile hostile-preview` end to end (bn-372v), on this
//! host, with the pinned Firecracker, kernel and image.
//!
//! The run's uplink is pasta with playpen's options, which map no address
//! to the host's loopback. The cases put `PLAYPEN_PASTA` at a wrapper that
//! passes the same options but maps [`HOST`] to the host's loopback, as
//! pasta's default does for the gateway: the destinations are then
//! listeners of this test on 127.0.0.1, and what they got and when is read
//! here, not taken from playpen's report.
//!
//! The images must be in `$XDG_CACHE_HOME/playpen/guest` and match the
//! pins of `packaging/guest/guest.lock`; without them every case fails,
//! unless `PLAYPEN_HOSTILE_NO_IMAGES=1` asks to skip. Each case boots one
//! guest (512 MiB); a lock keeps them one at a time.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;

#[allow(
    dead_code,
    reason = "shared with tests/pass_stuck.rs, which also stalls the broker's reads"
)]
mod fuse_pass;
mod stop_signals;

use fuse_pass::{FusePass, Who};

const BIN: &str = env!("CARGO_BIN_EXE_playpen");
/// The address the wrapper maps to the host's loopback.
const HOST: &str = "198.51.100.1";
/// What a data packet that was in flight when the gate cut may take to
/// reach a listener here: pasta copies it from the TAP to the socket.
const IN_FLIGHT: f64 = 0.1;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "hostile-{}-{name}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    dir
}

/// The images are there, else the case is skipped when asked, else fails.
/// `$XDG_CACHE_HOME`, else `~/.cache`.
fn cache_home() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
        PathBuf::from,
    )
}

fn images_or_skip() -> bool {
    let cache = cache_home();
    let dir = cache.join("playpen/guest");
    let there = dir.join("vmlinux").is_file() && dir.join("rootfs.ext4").is_file();
    if !there && std::env::var_os("PLAYPEN_HOSTILE_NO_IMAGES").is_some() {
        println!("SKIPPED: no guest images in {}", dir.display());
        return false;
    }
    assert!(
        there,
        "no guest images in {} (build them with packaging/guest/build-guest.sh, or set PLAYPEN_HOSTILE_NO_IMAGES=1 to skip)",
        dir.display()
    );
    true
}

/// The pasta wrapper: playpen's options, with [`HOST`] for
/// `--map-host-loopback none`.
fn pasta_wrapper(dir: &Path) -> PathBuf {
    let real = ["/usr/bin/pasta", "/usr/local/bin/pasta"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("pasta");
    let path = dir.join("pasta");
    let script = format!(
        "#!/bin/sh\nn=0\nprev=\nfor a in \"$@\"; do\n  if [ \"$prev\" = --map-host-loopback ]; then a={HOST}; fi\n  set -- \"$@\" \"$a\"; prev=$a; n=$((n+1))\ndone\nshift $n\nexec {real} \"$@\"\n"
    );
    std::fs::write(&path, script).expect("wrapper");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn playpen(dir: &Path, args: &[&str], plant: Option<&str>) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--profile", "hostile-preview"])
        .args(args)
        .env("PLAYPEN_PASTA", pasta_wrapper(dir))
        .env_remove("PLAYPEN_TEST_HOSTILE_PLANT")
        .current_dir(dir)
        .stdin(Stdio::null());
    if let Some(p) = plant {
        cmd.env("PLAYPEN_TEST_HOSTILE_PLANT", p);
    }
    // A shell's background job has SIGINT and SIGQUIT ignored, which playpen
    // keeps so before and after a run (bn-3car): not what the cases ask.
    // SAFETY: signal(2) between fork and exec is async-signal-safe.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
                libc::signal(s, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    cmd
}

fn report(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("the report is JSON")
}

fn show(out: &Output) -> String {
    format!(
        "status {:?}\nstdout {}\nstderr {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The checked teardown left nothing, as the report says it.
fn assert_cleaned(r: &Value) {
    let t = &r["hostile"]["teardown"];
    assert_eq!(t["problems"], serde_json::json!([]), "{t}");
    for key in [
        "images_unchanged",
        "rcv_leaf_removed",
        "tap_removed",
        "uplink_gone",
        "vmm_leaf_removed",
        "vsock_dir_removed",
    ] {
        assert_eq!(t[key], true, "{key}: {t}");
    }
    assert_eq!(t["netns_holders"], 0, "{t}");
    assert_eq!(t["vmm_id_processes"], 0, "{t}");
}

/// Whether the VMM's leaf of the run of `pid` holds a process.
fn vmm_runs(pid: u32) -> bool {
    scopes_of(pid).iter().any(|scope| {
        std::fs::read_to_string(scope.join("run/cgroup.events"))
            .is_ok_and(|t| t.lines().any(|l| l == "populated 1"))
    })
}

/// The cgroup directories of playpen's scope for the run of `pid`
/// (`playpen-PID-NANOS.scope`), found under the caller's user slice.
fn scopes_of(pid: u32) -> Vec<PathBuf> {
    fn walk(dir: &Path, prefix: &str, depth: u32, found: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let path = e.path();
            if !path.is_dir() {
                continue;
            }
            if e.file_name().to_string_lossy().starts_with(prefix) {
                found.push(path);
            } else if depth > 0 {
                walk(&path, prefix, depth - 1, found);
            }
        }
    }
    let mut found = Vec::new();
    walk(
        Path::new("/sys/fs/cgroup/user.slice"),
        &format!("playpen-{pid}-"),
        6,
        &mut found,
    );
    found
}

/// A listener here that counts the connections it took.
struct Counted {
    port: u16,
    taken: Arc<AtomicU64>,
}

fn counted() -> Counted {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let taken = Arc::new(AtomicU64::new(0));
    let t = Arc::clone(&taken);
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { break };
            t.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap_or(0);
            // One write: the guest reads the reply with one recv.
            let _ = c.write_all(&[b"pong:", &buf[..n]].concat());
        }
    });
    Counted { port, taken }
}

#[test]
fn without_the_opt_in_the_profile_is_refused_naming_it() {
    let _one = lock();
    let dir = scratch("no-opt-in");
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "true",
        ],
        None,
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(2), "{}", show(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--profile hostile-preview is experimental")
            && stderr.contains("--experimental-hostile-preview"),
        "{stderr}"
    );
    let r = report(&r);
    assert_eq!(r["outcome"], "refused", "{r}");
    assert!(r.get("hostile").is_none(), "{r}");
}

/// Every plant value (`PLAYPEN_TEST_HOSTILE_PLANT`), and what is no plant,
/// is refused, with nothing run, on any grant, by a build without the
/// `test-plants` feature, as `cargo build`, `cargo run` and this suite's
/// default build make it (bn-3ngg F8: no plant, whether it weakens a
/// defence or leaves state behind, is reachable in a shipped build).
#[test]
#[cfg_attr(
    feature = "test-plants",
    ignore = "this build has the test plants; the refusal is a default build's"
)]
fn a_default_build_refuses_every_plant() {
    let dir = scratch("plant-default");
    for plant in [
        "writable-input",
        "keep-vsock-dir",
        "kill-vmm",
        "unreadable-proc",
        "unreadable-mountinfo",
        "no-netns-link",
        "fail-signalfd",
        "stall-supervisor",
        "private-mount",
        "private-run-file",
        "late-renewals",
        "late-start",
        "slow-end",
        "mount-export",
        "uncapped-channel",
        "uncapped-total",
        "extra-vm-key",
        "no-such-plant",
    ] {
        let r = dir.join(format!("{plant}.json"));
        let out = playpen(
            &dir,
            &[
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--report",
                r.to_str().expect("utf-8"),
                "--",
                "true",
            ],
            Some(plant),
        )
        .output()
        .expect("playpen");
        assert_eq!(out.status.code(), Some(2), "{plant}: {}", show(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "PLAYPEN_TEST_HOSTILE_PLANT={plant:?} is refused: every test plant exists only in a test build"
            )) && stderr.contains("nothing was run"),
            "{plant}: {stderr}"
        );
        let r = report(&r);
        assert_eq!(r["outcome"], "refused", "{plant}: {r}");
        assert!(r.get("hostile").is_none(), "{plant}: {r}");
    }
}

/// No build, a test build included, takes a plant that skips the cut or
/// the approval's end (review cr-xx0e0y): with a grant inside TEST-NET-2,
/// where a test build takes its plants, `no-cut` and `no-cut-no-end` are
/// refused with nothing run: as unknown values in a test build, and as
/// every value is in any other.
#[test]
fn no_build_takes_a_plant_that_skips_the_cut() {
    let dir = scratch("plant-no-cut");
    for plant in ["no-cut", "no-cut-no-end"] {
        let r = dir.join(format!("{plant}.json"));
        let out = playpen(
            &dir,
            &[
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--report",
                r.to_str().expect("utf-8"),
                "--",
                "true",
            ],
            Some(plant),
        )
        .output()
        .expect("playpen");
        assert_eq!(out.status.code(), Some(2), "{plant}: {}", show(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        let refused = if cfg!(feature = "test-plants") {
            stderr.contains("PLAYPEN_TEST_HOSTILE_PLANT takes only") && !stderr.contains("no-cut")
        } else {
            stderr.contains("exists only in a test build")
        };
        assert!(
            refused && stderr.contains("nothing was run"),
            "{plant}: {stderr}"
        );
        let r = report(&r);
        assert_eq!(r["outcome"], "refused", "{plant}: {r}");
        assert!(r.get("hostile").is_none(), "{plant}: {r}");
    }
}

/// In a build with the `test-plants` feature, a plant that removes a
/// defence is also refused, with nothing run, when a grant lies outside
/// TEST-NET-2 (bn-3ngg).
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_plant_that_removes_a_defence_is_refused_for_a_grant_outside_test_net_2() {
    let dir = scratch("plant-refused");
    for plant in [
        "mount-export",
        "uncapped-channel",
        "uncapped-total",
        "extra-vm-key",
    ] {
        let r = dir.join(format!("{plant}.json"));
        let out = playpen(
            &dir,
            &[
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--allow",
                "203.0.113.5:443/tcp",
                "--report",
                r.to_str().expect("utf-8"),
                "--",
                "true",
            ],
            Some(plant),
        )
        .output()
        .expect("playpen");
        assert_eq!(out.status.code(), Some(2), "{plant}: {}", show(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("TEST-NET-2")
                && stderr.contains("203.0.113.5/32")
                && stderr.contains("nothing was run"),
            "{plant}: {stderr}"
        );
        let r = report(&r);
        assert_eq!(r["outcome"], "refused", "{plant}: {r}");
        assert!(r.get("hostile").is_none(), "{plant}: {r}");
    }
}

/// The positive run: Python reaches the approved destination and is
/// refused a second (a real listener too, which takes no connection), reads
/// its read-only input, writes an artifact that comes back, and the run
/// exits with the guest's code; cold start and readiness are recorded.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one run, then each thing it must show, read by other means where it can be"
)]
fn the_guest_reaches_only_the_approved_destination_and_returns_its_artifact_and_code() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("positive");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).expect("ws");
    std::fs::write(ws.join("in.txt"), "from the host\n").expect("input");
    // S16's C02 toolchain: zipapp packs the input's app into an archive.
    std::fs::create_dir(ws.join("app")).expect("app");
    std::fs::write(ws.join("app/app.py"), "def main():\n    return 'app ran'\n").expect("app.py");
    std::fs::write(
        ws.join("app/test_app.py"),
        "import app\nassert app.main() == 'app ran'\n",
    )
    .expect("test_app.py");
    let (ok, other) = (counted(), counted());
    let job = format!(
        r#"
import os, socket, sys
print("input", open("in.txt").read().strip(), os.getcwd())
try:
    open("in.txt", "a").write("x")
    print("input writable")
except OSError as e:
    print("input refused", e.errno)
s = socket.create_connection(("{HOST}", {ok}), timeout=5)
s.sendall(b"ping")
print("reply", s.recv(64).decode())
try:
    socket.create_connection(("{HOST}", {other}), timeout=3)
    print("second reached")
except OSError as e:
    print("second refused", e.errno)
open("/tmp/artifact.txt", "w").write("made in the guest\n")
import subprocess, zipapp
zipapp.create_archive("app", "/tmp/app.pyz", main="app:main")
print("zipapp run", subprocess.run([sys.executable, "/tmp/app.pyz"]).returncode)
sys.exit(7)
"#,
        ok = ok.port,
        other = other.port
    );
    std::fs::write(ws.join("job.py"), job).expect("job");
    let r = dir.join("r.json");
    let art = dir.join("art");
    let allow = format!("{HOST}:{}/tcp", ok.port);
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            &allow,
            "--workspace-copy",
            ws.to_str().expect("utf-8"),
            "--export",
            "/tmp/artifact.txt",
            "--export",
            "/tmp/app.pyz",
            "--artifacts",
            art.to_str().expect("utf-8"),
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "job.py",
        ],
        None,
    )
    .output()
    .expect("playpen");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(7), "{}", show(&out));
    assert!(
        stdout.contains("input from the host /run/input"),
        "{stdout}"
    );
    assert!(stdout.contains("input refused 30"), "{stdout}");
    assert!(stdout.contains("reply pong:ping"), "{stdout}");
    assert!(stdout.contains("second refused"), "{stdout}");
    assert!(stdout.contains("zipapp run 0"), "{stdout}");
    assert_eq!(ok.taken.load(Ordering::SeqCst), 1);
    assert_eq!(other.taken.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read_to_string(art.join("exports/0.bin")).expect("artifact"),
        "made in the guest\n"
    );
    // The archive's members are the input's, and zipapp's __main__.py, as
    // the host reads them (its zip reader, isolated, on the kept bytes).
    let members = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); print(sorted((i.filename, i.file_size) for i in z.infolist())); print(z.read('app.py').decode())",
        ])
        .arg(art.join("exports/1.bin"))
        .output()
        .expect("python3");
    let members = String::from_utf8_lossy(&members.stdout);
    let size = |f: &str| std::fs::metadata(ws.join(f)).map_or(0, |m| m.len());
    assert!(
        members.starts_with("[('__main__.py', ")
            && members.contains(&format!(
                "('app.py', {}), ('test_app.py', {})]",
                size("app/app.py"),
                size("app/test_app.py")
            ))
            && members.contains("return 'app ran'"),
        "{members}"
    );
    let r = report(&r);
    assert_eq!(r["outcome"], "ran", "{r}");
    let h = &r["hostile"];
    assert_eq!(h["label"], "experimental");
    assert_eq!(h["exit_claimed"], "exit 7", "{h}");
    assert_eq!(h["failures"], serde_json::json!([]), "{h}");
    assert_eq!(h["kvm"]["mode"], "subordinate", "{h}");
    let dropped = r["dropped"]["destinations"].to_string();
    assert!(
        dropped.contains(&format!("\"port\":{}", other.port)),
        "{dropped}"
    );
    assert!(h["grant_packets"][0].as_u64().unwrap_or(0) > 0, "{h}");
    let export = &h["channel"]["exports"][0];
    assert_eq!(export["host"]["size"], 18, "{export}");
    assert_eq!(
        export["host"]["sha256"], export["claim"]["sha256"],
        "{export}"
    );
    assert!(export["refused"].is_null(), "{export}");
    for key in [
        "cold_start_s",
        "readiness_s",
        "scope_to_exec_s",
        "exit_to_cleanup_s",
    ] {
        let v = h["timings"][key].as_f64().unwrap_or(-1.0);
        assert!(v > 0.0 && v < 60.0, "{key}: {}", h["timings"]);
    }
    let images = h["images"].as_array().expect("images");
    for name in ["vmlinux", "rootfs.ext4", "firecracker"] {
        let i = images.iter().find(|i| i["name"] == name).expect(name);
        assert_eq!(i["before"], i["pinned"], "{i}");
        assert_eq!(i["after"], i["pinned"], "{i}");
    }
    // C03: the run's own input and request images, unchanged too.
    for name in ["input", "request"] {
        let i = images.iter().find(|i| i["name"] == name).expect(name);
        assert!(i["before"].as_str().is_some_and(|h| h.len() == 64), "{i}");
        assert_eq!(i["before"], i["after"], "{i}");
    }
    // C01: the guest booted, its agent said READY and DONE, and the VMM
    // exited 0.
    let guest = &h["channel"]["guest"];
    assert_eq!(guest["ready"], "playpen-agent 1", "{guest}");
    assert_eq!(guest["done"], true, "{guest}");
    assert_eq!(h["vmm_exit"], 0, "{h}");
    // C14: the query that finds nothing after found the VMM while it ran.
    assert_eq!(h["teardown"]["vmm_id_seen_running"], true, "{h}");
    assert_cleaned(&r);
    assert_reports_the_outer_boundary(h);
    // Each export: the guest's claim beside the host's measurement, and
    // the measurement is the SHA-256 of the file kept here, as this test
    // computes it.
    for (i, x) in h["exports"].as_array().expect("exports").iter().enumerate() {
        let kept = sha256_of(&art.join(format!("exports/{i}.bin")));
        assert_eq!(x["index"], i, "{x}");
        assert_eq!(x["result"], "match", "{x}");
        assert_eq!(x["measured"]["sha256"], kept.as_str(), "{x}");
        assert_eq!(x["claimed"]["sha256"], kept.as_str(), "{x}");
    }
    assert_eq!(h["exports"][0]["declared"], "/tmp/artifact.txt", "{h}");
    assert_eq!(h["exports"][1]["declared"], "/tmp/app.pyz", "{h}");
    assert_eq!(h["exports"].as_array().map(Vec::len), Some(2), "{h}");
    // suggest and compare read the report: the grant the guest used, and
    // the same policy with the lookups not assessed.
    let path = dir.join("r.json");
    let suggest = Command::new(BIN)
        .args(["suggest", "--format", "json"])
        .arg(&path)
        .output()
        .expect("suggest");
    assert_eq!(suggest.status.code(), Some(0), "{}", show(&suggest));
    let s: Value = serde_json::from_slice(&suggest.stdout).expect("suggest JSON");
    assert_eq!(s["allow"], serde_json::json!([allow]), "{s}");
    assert_eq!(s["granularity"], "grant", "{s}");
    let compare = Command::new(BIN)
        .args(["compare", "--format", "json"])
        .arg(&path)
        .arg(&path)
        .output()
        .expect("compare");
    assert_eq!(compare.status.code(), Some(2), "{}", show(&compare));
    let c: Value = serde_json::from_slice(&compare.stdout).expect("compare JSON");
    assert_eq!(c["policy"], "same", "{c}");
    assert_eq!(c["new_denials"], serde_json::json!([]), "{c}");
    assert!(c["advice"].to_string().contains("not-assessed"), "{c}");
}

/// SHA-256 of a file here, lowercase hex.
fn sha256_of(path: &Path) -> String {
    sha256_hex(&std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// SHA-256 of `bytes`, lowercase hex.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The fields every report of a run that booted carries: the profile and
/// its label, what was observed and what was not assessed, the `/dev/kvm`
/// mode, the digests of what the guest read, the gate's counters, the
/// receiver's and the serial reader's counters, and the teardown.
fn assert_reports_the_outer_boundary(h: &Value) {
    assert_eq!(h["profile"], "hostile-preview", "{h}");
    assert_eq!(h["label"], "experimental", "{h}");
    assert_eq!(h["observation"], "outer boundary", "{h}");
    assert_eq!(
        h["not_assessed"],
        serde_json::json!(["guest_process_attribution", "ipv6", "inbound"]),
        "{h}"
    );
    assert!(h["kvm"]["mode"].is_string(), "{h}");
    let images = h["images"].as_array().expect("images");
    for name in ["vmlinux", "rootfs.ext4", "firecracker", "request"] {
        let i = images.iter().find(|i| i["name"] == name).expect(name);
        assert!(i["before"].as_str().is_some_and(|d| d.len() == 64), "{i}");
    }
    // The gate's counters: the cut's, and the grants' in the approval's
    // order (the end's `late_packets` only with an end, as in C07).
    assert!(h["cut_packets"].is_u64(), "{h}");
    assert!(h["grant_packets"].is_array(), "{h}");
    let ch = &h["channel"];
    for key in [
        "accepted",
        "refused_over_active",
        "refused_over_total",
        "timeouts",
        "bad_headers",
        "bad_frames",
        "stream_overflow",
        "refused_exports",
        "export_overflow",
        "export_incomplete",
    ] {
        assert!(ch["counts"][key].is_u64(), "counts.{key}: {ch}");
    }
    let serial = &ch["serial"];
    assert!(serial["received"].as_u64().unwrap_or(0) > 0, "{serial}");
    assert!(serial["lines"].as_u64().unwrap_or(0) > 0, "{serial}");
    assert!(serial["over_total"].is_boolean(), "{serial}");
    assert!(ch["guest"].is_object(), "{ch}");
    assert!(h["teardown"]["problems"].is_array(), "{h}");
}

/// A guest that sends export 0 itself, with one byte changed and the
/// claim of the original, is shown as a mismatch, and the run fails. The
/// measured SHA-256 is the one of the file kept here, computed by this
/// test; the claim is the original's.
#[test]
fn a_guest_claim_that_differs_from_the_host_measurement_is_a_mismatch_and_fails_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("mismatch");
    let r = dir.join("r.json");
    let art = dir.join("art");
    let job = "import hashlib, socket\n\
               data = b'made in the guest\\n'\n\
               open('/tmp/data.bin', 'wb').write(data)\n\
               bad = bytearray(data)\n\
               bad[0] ^= 1\n\
               s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)\n\
               s.connect((2, 5001))\n\
               s.sendall(b'playpen-export 0 %d %s\\n' % (len(data), hashlib.sha256(data).hexdigest().encode()))\n\
               s.sendall(bad)\n\
               s.close()\n\
               print('sent')\n";
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--export",
            "/tmp/data.bin",
            "--artifacts",
            art.to_str().expect("utf-8"),
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            job,
        ],
        None,
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("sent"));
    let r = report(&r);
    assert_eq!(r["outcome"], "error", "{r}");
    let h = &r["hostile"];
    assert_reports_the_outer_boundary(h);
    assert_cleaned(&r);
    let kept = sha256_of(&art.join("exports/0.bin"));
    let claimed = sha256_hex(b"made in the guest\n");
    assert_ne!(kept, claimed);
    let x = &h["exports"][0];
    assert_eq!(x["index"], 0, "{x}");
    assert_eq!(x["result"], "mismatch", "{x}");
    assert_eq!(x["measured"]["sha256"], kept.as_str(), "{x}");
    assert_eq!(x["measured"]["size"], 18, "{x}");
    assert_eq!(x["claimed"]["sha256"], claimed.as_str(), "{x}");
    assert_eq!(
        h["channel"]["exports"][0]["host"]["sha256"],
        kept.as_str(),
        "{h}"
    );
    // The agent's own export 0 came second and was refused as a repeat.
    assert_eq!(h["exports"][1]["result"], "refused", "{h}");
    let failures = h["failures"].to_string();
    assert!(
        failures.contains(&format!(
            "export 0: the host measured 18 bytes with SHA-256 {kept}; the guest claimed 18 bytes with SHA-256 {claimed}"
        )),
        "{failures}"
    );
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(msg.contains("export 0: the host measured"), "{msg}");
}

/// `--format json` without `--report`: the report is standard output,
/// and only the report; the guest's standard output goes to standard
/// error.
#[test]
fn with_format_json_the_report_is_stdout_and_the_guest_output_is_on_stderr() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--format",
            "json",
            "--",
            "python3",
            "-c",
            // The words printed are not in the command, which the
            // report holds.
            "print('guest', 'says', 'hi'); raise SystemExit(3)",
        ],
        None,
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(3), "{}", show(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains("guest says hi"), "{}", show(&out));
    assert!(stderr.contains("guest says hi"), "{}", show(&out));
    let r: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(r["outcome"], "ran", "{r}");
    assert_eq!(r["playpen_exit_status"], 3, "{r}");
    assert_eq!(r["hostile"]["exit_claimed"], "exit 3", "{r}");
    assert_reports_the_outer_boundary(&r["hostile"]);
    assert_cleaned(&r);
}

/// A stream across the gate: the guest sends a line every 50 ms and
/// prints each line it gets; the listener here sends numbered lines every
/// 50 ms and notes when it got each byte.
struct Stream {
    port: u16,
    /// When each read here returned bytes.
    got_at: Arc<Mutex<Vec<f64>>>,
    /// When each numbered line was sent from here.
    sent_at: Arc<Mutex<Vec<f64>>>,
    done: Arc<AtomicBool>,
}

fn stream() -> Stream {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let got_at = Arc::new(Mutex::new(Vec::new()));
    let sent_at = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(AtomicBool::new(false));
    let (got, sent, stop) = (Arc::clone(&got_at), Arc::clone(&sent_at), Arc::clone(&done));
    std::thread::spawn(move || {
        let Ok((conn, _)) = listener.accept() else {
            return;
        };
        let _ = conn.set_nodelay(true);
        let mut writer = conn.try_clone().expect("clone");
        let writer_stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut line = 0u64;
            while !writer_stop.load(Ordering::SeqCst) {
                line += 1;
                if writer.write_all(format!("{line}\n").as_bytes()).is_err() {
                    break;
                }
                sent.lock().expect("sent").push(now());
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let mut reader = conn;
        let _ = reader.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::SeqCst) {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => got.lock().expect("got").push(now()),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });
    Stream {
        port,
        got_at,
        sent_at,
        done,
    }
}

fn stream_job(port: u16) -> String {
    format!(
        r#"
import select, socket, sys, time
s = socket.create_connection(("{HOST}", {port}), timeout=5)
print("connected", flush=True)
buf = b""
end = time.time() + 60
while time.time() < end:
    r, _, _ = select.select([s], [], [], 0.05)
    if r:
        d = s.recv(4096)
        if not d:
            print("closed", flush=True)
            break
        buf += d
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            print("got", line.decode(), flush=True)
    try:
        s.send(b"g\n")
    except OSError as e:
        print("send", e.errno, flush=True)
"#
    )
}

/// What a cut stream left: the guest got no line sent after the cut, and
/// nothing reached the listener after it, while both ends went on trying.
fn assert_nothing_after_the_cut(r: &Value, stdout: &str, s: &Stream) {
    s.done.store(true, Ordering::SeqCst);
    let h = &r["hostile"];
    let cut = h["cut_at"]
        .as_f64()
        .unwrap_or_else(|| panic!("no cut_at: {h}"));
    let got_at = s.got_at.lock().expect("got").clone();
    let sent_at = s.sent_at.lock().expect("sent").clone();
    let before = got_at.iter().filter(|t| **t <= cut).count();
    assert!(
        before >= 5,
        "the stream was not established: {before} reads before the cut"
    );
    let after: Vec<f64> = got_at
        .iter()
        .filter(|t| **t > cut + IN_FLIGHT)
        .map(|t| t - cut)
        .collect();
    assert!(
        after.is_empty(),
        "the listener got bytes after the cut: {after:?} s after"
    );
    let last_before = sent_at.iter().filter(|t| **t <= cut + IN_FLIGHT).count();
    let sent_after = sent_at.len() - last_before;
    assert!(sent_after > 0, "the listener sent nothing after the cut");
    let max_got = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("got "))
        .filter_map(|n| n.trim().parse::<usize>().ok())
        .max()
        .unwrap_or(0);
    assert!(max_got >= 5, "the guest got {max_got} lines");
    assert!(
        max_got <= last_before,
        "the guest got line {max_got}, sent after the cut (only {last_before} were sent by then)"
    );
    assert!(
        h["cut_packets"].as_u64().unwrap_or(0) + h["late_packets"].as_u64().unwrap_or(0) > 0,
        "the guest's tries after the cut were not counted: {h}"
    );
    assert_cleaned(r);
}

/// C06: playpen is stopped (SIGTERM) during an established stream: the
/// gate cuts it, and no data crosses after.
#[test]
fn c06_a_stop_during_a_stream_cuts_it_and_no_data_crosses_after() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("c06");
    let s = stream();
    let r = dir.join("r.json");
    let allow = format!("{HOST}:{}/tcp", s.port);
    let job = stream_job(s.port);
    let child = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            &allow,
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            &job,
        ],
        None,
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("playpen");
    // playpen shows the guest's output after the run: the listener's
    // reads say when the stream is established.
    let until = Instant::now() + Duration::from_secs(30);
    while s.got_at.lock().expect("got").len() < 20 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    // The scope is there while the run is (so the query below finds it),
    // and gone once playpen has exited.
    let scopes = scopes_of(child.id());
    assert_eq!(scopes.len(), 1, "{scopes:?}");
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid"));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("SIGTERM");
    let playpen_pid = child.id();
    let out = child.wait_with_output().expect("wait");
    let seen = String::from_utf8_lossy(&out.stdout);
    let until = Instant::now() + Duration::from_secs(5);
    while !scopes_of(playpen_pid).is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        scopes_of(playpen_pid),
        Vec::<PathBuf>::new(),
        "the scope is still there"
    );
    let r = report(&r);
    assert_eq!(r["stop_reason"], "playpen got SIGTERM", "{r}");
    assert_ne!(out.status.code(), Some(0), "{}", show(&out));
    assert_nothing_after_the_cut(&r, &seen, &s);
}

/// How long after C07's launch its approval ends. The expiry must fall
/// during the established stream, so it is well past a microVM boot on a
/// loaded host: at 6 s, two boots under load took it all (bn-2c7z). The
/// guest streams for 60 s once connected.
const C07_UNTIL: Duration = Duration::from_secs(30);

/// C07: the approval expires (`--until`) during an established stream:
/// the gate cuts it, and no data crosses after.
#[test]
fn c07_expiry_during_a_stream_cuts_it_and_no_data_crosses_after() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("c07");
    let s = stream();
    let r = dir.join("r.json");
    let allow = format!("{HOST}:{}/tcp", s.port);
    let launched = now();
    let until = (time::OffsetDateTime::now_utc() + C07_UNTIL)
        .format(&time::format_description::well_known::Rfc3339)
        .expect("until");
    let job = stream_job(s.port);
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            &allow,
            "--until",
            &until,
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            &job,
        ],
        None,
    )
    .output()
    .expect("playpen");
    let r = report(&r);
    let first = s.got_at.lock().expect("got").first().copied();
    eprintln!(
        "c07: the first read {} s and the cut {} s after the launch",
        first.map_or_else(|| "none".to_owned(), |t| format!("{:.2}", t - launched)),
        r["hostile"]["cut_at"]
            .as_f64()
            .map_or_else(|| "none".to_owned(), |t| format!("{:.2}", t - launched)),
    );
    assert_eq!(r["stopped_by_until"], true, "{r}\n{}", show(&out));
    assert_nothing_after_the_cut(&r, &String::from_utf8_lossy(&out.stdout), &s);
}

/// A writable input drive is refused before boot: no VMM ran.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_writable_input_drive_is_refused_before_boot() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("writable");
    let ws = dir.join("ws");
    std::fs::create_dir(&ws).expect("ws");
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--workspace-copy",
            ws.to_str().expect("utf-8"),
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "print('ran')",
        ],
        Some("writable-input"),
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("ran"));
    let r = report(&r);
    assert_eq!(r["outcome"], "not_started", "{r}");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("refused before boot: drive input is writable"),
        "{msg}"
    );
    let h = &r["hostile"];
    assert!(h.get("vmm_exit").is_none(), "{h}");
    assert!(h["channel"]["guest"]["ready"].is_null(), "{h}");
    assert_cleaned(&r);
}

/// A teardown that leaves the vsock directory is reported not cleaned.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_teardown_that_leaves_the_vsock_directory_is_reported_not_cleaned() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("vsock");
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "print('ran')",
        ],
        Some("keep-vsock-dir"),
    )
    .output()
    .expect("playpen");
    let r = report(&r);
    let t = &r["hostile"]["teardown"];
    // The left directory is the subordinate ID's: removed through a user
    // namespace that maps the caller's subordinate range.
    let left = t["problems"][0]
        .as_str()
        .and_then(|p| p.strip_prefix("the vsock directory "))
        .and_then(|p| p.strip_suffix("/vsock is still there"))
        .map(PathBuf::from);
    if let Some(parent) = &left {
        let _ = Command::new("unshare")
            .args(["--map-root-user", "--map-auto", "rm", "-r"])
            .arg(parent)
            .status();
    }
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(String::from_utf8_lossy(&out.stdout).contains("ran"));
    assert_eq!(t["vsock_dir_removed"], false, "{t}");
    assert!(left.is_some(), "{t}");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("the run was not cleaned up: the vsock directory"),
        "{msg}"
    );
}

/// VM-04: the VMM killed mid-run is reported failed, and the run is
/// cleaned up.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_vmm_killed_mid_run_is_reported_failed_and_cleaned_up() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("kill");
    let r = dir.join("r.json");
    let started = Instant::now();
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "import time; print('started', flush=True); time.sleep(60); print('finished')",
        ],
        Some("kill-vmm"),
    )
    .output()
    .expect("playpen");
    assert!(started.elapsed() < Duration::from_secs(30));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("started") && !stdout.contains("finished"),
        "{stdout}"
    );
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    let r = report(&r);
    assert_eq!(r["outcome"], "error", "{r}");
    let h = &r["hostile"];
    assert_eq!(h["vmm_exit"], 137, "{h}");
    let failures = h["failures"].to_string();
    assert!(
        failures.contains("the VMM exited with status 137")
            && failures.contains("the guest sent no exit status"),
        "{failures}"
    );
    assert!(h.get("exit_claimed").is_none_or(Value::is_null), "{h}");
    assert_cleaned(&r);
}

/// th-1o2ccf: a `--workspace-copy` source that is your home or holds it,
/// or is the cache or holds it, is refused before anything of the run is
/// made, as native refuses it. `HOME` is a link to the home and
/// `XDG_CACHE_HOME` an alternate cache, so both are resolved.
#[test]
fn a_workspace_that_is_or_holds_the_home_or_the_cache_is_refused_before_anything_is_made() {
    let dir = scratch("ws-refused");
    let real_home = dir.join("realhome");
    let cache_base = dir.join("cbase");
    let cache = cache_base.join("cache");
    let runtime = dir.join("rt");
    for d in [&real_home, &cache, &runtime] {
        std::fs::create_dir_all(d).expect("dir");
    }
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let home_link = dir.join("homelink");
    std::os::unix::fs::symlink(&real_home, &home_link).expect("symlink");
    let account_home = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|u| u.dir)
        .expect("account home");
    let cases: [(&Path, &str); 6] = [
        (&real_home, "is or holds your home"),
        (&home_link, "is or holds your home"),
        (&dir, "is or holds your home"),
        (&account_home, "is or holds your home"),
        (&cache, "would lie in"),
        (&cache_base, "would lie in"),
    ];
    for (source, why) in cases {
        let out = playpen(
            &dir,
            &[
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--workspace-copy",
                source.to_str().expect("utf-8"),
                "--",
                "true",
            ],
            None,
        )
        .env("HOME", &home_link)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .expect("playpen");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}: {}",
            source.display(),
            show(&out)
        );
        assert!(
            stderr.contains("refused: --workspace-copy") && stderr.contains(why),
            "{}: {stderr}",
            source.display()
        );
        // Nothing of the run was made: no run directory (so no image), no
        // vsock directory.
        assert!(!cache.join("playpen").exists(), "{}", source.display());
        let made: Vec<_> = std::fs::read_dir(&runtime)
            .expect("runtime")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(made.is_empty(), "{}: {made:?}", source.display());
    }
}

/// th-3ezj3s: a teardown whose process or mount scan could not run is not
/// reported clean.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_teardown_whose_scans_could_not_run_is_not_reported_clean() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for (plant, problem) in [
        (
            "unreadable-proc",
            "the run's network namespace could not be checked for holders: cannot list",
        ),
        (
            "unreadable-mountinfo",
            "the host's mounts could not be checked for the run's directories: cannot read",
        ),
        (
            "no-netns-link",
            "the run's network namespace was not read while it ran, so its holders were not checked",
        ),
    ] {
        let dir = scratch(plant);
        let r = dir.join("r.json");
        let out = playpen(
            &dir,
            &[
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--report",
                r.to_str().expect("utf-8"),
                "--",
                "python3",
                "-c",
                "print('ran')",
            ],
            Some(plant),
        )
        .output()
        .expect("playpen");
        assert_eq!(out.status.code(), Some(1), "{plant}: {}", show(&out));
        let r = report(&r);
        let problems = r["hostile"]["teardown"]["problems"].to_string();
        assert!(problems.contains(problem), "{plant}: {problems}");
        let msg = r["message"].as_str().unwrap_or_default();
        assert!(
            msg.starts_with("the run was not cleaned up"),
            "{plant}: {msg}"
        );
    }
}

/// th-xbnui7: when the signalfd that reads the blocked stop signals cannot
/// be made (here EMFILE, the descriptor limit lowered for the real call),
/// the run is refused before anything starts and cleaned up; without the
/// fd the stop signals would stay blocked and could never cut the gate.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_run_whose_stop_signals_cannot_be_watched_is_refused_and_cleaned() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("signalfd");
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "print('ran')",
        ],
        Some("fail-signalfd"),
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("ran"),
        "{}",
        show(&out)
    );
    let r = report(&r);
    assert_eq!(r["outcome"], "not_started", "{r}");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("cannot watch for stop signals") && msg.contains("EMFILE"),
        "{msg}"
    );
    let h = &r["hostile"];
    assert!(
        h["failures"]
            .to_string()
            .contains("cannot watch for stop signals"),
        "{h}"
    );
    assert!(h.get("vmm_exit").is_none_or(Value::is_null), "{h}");
    assert_cleaned(&r);
}

/// An nft for one run: the real one, except that the cut (`add element`)
/// fails (`fail`) or hangs (`hang`, `sleep` in nft's place).
fn nft_wrapper(dir: &Path, mode: &str) -> PathBuf {
    let real = ["/usr/bin/nft", "/usr/sbin/nft"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .expect("nft");
    let cut = match mode {
        "fail" => "echo 'planted: nft refused the cut' >&2; exit 1",
        // Says it added the element, and did not.
        "noop" => "exit 0",
        // Leaves a descendant holding stderr, and fails.
        "held" => "sleep 30.61 & echo 'planted: refused, pipe held' >&2; exit 1",
        // The real nft.
        "real" => ":",
        // Writes without end on stderr.
        "flood" => "exec dd if=/dev/zero bs=65536 count=999999934 status=none >&2",
        _ => "exec sleep 30",
    };
    let path = dir.join(format!("nft-{mode}"));
    let script = format!(
        "#!/bin/sh\ncase \" $* \" in\n  *\" add element \"*) {cut} ;;\nesac\nexec {real} \"$@\"\n"
    );
    std::fs::write(&path, script).expect("wrapper");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// Processes whose command line names `path`.
fn processes_naming(path: &Path) -> Vec<String> {
    let want = path.to_string_lossy().into_owned();
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .map(|c| String::from_utf8_lossy(&c).replace('\0', " "))
        .filter(|c| c.contains(&want))
        .collect()
}

/// A stop (SIGTERM) during an established stream, with nft's cut made to
/// fail or hang: the report, what the listener got, and the wrapper.
fn stop_with_a_broken_cut(mode: &str) -> (Value, Stream, PathBuf) {
    let dir = scratch(&format!("cut-{mode}"));
    let (r, s, nft, _) = stop_a_stream(&dir, mode, None, None);
    (r, s, nft)
}

/// [`stop_with_a_broken_cut`] with a plant and a runtime directory of its
/// own if given; also how long playpen took to exit after the SIGTERM.
fn stop_a_stream(
    dir: &Path,
    mode: &str,
    plant: Option<&str>,
    runtime: Option<&Path>,
) -> (Value, Stream, PathBuf, Duration) {
    let s = stream();
    let nft = nft_wrapper(dir, mode);
    let r = dir.join("r.json");
    let allow = format!("{HOST}:{}/tcp", s.port);
    let job = stream_job(s.port);
    let mut cmd = playpen(
        dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            &allow,
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            &job,
        ],
        plant,
    );
    if let Some(rt) = runtime {
        cmd.env("XDG_RUNTIME_DIR", rt);
    }
    let child = cmd
        .env("PLAYPEN_NFT", &nft)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("playpen");
    let until = Instant::now() + Duration::from_secs(30);
    while s.got_at.lock().expect("got").len() < 20 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        s.got_at.lock().expect("got").len() >= 20,
        "the stream did not start"
    );
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).expect("pid"));
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).expect("SIGTERM");
    let stopped = Instant::now();
    // Never wait forever: past 40 s playpen is killed (and with it C and S,
    // which die with their parents), and the caller's bound fails. Its
    // output is read all the while, so a full pipe cannot stall it.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    let first = rx.recv_timeout(Duration::from_secs(40)).ok();
    let killed = first.is_none();
    if killed {
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
    }
    let out = first
        .unwrap_or_else(|| rx.recv().expect("wait"))
        .expect("wait");
    let took = stopped.elapsed();
    s.done.store(true, Ordering::SeqCst);
    if killed {
        println!("playpen was killed 40 s after the stop: {}", show(&out));
        return (Value::Null, s, nft, took);
    }
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    (report(&r), s, nft, took)
}

/// What a stop with a broken cut must show: the VMM gone within `bound`
/// of the stop, no byte at the listener after that (but bytes before),
/// the run failed and cleaned, and no nft or helper left.
fn assert_ended_within(r: &Value, s: &Stream, nft: &Path, bound: f64) {
    let h = &r["hostile"];
    let asked = h["stop_asked_at"]
        .as_f64()
        .unwrap_or_else(|| panic!("no stop_asked_at: {h}"));
    let gone = h["stop_to_vmm_gone_s"]
        .as_f64()
        .unwrap_or_else(|| panic!("no stop_to_vmm_gone_s: {h}"));
    println!(
        "stop_to_kill_s {} stop_to_vmm_gone_s {gone} cut_timed_out {} cut_error {}",
        h["stop_to_kill_s"], h["cut_timed_out"], h["cut_error"]
    );
    assert!(
        gone < bound,
        "the VMM was gone {gone} s after the stop, not within {bound} s"
    );
    let got_at = s.got_at.lock().expect("got").clone();
    assert!(got_at.iter().filter(|t| **t <= asked).count() >= 5);
    let late: Vec<f64> = got_at
        .iter()
        .filter(|t| **t > asked + bound)
        .map(|t| t - asked)
        .collect();
    assert!(
        late.is_empty(),
        "the listener got bytes {late:?} s after the stop"
    );
    assert!(h.get("cut_at").is_none_or(Value::is_null), "{h}");
    assert_eq!(r["outcome"], "error", "{r}");
    assert_cleaned(r);
    assert_eq!(
        processes_naming(nft),
        Vec::<String>::new(),
        "nft or its helper is left"
    );
}

/// th-1hprq6 (a): nft refuses the cut after a stop (no --until, so the
/// gate has no time rule to fall back on): the supervisor kills the VMM at
/// once. Bound: 0.4 s from the stop (playpen's own timeout is 0.5 s).
#[test]
fn a_cut_that_fails_kills_the_vmm_at_once() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let (r, s, nft) = stop_with_a_broken_cut("fail");
    assert_ended_within(&r, &s, &nft, 0.4);
    let h = &r["hostile"];
    let err = h["cut_error"].as_str().unwrap_or_default();
    assert!(err.contains("planted: nft refused the cut"), "{h}");
    assert_eq!(h["cut_timed_out"], false, "{h}");
    let kill = h["stop_to_kill_s"].as_f64().unwrap_or(f64::MAX);
    assert!(kill < 0.4, "{h}");
    assert!(
        h["failures"]
            .to_string()
            .contains("cannot cut: nft add element failed"),
        "{h}"
    );
}

/// th-1hprq6 (b): nft hangs on the cut: playpen does not wait for the
/// supervisor past 0.5 s and kills the VMM's leaf itself; the supervisor
/// kills the hung nft at 1.5 s. Bound: 0.9 s from the stop.
#[test]
fn a_cut_that_hangs_is_not_waited_for() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let (r, s, nft) = stop_with_a_broken_cut("hang");
    assert_ended_within(&r, &s, &nft, 0.9);
    let h = &r["hostile"];
    assert_eq!(h["cut_timed_out"], true, "{h}");
    let kill = h["stop_to_kill_s"].as_f64().unwrap_or(f64::MAX);
    assert!((0.5..0.8).contains(&kill), "{h}");
    let err = h["cut_error"].as_str().unwrap_or_default();
    assert!(
        err.contains("nft add element did not finish in time and was killed"),
        "{h}"
    );
    let failures = h["failures"].to_string();
    assert!(
        failures.contains("did not answer the cut within 500 ms"),
        "{failures}"
    );
}

/// th-2acv8r: nft says it added the cut (exits 0) but did not: the
/// read-back of the cut set does not confirm it, which is a failed cut, and
/// the VMM is killed at once. Bound: 0.4 s from the stop.
#[test]
fn a_cut_nft_did_not_apply_is_not_taken_for_one() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let (r, s, nft) = stop_with_a_broken_cut("noop");
    assert_ended_within(&r, &s, &nft, 0.4);
    let h = &r["hostile"];
    let err = h["cut_error"].as_str().unwrap_or_default();
    assert!(
        err.contains("the cut could not be confirmed: after nft add element exited 0, the cut set does not hold the cut mark"),
        "{h}"
    );
    assert_eq!(h["cut_timed_out"], false, "{h}");
}

/// th-3n9brx: nft fails the cut but leaves a background child holding its
/// stderr: the supervisor does not block on the pipe (it reads it without
/// blocking and stops 50 ms after nft's exit), kills nft's process group,
/// and kills the VMM. Bounds: the VMM gone within 0.4 s of the stop,
/// playpen exited within 8 s of it, and no sleep left. The killed child is
/// not called left running, and the final listing is made (bn-2rw2).
#[test]
fn a_cut_whose_nft_leaves_its_pipe_held_does_not_block_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("cut-held");
    let (r, s, nft, took) = stop_a_stream(&dir, "held", None, None);
    println!("held: playpen exited {took:?} after the stop");
    assert!(
        took < Duration::from_secs(8),
        "playpen took {took:?} after the stop"
    );
    assert_ended_within(&r, &s, &nft, 0.4);
    let h = &r["hostile"];
    let err = h["cut_error"].as_str().unwrap_or_default();
    assert!(err.contains("planted: refused, pipe held"), "{h}");
    assert_eq!(h["cut_timed_out"], false, "{h}");
    let failures = h["failures"].to_string();
    assert!(!failures.contains("left running"), "{h}");
    assert!(!r["dropped"].is_null(), "no final listing: {r}");
    assert_eq!(
        running(&["sleep", "30.61"]),
        0,
        "the helper's sleep is left"
    );
}

/// th-3n9brx: a supervisor stage that stops answering at the cut does not
/// hold playpen: it kills the VMM's leaf after 0.5 s, and C (so S and the
/// run's PID namespace) 10 s after the stop, then finishes and reports
/// the run failed and not cleaned. Bounds: VMM gone within 0.9 s, playpen
/// exited within 20 s of the stop.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_supervisor_that_stops_answering_does_not_hold_playpen() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("stall");
    // Short: the vsock socket paths must fit a socket address.
    let runtime = std::env::temp_dir().join(format!("pp-rt-{}", std::process::id()));
    std::fs::create_dir(&runtime).expect("rt");
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let (r, _s, _nft, took) = stop_a_stream(&dir, "real", Some("stall-supervisor"), Some(&runtime));
    // What a killed supervisor could not remove: its vsock directory,
    // the subordinate ID's, removed here through a user namespace.
    let _ = Command::new("unshare")
        .args(["--map-root-user", "--map-auto", "rm", "-r"])
        .arg(&runtime)
        .status();
    println!("stall: playpen exited {took:?} after the stop");
    assert!(
        took < Duration::from_secs(20),
        "playpen took {took:?} after the stop"
    );
    let h = &r["hostile"];
    assert_eq!(h["cut_timed_out"], true, "{h}");
    let gone = h["stop_to_vmm_gone_s"].as_f64().unwrap_or(f64::MAX);
    assert!(gone < 0.9, "{h}");
    let failures = h["failures"].to_string();
    assert!(
        failures.contains(
            "the supervisor stage did not finish within 10 s of the stop; playpen killed it"
        ),
        "{failures}"
    );
    assert_eq!(r["outcome"], "error", "{r}");
    assert_ne!(h["teardown"]["problems"], serde_json::json!([]), "{h}");
}

/// Processes whose command line is exactly `args`.
fn running(args: &[&str]) -> usize {
    let want = args.join("\0") + "\0";
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .filter(|c| c == want.as_bytes())
        .count()
}

/// The names in `dir`, or none when it cannot be read.
fn names_in(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir).map_or_else(
        |_| BTreeSet::new(),
        |d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        },
    )
}

/// What the run of launcher `pid` made among `now`: the names not in
/// `before` that are named `PID-…`, as a run names its directory
/// (`src/hostile.rs` `RunDirs::make`). Another process's run, made in the
/// same window, is never this run's, so the case can run beside other
/// hostile runs (review R7 of the bn-3ngg recheck).
fn made_by(now: &BTreeSet<String>, pid: u32, before: &BTreeSet<String>) -> Vec<String> {
    let prefix = format!("{pid}-");
    now.difference(before)
        .filter(|n| n.starts_with(&prefix))
        .cloned()
        .collect()
}

/// Another process's run directory, made while this case ran, is not
/// this run's, nor is one whose name only starts with the same digits; a
/// new one named for its own launcher is (review R7).
#[test]
fn a_run_owns_only_the_new_names_of_its_own_launcher() {
    let set =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|n| (*n).to_owned()).collect() };
    let before = set(&["111-000000001", "222-000000002"]);
    let now = set(&[
        "111-000000001",
        "222-000000002",
        "333-000000003",
        "1111-000000004",
        "111x",
    ]);
    assert_eq!(made_by(&now, 111, &before), Vec::<String>::new());
    let now = set(&["111-000000001", "111-000000005", "333-000000003"]);
    assert_eq!(made_by(&now, 111, &before), ["111-000000005"]);
    assert_eq!(made_by(&now, 333, &before), ["333-000000003"]);
}

/// A runtime directory too long for the vsock socket paths (107 bytes) is
/// refused before any of the run's directories is made.
#[test]
fn a_runtime_directory_too_long_for_the_sockets_is_refused_leaving_nothing() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("long-rt");
    let runtime = dir.join("r".repeat(90));
    std::fs::create_dir(&runtime).expect("rt");
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let runs = cache_home().join("playpen/hostile");
    let before = names_in(&runs);
    let child = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--",
            "true",
        ],
        None,
    )
    .env("XDG_RUNTIME_DIR", &runtime)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("playpen");
    let pid = child.id();
    let out = child.wait_with_output().expect("playpen");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("over the 107"),
        "{}",
        show(&out)
    );
    let left = made_by(&names_in(&runs), pid, &before);
    assert!(left.is_empty(), "a run directory was left: {left:?}");
    assert_eq!(
        std::fs::read_dir(&runtime).expect("rt").count(),
        0,
        "a vsock directory was left"
    );
}

/// th-17rvvk: nft writes without end at the cut: the supervisor closes the
/// stream at 64 KiB (the writer dies of SIGPIPE), takes it as a failed cut,
/// and kills the VMM. Bound: gone within 0.4 s of the stop.
#[test]
fn a_cut_whose_nft_floods_its_output_does_not_block_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("cut-flood");
    let (r, s, nft, took) = stop_a_stream(&dir, "flood", None, None);
    println!("flood: playpen exited {took:?} after the stop");
    assert_ended_within(&r, &s, &nft, 0.4);
    let err = r["hostile"]["cut_error"].as_str().unwrap_or_default();
    assert!(err.contains("nft add element failed"), "{}", r["hostile"]);
    assert!(
        err.contains("[output truncated at 64 KiB]"),
        "{}",
        r["hostile"]
    );
    let dd = [
        "dd",
        "if=/dev/zero",
        "bs=65536",
        "count=999999934",
        "status=none",
    ];
    assert_eq!(running(&dd), 0, "the helper's dd is left");
}

/// bn-ydp6: a mount on the host that has stopped answering, of no concern
/// of the run's, neither holds the run's end up nor changes its result: it
/// is named, and the exit status is the command's.
#[test]
fn a_hung_mount_on_the_host_does_not_hold_up_the_end_of_a_run_and_is_named() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("hung-mount");
    let hung = dir.join("hung");
    std::fs::write(&hung, "").expect("write");
    let fuse = fuse_pass::FusePass::mount(&hung, "x");
    let r = dir.join("r.json");
    let mut child = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "raise SystemExit(7)",
        ],
        None,
    )
    .stderr(std::fs::File::create(dir.join("err")).expect("err"))
    .spawn()
    .expect("playpen");
    fuse.playpen(child.id());
    fuse.silence();
    let until = Instant::now() + Duration::from_secs(90);
    let status = loop {
        if let Some(s) = child.try_wait().expect("wait") {
            break Some(s);
        }
        if Instant::now() > until {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let held = fuse.held();
    if status.is_none() {
        fuse.end();
        let _ = child.kill();
        let _ = child.wait();
    }
    let status = status.expect("playpen had not ended the run");
    let err = std::fs::read_to_string(dir.join("err")).unwrap_or_default();
    println!("OBS hung-mount: {held} stats held; {err}");
    assert!(held > 0, "nothing asked for the hung mount: {err}");
    let r = report(&r);
    assert_eq!(status.code(), Some(7), "{err}");
    assert_cleaned(&r);
    assert_eq!(r["outcome"], "ran", "{err}");
    let notices = r["hostile"]["teardown"]["notices"].to_string();
    let named = format!("{} (the host's mounts): no answer in", hung.display());
    assert!(
        notices.contains(&named) && err.contains(&named),
        "{notices}\n{err}"
    );
}

/// bn-ydp6: a mount of the guest's output made in the run's own mount
/// namespace, which no table of the host's shows, is found once the
/// supervisor has ended, and the run is reported not cleaned.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_mount_of_the_output_in_the_runs_own_namespace_is_a_problem() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("own-mount");
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "print('ran')",
        ],
        Some("mount-export"),
    )
    .output()
    .expect("playpen");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    let r = report(&r);
    let t = &r["hostile"]["teardown"];
    let problems = t["problems"].to_string();
    assert!(
        problems.contains("of the run's own mounts name the run's directories"),
        "{t}"
    );
    assert_eq!(t["host_mounts_naming_run"], 0, "{t}");
}

/// A whole run with `plant`, which makes a mount at `private/self` of the
/// working directory, below a directory that this user may not enter: that
/// mount's point, playpen's output and the report.
fn run_with_private_mount(plant: &str) -> (PathBuf, std::process::Output, Value) {
    let dir = scratch(plant);
    let r = dir.join("r.json");
    let out = playpen(
        &dir,
        &[
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            r.to_str().expect("utf-8"),
            "--",
            "python3",
            "-c",
            "raise SystemExit(7)",
        ],
        Some(plant),
    )
    .output()
    .expect("playpen");
    let private = dir.join("private");
    let mode = std::fs::metadata(&private).map(|m| m.permissions().mode() & 0o777);
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let dev = |p: &Path| std::os::unix::fs::MetadataExt::dev(&std::fs::metadata(p).expect("stat"));
    assert_eq!(mode.ok(), Some(0), "the plant did not run");
    assert_eq!(
        dev(&dir),
        dev(&cache_home()),
        "the run's files are on another filesystem: the case tests nothing"
    );
    let r = report(&r);
    println!("OBS {plant}: {}", r["hostile"]["teardown"]);
    (private.join("self"), out, r)
}

/// bn-ydp6: a mount of the run's own filesystem that no `stat` reaches, a
/// directory bound onto itself below one that this user may not enter, as
/// dockerd makes them: the run passes, is clean, and the report has the
/// notice. The mount is made in the run's own namespace, since one in the
/// host's needs root; the teardown looks at both alike.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_mount_of_the_runs_filesystem_that_no_stat_reaches_does_not_fail_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let (at, out, r) = run_with_private_mount("private-mount");
    assert_eq!(out.status.code(), Some(7), "{}", show(&out));
    assert_cleaned(&r);
    assert_eq!(r["outcome"], "ran", "{r}");
    let notices = r["hostile"]["teardown"]["notices"].to_string();
    let named = format!("{} (the run's own mounts): Permission denied", at.display());
    assert!(
        notices.contains(&named)
            && notices.contains("by its entry in mountinfo is not one of them: "),
        "{notices}"
    );
    assert!(show(&out).contains(&named), "{}", show(&out));
}

/// bn-ydp6: the same with a file of the run's that is not in its output, the
/// VMM's config: the run fails and names the mount, and no notice calls it
/// harmless.
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_mount_of_a_run_file_that_no_stat_reaches_fails_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let (at, out, r) = run_with_private_mount("private-run-file");
    assert_eq!(out.status.code(), Some(1), "{}", show(&out));
    let t = &r["hostile"]["teardown"];
    let (problems, notices) = (t["problems"].to_string(), t["notices"].to_string());
    let at = at.display().to_string();
    assert!(
        problems.contains("1 of the run's own mounts name the run's directories: ")
            && problems.contains(&at),
        "{t}"
    );
    assert!(!notices.contains(&at), "{t}");
    assert_eq!(t["host_mounts_naming_run"], 0, "{t}");
}

/// A hostile run on a pass served over FUSE (bn-2nj6), and when each
/// connection of the guest, one every 0.1 s, reached the listener here.
struct PassRun {
    dir: PathBuf,
    port: u16,
    fuse: FusePass,
    child: std::process::Child,
    reached: Arc<Mutex<Vec<f64>>>,
    /// Tells the guest, at its next connection, to end with status 0.
    finish: Arc<std::sync::atomic::AtomicBool>,
}

/// What a [`PassRun`] is started with beyond the usual.
#[derive(Default)]
struct With<'a> {
    env: &'a [(&'a str, &'a Path)],
    args: &'a [&'a str],
    plant: Option<&'a str>,
    /// Files made in the run's working directory before it starts.
    files: &'a [&'a str],
    /// The pass's `valid_until`, in place of an hour from now.
    until: Option<time::OffsetDateTime>,
}

/// After this much of a stall nothing of the guest's may arrive: the
/// bound, 7.1 s, and what was in flight, on a loaded host.
const CLOSED_WITHIN: f64 = 8.0;

impl PassRun {
    fn text(port: u16, revoked: bool) -> String {
        let at = |hours: i64| {
            (time::OffsetDateTime::now_utc() + time::Duration::hours(hours))
                .replace_nanosecond(0)
                .expect("a time")
                .format(&time::format_description::well_known::Rfc3339)
                .expect("a time")
        };
        format!(
            "format = 1\nid = \"stalled-1\"\nname = \"Stalled\"\n\n[approval]\nowner = \"Pat\"\nreference = \"r\"\noperator = \"Sam\"\nvalid_from = {}\nvalid_until = {}\nrevoked = {revoked}\n\n[[destination]]\nlabel = \"web\"\naddress = \"{HOST}\"\nprotocol = \"tcp\"\nports = {port}\n",
            at(-1),
            at(1),
        )
    }

    /// Starts the run, whose guest connects every 0.1 s, and waits until it
    /// has connected 10 times.
    fn start(name: &str) -> Self {
        Self::start_with(name, &With::default())
    }

    fn start_with(name: &str, with: &With<'_>) -> Self {
        let mut run = Self::launch_with(name, with, Self::connecting, |_, _| {});
        let until = Instant::now() + Duration::from_secs(60);
        while run.reached.lock().expect("reached").len() < 10 {
            assert!(
                Instant::now() < until && run.child.try_wait().expect("wait").is_none(),
                "the guest never got going: {}",
                run.err()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        run
    }

    /// Python that connects every 0.1 s for 2 minutes, or until it is sent
    /// a byte.
    fn connecting(port: u16) -> String {
        format!(
            "import socket, sys, time\nend = time.time() + 120\nwhile time.time() < end:\n    try:\n        with socket.create_connection((\"{HOST}\", {port}), timeout=1) as s:\n            if s.recv(1):\n                sys.exit(0)\n    except OSError:\n        pass\n    time.sleep(0.1)\n"
        )
    }

    /// Starts a run of the Python `job` makes for the listener's port;
    /// `then` gets the pass and the port at once, with playpen's re-reads
    /// told from its first read ([`Who::BrokerMain`]: a child of playpen).
    fn launch(name: &str, job: fn(u16) -> String, then: impl FnOnce(&FusePass, u16)) -> Self {
        Self::launch_with(name, &With::default(), job, then)
    }

    fn launch_with(
        name: &str,
        with: &With<'_>,
        job: fn(u16) -> String,
        then: impl FnOnce(&FusePass, u16),
    ) -> Self {
        let dir = scratch(name);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let reached = Arc::new(Mutex::new(Vec::new()));
        let finish = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (r, f) = (Arc::clone(&reached), Arc::clone(&finish));
        std::thread::spawn(move || {
            for mut c in listener.incoming().flatten() {
                r.lock().expect("reached").push(now());
                if f.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::io::Write::write_all(&mut c, b"x");
                }
            }
        });
        for f in with.files {
            std::fs::write(dir.join(f), "").expect("write");
        }
        let pass = dir.join("pass");
        std::fs::create_dir(&pass).expect("mkdir");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let file = pass.join("test.pass.toml");
        std::fs::write(&file, "").expect("write");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let mut text = Self::text(port, false);
        if let Some(until) = with.until {
            let from = text.find("valid_until = ").expect("the pass's end");
            let end = text[from..].find('\n').expect("its line") + from;
            let until = until
                .format(&time::format_description::well_known::Rfc3339)
                .expect("a time");
            text.replace_range(from..end, &format!("valid_until = {until}"));
        }
        let fuse = FusePass::mount(&file, &text);
        let out = |n: &str| std::fs::File::create(dir.join(n)).expect("create");
        let (r, job) = (dir.join("r.json"), job(port));
        let mut args = vec![
            "--experimental-hostile-preview",
            "--pass",
            file.to_str().expect("utf-8"),
            "--report",
            r.to_str().expect("utf-8"),
        ];
        args.extend(with.args);
        args.extend(["--", "python3", "-c", &job]);
        let mut cmd = playpen(&dir, &args, with.plant);
        cmd.envs(with.env.iter().copied());
        let child = cmd
            .stdout(out("out"))
            .stderr(out("err"))
            .spawn()
            .expect("playpen");
        fuse.playpen(child.id());
        then(&fuse, port);
        Self {
            dir,
            port,
            fuse,
            child,
            reached,
            finish,
        }
    }

    /// The guest ends by itself, with status 0, at its next connection.
    fn finish(&self) {
        self.finish
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn signal(&self, signal: nix::sys::signal::Signal) {
        let pid = nix::unistd::Pid::from_raw(i32::try_from(self.child.id()).expect("pid"));
        nix::sys::signal::kill(pid, signal).expect("kill");
    }

    /// Waits for a re-read that is held.
    fn a_held_read(&self) {
        let until = Instant::now() + Duration::from_secs(20);
        while self.fuse.held() == 0 {
            assert!(Instant::now() < until, "no re-read: {}", self.err());
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The report of a run that ended, failed, within `limit`.
    fn failed(&mut self, limit: Duration) -> Value {
        let (_, code) = self.exits(limit).expect("playpen had not ended the run");
        assert_eq!(code, 1, "{}", self.err());
        let r = report(&self.dir.join("r.json"));
        println!(
            "OBS   reason: {}; lapse {}; lapsed packets {}",
            r["stop_reason"], r["hostile"]["pass_lapse"], r["hostile"]["lapsed_packets"]
        );
        r
    }

    fn err(&self) -> String {
        std::fs::read_to_string(self.dir.join("err")).unwrap_or_default()
    }

    /// Waits up to `limit` for playpen to exit; when it did, and its code.
    fn exits(&mut self, limit: Duration) -> Option<(f64, i32)> {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if let Some(st) = self.child.try_wait().expect("wait") {
                return Some((now(), st.code().unwrap_or(-1)));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// How long after `from` the last connection came, and how many did.
    fn after(&self, from: f64) -> (usize, f64) {
        let mut after = self.reached.lock().expect("reached").clone();
        after.retain(|t| *t > from);
        (after.len(), after.last().map_or(0.0, |t| t - from))
    }
}

impl Drop for PassRun {
    fn drop(&mut self) {
        // First: a playpen waiting in a held read does not end.
        self.fuse.end();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn fuse_or_skip() -> bool {
    let there = Path::new("/usr/bin/fusermount3").exists();
    if !there {
        println!("SKIPPED: fusermount3 is not installed");
    }
    there && images_or_skip()
}

/// Every read of the pass stalls and the pass is then revoked (bn-2nj6):
/// the guest's network closes within the bound, and the run ends, failed,
/// saying that the pass did not answer.
#[test]
fn a_pass_revoked_while_its_re_reads_stall_ends_the_run() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("stalled-revoked");
    let from = now();
    run.fuse.silence();
    run.fuse.set(&PassRun::text(run.port, true));
    let ended = run.exits(Duration::from_secs(30));
    let (n, last) = run.after(from);
    println!(
        "OBS stalled-revoked: {n} connections after the stall, the last {last:.2} s after it; ended {:?}",
        ended.map(|(at, code)| (at - from, code))
    );
    assert!(
        last < CLOSED_WITHIN,
        "a connection {last:.2} s after the stall ({n} in all)"
    );
    let (_, code) = ended.expect("playpen had not ended the run");
    assert_eq!(code, 1, "{}", run.err());
    let r = report(&run.dir.join("r.json"));
    assert_eq!(r["stopped_by_pass"], true, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(
        why.contains("test.pass.toml did not answer a re-read within 3 s"),
        "{why}"
    );
    assert_cleaned(&r);
}

/// A pass that answers at once: an edit that changes nothing the run uses
/// is accepted, and the run goes on past the lease it had then; the pass is
/// then revoked, and the next re-read ends the run, for that reason
/// (bn-2nj6).
#[test]
fn a_pass_edited_and_then_revoked_ends_the_run_at_the_next_re_read() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("edited-revoked");
    let from = now();
    let good = PassRun::text(run.port, false);
    let edited = good.replace("name = \"Stalled\"", "name = \"Edited\"");
    assert_ne!(good, edited);
    run.fuse.set(&edited);
    std::thread::sleep(Duration::from_secs(10));
    let (_, last) = run.after(from);
    assert!(last > 9.0, "the last connection {last:.2} s after the edit");
    let from = now();
    run.fuse
        .set(&edited.replace("revoked = false", "revoked = true"));
    let r = run.failed(Duration::from_secs(30));
    let (n, last) = run.after(from);
    println!(
        "OBS edited-revoked: {n} connections after the revocation, the last {last:.2} s after it"
    );
    // The next re-read is due within 2 s; at 3 s more a silent pass would
    // have ended the run.
    assert!(last < 4.0, "{last:.2} s");
    assert_eq!(r["stopped_by_pass"], true, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(
        why.contains("no longer permits anything (revoked)"),
        "{why}"
    );
    assert!(r["hostile"]["pass_lapse"].is_null(), "{r}");
    assert_eq!(r["hostile"]["lapsed_packets"], 0, "{r}");
    assert_cleaned(&r);
}

/// `signal` while a re-read stalls ends the run at once, not when the read
/// gives up (bn-2nj6).
fn signal_during_a_stall(signal: nix::sys::signal::Signal) {
    let mut run = PassRun::start(&format!("stalled-{signal}"));
    run.fuse.silence();
    run.a_held_read();
    let from = now();
    run.signal(signal);
    let ended = run.exits(Duration::from_secs(20));
    let (n, last) = run.after(from);
    println!(
        "OBS stalled-signal: {n} connections after {signal}, the last {last:.2} s after it; ended {:?}",
        ended.map(|(at, code)| (at - from, code))
    );
    // Before the 3 s a read may take, so it is the signal that ended it.
    assert!(last < 2.0, "a connection {last:.2} s after {signal}");
    let (_, code) = ended.expect("playpen had not ended the run");
    assert_eq!(code, 1, "{}", run.err());
    let r = report(&run.dir.join("r.json"));
    assert_eq!(r["stop_reason"], format!("playpen got {signal}"), "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    assert_cleaned(&r);
}

#[test]
fn a_sigterm_while_a_re_read_stalls_ends_the_run() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    signal_during_a_stall(nix::sys::signal::Signal::SIGTERM);
}

/// The other stop signals, the same (bn-2nj6).
#[test]
fn each_other_stop_signal_while_a_re_read_stalls_ends_the_run() {
    use nix::sys::signal::Signal;
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for signal in [Signal::SIGINT, Signal::SIGHUP, Signal::SIGQUIT] {
        signal_during_a_stall(signal);
    }
}

/// The approval's end while a re-read stalls ends the run then, not when
/// the read gives up (bn-2nj6).
#[test]
fn the_approvals_end_while_a_re_read_stalls_ends_the_run() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let end = (time::OffsetDateTime::now_utc() + Duration::from_secs(25))
        .replace_nanosecond(0)
        .expect("a time");
    let until = end
        .format(&time::format_description::well_known::Rfc3339)
        .expect("a time");
    let mut run = PassRun::start_with(
        "stalled-until",
        &With {
            args: &["--until", &until],
            ..With::default()
        },
    );
    #[expect(clippy::cast_precision_loss, reason = "a time in this century")]
    let end = end.unix_timestamp() as f64;
    // The next re-read begins within 2 s of this, so before the end, and
    // its 3 s are over only after it.
    let left = end - 2.3 - now();
    assert!(left > 0.0, "the run took too long to start");
    std::thread::sleep(Duration::from_secs_f64(left));
    run.fuse.silence();
    run.a_held_read();
    let held = now();
    assert!(held < end, "no stall before the end");
    let r = run.failed(Duration::from_secs(20));
    let (n, last) = run.after(end);
    println!(
        "OBS stalled-until: held {:.2} s before the end; {n} connections after it, the last {last:.2} s after it",
        end - held
    );
    assert!(last < 0.5, "{last:.2} s");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(why.contains("the approval ended at"), "{why}");
    // The kernel's own time rule closes the network: this is playpen's part,
    // before the read gives up.
    let asked = r["hostile"]["stop_asked_at"].as_f64().expect("a stop");
    assert!((0.0..0.5).contains(&(asked - end)), "{:.2} s", asked - end);
    assert_eq!(r["stopped_by_until"], true, "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    assert_cleaned(&r);
}

/// A re-read whose process dies has found nothing: it is made again and the
/// run goes on. When every one dies, the run ends with its lease, and says
/// that the pass was not checked, not that it was revoked (bn-2nj6).
#[test]
fn a_re_read_that_dies_is_made_again_until_the_lease_ends() {
    use nix::sys::signal::{Signal, kill};
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("dying-reads");
    let pid = run.child.id();
    let (_, c) = supervisor_and_parent(pid);
    // The kill counts once the read it waits in is answered.
    let kill_one = |run: &PassRun| {
        let child = re_read_of(pid, c).expect("the re-read that waits");
        kill(child, Signal::SIGKILL).expect("SIGKILL");
        run.fuse.answer_held(true);
    };
    run.fuse.stall(|a| a.offset == 0);
    run.a_held_read();
    kill_one(&run);
    run.fuse.release(true);
    let from = now();
    std::thread::sleep(Duration::from_secs(9));
    let (_, last) = run.after(from);
    assert!(last > 8.0, "the last connection {last:.2} s after the kill");

    run.fuse.stall(|a| a.offset == 0);
    let from = now();
    let until = Instant::now() + Duration::from_secs(20);
    let mut killed = 0;
    while run.child.try_wait().expect("wait").is_none() {
        assert!(Instant::now() < until, "{killed} killed: {}", run.err());
        // Not one that the stop has killed already.
        if run.fuse.held() > 0 && re_read_of(pid, c).is_some() {
            kill_one(&run);
            killed += 1;
        } else {
            run.fuse.answer_held(true);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let (n, last) = run.after(from);
    println!("OBS dying-reads: {killed} killed; {n} connections, the last {last:.2} s after");
    let r = run.failed(Duration::from_secs(1));
    assert!(killed > 5, "{killed}");
    assert!((3.0..CLOSED_WITHIN).contains(&last), "{last:.2} s");
    assert_eq!(r["hostile"]["pass_lapse"], "not-checked", "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(
        why.contains("could not be re-read for 7 s") && why.contains("killed by SIGKILL"),
        "{why}"
    );
    assert_cleaned(&r);
}

/// A guest that ends by itself, with status 0, at the start of a re-read
/// that takes 2.7 s; the pass is `revoked` when that one reads it. With
/// playpen's exit code, and the report.
fn ends_during_a_slow_re_read(name: &str, revoked: bool) -> (i32, Value) {
    let mut run = PassRun::start(name);
    run.fuse.stall(|a| a.offset == 0);
    if revoked {
        run.fuse.set(&PassRun::text(run.port, true));
    }
    run.a_held_read();
    let held = Instant::now();
    run.finish();
    std::thread::sleep(Duration::from_millis(2700).saturating_sub(held.elapsed()));
    assert!(!vmm_runs(run.child.id()), "the guest had not ended");
    run.fuse.release(false);
    let ended = run.exits(Duration::from_secs(20));
    let (_, code) = ended.expect("playpen had not ended the run");
    let r = report(&run.dir.join("r.json"));
    println!(
        "OBS {name}: exit {code} {:.2} s after the read began; reason: {}; {}",
        held.elapsed().as_secs_f64(),
        r["stop_reason"],
        run.err().trim().replace('\n', " | ")
    );
    (code, r)
}

/// A run that ends by itself during a re-read that is slow, but in time,
/// waits for it: a good pass leaves the run's own result, and one revoked
/// fails it (P1 of bn-2nj6's review).
#[test]
fn a_run_that_ends_during_a_slow_re_read_waits_for_its_answer() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let (code, r) = ends_during_a_slow_re_read("ends-slow-good", false);
    assert_eq!(code, 0, "{r}");
    assert_eq!(r["hostile"]["failures"], serde_json::json!([]), "{r}");
    assert!(r["stop_reason"].is_null(), "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    assert_cleaned(&r);
    let (code, r) = ends_during_a_slow_re_read("ends-slow-revoked", true);
    assert_eq!(code, 1, "{r}");
    assert_eq!(r["stopped_by_pass"], true, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(
        why.contains("no longer permits anything (revoked)"),
        "{why}"
    );
    assert_cleaned(&r);
}

/// A run that ends by itself while a re-read stalls fails when that read's
/// 3 s are over: nobody could confirm its pass (P1 of bn-2nj6's review).
/// SIGTERM ends that wait at once.
#[test]
fn a_run_that_ends_while_a_re_read_stalls_fails_unconfirmed() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for signalled in [false, true] {
        let mut run = PassRun::start(if signalled {
            "ends-stalled-signal"
        } else {
            "ends-stalled"
        });
        run.fuse.silence();
        run.a_held_read();
        let held = now();
        run.finish();
        if signalled {
            let until = Instant::now() + Duration::from_secs(2);
            while vmm_runs(run.child.id()) {
                assert!(Instant::now() < until, "the guest had not ended");
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(700));
            run.signal(nix::sys::signal::Signal::SIGTERM);
        }
        let r = run.failed(Duration::from_secs(20));
        println!(
            "OBS ends-stalled {signalled}: {:.2} s after the read began; {}",
            now() - held,
            run.err().trim().replace('\n', " | ")
        );
        let why = r["stop_reason"].as_str().unwrap_or_default();
        if signalled {
            assert_eq!(why, "playpen got SIGTERM", "{r}");
            // The command's own status is kept, though the run fails
            // (bn-3car).
            assert_eq!(r["hostile"]["exit_claimed"], "exit 0", "{r}");
        } else {
            assert!(
                why.contains("the run had already ended, but at its last check")
                    && why.contains("did not answer a re-read within 3 s"),
                "{why}"
            );
        }
        assert_eq!(r["stopped_by_pass"], !signalled, "{r}");
        assert_cleaned(&r);
    }
}

/// The re-read that a run which ended by itself waits for dies, once the
/// supervisor is gone too. It is made again: one that then finds the pass
/// good leaves the run's own result; and when each one dies, the run fails
/// 7 s after the last good re-read began, for nobody confirmed its pass
/// (P1 of bn-2nj6's review).
#[test]
fn a_run_that_ends_while_its_re_reads_die_fails_unless_one_answers() {
    use nix::sys::signal::{Signal, kill};
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for every in [false, true] {
        let name = if every {
            "ends-all-die"
        } else {
            "ends-one-dies"
        };
        let mut run = PassRun::start(name);
        let pid = run.child.id();
        let (s, c) = supervisor_and_parent(pid);
        run.fuse.stall(|a| a.offset == 0);
        run.a_held_read();
        let held = now();
        run.finish();
        let until = Instant::now() + Duration::from_secs(2);
        while Path::new(&format!("/proc/{s}")).exists() {
            assert!(Instant::now() < until, "{name}: the run had not ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Its parent ends at once after it, and playpen sees that.
        std::thread::sleep(Duration::from_millis(100));
        let reads = run.fuse.asked().len();
        let until = Instant::now() + Duration::from_secs(20);
        let mut killed = 0;
        while run.child.try_wait().expect("wait").is_none() {
            assert!(Instant::now() < until, "{name}: {killed} killed");
            // The kill counts once the read it waits in is answered.
            if run.fuse.held() > 0
                && let Some(child) = re_read_of(pid, c)
            {
                kill(child, Signal::SIGKILL).expect("SIGKILL");
                killed += 1;
                if every {
                    run.fuse.answer_held(true);
                } else {
                    run.fuse.release(true);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let (_, code) = run.exits(Duration::from_secs(1)).expect("it has ended");
        let r = report(&run.dir.join("r.json"));
        let h = &r["hostile"];
        let asked = h["stop_asked_at"].as_f64().map(|at| at - held);
        println!(
            "OBS {name}: exit {code}; {killed} killed; given up {asked:?} s after the first was held; reason: {}",
            r["stop_reason"]
        );
        assert_eq!(r["stopped_by_pass"], false, "{name}: {r}");
        assert_cleaned(&r);
        if !every {
            assert_eq!(killed, 1, "{name}");
            assert!(run.fuse.asked().len() > reads, "{name}: not made again");
            assert_eq!(code, 0, "{name}: {r}");
            assert_eq!(h["failures"], serde_json::json!([]), "{name}: {h}");
            assert!(r["stop_reason"].is_null(), "{name}: {r}");
            assert!(h["pass_lapse"].is_null(), "{name}: {h}");
            continue;
        }
        assert_eq!(code, 1, "{name}: {r}");
        assert!(killed > 5, "{name}: {killed}");
        // The last good one began about 2 s before the one held first.
        let asked = asked.expect("a stop");
        assert!((4.0..7.2).contains(&asked), "{name}: {asked:.2} s");
        assert_eq!(h["pass_lapse"], "not-checked", "{name}: {h}");
        let why = r["stop_reason"].as_str().unwrap_or_default();
        assert!(!why.contains("network"), "{name}: {why}");
        for words in [
            "the run had already ended, but at its last check the pass",
            "could not be re-read for 7 s",
            "it was not checked: it was killed by SIGKILL",
        ] {
            assert!(why.contains(words), "{name}: {why}");
        }
    }
}

/// The approval ends, and the pass expires with it, after the run has ended
/// by itself and while its last check is waited for: neither counts against
/// a run that was over in time, also when that check has to be made again
/// and so begins after the end (bn-2nj6's review).
#[test]
fn an_approval_that_ends_after_the_run_does_not_fail_it() {
    use nix::sys::signal::{Signal, kill};
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for dies in [false, true] {
        let name = if dies { "after-end-dies" } else { "after-end" };
        let until = (time::OffsetDateTime::now_utc() + Duration::from_secs(25))
            .replace_nanosecond(0)
            .expect("a time");
        let mut run = PassRun::start_with(
            name,
            &With {
                until: Some(until),
                // So that a check begins when this test wants one.
                args: &["--pass-recheck-ms", "100"],
                ..With::default()
            },
        );
        #[expect(clippy::cast_precision_loss, reason = "a time in this century")]
        let end = until.unix_timestamp() as f64;
        let pid = run.child.id();
        let (s, c) = supervisor_and_parent(pid);
        let left = end - 2.0 - now();
        assert!(left > 0.0, "{name}: the run took too long to start");
        std::thread::sleep(Duration::from_secs_f64(left));
        run.fuse.stall(|a| a.offset == 0);
        run.a_held_read();
        let held = now();
        run.finish();
        while Path::new(&format!("/proc/{s}")).exists() {
            assert!(now() < end - 0.2, "{name}: the run had not ended");
            std::thread::sleep(Duration::from_millis(5));
        }
        let over = now();
        std::thread::sleep(Duration::from_secs_f64((end + 0.4 - over).max(0.0)));
        assert!(
            run.child.try_wait().expect("wait").is_none(),
            "{name}: playpen did not wait: {}",
            run.err()
        );
        if dies {
            let child = re_read_of(pid, c).expect("the re-read that waits");
            kill(child, Signal::SIGKILL).expect("SIGKILL");
        }
        run.fuse.release(true);
        let ended = run.exits(Duration::from_secs(20));
        let (_, code) = ended.expect("playpen had not ended the run");
        let r = report(&run.dir.join("r.json"));
        println!(
            "OBS {name}: held {:.2} s and over {:.2} s before the end; exit {code}; reason: {}; ended_at {}",
            end - held,
            end - over,
            r["stop_reason"],
            r["ended_at"]
        );
        assert_eq!(code, 0, "{name}: {r}");
        assert!(r["stop_reason"].is_null(), "{name}: {r}");
        assert_eq!(r["stopped_by_until"], false, "{name}: {r}");
        assert_eq!(r["stopped_by_pass"], false, "{name}: {r}");
        assert_eq!(
            r["hostile"]["failures"],
            serde_json::json!([]),
            "{name}: {r}"
        );
        let shown = r["ended_at"].as_str().expect("when it ended");
        let shown =
            time::OffsetDateTime::parse(shown, &time::format_description::well_known::Rfc3339)
                .expect("a time");
        assert!(
            shown < until,
            "{name}: ended at {shown}, not before {until}"
        );
        assert_cleaned(&r);
    }
}

/// The lease's first grant refused by the kernel, every time: playpen gives
/// up when the lease it asked for would have ended, says why, and runs
/// nothing (P2 of bn-2nj6's review). The nft here removes the gate just
/// after playpen has read it back for the second and last time.
#[test]
fn a_first_grant_that_keeps_failing_refuses_the_run() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("ungranted-nft");
    let nft = nft_wrapper(&dir, "real");
    let script = std::fs::read_to_string(&nft).expect("the wrapper");
    let count = dir.join("listings");
    std::fs::write(
        &nft,
        script.replace(
            "case \" $* \" in\n",
            &format!(
                "case \" $* \" in\n  *\" list table \"*) echo >>{0}\n    if [ \"$(wc -l <{0})\" = 2 ]; then /usr/bin/env nft \"$@\"; exec /usr/bin/env nft delete table inet playpen; fi ;;\n",
                count.display()
            ),
        ),
    )
    .expect("the wrapper");
    let mut run = PassRun::launch_with(
        "ungranted",
        &With {
            env: &[("PLAYPEN_NFT", nft.as_path())],
            ..With::default()
        },
        one_connect,
        |_, _| {},
    );
    let from = now();
    let r = run.failed(Duration::from_secs(40));
    println!(
        "OBS ungranted: ended {:.2} s after the start; {}",
        now() - from,
        run.err().trim().replace('\n', " | ")
    );
    let failures = r["hostile"]["failures"].to_string();
    assert!(
        failures.contains("could not be granted within 7 s")
            && failures.contains("the kernel refused it: ENOENT"),
        "{failures}"
    );
    assert_eq!(r["outcome"], "not_started", "{r}");
    assert!(r["hostile"]["vmm_exit"].is_null(), "a VMM ran: {r}");
    assert_eq!(run.after(0.0).0, 0, "the guest connected");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
}

/// The same stall with the pass still good: playpen cannot tell, and ends
/// the run the same way (bn-2nj6).
#[test]
fn a_pass_that_stops_answering_ends_the_run_though_not_revoked() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("stalled-good");
    let from = now();
    run.fuse.silence();
    let r = run.failed(Duration::from_secs(30));
    let (n, last) = run.after(from);
    println!("OBS stalled-good: {n} connections after the stall, the last {last:.2} s after it");
    assert!(last < CLOSED_WITHIN, "{last:.2} s");
    assert_eq!(r["stopped_by_pass"], true, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(why.contains("did not answer a re-read within 3 s"), "{why}");
    assert_cleaned(&r);
}

/// Re-reads that each take 2.5 s, one after the other for 30 s, are in
/// time: nothing is cut, and not one packet of the guest's meets a lapsed
/// lease (bn-2nj6).
#[test]
fn re_reads_that_each_take_2_5_s_refuse_nothing() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("slow-reads");
    // Each re-read once: its first read of the content.
    run.fuse.stall(|a| a.offset == 0);
    let from = Instant::now();
    let mut slow = 0;
    while from.elapsed() < Duration::from_secs(30) {
        run.a_held_read();
        std::thread::sleep(Duration::from_millis(2500));
        run.fuse.answer_held(true);
        slow += 1;
    }
    run.fuse.release(true);
    assert!(
        run.child.try_wait().expect("wait").is_none(),
        "the run ended: {}",
        run.err()
    );
    assert!(slow >= 10, "{slow} re-reads");
    run.signal(nix::sys::signal::Signal::SIGTERM);
    let r = run.failed(Duration::from_secs(20));
    let times = run.reached.lock().expect("reached").clone();
    let gap = times.windows(2).map(|w| w[1] - w[0]).fold(0.0, f64::max);
    println!(
        "OBS slow-reads: {slow} re-reads of 2.5 s, {} connections, at most {gap:.2} s apart",
        times.len()
    );
    assert_eq!(r["stop_reason"], "playpen got SIGTERM", "{r}");
    assert_eq!(r["hostile"]["lapsed_packets"], 0, "{r}");
    assert!(r["hostile"]["pass_lapse"].is_null(), "{r}");
    assert_cleaned(&r);
}

/// playpen stopped (SIGSTOP, as Ctrl-Z stops it) and the pass then revoked:
/// the kernel closes the guest's network within the bound, S ends the VMM
/// meanwhile, and playpen, continued, says what it knows (bn-2nj6).
#[test]
fn a_pass_revoked_while_playpen_is_stopped_closes_the_network() {
    use nix::sys::signal::Signal;
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for stalled in [false, true] {
        let name = if stalled {
            "stopped-stalled"
        } else {
            "stopped"
        };
        let mut run = PassRun::start(name);
        if stalled {
            run.fuse.silence();
            run.a_held_read();
        }
        assert!(vmm_runs(run.child.id()), "not where it is looked for");
        run.signal(Signal::SIGSTOP);
        let from = now();
        run.fuse.set(&PassRun::text(run.port, true));
        std::thread::sleep(Duration::from_secs(12));
        let (n, last) = run.after(from);
        println!("OBS {name}: {n} connections after the stop, the last {last:.2} s after it");
        let ran_on = vmm_runs(run.child.id());
        run.signal(Signal::SIGCONT);
        let r = run.failed(Duration::from_secs(20));
        assert!(last < CLOSED_WITHIN, "{name}: {last:.2} s");
        assert!(!ran_on, "{name}: the VMM ran on");
        let why = r["stop_reason"].as_str().unwrap_or_default();
        let (lapse, by_pass, words) = if stalled {
            ("pass-unanswered", true, "has not answered a re-read for ")
        } else {
            (
                "playpen-slow",
                false,
                "playpen was stopped or too slow to confirm the pass",
            )
        };
        assert_eq!(r["hostile"]["pass_lapse"], lapse, "{name}: {r}");
        assert_eq!(r["stopped_by_pass"], by_pass, "{name}: {r}");
        assert!(why.contains(words), "{name}: {why}");
        assert_cleaned(&r);
    }
}

/// playpen killed while a re-read stalls: the VMM ends with it (bn-2nj6).
#[test]
fn a_playpen_killed_while_a_re_read_stalls_takes_the_vmm_with_it() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("stalled-killed");
    run.fuse.silence();
    run.a_held_read();
    let pid = run.child.id();
    assert!(vmm_runs(pid), "the VMM is not where it is looked for");
    let from = now();
    run.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(
        run.exits(Duration::from_secs(5)).is_some(),
        "playpen did not end: it waited on the pass itself"
    );
    let until = Instant::now() + Duration::from_secs(5);
    while vmm_runs(pid) {
        assert!(Instant::now() < until, "the VMM outlived playpen");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_secs(1));
    let (n, last) = run.after(from);
    println!("OBS stalled-killed: {n} connections after SIGKILL, the last {last:.2} s after it");
    assert!(last < 2.0, "{last:.2} s");
}

/// A process, from `/proc/PID/status`.
struct Seen {
    pid: u32,
    parent: u32,
    name: String,
    /// PID 1 of a PID namespace below this one.
    first: bool,
}

fn processes() -> Vec<Seen> {
    let seen = |e: std::fs::DirEntry| {
        let pid = e.file_name().to_str()?.parse().ok()?;
        // One that ended meanwhile has none.
        let status = std::fs::read_to_string(e.path().join("status")).ok()?;
        let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name));
        let inner: Vec<&str> = field("NSpid:")?.split_whitespace().collect();
        Some(Seen {
            pid,
            parent: field("PPid:")?.trim().parse().ok()?,
            name: field("Name:")?.trim().to_owned(),
            first: inner.len() > 1 && inner.last() == Some(&"1"),
        })
    };
    let all = std::fs::read_dir("/proc").expect("/proc").flatten();
    all.filter_map(seen).collect()
}

fn pid_of(p: u32) -> nix::unistd::Pid {
    nix::unistd::Pid::from_raw(i32::try_from(p).expect("pid"))
}

/// S, the supervisor stage of the run of `playpen`, and C, its parent: S is
/// playpen's grandchild that is PID 1 of a PID namespace and still
/// playpen's own program (pasta's child may be PID 1 of one too).
fn supervisor_and_parent(playpen: u32) -> (u32, u32) {
    let all = processes();
    let found: Vec<_> = all
        .iter()
        .filter(|s| {
            s.first
                && s.name == "playpen"
                && all.iter().any(|c| c.pid == s.parent && c.parent == playpen)
        })
        .map(|s| (s.pid, s.parent))
        .collect();
    assert_eq!(found.len(), 1, "the supervisor stage: {found:?}");
    found[0]
}

fn supervisor_of(playpen: u32) -> nix::unistd::Pid {
    pid_of(supervisor_and_parent(playpen).0)
}

/// The re-read under way of the run of `playpen`: its one child that is
/// playpen's own program and not `c`, S's parent.
fn re_read_of(playpen: u32, c: u32) -> Option<nix::unistd::Pid> {
    processes()
        .iter()
        .find(|p| p.parent == playpen && p.name == "playpen" && p.pid != c)
        .map(|p| pid_of(p.pid))
}

/// The supervisor stage killed by itself, with the pass good and playpen
/// running: the VMM and the guest's network go with it, and playpen reports
/// a failed run and names what was killed (bn-2nj6).
#[test]
fn a_supervisor_killed_by_itself_takes_the_vmm_with_it() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    // Its own: a killed supervisor cannot remove its vsock directory.
    let runtime = std::env::temp_dir().join(format!("pp-rk-{}", std::process::id()));
    std::fs::create_dir(&runtime).expect("rt");
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut run = PassRun::start_with(
        "supervisor-killed",
        &With {
            env: &[("XDG_RUNTIME_DIR", runtime.as_path())],
            ..With::default()
        },
    );
    let pid = run.child.id();
    let supervisor = supervisor_of(pid);
    assert!(vmm_runs(pid), "the VMM is not where it is looked for");
    let from = now();
    nix::sys::signal::kill(supervisor, nix::sys::signal::Signal::SIGKILL).expect("SIGKILL");
    let until = Instant::now() + Duration::from_secs(5);
    while vmm_runs(pid) {
        assert!(Instant::now() < until, "the VMM outlived its supervisor");
        std::thread::sleep(Duration::from_millis(5));
    }
    let gone = now() - from;
    let ended = run.exits(Duration::from_secs(20));
    std::thread::sleep(Duration::from_secs(1));
    let (n, last) = run.after(from);
    let _ = Command::new("unshare")
        .args(["--map-root-user", "--map-auto", "rm", "-r"])
        .arg(&runtime)
        .status();
    println!(
        "OBS supervisor-killed: the VMM gone {gone:.2} s after it; {n} connections, the last {last:.2} s after it; ended {:?}",
        ended.map(|(at, code)| (at - from, code))
    );
    assert!(last < 2.0, "{last:.2} s");
    let (_, code) = ended.expect("playpen had not ended the run");
    assert_eq!(code, 1, "{}", run.err());
    let r = report(&run.dir.join("r.json"));
    assert_eq!(r["outcome"], "error", "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    let h = &r["hostile"];
    assert!(h["pass_lapse"].is_null(), "{h}");
    let named = "the supervisor stage was killed by SIGKILL";
    assert!(h["failures"].to_string().contains(named), "{h}");
    assert!(run.err().contains(named), "{}", run.err());
    // What only it could have checked is not claimed.
    let t = &h["teardown"];
    assert!(
        t["problems"]
            .to_string()
            .contains("the supervisor stage did not report its teardown"),
        "{t}"
    );
    assert_eq!(t["uplink_gone"], true, "{t}");
    assert_eq!(t["netns_holders"], 0, "{t}");
}

/// The supervisor stage stopped (SIGSTOP) while the pass stays good and
/// playpen runs: the kernel closes the guest's network at the lease's end;
/// the VMM runs on without one; and once the stage continues, the run ends
/// as a lapse that blames playpen's slowness, not the pass (bn-2nj6).
#[test]
fn a_stopped_supervisor_closes_the_network_though_the_pass_is_good() {
    use nix::sys::signal::{Signal, kill};
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::start("supervisor-stopped");
    let pid = run.child.id();
    let supervisor = supervisor_of(pid);
    kill(supervisor, Signal::SIGSTOP).expect("SIGSTOP");
    let from = now();
    std::thread::sleep(Duration::from_secs(12));
    let state = std::fs::read_to_string(format!("/proc/{supervisor}/status")).unwrap_or_default();
    let ran_on = vmm_runs(pid);
    let waiting = run.child.try_wait().expect("wait").is_none();
    kill(supervisor, Signal::SIGCONT).expect("SIGCONT");
    let r = run.failed(Duration::from_secs(20));
    // Nor did anything pass once it continued.
    let (n, last) = run.after(from);
    println!(
        "OBS supervisor-stopped: {n} connections after the stop, the last {last:.2} s after it; the VMM ran on: {ran_on}"
    );
    assert!(state.contains("State:\tT"), "it was not stopped: {state}");
    assert!(last < CLOSED_WITHIN, "{last:.2} s");
    // As the README says; no safety rule.
    assert!(ran_on && waiting, "the VMM {ran_on}, playpen {waiting}");
    assert_eq!(r["hostile"]["pass_lapse"], "playpen-slow", "{r}");
    assert_eq!(r["stopped_by_pass"], false, "{r}");
    let why = r["stop_reason"].as_str().unwrap_or_default();
    assert!(
        why.contains("playpen was stopped or too slow to confirm the pass")
            && why.contains("the pass was not found revoked"),
        "{why}"
    );
    assert!(r["hostile"]["lapsed_packets"].as_u64() > Some(0), "{r}");
    assert_cleaned(&r);
}

/// A renewal that S cannot make in time: S ends the VMM itself, at once,
/// also with playpen stopped, and then cuts; the final counts still come
/// out, and the reason is the lease, not that the VMM died (L1 and L2 of
/// bn-2nj6's review).
#[test]
#[cfg_attr(
    not(feature = "test-plants"),
    ignore = "needs a build with --features test-plants"
)]
fn a_supervisor_that_gives_the_lease_up_ends_the_vmm_itself() {
    use nix::sys::signal::Signal;
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for stopped in [true, false] {
        let name = if stopped { "late-stopped" } else { "late" };
        let mut run = PassRun::start_with(
            name,
            &With {
                plant: Some("late-renewals"),
                ..With::default()
            },
        );
        let pid = run.child.id();
        let reads = run.fuse.asked().len();
        std::fs::write(run.dir.join("hold-renewals"), "").expect("write");
        let until = Instant::now() + Duration::from_secs(10);
        while run.fuse.asked().len() == reads {
            assert!(Instant::now() < until, "no re-read");
            std::thread::sleep(Duration::from_millis(2));
        }
        // playpen asks for the renewal some milliseconds after this, and S
        // gives it up 1.2 s after that.
        let from = now();
        if stopped {
            std::thread::sleep(Duration::from_millis(500));
            run.signal(Signal::SIGSTOP);
        }
        let until = Instant::now() + Duration::from_secs(12);
        while vmm_runs(pid) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        let gone = now() - from;
        if stopped {
            std::thread::sleep(Duration::from_secs(1));
            run.signal(Signal::SIGCONT);
        }
        let r = run.failed(Duration::from_secs(20));
        let (n, last) = run.after(from);
        println!(
            "OBS {name}: the VMM gone {gone:.2} s after the re-read; {n} connections, the last {last:.2} s after it; {}",
            r["hostile"]["failures"]
        );
        // Long before the lease held, which ends 5 s after this re-read.
        assert!((1.0..3.0).contains(&gone), "{name}: {gone:.2} s");
        assert!(last < 3.0, "{name}: {last:.2} s");
        let h = &r["hostile"];
        assert_eq!(h["pass_lapse"], "playpen-slow", "{name}: {r}");
        assert_eq!(r["stopped_by_pass"], false, "{name}: {r}");
        let why = r["stop_reason"].as_str().unwrap_or_default();
        assert!(
            why.contains("playpen was stopped or too slow to confirm the pass")
                && why.contains("a renewal took more than 100 ms to reach the kernel, 4 times"),
            "{name}: {why}"
        );
        let first = h["failures"][0].as_str().unwrap_or_default();
        assert!(first.starts_with("stopped: playpen was"), "{name}: {h}");
        assert!(h["cut_at"].is_number(), "{name}: not cut: {h}");
        assert!(h["cut_error"].is_null(), "{name}: {h}");
        for counter in ["cut_packets", "lapsed_packets"] {
            assert!(h[counter].is_u64(), "{name}: {counter}: {h}");
        }
        assert!(h["grant_packets"][0].as_u64() > Some(0), "{name}: {h}");
        assert_cleaned(&r);
    }
}

/// Python that connects once, at once, and fails if it cannot.
fn one_connect(port: u16) -> String {
    format!("import socket\nsocket.create_connection((\"{HOST}\", {port}), timeout=5).close()\n")
}

/// A pass revoked, or silent, once playpen has read it and before the
/// guest runs: nothing is started, and it says so (bn-2nj6).
#[test]
fn a_pass_revoked_or_silent_before_the_launch_starts_no_guest() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for silent in [false, true] {
        let mut run = PassRun::launch("before-launch", one_connect, |fuse, port| {
            if silent {
                fuse.stall(|a| a.who == Who::BrokerMain);
            } else {
                fuse.set_for(Who::BrokerMain, Some(&PassRun::text(port, true)));
            }
        });
        let r = run.failed(Duration::from_secs(60));
        let said = r["message"].as_str().unwrap_or_default();
        let words = if silent {
            "did not answer a re-read within 3 s, so it may have been revoked; nothing was run"
        } else {
            "revoked"
        };
        assert!(
            said.starts_with("refused: ") && said.contains(words),
            "{said}"
        );
        assert_eq!(r["outcome"], "not_started", "{r}");
        assert_eq!(run.after(0.0).0, 0, "the guest connected");
        assert!(r["hostile"]["vmm_exit"].is_null(), "a VMM ran: {r}");
        assert_cleaned(&r);
    }
}

/// A run stopped once its lease is granted and before its VMM has started,
/// with S held up there for longer than playpen waits for the cut's answer
/// (Seal's th-pso9m7). Held up before its last look at what playpen asks,
/// S starts no VMM. After it, S starts one, and is then held up again before
/// it cuts: playpen ends that VMM by itself, before its guest reaches the
/// network, though the lease is open.
#[cfg(feature = "test-plants")]
#[test]
fn a_stop_between_the_grant_and_the_launch_is_not_lost() {
    use nix::sys::signal::Signal;
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    for (at, revoked) in [
        ("hold-check", false),
        ("hold-check", true),
        ("hold-start", false),
        ("hold-start", true),
    ] {
        let name = format!("{at}-{}", if revoked { "revoked" } else { "signal" });
        let mut run = PassRun::launch_with(
            &name,
            &With {
                plant: Some("late-start"),
                files: &[at, "hold-cut"],
                args: &["--pass-recheck-ms", "100"],
                ..With::default()
            },
            PassRun::connecting,
            |_, _| {},
        );
        let pid = run.child.id();
        let until = Instant::now() + Duration::from_secs(60);
        while !run.dir.join("start-held").exists() {
            assert!(Instant::now() < until, "{name}: not held: {}", run.err());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!vmm_runs(pid), "{name}: held too late");
        if revoked {
            run.fuse.set(&PassRun::text(run.port, true));
        } else {
            run.signal(Signal::SIGTERM);
        }
        // playpen has seen it, and has killed what there was to kill.
        std::thread::sleep(Duration::from_millis(1200));
        let from = now();
        std::fs::remove_file(run.dir.join(at)).expect("remove");
        let (mut ran, mut last) = (None, 0.0);
        let watched = Instant::now() + Duration::from_secs(4);
        while Instant::now() < watched {
            if vmm_runs(pid) {
                last = now() - from;
                ran = ran.or(Some(last));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        std::fs::remove_file(run.dir.join("hold-cut")).expect("remove");
        let r = run.failed(Duration::from_secs(20));
        let h = &r["hostile"];
        let n = run.after(0.0).0;
        println!(
            "OBS {name}: a VMM from {ran:?} s to {last:.3} s after S went on; {n} connections; granted {} packets; {}; {}",
            h["grant_packets"], r["stop_reason"], h["failures"]
        );
        assert_eq!(n, 0, "{name}: the guest connected after the stop");
        assert!(last < 0.5, "{name}: a VMM ran for {last:.2} s");
        assert_eq!(r["stopped_by_pass"], revoked, "{name}: {r}");
        if at == "hold-check" {
            assert!(ran.is_none() && h["vmm_exit"].is_null(), "{name}: {r}");
            assert!(h["stop_to_vmm_gone_s"].is_null(), "{name}: {h}");
            assert_eq!(r["outcome"], "not_started", "{name}: {r}");
            // Nor one that playpen killed while its jail was being set up.
            let failures = h["failures"].to_string();
            assert!(!failures.contains("the VMM's jail"), "{name}: {failures}");
        } else {
            assert_eq!(h["cut_timed_out"], true, "{name}: {r}");
            // Not the empty leaf seen before the start.
            let gone = h["stop_to_vmm_gone_s"].as_f64().expect("when it went");
            assert!(gone > 0.5, "{name}: {h}");
        }
        assert_cleaned(&r);
    }
}

/// Fills playpen's pipe to its supervisor stage, one page of it, with bytes
/// that the stage passes over. Returns whether it takes no more.
fn fill_the_pipe(playpen: u32) -> impl Fn() -> bool {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    // The one pipe that playpen only writes to.
    let pipe = std::fs::read_dir(format!("/proc/{playpen}/fd"))
        .expect("its descriptors")
        .flatten()
        .find(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let info =
                std::fs::read_to_string(format!("/proc/{playpen}/fdinfo/{n}")).unwrap_or_default();
            let writes = info
                .lines()
                .find_map(|l| l.strip_prefix("flags:"))
                .and_then(|f| i32::from_str_radix(f.trim(), 8).ok())
                .is_some_and(|f| f & nix::libc::O_ACCMODE == nix::libc::O_WRONLY);
            let to = std::fs::read_link(e.path()).unwrap_or_default();
            writes && to.to_string_lossy().starts_with("pipe:")
        })
        .expect("its pipe to the supervisor stage")
        .path();
    let pipe = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(pipe)
        .expect("open");
    // SAFETY: a descriptor of this test's own.
    let size = unsafe { nix::libc::fcntl(pipe.as_raw_fd(), nix::libc::F_SETPIPE_SZ, 4096) };
    assert_eq!(size, 4096, "{}", std::io::Error::last_os_error());
    let full = move || {
        let full = std::io::ErrorKind::WouldBlock;
        (&pipe).write(b"x").is_err_and(|e| e.kind() == full)
    };
    while !full() {}
    full
}

/// The supervisor stage stopped and playpen's pipe to it full, as after
/// some hours of renewals that nobody reads: playpen goes on. A renewal
/// that is lost so does no harm when the stage continues in time. And a
/// stop signal ends the run though its cut is lost: playpen kills the VMM,
/// then the stage (bn-2nj6's review, R2).
#[test]
fn a_full_pipe_to_the_supervisor_does_not_hold_playpen() {
    use nix::sys::signal::{Signal, kill};
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    // Its own: a killed supervisor cannot remove its vsock directory.
    let runtime = std::env::temp_dir().join(format!("pp-rf-{}", std::process::id()));
    std::fs::create_dir(&runtime).expect("rt");
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut run = PassRun::start_with(
        "full-pipe",
        &With {
            env: &[("XDG_RUNTIME_DIR", runtime.as_path())],
            args: &["--pass-recheck-ms", "100"],
            ..With::default()
        },
    );
    let pid = run.child.id();
    let supervisor = supervisor_of(pid);
    let begun = |run: &PassRun| run.fuse.asked().iter().filter(|a| a.offset == 0).count();
    // Playpen goes on re-reading with the pipe full.
    let goes_on = |run: &PassRun, full: &dyn Fn() -> bool| {
        let before = begun(run);
        let until = Instant::now() + Duration::from_secs(4);
        while begun(run) < before + 5 {
            assert!(Instant::now() < until, "playpen hangs on a full pipe");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(full(), "somebody read the pipe");
    };

    kill(supervisor, Signal::SIGSTOP).expect("SIGSTOP");
    let from = now();
    let full = fill_the_pipe(pid);
    goes_on(&run, &full);
    kill(supervisor, Signal::SIGCONT).expect("SIGCONT");
    let held = now() - from;
    drop(full);
    std::thread::sleep(Duration::from_secs(9));
    let (_, last) = run.after(from);
    println!("OBS full-pipe: held {held:.2} s; the last connection {last:.2} s after the stop");
    assert!(last > 8.0, "the lost renewals ended the run: {last:.2} s");

    kill(supervisor, Signal::SIGSTOP).expect("SIGSTOP");
    let full = fill_the_pipe(pid);
    goes_on(&run, &full);
    let from = now();
    run.signal(Signal::SIGTERM);
    let until = Instant::now() + Duration::from_secs(5);
    while vmm_runs(pid) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    let gone = now() - from;
    let ended = run.exits(Duration::from_secs(20));
    let (n, last) = run.after(from);
    let _ = Command::new("unshare")
        .args(["--map-root-user", "--map-auto", "rm", "-r"])
        .arg(&runtime)
        .status();
    println!(
        "OBS full-pipe: the VMM gone {gone:.2} s after SIGTERM; {n} connections, the last {last:.2} s after it; ended {:?}",
        ended.map(|(at, code)| (at - from, code))
    );
    let (_, code) = ended.expect("playpen had not ended the run");
    assert_eq!(code, 1, "{}", run.err());
    assert!(gone < 0.9 && last < 0.9, "{gone:.2} s, {last:.2} s");
    let r = report(&run.dir.join("r.json"));
    assert_eq!(r["stop_reason"], "playpen got SIGTERM", "{r}");
    let h = &r["hostile"];
    assert_eq!(h["cut_timed_out"], true, "{h}");
    let shown = h["stop_to_vmm_gone_s"].as_f64().expect("when it went");
    assert!((0.4..0.9).contains(&shown), "{h}");
    let named = "the supervisor stage did not finish within 10 s of the stop";
    assert!(h["failures"].to_string().contains(named), "{h}");
}

/// The same without a pass, where no lease closes the network: a signal,
/// and the approval's end, asked for between the gate and the VMM's start,
/// with S held up there and again before it cuts.
#[cfg(feature = "test-plants")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one run: its start, its stop, and what it left"
)]
fn a_stop_before_the_launch_without_a_pass_is_not_lost() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for (at, ends) in [
        ("hold-check", false),
        ("hold-check", true),
        ("hold-start", false),
        ("hold-start", true),
    ] {
        let name = format!("no-pass-{at}-{}", if ends { "until" } else { "signal" });
        let dir = scratch(&name);
        for f in [at, "hold-cut"] {
            std::fs::write(dir.join(f), "").expect("write");
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let reached = Arc::new(Mutex::new(0));
        let r = Arc::clone(&reached);
        std::thread::spawn(move || {
            for _ in listener.incoming().flatten() {
                *r.lock().expect("reached") += 1;
            }
        });
        let until = (time::OffsetDateTime::now_utc() + Duration::from_secs(12))
            .replace_nanosecond(0)
            .expect("a time");
        let shown = until
            .format(&time::format_description::well_known::Rfc3339)
            .expect("a time");
        #[expect(clippy::cast_precision_loss, reason = "a time in this century")]
        let end = until.unix_timestamp() as f64;
        let (file, allow) = (dir.join("r.json"), format!("{HOST}:{port}/tcp"));
        let job = PassRun::connecting(port);
        let mut args = vec!["--experimental-hostile-preview", "--allow", &allow];
        if ends {
            args.extend(["--until", &shown]);
        }
        args.extend(["--report", file.to_str().expect("utf-8")]);
        args.extend(["--", "python3", "-c", &job]);
        let err = std::fs::File::create(dir.join("err")).expect("create");
        let mut child = playpen(&dir, &args, Some("late-start"))
            .stdout(Stdio::null())
            .stderr(err)
            .spawn()
            .expect("playpen");
        let pid = child.id();
        let said = || std::fs::read_to_string(dir.join("err")).unwrap_or_default();
        let limit = Instant::now() + Duration::from_secs(60);
        while !dir.join("start-held").exists() {
            assert!(Instant::now() < limit, "{name}: not held: {}", said());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!vmm_runs(pid), "{name}: held too late");
        if ends {
            assert!(now() < end, "{name}: the run took too long to start");
            std::thread::sleep(Duration::from_secs_f64(end - now()));
        } else {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid")),
                nix::sys::signal::Signal::SIGTERM,
            )
            .expect("SIGTERM");
        }
        // playpen has seen it, and has killed what there was to kill.
        std::thread::sleep(Duration::from_millis(1200));
        let from = now();
        std::fs::remove_file(dir.join(at)).expect("remove");
        let (mut ran, mut last) = (None, 0.0);
        let watched = Instant::now() + Duration::from_secs(4);
        while Instant::now() < watched {
            if vmm_runs(pid) {
                last = now() - from;
                ran = ran.or(Some(last));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        std::fs::remove_file(dir.join("hold-cut")).expect("remove");
        let limit = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait") {
                break status;
            }
            assert!(Instant::now() < limit, "{name}: not ended: {}", said());
            std::thread::sleep(Duration::from_millis(10));
        };
        let r = report(&file);
        let h = &r["hostile"];
        let n = *reached.lock().expect("reached");
        println!(
            "OBS {name}: a VMM from {ran:?} s to {last:.3} s after S went on; {n} connections; granted {} packets; {status}; {}; {}",
            h["grant_packets"], r["stop_reason"], h["failures"]
        );
        assert_eq!(n, 0, "{name}: the guest connected after the stop");
        assert!(last < 0.5, "{name}: a VMM ran for {last:.2} s");
        assert_eq!(status.code(), Some(1), "{name}: {r}");
        assert_eq!(r["stopped_by_until"], ends, "{name}: {r}");
        if at == "hold-check" {
            assert!(ran.is_none() && h["vmm_exit"].is_null(), "{name}: {r}");
            assert!(h["stop_to_vmm_gone_s"].is_null(), "{name}: {h}");
            assert_eq!(r["outcome"], "not_started", "{name}: {r}");
            let failures = h["failures"].to_string();
            assert!(!failures.contains("the VMM's jail"), "{name}: {failures}");
        } else {
            assert_eq!(h["cut_timed_out"], true, "{name}: {r}");
        }
        assert_cleaned(&r);
    }
}

/// The guest never runs without its network: a command whose first act is
/// one connection, never tried again, succeeds (bn-2nj6).
#[test]
fn a_guest_on_a_pass_has_its_network_from_the_start() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = PassRun::launch("first-act", one_connect, |_, _| {});
    let (_, code) = run.exits(Duration::from_secs(60)).expect("no end");
    assert_eq!(code, 0, "{}", run.err());
    let r = report(&run.dir.join("r.json"));
    assert_eq!(run.after(0.0).0, 1, "{r}");
    assert_eq!(r["hostile"]["lapsed_packets"], 0, "{r}");
    assert_eq!(r["refused_after_end"], 0, "{r}");
    assert_cleaned(&r);
}
