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
    reason = "shared with tests/pass_stuck.rs, which stalls a pass's reads"
)]
mod fuse_pass;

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
