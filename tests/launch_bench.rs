//! The launch ceiling of §19.3 (docs/sandbox-plan.md): a native launch may
//! add at most 100 ms at p95 to the default profile's launch of the same
//! command. The benchmark is ignored by default, since it takes a minute
//! and its number means something only for an optimized binary on an idle
//! host. Run it as:
//!
//! ```text
//! cargo build --release
//! PLAYPEN_BIN=$PWD/target/release/playpen \
//!     cargo test --release --test launch_bench -- --ignored --nocapture
//! ```
//!
//! With `LAUNCH_BENCH_STDERR=DIR` (an existing directory) it also writes
//! what each timed launch printed on stderr to `DIR/PROFILE.stderr`, after
//! all the timing, so that the start lines of the timed launches can be
//! read (bn-njc9: did the group-only install's own-copy path run?).

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

mod common;

use common::{BIN_VAR, bin};

/// Launches of each profile run and thrown away before the measured ones.
const WARM_UP: usize = 5;

/// Measured launches of each profile.
const SAMPLES: usize = 50;

/// The most a native launch may add to the default profile's, at p95.
const CEILING: Duration = Duration::from_millis(100);

/// The profiles measured, in the order each round launches them. The first
/// two are judged; the third, native without its resource limits, is only
/// reported.
const PROFILES: [(&str, &[&str]); 3] = [
    ("default", &["run", "--no-network", "--", "/usr/bin/true"]),
    (
        "native",
        &[
            "run",
            "--profile",
            "native",
            "--no-network",
            "--",
            "/usr/bin/true",
        ],
    ),
    (
        "native --without-limits",
        &[
            "run",
            "--profile",
            "native",
            "--no-network",
            "--without-limits",
            "--",
            "/usr/bin/true",
        ],
    ),
];

/// The variable naming a directory for the timed launches' stderr.
const STDERR_VAR: &str = "LAUNCH_BENCH_STDERR";

/// Time one launch, of round `round` (counting the warm-up from 0), from
/// spawn to exit; also returns what it printed on stderr, which `output`
/// collects anyway. A launch that cannot start or that
/// does not exit 0 invalidates the run, so it fails the test.
fn launch(name: &str, args: &[&str], round: usize) -> (Duration, Vec<u8>) {
    let start = Instant::now();
    let out = Command::new(bin())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| {
            panic!(
                "run invalid: cannot start {} ({name}, round {round}): {e}",
                bin()
            )
        });
    let took = start.elapsed();
    assert!(
        out.status.success(),
        "run invalid: the {name} launch of round {round} failed ({}); stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    (took, out.stderr)
}

/// The median and the nearest-rank p95 of `samples`, which it sorts.
fn median_p95(samples: &mut [Duration]) -> (Duration, Duration) {
    samples.sort_unstable();
    let n = samples.len();
    let median = if n.is_multiple_of(2) {
        (samples[n / 2 - 1] + samples[n / 2]) / 2
    } else {
        samples[n / 2]
    };
    let rank = (n * 95).div_ceil(100);
    (median, samples[rank - 1])
}

fn ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .map_or_else(|e| format!("unreadable: {e}"), |s| s.trim().to_owned())
}

/// A command's first line of output, or why there is none.
fn first_line(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .to_owned(),
        Ok(out) => format!("{program} failed ({})", out.status),
        Err(e) => format!("cannot run {program}: {e}"),
    }
}

/// The revision to report, and where it came from: `PLAYPEN_REVISION` when
/// set (whoever built the binary names it), else the source tree's HEAD,
/// which is the binary's revision only if the binary was built from it
/// unchanged.
fn revision() -> String {
    if let Ok(rev) = std::env::var("PLAYPEN_REVISION") {
        return format!("{rev} (from PLAYPEN_REVISION)");
    }
    let dir = env!("CARGO_MANIFEST_DIR");
    let head = first_line("git", &["-C", dir, "rev-parse", "HEAD"]);
    let dirty = match Command::new("git")
        .args(["-C", dir, "status", "--porcelain", "--untracked-files=no"])
        .output()
    {
        Ok(out) if out.status.success() && out.stdout.is_empty() => "",
        Ok(out) if out.status.success() => ", with uncommitted changes",
        _ => ", status unknown",
    };
    format!("{head} (git rev-parse HEAD of {dir}{dirty}; not read from the binary)")
}

fn sha256_of(path: &str) -> String {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// The §19.3 launch ceiling: `native` p95 less `default` p95 is at most
/// 100 ms.
///
/// Method: [`WARM_UP`] rounds are thrown away, then [`SAMPLES`] rounds are
/// timed. Each round launches `/usr/bin/true` once under each of
/// [`PROFILES`], one after the other, so load that changes during the run
/// falls on every profile alike. Every launch is the same executable,
/// `PLAYPEN_BIN` (else cargo's build), with `--no-network`, and is timed by
/// this process from spawn to exit. Native runs with its default options,
/// resource limits included; native without limits is timed beside it and
/// only reported. Any launch that fails or exits non-zero fails the test.
///
/// Limits: the number is the end-to-end time of a trivial command, as
/// §19.3 measures it; it does not split setup, command and cleanup. It is
/// only as good as the host is quiet: the load average before and after is
/// printed so a loaded run can be told apart, but the test does not refuse
/// one. A debug build or cargo's own build is not the candidate the ceiling
/// is for; without `PLAYPEN_BIN` the test warns and still runs. The
/// revision printed is the source tree's unless `PLAYPEN_REVISION` names it.
#[test]
#[ignore = "a benchmark: run it on an idle host against a release build; see the file header"]
fn native_launch_within_ceiling() {
    let path = bin();
    if std::env::var_os(BIN_VAR).is_none() {
        eprintln!(
            "WARNING: {BIN_VAR} is not set, so this measures cargo's own build at {path}, \
             which is not the optimized candidate the §19.3 ceiling is for. Set {BIN_VAR} \
             to the absolute path of a release build."
        );
    }
    let load_before = loadavg();
    let mut samples: Vec<Vec<Duration>> = vec![Vec::with_capacity(SAMPLES); PROFILES.len()];
    let mut stderr: Vec<Vec<u8>> = vec![Vec::new(); PROFILES.len()];
    for round in 0..WARM_UP + SAMPLES {
        for (i, (name, args)) in PROFILES.iter().enumerate() {
            let (took, err) = launch(name, args, round);
            if round >= WARM_UP {
                samples[i].push(took);
                stderr[i].extend_from_slice(format!("### timed launch {round}\n").as_bytes());
                stderr[i].extend_from_slice(&err);
            }
        }
    }
    let load_after = loadavg();
    if let Some(dir) = std::env::var_os(STDERR_VAR) {
        let dir = std::path::PathBuf::from(dir);
        for ((name, _), err) in PROFILES.iter().zip(&stderr) {
            let file = dir.join(format!("{}.stderr", name.replace(" --", "-")));
            std::fs::write(&file, err)
                .unwrap_or_else(|e| panic!("cannot write {}: {e}", file.display()));
        }
    }

    println!("launch benchmark (§19.3)");
    println!("binary:   {path}");
    println!("sha256:   {}", sha256_of(path));
    println!("revision: {}", revision());
    println!("kernel:   {}", first_line("uname", &["-r"]));
    println!("load average before: {load_before}");
    println!("load average after:  {load_after}");
    println!(
        "{SAMPLES} launches of /usr/bin/true per profile after {WARM_UP} discarded, interleaved"
    );
    let mut p95 = Vec::new();
    for ((name, _), times) in PROFILES.iter().zip(samples.iter_mut()) {
        let (median, high) = median_p95(times);
        println!(
            "{name:<24} samples {:>3}  median {:>9}  p95 {:>9}",
            times.len(),
            ms(median),
            ms(high)
        );
        p95.push(high);
    }
    let added = p95[1].saturating_sub(p95[0]);
    println!(
        "native p95 - default p95: {} (ceiling {})",
        ms(added),
        ms(CEILING)
    );
    println!(
        "native --without-limits p95 - default p95: {} (reported only)",
        ms(p95[2].saturating_sub(p95[0]))
    );
    assert!(
        added <= CEILING,
        "native p95 {} is {} above the default profile's {}, past the §19.3 ceiling of {}",
        ms(p95[1]),
        ms(added),
        ms(p95[0]),
        ms(CEILING)
    );
}

#[test]
fn median_and_p95_of_fifty() {
    let mut s: Vec<Duration> = (1..=50).rev().map(Duration::from_millis).collect();
    assert_eq!(
        median_p95(&mut s),
        (Duration::from_micros(25_500), Duration::from_millis(48))
    );
}
