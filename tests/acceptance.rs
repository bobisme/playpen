//! The native profile's acceptance (bn-284, docs/sandbox-plan.md 19.1): a
//! real project's build and tests, confined, with the same result as an
//! unconfined run on an identical copy.
//!
//! The project is a bones checkout, named by `PLAYPEN_ACCEPTANCE_BONES`;
//! the binary under test is `PLAYPEN_ACCEPTANCE_BIN` (an installed
//! release build) or this crate's own. These tests are ignored by default:
//! each builds the bones workspace, which takes minutes. Run them one at a
//! time, so that their builds do not compete:
//!
//! ```text
//! PLAYPEN_ACCEPTANCE_BONES=~/src/bones PLAYPEN_ACCEPTANCE_BIN=/path/to/playpen \
//!   cargo test --test acceptance -- --ignored --test-threads=1
//! ```
//!
//! Without the variable a test run with `--ignored` fails and says why: it
//! never passes without having run.

// Its progress lines go to the test's stderr, as the other suites' do.
#![allow(clippy::disallowed_macros)]

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const TREE_VAR: &str = "PLAYPEN_ACCEPTANCE_BONES";
const BIN_VAR: &str = "PLAYPEN_ACCEPTANCE_BIN";

/// What a test needs: the binary, a copy of the project as the host tree,
/// and a directory for the rest, removed when dropped.
struct Setup {
    bin: PathBuf,
    base: PathBuf,
    host: PathBuf,
    cache: PathBuf,
    grants: Vec<PathBuf>,
}

impl Drop for Setup {
    fn drop(&mut self) {
        // A run that did not end normally leaves its copy, owned by the
        // command's ID, for `cleanup` to remove (bn-3i2).
        let _ = Command::new(&self.bin)
            .arg("cleanup")
            .env("XDG_CACHE_HOME", &self.cache)
            .stdin(Stdio::null())
            .output();
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn setup(name: &str) -> Setup {
    let Some(tree) = std::env::var_os(TREE_VAR).map(PathBuf::from) else {
        panic!("not run: set {TREE_VAR} to a bones checkout (see this file's header)");
    };
    assert!(
        tree.join("Cargo.toml").is_file(),
        "{TREE_VAR}={} has no Cargo.toml",
        tree.display()
    );
    let bin = std::env::var_os(BIN_VAR).map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_playpen")),
        PathBuf::from,
    );
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    // The project's dependencies, already on the host: the registry and
    // git checkouts, the toolchains, and the download cache the ONNX
    // Runtime crate reads at build time (plan 19.1).
    let grants: Vec<PathBuf> = [
        ".cargo/registry",
        ".cargo/git",
        ".rustup",
        ".cache/ort.pyke.io",
    ]
    .iter()
    .map(|g| home.join(g))
    .collect();
    for g in &grants {
        assert!(g.is_dir(), "not run: {} is missing", g.display());
    }
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("acceptance-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let host = base.join("host");
    let cache = base.join("cache");
    for d in [&host, &cache] {
        std::fs::create_dir_all(d).unwrap_or_else(|e| panic!("mkdir {}: {e}", d.display()));
    }
    // Made before the copy, so a copy that fails is removed too.
    let setup = Setup {
        bin,
        base,
        host,
        cache,
        grants,
    };
    copy_tree(&tree, &setup.host);
    setup
}

/// `from` copied to `to` without its build output or maw workspaces.
/// Both tars are checked: a reader that fails partway can still hand the
/// extractor a valid, shorter archive (review cr-2mm0n8).
fn copy_tree(from: &Path, to: &Path) {
    let mut reader = Command::new("tar")
        .arg("-C")
        .arg(from)
        .args(["--exclude=./target", "--exclude=./.maw", "-cf", "-", "."])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run tar: {e}"));
    let archive = reader
        .stdout
        .take()
        .unwrap_or_else(|| panic!("tar has no stdout"));
    let extracted = Command::new("tar")
        .arg("-C")
        .arg(to)
        .args(["-xf", "-"])
        .stdin(archive)
        .status()
        .unwrap_or_else(|e| panic!("cannot run tar: {e}"));
    let read = reader.wait().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        read.success() && extracted.success(),
        "copying {} failed: reading {read}, extracting {extracted}",
        from.display()
    );
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// `playpen run --profile native --workspace-copy <host> --no-network`
/// with the project's grants, more `--ro` grants, a report file if given
/// and the command, run in the host tree.
fn native(s: &Setup, more: &[&Path], report: Option<&Path>, command: &[&str]) -> Command {
    let mut cmd = Command::new(&s.bin);
    cmd.args(["run", "--profile", "native", "--workspace-copy"])
        .arg(&s.host)
        .arg("--no-network");
    for g in s
        .grants
        .iter()
        .map(PathBuf::as_path)
        .chain(more.iter().copied())
    {
        cmd.arg("--ro").arg(g);
    }
    if let Some(r) = report {
        cmd.arg("--report").arg(r);
    }
    cmd.arg("--")
        .args(command)
        .current_dir(&s.host)
        .env("XDG_CACHE_HOME", &s.cache)
        .stdin(Stdio::null());
    cmd
}

/// Runs `cmd` with its stdout and stderr in one pipe, in the order written.
fn interleaved(mut cmd: Command) -> (Option<i32>, String) {
    use std::io::Read as _;
    let (mut r, w) = std::io::pipe().unwrap_or_else(|e| panic!("pipe: {e}"));
    cmd.stdout(w.try_clone().unwrap_or_else(|e| panic!("{e}")))
        .stderr(w);
    let mut child = Launcher(cmd.spawn().unwrap_or_else(|e| panic!("cannot start: {e}")));
    drop(cmd);
    let mut out = String::new();
    r.read_to_string(&mut out)
        .unwrap_or_else(|e| panic!("reading the output: {e}"));
    let status = child.0.wait().unwrap_or_else(|e| panic!("{e}"));
    (status.code(), out)
}

/// Each test binary cargo ran, with its result line: the binary without
/// its hash, the counts without the time taken.
fn results(out: &str) -> Vec<(String, String)> {
    let mut binary = None;
    let mut found = Vec::new();
    for line in out.lines().map(str::trim) {
        if line.starts_with("Running ") || line.starts_with("Doc-tests ") {
            binary = Some(binary_name(line));
        } else if let Some(result) = line.strip_prefix("test result: ") {
            let counts = result.split("; finished in").next().unwrap_or(result);
            found.push((
                binary.take().unwrap_or_else(|| "(unnamed)".to_owned()),
                counts.to_owned(),
            ));
        }
    }
    found
}

/// A `Running` or `Doc-tests` line with the binary's path cut to its file
/// name, without cargo's hash: the two runs build in different places.
/// `Running unittests src/lib.rs (/x/target/debug/deps/name-0123456789abcdef)`
/// becomes `Running unittests src/lib.rs (name)`.
fn binary_name(line: &str) -> String {
    let Some((head, path)) = line.strip_suffix(')').and_then(|l| l.rsplit_once(" (")) else {
        return line.to_owned();
    };
    let file = path.rsplit('/').next().unwrap_or(path);
    let file = match file.rsplit_once('-') {
        Some((name, hash)) if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) => {
            name
        }
        _ => file,
    };
    format!("{head} ({file})")
}

/// A line for each file and directory below `dir`: path, mode, size and a
/// digest of the content.
fn manifest(dir: &Path) -> Vec<String> {
    use sha2::Digest as _;
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(p) = pending.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let rel = p.strip_prefix(dir).unwrap_or(&p).display().to_string();
        if m.is_dir() {
            out.push(format!("{rel}/ {:o}", m.mode()));
            for e in std::fs::read_dir(&p).unwrap_or_else(|e| panic!("{e}")) {
                pending.push(e.unwrap_or_else(|e| panic!("{e}")).path());
            }
        } else if m.file_type().is_symlink() {
            let t = std::fs::read_link(&p).unwrap_or_default();
            out.push(format!("{rel} -> {}", t.display()));
        } else {
            let bytes = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let sum = sha2::Sha256::digest(&bytes);
            let hex = sum.iter().fold(String::new(), |mut h, b| {
                use std::fmt::Write as _;
                let _ = write!(h, "{b:02x}");
                h
            });
            out.push(format!("{rel} {:o} {} {hex}", m.mode(), m.len()));
        }
    }
    out.sort();
    out
}

/// The toolchain as a command in `dir` sees it: rustc's and cargo's
/// versions, and the binaries rustup resolves them to.
const TOOLCHAIN: &str = "rustc -vV && cargo -vV && rustup which rustc && rustup which cargo";

#[test]
fn a_binary_is_named_without_its_place_or_hash() {
    for (line, want) in [
        (
            "Running unittests src/lib.rs (target/debug/deps/bones_core-0123456789abcdef)",
            "Running unittests src/lib.rs (bones_core)",
        ),
        (
            "Running tests/e2e.rs (/x/control-target/debug/build/bones-cli/c1428ee4482fc2a7/out/e2e)",
            "Running tests/e2e.rs (e2e)",
        ),
        ("Doc-tests bones_core", "Doc-tests bones_core"),
        ("Running x (a/name-with-dash)", "Running x (name-with-dash)"),
    ] {
        assert_eq!(binary_name(line), want);
    }
}

/// Checks 1 to 4 of the bone: the project's tests under the profile end as
/// they do unconfined on an identical copy, with the same toolchain, and
/// the host tree is unchanged.
#[test]
#[ignore = "builds a bones checkout; see the file header"]
fn the_bones_tests_end_alike_under_native_and_unconfined() {
    let s = setup("alike");
    // The control: the same command, unconfined, on an identical copy,
    // with a build directory of its own.
    let control = s.base.join("control");
    std::fs::create_dir_all(&control).unwrap_or_else(|e| panic!("{e}"));
    copy_tree(&s.host, &control);
    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--offline"])
        .current_dir(&control)
        .env("CARGO_TARGET_DIR", s.base.join("control-target"))
        .stdin(Stdio::null());
    let started = Instant::now();
    let (code, out) = interleaved(cmd);
    let control_time = started.elapsed();
    assert_eq!(code, Some(0), "the control run failed:\n{out}");
    let expected = results(&out);
    let control_tools = toolchain(
        Command::new("sh")
            .args(["-c", TOOLCHAIN])
            .current_dir(&control),
    );

    let before = manifest(&s.host);
    let report = s.base.join("report.json");
    let cmd = native(&s, &[], Some(&report), &["cargo", "test", "--offline"]);
    let started = Instant::now();
    let (code, out) = interleaved(cmd);
    let native_time = started.elapsed();
    // The cost of the run, for whoever reads the test's output: the times,
    // and what the report says the run used (its changes are in memory
    // since bn-2z7).
    let used: serde_json::Value = std::fs::read(&report)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    eprintln!(
        "acceptance: cargo test --offline took {:.1} s unconfined and {:.1} s under native; resources {}; workspace upper {}",
        control_time.as_secs_f64(),
        native_time.as_secs_f64(),
        used["resources"],
        used["workspace"]["upper"]
    );
    for word in ["Invalid cross-device link", "No space left on device"] {
        if out.contains(word) {
            eprintln!("acceptance: the native run's output says {word:?}");
        }
    }
    assert_eq!(code, Some(0), "the native run failed:\n{out}");
    let got = results(&out);
    assert!(
        !expected.is_empty(),
        "the control ran no test binary:\n{out}"
    );
    assert!(
        expected.iter().any(|(_, r)| !r.contains(" 0 passed")),
        "the control passed no test: {expected:?}"
    );
    assert_eq!(got, expected, "the test binaries ended differently");
    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&report).unwrap_or_else(|e| panic!("the report: {e}")),
    )
    .unwrap_or_else(|e| panic!("the report: {e}"));
    assert_eq!(report["native"]["profile"], "native", "{report}");
    assert_eq!(report["startup_evidence"], "exec_and_exit", "{report}");

    // The toolchain inside is the one outside: an equal count alone does
    // not show it (plan 14.5).
    let inside = toolchain(&mut native(&s, &[], None, &["sh", "-c", TOOLCHAIN]));
    assert_eq!(inside, control_tools, "the toolchain inside differs");

    assert_eq!(manifest(&s.host), before, "the host tree changed");
    eprintln!(
        "acceptance: {} test binaries ended alike; toolchain:\n{inside}",
        got.len()
    );
}

/// What `cmd` prints of [`TOOLCHAIN`]: its stdout, after checking it ran,
/// without cargo's `os:` line. That line names the host's distribution
/// from `/etc/os-release`, which the run's own `/etc` does not have; it
/// says nothing about the toolchain.
fn toolchain(cmd: &mut Command) -> String {
    let out: Output = cmd.output().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "the toolchain query failed: {}",
        text(&out.stderr)
    );
    let said = text(&out.stdout);
    assert!(said.contains("rustc "), "{said}");
    assert!(said.contains("/bin/cargo\n"), "{said}");
    said.lines()
        .filter(|l| !l.starts_with("os: "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Check 5: a write outside the workspace fails inside the run, and the
/// same write inside the workspace succeeds.
#[test]
#[ignore = "needs a bones checkout; see the file header"]
fn a_write_outside_the_workspace_fails_inside_the_run_and_inside_succeeds() {
    let s = setup("writes");
    let outside = s.base.join("outside");
    std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(outside.join("kept"), "as-it-was").unwrap_or_else(|e| panic!("{e}"));
    let registry = &s.grants[0];
    let planted = registry.join("planted-by-playpen-acceptance");
    let script = format!(
        "if echo in > planted-inside; then echo inside-written; fi; \
         for f in '{o}/kept' '{o}/new' '{r}'; do \
           if echo out > \"$f\"; then echo \"outside-written $f\"; else echo \"outside-refused $f\"; fi; \
         done",
        o = outside.display(),
        r = planted.display()
    );
    let out = native(&s, &[&outside], None, &["sh", "-c", &script])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let said = text(&out.stdout);
    let err = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}{err}");
    assert!(said.lines().any(|l| l == "inside-written"), "{said}{err}");
    assert!(!said.contains("outside-written"), "{said}{err}");
    assert_eq!(said.matches("outside-refused").count(), 3, "{said}{err}");
    // Nothing reached the host: not the granted directory, not the
    // registry, not the host tree, which got no copy of the inside write.
    assert_eq!(
        std::fs::read_to_string(outside.join("kept")).unwrap_or_default(),
        "as-it-was"
    );
    assert!(!outside.join("new").exists());
    assert!(!planted.exists(), "{} was written", planted.display());
    assert!(!s.host.join("planted-inside").exists());
}

/// The run's processes below the launcher, as pid and start time.
fn tree_below(launcher: u32) -> Vec<(i32, u64)> {
    let mut all = vec![i32::try_from(launcher).unwrap_or_else(|e| panic!("{e}"))];
    let mut i = 0;
    while i < all.len() {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", all[i]))
            .into_iter()
            .flatten();
        for t in tasks.flatten() {
            let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            all.extend(
                kids.split_whitespace()
                    .filter_map(|k| k.parse::<i32>().ok()),
            );
        }
        i += 1;
    }
    all.into_iter()
        .filter_map(|p| start_time(p).map(|t| (p, t)))
        .collect()
}

/// When `pid` started, in clock ticks since boot; `None` once it is gone
/// or a zombie.
fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split(' ').collect();
    if fields.first() == Some(&"Z") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

fn comm(pid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// The launcher of a run the test started, killed and reaped when dropped:
/// a test that fails before its own kill leaves no build running (review
/// cr-2mm0n8). Killing the launcher ends the run, as check 6 shows.
struct Launcher(std::process::Child);

impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Check 6: the launcher killed mid-build leaves no process of the run,
/// and the run's cgroup is gone.
#[test]
#[ignore = "builds a bones checkout; see the file header"]
fn killing_the_launcher_mid_build_leaves_no_process_and_no_group() {
    let s = setup("killed");
    let mut child = Launcher(
        native(&s, &[], None, &["cargo", "test", "--offline"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}")),
    );
    let deadline = Instant::now() + Duration::from_secs(600);
    let (procs, group) = loop {
        let procs = tree_below(child.0.id());
        let rustc = procs.iter().filter(|(p, _)| comm(*p) == "rustc").count();
        if rustc >= 2 {
            let (p, _) = procs
                .iter()
                .find(|(p, _)| comm(*p) == "rustc")
                .copied()
                .unwrap_or_default();
            let cg = std::fs::read_to_string(format!("/proc/{p}/cgroup")).unwrap_or_default();
            let path = cg
                .lines()
                .find_map(|l| l.strip_prefix("0::"))
                .unwrap_or_else(|| panic!("no cgroup v2 path for {p}: {cg}"));
            break (procs, PathBuf::from(format!("/sys/fs/cgroup{path}")));
        }
        assert!(
            Instant::now() < deadline,
            "the build never started: {procs:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(group.join("cgroup.procs").exists(), "{}", group.display());
    // The launcher alone, as a crash or an OOM kill would take it.
    let launcher = i32::try_from(child.0.id()).unwrap_or_else(|e| panic!("{e}"));
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(launcher),
        nix::sys::signal::SIGKILL,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let _ = child.0.wait();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let alive: Vec<(i32, String)> = procs
            .iter()
            .filter(|(p, t)| start_time(*p) == Some(*t))
            .map(|(p, _)| (*p, comm(*p)))
            .collect();
        if alive.is_empty() && !group.exists() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "30 s after the launcher was killed: alive {alive:?} of {} processes; group {} exists: {}",
            procs.len(),
            group.display(),
            group.exists()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    eprintln!(
        "acceptance: {} processes of the run, its group {} gone",
        procs.len(),
        group.display()
    );
    // What the killed run left in the cache, the next launch or `cleanup`
    // removes (bn-3i2).
    let out = Command::new(&s.bin)
        .arg("cleanup")
        .env("XDG_CACHE_HOME", &s.cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
}
