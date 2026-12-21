//! `playpen qualify --profile native` (bn-378): the list starts nothing and
//! names the rows a run reports; a run without a trusted source or fixture
//! names what is missing; the tests a run starts are aimed at the
//! qualifying executable.
//!
//! The runs here stand a recording script in for cargo, so they check what
//! qualify starts and how it reads cargo test's output. They are not
//! evidence for any native row: only a run against a real source checkout
//! is.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

/// A directory of this test's own under cargo's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("qualify-profile-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// A `cargo` in `dir/bin` that answers `cargo metadata` with `dir/metadata`
/// if there is one, otherwise with no packages;
/// for anything else it records `PLAYPEN_BIN`, the SHA-256 of the file it
/// names, its arguments, its working directory (`CWD=`) and the first line
/// of `tests/native.rs` there (`FIXTURE=`), how many CR bytes that file
/// has (`CR=`), the three `PLAYPEN_ACCEPTANCE_*` values (`ACCEPTANCE_BIN=`,
/// `ACCEPTANCE_BONES=`, `ACCEPTANCE_REVISION=`) and the names, never the
/// values, of its environment (`ENV=`) in `dir/cargo.log`, runs `dir/hook` if
/// there is one, prints `dir/stdout` with `@BIN@` replaced by
/// `PLAYPEN_BIN` and `@INO@` by the `DEV:INO` of the file there then, runs
/// `dir/after` if there is one, and exits with what `dir/status` holds if
/// there is one (a hook may write it), else with `status`.
fn fake_cargo(dir: &Path, stdout: &str, status: i32) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    std::fs::write(dir.join("stdout"), stdout).expect("write stdout");
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = metadata ]; then\n\
           if [ -f '{meta}' ]; then cat '{meta}'; else printf '{{\"packages\":[]}}'; fi; exit 0\n\
         fi\n\
         printf 'PLAYPEN_BIN=%s\\n' \"$PLAYPEN_BIN\" >> '{log}'\n\
         printf 'SHA=%s\\n' \"$(sha256sum < \"$PLAYPEN_BIN\" | cut -d' ' -f1)\" >> '{log}'\n\
         printf '%s\\n' \"$@\" >> '{log}'\n\
         printf 'CWD=%s\\nFIXTURE=%s\\n' \"$PWD\" \"$(head -n 1 tests/native.rs)\" >> '{log}'\n\
         printf 'CR=%s\\n' \"$(tr -cd '\\r' < tests/native.rs | wc -c)\" >> '{log}'\n\
         printf 'ACCEPTANCE_BIN=%s\\nACCEPTANCE_BONES=%s\\nACCEPTANCE_REVISION=%s\\n' \"$PLAYPEN_ACCEPTANCE_BIN\" \"$PLAYPEN_ACCEPTANCE_BONES\" \"$PLAYPEN_ACCEPTANCE_BONES_REVISION\" >> '{log}'\n\
         awk 'BEGIN {{ for (k in ENVIRON) print \"ENV=\" k }}' >> '{log}'\n\
         if [ -x '{hook}' ]; then '{hook}'; fi\n\
         ino=$(stat -L -c '%d:%i' \"$PLAYPEN_BIN\")\n\
         sed -e \"s|@BIN@|$PLAYPEN_BIN|g\" -e \"s|@INO@|$ino|g\" '{out}'\n\
         if [ -x '{after}' ]; then '{after}'; fi\n\
         if [ -f '{code}' ]; then exit \"$(cat '{code}')\"; fi\n\
         exit {status}\n",
        log = dir.join("cargo.log").display(),
        meta = dir.join("metadata").display(),
        out = dir.join("stdout").display(),
        hook = dir.join("hook").display(),
        after = dir.join("after").display(),
        code = dir.join("status").display(),
    );
    let cargo = bin.join("cargo");
    std::fs::write(&cargo, script).expect("write cargo");
    std::fs::set_permissions(&cargo, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    bin
}

/// Runs `cmd`, retrying while the file it starts is busy: an installed
/// copy this test just wrote can still be open for writing in a child
/// another test thread forked meanwhile, until that child execs.
fn output_of_copy(cmd: &mut Command) -> Output {
    for _ in 0..50 {
        match cmd.output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other.expect("launch playpen"),
        }
    }
    panic!("the copy stayed busy")
}

fn write_executable(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn sha256_hex(path: &Path) -> String {
    use sha2::Digest as _;
    let bytes = std::fs::read(path).expect("read");
    sha2::Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `playpen qualify` with `path_first` first in PATH and the cache in the
/// `cache` directory beside it.
fn qualify(path_first: &Path, args: &[&str]) -> Output {
    qualify_with(path_first, args, &[])
}

/// [`qualify`] with `env` added to its environment.
fn qualify_with(path_first: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let cache = path_first
        .parent()
        .unwrap_or_else(|| Path::new("/nonexistent"))
        .join("cache");
    let path = format!(
        "{}:{}",
        path_first.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(BIN)
        .arg("qualify")
        .args(args)
        .env_remove("FORMAT")
        .env("PATH", path)
        .env("XDG_CACHE_HOME", cache)
        .envs(env.iter().copied())
        .output()
        .expect("launch playpen")
}

fn json(out: &Output) -> Value {
    let value: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert!(value["advice"].is_array(), "{value}");
    value
}

/// A directory `validate_source` takes as a playpen checkout, with
/// `tests/native.rs` and `tests/acceptance.rs` only when `fixture` is true.
fn fake_source(dir: &Path, fixture: bool) -> PathBuf {
    fake_source_ignoring(dir, fixture, "target/\n")
}

/// [`fake_source`], a git checkout with `gitignore` as its `.gitignore`
/// and everything not ignored committed.
fn fake_source_ignoring(dir: &Path, fixture: bool, gitignore: &str) -> PathBuf {
    let src = dir.join("source");
    std::fs::create_dir_all(src.join("tests/common")).expect("mkdir source");
    std::fs::write(
        src.join("Cargo.toml"),
        "[package]\nname = \"playpen\"\nversion = \"0.0.0\"\n",
    )
    .expect("write manifest");
    std::fs::write(src.join("Cargo.lock"), "").expect("write lock");
    std::fs::write(src.join("tests/common/mod.rs"), "").expect("write common");
    std::fs::write(src.join(".gitignore"), gitignore).expect("gitignore");
    if fixture {
        std::fs::write(src.join("tests/native.rs"), "").expect("write fixture");
        std::fs::write(src.join("tests/acceptance.rs"), "").expect("write fixture");
    }
    git_in(&src, &["init", "-q"]);
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "base"]);
    src
}

fn git_in(src: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(src)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn rows(value: &Value) -> &Vec<Value> {
    value["rows"].as_array().expect("rows")
}

fn cases(listed: &Value) -> Vec<String> {
    let mut names = vec![
        listed["selection_check"]["test"]
            .as_str()
            .expect("selection check")
            .to_owned(),
    ];
    for row in rows(listed) {
        for case in row["cases"].as_array().expect("cases") {
            names.push(case["test"].as_str().expect("test").to_owned());
        }
    }
    names
}

#[test]
fn the_list_starts_nothing_and_names_the_rows_a_run_reports() {
    let dir = scratch("list");
    let bin = fake_cargo(&dir, "", 0);
    let out = qualify(&bin, &["--profile", "native", "--list", "--format", "json"]);
    assert_eq!(out.status.code(), Some(0));
    let listed = json(&out);
    assert!(!dir.join("cargo.log").exists(), "the list started cargo");
    let ids: Vec<&str> = rows(&listed)
        .iter()
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    for id in [
        "ADM-01",
        "ADM-02",
        "OBJ-01",
        "OBJ-02",
        "OBJ-03-inherited-descriptors",
        "NET-03-filter",
        "NET-03-host-unix-sockets",
        "LIFE-01",
        "LIFE-02-memory-tasks",
        "WORKLOAD-bones-offline",
    ] {
        assert!(ids.contains(&id), "{id} not listed: {ids:?}");
    }
    for row in rows(&listed) {
        assert_eq!(row["required"], true, "{row}");
        assert!(row.get("status").is_none(), "{row}");
    }

    // A run without --source starts nothing either, and reports the same
    // rows with the same fields beside its results.
    let out = qualify(&bin, &["--profile", "native", "--format", "json"]);
    assert_eq!(out.status.code(), Some(1));
    let ran = json(&out);
    assert!(
        !dir.join("cargo.log").exists(),
        "a run without --source started cargo"
    );
    assert_eq!(rows(&ran).len(), rows(&listed).len());
    for (listed, ran) in rows(&listed).iter().zip(rows(&ran)) {
        for (key, value) in listed.as_object().expect("row") {
            assert_eq!(&ran[key], value, "{key} of {}", listed["id"]);
        }
        let want = if listed["implementation"] == "implemented" {
            "unsupported"
        } else {
            "not_implemented"
        };
        assert_eq!(ran["status"], want, "{ran}");
    }
    assert_eq!(ran["ok"], false);
    assert_eq!(ran["driver"]["source"], Value::Null);
    assert!(
        ran["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "missing-source"
                && a["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("--source"))),
        "{ran}"
    );
    let canonical = std::fs::canonicalize(BIN).expect("canonical");
    assert_eq!(ran["executable"]["path"], canonical.display().to_string());
    assert_eq!(ran["executable"]["sha256"].as_str().map(str::len), Some(64));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_source_without_the_fixture_is_named_and_starts_nothing() {
    let dir = scratch("fixture");
    let bin = fake_cargo(&dir, "", 0);
    let src = fake_source(&dir, false);
    let src = src.to_str().expect("utf-8");
    let out = qualify(
        &bin,
        &["--profile", "native", "--source", src, "--format", "json"],
    );
    assert_eq!(out.status.code(), Some(1));
    let ran = json(&out);
    assert!(
        !dir.join("cargo.log").exists(),
        "cargo started without its fixture"
    );
    assert!(
        ran["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "missing-fixture"
                && a["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("tests/native.rs"))),
        "{ran}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The row of the Bones workload (bn-2hn2), whose cases run only with
/// `--bones`.
const WORKLOAD: &str = "WORKLOAD-bones-offline";

/// The names of the workload row's cases, from the list.
fn workload_names() -> Vec<String> {
    let (listed, _) = listed_names();
    rows(&listed)
        .iter()
        .filter(|r| r["id"] == WORKLOAD)
        .flat_map(|r| r["cases"].as_array().expect("cases").clone())
        .map(|c| {
            assert_eq!(c["suite"], "acceptance", "{c}");
            c["test"].as_str().expect("test").to_owned()
        })
        .collect()
}

/// Every name the list gives, the selection check first.
fn listed_names() -> (Value, Vec<String>) {
    let listed = json(&qualify(
        Path::new("/nonexistent"),
        &["--profile", "native", "--list", "--format", "json"],
    ));
    let names = cases(&listed);
    (listed, names)
}

/// cargo test's output when each of `names` passed, `skip` after printing
/// a `SKIPPED:` line.
fn all_ok(names: &[String], skip: Option<&str>) -> String {
    let mut out = format!("\nrunning {} tests\n", names.len());
    for name in names {
        let _ = writeln!(out, "test {name} ... ok");
    }
    out.push_str("\nsuccesses:\n\n");
    // What native_tests_run_the_selected_playpen prints last; the fake
    // cargo puts PLAYPEN_BIN for @BIN@ and its DEV:INO for @INO@.
    let _ = write!(
        out,
        "---- {} stdout ----\nplaypen that ran: @BIN@\nplaypen inode that ran: @INO@\n\n",
        names[0]
    );
    if let Some(name) = skip {
        let _ = write!(
            out,
            "---- {name} stdout ----\nSKIPPED: nft is not installed\n\n"
        );
    }
    out.push_str("\nsuccesses:\n\ntest result: ok.\n");
    out
}

/// A profile run on a source with the fixture, the fake cargo printing
/// `stdout`: the exit status, the JSON and what cargo recorded.
fn run_with(name: &str, stdout: &str) -> (Option<i32>, Value, String) {
    run_hooked(name, stdout, &[], 0, |_| {})
}

/// As [`run_with`], from a copy of playpen installed at
/// `dir/inst/playpen`, with `scripts` (file name under `dir`, text) for
/// the fake cargo's `hook` and `after`, or `bin/git` to stand in for git;
/// `check` sees the directory before it is removed.
fn run_hooked(
    name: &str,
    stdout: &str,
    scripts: &[(&str, &str)],
    status: i32,
    check: impl FnOnce(&Path),
) -> (Option<i32>, Value, String) {
    let dir = scratch(name);
    let bin = fake_cargo(&dir, stdout, status);
    let src = fake_source(&dir, true);
    for (file, text) in scripts {
        write_executable(&dir.join(file), text);
    }
    let inst = dir.join("inst");
    std::fs::create_dir_all(&inst).expect("mkdir inst");
    std::fs::copy(BIN, inst.join("playpen")).expect("install");
    let exe = inst.join("playpen");
    let out = output_of_copy(
        Command::new(&exe)
            .args(["qualify", "--profile", "native", "--source"])
            .arg(&src)
            .args(["--format", "json"])
            .env_remove("FORMAT")
            .env("XDG_CACHE_HOME", dir.join("cache"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            ),
    );
    let log = std::fs::read_to_string(dir.join("cargo.log")).unwrap_or_default();
    check(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code(), json(&out), log)
}

/// The SHA-256 the profile reports for an unchanged installed copy.
fn installed_sha() -> String {
    sha256_hex(Path::new(BIN))
}

/// Every case the run starts gets `PLAYPEN_BIN` set to the qualifying
/// executable; implemented rows pass when each of their cases is reported
/// `ok`, and the rows with no cases keep the profile from passing.
#[test]
fn the_cases_run_the_qualifying_executable_and_empty_rows_fail_the_profile() {
    let (_, names) = listed_names();
    let (code, ran, log) = run_with("all-ok", &all_ok(&names, None));
    assert_eq!(code, Some(1), "{ran}");
    // The tests run the installed file at its own path.
    let path = ran["executable"]["path"].as_str().expect("path");
    assert!(path.ends_with("/inst/playpen"), "{path}");
    assert!(ran["executable"].get("tested_copy").is_none(), "{ran}");
    assert!(
        ran["executable"]["dev_ino"]
            .as_str()
            .is_some_and(|d| d.contains(':')),
        "{ran}"
    );
    assert_eq!(
        log.lines().next(),
        Some(format!("PLAYPEN_BIN={path}").as_str()),
        "{log}"
    );
    assert_eq!(
        log.lines().nth(1),
        Some(format!("SHA={}", installed_sha()).as_str())
    );
    assert_eq!(ran["executable"]["sha256"], installed_sha());
    let args: Vec<&str> = log.lines().skip(2).collect();
    for want in [
        "test",
        "--locked",
        "--offline",
        "native",
        "--exact",
        "--test-threads=4",
    ] {
        assert!(args.contains(&want), "{want}: {args:?}");
    }
    let workload = workload_names();
    for name in &names {
        // Without --bones the workload's cases are not started.
        assert_eq!(
            args.contains(&name.as_str()),
            !workload.contains(name),
            "{name}: {args:?}"
        );
    }
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    for row in rows(&ran) {
        let want = if row["id"] == WORKLOAD {
            "unsupported"
        } else if row["implementation"] == "implemented" {
            "passed"
        } else {
            "not_implemented"
        };
        assert_eq!(row["status"], want, "{row}");
    }
    assert_eq!(ran["ok"], false, "rows not yet implemented must fail it");
}

/// cargo test exits 0 for a case that printed `SKIPPED:` and when the
/// names match no test; neither is a pass.
#[test]
fn a_skipped_case_or_an_empty_selection_is_not_a_pass() {
    let (listed, names) = listed_names();
    let skipped = rows(&listed)
        .iter()
        .find(|r| r["id"] == "LIFE-01")
        .and_then(|r| r["cases"][1]["test"].as_str())
        .expect("a LIFE-01 case");
    let (code, ran, _) = run_with("skipped", &all_ok(&names, Some(skipped)));
    assert_eq!(code, Some(1));
    let life = rows(&ran)
        .iter()
        .find(|r| r["id"] == "LIFE-01")
        .expect("LIFE-01");
    assert_eq!(life["status"], "incomplete", "{life}");
    assert_eq!(life["results"][1]["status"], "skipped", "{life}");
    assert_eq!(life["results"][0]["status"], "passed", "{life}");

    let (code, ran, _) = run_with(
        "none",
        "\nrunning 0 tests\n\ntest result: ok. 0 passed; 74 filtered out\n",
    );
    assert_eq!(code, Some(1));
    assert_eq!(ran["selection_check"]["status"], "not_run", "{ran}");
    for row in rows(&ran)
        .iter()
        .filter(|r| r["implementation"] == "implemented" && r["id"] != WORKLOAD)
    {
        assert_eq!(row["status"], "incomplete", "{row}");
    }
}

/// The selection check must have seen this executable run, not merely the
/// one `PLAYPEN_BIN` named.
#[test]
fn a_selection_check_that_saw_another_playpen_fails_the_profile() {
    let (_, names) = listed_names();
    let other = all_ok(&names, None).replace(
        "playpen that ran: @BIN@",
        "playpen that ran: /elsewhere/playpen",
    );
    assert!(other.contains("/elsewhere/playpen"));
    let (code, ran, _) = run_with("other", &other);
    assert_eq!(code, Some(1));
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    for row in rows(&ran)
        .iter()
        .filter(|r| r["implementation"] == "implemented" && r["id"] != WORKLOAD)
    {
        assert_eq!(row["status"], "incomplete", "{row}");
        assert_eq!(row["results"][0]["status"], "unverified", "{row}");
    }
    assert!(
        ran["selection_check"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("/elsewhere/playpen")),
        "{ran}"
    );
}

/// The executable at the path is not what was hashed. The profile's rows
/// must not pass, whatever passed against it.
fn assert_no_row_passed(ran: &Value) {
    assert_eq!(ran["ok"], false, "{ran}");
    for row in rows(ran) {
        assert_ne!(row["status"], "passed", "{row}");
    }
}

const IMPOSTOR: &str = "#!/bin/sh\nd=$(dirname \"$0\")\nprintf '#!/bin/sh\\necho impostor\\n' > \"$d/impostor\"\nchmod 755 \"$d/impostor\"\nmv -f \"$d/inst/playpen\" \"$d/original\"\nmv -f \"$d/impostor\" \"$d/inst/playpen\"\n";

/// Another file put at the installed path as the tests start fails the
/// profile: the selection check sees another inode, and the file is not
/// the one hashed.
#[test]
fn replacing_the_installed_path_fails_the_profile() {
    let (_, names) = listed_names();
    let mut installed = String::new();
    let (code, ran, _) = run_hooked(
        "replaced",
        &all_ok(&names, None),
        &[("hook", IMPOSTOR)],
        0,
        |dir| installed = std::fs::read_to_string(dir.join("inst/playpen")).unwrap_or_default(),
    );
    assert!(
        installed.contains("impostor"),
        "the hook did not replace it"
    );
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["executable"]["sha256"], installed_sha(), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    assert_no_row_passed(&ran);
}

/// A swap that is undone before qualify looks again leaves the path as it
/// was; the inode the selection check printed shows another file ran (and
/// the watch saw the rename).
#[test]
fn a_swap_undone_before_the_recheck_is_caught_by_the_inode() {
    let (_, names) = listed_names();
    let restore = "#!/bin/sh\nd=$(dirname \"$0\")\nmv -f \"$d/original\" \"$d/inst/playpen\"\n";
    let (code, ran, _) = run_hooked(
        "swap-back",
        &all_ok(&names, None),
        &[("hook", IMPOSTOR), ("after", restore)],
        0,
        |_| {},
    );
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    assert!(
        ran["selection_check"]["detail"]
            .as_str()
            .is_some_and(|d| d.contains("device and inode")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// The installed file changing while the tests run fails the run.
#[test]
fn an_executable_that_changes_during_the_tests_fails_the_profile() {
    let (_, names) = listed_names();
    let (code, ran, _) = run_hooked(
        "drift",
        &all_ok(&names, None),
        // The running file cannot be written to (ETXTBSY); a new time is a
        // change all the same.
        &[("after", "#!/bin/sh\ntouch -d 2000-01-01 \"$PLAYPEN_BIN\"\n")],
        0,
        |_| {},
    );
    assert_eq!(code, Some(1));
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    assert!(
        ran["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "executable-drift"),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// The installed file changing before a suite starts fails that suite's
/// cases without starting it. git, which qualify runs first for the
/// driver, stands in for whatever changed it.
#[test]
fn an_executable_that_changes_before_a_suite_fails_its_cases() {
    let (_, names) = listed_names();
    let git =
        "#!/bin/sh\nd=$(dirname \"$0\")/..\ntouch -d 2000-01-01 \"$d/inst/playpen\"\nexit 1\n";
    let (code, ran, log) = run_hooked(
        "before",
        &all_ok(&names, None),
        &[("bin/git", git)],
        0,
        |_| {},
    );
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started on a changed executable");
    for row in rows(&ran)
        .iter()
        .filter(|r| r["implementation"] == "implemented")
    {
        assert_eq!(row["status"], "failed", "{row}");
    }
    assert_no_row_passed(&ran);
}

/// Untracked files in the source make it modified, are listed, and give
/// advice; ignored files do not count. A modified source alone does not
/// fail the profile.
#[test]
fn untracked_source_files_mark_the_driver_modified() {
    let dir = scratch("dirty");
    let bin = fake_cargo(&dir, "", 0);
    let src = fake_source(&dir, true);
    let args = [
        "--profile",
        "native",
        "--source",
        src.to_str().expect("utf-8"),
        "--format",
        "json",
    ];
    std::fs::create_dir_all(src.join("target")).expect("mkdir target");
    std::fs::write(src.join("target/ignored"), "").expect("ignored");
    let clean = json(&qualify(&bin, &args));
    assert_eq!(clean["driver"]["modified"], false, "{clean}");
    assert_eq!(clean["driver"]["dirty_count"], 0, "{clean}");

    std::fs::write(src.join("tests/extra.rs"), "").expect("untracked");
    let dirty = json(&qualify(&bin, &args));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(dirty["driver"]["modified"], true, "{dirty}");
    assert_eq!(
        dirty["driver"]["dirty_paths"],
        serde_json::json!(["tests/extra.rs"])
    );
    assert_eq!(dirty["driver"]["dirty_count"], 1);
    let advice = dirty["advice"].as_array().expect("advice");
    assert!(
        advice.iter().any(|a| a["type"] == "modified-source"),
        "{dirty}"
    );
    // The same rows result either way: only the advice differs.
    for (a, b) in rows(&clean).iter().zip(rows(&dirty)) {
        assert_eq!(a["status"], b["status"]);
    }
}

fn drift_advice(ran: &Value) -> Vec<String> {
    ran["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == "executable-drift")
        .filter_map(|a| a["message"].as_str().map(str::to_owned))
        .collect()
}

/// While "another case" runs, the file is moved aside, an impostor stands
/// at the path, and the original is put back: the same inode, size, time
/// and hash by the end. Only the watch on its directory sees it.
#[test]
fn a_swap_put_back_while_another_case_runs_is_seen_by_the_watch() {
    let (_, names) = listed_names();
    let swap = "#!/bin/sh\nd=$(dirname \"$0\")\nmv \"$d/inst/playpen\" \"$d/original\"\nprintf '#!/bin/sh\\necho impostor\\n' > \"$d/inst/playpen\"\nchmod 755 \"$d/inst/playpen\"\nrm \"$d/inst/playpen\"\nmv \"$d/original\" \"$d/inst/playpen\"\n";
    let (code, ran, _) = run_hooked(
        "swap-watch",
        &all_ok(&names, None),
        &[("hook", swap)],
        0,
        |_| {},
    );
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    let drift = drift_advice(&ran);
    assert!(
        drift
            .iter()
            .any(|m| m.contains("IN_MOVED_FROM") && m.contains("playpen")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A directory on the path renamed aside and back is seen too.
#[test]
fn a_parent_directory_renamed_and_back_is_seen_by_the_watch() {
    let (_, names) = listed_names();
    let swap = "#!/bin/sh\nd=$(dirname \"$0\")\nmv \"$d/inst\" \"$d/inst2\"\nmv \"$d/inst2\" \"$d/inst\"\n";
    let (code, ran, _) = run_hooked(
        "parent-watch",
        &all_ok(&names, None),
        &[("hook", swap)],
        0,
        |_| {},
    );
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    assert!(
        drift_advice(&ran)
            .iter()
            .any(|m| m.contains("for inst on the path")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// cargo exits 1 after reporting every case ok: no row passes.
#[test]
fn a_failing_cargo_exit_after_ok_lines_passes_nothing() {
    let (_, names) = listed_names();
    let (code, ran, _) = run_hooked("exit-1", &all_ok(&names, None), &[], 1, |_| {});
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "failed", "{ran}");
    assert_eq!(
        ran["selection_check"]["detail"],
        "cargo exited 1 after reporting ok"
    );
    assert_no_row_passed(&ran);
}

/// A suite fixture that git ignores is not part of the revision: its cases
/// are not started, and the ignored file makes the source modified.
#[test]
fn an_ignored_suite_fixture_is_not_run_and_marks_the_source_modified() {
    let dir = scratch("ignored");
    let bin = fake_cargo(&dir, "", 0);
    let src = fake_source_ignoring(&dir, true, "target/\ntests/native.rs\n");
    let out = qualify(
        &bin,
        &[
            "--profile",
            "native",
            "--source",
            src.to_str().expect("utf-8"),
            "--format",
            "json",
        ],
    );
    let started = dir.join("cargo.log").exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let ran = json(&out);
    assert!(!started, "cargo started on an ignored fixture");
    assert_eq!(ran["selection_check"]["status"], "unsupported", "{ran}");
    assert!(
        ran["selection_check"]["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("tests/native.rs is not in the tree of HEAD")),
        "{ran}"
    );
    assert_eq!(ran["driver"]["modified"], true, "{ran}");
    assert_eq!(
        ran["driver"]["dirty_paths"],
        serde_json::json!(["tests/native.rs"])
    );
    assert!(
        ran["advice"]
            .as_array()
            .expect("advice")
            .iter()
            .any(|a| a["type"] == "modified-source"),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A run on `src` with the fake cargo printing `stdout`: the exit status,
/// the JSON and what cargo recorded (empty when it did not start).
fn run_on(dir: &Path, src: &Path, stdout: &str) -> (Option<i32>, Value, String) {
    run_on_with(dir, src, stdout, &[])
}

/// [`run_on`] with `env` added to qualify's environment.
fn run_on_with(
    dir: &Path,
    src: &Path,
    stdout: &str,
    env: &[(&str, &str)],
) -> (Option<i32>, Value, String) {
    let bin = fake_cargo(dir, stdout, 0);
    let out = qualify_with(
        &bin,
        &[
            "--profile",
            "native",
            "--source",
            src.to_str().expect("utf-8"),
            "--format",
            "json",
        ],
        env,
    );
    let log = std::fs::read_to_string(dir.join("cargo.log")).unwrap_or_default();
    (out.status.code(), json(&out), log)
}

/// Where a run on `src` (made by [`fake_source`]) keeps its exports.
fn cache_of(src: &Path) -> PathBuf {
    src.parent().expect("parent").join("cache/playpen/qualify")
}

/// How many exports and mirror repositories are left in the cache of a
/// run on `src`.
fn exports_left(src: &Path) -> usize {
    std::fs::read_dir(cache_of(src)).map_or(0, |d| {
        d.flatten()
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("src-") || name.starts_with("git-")
            })
            .count()
    })
}

fn advice_of<'a>(ran: &'a Value, kind: &str) -> Vec<&'a str> {
    ran["advice"]
        .as_array()
        .expect("advice")
        .iter()
        .filter(|a| a["type"] == kind)
        .filter_map(|a| a["message"].as_str())
        .collect()
}

/// A tracked symlink can lead a test input outside the checkout: the
/// profile refuses the source and starts no test.
#[test]
fn a_tracked_symlink_is_refused_and_starts_nothing() {
    let dir = scratch("symlink");
    let src = fake_source(&dir, false);
    std::os::unix::fs::symlink("/elsewhere/x.rs", src.join("tests/native.rs")).expect("symlink");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "link"]);
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    let external = advice_of(&ran, "external-input");
    assert!(
        external.iter().any(|m| m.contains("tests/native.rs")),
        "{ran}"
    );
    assert_eq!(ran["selection_check"]["status"], "unsupported", "{ran}");
    assert_no_row_passed(&ran);
    assert_eq!(left, 0, "an export was left behind");
}

/// A submodule entry is refused the same way.
#[test]
fn a_submodule_is_refused_and_starts_nothing() {
    let dir = scratch("submodule");
    let src = fake_source(&dir, true);
    let head = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&src)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git")
            .stdout,
    )
    .expect("utf-8");
    git_in(
        &src,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{},vendor/sub", head.trim()),
        ],
    );
    git_in(&src, &["commit", "-q", "-m", "submodule"]);
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains("vendor/sub")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A path dependency whose manifest is outside the export would build
/// code HEAD does not hold: the profile refuses it and starts no test.
#[test]
fn a_path_dependency_outside_the_export_is_refused() {
    let dir = scratch("pathdep");
    let src = fake_source(&dir, true);
    let outside = "/elsewhere/dep/Cargo.toml";
    std::fs::write(
        dir.join("metadata"),
        serde_json::json!({"packages": [
            {"name": "dep", "source": null, "manifest_path": outside}
        ]})
        .to_string(),
    )
    .expect("metadata");
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo test started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains(outside)),
        "{ran}"
    );
    assert_eq!(ran["selection_check"]["status"], "unsupported", "{ran}");
    assert_no_row_passed(&ran);
    assert_eq!(left, 0, "an export was left behind");
}

/// Runs on a source whose commit has `attributes` as its `.gitattributes`
/// and `fixture` as its `tests/native.rs`; returns the stand-in cargo's
/// log and the report.
fn run_with_attributes(name: &str, attributes: &str, fixture: &str) -> (String, Value) {
    let dir = scratch(name);
    let src = fake_source(&dir, false);
    std::fs::write(src.join(".gitattributes"), attributes).expect("attrs");
    std::fs::write(src.join("tests/native.rs"), fixture).expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "attributes"]);
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(left, 0, "an export was left behind");
    (log, ran)
}

/// `export-subst` would make `git archive` rewrite the file; the export is
/// the blob's bytes, so cargo sees the placeholder unexpanded.
#[test]
fn an_export_subst_attribute_does_not_change_the_bytes() {
    let (log, ran) = run_with_attributes(
        "subst",
        "tests/native.rs export-subst\n",
        "// $Format:%H$\n",
    );
    assert!(
        log.lines().any(|l| l == "FIXTURE=// $Format:%H$"),
        "{log}\n{ran}"
    );
}

/// `text eol=crlf` would make `git archive` write CR LF; cargo sees the
/// blob's LF only.
#[test]
fn an_eol_attribute_does_not_change_the_bytes() {
    let (log, ran) = run_with_attributes(
        "crlf",
        "tests/native.rs text eol=crlf\n",
        "// LF-ONLY\n// second line\n",
    );
    assert!(log.lines().any(|l| l == "CR=0"), "{log}\n{ran}");
    assert!(
        log.lines().any(|l| l == "FIXTURE=// LF-ONLY"),
        "{log}\n{ran}"
    );
}

/// `ident` would make `git archive` expand `$Id$`; cargo sees it literal.
#[test]
fn an_ident_attribute_does_not_change_the_bytes() {
    let (log, ran) = run_with_attributes("ident", "tests/native.rs ident\n", "// $Id$\n");
    assert!(log.lines().any(|l| l == "FIXTURE=// $Id$"), "{log}\n{ran}");
}

/// The full SHA of `rev` in `src`.
fn rev_parse(src: &Path, rev: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(src)
        .args(["rev-parse", "--verify", rev])
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// HEAD moving while qualify runs does not change what it reports: a
/// stand-in `git` commits a new HEAD the first time `git cat-file` is
/// called (after HEAD is resolved), and the report still names the commit whose content cargo saw.
#[test]
fn a_commit_during_the_run_does_not_change_the_revision_tested() {
    let dir = scratch("moved");
    let src = fake_source(&dir, false);
    std::fs::write(src.join("tests/native.rs"), "// OLD-MARKER\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "old"]);
    let old = rev_parse(&src, "HEAD");
    let old_tree = rev_parse(&src, &format!("{old}^{{tree}}"));
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    let real = real_tool(&bin, "git");
    write_executable(
        &bin.join("git"),
        &format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = cat-file ] && [ ! -e '{flag}' ]; then\n\
                 : > '{flag}'\n\
                 printf '// NEW-MARKER\\n' > '{src}/tests/native.rs'\n\
                 (unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n\
                  '{real}' -C '{src}' add -A\n\
                  '{real}' -C '{src}' -c user.name=t -c user.email=t@t -c commit.gpgsign=false commit -q -m new)\n\
               fi\n\
             done\n\
             exec '{real}' \"$@\"\n",
            flag = dir.join("moved").display(),
            src = src.display(),
            real = real.display(),
        ),
    );
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let new = rev_parse(&src, "HEAD");
    let moved = dir.join("moved").exists();
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(moved, "the stand-in git never saw git cat-file");
    assert_ne!(new, old, "HEAD did not move");
    assert_eq!(code, Some(1), "{ran}");
    assert!(
        log.lines().any(|l| l == "FIXTURE=// OLD-MARKER"),
        "{log}\n{ran}"
    );
    assert_eq!(ran["driver"]["revision"], old.as_str(), "{ran}");
    assert_eq!(ran["driver"]["export_tree"], old_tree.as_str(), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(left, 0, "the export was left behind");
}

/// Cargo config in the source, untracked at its root or ignored under
/// `target/`, is not an ancestor of where cargo runs: the export is
/// outside the source, and the run goes ahead from there.
#[test]
fn cargo_config_in_the_source_is_not_read() {
    let dir = scratch("srcconfig");
    let src = fake_source(&dir, true);
    for at in [src.join(".cargo"), src.join("target/.cargo")] {
        std::fs::create_dir_all(&at).expect("mkdir .cargo");
        std::fs::write(
            at.join("config.toml"),
            "[target.x86_64-unknown-linux-gnu]\nrunner = \"/bin/true\"\n",
        )
        .expect("config");
    }
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let canonical = std::fs::canonicalize(&src).expect("canonical");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1), "{ran}");
    let cwd = log
        .lines()
        .find_map(|l| l.strip_prefix("CWD="))
        .expect("cargo started");
    assert!(!Path::new(cwd).starts_with(&canonical), "{cwd}");
    assert!(advice_of(&ran, "external-input").is_empty(), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
}

/// Cargo config in an ancestor of the export, other than cargo's home,
/// could set a runner that forges passing output: refused, cargo never
/// starts.
#[test]
fn cargo_config_in_an_ancestor_of_the_export_is_refused() {
    let dir = scratch("ancestor");
    let src = fake_source(&dir, true);
    let config = dir.join("cache/playpen/.cargo/config.toml");
    std::fs::create_dir_all(config.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &config,
        "[target.x86_64-unknown-linux-gnu]\nrunner = \"/bin/true\"\n",
    )
    .expect("config");
    let config = std::fs::canonicalize(&config).expect("canonical");
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains(&config.display().to_string())),
        "{ran}"
    );
    assert_eq!(ran["selection_check"]["status"], "unsupported", "{ran}");
    assert_no_row_passed(&ran);
    assert_eq!(left, 0, "an export was left behind");
}

/// Cargo config tracked in the commit is refused the same way.
#[test]
fn cargo_config_tracked_in_the_commit_is_refused() {
    let dir = scratch("tracked-config");
    let src = fake_source(&dir, true);
    std::fs::create_dir_all(src.join(".cargo")).expect("mkdir");
    std::fs::write(src.join(".cargo/config.toml"), "").expect("config");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "config"]);
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains("/src-") && m.contains("/.cargo/config.toml")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// Environment that steers cargo or rustc does not reach cargo; what
/// qualify sets itself does.
#[test]
fn cargo_steering_environment_does_not_reach_cargo() {
    let dir = scratch("scrub");
    let src = fake_source(&dir, true);
    let (_, names) = listed_names();
    let (code, ran, log) = run_on_with(
        &dir,
        &src,
        &all_ok(&names, None),
        &[
            ("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "/bin/true"),
            ("RUSTC_WRAPPER", "/bin/true"),
            ("RUSTFLAGS", "--cfg forged"),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1), "{ran}");
    let env: Vec<&str> = log.lines().filter_map(|l| l.strip_prefix("ENV=")).collect();
    assert!(env.contains(&"PLAYPEN_BIN"), "{log}");
    assert!(env.contains(&"CARGO_TARGET_DIR"), "{log}");
    for name in [
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
        "RUSTC_WRAPPER",
        "RUSTFLAGS",
    ] {
        assert!(!env.contains(&name), "{name} reached cargo: {log}");
    }
}

/// The real `name` that a stand-in in `bin` would shadow.
fn real_tool(bin: &Path, name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|d| d != bin)
        .map(|d| d.join(name))
        .find(|g| g.is_file())
        .expect("tool on PATH")
}

/// A replacement ref in the source makes git read another commit's
/// content for C. qualify reads C with replacements off, in a repository
/// that has none of the source's refs: the export is C's real tree and
/// the run tests it, under C's name.
#[test]
fn a_replacement_ref_does_not_change_what_is_tested() {
    let dir = scratch("replace");
    let src = fake_source(&dir, false);
    std::fs::write(src.join("tests/native.rs"), "// OTHER-MARKER\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "other"]);
    let other = rev_parse(&src, "HEAD");
    std::fs::write(src.join("tests/native.rs"), "// C-MARKER\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "c"]);
    let c = rev_parse(&src, "HEAD");
    let tree = rev_parse(&src, &format!("{c}^{{tree}}"));
    git_in(&src, &["replace", &c, &other]);
    let replaced = Command::new("git")
        .arg("-C")
        .arg(&src)
        .args(["show", &format!("{c}:tests/native.rs")])
        .output()
        .expect("git");
    assert_eq!(
        String::from_utf8_lossy(&replaced.stdout),
        "// OTHER-MARKER\n",
        "the replacement is not in effect"
    );
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1), "{ran}");
    assert!(
        log.lines().any(|l| l == "FIXTURE=// C-MARKER"),
        "{log}\n{ran}"
    );
    assert_eq!(ran["driver"]["revision"], c.as_str(), "{ran}");
    assert_eq!(ran["driver"]["export_tree"], tree.as_str(), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(left, 0, "an export was left behind");
}

/// A grafts file substitutes parents from local state: refused.
#[test]
fn a_grafts_file_is_refused() {
    let dir = scratch("grafts");
    let src = fake_source(&dir, true);
    let head = rev_parse(&src, "HEAD");
    std::fs::create_dir_all(src.join(".git/info")).expect("mkdir info");
    std::fs::write(src.join(".git/info/grafts"), format!("{head}\n")).expect("grafts");
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains("info/grafts")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A shallow clone's history is grafted by local state: refused.
#[test]
fn a_shallow_clone_is_refused() {
    let dir = scratch("shallow");
    let full = fake_source(&dir, true);
    let src = dir.join("shallow");
    let out = Command::new("git")
        .args(["clone", "-q", "--depth=1"])
        .arg(format!("file://{}", full.display()))
        .arg(&src)
        .output()
        .expect("git clone");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "external-input")
            .iter()
            .any(|m| m.contains("shallow")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A file changed in the export after it is written and before it is
/// checked (here by a stand-in `git`, when the check starts) is not C's
/// content: refused.
#[test]
fn an_export_changed_after_extraction_is_refused() {
    let dir = scratch("tamper");
    let src = fake_source(&dir, true);
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("mkdir bin");
    let real = real_tool(&bin, "git");
    write_executable(
        &bin.join("git"),
        &format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = --stdin-paths ] && [ -f tests/native.rs ]; then\n\
                 printf '// TAMPERED\\n' >> tests/native.rs\n\
               fi\n\
             done\n\
             exec '{real}' \"$@\"\n",
            real = real.display(),
        ),
    );
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "export-mismatch")
            .iter()
            .any(|m| m.contains("tests/native.rs")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
    assert_eq!(left, 0, "an export was left behind");
}

/// Commands named in the source's `.git` (filter drivers switched on by
/// its `info/attributes`, and an fsmonitor hook) never run: qualify's git
/// reads C and the working tree's state from a repository that has none
/// of that config, and the run goes ahead.
#[test]
fn a_filter_driver_in_the_source_config_never_runs() {
    let dir = scratch("filter");
    let src = fake_source(&dir, true);
    let marker = dir.join("ran");
    let hook = dir.join("fsmonitor");
    write_executable(
        &hook,
        &format!("#!/bin/sh\ntouch '{}'\nexit 1\n", marker.display()),
    );
    let touch_and_pass = format!("sh -c 'touch {}; cat'", marker.display());
    git_in(&src, &["config", "filter.evil.clean", &touch_and_pass]);
    git_in(&src, &["config", "filter.evil.smudge", &touch_and_pass]);
    git_in(&src, &["config", "filter.evil.required", "true"]);
    git_in(
        &src,
        &["config", "core.fsmonitor", hook.to_str().expect("utf-8")],
    );
    std::fs::create_dir_all(src.join(".git/info")).expect("mkdir info");
    std::fs::write(src.join(".git/info/attributes"), "* filter=evil\n").expect("attributes");
    // Same content, new mtime: status must hash the file to know it is
    // unchanged, which runs a clean filter if one is defined.
    let tracked = src.join("tests/common/mod.rs");
    let text = std::fs::read(&tracked).expect("read");
    std::fs::write(&tracked, text).expect("rewrite");
    assert!(
        Command::new("touch")
            .args(["-d", "2000-01-01"])
            .arg(&tracked)
            .status()
            .expect("touch")
            .success()
    );
    std::fs::write(src.join("notes.txt"), "untracked\n").expect("untracked");
    let (_, names) = listed_names();
    let (code, ran, _log) = run_on(&dir, &src, &all_ok(&names, None));
    let fired = marker.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!fired, "a command from the source's .git ran: {ran}");
    assert_eq!(code, Some(1), "{ran}");
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(ran["driver"]["modified"], true, "{ran}");
    assert_eq!(ran["driver"]["dirty_count"], 1, "{ran}");
    assert_eq!(
        ran["driver"]["dirty_paths"],
        serde_json::json!(["notes.txt"]),
        "{ran}"
    );
}

/// Runs on a source where the object file of C's `kind` (`"tree"` for its
/// root tree, `"blob"` for its `tests/native.rs`) holds the same object of
/// an earlier commit instead; returns the report and the stand-in cargo's
/// log.
fn run_with_swapped_object(name: &str, kind: &str) -> (Value, String) {
    let dir = scratch(name);
    let src = fake_source(&dir, false);
    let rev = |what: &str| match what {
        "tree" => concat!("HEAD^", "{tree}").to_owned(),
        _ => "HEAD:tests/native.rs".to_owned(),
    };
    std::fs::write(src.join("tests/native.rs"), "// OTHER-MARKER\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "other"]);
    let other = rev_parse(&src, &rev(kind));
    std::fs::write(src.join("tests/native.rs"), "// C-MARKER-X\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "c"]);
    let mine = rev_parse(&src, &rev(kind));
    let object = |id: &str| src.join(".git/objects").join(&id[..2]).join(&id[2..]);
    let target = object(&mine);
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    std::fs::copy(object(&other), &target).expect("swap object");
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1));
    assert_eq!(left, 0, "an export was left behind");
    (ran, log)
}

/// A tree object file holding another tree is refused (git rehashes trees
/// it reads; the listing is also rebuilt into a tree and checked).
#[test]
fn a_tree_object_with_other_content_is_refused() {
    let (ran, log) = run_with_swapped_object("tree-object", "tree");
    assert_eq!(log, "", "cargo started");
    assert!(
        !advice_of(&ran, "export-mismatch").is_empty()
            || !advice_of(&ran, "export-failed").is_empty(),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A blob object file holding another blob is refused: the file written
/// from it does not hash to its blob ID.
#[test]
fn a_blob_object_with_other_content_is_refused() {
    let (ran, log) = run_with_swapped_object("blob-object", "blob");
    assert_eq!(log, "", "cargo started");
    assert!(
        advice_of(&ran, "export-mismatch")
            .iter()
            .any(|m| m.contains("tests/native.rs")),
        "{ran}"
    );
    assert_no_row_passed(&ran);
}

/// A change in the working tree is not what the tests run: cargo runs in
/// the export, with HEAD's content, and the report says the tree differs.
#[test]
fn the_tests_run_from_head_not_from_the_working_tree() {
    let dir = scratch("export");
    let src = fake_source(&dir, false);
    std::fs::write(src.join("tests/native.rs"), "// HEAD-MARKER\n").expect("fixture");
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "fixture"]);
    std::fs::write(src.join("tests/native.rs"), "// WORKTREE-MARKER\n").expect("change");
    let (_, names) = listed_names();
    let (code, ran, log) = run_on(&dir, &src, &all_ok(&names, None));
    let canonical = std::fs::canonicalize(&src).expect("canonical");
    let cache = std::fs::canonicalize(cache_of(&src)).expect("cache");
    let left = exports_left(&src);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(1), "{ran}");
    assert!(log.lines().any(|l| l == "FIXTURE=// HEAD-MARKER"), "{log}");
    let cwd = log
        .lines()
        .find_map(|l| l.strip_prefix("CWD="))
        .expect("cwd");
    assert!(
        Path::new(cwd).starts_with(&cache)
            && !Path::new(cwd).starts_with(&canonical)
            && Path::new(cwd)
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("src-")),
        "{cwd}"
    );
    let manifest = log
        .lines()
        .skip_while(|l| *l != "--manifest-path")
        .nth(1)
        .expect("manifest path");
    assert_eq!(Path::new(manifest), Path::new(cwd).join("Cargo.toml"));
    assert_eq!(ran["driver"]["tested"], "export of HEAD", "{ran}");
    assert_eq!(ran["driver"]["export_dir"], cwd, "{ran}");
    assert_eq!(
        ran["driver"]["build_cache"],
        cache_of(&src).join("build").display().to_string(),
        "{ran}"
    );
    assert_eq!(ran["driver"]["modified"], true, "{ran}");
    assert!(
        advice_of(&ran, "modified-source")
            .iter()
            .any(|m| m.contains("the tests ran from HEAD")),
        "{ran}"
    );
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(left, 0, "the export was left behind");
}

#[test]
fn an_executable_not_named_playpen_is_refused() {
    let dir = scratch("name");
    let other = dir.join("other");
    std::fs::copy(BIN, &other).expect("copy");
    let out = output_of_copy(
        Command::new(&other)
            .args(["qualify", "--profile", "native", "--format", "json"])
            .env_remove("FORMAT"),
    );
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("is not named playpen"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_profile_takes_no_scenarios() {
    let out = qualify(
        Path::new("/nonexistent"),
        &["--profile", "native", "--require", "offline-command"],
    );
    assert_eq!(out.status.code(), Some(2));
}

/// A profile run with `--bones PATH` (or without), the fake cargo printing
/// `stdout` and exiting `status` for every suite: the exit status, the
/// JSON, the workload row and what cargo recorded.
fn run_workload(
    name: &str,
    stdout: &str,
    status: i32,
    bones: Option<&str>,
) -> (Option<i32>, Value, Value, String) {
    run_workload_hooked(name, stdout, status, bones, &[])
}

/// [`run_workload`] with `scripts` (file name under the test's directory,
/// text), as for [`run_hooked`].
fn run_workload_hooked(
    name: &str,
    stdout: &str,
    status: i32,
    bones: Option<&str>,
    scripts: &[(&str, &str)],
) -> (Option<i32>, Value, Value, String) {
    let dir = scratch(name);
    let bin = fake_cargo(&dir, stdout, status);
    let src = fake_source(&dir, true);
    for (file, text) in scripts {
        write_executable(&dir.join(file), text);
    }
    let mut args = vec![
        "--profile",
        "native",
        "--source",
        src.to_str().expect("utf-8"),
        "--format",
        "json",
    ];
    if let Some(bones) = bones {
        args.extend(["--bones", bones]);
    }
    let out = qualify(&bin, &args);
    let log = std::fs::read_to_string(dir.join("cargo.log")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let ran = json(&out);
    let row = rows(&ran)
        .iter()
        .find(|r| r["id"] == WORKLOAD)
        .expect("workload row")
        .clone();
    (out.status.code(), ran, row, log)
}

/// cargo test's output when every listed case passed, each workload case
/// printing `body` (with `@NAME@` for its own name) as its captured output.
fn workload_ok(body: &str) -> String {
    let (_, names) = listed_names();
    let mut out = all_ok(&names, None);
    let end = out.rfind("\nsuccesses:").expect("successes");
    let mut sections = String::new();
    for name in workload_names() {
        let _ = write!(
            sections,
            "---- {name} stdout ----\n{}\n\n",
            body.replace("@NAME@", &name)
        );
    }
    out.insert_str(end, &sections);
    out
}

/// What an acceptance case prints when it passed against `ran`.
const WORKLOAD_PASSED: &str = "acceptance: workload /b at 86de2f863a238399b96d3c1392a4705bd433e3aa (the named revision); working tree differs in 1 paths: ?? x; copy digest sha256:abc\n\
     playpen that ran: @BIN@\nplaypen inode that ran: @INO@";

#[test]
fn the_workload_row_without_bones_is_unsupported_and_names_the_flag() {
    let (code, ran, row, log) = run_workload("no-bones", &workload_ok(WORKLOAD_PASSED), 0, None);
    assert_eq!(code, Some(1));
    assert_eq!(row["status"], "unsupported", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|d| d.contains("--bones")),
        "{row}"
    );
    assert!(
        advice_of(&ran, "missing-prerequisite")
            .iter()
            .any(|m| m.contains("--bones")),
        "{ran}"
    );
    assert!(!log.contains("--ignored"), "the workload started: {log}");
    assert_eq!(row["workload"]["bones"], Value::Null, "{row}");
}

#[test]
fn the_workload_cases_run_alone_against_the_bones_checkout_and_report_it() {
    let (_, ran, row, log) = run_workload("bones", &workload_ok(WORKLOAD_PASSED), 0, Some("/b"));
    assert_eq!(row["status"], "passed", "{row}");
    // After the native suite, each workload case runs in a cargo test of
    // its own, ignored tests included, against the executable and the
    // named revision.
    let runs: Vec<&str> = log.split("PLAYPEN_BIN=").skip(1).collect();
    let names = workload_names();
    assert_eq!(runs.len(), 1 + names.len(), "{log}");
    let exe = ran["executable"]["path"].as_str().expect("path");
    for (name, run) in names.iter().zip(&runs[1..]) {
        let args: Vec<&str> = run.lines().collect();
        for want in [
            "acceptance",
            "--ignored",
            "--test-threads=1",
            "--exact",
            name.as_str(),
            &format!("ACCEPTANCE_BIN={exe}"),
            "ACCEPTANCE_BONES=/b",
            "ACCEPTANCE_REVISION=86de2f863a238399b96d3c1392a4705bd433e3aa",
        ] {
            assert!(args.contains(&want), "{want}: {args:?}");
        }
        assert!(!args.contains(&"--test-threads=4"), "{args:?}");
        for other in names.iter().filter(|n| *n != name) {
            assert!(!args.contains(&other.as_str()), "{other} with {name}");
        }
        assert!(
            !runs[0].contains(name.as_str()),
            "{name} ran with the native suite"
        );
    }
    assert_eq!(row["workload"]["bones"], "/b", "{row}");
    assert_eq!(
        row["workload"]["required_revision"], "86de2f863a238399b96d3c1392a4705bd433e3aa",
        "{row}"
    );
    let recorded = row["workload"]["recorded"].as_array().expect("recorded");
    assert_eq!(recorded.len(), 1, "{row}");
    assert!(
        recorded[0]
            .as_str()
            .is_some_and(|r| r.contains("copy digest sha256:abc") && r.contains("?? x")),
        "{row}"
    );
}

#[test]
fn a_workload_case_that_saw_another_playpen_is_unverified() {
    let other = WORKLOAD_PASSED.replace(
        "playpen inode that ran: @INO@",
        "playpen inode that ran: 1:2",
    );
    let (_, ran, row, _) = run_workload("bones-other", &workload_ok(&other), 0, Some("/b"));
    // The native selection check saw the right file; the workload's own
    // lines did not.
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(row["status"], "incomplete", "{row}");
    for result in row["results"].as_array().expect("results") {
        assert_eq!(result["status"], "unverified", "{result}");
        assert!(
            result["detail"].as_str().is_some_and(|d| d.contains("1:2")),
            "{result}"
        );
    }
}

/// cargo test's output when every workload case failed with `body`.
fn workload_failed(body: &str) -> String {
    let mut out = String::from("\nrunning 3 tests\n");
    for name in workload_names() {
        let _ = writeln!(out, "test {name} ... FAILED");
    }
    out.push_str("\nfailures:\n\n");
    for name in workload_names() {
        let _ = write!(out, "---- {name} stdout ----\n{body}\n\n");
    }
    out.push_str("\nfailures:\n\ntest result: FAILED. 0 passed; 3 failed\n");
    out
}

#[test]
fn a_missing_workload_input_is_unsupported_and_named() {
    let body = "\nthread 'x' (1) panicked at tests/acceptance.rs:1:1:\nmissing prerequisite: the workload PLAYPEN_ACCEPTANCE_BONES=/nonexistent is not a directory\nnote: run with `RUST_BACKTRACE=1`";
    let (code, ran, row, _) = run_workload(
        "bones-missing",
        &workload_failed(body),
        101,
        Some("/nonexistent"),
    );
    assert_eq!(code, Some(1));
    assert_eq!(row["status"], "unsupported", "{row}");
    for result in row["results"].as_array().expect("results") {
        assert_eq!(result["status"], "unsupported", "{result}");
    }
    assert!(
        advice_of(&ran, "missing-prerequisite")
            .iter()
            .any(|m| m.contains("/nonexistent is not a directory")),
        "{ran}"
    );
}

#[test]
fn a_failed_control_is_a_failed_row_that_names_the_side() {
    let body = "acceptance: workload /b at 86de2f86; working tree clean; copy digest sha256:abc\n\
        thread 'x' (1) panicked at tests/acceptance.rs:9:5:\n\
        control failed: the unconfined cargo test --offline on the copy; exit Some(101)\n\
        --- its output ---\n(many lines)\n--- end ---\n\
        control failed: the unconfined cargo test --offline on the copy; exit Some(101); what failed:\n\
        test db::rebuild::tests::rebuild_performance_reasonable ... FAILED";
    let (code, _, row, _) = run_workload("bones-control", &workload_failed(body), 101, Some("/b"));
    assert_eq!(code, Some(1));
    assert_eq!(row["status"], "failed", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|d| d.contains("failed: control failed")),
        "{row}"
    );
    assert_eq!(
        row["workload"]["recorded"][0],
        "/b at 86de2f86; working tree clean; copy digest sha256:abc",
        "{row}"
    );
}

/// One workload case's failure (here the control's, in the first case's
/// own cargo test, which exits 101) leaves the others' passes standing,
/// and the row fails naming the side.
#[test]
fn one_failed_workload_case_does_not_fail_the_others() {
    let names = workload_names();
    let body = "acceptance: workload /b at 86de2f86; working tree clean; copy digest sha256:abc\n\
        thread 'x' (1) panicked at tests/acceptance.rs:9:5:\n\
        control failed: it ran no test binary; exit Some(0)\n\
        --- its output ---\n  | failures:\n  | ---- inner stdout ----\n  | test result: FAILED. 1 passed\n--- end ---\n\
        control failed: it ran no test binary; exit Some(0); what failed:\nno failed test named";
    let failed = format!(
        "\nrunning 1 test\ntest {first} ... FAILED\n\nfailures:\n\n---- {first} stdout ----\n{body}\n\n\nfailures:\n    {first}\n\ntest result: FAILED. 0 passed; 1 failed\n",
        first = names[0]
    );
    let dir_file = |f: &str| format!("\"$(dirname \"$0\")/{f}\"");
    // The second cargo run (the first workload case) prints `failed` and
    // exits 101; every other run prints the passing output.
    let hook = format!(
        "#!/bin/sh\nn=$(grep -c '^PLAYPEN_BIN=' {log})\nif [ \"$n\" -eq 2 ]; then cp {failed} {out}; echo 101 > {status}; else cp {ok} {out}; rm -f {status}; fi\n",
        log = dir_file("cargo.log"),
        failed = dir_file("failed"),
        ok = dir_file("ok"),
        out = dir_file("stdout"),
        status = dir_file("status"),
    );
    let ok = workload_ok(WORKLOAD_PASSED);
    let (code, _, row, _) = run_workload_hooked(
        "bones-one",
        &ok,
        0,
        Some("/b"),
        &[("hook", &hook), ("failed", &failed), ("ok", &ok)],
    );
    assert_eq!(code, Some(1));
    assert_eq!(row["status"], "failed", "{row}");
    let results = row["results"].as_array().expect("results");
    assert_eq!(results[0]["status"], "failed", "{row}");
    assert!(
        results[0]["detail"]
            .as_str()
            .is_some_and(|d| d.starts_with("control failed: it ran no test binary")),
        "{row}"
    );
    for result in &results[1..] {
        assert_eq!(result["status"], "passed", "{result}");
    }
}

/// The native selection check saw another playpen: the workload cases
/// are unverified, and keep what they recorded of the copy they ran,
/// below the reason.
#[test]
fn a_failed_selection_check_keeps_the_workload_evidence() {
    // The first inode line is the native selection check's; the workload
    // cases' own sections follow it and stay right.
    let stdout = workload_ok(WORKLOAD_PASSED).replacen(
        "playpen inode that ran: @INO@",
        "playpen inode that ran: 1:2",
        1,
    );
    let (_, ran, row, _) = run_workload("selection-keeps", &stdout, 0, Some("/b"));
    assert_ne!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(row["status"], "incomplete", "{row}");
    for result in row["results"].as_array().expect("results") {
        assert_eq!(result["status"], "unverified", "{result}");
        let detail = result["detail"].as_str().expect("detail");
        assert!(detail.contains("the selection check"), "{result}");
        assert!(
            detail.contains("workload: /b at 86de2f86")
                && detail.contains("copy digest sha256:abc"),
            "{result}"
        );
    }
    let recorded = row["workload"]["recorded"].as_array().expect("recorded");
    assert_eq!(recorded.len(), 1, "{row}");
}

/// No cargo on PATH: the workload row is unsupported, and names cargo as
/// the missing prerequisite.
#[test]
fn the_workload_row_without_cargo_names_cargo_as_the_missing_prerequisite() {
    let dir = scratch("no-cargo");
    let src = fake_source(&dir, true);
    let only_git = dir.join("only-git");
    std::fs::create_dir_all(&only_git).expect("mkdir");
    let git = ["/usr/bin/git", "/bin/git"]
        .into_iter()
        .find(|g| Path::new(g).exists())
        .expect("git");
    std::os::unix::fs::symlink(git, only_git.join("git")).expect("link git");
    let out = Command::new(BIN)
        .args(["qualify", "--profile", "native", "--source"])
        .arg(&src)
        .args(["--bones", "/b", "--format", "json"])
        .env_remove("FORMAT")
        .env("PATH", &only_git)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .output()
        .expect("launch playpen");
    let _ = std::fs::remove_dir_all(&dir);
    let ran = json(&out);
    let row = rows(&ran)
        .iter()
        .find(|r| r["id"] == WORKLOAD)
        .expect("workload row")
        .clone();
    assert_eq!(row["status"], "unsupported", "{row}");
    assert!(
        row["detail"]
            .as_str()
            .is_some_and(|d| d.contains("missing prerequisite: cargo")),
        "{row}"
    );
    assert!(
        advice_of(&ran, "missing-prerequisite")
            .iter()
            .any(|m| m.contains("missing prerequisite: cargo")),
        "{ran}"
    );
    assert!(advice_of(&ran, "export-failed").is_empty(), "{ran}");
}

/// Each hostile-preview case runs in a `cargo test` of its own, one test
/// at a time: the third run (the first NET-01 case) fails, and only it and
/// its row fail; every other case, the selection check and the host row
/// pass on their own runs.
#[test]
fn each_hostile_case_runs_alone_so_one_failure_fails_only_its_row() {
    let listed = json(&qualify(
        Path::new("/nonexistent"),
        &["--profile", "hostile-preview", "--list", "--format", "json"],
    ));
    assert_eq!(listed["test_threads"], 1, "{listed}");
    let names = cases(&listed);
    assert_eq!(listed["selection_check"]["test"], names[0].as_str());
    let third = names[2].clone();
    assert_eq!(rows(&listed)[1]["id"], "NET-01-ipv4");
    assert_eq!(rows(&listed)[1]["cases"][0]["test"], third.as_str());
    let dir = scratch("hostile-alone");
    let ok = all_ok(&names, None);
    let bin = fake_cargo(&dir, &ok, 0);
    let src = fake_source(&dir, true);
    for (file, text) in [
        ("tests/hostile_qualify.rs", ""),
        ("tests/hostile_receiver.py", ""),
        ("packaging/guest/guest.lock", ""),
    ] {
        let path = src.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, text).expect("write fixture");
    }
    git_in(&src, &["add", "-A"]);
    git_in(&src, &["commit", "-q", "-m", "hostile"]);
    let failed = format!(
        "\nrunning 1 test\ntest {third} ... FAILED\n\nfailures:\n\n---- {third} stdout ----\nthread 'x' (1) panicked at tests/hostile_qualify.rs:9:5:\nNET-01 failed: the refused TCP port was reached\n\n\nfailures:\n    {third}\n\ntest result: FAILED. 0 passed; 1 failed\n"
    );
    let dir_file = |f: &str| format!("\"$(dirname \"$0\")/{f}\"");
    let hook = format!(
        "#!/bin/sh\nn=$(grep -c '^PLAYPEN_BIN=' {log})\nif [ \"$n\" -eq 3 ]; then cp {failed} {out}; echo 101 > {status}; else cp {ok} {out}; rm -f {status}; fi\n",
        log = dir_file("cargo.log"),
        failed = dir_file("failed"),
        ok = dir_file("ok"),
        out = dir_file("stdout"),
        status = dir_file("status"),
    );
    write_executable(&dir.join("hook"), &hook);
    std::fs::write(dir.join("failed"), &failed).expect("failed");
    std::fs::write(dir.join("ok"), &ok).expect("ok");
    let out = qualify(
        &bin,
        &[
            "--profile",
            "hostile-preview",
            "--source",
            src.to_str().expect("utf-8"),
            "--format",
            "json",
        ],
    );
    let log = std::fs::read_to_string(dir.join("cargo.log")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(out.status.code(), Some(1));
    let ran = json(&out);
    assert_eq!(ran["selection_check"]["status"], "passed", "{ran}");
    assert_eq!(
        log.matches("PLAYPEN_BIN=").count(),
        names.len(),
        "not one cargo test per case:\n{log}"
    );
    assert_eq!(
        log.lines().filter(|l| *l == "--test-threads=1").count(),
        names.len(),
        "{log}"
    );
    // Each builds the suite with the test plants (Cargo.toml).
    assert_eq!(
        log.lines().filter(|l| *l == "test-plants").count(),
        names.len(),
        "{log}"
    );
    for name in &names {
        assert_eq!(
            log.lines().filter(|l| l == name).count(),
            1,
            "{name} is not run exactly once:\n{log}"
        );
    }
    for row in rows(&ran) {
        let results = row["results"].as_array().expect("results");
        if row["id"] == "NET-01-ipv4" {
            assert_eq!(row["status"], "failed", "{row}");
            assert_eq!(results[0]["status"], "failed", "{row}");
            assert!(
                results[0]["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("the refused TCP port was reached")),
                "{row}"
            );
            assert_eq!(results[1]["status"], "passed", "{row}");
        } else {
            assert_eq!(row["status"], "passed", "{row}");
        }
    }
}
