//! `compare` and `suggest` hold a hostile-preview report to what the
//! preview can write (bn-1sn2): each field mutated into a value the
//! preview cannot write is refused by both as `invalid-report`, naming the
//! field, before anything else is read.
//!
//! The fixture is a real report of `playpen run --profile hostile-preview`
//! (paths rewritten, grant counts set); the positive case of
//! `tests/hostile.rs` runs both commands on a fresh one.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/hostile-report.json"))
        .unwrap_or_else(|e| panic!("{e}"))
}

/// Runs `playpen ARGS... --format json` on `reports` written to files:
/// exit status, stdout, stderr.
fn playpen(name: &str, cmd: &str, reports: &[&Value]) -> (Option<i32>, String, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hostile-report-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let mut c = Command::new(BIN);
    c.arg(cmd);
    for (i, r) in reports.iter().enumerate() {
        let path = dir.join(format!("{i}.json"));
        std::fs::write(&path, r.to_string()).unwrap_or_else(|e| panic!("{e}"));
        c.arg(path);
    }
    let out = c
        .args(["--format", "json"])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_real_shaped_fixture_is_read_by_both() {
    let v = fixture();
    let (code, out, err) = playpen("valid-compare", "compare", &[&v, &v]);
    // No lookup record: incomplete, never exit 0.
    assert_eq!(code, Some(2), "{out}{err}");
    let c: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(c["policy"], "same", "{c}");
    assert_eq!(c["evidence"], "incomplete", "{c}");
    let (code, out, err) = playpen("valid-suggest", "suggest", &[&v]);
    assert_eq!(code, Some(0), "{out}{err}");
    let s: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(s["allow"], json!(["198.51.100.7:80/tcp"]), "{s}");
}

/// A change to a report.
type Mutation = Box<dyn Fn(&mut Value)>;

/// Each field the preview cannot write, one per case.
#[expect(clippy::too_many_lines, reason = "one case per line of the table")]
fn cases() -> Vec<(&'static str, Mutation)> {
    vec![
        (
            "lookups",
            Box::new(|v| v["lookups"] = json!({"names": [], "truncated": false})),
        ),
        (
            "hostile.grant_packets[1]",
            Box::new(|v| v["hostile"]["grant_packets"][1] = json!(5)),
        ),
        (
            "hostile.grant_packets",
            Box::new(|v| v["hostile"]["grant_packets"] = json!([4, null])),
        ),
        (
            "hostile.grant_packets",
            Box::new(|v| v["hostile"]["grant_packets"] = json!([4, null, 0, 1])),
        ),
        (
            "hostile.grant_packets",
            Box::new(|v| v["hostile"]["grant_packets"] = json!({"0": 4})),
        ),
        (
            "hostile.grant_packets[0]",
            Box::new(|v| v["hostile"]["grant_packets"][0] = json!(-1)),
        ),
        (
            "hostile.grant_packets[0]",
            Box::new(|v| v["hostile"]["grant_packets"][0] = json!(1.5)),
        ),
        (
            "hostile.grant_packets[0]",
            Box::new(|v| v["hostile"]["grant_packets"][0] = json!("4")),
        ),
        (
            "contacted",
            Box::new(|v| v["contacted"] = json!({"destinations": [], "truncated": false})),
        ),
        (
            "contacted_error",
            Box::new(|v| v["contacted_error"] = Value::Null),
        ),
        (
            "hostile.profile",
            Box::new(|v| v["hostile"]["profile"] = json!("native")),
        ),
        (
            "hostile.profile",
            Box::new(|v| {
                if let Some(h) = v["hostile"].as_object_mut() {
                    h.remove("profile");
                }
            }),
        ),
        (
            "hostile.label",
            Box::new(|v| v["hostile"]["label"] = json!("stable")),
        ),
        (
            "hostile.observation",
            Box::new(|v| v["hostile"]["observation"] = json!("guest")),
        ),
        (
            "hostile.not_assessed",
            Box::new(|v| v["hostile"]["not_assessed"] = json!(["ipv6", "inbound"])),
        ),
        (
            "hostile.not_assessed",
            Box::new(|v| v["hostile"]["not_assessed"] = json!([])),
        ),
        (
            "hostile",
            Box::new(|v| v["hostile"] = json!("hostile-preview")),
        ),
        (
            "hosts",
            Box::new(|v| v["hosts"] = json!(["a.test=198.51.100.7"])),
        ),
        ("exposed", Box::new(|v| v["exposed"] = json!(["/run/x"]))),
        ("display", Box::new(|v| v["display"] = json!(true))),
        ("network", Box::new(|v| v["network"] = json!("none"))),
        (
            "socket_guard",
            Box::new(|v| v["socket_guard"] = json!("mounts_only")),
        ),
        ("grant_use", Box::new(|v| v["grant_use"] = json!({}))),
        ("on_drop", Box::new(|v| v["on_drop"] = json!("cut"))),
        (
            "egress_cut",
            Box::new(|v| v["egress_cut"] = json!({"refused": 0})),
        ),
        (
            "stopped_by_drop",
            Box::new(|v| v["stopped_by_drop"] = json!(false)),
        ),
        (
            "drop_assertion",
            Box::new(|v| v["drop_assertion"] = json!("pass")),
        ),
        ("native", Box::new(|v| v["native"] = json!({}))),
        ("pass", Box::new(|v| v["pass"] = json!("p.toml"))),
        (
            "allowed[0]",
            Box::new(|v| v["allowed"][0] = json!("198.51.100.7")),
        ),
        (
            "hostile.cut_packets",
            Box::new(|v| v["hostile"]["cut_packets"] = json!(-1)),
        ),
        (
            "hostile.late_packets",
            Box::new(|v| v["hostile"]["late_packets"] = json!("0")),
        ),
        (
            "hostile.lapsed_packets",
            Box::new(|v| v["hostile"]["lapsed_packets"] = json!("0")),
        ),
        (
            "hostile.pass_lapse",
            Box::new(|v| v["hostile"]["pass_lapse"] = json!("other")),
        ),
        (
            "hostile.exports",
            Box::new(|v| v["hostile"]["exports"] = Value::Null),
        ),
        (
            "hostile.exports[0].result",
            Box::new(|v| v["hostile"]["exports"][0]["result"] = json!("mismatch")),
        ),
        (
            "hostile.exports[0].result",
            Box::new(|v| v["hostile"]["exports"][0]["result"] = json!("trusted")),
        ),
        (
            "hostile.failures",
            Box::new(|v| v["hostile"]["failures"] = json!(["x"])),
        ),
        (
            "hostile.teardown.problems",
            Box::new(|v| v["hostile"]["teardown"]["problems"] = json!(["x"])),
        ),
        (
            "hostile.teardown.problems",
            Box::new(|v| v["hostile"]["teardown"] = Value::Null),
        ),
        (
            "hostile.channel",
            Box::new(|v| v["hostile"]["channel"] = Value::Null),
        ),
        (
            "hostile.exit_claimed",
            Box::new(|v| v["hostile"]["exit_claimed"] = json!("exit 300")),
        ),
        (
            "hostile.exit_claimed",
            Box::new(|v| v["hostile"]["exit_claimed"] = json!("exit 07")),
        ),
        (
            "hostile.exit_claimed",
            Box::new(|v| v["hostile"]["exit_claimed"] = Value::Null),
        ),
        (
            "playpen_exit_status",
            Box::new(|v| v["playpen_exit_status"] = json!(3)),
        ),
    ]
}

/// The JSON error on stderr: type and message.
fn error_of(err: &str) -> (String, String) {
    let e: Value = serde_json::from_str(err.trim()).unwrap_or_default();
    (
        e["error"]["type"].as_str().unwrap_or_default().to_owned(),
        e["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

#[test]
fn every_value_the_preview_cannot_write_is_refused_by_compare_and_suggest_naming_it() {
    let good = fixture();
    for (n, (field, mutate)) in cases().into_iter().enumerate() {
        let mut bad = good.clone();
        mutate(&mut bad);
        let named = format!("invalid hostile-preview report: {field} ");
        for (cmd, reports) in [
            ("compare", vec![&bad, &bad]),
            ("compare", vec![&good, &bad]),
            ("suggest", vec![&bad]),
        ] {
            let (code, out, err) = playpen(&format!("case-{n}-{cmd}"), cmd, &reports);
            assert_eq!(code, Some(2), "{field} ({cmd}): {out}{err}");
            assert!(out.is_empty(), "{field} ({cmd}): {out}");
            let (kind, message) = error_of(&err);
            assert_eq!(kind, "invalid-report", "{field} ({cmd}): {err}");
            assert!(message.contains(&named), "{field} ({cmd}): {message}");
        }
    }
}

#[test]
fn a_counted_ipv6_grant_gives_no_ipv6_suggestion() {
    let mut v = fixture();
    assert_eq!(v["allowed"][1], "[2001:db8::1]:443/tcp");
    v["hostile"]["grant_packets"][1] = json!(5);
    let (code, out, err) = playpen("ipv6", "suggest", &[&v]);
    let allow: Value = serde_json::from_str(&out).unwrap_or_default();
    assert!(
        !allow["allow"].to_string().contains("2001:db8"),
        "an IPv6 suggestion: {allow}"
    );
    assert_eq!(code, Some(2), "{out}{err}");
    let (kind, message) = error_of(&err);
    assert_eq!(kind, "invalid-report", "{err}");
    assert!(
        message.contains("hostile.grant_packets[1] counts packets for an IPv6 grant"),
        "{message}"
    );
}
