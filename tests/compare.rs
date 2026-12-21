//! `playpen compare` names the policy fields that differ.
//!
//! The reports are written by hand; no sandbox runs.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::process::Command;

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

fn report(allowed: &[&str], hosts: &[&str], network: &str, exposed: &[&str]) -> Value {
    json!({"playpen_version":"0.1.0", "outcome":"ran", "allowed":allowed, "network":network,
        "hosts":hosts, "exposed":exposed, "socket_guard":"landlock", "display":false,
        "dropped":{"packets":0,"destinations_truncated":false,"destinations":[]},
        "lookups":{"names":[],"truncated":false}})
}

fn compare(name: &str, a: &Value, b: &Value, format: &str) -> (Option<i32>, String) {
    let dir = std::env::temp_dir().join(format!("playpen-compare-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let (before, after) = (dir.join("before.json"), dir.join("after.json"));
    std::fs::write(&before, a.to_string()).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&after, b.to_string()).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(BIN)
        .arg("compare")
        .arg(&before)
        .arg(&after)
        .args(["--format", format])
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn compare_lists_added_and_removed_policy_items() {
    let wide = report(
        &["192.0.2.0/24:1-65535/tcp"],
        &["a.test=192.0.2.1", "b.test=192.0.2.2"],
        "pasta",
        &["/run/x"],
    );
    let narrow = report(
        &["192.0.2.1:80/tcp", "192.0.2.2:80/tcp"],
        &["a.test=192.0.2.1", "c.test=192.0.2.3"],
        "none",
        &[],
    );
    let (code, out) = compare("json", &wide, &narrow, "json");
    assert_eq!(code, Some(2), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v["policy"], "changed");
    let c = &v["policy_changes"];
    assert_eq!(
        c["allowed"],
        json!({"added":["192.0.2.1:80/tcp","192.0.2.2:80/tcp"],"removed":["192.0.2.0/24:1-65535/tcp"]})
    );
    assert_eq!(
        c["hosts"],
        json!({"added":["c.test=192.0.2.3"],"removed":["b.test=192.0.2.2"]})
    );
    assert_eq!(c["network"], json!({"before":"pasta","after":"none"}));
    assert_eq!(c["exposed"], json!({"added":[],"removed":["/run/x"]}));
    assert!(c.get("socket_guard").is_none(), "{c}");

    let (code, out) = compare("text", &wide, &narrow, "text");
    assert_eq!(code, Some(2));
    for line in [
        "policy-change  added  allowed  192.0.2.1:80/tcp",
        "policy-change  removed  allowed  192.0.2.0/24:1-65535/tcp",
        "policy-change  removed  hosts  b.test=192.0.2.2",
        "policy-change  changed  network  pasta  ->  none",
        "policy-change  removed  exposed  /run/x",
    ] {
        assert!(out.lines().any(|l| l == line), "missing {line:?}: {out}");
    }
    let (_, out) = compare("pretty", &wide, &narrow, "pretty");
    assert!(
        out.contains("policy change: added allowed 192.0.2.1:80/tcp"),
        "{out}"
    );
}

#[test]
fn compare_of_the_same_policy_lists_no_changes() {
    let r = report(&["192.0.2.1:80/tcp"], &[], "pasta", &[]);
    let (code, out) = compare("same", &r, &r, "json");
    assert_eq!(code, Some(0), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v["policy"], "same");
    assert_eq!(v["policy_changes"], json!({}));
}

/// A hostile-preview report: the same grants, run in a guest behind the
/// forward gate, one destination dropped there. It has no lookup record.
fn hostile(dropped_port: u16) -> Value {
    let mut r: Value = serde_json::from_str(include_str!("fixtures/hostile-report.json"))
        .unwrap_or_else(|e| panic!("{e}"));
    r["allowed"] = json!(["192.0.2.1:80/tcp"]);
    r["hostile"]["grant_packets"] = json!([3]);
    r["dropped"] = json!({"packets": 1, "destinations_truncated": false, "destinations": [
        {"address": "192.0.2.7", "protocol": "tcp", "port": dropped_port, "packets": 1}]});
    r
}

#[test]
fn compare_names_the_hostile_preview_as_policy_and_reads_its_gate_drops() {
    let native = report(&["192.0.2.1:80/tcp"], &[], "pasta", &[]);
    let (code, out) = compare("hostile-policy", &native, &hostile(443), "json");
    assert_eq!(code, Some(1), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v["policy"], "changed", "{v}");
    assert_eq!(
        v["policy_changes"]["hostile_preview"],
        json!({"before": "false", "after": "true"}),
        "{v}"
    );
    assert_eq!(
        v["new_denials"],
        json!([{"address": "192.0.2.7", "protocol": "tcp", "port": 443}]),
        "{v}"
    );
    // No lookup record: the evidence is incomplete, and says why.
    assert_eq!(v["evidence"], "incomplete", "{v}");
    let advice = v["advice"].to_string();
    assert!(advice.contains("not-assessed"), "{advice}");

    // Two hostile runs: the same policy, a new drop at the gate.
    let (code, out) = compare("hostile-both", &hostile(443), &hostile(8443), "json");
    assert_eq!(code, Some(1), "{out}");
    let v: Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v["policy"], "same", "{v}");
    assert_eq!(v["new_denials"][0]["port"], 8443, "{v}");
    let (_, text) = compare("hostile-text", &hostile(443), &hostile(443), "text");
    assert!(text.lines().any(|l| l == "not-assessed  lookups"), "{text}");

    // A hostile record of another profile is not read as one.
    let mut odd = hostile(443);
    odd["hostile"]["profile"] = "native".into();
    let (code, out) = compare("hostile-odd", &native, &odd, "json");
    assert_eq!(code, Some(2), "{out}");
}

/// `compare` in JSON: exit status, stdout and stderr.
fn compare_full(name: &str, a: &Value, b: &Value) -> (Option<i32>, String, String) {
    let dir = std::env::temp_dir().join(format!("playpen-compare-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    let (before, after) = (dir.join("before.json"), dir.join("after.json"));
    std::fs::write(&before, a.to_string()).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(&after, b.to_string()).unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(BIN)
        .arg("compare")
        .arg(&before)
        .arg(&after)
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

/// Lookup evidence never comes from a hostile report: the preview writes no
/// lookup record, so one that has a record is refused, and one without is
/// incomplete, compared with itself or with a native report, either way
/// round.
#[test]
fn a_hostile_report_never_makes_lookup_evidence_complete() {
    let native = report(&["192.0.2.1:80/tcp"], &[], "pasta", &[]);
    // Otherwise complete: no drop, so nothing new and nothing incomplete
    // but the lookups.
    let mut quiet = hostile(443);
    quiet["dropped"] = json!({"packets": 0, "destinations_truncated": false, "destinations": []});
    for (label, lookups) in [
        ("empty", json!({"names": [], "truncated": false})),
        (
            "names",
            json!({"names": [{"name": "a.test", "count": 1, "mapped": false}], "truncated": false}),
        ),
    ] {
        let mut forged = quiet.clone();
        forged["lookups"] = lookups;
        for (pair, a, b) in [
            ("self", &forged, &forged),
            ("native-first", &native, &forged),
            ("hostile-first", &forged, &native),
        ] {
            let (code, out, err) = compare_full(&format!("forged-{label}-{pair}"), a, b);
            assert_eq!(code, Some(2), "{label} {pair}: {out}{err}");
            assert!(out.is_empty(), "{label} {pair}: {out}");
            let e: Value = serde_json::from_str(err.trim()).unwrap_or_default();
            assert_eq!(
                e["error"]["type"], "invalid-report",
                "{label} {pair}: {err}"
            );
            assert!(
                e["error"]["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("invalid hostile-preview report: lookups ")),
                "{label} {pair}: {err}"
            );
        }
    }
    // Without a record: incomplete, so never exit 0.
    for (pair, a, b) in [
        ("self", &quiet, &quiet),
        ("native-first", &native, &quiet),
        ("hostile-first", &quiet, &native),
    ] {
        let (code, out, err) = compare_full(&format!("quiet-{pair}"), a, b);
        assert_eq!(code, Some(2), "{pair}: {out}{err}");
        let v: Value = serde_json::from_str(&out).unwrap_or_default();
        assert_eq!(v["evidence"], "incomplete", "{pair}: {v}");
    }
}
