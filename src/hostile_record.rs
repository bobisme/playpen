//! The one check of a hostile-preview report before `compare` or `suggest`
//! reads it (bn-1sn2).
//!
//! A report is read as inert data, and could be edited by hand. A report
//! with a `hostile` record is held to what `playpen run --profile
//! hostile-preview` can write: a field or value it cannot write is refused
//! as `invalid-report`, naming the field, before anything else of the
//! report is read. Each rule names what it mirrors.

use serde_json::Value;

use crate::approval::{AllowRule, parse_allow};

/// What `compare` and `suggest` may read of a hostile-preview report, once
/// [`check`] has passed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hostile {
    /// The run's grants (`allowed`), parsed, in order.
    pub grants: Vec<AllowRule>,
    /// The forward gate's packet count for each grant, in the same order:
    /// `None` for an IPv6 grant, which the gate withholds, or a counter
    /// that could not be read.
    pub grant_packets: Vec<Option<u64>>,
    /// The run was held to a pass (`pass` is an object).
    pub pass: bool,
}

/// The fields of the report's top level the preview never writes, or
/// always writes the same, each with the value it writes: `None` for a key
/// it leaves out. The options behind them are refused by name in
/// `src/cli/hostile.rs` (`not_taken`), and the rest are `base_report`'s.
/// A report field's name, and the test of the value the preview writes:
/// `None` when it leaves the field out.
type Fixed = (&'static str, Option<fn(&Value) -> bool>);

const TOP_LEVEL: [Fixed; 14] = [
    // --report-contacts refused (not_taken): `contacts` is None, flattened
    // away.
    ("contacted", None),
    ("contacted_error", None),
    // --report-grant-use refused: `grant_use` is None, skipped.
    ("grant_use", None),
    // --on-drop refused: `on_drop` is None, flattened away.
    ("on_drop", None),
    ("egress_cut", None),
    ("stopped_by_drop", None),
    // --fail-on-drop refused: `drop_assertion` is None, skipped.
    ("drop_assertion", None),
    // Not --profile native: `native` is None, skipped.
    ("native", None),
    // The guest resolves names itself: `lookups` stays None (base_report).
    ("lookups", Some(Value::is_null)),
    // --host and --pass-hosts refused: `hosts` stays empty.
    ("hosts", Some(is_empty_array)),
    // --expose and --display refused.
    ("exposed", Some(is_empty_array)),
    ("display", Some(is_false)),
    // --no-network refused: base_report's "pasta".
    ("network", Some(is_pasta)),
    // --without-landlock refused: base_report's "landlock".
    ("socket_guard", Some(is_landlock)),
];

fn is_empty_array(v: &Value) -> bool {
    v.as_array().is_some_and(Vec::is_empty)
}

fn is_false(v: &Value) -> bool {
    *v == Value::Bool(false)
}

fn is_pasta(v: &Value) -> bool {
    *v == "pasta"
}

fn is_landlock(v: &Value) -> bool {
    *v == "landlock"
}

/// The exit status playpen gives a run that verified and cleaned up: the
/// code the guest claims (`exit N`, N in 0..=255), or 128 + N for `signal
/// N` (N in 1..=64), as `src/hostile.rs` derives it from the `X` grammar
/// of `src/guest_channel.rs` (`exit_status_ok`).
fn claimed_status(exit: &str) -> Option<i64> {
    let (word, n) = exit.split_once(' ')?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0'))
    {
        return None;
    }
    let n: i64 = n.parse().ok()?;
    match word {
        "exit" if (0..=255).contains(&n) => Some(n),
        "signal" if (1..=64).contains(&n) => Some(128 + n),
        _ => None,
    }
}

/// Checks the report `v`. `Ok(None)` when it has no `hostile` record (null
/// or absent); `Ok(Some(_))` with what may be read when the record holds
/// only what the preview can write.
///
/// # Errors
/// `invalid hostile-preview report: FIELD ...`, naming the first field the
/// preview could not have written.
#[expect(
    clippy::too_many_lines,
    reason = "one rule after another, each with what it mirrors"
)]
pub fn check(v: &Value) -> Result<Option<Hostile>, String> {
    let h = match v.get("hostile") {
        None | Some(Value::Null) => return Ok(None),
        Some(h) => h,
    };
    let bad =
        |field: &str, why: &str| Err(format!("invalid hostile-preview report: {field} {why}"));
    if !h.is_object() {
        return bad("hostile", "is not an object");
    }
    // src/hostile.rs `run`: the record starts as profile PROFILE, label
    // LABEL, observation OBSERVATION and not_assessed NOT_ASSESSED, and
    // nothing changes them.
    if h["profile"] != crate::hostile::PROFILE {
        return bad("hostile.profile", "is not \"hostile-preview\"");
    }
    if h["label"] != crate::hostile::LABEL {
        return bad("hostile.label", "is not \"experimental\"");
    }
    if h["observation"] != crate::hostile::OBSERVATION {
        return bad("hostile.observation", "is not \"outer boundary\"");
    }
    if h["not_assessed"] != serde_json::json!(crate::hostile::NOT_ASSESSED) {
        return bad(
            "hostile.not_assessed",
            "is not [\"guest_process_attribution\", \"ipv6\", \"inbound\"]",
        );
    }
    for (key, value) in TOP_LEVEL {
        match (v.get(key), value) {
            (None, None) => {}
            (Some(x), Some(ok)) if ok(x) => {}
            (None, Some(_)) => return bad(key, "is missing"),
            _ => return bad(key, "is a value the hostile preview cannot write"),
        }
    }
    // base_report: the pass is an object with --pass, else null.
    let pass = match &v["pass"] {
        Value::Null => false,
        Value::Object(_) => true,
        _ => return bad("pass", "is neither null nor an object"),
    };
    let grants = v["allowed"]
        .as_array()
        .ok_or("invalid hostile-preview report: allowed is not a list")?
        .iter()
        .enumerate()
        .map(|(i, spec)| {
            spec.as_str()
                .and_then(|s| parse_allow(s).ok())
                .ok_or_else(|| {
                    format!("invalid hostile-preview report: allowed[{i}] is not a grant")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ran = v["outcome"] == "ran";
    // src/hostile.rs: `report.grant_packets = read_packets(json,
    // rules().len())` (src/grant_use.rs `read_packets` gives one entry per
    // grant), once the gate's table was listed; a listing that failed is an
    // error, so a run that ran has one per grant, and any other has one per
    // grant or none.
    let counts = h["grant_packets"]
        .as_array()
        .ok_or("invalid hostile-preview report: hostile.grant_packets is not a list")?;
    if counts.len() != grants.len() && (ran || !counts.is_empty()) {
        return bad(
            "hostile.grant_packets",
            "does not have one count for each grant in allowed",
        );
    }
    let mut grant_packets = Vec::with_capacity(counts.len());
    for (i, (count, grant)) in counts.iter().zip(&grants).enumerate() {
        let field = format!("hostile.grant_packets[{i}]");
        grant_packets.push(match count {
            Value::Null => None,
            // src/ruleset.rs `forward_grants` renders IPv4 grants only, so
            // an IPv6 grant has no counter and reads as null.
            _ if grant.net.addr().is_ipv6() => {
                return bad(
                    &field,
                    "counts packets for an IPv6 grant, which the gate withholds",
                );
            }
            // An nft counter: an unsigned integer.
            c => Some(c.as_u64().ok_or_else(|| {
                format!("invalid hostile-preview report: {field} is not a packet count")
            })?),
        });
    }
    for key in ["cut_packets", "late_packets", "lapsed_packets"] {
        // src/hostile.rs `counter`: an nft counter, or left out.
        if h.get(key).is_some_and(|c| !c.is_u64()) {
            return bad(&format!("hostile.{key}"), "is not a packet count");
        }
    }
    // src/reread.rs: one of three, or left out.
    let lapses = [
        crate::reread::PLAYPEN_SLOW,
        crate::reread::PASS_UNANSWERED,
        crate::reread::NOT_CHECKED,
    ];
    if h.get("pass_lapse")
        .is_some_and(|l| !l.as_str().is_some_and(|l| lapses.contains(&l)))
    {
        return bad("hostile.pass_lapse", "is not one the preview writes");
    }
    let Some(Value::Array(exports)) = h.get("exports") else {
        return bad("hostile.exports", "is not a list");
    };
    for (i, x) in exports.iter().enumerate() {
        // src/hostile.rs `export_checks`: one of four results.
        let result = x["result"].as_str().unwrap_or_default();
        if !["match", "mismatch", "refused", "not_received"].contains(&result) {
            return bad(
                &format!("hostile.exports[{i}].result"),
                "is not a result the preview writes",
            );
        }
        // Any but match fails the run (guest_channel `Report::failures`).
        if ran && result != "match" {
            return bad(
                &format!("hostile.exports[{i}].result"),
                "is not \"match\" in a run that ran",
            );
        }
    }
    if ran {
        // src/cli/hostile.rs: outcome is "ran" only when the run has no
        // message, and src/hostile.rs sets the message from every failure.
        if !is_empty_array(&h["failures"]) {
            return bad("hostile.failures", "is not empty in a run that ran");
        }
        // src/hostile.rs: a teardown problem fails the run ("the run was
        // not cleaned up"), and a run that ran has its checked teardown.
        if !is_empty_array(&h["teardown"]["problems"]) {
            return bad(
                "hostile.teardown.problems",
                "is not empty, or missing, in a run that ran",
            );
        }
        // src/hostile.rs: without the receiver's report the run fails.
        if !h["channel"].is_object() {
            return bad("hostile.channel", "is missing in a run that ran");
        }
        // src/hostile.rs: the exit status of a run that ran is the one the
        // guest claimed, which the X grammar bounds.
        let status = h["exit_claimed"].as_str().and_then(claimed_status);
        let Some(status) = status else {
            return bad(
                "hostile.exit_claimed",
                "is not \"exit N\" or \"signal N\" in a run that ran",
            );
        };
        if v["playpen_exit_status"].as_i64() != Some(status) {
            return bad(
                "playpen_exit_status",
                "is not the status the guest claimed in a run that ran",
            );
        }
    }
    Ok(Some(Hostile {
        grants,
        grant_packets,
        pass,
    }))
}
