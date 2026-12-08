//! `playpen suggest REPORT`: the narrowest `--allow` and `--host` options
//! that admit what one run contacted (`--report-contacts`).
//!
//! The report is read as inert data ([`crate::compare::read_report`]).
//! Nothing in it is printed unless it parses to a typed value first: an
//! allow rule built from a contacted address, protocol and port, or a host
//! entry. Every contacted destination must be one the run's own grants
//! (`allowed`) admit, so the output is never wider than they are.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

use serde_json::{Value, json};

use crate::approval::{AllowRule, Approval, Net, Ports, Proto, parse_allow};
use crate::cli::EXIT_REFUSED;
use crate::cli::discovery::{self, Format};

/// The caution every output repeats.
const CAUTION: &str =
    "this is what one run contacted. One quiet run does not show that a later run needs less.";

/// Why a run under a pass gets destinations instead of options.
const UNDER_PASS: &str = "the run was held to a pass, and --allow cannot be added beside --pass. The lines without an option are the destinations that a narrower pass from its owner would list; --only LABEL narrows the pass you have";

/// Why a hostile-preview run gets whole grants.
const HOSTILE_PER_GRANT: &str = "the run was a hostile preview: its forward gate counts packets per grant, not per destination, so each line is one of the run's grants that the guest used, not narrowed. Grants that took no packet are left out, unless a used grant needs their exclusions";

/// A hostile-preview run whose guest used no grant.
const HOSTILE_NOTHING: &str = "the run was a hostile preview, and the guest used none of its grants; the preview does not take --no-network";

/// What `suggest` prints.
#[derive(Debug, PartialEq, Eq)]
struct Suggestion {
    /// The run was under `--pass`: the rules are destinations for a
    /// narrower pass, not `--allow` options.
    pass: bool,
    /// One rule per contacted destination: one address, one port, one
    /// protocol.
    rules: BTreeSet<AllowRule>,
    /// `NAME=ADDR` for each `hosts` entry whose address was contacted, in
    /// the report's order.
    hosts: Vec<String>,
    /// The destinations in `rules` that sent no reply the command could use,
    /// in the order of `rules`. They are still in `rules`.
    unanswered: Vec<(AllowRule, Unanswered)>,
    /// From a hostile-preview report: `rules` are the run's own grants that
    /// accepted a packet from the guest, whole ([`suggest_hostile`]).
    hostile: bool,
    /// Of `rules`, the grants that took no packet but are kept because
    /// their network and broadcast addresses are exclusions the run
    /// enforced on a kept grant ([`keep_edges`]). In `rules`' order.
    kept_for_edges: Vec<AllowRule>,
}

/// What the report says about the answer of one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// The entry has no `answered`: nothing is known either way.
    Unmarked,
    /// It sent a reply that was not a reset.
    Answered,
    /// It did not answer.
    No(Unanswered),
}

/// What the record says about a destination that did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Unanswered {
    /// It sent nothing back: no listener behind a drop, a host that is down,
    /// a flow that timed out.
    Silent,
    /// It sent a TCP reset and nothing else: a host that refused.
    Refused,
}

impl Unanswered {
    /// The name in JSON.
    const fn kind(self) -> &'static str {
        match self {
            Self::Silent => "no-reply",
            Self::Refused => "refused",
        }
    }

    /// The words in the text.
    const fn words(self) -> &'static str {
        match self {
            Self::Silent => "no reply",
            Self::Refused => "refused with a TCP reset",
        }
    }
}

/// Why `suggest` refuses: the error type for JSON, and the message.
type Refusal = (&'static str, String);

impl Suggestion {
    /// Nothing was contacted, outside a pass: `--no-network` admits the
    /// same traffic. The hostile preview does not take `--no-network`.
    fn no_network(&self) -> bool {
        !self.pass && !self.hostile && self.rules.is_empty()
    }

    /// The text on stdout: one option (or, under a pass, one destination)
    /// per line.
    fn lines(&self) -> String {
        let option = if self.pass { "" } else { "--allow " };
        let mut out = String::new();
        for rule in &self.rules {
            let _ = writeln!(out, "{option}{rule}");
        }
        if self.no_network() {
            out.push_str("--no-network\n");
        }
        for host in &self.hosts {
            let _ = writeln!(out, "--host {host}");
        }
        out
    }

    /// From a hostile-preview report with a grant the guest used: that
    /// the lines are whole grants.
    fn per_grant_note(&self) -> Option<&'static str> {
        (self.hostile && !self.rules.is_empty()).then_some(HOSTILE_PER_GRANT)
    }

    /// The grants kept only for their exclusions, and why.
    fn kept_for_edges_note(&self) -> Option<String> {
        if self.kept_for_edges.is_empty() {
            return None;
        }
        let mut text = format!(
            "{} of the grants above took no packet and are kept because their network and broadcast addresses are excluded from a grant the guest used; without them that grant would admit addresses the run refused:",
            self.kept_for_edges.len()
        );
        for rule in &self.kept_for_edges {
            let _ = write!(text, "\nplaypen:   {rule}");
        }
        Some(text)
    }

    /// The text on stderr about the destinations that did not answer.
    fn unanswered_note(&self) -> Option<String> {
        if self.unanswered.is_empty() {
            return None;
        }
        let mut text = format!(
            "{} of the destinations above got no usable answer, so the command may not have used them; they are still listed:",
            self.unanswered.len()
        );
        for (rule, why) in &self.unanswered {
            let _ = write!(text, "\nplaypen:   {rule}: {}", why.words());
        }
        Some(text)
    }

    /// What the output says besides the caution: its type for JSON, and
    /// the text.
    fn note(&self) -> Option<(&'static str, &'static str)> {
        if self.hostile && self.rules.is_empty() {
            return Some(("nothing-contacted", HOSTILE_NOTHING));
        }
        match (self.pass, self.rules.is_empty()) {
            (true, true) => Some((
                "nothing-contacted",
                "the command contacted no destination of the pass",
            )),
            (true, false) => Some(("pass", UNDER_PASS)),
            (false, true) => Some((
                "nothing-contacted",
                "the command contacted no approved destination; --no-network admits the same traffic",
            )),
            (false, false) => None,
        }
    }
}

/// One contacted destination of the report, or `None` when the entry is
/// not exactly an address, `tcp` or `udp`, a port, a packet count, and
/// `answered` and `reset` flags when it has them. The last of the tuple is
/// what the record says about an answer.
fn destination(item: &Value) -> Option<(IpAddr, Proto, u16, Answer)> {
    let address = item["address"].as_str()?.parse().ok()?;
    let proto = match item["protocol"].as_str()? {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    let port = u16::try_from(item["port"].as_u64()?).ok()?;
    item["packets"].as_u64()?;
    let answer = match (item.get("answered"), item.get("reset")) {
        (None, None) => Answer::Unmarked,
        (Some(Value::Bool(answered)), reset) => {
            let reset = match reset {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return None,
            };
            match (answered, reset) {
                (true, _) => Answer::Answered,
                (false, true) => Answer::No(Unanswered::Refused),
                (false, false) => Answer::No(Unanswered::Silent),
            }
        }
        _ => return None,
    };
    Some((address, proto, port, answer))
}

/// A text field of the report as it may be shown: quoted, with every
/// control, format and other unprintable character escaped.
fn quoted(field: &Value) -> String {
    field
        .as_str()
        .map_or_else(|| "not a string".to_owned(), |s| format!("{s:?}"))
}

/// The narrowest options for the report `v`, or why there are none.
///
/// Text from the report reaches a message only through [`quoted`], or as
/// a value parsed from it.
fn suggest(v: &Value) -> Result<Suggestion, Refusal> {
    let invalid = |m: String| ("invalid-report", m);
    let incomplete = |m: String| ("incomplete-record", m);
    // Before anything else is read: a hostile-preview report holds only
    // what the preview can write.
    let hostile = crate::hostile_record::check(v).map_err(invalid)?;
    if v["outcome"] != "ran" {
        return Err(incomplete(format!(
            "outcome is {}, not \"ran\": there is no record of a finished run to narrow from",
            quoted(&v["outcome"])
        )));
    }
    if let Some(h) = hostile {
        return suggest_hostile(&h);
    }
    let Some(contacted) = v.get("contacted") else {
        return Err(incomplete(
            "the report has no contacted record; run the command with --report-contacts".into(),
        ));
    };
    if contacted.is_null() {
        return Err(incomplete(format!(
            "the record of contacted destinations is unavailable (contacted_error: {})",
            quoted(&v["contacted_error"])
        )));
    }
    if contacted["truncated"] != false {
        return Err(incomplete(
            "the record of contacted destinations is truncated or inconsistent, so a list made from it could leave out a destination the command used".into(),
        ));
    }
    let grants = v["allowed"]
        .as_array()
        .ok_or_else(|| invalid("invalid policy field allowed".into()))?
        .iter()
        .map(|spec| {
            spec.as_str()
                .ok_or_else(|| "invalid policy field allowed".to_owned())
                .and_then(|s| parse_allow(s).map_err(|e| e.to_string()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let grants = Approval::new(grants, None);
    let items = contacted["destinations"]
        .as_array()
        .ok_or_else(|| invalid("contacted has no destinations array".into()))?;
    let mut rules = BTreeSet::new();
    let mut unanswered = Vec::new();
    for (n, item) in (1..).zip(items) {
        let (address, proto, port, answer) = destination(item).ok_or_else(|| {
            invalid(format!(
                "contacted destination {n} is not an address, tcp or udp, a port, a packet count and answered and reset flags"
            ))
        })?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let rule = Net::new(address, width)
            .and_then(|net| Ports::new(port, port).map(|ports| AllowRule { net, ports, proto }))
            .map_err(|e| invalid(format!("contacted destination {n}: {e}")))?;
        // Never wider than the run's own grants: each destination must be
        // one they admitted.
        if !grants.permits_packet(address, proto, port) {
            return Err(invalid(format!(
                "contacted destination {rule} is not admitted by the run's grants (allowed); nothing is suggested from a report that does not add up"
            )));
        }
        if !rules.insert(rule) {
            return Err(invalid(format!("contacted lists {rule} twice")));
        }
        if let Answer::No(why) = answer {
            unanswered.push((rule, why));
        }
    }
    unanswered.sort();
    let addresses: BTreeSet<IpAddr> = rules.iter().map(|r| r.net.addr()).collect();
    let mut hosts = Vec::new();
    for raw in v["hosts"]
        .as_array()
        .ok_or_else(|| invalid("invalid policy field hosts".into()))?
    {
        let entry = crate::compare::host_entry(raw).map_err(invalid)?;
        let text = format!("{}={}", entry.name, entry.addr);
        if addresses.contains(&entry.addr) && !hosts.contains(&text) {
            hosts.push(text);
        }
    }
    Ok(Suggestion {
        pass: v["pass"].is_object(),
        rules,
        hosts,
        unanswered,
        hostile: false,
        kept_for_edges: Vec::new(),
    })
}

/// From a hostile-preview report, as [`crate::hostile_record::check`]
/// passed it: the run's grants that accepted a packet from the guest, by
/// the forward gate's counters (`hostile.grant_packets`, in the order of
/// `allowed`). The gate records no destinations, so a grant is kept whole
/// or left out; nothing the guest claimed is read.
fn suggest_hostile(h: &crate::hostile_record::Hostile) -> Result<Suggestion, Refusal> {
    let mut rules = BTreeSet::new();
    for (n, (rule, count)) in (1..).zip(h.grants.iter().zip(&h.grant_packets)) {
        // An IPv6 grant is withheld from the gate (always null, as the
        // check holds), and the guest could not use it.
        let used = match count {
            None if rule.net.addr().is_ipv6() => false,
            None => {
                return Err((
                    "incomplete-record",
                    format!(
                        "grant {n}'s packet count could not be read, so a list made from the counters could leave it out"
                    ),
                ));
            }
            Some(c) => *c > 0,
        };
        if used {
            rules.insert(*rule);
        }
    }
    if h.pass {
        // The run's exclusions came from every destination of the pass,
        // and the report lists only those selected: a narrower pass made
        // of these networks could open an address the run refused.
        if let Some(rule) = rules
            .iter()
            .find(|r| r.net.addr().is_ipv4() && !r.net.is_single())
        {
            return Err((
                "edges-not-recorded",
                format!(
                    "the run was held to a pass, and the report does not record the network and broadcast addresses its other destinations excluded from {rule}, so a pass made from this grant could admit addresses the run refused"
                ),
            ));
        }
    }
    let kept_for_edges = keep_edges(&h.grants, &mut rules);
    Ok(Suggestion {
        pass: h.pass,
        rules,
        hosts: Vec::new(),
        unanswered: Vec::new(),
        hostile: true,
        kept_for_edges,
    })
}

/// Adds to `kept`, a subset of the run's grants `all`, each grant of `all`
/// whose network or broadcast address the run excluded from a kept grant,
/// until the kept grants exclude, each, what they excluded in the run.
/// Returns the grants added, in `all`'s order.
///
/// The exclusions are [`Approval`]'s own, as the gate renders them. The
/// kept grants' edge addresses are a subset of the run's, so each kept
/// grant excludes at most what it did; once it excludes as much, every
/// destination a kept grant admits, the run admitted by the same grant.
fn keep_edges(all: &[AllowRule], kept: &mut BTreeSet<AllowRule>) -> Vec<AllowRule> {
    let run = Approval::new(all.to_vec(), None);
    let mut added = Vec::new();
    loop {
        let now = Approval::new(kept.iter().copied().collect(), None);
        let missing: BTreeSet<std::net::Ipv4Addr> = kept
            .iter()
            .flat_map(|r| {
                let has = now.exclusions(r);
                run.exclusions(r)
                    .into_iter()
                    .filter(move |a| !has.contains(a))
            })
            .collect();
        if missing.is_empty() {
            break;
        }
        // Each missing address is an edge of some grant of the run that
        // is not kept, so each round adds one at least.
        for rule in all {
            if !kept.contains(rule)
                && rule
                    .net
                    .edges()
                    .is_some_and(|e| e.iter().any(|a| missing.contains(a)))
            {
                kept.insert(*rule);
                added.push(*rule);
            }
        }
    }
    added.sort_by_key(|r| all.iter().position(|x| x == r));
    added
}

/// `playpen suggest REPORT`. Exit 0 when printed, 2 when refused.
pub fn run_formatted(path: &Path, format: Format) -> i32 {
    let result = crate::compare::read_report(path)
        .map_err(|e| ("invalid-report", e))
        .and_then(|v| suggest(&v));
    let s = match result {
        Ok(s) => s,
        Err((kind, message)) => {
            return discovery::error(
                format,
                kind,
                &format!("cannot suggest from {}: {message}", path.display()),
                EXIT_REFUSED,
            );
        }
    };
    let note = s.note();
    if format == Format::Json {
        let mut advice = vec![json!({"level":"warn","type":"one-run","message":CAUTION})];
        if let Some((kind, message)) = note {
            advice.push(json!({"level":"info","type":kind,"message":message}));
        }
        if let Some(message) = s.unanswered_note() {
            advice.push(json!({"level":"warn","type":"unanswered","message":message}));
        }
        if let Some(message) = s.per_grant_note() {
            advice.push(json!({"level":"info","type":"per-grant","message":message}));
        }
        if let Some(message) = s.kept_for_edges_note() {
            advice.push(json!({"level":"info","type":"kept-for-edges","message":message}));
        }
        outln!(
            "{}",
            json!({
                "source": if s.pass { "pass" } else { "allow" },
                "granularity": if s.hostile { "grant" } else { "destination" },
                "kept_for_edges": s.kept_for_edges.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "allow": s.rules.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "hosts": s.hosts,
                "unanswered": s.unanswered.iter().map(|(rule, why)| json!({"destination": rule.to_string(), "answer": why.kind()})).collect::<Vec<_>>(),
                "no_network": s.no_network(),
                "advice": advice,
            })
        );
    } else {
        // Only the options go to stdout, so it can be given to run as it is.
        out!("{}", s.lines());
        if let Some((_, message)) = note {
            sayln!("playpen: {message}");
        }
        if let Some(message) = s.unanswered_note() {
            sayln!("playpen: {message}");
        }
        if let Some(message) = s.per_grant_note() {
            sayln!("playpen: {message}");
        }
        if let Some(message) = s.kept_for_edges_note() {
            sayln!("playpen: {message}");
        }
        sayln!("playpen: caution: {CAUTION}");
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        json!({
            "playpen_version": "0.1.0",
            "outcome": "ran",
            "allowed": ["198.51.100.0/24:9550-9560/tcp", "[2001:db8::/64]:53/udp"],
            "hosts": [
                "App.Example.Test=198.51.100.7",
                "idle.example.test=198.51.100.20",
                "v6.example.test=[2001:db8::5]",
                "pass.example.test=198.51.100.9 (pass: web)",
                "app.example.test=198.51.100.7"
            ],
            "pass": null,
            "contacted": {"destinations": [
                {"address": "198.51.100.9", "protocol": "tcp", "port": 9557, "packets": 1},
                {"address": "198.51.100.7", "protocol": "tcp", "port": 9558, "packets": 2},
                {"address": "2001:db8::5", "protocol": "udp", "port": 53, "packets": 4},
                {"address": "198.51.100.7", "protocol": "tcp", "port": 9557, "packets": 1}
            ], "truncated": false},
            "contacted_error": null
        })
    }

    fn refusal(v: &Value) -> Refusal {
        match suggest(v) {
            Ok(s) => panic!("suggested {s:?}"),
            Err(r) => r,
        }
    }

    #[test]
    fn one_exact_option_per_destination_and_the_hosts_that_point_at_them() {
        let s = suggest(&report()).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            s.lines(),
            "--allow 198.51.100.7:9557/tcp\n--allow 198.51.100.7:9558/tcp\n--allow 198.51.100.9:9557/tcp\n--allow [2001:db8::5]:53/udp\n--host app.example.test=198.51.100.7\n--host v6.example.test=2001:db8::5\n--host pass.example.test=198.51.100.9\n"
        );
        assert_eq!(s.note(), None);
        // Every suggested rule parses back to itself and is one address.
        for rule in &s.rules {
            assert_eq!(parse_allow(&rule.to_string()).ok(), Some(*rule));
            assert!(rule.net.is_single() && rule.ports.first() == rule.ports.last());
        }
    }

    #[test]
    fn nothing_wider_than_the_grants() {
        // Outside every grant: another network, port, protocol.
        for (address, protocol, port) in [
            ("198.51.101.7", "tcp", 9557),
            ("198.51.100.7", "tcp", 9561),
            ("198.51.100.7", "udp", 9557),
            ("2001:db8:1::5", "udp", 53),
        ] {
            let mut v = report();
            v["contacted"]["destinations"][0] =
                json!({"address": address, "protocol": protocol, "port": port, "packets": 1});
            let (kind, message) = refusal(&v);
            assert_eq!(kind, "invalid-report");
            assert!(
                message.contains("not admitted by the run's grants"),
                "{message}"
            );
        }
        // The broadcast address of the /24 is not a host the grant admits.
        let mut v = report();
        v["contacted"]["destinations"][0]["address"] = "198.51.100.255".into();
        assert!(refusal(&v).1.contains("not admitted"));
        // Nor an address that can never be approved.
        v["contacted"]["destinations"][0]["address"] = "127.0.0.1".into();
        assert!(refusal(&v).1.contains("loopback"));
    }

    #[test]
    fn destinations_that_did_not_answer_are_marked_and_still_listed() {
        let plain = suggest(&report()).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(plain.unanswered.is_empty() && plain.unanswered_note().is_none());
        let mut v = report();
        let entries = v["contacted"]["destinations"]
            .as_array_mut()
            .unwrap_or_else(|| panic!("destinations"));
        for (entry, (answered, reset)) in
            entries
                .iter_mut()
                .zip([(true, false), (false, false), (false, true), (true, true)])
        {
            entry["answered"] = answered.into();
            entry["reset"] = reset.into();
        }
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        // The options are the same with and without the marks.
        assert_eq!(s.lines(), plain.lines());
        let note = s.unanswered_note().unwrap_or_default();
        assert_eq!(
            note,
            "2 of the destinations above got no usable answer, so the command may not have used them; they are still listed:\nplaypen:   198.51.100.7:9558/tcp: no reply\nplaypen:   [2001:db8::5]:53/udp: refused with a TCP reset"
        );
        // Only an `answered` that is not a boolean, or a `reset` alone, is wrong.
        for bad in [
            json!({"answered": 1}),
            json!({"reset": true}),
            json!({"answered": true, "reset": "no"}),
        ] {
            let mut v = report();
            for (k, x) in bad.as_object().into_iter().flatten() {
                v["contacted"]["destinations"][0][k] = x.clone();
            }
            assert_eq!(refusal(&v).0, "invalid-report", "{bad}");
        }
    }

    #[test]
    fn refuses_an_incomplete_or_missing_record() {
        let mut v = report();
        v["outcome"] = "not_started".into();
        assert_eq!(refusal(&v).0, "incomplete-record");
        let mut v = report();
        v["contacted"]["truncated"] = true.into();
        assert!(refusal(&v).1.contains("truncated"));
        v["contacted"]["truncated"] = Value::Null;
        assert!(refusal(&v).1.contains("truncated"));
        let mut v = report();
        v["contacted"] = Value::Null;
        v["contacted_error"] = "nft could not list the table\u{1b}[2J\u{9b}2J\u{202e}".into();
        let (kind, message) = refusal(&v);
        assert_eq!(kind, "incomplete-record");
        assert!(message.contains("unavailable"), "{message}");
        assert!(
            message.contains(r#""nft could not list the table\u{1b}[2J\u{9b}2J\u{202e}""#),
            "{message}"
        );
        assert!(
            !message.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{message}"
        );
        let mut v = report();
        v["outcome"] = "x\u{1b}]0;title\u{7}".into();
        let message = refusal(&v).1;
        assert!(!message.chars().any(char::is_control), "{message}");
        let mut v = report();
        v.as_object_mut().map(|o| o.remove("contacted"));
        assert!(refusal(&v).1.contains("--report-contacts"));
    }

    #[test]
    fn refuses_malformed_entries() {
        for entry in [
            json!({"address": "198.51.100.7\u{1b}[2J", "protocol": "tcp", "port": 1, "packets": 1}),
            json!({"address": "198.51.100.7", "protocol": "icmp", "port": 0, "packets": 1}),
            json!({"address": "198.51.100.7", "protocol": "tcp", "port": 70000, "packets": 1}),
            json!({"address": "198.51.100.7", "protocol": "tcp", "port": 9557}),
            json!({"address": "198.51.100.07", "protocol": "tcp", "port": 9557, "packets": 1}),
            json!({"address": "198.51.100.7", "protocol": "tcp", "port": 9558, "packets": 1}),
        ] {
            let mut v = report();
            v["contacted"]["destinations"][0] = entry.clone();
            let (kind, message) = refusal(&v);
            assert_eq!(kind, "invalid-report", "{entry}");
            assert!(!message.chars().any(char::is_control), "{message}");
        }
        let mut v = report();
        v["hosts"][0] = "evil\u{1b}]0;x=198.51.100.7".into();
        let (kind, message) = refusal(&v);
        assert_eq!(kind, "invalid-report");
        assert!(!message.chars().any(char::is_control), "{message}");
        let mut v = report();
        v["allowed"][0] = "198.51.100.0/24".into();
        assert_eq!(refusal(&v).0, "invalid-report");
    }

    #[test]
    fn a_pass_run_gets_destinations_and_nothing_contacted_gets_no_network() {
        let mut v = report();
        v["pass"] = json!({"file": "p.toml", "id": "\u{1b}[2J"});
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(
            s.lines().starts_with("198.51.100.7:9557/tcp\n"),
            "{}",
            s.lines()
        );
        assert!(!s.lines().contains("--allow"));
        assert!(s.lines().contains("--host app.example.test=198.51.100.7\n"));
        assert_eq!(s.note().map(|n| n.0), Some("pass"));
        v["contacted"]["destinations"] = json!([]);
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(s.lines(), "");
        assert_eq!(s.note().map(|n| n.0), Some("nothing-contacted"));

        let mut v = report();
        v["contacted"]["destinations"] = json!([]);
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(s.no_network());
        assert_eq!(s.lines(), "--no-network\n");
    }

    /// The real-shaped hostile-preview report of `tests/fixtures`, with
    /// three grants and an IPv6 one: the second unused, the IPv6 one
    /// withheld.
    fn hostile_report() -> Value {
        let mut v: Value =
            serde_json::from_str(include_str!("../tests/fixtures/hostile-report.json"))
                .unwrap_or_else(|e| panic!("{e}"));
        v["allowed"] = json!([
            "198.51.100.0/24:443/tcp",
            "203.0.113.5:53/udp",
            "[2001:db8::1]:443/tcp",
            "192.0.2.9:80/tcp"
        ]);
        v["hostile"]["grant_packets"] = json!([7, 0, null, 1]);
        v
    }

    #[test]
    fn a_hostile_run_gets_the_grants_its_guest_used_whole() {
        let s = suggest(&hostile_report()).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(
            s.lines(),
            "--allow 192.0.2.9:80/tcp\n--allow 198.51.100.0/24:443/tcp\n"
        );
        assert_eq!(s.per_grant_note(), Some(HOSTILE_PER_GRANT));
        assert_eq!(s.note(), None);
        // No grant used: no --no-network, which the preview does not take.
        let mut v = hostile_report();
        v["hostile"]["grant_packets"] = json!([0, 0, null, 0]);
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(s.lines(), "");
        assert!(!s.no_network());
        assert_eq!(s.note(), Some(("nothing-contacted", HOSTILE_NOTHING)));
        assert_eq!(s.per_grant_note(), None);
        // The guest's claims change nothing.
        let mut v = hostile_report();
        v["hostile"]["channel"]["guest"] = json!({"ready": "x", "exit": "exit 9"});
        v["hostile"]["exports"][0]["claimed"]["sha256"] = "00".into();
        assert_eq!(
            suggest(&v).map(|s| s.lines()).ok(),
            suggest(&hostile_report()).map(|s| s.lines()).ok()
        );
    }

    #[test]
    fn a_hostile_report_whose_counters_do_not_add_up_is_refused() {
        for (counts, kind) in [
            (json!([7, 0, null]), "invalid-report"),
            (Value::Null, "invalid-report"),
            (json!([7, "0", null, 1]), "invalid-report"),
            (json!([7, null, null, 1]), "incomplete-record"),
            (json!([7, -1, null, 1]), "invalid-report"),
        ] {
            let mut v = hostile_report();
            v["hostile"]["grant_packets"] = counts.clone();
            assert_eq!(refusal(&v).0, kind, "{counts}");
        }
        let mut v = hostile_report();
        v["hostile"]["profile"] = "native\u{1b}[2J".into();
        let (kind, message) = refusal(&v);
        assert_eq!(kind, "invalid-report");
        assert!(!message.chars().any(char::is_control), "{message}");
        let mut v = hostile_report();
        v["outcome"] = "error".into();
        assert_eq!(refusal(&v).0, "incomplete-record");
    }

    /// The run's approval and the suggestion's, rebuilt from the lines
    /// through the real parse and approval path.
    fn approvals(allowed: &[&str], s: &Suggestion) -> (Approval, Approval) {
        let parse = |spec: &str| parse_allow(spec).unwrap_or_else(|e| panic!("{spec}: {e}"));
        let run = Approval::new(allowed.iter().map(|a| parse(a)).collect(), None);
        let lines = s.lines();
        let again = Approval::new(
            lines
                .lines()
                .map(|l| parse(l.strip_prefix("--allow ").unwrap_or(l)))
                .collect(),
            None,
        );
        (run, again)
    }

    /// Every address of 198.51.100.0/23 and 203.0.113.0/24, on each port
    /// the grants name: what the suggestion admits, the run admitted.
    fn assert_never_wider(run: &Approval, again: &Approval) {
        for net in [[198, 51, 100], [198, 51, 101], [203, 0, 113]] {
            for last in 0..=255u8 {
                let ip = IpAddr::from([net[0], net[1], net[2], last]);
                for port in [22, 53, 80, 443] {
                    for proto in [Proto::Tcp, Proto::Udp] {
                        assert!(
                            !again.permits_packet(ip, proto, port)
                                || run.permits_packet(ip, proto, port),
                            "the suggestion admits {ip}:{port}/{proto:?}, which the run refused"
                        );
                    }
                }
            }
        }
    }

    fn hostile_with(allowed: &[&str], counts: Value) -> Value {
        let mut v = hostile_report();
        v["allowed"] = json!(allowed);
        v["hostile"]["grant_packets"] = counts;
        v
    }

    #[test]
    fn an_unused_grant_whose_edges_a_used_grant_excludes_is_kept() {
        // The review's case: the /25's broadcast, 198.51.100.127, is
        // excluded from the /24 in the run.
        let allowed = ["198.51.100.0/24:443/tcp", "198.51.100.0/25:80/tcp"];
        let s = suggest(&hostile_with(&allowed, json!([5, 0]))).unwrap_or_else(|e| panic!("{e:?}"));
        let (run, again) = approvals(&allowed, &s);
        let edge = IpAddr::from([198, 51, 100, 127]);
        assert!(!run.permits_packet(edge, Proto::Tcp, 443));
        assert!(
            !again.permits_packet(edge, Proto::Tcp, 443),
            "{}",
            s.lines()
        );
        assert!(again.permits_packet(IpAddr::from([198, 51, 100, 7]), Proto::Tcp, 443));
        assert_never_wider(&run, &again);
        assert_eq!(
            s.kept_for_edges
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["198.51.100.0/25:80/tcp"]
        );
        let note = s.kept_for_edges_note().unwrap_or_default();
        assert!(
            note.ends_with("\nplaypen:   198.51.100.0/25:80/tcp"),
            "{note}"
        );

        // Two unused networks inside the used one: both kept.
        let allowed = [
            "198.51.100.0/24:443/tcp",
            "198.51.100.0/25:80/tcp",
            "198.51.100.0/26:22/tcp",
            "203.0.113.0/24:53/udp",
        ];
        let s = suggest(&hostile_with(&allowed, json!([5, 0, 0, 0])))
            .unwrap_or_else(|e| panic!("{e:?}"));
        let (run, again) = approvals(&allowed, &s);
        assert_never_wider(&run, &again);
        assert_eq!(s.kept_for_edges.len(), 2, "{:?}", s.kept_for_edges);
    }

    #[test]
    fn an_unused_grant_no_used_grant_depends_on_is_still_left_out() {
        for allowed in [
            ["198.51.100.0/24:443/tcp", "203.0.113.0/24:80/tcp"],
            ["198.51.100.0/24:443/tcp", "198.51.100.9:80/tcp"],
            // An unused network outside the used one.
            ["198.51.100.0/25:443/tcp", "198.51.100.128/30:80/tcp"],
        ] {
            let s =
                suggest(&hostile_with(&allowed, json!([5, 0]))).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(s.lines(), format!("--allow {}\n", allowed[0]));
            assert!(s.kept_for_edges.is_empty() && s.kept_for_edges_note().is_none());
            let (run, again) = approvals(&allowed, &s);
            assert_never_wider(&run, &again);
        }
    }

    #[test]
    fn under_a_pass_a_used_network_is_refused_for_its_unrecorded_edges() {
        let mut v = hostile_with(&["198.51.100.0/24:443/tcp"], json!([5]));
        v["pass"] = json!({"file": "p.toml"});
        let (kind, message) = refusal(&v);
        assert_eq!(kind, "edges-not-recorded");
        assert!(message.contains("198.51.100.0/24:443/tcp"), "{message}");
        // A single address excludes nothing, wherever the pass's other
        // networks are.
        let mut v = hostile_with(
            &["198.51.100.7:443/tcp", "198.51.100.0/24:80/tcp"],
            json!([5, 0]),
        );
        v["pass"] = json!({"file": "p.toml"});
        let s = suggest(&v).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(s.lines(), "198.51.100.7:443/tcp\n");
    }
}
