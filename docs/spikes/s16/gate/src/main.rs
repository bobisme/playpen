//! S16 (bn-3ccv): the network gate for forwarded guest traffic, from Playpen's own grant model.
//!
//! Reused from the `playpen` library unchanged: `approval::parse_allow` and `EndsAt::parse` (the grant
//! model and its checks), `approval::excluded_addrs` (network and broadcast exclusions),
//! `ruleset::end_second` (the end-time rounding), the names of the table, sets and counters, and the readback
//! of the drop counters (`ruleset::parse_counters`, `ruleset::parse_refused_after_end`). Not reusable as it
//! stands: the chain compiler (`render_instrumented`) writes the grants on the `output` hook and leaves
//! `forward` empty, and its pieces (`match_expr`, `end_rules`, `record_drops`, `declarations`) are private;
//! `nft_readback::verify_policy` checks that output-hook shape. So the forward topology is written here, in
//! the same order as the output chain: the end rules (time, then cut) ahead of the rule that accepts
//! established traffic, then the grants, then the refusal path that records and counts.
//!
//! `gate render IFACE UPLINK [--until RFC3339] SPEC...` prints the ruleset.
//! `gate readback FILE IFACE [--until RFC3339] SPEC...` reads `nft -j list table inet playpen` from FILE and
//! prints the counters, then checks the loaded forward chain independently of the text that was loaded: the
//! policy is drop, in each direction the end rules come before the established accept, and the grants are
//! exactly the approval's. Exits 1 when a check fails.
//! `--plant-established-first` renders the established accept ahead of the end rules (plants.sh).
//! Throwaway spike code.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::process::ExitCode;

use playpen::approval::{AllowRule, Approval, EndsAt, Proto, excluded_addrs, parse_allow};
use playpen::ruleset::{
    ADDRESS_SET_SIZE, CUT_COUNTER, CUT_SET, DROP_SET_SIZE, LATE_COUNTER, TABLE, end_second, parse_counters,
    parse_refused_after_end,
};
use serde_json::Value;

struct Args {
    approval: Approval,
    plant_established_first: bool,
}

fn parse_args(rest: &[String]) -> Result<Args, String> {
    let mut rules = Vec::new();
    let mut until = None;
    let mut plant = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--until" => {
                let v = it.next().ok_or("--until needs a value")?;
                until = Some(EndsAt::parse(v).map_err(|e| e.to_string())?);
            }
            "--plant-established-first" => plant = true,
            spec => rules.push(parse_allow(spec).map_err(|e| e.to_string())?),
        }
    }
    Ok(Args {
        approval: Approval::new(rules, until),
        plant_established_first: plant,
    })
}

fn match_expr(rule: &AllowRule, rules: &[AllowRule]) -> String {
    let family = match rule.net.addr() {
        IpAddr::V4(_) => "ip",
        IpAddr::V6(_) => "ip6",
    };
    let proto = match rule.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    };
    let excluded = excluded_addrs(rules, rule);
    let except = if excluded.is_empty() {
        String::new()
    } else {
        let list: Vec<String> = excluded.iter().map(ToString::to_string).collect();
        format!(" {family} daddr != {{ {} }}", list.join(", "))
    };
    format!("{family} daddr {}{except} {proto} dport {}", rule.net, rule.ports)
}

fn render(iface: &str, uplink: &str, args: &Args) -> String {
    let approval = &args.approval;
    let end = end_second(approval);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "table inet {TABLE} {{}}\ndelete table inet {TABLE}\ntable inet {TABLE} {{"
    );
    let _ = writeln!(o, "\tcounter dropped {{}}");
    if end.is_some() {
        let _ = writeln!(o, "\tcounter {LATE_COUNTER} {{}}");
    }
    let _ = writeln!(o, "\tcounter {CUT_COUNTER} {{}}");
    for i in 0..approval.rules().len() {
        let _ = writeln!(o, "\tcounter grant{i} {{}}");
    }
    for (name, ty) in [("drop4", "ipv4_addr"), ("drop6", "ipv6_addr")] {
        let _ = writeln!(
            o,
            "\tset {name} {{\n\t\ttype {ty} . inet_proto . inet_service\n\t\tsize {DROP_SET_SIZE}\n\t\tflags dynamic\n\t\tcounter\n\t}}"
        );
    }
    for (name, ty) in [("dropaddr4", "ipv4_addr"), ("dropaddr6", "ipv6_addr")] {
        let _ = writeln!(
            o,
            "\tset {name} {{\n\t\ttype {ty} . inet_proto\n\t\tsize {ADDRESS_SET_SIZE}\n\t\tflags dynamic\n\t\tcounter\n\t}}"
        );
    }
    let _ = writeln!(o, "\tset {CUT_SET} {{\n\t\ttype mark\n\t\tflags dynamic\n\t}}");
    let _ = writeln!(
        o,
        "\tchain forward {{\n\t\ttype filter hook forward priority filter; policy drop;"
    );
    let established = format!(
        "\t\tiifname \"{iface}\" ct state established,related accept\n\t\toifname \"{iface}\" ct state established,related accept\n"
    );
    if args.plant_established_first {
        o.push_str(&established);
    }
    // The end rules, guest egress counted, replies to the guest dropped uncounted (as Playpen's input chain).
    if let Some(second) = end {
        let _ = writeln!(
            o,
            "\t\tiifname \"{iface}\" meta time >= {second} counter name \"{LATE_COUNTER}\" drop"
        );
        let _ = writeln!(o, "\t\toifname \"{iface}\" meta time >= {second} drop");
    }
    let _ = writeln!(
        o,
        "\t\tiifname \"{iface}\" meta mark @{CUT_SET} counter name \"{CUT_COUNTER}\" drop"
    );
    let _ = writeln!(o, "\t\toifname \"{iface}\" meta mark @{CUT_SET} drop");
    if !args.plant_established_first {
        o.push_str(&established);
    }
    for (i, rule) in approval.rules().iter().enumerate() {
        let _ = writeln!(
            o,
            "\t\tiifname \"{iface}\" oifname \"{uplink}\" {} counter name grant{i} accept",
            match_expr(rule, approval.rules())
        );
    }
    // The refusal path of the output chain, on guest egress.
    for line in [
        "meta nfproto ipv4 meta l4proto { tcp, udp } add @drop4 { ip daddr . meta l4proto . th dport }",
        "meta nfproto ipv4 meta l4proto != { tcp, udp } add @drop4 { ip daddr . meta l4proto . 0 }",
        "meta nfproto ipv6 meta l4proto { tcp, udp } add @drop6 { ip6 daddr . meta l4proto . th dport }",
        "meta nfproto ipv6 meta l4proto != { tcp, udp } add @drop6 { ip6 daddr . meta l4proto . 0 }",
        "meta nfproto ipv4 add @dropaddr4 { ip daddr . meta l4proto }",
        "meta nfproto ipv6 add @dropaddr6 { ip6 daddr . meta l4proto }",
    ] {
        let _ = writeln!(o, "\t\tiifname \"{iface}\" {line}");
    }
    let _ = writeln!(
        o,
        "\t\tiifname \"{iface}\" counter name \"dropped\" reject with icmpx admin-prohibited\n\t}}"
    );
    // Guest traffic to the gateway address itself is refused and counted the same way; nothing else enters.
    let _ = writeln!(
        o,
        "\tchain input {{\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiif \"lo\" accept"
    );
    for line in [
        "meta nfproto ipv4 meta l4proto { tcp, udp } add @drop4 { ip daddr . meta l4proto . th dport }",
        "meta nfproto ipv4 add @dropaddr4 { ip daddr . meta l4proto }",
    ] {
        let _ = writeln!(o, "\t\tiifname \"{iface}\" {line}");
    }
    let _ = writeln!(o, "\t\tiifname \"{iface}\" counter name \"dropped\" drop\n\t}}");
    // The supervisor stage sends nothing but the refusals' ICMP errors to the guest.
    let _ = writeln!(
        o,
        "\tchain output {{\n\t\ttype filter hook output priority filter; policy drop;\n\t\toif \"lo\" accept\n\t\toifname \"{iface}\" icmp type destination-unreachable accept\n\t}}"
    );
    let _ = writeln!(
        o,
        "\tchain postrouting {{\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\toifname \"{uplink}\" masquerade\n\t}}\n}}"
    );
    o
}

/// One rule of the loaded forward chain, as the readback sees it.
#[derive(Debug)]
struct Seen {
    dir: Option<String>,
    verdict: &'static str,
    established: bool,
    cut: bool,
    late: bool,
    grant: Option<(String, String, String)>,
}

fn classify(expr: &[Value], iface: &str) -> Seen {
    let mut s = Seen {
        dir: None,
        verdict: "none",
        established: false,
        cut: false,
        late: false,
        grant: None,
    };
    let (mut daddr, mut proto, mut dport) = (None, None, None);
    for e in expr {
        for v in ["accept", "drop", "reject"] {
            if e.get(v).is_some() {
                s.verdict = v;
            }
        }
        let Some(m) = e.get("match") else { continue };
        let left = &m["left"];
        let right = &m["right"];
        if let Some(key) = left.pointer("/meta/key").and_then(Value::as_str) {
            if (key == "iifname" || key == "oifname") && right.as_str() == Some(iface) && m["op"] == "==" {
                s.dir = Some(key.to_owned());
            }
            if key == "time" {
                s.late = true;
            }
            if key == "mark" && right.as_str() == Some(&format!("@{CUT_SET}")) {
                s.cut = true;
            }
        }
        if left.pointer("/ct/key").and_then(Value::as_str) == Some("state") {
            s.established = true;
        }
        if let Some(p) = left.get("payload") {
            let field = p["field"].as_str().unwrap_or("");
            let text = match right {
                Value::String(t) => t.clone(),
                Value::Number(n) => n.to_string(),
                Value::Object(_) if right.get("prefix").is_some() => {
                    format!(
                        "{}/{}",
                        right["prefix"]["addr"].as_str().unwrap_or("?"),
                        right["prefix"]["len"]
                    )
                }
                Value::Object(_) if right.get("range").is_some() => {
                    format!("{}-{}", right["range"][0], right["range"][1])
                }
                other => other.to_string(),
            };
            if field == "daddr" && m["op"] == "==" {
                daddr = Some(text);
            } else if field == "dport" {
                proto = p["protocol"].as_str().map(str::to_owned);
                dport = Some(text);
            }
        }
    }
    if let (Some(a), Some(p), Some(d)) = (daddr, proto, dport) {
        s.grant = Some((a, p, d));
    }
    s
}

fn readback(json: &str, iface: &str, args: &Args) -> Result<Vec<String>, Vec<String>> {
    let mut out = Vec::new();
    let mut bad = Vec::new();
    match parse_counters(json) {
        Ok(d) => out.push(format!(
            "READBACK dropped={} destinations={}",
            d.packets,
            serde_json::to_string(&d.destinations).unwrap_or_default()
        )),
        Err(e) => bad.push(format!("READBACK counters: {e}")),
    }
    let timed = args.approval.ends_at.is_some();
    match parse_refused_after_end(json, timed) {
        Ok(n) => out.push(format!("READBACK refused_after_end={n}")),
        Err(e) => bad.push(format!("READBACK refused_after_end: {e}")),
    }
    let v: Value = serde_json::from_str(json).map_err(|e| vec![e.to_string()])?;
    let items = v["nftables"].as_array().cloned().unwrap_or_default();
    for c in items.iter().filter_map(|i| i.get("counter")) {
        let name = c["name"].as_str().unwrap_or("");
        out.push(format!("READBACK counter {name} packets={}", c["packets"]));
    }
    let policy = items
        .iter()
        .filter_map(|i| i.get("chain"))
        .find(|c| c["name"] == "forward" && c["hook"] == "forward");
    match policy {
        Some(c) if c["policy"] == "drop" => out.push("ORDER forward policy drop".into()),
        _ => bad.push("ORDER the forward chain is missing or its policy is not drop".into()),
    }
    let rules: Vec<Seen> = items
        .iter()
        .filter_map(|i| i.get("rule"))
        .filter(|r| r["chain"] == "forward")
        .map(|r| classify(r["expr"].as_array().map_or(&[][..], Vec::as_slice), iface))
        .collect();
    for dir in ["iifname", "oifname"] {
        let first = |pred: &dyn Fn(&Seen) -> bool| rules.iter().position(|r| r.dir.as_deref() == Some(dir) && pred(r));
        let est = first(&|r| r.established && r.verdict == "accept");
        let cut = first(&|r| r.cut && r.verdict == "drop");
        let late = first(&|r| r.late && r.verdict == "drop");
        let accept = first(&|r| r.verdict == "accept");
        match (est, cut) {
            (Some(e), Some(c)) if c < e && accept == Some(e) => {}
            _ => bad.push(format!(
                "ORDER {dir}: the cut rule (at {cut:?}) does not precede the established accept (at {est:?}) and every other accept (first at {accept:?})"
            )),
        }
        if timed {
            match (est, late) {
                (Some(e), Some(l)) if l < e => {}
                _ => bad.push(format!(
                    "ORDER {dir}: the time rule (at {late:?}) does not precede the established accept (at {est:?})"
                )),
            }
        }
    }
    let mut seen: Vec<(String, String, String)> = rules
        .iter()
        .filter(|r| r.verdict == "accept" && !r.established)
        .map(|r| r.grant.clone().unwrap_or_else(|| ("?".into(), "?".into(), "?".into())))
        .collect();
    let mut want: Vec<(String, String, String)> = args
        .approval
        .rules()
        .iter()
        .map(|r| {
            let net = if r.net.is_single() {
                r.net.addr().to_string()
            } else {
                r.net.to_string()
            };
            let proto = match r.proto {
                Proto::Tcp => "tcp",
                Proto::Udp => "udp",
            };
            (net, proto.to_owned(), r.ports.to_string())
        })
        .collect();
    seen.sort();
    want.sort();
    if seen == want {
        out.push(format!("GRANTS {} as approved: {want:?}", want.len()));
    } else {
        bad.push(format!("GRANTS loaded {seen:?}, approved {want:?}"));
    }
    if bad.is_empty() {
        out.push("ORDER ok: end rules precede the established accept in both directions".into());
        Ok(out)
    } else {
        out.extend(bad);
        Err(out)
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    let usage = "usage: gate render IFACE UPLINK [--until T] SPEC... | gate readback FILE IFACE [--until T] SPEC...";
    let result = match argv.get(1).map(String::as_str) {
        Some("render") if argv.len() >= 4 => parse_args(&argv[4..]).map(|a| {
            print!("{}", render(&argv[2], &argv[3], &a));
            true
        }),
        Some("readback") if argv.len() >= 4 => parse_args(&argv[4..]).and_then(|a| {
            let json = std::fs::read_to_string(&argv[2]).map_err(|e| e.to_string())?;
            let (ok, lines) = match readback(&json, &argv[3], &a) {
                Ok(l) => (true, l),
                Err(l) => (false, l),
            };
            for l in lines {
                println!("{l}");
            }
            Ok(ok)
        }),
        _ => Err(usage.to_owned()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("gate: {e}");
            ExitCode::from(2)
        }
    }
}
