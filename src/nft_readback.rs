//! Semantic verification for the nftables JSON emitted by Playpen.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde_json::{Value, json};

use crate::approval::{AllowRule, Approval, Proto};
use crate::contacts;
use crate::ruleset::{
    ADDRESS_SET_SIZE, ADDRESS_SETS, CUT_COUNTER, CUT_MARK, CUT_SET, CUT_SET_SIZE, DROP_SET_SIZE,
    ForwardLinks, Instrumentation, LAPSED_COUNTER, LATE_COUNTER, LEASE_SET, TABLE, end_second,
    forward_grants,
};

/// The time zone `nft` is run in when it lists the table. `nft --json`
/// prints `meta time` as a wall-clock date without an offset, in the local
/// time zone of the `nft` process, with or without `--numeric`. In UTC that
/// date names one moment; `UTC0` is a POSIX zone that needs no zone files.
pub const LISTING_TZ: &str = "UTC0";

/// The sets of replies that must start empty, like the contacted sets.
const REPLY_SETS: [&str; 4] = [
    contacts::ANSWERED4,
    contacts::ANSWERED6,
    contacts::RESET4,
    contacts::RESET6,
];

#[derive(Default, Debug, PartialEq, Eq)]
struct Table {
    // Declaration order is immaterial. Expression order within a rule and
    // rule order within each chain are preserved.
    objects: BTreeMap<(String, String), Value>,
    chains: BTreeMap<String, Vec<Value>>,
}

fn object(kind: &str, name: &str, fields: Value) -> ((String, String), Value) {
    ((kind.to_owned(), name.to_owned()), fields)
}

fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}

fn payload(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}

fn matcher(op: &str, left: Value, right: Value) -> Value {
    let fields = [
        ("op".into(), json!(op)),
        ("left".into(), left),
        ("right".into(), right),
    ];
    json!({"match": fields.into_iter().collect::<serde_json::Map<_, _>>()})
}

fn members(values: impl IntoIterator<Item = Value>) -> Value {
    let mut values: Vec<_> = values.into_iter().collect();
    // Sort the JSON values by a stable spelling. Equality still requires
    // each member to have the exact expected value and type.
    values.sort_by_cached_key(Value::to_string);
    json!({"set":values})
}

fn prefix(addr: IpAddr, len: u8) -> Value {
    let width = if addr.is_ipv4() { 32 } else { 128 };
    if len == width {
        json!(addr.to_string())
    } else {
        json!({"prefix":{"addr":addr.to_string(),"len":len}})
    }
}

/// The time rule, when the approval has an end time, and the cut rule,
/// each starting with the matches in `prefix`. Only what the command or
/// the guest sends is `counted`.
fn end_rules(end: Option<i64>, prefix: &[Value], output: bool) -> Vec<Value> {
    let counted = |name: &str, tail: Vec<Value>| {
        let mut expr = prefix.to_vec();
        expr.extend(tail);
        if output {
            expr.push(json!({"counter":name}));
        }
        expr.push(json!({"drop":null}));
        Value::Array(expr)
    };
    let mut rules = Vec::new();
    if let Some(second) = end {
        rules.push(counted(
            LATE_COUNTER,
            vec![matcher(">=", meta("time"), json!(second))],
        ));
    }
    rules.push(counted(
        CUT_COUNTER,
        vec![matcher("==", meta("mark"), json!(format!("@{CUT_SET}")))],
    ));
    rules
}

/// The table, its chains (without rules), counters and sets: a grant
/// counter for each approval index in `grants`. With `record_contacts`,
/// also the chain, counter and sets of [`crate::contacts`].
fn declarations(timed: bool, grants: &[usize], with: Instrumentation) -> Table {
    let mut table = Table::default();
    let mut counters = vec![String::from("dropped"), CUT_COUNTER.to_owned()];
    if timed {
        counters.push(LATE_COUNTER.to_owned());
    }
    counters.extend(grants.iter().copied().map(crate::grant_use::counter_name));
    if with.record_contacts {
        counters.push(contacts::COUNTER.to_owned());
        table.objects.insert(
            (String::from("chain"), contacts::CHAIN.to_owned()),
            json!({"family":"inet","table":TABLE,"name":contacts::CHAIN}),
        );
        table.chains.insert(contacts::CHAIN.to_owned(), Vec::new());
    }
    table.objects.extend(counters.into_iter().map(|name| {
        let fields = json!({"family":"inet","table":TABLE,"name":name});
        ((String::from("counter"), name), fields)
    }));
    // An empty set: nft prints no `elem` for it (see `parse`). With
    // --on-drop it has a declared size.
    let mut cut =
        json!({"family":"inet","table":TABLE,"name":CUT_SET,"type":"mark","flags":["dynamic"]});
    if with.tripwire {
        cut["size"] = json!(CUT_SET_SIZE);
    }
    table.objects.extend([
        object("table", TABLE, json!({"family":"inet","name":TABLE})),
        object("set", CUT_SET, cut),
    ]);
    for hook in ["output", "input", "forward"] {
        table.objects.insert(
            (String::from("chain"), hook.to_owned()),
            json!({"family":"inet","table":TABLE,"name":hook,"type":"filter","hook":hook,"prio":0,"policy":"drop"}),
        );
        table.chains.insert(hook.to_owned(), Vec::new());
    }
    let mut sets = vec![("drop4", "ipv4_addr"), ("drop6", "ipv6_addr")];
    if with.record_contacts {
        // Empty at start, like the cut set (see `parse`).
        sets.extend([
            (contacts::SEEN4, "ipv4_addr"),
            (contacts::SEEN6, "ipv6_addr"),
            (contacts::ANSWERED4, "ipv4_addr"),
            (contacts::ANSWERED6, "ipv6_addr"),
            (contacts::RESET4, "ipv4_addr"),
            (contacts::RESET6, "ipv6_addr"),
        ]);
    }
    for (name, kind) in sets {
        table.objects.insert(
            (String::from("set"), name.to_owned()),
            json!({"family":"inet","table":TABLE,"name":name,"type":[kind,"inet_proto","inet_service"],
                "size":DROP_SET_SIZE,"flags":["dynamic"],"stmt":[{"counter":null}]}),
        );
    }
    for (name, kind) in ADDRESS_SETS.into_iter().zip(["ipv4_addr", "ipv6_addr"]) {
        table.objects.insert(
            (String::from("set"), name.to_owned()),
            json!({"family":"inet","table":TABLE,"name":name,"type":[kind,"inet_proto"],
                "size":ADDRESS_SET_SIZE,"flags":["dynamic"],"stmt":[{"counter":null}]}),
        );
    }
    table
}

fn expected(approval: &Approval, with: Instrumentation) -> Table {
    let end = end_second(approval);
    let grants: Vec<usize> = (0..with.grant_counters).collect();
    let mut table = declarations(end.is_some(), &grants, with);
    let established = established(&[]);
    let icmp_type = |types: &[u8]| {
        matcher(
            "==",
            payload("icmpv6", "type"),
            members(types.iter().copied().map(Value::from)),
        )
    };
    let neighbour_discovery = json!([
        icmp_type(&[135, 136]),
        matcher("==", payload("ip6", "hoplimit"), json!(255)),
        {"accept":null}
    ]);
    let output = table
        .chains
        .get_mut("output")
        .expect("declared output chain");
    for (family, addr, len) in [("ip", "127.0.0.0", 8), ("ip6", "::1", 128)] {
        output.push(json!([
            matcher("==", meta("oif"), json!("lo")),
            matcher("==", payload(family, "daddr"), prefix(addr.parse().expect("loopback address"), len)),
            {"accept":null}
        ]));
    }
    output.push(json!([
        matcher("==", payload("ip6", "daddr"), prefix("ff02::".parse().expect("multicast address"), 16)),
        icmp_type(&[131, 133, 143]),
        {"drop":null}
    ]));
    output.extend(end_rules(end, &[], true));
    output.push(established.clone());
    output.push(neighbour_discovery.clone());
    output.extend(approval.rules().iter().enumerate().map(|(index, rule)| {
        let counter = (index < with.grant_counters).then(|| crate::grant_use::counter_name(index));
        grant(approval, rule, counter.as_deref(), with.record_contacts)
    }));
    output.extend(drop_records(&[]));
    // With --on-drop: the tripwire, and a drop instead of the reject (see
    // `ruleset::render_instrumented`).
    if with.tripwire {
        output.push(json!([{"set":{"op":"add","elem":CUT_MARK,"set":format!("@{CUT_SET}")}}]));
    }
    output.push(json!([{"counter":"dropped"}]));
    output.push(if with.tripwire {
        json!([{"drop":null}])
    } else {
        json!([{"reject":{"type":"icmpx","expr":3}}])
    });
    let input = table.chains.get_mut("input").expect("declared input chain");
    input.push(json!([matcher("==", meta("iif"), json!("lo")), {"accept":null}]));
    input.extend(end_rules(end, &[], false));
    if with.record_contacts {
        for (family, answered, reset) in [
            ("ip", contacts::ANSWERED4, contacts::RESET4),
            ("ip6", contacts::ANSWERED6, contacts::RESET6),
        ] {
            let key = |protocol: &str| json!({"concat":[payload(family,"saddr"),meta("l4proto"),payload(protocol,"sport")]});
            input.push(json!([
                matcher("in", json!({"ct":{"key":"state"}}), json!(2)),
                matcher("==", meta("l4proto"), members([json!(6), json!(17)])),
                {"set":{"op":"add","elem":key("th"),"set":format!("@{answered}")}}
            ]));
            input.push(json!([
                matcher("in", json!({"ct":{"key":"state"}}), json!(2)),
                matcher("==", json!({"&":[payload("tcp","flags"),4]}), json!(4)),
                {"set":{"op":"add","elem":key("tcp"),"set":format!("@{reset}")}}
            ]));
        }
    }
    input.extend([established, neighbour_discovery]);
    if let Some(chain) = table.chains.get_mut(contacts::CHAIN) {
        chain.push(json!([{"counter":contacts::COUNTER}]));
        for (family, set) in [("ip", contacts::SEEN4), ("ip6", contacts::SEEN6)] {
            chain.push(json!([
                {"set":{"op":"add","elem":{"concat":[payload(family,"daddr"),meta("l4proto"),payload("th","dport")]},"set":format!("@{set}")}}
            ]));
        }
        chain.push(json!([{"accept":null}]));
    }
    table
}

/// The accept of established and related traffic, after the matches in
/// `prefix`.
fn established(prefix: &[Value]) -> Value {
    let mut expr = prefix.to_vec();
    expr.extend([
        matcher(
            "in",
            json!({"ct":{"key":"state"}}),
            [2, 4].map(Value::from).to_vec().into(),
        ),
        json!({"accept":null}),
    ]);
    Value::Array(expr)
}

/// The rules of the refusal path that record a refused packet in the drop
/// sets and the per-address sets, each after the matches in `prefix`.
fn drop_records(prefix: &[Value]) -> Vec<Value> {
    let rule = |tail: Vec<Value>| {
        let mut expr = prefix.to_vec();
        expr.extend(tail);
        Value::Array(expr)
    };
    let mut rules = Vec::new();
    for (family, set) in [("ip", "@drop4"), ("ip6", "@drop6")] {
        for (operation, port) in [("==", payload("th", "dport")), ("!=", json!(0))] {
            rules.push(rule(vec![
                matcher(operation, meta("l4proto"), members([json!(6), json!(17)])),
                json!({"set":{"op":"add","elem":{"concat":[payload(family,"daddr"),meta("l4proto"),port]},"set":set}}),
            ]));
        }
    }
    // nft prints these without their `meta nfproto` matches, as the
    // additions in the contacted chain.
    for (family, set) in [("ip", ADDRESS_SETS[0]), ("ip6", ADDRESS_SETS[1])] {
        rules.push(rule(vec![json!(
            {"set":{"op":"add","elem":{"concat":[payload(family,"daddr"),meta("l4proto")]},"set":format!("@{set}")}}
        )]));
    }
    rules
}

/// A grant rule: its matches, its counter with `--report-grant-use`, and
/// `accept`, or with `record_contacts` `goto contacted`.
fn grant(
    approval: &Approval,
    rule: &AllowRule,
    counter: Option<&str>,
    record_contacts: bool,
) -> Value {
    let family = if rule.net.addr().is_ipv4() {
        "ip"
    } else {
        "ip6"
    };
    let mut expr = destination(approval, rule, &payload(family, "daddr"));
    expr.push(matcher(
        "==",
        payload(protocol_name(rule), "dport"),
        ports(rule),
    ));
    if let Some(name) = counter {
        expr.push(json!({"counter":name}));
    }
    if record_contacts {
        expr.push(json!({"goto":{"target":contacts::CHAIN}}));
    } else {
        expr.push(json!({"accept":null}));
    }
    Value::Array(expr)
}

/// The matches of `rule`'s address on `left`, and of its edge exclusions.
fn destination(approval: &Approval, rule: &AllowRule, left: &Value) -> Vec<Value> {
    let mut expr = vec![matcher(
        "==",
        left.clone(),
        prefix(rule.net.addr(), rule.net.prefix()),
    )];
    let excluded = approval.exclusions(rule);
    if !excluded.is_empty() {
        expr.push(matcher(
            "!=",
            left.clone(),
            match excluded.as_slice() {
                [addr] => json!(addr.to_string()),
                _ => members(excluded.iter().map(|addr| json!(addr.to_string()))),
            },
        ));
    }
    expr
}

const fn protocol_name(rule: &AllowRule) -> &'static str {
    match rule.proto {
        Proto::Tcp => "tcp",
        Proto::Udp => "udp",
    }
}

/// `rule`'s ports: one port, or a range.
fn ports(rule: &AllowRule) -> Value {
    let (first, last) = (rule.ports.first(), rule.ports.last());
    if first == last {
        json!(first)
    } else {
        json!({"range":[first,last]})
    }
}

/// A flow's original destination address in conntrack.
fn ct_original(key: &str) -> Value {
    json!({"ct":{"key":key,"dir":"original"}})
}

fn symbol(value: &mut Value, names: &[(&str, u8)]) {
    if let Some(name) = value.as_str()
        && let Some(&(_, number)) = names.iter().find(|(known, _)| *known == name)
    {
        *value = json!(number);
    }
}

fn numeric_set(right: &mut Value, names: &[(&str, u8)]) {
    if let Some(set) = right.as_object_mut()
        && set.len() == 1
        && let Some(values) = set.get_mut("set").and_then(Value::as_array_mut)
    {
        for member in &mut *values {
            symbol(member, names);
        }
        values.sort_by_cached_key(Value::to_string);
    }
}

fn address(value: &mut Value) {
    if let Some(ip) = value.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
        *value = json!(ip.to_string());
    } else if let Some(obj) = value.as_object()
        && obj.len() == 1
        && let Some(body) = obj.get("prefix").and_then(Value::as_object)
        && body.len() == 2
        && let Some(ip) = body
            .get("addr")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<IpAddr>().ok())
        && let Some(len) = body
            .get("len")
            .and_then(Value::as_u64)
            .and_then(|n| u8::try_from(n).ok())
    {
        *value = prefix(ip, len);
    }
}

/// The second a `meta time` date names. nft prints the date in its own
/// local time zone, which is [`LISTING_TZ`] for the listings playpen reads,
/// so the date is read as UTC. `None` for any other spelling.
fn utc_second(date: &str) -> Option<i64> {
    let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    time::PrimitiveDateTime::parse(date, format)
        .ok()
        .map(|t| t.assume_utc().unix_timestamp())
}

fn normalize_expression(expr: &mut Value) {
    // Normalize only recognized fields, preserving all other data so a
    // material addition or unfamiliar shape fails the comparison.
    if let Some(m) = expr.get_mut("match").and_then(Value::as_object_mut) {
        let left = m.get("left").cloned().unwrap_or(Value::Null);
        let Some(right) = m.get_mut("right") else {
            return;
        };
        if left == meta("time") {
            if let Some(second) = right.as_str().and_then(utc_second) {
                *right = json!(second);
            }
        } else if left == json!({"ct":{"key":"state"}}) {
            // One state is printed as a string, several as a list.
            symbol(right, &[("established", 2), ("related", 4)]);
            if let Some(values) = right.as_array_mut() {
                for member in &mut *values {
                    symbol(member, &[("established", 2), ("related", 4)]);
                }
                values.sort_by_cached_key(Value::to_string);
            }
        } else if left == meta("l4proto") {
            numeric_set(right, &[("tcp", 6), ("udp", 17)]);
        } else if left == payload("icmpv6", "type") {
            numeric_set(
                right,
                &[
                    ("nd-neighbor-solicit", 135),
                    ("nd-neighbor-advert", 136),
                    ("mld-listener-report", 131),
                    ("nd-router-solicit", 133),
                    ("mld2-listener-report", 143),
                ],
            );
        } else if left == meta("nfproto") {
            symbol(right, &[("ipv4", 2), ("ipv6", 10)]);
        } else if left == json!({"ct":{"key":"protocol"}}) {
            symbol(right, &[("tcp", 6), ("udp", 17)]);
        } else if left == payload("icmp", "type") {
            symbol(right, &[("destination-unreachable", 3)]);
        } else if left == payload("icmp", "code") {
            symbol(right, &[("admin-prohibited", 13)]);
        } else if left == payload("ip", "daddr")
            || left == payload("ip6", "daddr")
            || left == ct_original("ip daddr")
        {
            if let Some(values) = right
                .as_object_mut()
                .filter(|o| o.len() == 1)
                .and_then(|o| o.get_mut("set"))
                .and_then(Value::as_array_mut)
            {
                for value in &mut *values {
                    address(value);
                }
                values.sort_by_cached_key(Value::to_string);
                if let [single] = values.as_slice() {
                    *right = single.clone();
                }
            } else {
                address(right);
            }
        }
    }
    // `tcp flags & rst == rst`: nft prints the flag by name, or with
    // --numeric as 4.
    if let Some(m) = expr.get_mut("match").and_then(Value::as_object_mut)
        && let Some(mask) = m
            .get_mut("left")
            .and_then(|left| left.get_mut("&"))
            .and_then(Value::as_array_mut)
        && mask.first() == Some(&payload("tcp", "flags"))
        && let Some(flag) = mask.get_mut(1)
    {
        symbol(flag, &[("rst", 4)]);
        if let Some(right) = m.get_mut("right") {
            symbol(right, &[("rst", 4)]);
        }
    }
    if let Some(reject) = expr.get_mut("reject")
        && reject.get("type").and_then(Value::as_str) == Some("icmpx")
        && let Some(code) = reject.get_mut("expr")
    {
        symbol(code, &[("admin-prohibited", 3)]);
    }
}

/// Whether the set `name` must have no element at the start.
fn starts_empty(name: &str) -> bool {
    [CUT_SET, LEASE_SET, contacts::SEEN4, contacts::SEEN6]
        .into_iter()
        .chain(REPLY_SETS)
        .any(|empty| empty == name)
}

fn parse(mut value: Value) -> Result<Table, String> {
    let mut table = Table::default();
    let items = value
        .as_object_mut()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get_mut("nftables"))
        .and_then(Value::as_array_mut)
        .ok_or("nft JSON has no nftables array")?;
    let mut metainfo = false;
    for item in items {
        let record = item
            .as_object_mut()
            .filter(|o| o.len() == 1)
            .ok_or("expected one object per nft record")?;
        let (kind, data) = record.iter_mut().next().ok_or("empty nft record")?;
        let data = data
            .as_object_mut()
            .ok_or_else(|| format!("invalid {kind} object"))?;
        data.remove("handle");
        match kind.as_str() {
            "metainfo"
                if !metainfo
                    && data.get("json_schema_version").and_then(Value::as_u64) == Some(1) =>
            {
                metainfo = true;
            }
            "rule" => {
                let chain = data
                    .remove("chain")
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .ok_or("nft rule has no chain")?;
                let family = data.remove("family");
                let name = data.remove("table");
                if family.as_ref().and_then(Value::as_str) != Some("inet")
                    || name.as_ref().and_then(Value::as_str) != Some(TABLE)
                {
                    return Err("nft rule belongs to a different table".into());
                }
                let expressions = data
                    .remove("expr")
                    .filter(Value::is_array)
                    .ok_or("nft rule has no expression array")?;
                if !data.is_empty() {
                    return Err(format!("unexpected {chain} rule properties"));
                }
                let mut expressions = expressions;
                for expr in expressions
                    .as_array_mut()
                    .expect("checked expression array")
                {
                    normalize_expression(expr);
                }
                table.chains.entry(chain).or_default().push(expressions);
            }
            "table" | "chain" | "set" | "counter" => {
                let name = data
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("unnamed nft object")?
                    .to_owned();
                if kind == "chain" {
                    table.chains.entry(name.clone()).or_default();
                }
                if kind == "counter" {
                    for field in ["packets", "bytes"] {
                        if let Some(value) = data.remove(field)
                            && !value.is_u64()
                        {
                            return Err(format!("invalid {field} on counter {name}"));
                        }
                    }
                }
                // An element in the cut set would close all egress from the
                // start: the run would start with a firewall that is not
                // the one rendered. One in the lease set would open the gate
                // before the pass was read. One in a set of contacted destinations
                // would report a destination nothing contacted.
                if kind == "set" && starts_empty(&name) && data.contains_key("elem") {
                    return Err(format!("the {name} set is not empty"));
                }
                if kind == "set"
                    && let Some(elements) = data.remove("elem")
                    && !elements.is_array()
                {
                    return Err(format!("invalid elements on set {name}"));
                }
                if table
                    .objects
                    .insert((kind.clone(), name.clone()), json!(data))
                    .is_some()
                {
                    return Err(format!("duplicate {kind} {name}"));
                }
            }
            _ => return Err(format!("unexpected nft object {kind}")),
        }
    }
    if !metainfo {
        return Err("nft JSON has no supported schema version".into());
    }
    Ok(table)
}

/// Verify the installed table against the material policy expected from `approval`.
///
/// # Errors
/// When nft's JSON is invalid, unsupported, or differs from the approval.
pub fn verify_policy(json: &str, approval: &Approval) -> Result<(), String> {
    verify_instrumented(json, approval, Instrumentation::default())
}

/// [`verify_policy`] for the ruleset of
/// [`crate::ruleset::render_instrumented`] with the same instrumentation.
///
/// # Errors
/// As [`verify_policy`].
pub fn verify_instrumented(
    json: &str,
    approval: &Approval,
    with: Instrumentation,
) -> Result<(), String> {
    let value: Value =
        serde_json::from_str(json).map_err(|e| format!("nft printed invalid JSON: {e}"))?;
    let actual = parse(value)?;
    compare(&actual, &expected(approval, with))
}

/// Whether the loaded table is the expected one: the same declarations,
/// the same chains, and in each the same rules in the same order.
fn compare(actual: &Table, expected: &Table) -> Result<(), String> {
    if actual.objects != expected.objects {
        return Err("nft table, chains, or accounting declarations differ".into());
    }
    if actual.chains.keys().ne(expected.chains.keys()) {
        return Err("nft rules refer to unexpected chains".into());
    }
    for (name, want) in &expected.chains {
        let rules = actual
            .chains
            .get(name)
            .ok_or_else(|| format!("missing {name} rules"))?;
        if rules.len() != want.len() {
            return Err(format!(
                "{name} chain has {} rules, expected {}",
                rules.len(),
                want.len()
            ));
        }
        if let Some(index) = rules
            .iter()
            .zip(want)
            .position(|(actual, expected)| actual != expected)
        {
            return Err(format!("{name} rule {} differs", index + 1));
        }
    }
    Ok(())
}

/// Whether a family of forwarded traffic was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// The loaded rules for it were read back and match the approval.
    Assessed,
    /// It is not forwarded in this preview. A rule ahead of every accept
    /// refuses it (from the guest recorded and counted), and the readback
    /// checks that rule; no grant for it is assessed.
    NotAssessed,
}

/// What [`verify_forward`] found in a loaded forward gate.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ForwardReadback {
    /// IPv4: [`Coverage::Assessed`].
    pub ipv4: Coverage,
    /// IPv6: [`Coverage::NotAssessed`].
    pub ipv6: Coverage,
    /// The approval indices of the grants the forward chain accepts, each
    /// by one rule from the TAP to the uplink with its own counter and one
    /// for the replies of the flows to it.
    pub grants: Vec<usize>,
    /// The approval indices of the IPv6 grants, which the gate withholds.
    pub withheld: Vec<usize>,
}

/// The table [`crate::ruleset::render_forward`] loads.
fn expected_forward(approval: &Approval, links: &ForwardLinks, leased: bool) -> Table {
    let end = end_second(approval);
    let grants: Vec<usize> = forward_grants(approval).map(|(index, _)| index).collect();
    let mut table = declarations(end.is_some(), &grants, Instrumentation::default());
    let tap = links.tap().as_str();
    let uplink = links.uplink().as_str();
    let egress = matcher("==", meta("iifname"), json!(tap));
    let ingress = matcher("==", meta("oifname"), json!(tap));
    let to_uplink = matcher("==", meta("oifname"), json!(uplink));
    if leased {
        table.objects.extend([
            object(
                "counter",
                LAPSED_COUNTER,
                json!({"family":"inet","table":TABLE,"name":LAPSED_COUNTER}),
            ),
            object(
                "set",
                LEASE_SET,
                json!({"family":"inet","table":TABLE,"name":LEASE_SET,"type":"mark","flags":["timeout"]}),
            ),
        ]);
    }
    let forward = table
        .chains
        .get_mut("forward")
        .expect("declared forward chain");
    forward.extend(end_rules(end, std::slice::from_ref(&egress), true));
    forward.extend(end_rules(end, std::slice::from_ref(&ingress), false));
    if leased {
        let lapsed = matcher("!=", meta("mark"), json!(format!("@{LEASE_SET}")));
        forward.push(json!([egress, lapsed, {"counter":LAPSED_COUNTER}, {"drop":null}]));
        forward.push(json!([ingress, lapsed, {"drop":null}]));
    }
    forward.extend(
        drop_records(std::slice::from_ref(&egress))
            .into_iter()
            .filter(|rule| {
                let text = rule.to_string();
                text.contains("\"@drop6\"") || text.contains("\"@dropaddr6\"")
            }),
    );
    let ipv6 = matcher("==", meta("nfproto"), json!(10));
    forward.push(json!([egress, ipv6, {"counter":"dropped"}, {"drop":null}]));
    forward.push(json!([ingress, ipv6, {"drop":null}]));
    forward.extend(
        wanted_grants(approval, links)
            .into_iter()
            .map(|(_, _, rule)| rule),
    );
    forward.extend(drop_records(std::slice::from_ref(&egress)));
    forward.push(json!([egress, {"counter":"dropped"}, {"reject":{"type":"icmpx","expr":3}}]));
    let input = table.chains.get_mut("input").expect("declared input chain");
    input.push(json!([matcher("==", meta("iif"), json!("lo")), {"accept":null}]));
    input.extend(drop_records(std::slice::from_ref(&egress)));
    input.push(json!([egress, {"counter":"dropped"}, {"drop":null}]));
    let output = table
        .chains
        .get_mut("output")
        .expect("declared output chain");
    output.push(json!([matcher("==", meta("oif"), json!("lo")), {"accept":null}]));
    output.push(json!([
        ingress,
        matcher("==", payload("icmp", "type"), json!(3)),
        matcher("==", payload("icmp", "code"), json!(13)),
        {"accept":null}
    ]));
    table.objects.insert(
        (String::from("chain"), String::from("postrouting")),
        json!({"family":"inet","table":TABLE,"name":"postrouting","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}),
    );
    table.chains.insert(
        String::from("postrouting"),
        vec![json!([to_uplink, {"masquerade":null}])],
    );
    table
}

/// The forward chain's rule that accepts the replies to the TAP of a flow
/// the guest opened to `rule`, by the flow's original destination.
fn reply_grant(approval: &Approval, rule: &AllowRule, ingress: &Value) -> Value {
    let mut expr = vec![
        ingress.clone(),
        matcher(
            "in",
            json!({"ct":{"key":"state"}}),
            [2, 4].map(Value::from).to_vec().into(),
        ),
    ];
    expr.extend(destination(approval, rule, &ct_original("ip daddr")));
    let protocol = match rule.proto {
        Proto::Tcp => 6,
        Proto::Udp => 17,
    };
    expr.push(matcher(
        "==",
        json!({"ct":{"key":"protocol"}}),
        json!(protocol),
    ));
    expr.push(matcher("==", ct_original("proto-dst"), ports(rule)));
    expr.push(json!({"accept":null}));
    Value::Array(expr)
}

/// The forward chain's rule for the grant at `index` of the approval: from
/// the TAP to the uplink, the grant's matches, its counter, accept.
fn forward_grant(
    approval: &Approval,
    rule: &AllowRule,
    index: usize,
    egress: &Value,
    to_uplink: &Value,
) -> Value {
    let counter = crate::grant_use::counter_name(index);
    let mut expr = vec![egress.clone(), to_uplink.clone()];
    if let Value::Array(tail) = grant(approval, rule, Some(&counter), false) {
        expr.extend(tail);
    }
    Value::Array(expr)
}

/// Which way a forward rule's traffic goes, by its match on the TAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// `iifname TAP`: from the guest.
    FromGuest,
    /// `oifname TAP`: to the guest.
    ToGuest,
}

impl Way {
    const fn name(self) -> &'static str {
        match self {
            Self::FromGuest => "from the TAP",
            Self::ToGuest => "to the TAP",
        }
    }
}

/// One loaded rule, as the order and grant checks see it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of one rule"
)]
struct Seen<'a> {
    way: Option<Way>,
    verdict: Option<&'a str>,
    cut: bool,
    late: bool,
    /// It matches every packet while the lease set is empty.
    lapsed: bool,
    /// It matches on an IPv6 header field.
    ipv6: bool,
    counters: Vec<&'a str>,
}

fn classify<'a>(rule: &'a Value, tap: &str) -> Seen<'a> {
    let mut out = Seen {
        way: None,
        verdict: None,
        cut: false,
        late: false,
        lapsed: false,
        ipv6: false,
        counters: Vec::new(),
    };
    let (mut from, mut to) = (false, false);
    for expr in rule.as_array().map_or(&[][..], Vec::as_slice) {
        let Some(object) = expr.as_object() else {
            continue;
        };
        for (key, body) in object {
            match key.as_str() {
                "match" => {
                    let is = |side: &str, want: &Value| body.get(side) == Some(want);
                    let eq = is("op", &json!("=="));
                    if eq && is("left", &meta("iifname")) && is("right", &json!(tap)) {
                        from = true;
                    }
                    if eq && is("left", &meta("oifname")) && is("right", &json!(tap)) {
                        to = true;
                    }
                    if eq && is("left", &meta("mark")) && is("right", &json!(format!("@{CUT_SET}")))
                    {
                        out.cut = true;
                    }
                    if is("op", &json!("!="))
                        && is("left", &meta("mark"))
                        && is("right", &json!(format!("@{LEASE_SET}")))
                    {
                        out.lapsed = true;
                    }
                    if is("left", &meta("time")) {
                        out.late = true;
                    }
                    if body.pointer("/left/payload/protocol") == Some(&json!("ip6"))
                        || body
                            .pointer("/left/ct/key")
                            .and_then(Value::as_str)
                            .is_some_and(|key| key.starts_with("ip6"))
                        || (eq && is("left", &meta("nfproto")) && is("right", &json!(10)))
                    {
                        out.ipv6 = true;
                    }
                }
                "counter" => {
                    if let Some(name) = body.as_str() {
                        out.counters.push(name);
                    }
                }
                "accept" | "drop" | "reject" | "goto" | "jump" | "queue" | "return"
                | "continue" => out.verdict = Some(key.as_str()),
                _ => {}
            }
        }
    }
    out.way = match (from, to) {
        (true, false) => Some(Way::FromGuest),
        (false, true) => Some(Way::ToGuest),
        _ => None,
    };
    out
}

/// The checks on the loaded forward gate that do not depend on the
/// expected table: the forward policy is drop ([`check_order`],
/// [`map_accepts`], [`check_counters`] for the rest).
fn check_forward(
    actual: &Table,
    approval: &Approval,
    links: &ForwardLinks,
    leased: bool,
) -> Result<ForwardReadback, String> {
    let tap = links.tap().as_str();
    let forward_chain = actual
        .objects
        .get(&(String::from("chain"), String::from("forward")))
        .ok_or("no forward chain")?;
    if forward_chain.get("hook") != Some(&json!("forward"))
        || forward_chain.get("type") != Some(&json!("filter"))
    {
        return Err("the forward chain is not a filter on the forward hook".into());
    }
    if forward_chain.get("policy") != Some(&json!("drop")) {
        return Err("the forward chain's policy is not drop".into());
    }
    let rules = actual.chains.get("forward").map_or(&[][..], Vec::as_slice);
    let seen: Vec<Seen<'_>> = rules.iter().map(|rule| classify(rule, tap)).collect();
    check_order(&seen, approval.ends_at.is_some(), leased)?;
    let wanted = wanted_grants(approval, links);
    let mut grants = map_accepts(approval, rules, &seen, &wanted)?;
    check_counters(actual, tap, &wanted)?;
    grants.sort_unstable();
    Ok(ForwardReadback {
        ipv4: Coverage::Assessed,
        ipv6: Coverage::NotAssessed,
        grants,
        withheld: approval
            .rules()
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.net.addr().is_ipv6())
            .map(|(index, _)| index)
            .collect(),
    })
}

/// The forward chain's verdicts are accept, drop and reject only; every
/// accept is bound to one direction of the TAP and matches no IPv6 header
/// field; and in each direction the cut rule, the time rule when `timed`,
/// the lease rule when `leased`, and the refusal of IPv6 come before every
/// accept.
fn check_order(seen: &[Seen<'_>], timed: bool, leased: bool) -> Result<(), String> {
    if let Some(at) = seen.iter().position(|r| {
        r.verdict
            .is_some_and(|v| !matches!(v, "accept" | "drop" | "reject"))
    }) {
        return Err(format!(
            "forward rule {} has a verdict other than accept, drop or reject",
            at + 1
        ));
    }
    if let Some(at) = seen
        .iter()
        .position(|r| r.verdict == Some("accept") && r.way.is_none())
    {
        return Err(format!(
            "forward rule {} accepts traffic that is not bound to one direction of the TAP",
            at + 1
        ));
    }
    if let Some(at) = seen
        .iter()
        .position(|r| r.verdict == Some("accept") && r.ipv6)
    {
        return Err(format!(
            "forward rule {} accepts IPv6, which the gate does not forward",
            at + 1
        ));
    }
    for way in [Way::FromGuest, Way::ToGuest] {
        let first = |test: &dyn Fn(&Seen<'_>) -> bool| {
            seen.iter().position(|r| r.way == Some(way) && test(r))
        };
        let accept = first(&|r| r.verdict == Some("accept"));
        let mut ends = vec![("cut", first(&|r| r.cut && r.verdict == Some("drop")))];
        if timed {
            ends.push(("time", first(&|r| r.late && r.verdict == Some("drop"))));
        }
        if leased {
            ends.push(("lease", first(&|r| r.lapsed && r.verdict == Some("drop"))));
        }
        ends.push((
            "IPv6 refusal",
            first(&|r| r.ipv6 && r.verdict == Some("drop")),
        ));
        for (what, at) in ends {
            match (at, accept) {
                (None, _) => {
                    return Err(format!("forward has no {what} rule {}", way.name()));
                }
                (Some(end), Some(accept)) if accept < end => {
                    return Err(format!(
                        "forward rule {}, an accept {}, comes before the {what} rule (rule {})",
                        accept + 1,
                        way.name(),
                        end + 1
                    ));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Each IPv4 grant's approval index with its two forward rules: from the
/// TAP to the uplink, and for the replies to the TAP.
fn wanted_grants(approval: &Approval, links: &ForwardLinks) -> Vec<(usize, Way, Value)> {
    let egress = matcher("==", meta("iifname"), json!(links.tap().as_str()));
    let ingress = matcher("==", meta("oifname"), json!(links.tap().as_str()));
    let to_uplink = matcher("==", meta("oifname"), json!(links.uplink().as_str()));
    let mut wanted: Vec<(usize, Way, Value)> = forward_grants(approval)
        .map(|(index, rule)| {
            (
                index,
                Way::FromGuest,
                forward_grant(approval, rule, index, &egress, &to_uplink),
            )
        })
        .collect();
    wanted.extend(
        forward_grants(approval)
            .map(|(index, rule)| (index, Way::ToGuest, reply_grant(approval, rule, &ingress))),
    );
    wanted
}

/// The approval index of the grant each accept of the forward chain from
/// the TAP is. Every accept must be one grant's rule in one direction, and
/// each grant's rule in each direction must be there once.
fn map_accepts(
    approval: &Approval,
    rules: &[Value],
    seen: &[Seen<'_>],
    wanted: &[(usize, Way, Value)],
) -> Result<Vec<usize>, String> {
    let mut found: Vec<(usize, Way)> = Vec::new();
    for (at, rule) in rules.iter().enumerate() {
        if seen[at].verdict != Some("accept") {
            continue;
        }
        let (index, way) = wanted
            .iter()
            .find(|(_, _, want)| want == rule)
            .map(|(index, way, _)| (*index, *way))
            .ok_or_else(|| format!("forward rule {} accepts what no grant approves", at + 1))?;
        if found.contains(&(index, way)) {
            return Err(format!(
                "forward rule {} accepts grant {} again",
                at + 1,
                index + 1
            ));
        }
        found.push((index, way));
    }
    if let Some((index, way, _)) = wanted
        .iter()
        .find(|(index, way, _)| !found.contains(&(*index, *way)))
    {
        let rule = approval.rules().get(*index).map(ToString::to_string);
        let what = match way {
            Way::FromGuest => "no accept from the TAP",
            Way::ToGuest => "no accept of its replies to the TAP",
        };
        return Err(format!(
            "grant {} ({}) has {what} in the forward chain",
            index + 1,
            rule.unwrap_or_default()
        ));
    }
    Ok(found
        .into_iter()
        .filter(|(_, way)| *way == Way::FromGuest)
        .map(|(index, _)| index)
        .collect())
}

/// Every counter in the forward and input chains is on traffic from the
/// TAP: the time, cut and lease counters on their rules, `dropped` on a refusal,
/// and a grant's counter on that grant's rule only.
fn check_counters(actual: &Table, tap: &str, wanted: &[(usize, Way, Value)]) -> Result<(), String> {
    for chain in ["forward", "input"] {
        let rules = actual.chains.get(chain).map_or(&[][..], Vec::as_slice);
        for (at, rule) in rules.iter().enumerate() {
            let s = classify(rule, tap);
            for name in &s.counters {
                let bound = s.way == Some(Way::FromGuest)
                    && match *name {
                        LATE_COUNTER => s.late,
                        CUT_COUNTER => s.cut,
                        LAPSED_COUNTER => s.lapsed,
                        "dropped" => matches!(s.verdict, Some("drop" | "reject")),
                        other => wanted.iter().any(|(index, _, want)| {
                            crate::grant_use::counter_name(*index) == other && want == rule
                        }),
                    };
                if !bound {
                    return Err(format!(
                        "{chain} rule {} counts {name} on traffic it is not bound to",
                        at + 1
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Verify the loaded forward gate against `approval` and `links`.
///
/// First the checks of policy, order, grants and counters on the loaded
/// rules alone, then the whole table against the one
/// [`crate::ruleset::render_forward`] renders.
///
/// # Errors
/// When nft's JSON is invalid, unsupported, or differs from the approval.
pub fn verify_forward(
    json: &str,
    approval: &Approval,
    links: &ForwardLinks,
    leased: bool,
) -> Result<ForwardReadback, String> {
    let value: Value =
        serde_json::from_str(json).map_err(|e| format!("nft printed invalid JSON: {e}"))?;
    let actual = parse(value)?;
    let found = check_forward(&actual, approval, links, leased)?;
    compare(&actual, &expected_forward(approval, links, leased))?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{EndsAt, parse_allow};

    const EMPTY: &str = include_str!("../tests/fixtures/nft/empty.json");
    const RULES: &str = include_str!("../tests/fixtures/nft/nonempty.json");
    const NUMERIC: &str = include_str!("../tests/fixtures/nft/numeric.json");
    const EDGES: &str = include_str!("../tests/fixtures/nft/edges.json");

    fn approval() -> Approval {
        let rules = [
            "192.0.2.0/30:8000-8002/tcp",
            "192.0.2.4:53/udp",
            "[2001:db8::/124]:80/udp",
        ]
        .map(|spec| parse_allow(spec).expect("valid fixture grant"));
        Approval::new(rules.to_vec(), None)
    }

    #[test]
    fn real_readbacks_match_approval() {
        verify_policy(EMPTY, &Approval::new(vec![], None)).expect("recorded empty policy");
        verify_policy(RULES, &approval()).expect("recorded address policy");
        verify_policy(NUMERIC, &approval()).expect("recorded numeric spellings");
    }

    #[test]
    fn readback_of_single_excluded_edge_matches() {
        let rules = [
            "192.0.2.0/28:444/tcp",
            "192.0.2.6/31:445/udp",
            "192.0.2.4/30:443/tcp",
            "[2001:db8::1]:1024/tcp",
        ]
        .map(|spec| parse_allow(spec).expect("valid fixture grant"));
        let approval = Approval::new(rules.to_vec(), None);
        verify_policy(EDGES, &approval).expect("recorded singleton exclusions");
    }

    #[test]
    fn narrower_same_length_policy_is_refused() {
        let narrower = RULES.replace("[8000, 8002]", "[8000, 8001]");
        assert_ne!(RULES, narrower);
        assert_eq!(
            verify_policy(&narrower, &approval()),
            Err("output rule 7 differs".into())
        );
    }

    const UNTIL: &str = include_str!("../tests/fixtures/nft/until.json");
    const UNTIL_KOLKATA: &str = include_str!("../tests/fixtures/nft/until-kolkata.json");

    fn until(end: &str) -> Approval {
        let rule = parse_allow("192.0.2.0/30:8000-8002/tcp").expect("valid fixture grant");
        Approval::new(
            vec![rule],
            Some(EndsAt::parse(end).expect("valid fixture end")),
        )
    }

    #[test]
    fn time_rule_is_read_back_in_utc_to_the_second() {
        verify_policy(UNTIL, &until("2026-12-01T12:34:56Z")).expect("recorded time rule");
        // The rule starts at the end time rounded down to the second.
        verify_policy(UNTIL, &until("2026-12-01T12:34:56.900Z")).expect("same second");
        verify_policy(UNTIL, &until("2026-12-01T18:04:56+05:30")).expect("same moment");
        for other in ["2026-12-01T12:34:55Z", "2026-12-01T12:34:57Z"] {
            assert_eq!(
                verify_policy(UNTIL, &until(other)),
                Err("input rule 2 differs".into()),
                "{other}"
            );
        }
        // A dump in another time zone names another moment.
        assert_eq!(
            verify_policy(UNTIL_KOLKATA, &until("2026-12-01T12:34:56Z")),
            Err("input rule 2 differs".into())
        );
        // Without an end time the time rule and its counter are extra.
        let rule = parse_allow("192.0.2.0/30:8000-8002/tcp").expect("valid fixture grant");
        assert!(verify_policy(UNTIL, &Approval::new(vec![rule], None)).is_err());
        // With one, a ruleset without them is refused.
        assert!(verify_policy(RULES, &until("2026-12-01T12:34:56Z")).is_err());
    }

    #[test]
    fn time_rule_must_drop_and_count_in_output_only() {
        let approval = until("2026-12-01T12:34:56Z");
        let uncounted = UNTIL.replacen(
            "\"right\": \"2026-12-01 12:34:56\"}}, {\"counter\": \"late\"}, {\"drop\": null}",
            "\"right\": \"2026-12-01 12:34:56\"}}, {\"drop\": null}",
            1,
        );
        assert_ne!(UNTIL, uncounted);
        assert_eq!(
            verify_policy(&uncounted, &approval),
            Err("output rule 4 differs".into())
        );
        let accepted = UNTIL.replacen(
            "\"right\": \"2026-12-01 12:34:56\"}}, {\"drop\": null}",
            "\"right\": \"2026-12-01 12:34:56\"}}, {\"accept\": null}",
            1,
        );
        assert_ne!(UNTIL, accepted);
        assert_eq!(
            verify_policy(&accepted, &approval),
            Err("input rule 2 differs".into())
        );
        let later = UNTIL.replace("\"op\": \">=\"", "\"op\": \">\"");
        assert_ne!(UNTIL, later);
        assert!(verify_policy(&later, &approval).is_err());
    }

    #[test]
    fn cut_rule_and_empty_cut_set_are_required() {
        let approval = approval();
        let other_set = RULES.replace("\"right\": \"@cut\"", "\"right\": \"@drop4\"");
        assert_ne!(RULES, other_set);
        assert_eq!(
            verify_policy(&other_set, &approval),
            Err("input rule 2 differs".into())
        );
        let filled = RULES.replacen(
            "\"flags\": [\"dynamic\"]}}",
            "\"flags\": [\"dynamic\"], \"elem\": [0]}}",
            1,
        );
        assert_ne!(RULES, filled);
        assert_eq!(
            verify_policy(&filled, &approval),
            Err("the cut set is not empty".into())
        );
        let wider = RULES.replacen("\"type\": \"mark\"", "\"type\": \"ipv4_addr\"", 1);
        assert_ne!(RULES, wider);
        assert!(verify_policy(&wider, &approval).is_err());
    }

    const ON_DROP: &str = include_str!("../tests/fixtures/nft/on-drop.json");
    const TRIPWIRE: Instrumentation = Instrumentation {
        grant_counters: 0,
        record_contacts: false,
        tripwire: true,
    };
    const ON_DROP_NUMERIC: &str = include_str!("../tests/fixtures/nft/on-drop-numeric.json");

    #[test]
    fn tripwire_is_read_back_only_where_it_was_asked_for() {
        let approval = until("2026-12-01T12:34:56Z");
        for json in [ON_DROP, ON_DROP_NUMERIC] {
            verify_instrumented(json, &approval, TRIPWIRE).expect("recorded tripwire");
            // Without --on-drop the tripwire is extra, and the drop is not
            // the reject.
            assert!(verify_policy(json, &approval).is_err());
        }
        // With it, a ruleset without the tripwire is refused.
        assert!(verify_instrumented(UNTIL, &approval, TRIPWIRE).is_err());
        // The tripwire must add the cut mark to the cut set, nothing else.
        for (from, to) in [
            (
                "{\"set\": {\"op\": \"add\", \"elem\": 0, \"set\": \"@cut\"}}",
                "{\"set\": {\"op\": \"add\", \"elem\": 1, \"set\": \"@cut\"}}",
            ),
            (
                "{\"set\": {\"op\": \"add\", \"elem\": 0, \"set\": \"@cut\"}}",
                "{\"set\": {\"op\": \"add\", \"elem\": {\"meta\": {\"key\": \"mark\"}}, \"set\": \"@cut\"}}",
            ),
            (
                "{\"set\": {\"op\": \"add\", \"elem\": 0, \"set\": \"@cut\"}}",
                "{\"set\": {\"op\": \"delete\", \"elem\": 0, \"set\": \"@cut\"}}",
            ),
            (
                "{\"counter\": \"dropped\"}]}}",
                "{\"counter\": \"dropped\"}, {\"set\": {\"op\": \"add\", \"elem\": 0, \"set\": \"@cut\"}}]}}",
            ),
        ] {
            let altered = ON_DROP.replacen(from, to, 1);
            assert_ne!(ON_DROP, altered, "{to}");
            assert!(
                verify_instrumented(&altered, &approval, TRIPWIRE).is_err(),
                "{to}"
            );
        }
        // The tripped set fails the start check like any filled cut set.
        let filled = ON_DROP.replacen(
            "\"flags\": [\"dynamic\"]}}",
            "\"flags\": [\"dynamic\"], \"elem\": [0]}}",
            1,
        );
        assert_ne!(ON_DROP, filled);
        assert_eq!(
            verify_instrumented(&filled, &approval, TRIPWIRE),
            Err("the cut set is not empty".into())
        );
    }

    #[test]
    fn unknown_expression_is_refused() {
        let unsupported = RULES.replacen("\"accept\": null", "\"unrecognized\": null", 1);
        assert_eq!(
            verify_policy(&unsupported, &approval()),
            Err("output rule 1 differs".into())
        );
    }

    #[test]
    fn rejects_changed_accounting_and_chain_metadata() {
        for (from, to) in [
            ("\"size\": 1024", "\"size\": 512"),
            ("\"prio\": 0", "\"prio\": 10"),
            ("@drop4", "@drop6"),
        ] {
            let altered = RULES.replacen(from, to, 1);
            assert_ne!(RULES, altered);
            assert!(verify_policy(&altered, &approval()).is_err());
        }
    }

    #[test]
    fn the_address_record_is_required() {
        let approval = approval();
        // Without its two rules or its two sets, as a ruleset from before
        // the record would be.
        for set in ["dropaddr4", "dropaddr6"] {
            let rule = RULES
                .lines()
                .find(|l| l.contains("\"rule\"") && l.contains(&format!("\"@{set}\"")))
                .unwrap_or_else(|| panic!("no {set} rule"));
            let without = RULES.replacen(&format!("{rule}\n"), "", 1);
            assert_ne!(RULES, without);
            assert_eq!(
                verify_policy(&without, &approval),
                Err("output chain has 16 rules, expected 17".into()),
                "{set}"
            );
            let declaration = RULES
                .lines()
                .find(|l| l.contains(&format!("\"name\": \"{set}\"")))
                .unwrap_or_else(|| panic!("no {set} set"));
            let without = RULES.replacen(&format!("{declaration}\n"), "", 1);
            assert_ne!(RULES, without);
            assert!(verify_policy(&without, &approval).is_err(), "{set}");
        }
        for (from, to) in [
            // Another size, a port in the key, the sets swapped, no
            // per-element counter.
            (
                "\"type\": [\"ipv4_addr\", \"inet_proto\"], \"handle\": 8, \"size\": 1024",
                "\"type\": [\"ipv4_addr\", \"inet_proto\"], \"handle\": 8, \"size\": 16",
            ),
            (
                "\"type\": [\"ipv4_addr\", \"inet_proto\"]",
                "\"type\": [\"ipv4_addr\", \"inet_proto\", \"inet_service\"]",
            ),
            ("\"set\": \"@dropaddr4\"", "\"set\": \"@dropaddr6\""),
            (
                "\"type\": [\"ipv6_addr\", \"inet_proto\"], \"handle\": 9, \"size\": 1024, \"flags\": [\"dynamic\"], \"stmt\": [{\"counter\": null}]",
                "\"type\": [\"ipv6_addr\", \"inet_proto\"], \"handle\": 9, \"size\": 1024, \"flags\": [\"dynamic\"]",
            ),
        ] {
            let altered = RULES.replacen(from, to, 1);
            assert_ne!(RULES, altered, "{from}");
            assert!(verify_policy(&altered, &approval).is_err(), "{to}");
        }
    }

    const CONTACTS: &str = include_str!("../tests/fixtures/nft/contacts.json");

    fn contacts(json: &str, grant_counters: usize) -> Result<(), String> {
        verify_instrumented(
            json,
            &approval(),
            Instrumentation {
                grant_counters,
                record_contacts: true,
                tripwire: false,
            },
        )
    }

    #[test]
    fn readback_of_the_contacted_record_matches() {
        contacts(CONTACTS, 0).expect("recorded contacted record");
        // The record is part of the policy: neither readback passes for
        // the other.
        assert!(verify_policy(CONTACTS, &approval()).is_err());
        assert!(contacts(RULES, 0).is_err());
    }

    const CONTACTS_ON_DROP: &str = include_str!("../tests/fixtures/nft/contacts-on-drop.json");

    #[test]
    fn readback_of_the_record_and_the_tripwire_together_matches() {
        let both = Instrumentation {
            grant_counters: 0,
            record_contacts: true,
            tripwire: true,
        };
        verify_instrumented(CONTACTS_ON_DROP, &approval(), both)
            .expect("recorded record and tripwire");
        // Each is part of the policy: a readback with one of them only
        // fails for both, and this one fails for either alone.
        assert!(verify_instrumented(CONTACTS, &approval(), both).is_err());
        assert!(verify_instrumented(CONTACTS_ON_DROP, &approval(), TRIPWIRE).is_err());
        assert!(contacts(CONTACTS_ON_DROP, 0).is_err());
        // The tripwire in place, but before the record's chain is taken.
        let early = CONTACTS_ON_DROP.replacen(
            "{\"goto\": {\"target\": \"contacted\"}}",
            "{\"set\": {\"op\": \"add\", \"elem\": 0, \"set\": \"@cut\"}}, {\"goto\": {\"target\": \"contacted\"}}",
            1,
        );
        assert_ne!(CONTACTS_ON_DROP, early);
        assert_eq!(
            verify_instrumented(&early, &approval(), both),
            Err("output rule 7 differs".into())
        );
    }

    #[test]
    fn grants_must_go_to_the_record_and_the_record_must_accept() {
        let accepted = CONTACTS.replacen(
            "{\"goto\": {\"target\": \"contacted\"}}",
            "{\"accept\": null}",
            1,
        );
        assert_ne!(CONTACTS, accepted);
        assert_eq!(contacts(&accepted, 0), Err("output rule 7 differs".into()));
        let elsewhere = CONTACTS.replacen("\"target\": \"contacted\"", "\"target\": \"input\"", 1);
        assert_eq!(contacts(&elsewhere, 0), Err("output rule 7 differs".into()));
        let dropped = CONTACTS.replace(
            "\"chain\": \"contacted\", \"handle\": 46, \"expr\": [{\"accept\": null}]",
            "\"chain\": \"contacted\", \"handle\": 46, \"expr\": [{\"drop\": null}]",
        );
        assert_ne!(CONTACTS, dropped);
        assert_eq!(
            contacts(&dropped, 0),
            Err("contacted rule 4 differs".into())
        );
        // The addition in the grant rule itself, as first tried: a full set
        // would end the grant and drop the packet.
        let inline = CONTACTS.replacen(
            "{\"goto\": {\"target\": \"contacted\"}}",
            "{\"set\": {\"op\": \"add\", \"elem\": {\"concat\": [{\"payload\": {\"protocol\": \"ip\", \"field\": \"daddr\"}}, {\"meta\": {\"key\": \"l4proto\"}}, {\"payload\": {\"protocol\": \"th\", \"field\": \"dport\"}}]}, \"set\": \"@seen4\"}}, {\"accept\": null}",
            1,
        );
        assert_eq!(contacts(&inline, 0), Err("output rule 7 differs".into()));
        // The sets swapped between the families.
        let swapped = CONTACTS
            .replace("\"set\": \"@seen4\"", "\"set\": \"@seenX\"")
            .replace("\"set\": \"@seen6\"", "\"set\": \"@seen4\"");
        assert_eq!(
            contacts(&swapped, 0),
            Err("contacted rule 2 differs".into())
        );
    }

    #[test]
    fn the_reply_rules_are_part_of_the_record() {
        // Each of the four rules and each of the four sets is required.
        for needle in [
            "\"@answered4\"",
            "\"@answered6\"",
            "\"@reset4\"",
            "\"@reset6\"",
        ] {
            let other = CONTACTS.replacen(needle, "\"@seen4\"", 1);
            assert_ne!(CONTACTS, other);
            assert!(
                contacts(&other, 0).is_err_and(|e| e.starts_with("input rule")),
                "{needle}"
            );
        }
        // A reset that is not a reset.
        let flag = CONTACTS.replacen(
            "\"rst\"]}, \"right\": \"rst\"",
            "\"syn\"]}, \"right\": \"syn\"",
            1,
        );
        assert_ne!(CONTACTS, flag);
        assert!(contacts(&flag, 0).is_err());
        // The same replies recorded by a rule that also accepts or drops.
        let verdict = CONTACTS.replacen(
            "\"set\": \"@answered4\"}}",
            "\"set\": \"@answered4\"}}, {\"accept\": null}",
            1,
        );
        assert_ne!(CONTACTS, verdict);
        assert!(contacts(&verdict, 0).is_err());
        // A reply set that does not start empty.
        let filled = CONTACTS.replacen(
            "\"name\": \"reset6\", \"table\": \"playpen\", \"type\": [\"ipv6_addr\", \"inet_proto\", \"inet_service\"], \"handle\": 15, \"size\": 1024, \"flags\": [\"dynamic\"]",
            "\"name\": \"reset6\", \"table\": \"playpen\", \"type\": [\"ipv6_addr\", \"inet_proto\", \"inet_service\"], \"handle\": 15, \"size\": 1024, \"flags\": [\"dynamic\"], \"elem\": []",
            1,
        );
        assert_ne!(CONTACTS, filled);
        assert_eq!(
            contacts(&filled, 0),
            Err("the reset6 set is not empty".into())
        );
        // Without the option the rules are not wanted.
        assert!(verify_policy(CONTACTS, &approval()).is_err());
    }

    #[test]
    fn the_contacted_sets_must_start_empty() {
        let filled = CONTACTS.replacen(
            "\"name\": \"seen4\", \"table\": \"playpen\", \"type\": [\"ipv4_addr\", \"inet_proto\", \"inet_service\"], \"handle\": 10, \"size\": 1024, \"flags\": [\"dynamic\"]",
            "\"name\": \"seen4\", \"table\": \"playpen\", \"type\": [\"ipv4_addr\", \"inet_proto\", \"inet_service\"], \"handle\": 10, \"size\": 1024, \"flags\": [\"dynamic\"], \"elem\": []",
            1,
        );
        assert_ne!(CONTACTS, filled);
        assert_eq!(
            contacts(&filled, 0),
            Err("the seen4 set is not empty".into())
        );
        let smaller = CONTACTS.replacen(
            "\"handle\": 11, \"size\": 1024",
            "\"handle\": 11, \"size\": 2",
            1,
        );
        assert_ne!(CONTACTS, smaller);
        assert!(contacts(&smaller, 0).is_err());
    }

    #[test]
    fn a_grant_counter_comes_before_the_goto() {
        let counter = "{\"counter\": {\"family\": \"inet\", \"name\": \"grant_1\", \"table\": \"playpen\", \"handle\": 99, \"packets\": 0, \"bytes\": 0}},\n  {\"set\": {\"family\": \"inet\", \"name\": \"drop4\"";
        let declared = CONTACTS.replacen(
            "{\"set\": {\"family\": \"inet\", \"name\": \"drop4\"",
            counter,
            1,
        );
        let goto = "{\"goto\": {\"target\": \"contacted\"}}";
        let before = declared.replacen(goto, &format!("{{\"counter\": \"grant_1\"}}, {goto}"), 1);
        contacts(&before, 1).expect("counter, then goto");
        let after = declared.replacen(goto, &format!("{goto}, {{\"counter\": \"grant_1\"}}"), 1);
        assert_eq!(contacts(&after, 1), Err("output rule 7 differs".into()));
        assert!(contacts(&before, 0).is_err());
    }

    #[test]
    fn volatile_fields_and_set_member_order_are_ignored() {
        let equivalent = RULES
            .replace("\"handle\": 7", "\"handle\": 100")
            .replace("\"packets\": 0", "\"packets\": 5")
            .replace(
                "[\"192.0.2.0\", \"192.0.2.3\"]",
                "[\"192.0.2.3\", \"192.0.2.0\"]",
            );
        verify_policy(&equivalent, &approval()).expect("equivalent ruleset");
    }

    const FORWARD: &str = include_str!("../tests/fixtures/nft/forward.json");
    const FORWARD_NUMERIC: &str = include_str!("../tests/fixtures/nft/forward-numeric.json");

    fn forward_approval(end: Option<&str>) -> Approval {
        let rules = [
            "198.51.100.7:8000/tcp",
            "192.0.2.0/30:8000-8002/udp",
            "192.0.2.4/30:53/udp",
            "[2001:db8::7]:8000/tcp",
        ]
        .map(|spec| parse_allow(spec).expect("valid fixture grant"));
        Approval::new(
            rules.to_vec(),
            end.map(|e| EndsAt::parse(e).expect("valid fixture end")),
        )
    }

    fn timed() -> Approval {
        forward_approval(Some("2026-12-01T12:34:56Z"))
    }

    fn links() -> ForwardLinks {
        ForwardLinks::new("tap0", "up0").expect("valid names")
    }

    fn forward(json: &str) -> Result<ForwardReadback, String> {
        verify_forward(json, &timed(), &links(), false)
    }

    /// The line of the forward rule with nft handle `handle`.
    fn rule_line(json: &str, handle: u32) -> &str {
        let needle = format!("\"chain\": \"forward\", \"handle\": {handle},");
        json.lines()
            .find(|l| l.contains(&needle))
            .unwrap_or_else(|| panic!("no forward rule {handle}"))
    }

    /// The fixture with forward rule `handle` moved to just before rule
    /// `before`.
    fn moved(handle: u32, before: u32) -> String {
        let line = rule_line(FORWARD, handle);
        let without = FORWARD.replacen(&format!("{line}\n"), "", 1);
        let anchor = rule_line(FORWARD, before);
        let out = without.replacen(&format!("{anchor}\n"), &format!("{line}\n{anchor}\n"), 1);
        assert_ne!(FORWARD, out);
        out
    }

    #[test]
    fn readback_of_the_recorded_forward_gate_matches() {
        let want = ForwardReadback {
            ipv4: Coverage::Assessed,
            ipv6: Coverage::NotAssessed,
            grants: vec![0, 1, 2],
            withheld: vec![3],
        };
        assert_eq!(forward(FORWARD), Ok(want.clone()));
        assert_eq!(forward(FORWARD_NUMERIC), Ok(want));
        // The two targets are told apart.
        assert!(verify_policy(FORWARD, &timed()).is_err());
        assert!(verify_forward(UNTIL, &until("2026-12-01T12:34:56Z"), &links(), false).is_err());
        // Another TAP, another uplink, another end, no end.
        for other in [
            ForwardLinks::new("tap1", "up0").expect("valid names"),
            ForwardLinks::new("tap0", "up1").expect("valid names"),
        ] {
            assert!(verify_forward(FORWARD, &timed(), &other, false).is_err());
        }
        assert!(
            verify_forward(
                FORWARD,
                &forward_approval(Some("2026-12-01T12:34:57Z")),
                &links(),
                false
            )
            .is_err()
        );
        assert!(verify_forward(FORWARD, &forward_approval(None), &links(), false).is_err());
    }

    /// The fixture with the line `line` added just before forward rule
    /// `before`.
    fn inserted(line: &str, before: u32) -> String {
        let anchor = rule_line(FORWARD, before);
        let out = FORWARD.replacen(&format!("{anchor}\n"), &format!("{line}\n{anchor}\n"), 1);
        assert_ne!(FORWARD, out);
        out
    }

    /// The fixture without forward rule `handle`.
    fn removed(handle: u32) -> String {
        let line = rule_line(FORWARD, handle);
        FORWARD.replacen(&format!("{line}\n"), "", 1)
    }

    /// The accept of established traffic by state alone, as the first
    /// shape of the gate had it, in direction `key` (`iifname` or
    /// `oifname`).
    fn by_state(key: &str) -> String {
        format!(
            "  {{\"rule\": {{\"family\": \"inet\", \"table\": \"playpen\", \"chain\": \"forward\", \"handle\": 90, \"expr\": [{{\"match\": {{\"op\": \"==\", \"left\": {{\"meta\": {{\"key\": \"{key}\"}}}}, \"right\": \"tap0\"}}}}, {{\"match\": {{\"op\": \"in\", \"left\": {{\"ct\": {{\"key\": \"state\"}}}}, \"right\": [\"established\", \"related\"]}}}}, {{\"accept\": null}}]}}}},"
        )
    }

    #[test]
    fn an_accept_by_state_alone_is_refused() {
        // The first shape: established and related accepted by state
        // alone, after the end rules. Ahead of the IPv6 refusal it is
        // refused by order; after it, as no grant's rule.
        assert_eq!(
            forward(&inserted(&by_state("iifname"), 21)),
            Err(
                "forward rule 5, an accept from the TAP, comes before the IPv6 refusal rule (rule 9)"
                    .into()
            )
        );
        assert_eq!(
            forward(&inserted(&by_state("iifname"), 27)),
            Err("forward rule 10 accepts what no grant approves".into())
        );
        assert_eq!(
            forward(&inserted(&by_state("oifname"), 27)),
            Err("forward rule 10 accepts what no grant approves".into())
        );
        // A reply accept that is not limited to established and related.
        let line = rule_line(FORWARD, 32);
        let any_state = FORWARD.replacen(
            line,
            &line.replacen(
                "{\"match\": {\"op\": \"in\", \"left\": {\"ct\": {\"key\": \"state\"}}, \"right\": [\"established\", \"related\"]}}, ",
                "",
                1,
            ),
            1,
        );
        assert_ne!(FORWARD, any_state);
        assert_eq!(
            forward(&any_state),
            Err("forward rule 13 accepts what no grant approves".into())
        );
    }

    #[test]
    fn an_accept_before_the_end_rules_is_refused() {
        // A reply accept above the end rules.
        assert_eq!(
            forward(&moved(32, 16)),
            Err("forward rule 1, an accept to the TAP, comes before the cut rule (rule 5)".into())
        );
        // Grant 1 above them.
        assert_eq!(
            forward(&moved(27, 16)),
            Err(
                "forward rule 1, an accept from the TAP, comes before the cut rule (rule 3)".into()
            )
        );
    }

    #[test]
    fn the_cut_or_time_rule_after_an_accept_is_refused() {
        // The cut rule from the TAP after grant 1.
        assert_eq!(
            forward(&moved(17, 29)),
            Err(
                "forward rule 9, an accept from the TAP, comes before the cut rule (rule 10)"
                    .into()
            )
        );
        // The time rule to the TAP after the first reply accept.
        assert_eq!(
            forward(&moved(18, 34)),
            Err(
                "forward rule 12, an accept to the TAP, comes before the time rule (rule 13)"
                    .into()
            )
        );
        // No cut rule to the TAP at all.
        assert_eq!(
            forward(&removed(19)),
            Err("forward has no cut rule to the TAP".into())
        );
    }

    #[test]
    fn the_ipv6_refusal_must_come_before_every_accept() {
        assert_eq!(
            forward(&removed(25)),
            Err("forward has no IPv6 refusal rule from the TAP".into())
        );
        assert_eq!(
            forward(&removed(26)),
            Err("forward has no IPv6 refusal rule to the TAP".into())
        );
        assert_eq!(
            forward(&moved(25, 29)),
            Err(
                "forward rule 9, an accept from the TAP, comes before the IPv6 refusal rule (rule 10)"
                    .into()
            )
        );
        assert_eq!(
            forward(&moved(26, 34)),
            Err(
                "forward rule 12, an accept to the TAP, comes before the IPv6 refusal rule (rule 13)"
                    .into()
            )
        );
    }

    #[test]
    fn a_grant_left_out_or_widened_is_refused() {
        assert_eq!(
            forward(&removed(29)),
            Err(
                "grant 2 (192.0.2.0/30:8000-8002/udp) has no accept from the TAP in the forward chain"
                    .into()
            )
        );
        assert_eq!(
            forward(&removed(34)),
            Err(
                "grant 2 (192.0.2.0/30:8000-8002/udp) has no accept of its replies to the TAP in the forward chain"
                    .into()
            )
        );
        // An extra port on grant 1, and on its replies.
        let wider = FORWARD.replacen(
            "\"right\": 8000}}, {\"counter\": \"grant_1\"}",
            "\"right\": {\"range\": [8000, 8001]}}}, {\"counter\": \"grant_1\"}",
            1,
        );
        assert_ne!(FORWARD, wider);
        assert_eq!(
            forward(&wider),
            Err("forward rule 10 accepts what no grant approves".into())
        );
        let wider = FORWARD.replacen(
            "\"dir\": \"original\"}}, \"right\": 8000}}",
            "\"dir\": \"original\"}}, \"right\": {\"range\": [8000, 8001]}}}",
            1,
        );
        assert_ne!(FORWARD, wider);
        assert_eq!(
            forward(&wider),
            Err("forward rule 13 accepts what no grant approves".into())
        );
        // The edges of grant 2 no longer excluded.
        let edges = FORWARD.replacen(
            "{\"match\": {\"op\": \"!=\", \"left\": {\"payload\": {\"protocol\": \"ip\", \"field\": \"daddr\"}}, \"right\": {\"set\": [\"192.0.2.0\", \"192.0.2.3\"]}}}, ",
            "",
            1,
        );
        assert_ne!(FORWARD, edges);
        assert_eq!(
            forward(&edges),
            Err("forward rule 11 accepts what no grant approves".into())
        );
        // The withheld IPv6 grant accepted.
        let v6 = FORWARD.replacen(
            "{\"payload\": {\"protocol\": \"ip\", \"field\": \"daddr\"}}, \"right\": \"198.51.100.7\"",
            "{\"payload\": {\"protocol\": \"ip6\", \"field\": \"daddr\"}}, \"right\": \"2001:db8::7\"",
            1,
        );
        assert_ne!(FORWARD, v6);
        assert_eq!(
            forward(&v6),
            Err("forward rule 10 accepts IPv6, which the gate does not forward".into())
        );
        // Grant 1 twice.
        let line = rule_line(FORWARD, 27);
        let twice = FORWARD.replacen(&format!("{line}\n"), &format!("{line}\n{line}\n"), 1);
        assert_eq!(
            forward(&twice),
            Err("forward rule 11 accepts grant 1 again".into())
        );
    }

    #[test]
    fn a_forward_policy_of_accept_is_refused() {
        let open = FORWARD.replacen(
            "\"hook\": \"forward\", \"prio\": 0, \"policy\": \"drop\"",
            "\"hook\": \"forward\", \"prio\": 0, \"policy\": \"accept\"",
            1,
        );
        assert_ne!(FORWARD, open);
        assert_eq!(
            forward(&open),
            Err("the forward chain's policy is not drop".into())
        );
    }

    #[test]
    fn accepts_and_counters_are_bound_to_the_tap_and_its_direction() {
        let tap = "{\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"iifname\"}}, \"right\": \"tap0\"}}, ";
        // Grant 1 from any interface.
        let line = rule_line(FORWARD, 27);
        let unbound = FORWARD.replacen(line, &line.replacen(tap, "", 1), 1);
        assert_ne!(FORWARD, unbound);
        assert_eq!(
            forward(&unbound),
            Err(
                "forward rule 10 accepts traffic that is not bound to one direction of the TAP"
                    .into()
            )
        );
        // Grant 1 from the uplink to the TAP.
        let reversed = FORWARD.replacen(
            line,
            &line
                .replacen(
                    "\"iifname\"}}, \"right\": \"tap0\"",
                    "\"iifname\"}}, \"right\": \"up0\"",
                    1,
                )
                .replacen(
                    "\"oifname\"}}, \"right\": \"up0\"",
                    "\"oifname\"}}, \"right\": \"tap0\"",
                    1,
                ),
            1,
        );
        assert_ne!(FORWARD, reversed);
        assert_eq!(
            forward(&reversed),
            Err("forward rule 10 accepts what no grant approves".into())
        );
        // The cut counter on traffic to the guest.
        let line = rule_line(FORWARD, 19);
        let counted = FORWARD.replacen(
            line,
            &line.replacen(
                "{\"drop\": null}",
                "{\"counter\": \"cut\"}, {\"drop\": null}",
                1,
            ),
            1,
        );
        assert_ne!(FORWARD, counted);
        assert_eq!(
            forward(&counted),
            Err("forward rule 4 counts cut on traffic it is not bound to".into())
        );
        // The refusal counted without being refused.
        let unrefused = FORWARD.replacen(
            "{\"counter\": \"dropped\"}, {\"reject\": {\"type\": \"icmpx\", \"expr\": \"admin-prohibited\"}}",
            "{\"counter\": \"dropped\"}",
            1,
        );
        assert_ne!(FORWARD, unrefused);
        assert_eq!(
            forward(&unrefused),
            Err("forward rule 22 counts dropped on traffic it is not bound to".into())
        );
        // Grant 2's counter on grant 1.
        let swapped = FORWARD.replacen(
            "{\"counter\": \"grant_1\"}",
            "{\"counter\": \"grant_2\"}",
            1,
        );
        assert_ne!(FORWARD, swapped);
        assert!(forward(&swapped).is_err());
        // A verdict that leaves the chain.
        let jump = FORWARD.replacen(
            "{\"counter\": \"grant_1\"}, {\"accept\": null}",
            "{\"counter\": \"grant_1\"}, {\"jump\": {\"target\": \"output\"}}",
            1,
        );
        assert_ne!(FORWARD, jump);
        assert_eq!(
            forward(&jump),
            Err("forward rule 10 has a verdict other than accept, drop or reject".into())
        );
    }

    #[test]
    fn the_rest_of_the_table_is_compared_whole() {
        // Masquerade on the TAP instead of the uplink; ICMP errors of any
        // kind to the TAP; no records of refused packets to the gateway;
        // the IPv6 refusal uncounted. These pass the order, grant and
        // counter checks and fail the comparison.
        for (from, to, error) in [
            (
                "{\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"oifname\"}}, \"right\": \"up0\"}}, {\"masquerade\": null}",
                "{\"match\": {\"op\": \"==\", \"left\": {\"meta\": {\"key\": \"oifname\"}}, \"right\": \"tap0\"}}, {\"masquerade\": null}",
                "postrouting rule 1 differs",
            ),
            (
                "{\"match\": {\"op\": \"==\", \"left\": {\"payload\": {\"protocol\": \"icmp\", \"field\": \"code\"}}, \"right\": 13}}, ",
                "",
                "output rule 2 differs",
            ),
            (
                "\"set\": \"@dropaddr4\"}}]}},\n  {\"rule\": {\"family\": \"inet\", \"table\": \"playpen\", \"chain\": \"input\"",
                "\"set\": \"@dropaddr6\"}}]}},\n  {\"rule\": {\"family\": \"inet\", \"table\": \"playpen\", \"chain\": \"input\"",
                "input rule 6 differs",
            ),
            (
                "\"right\": \"ipv6\"}}, {\"counter\": \"dropped\"}, {\"drop\": null}",
                "\"right\": \"ipv6\"}}, {\"drop\": null}",
                "forward rule 8 differs",
            ),
        ] {
            let altered = FORWARD.replacen(from, to, 1);
            assert_ne!(FORWARD, altered, "{from}");
            assert_eq!(forward(&altered), Err(error.into()), "{from}");
        }
    }
}
