//! The forward gate (docs/sandbox-plan.md 11.1 and 14.18; bn-1vnc) loaded
//! by the real `nft`.
//!
//! Each ruleset is loaded into a throwaway user and network namespace
//! (`unshare --user --map-root-user --net`) and listed back as JSON, as the
//! recorded fixtures in `tests/fixtures/nft` were. The property test loads
//! the gate for random approvals and reads it back.
//!
//! The traffic test builds a guest and a remote end in two more network
//! namespaces inside that one, joined to it by veth pairs named as the gate
//! expects (`tap0` to the guest, `up0` to the remote end), and sends TCP
//! connections from the guest. Nothing leaves the machine. Whether each one
//! should pass is decided independently of the ruleset, by the observer's
//! judge of the run's network authority (`observer::judge::Network`).

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use playpen::approval::{AllowRule, Approval, EndsAt, Net, Ports, Proto, parse_allow};
use playpen::observer::judge::{
    Authorized, Effect, Files, Judge, Network, Outcome, Record, StreamPeer,
};
use playpen::ruleset::{Coverage, ForwardLinks, parse_counters, render_forward, verify_forward};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use serde_json::Value;

mod common;

/// Loads `text` with nft in a fresh namespace and lists the table.
const LOAD: &str = "nft -f - && TZ=UTC0 nft --json list table inet playpen";

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Why nft cannot be run in a namespace here, if it cannot.
fn skip_reason() -> Option<String> {
    let ok = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "nft",
            "list",
            "ruleset",
        ])
        .output()
        .is_ok_and(|o| o.status.success());
    (!ok).then(|| "cannot run nft in a user and network namespace (unshare, nft)".into())
}

macro_rules! require_nft {
    () => {
        if let Some(why) = skip_reason() {
            eprintln!("SKIPPED: {why}");
            return;
        }
    };
}

/// The JSON listing of `ruleset` as nft loaded it.
fn load(ruleset: &str) -> String {
    let mut child = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net", "sh", "-c", LOAD])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(ruleset.as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        out.status.success(),
        "nft refused the ruleset: {}\n{ruleset}",
        text(&out.stderr)
    );
    text(&out.stdout)
}

fn links() -> ForwardLinks {
    ForwardLinks::new("tap0", "up0").expect("valid names")
}

fn approval(specs: &[&str], end: Option<&str>) -> Approval {
    Approval::new(
        specs
            .iter()
            .map(|s| parse_allow(s).unwrap_or_else(|e| panic!("{e}")))
            .collect(),
        end.map(|e| EndsAt::parse(e).unwrap_or_else(|e| panic!("{e}"))),
    )
}

fn indices(approval: &Approval, v4: bool) -> Vec<usize> {
    approval
        .rules()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.net.addr().is_ipv4() == v4)
        .map(|(i, _)| i)
        .collect()
}

/// The rules of `chain` in an nft listing.
fn chain_rules<'a>(listing: &'a Value, chain: &str) -> Vec<&'a Vec<Value>> {
    listing["nftables"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|item| item.get("rule"))
        .filter(|rule| rule["chain"] == chain)
        .filter_map(|rule| rule["expr"].as_array())
        .collect()
}

/// Checks the listing of the gate for `approval` without the readback: the
/// forward chain has one accept per IPv4 grant from `tap0` to `up0` with
/// that grant's own counter, and one per IPv4 grant to `tap0` for
/// established or related traffic whose original destination in conntrack
/// is the grant's address; no other accept, and none by state alone.
fn check_accepts(json: &str, approval: &Approval) -> Result<(), String> {
    let listing: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let matches = |expr: &[Value], key: &str, name: &str| {
        expr.iter()
            .any(|e| e["match"]["left"]["meta"]["key"] == key && e["match"]["right"] == name)
    };
    let mut counters = Vec::new();
    let mut replies = Vec::new();
    for expr in chain_rules(&listing, "forward") {
        if !expr.iter().any(|e| e.get("accept").is_some()) {
            continue;
        }
        if matches(expr, "oifname", "tap0") {
            let state = expr
                .iter()
                .any(|e| e["match"]["left"]["ct"]["key"] == "state");
            let original = expr.iter().find(|e| {
                e["match"]["op"] == "=="
                    && e["match"]["left"]["ct"]
                        == serde_json::json!({"key": "ip daddr", "dir": "original"})
            });
            match (state, original) {
                (true, Some(m)) => replies.push(m["match"]["right"].clone()),
                _ => return Err(format!("an accept to tap0 not bound to a grant: {expr:?}")),
            }
            continue;
        }
        if !matches(expr, "iifname", "tap0") || !matches(expr, "oifname", "up0") {
            return Err(format!("an accept not from tap0 to up0: {expr:?}"));
        }
        let names: Vec<&str> = expr.iter().filter_map(|e| e["counter"].as_str()).collect();
        match names.as_slice() {
            [name] => counters.push((*name).to_owned()),
            _ => return Err(format!("an accept without one counter: {expr:?}")),
        }
    }
    let want: Vec<String> = indices(approval, true)
        .into_iter()
        .map(|i| format!("grant_{}", i + 1))
        .collect();
    let addresses: Vec<String> = indices(approval, true)
        .into_iter()
        .map(|i| {
            let net = approval.rules()[i].net;
            if net.prefix() == 32 {
                format!("{:?}", net.addr().to_string())
            } else {
                format!(
                    "{{\"prefix\":{{\"addr\":{:?},\"len\":{}}}}}",
                    net.addr().to_string(),
                    net.prefix()
                )
            }
        })
        .collect();
    let replies: Vec<String> = replies.iter().map(Value::to_string).collect();
    if counters != want || replies != addresses {
        return Err(format!(
            "grant counters {counters:?}, want {want:?}; reply destinations {replies:?}, want {addresses:?}"
        ));
    }
    Ok(())
}

#[test]
fn readback_of_the_rendered_gate_passes() {
    require_nft!();
    for (specs, end) in [
        (&[][..], None),
        (&["198.51.100.7:8000/tcp"][..], None),
        (
            &[
                "198.51.100.7:8000/tcp",
                "192.0.2.0/30:8000-8002/udp",
                "192.0.2.4/30:53/udp",
                "[2001:db8::7]:8000/tcp",
            ][..],
            Some("2026-12-01T12:34:56Z"),
        ),
        (
            &["[2001:db8::/64]:443/tcp"][..],
            Some("2030-01-01T00:00:00.5+02:00"),
        ),
    ] {
        let approval = approval(specs, end);
        let json = load(&render_forward(&approval, &links()));
        let found = verify_forward(&json, &approval, &links())
            .unwrap_or_else(|e| panic!("{specs:?} {end:?}: {e}"));
        assert_eq!(found.ipv4, Coverage::Assessed);
        assert_eq!(found.ipv6, Coverage::NotAssessed);
        assert_eq!(found.grants, indices(&approval, true), "{specs:?}");
        assert_eq!(found.withheld, indices(&approval, false), "{specs:?}");
        check_accepts(&json, &approval).unwrap_or_else(|e| panic!("{specs:?}: {e}"));
    }
}

fn generated_rule() -> impl Strategy<Value = AllowRule> {
    (
        any::<bool>(),
        any::<bool>(),
        0_u8..6,
        any::<u32>(),
        1_u16..=u16::MAX,
        1_u16..=u16::MAX,
        any::<bool>(),
    )
        .prop_map(|(v6, udp, depth, bits, a, b, single_port)| {
            let host_bits = [8, 7, 4, 2, 1, 0][usize::from(depth)];
            let host = ((bits & 255) >> host_bits << host_bits).to_le_bytes()[0];
            let (addr, prefix) = if v6 {
                (
                    IpAddr::from((0x2001_0db8_u128 << 96 | u128::from(host)).to_be_bytes()),
                    128 - host_bits,
                )
            } else {
                (IpAddr::from([192, 0, 2, host]), 32 - host_bits)
            };
            AllowRule {
                net: Net::new(addr, prefix).expect("canonical documentation network"),
                ports: Ports::new(a.min(b), if single_port { a.min(b) } else { a.max(b) })
                    .expect("ordered nonzero ports"),
                proto: if udp { Proto::Udp } else { Proto::Tcp },
            }
        })
}

fn generated_approval() -> impl Strategy<Value = Approval> {
    (
        proptest::collection::vec(generated_rule(), 0..7),
        proptest::option::of(0_i64..4_000_000_000),
    )
        .prop_map(|(rules, end)| {
            let end = end.map(|s| {
                let at = time::OffsetDateTime::from_unix_timestamp(s).expect("in range");
                EndsAt::parse(
                    &at.format(&time::format_description::well_known::Rfc3339)
                        .expect("formats"),
                )
                .expect("valid end")
            });
            Approval::new(rules, end)
        })
}

fn generated_links() -> impl Strategy<Value = ForwardLinks> {
    ("[a-z][a-z0-9._-]{0,14}", "[a-z][a-z0-9._-]{0,14}")
        .prop_filter_map("two names the gate takes", |(tap, uplink)| {
            ForwardLinks::new(&tap, &uplink).ok()
        })
}

/// For random valid approvals and interface names, the readback of the
/// rendered gate as nft loaded it passes, and every accept maps to a grant.
#[test]
fn readback_of_any_rendered_gate_passes() {
    require_nft!();
    let mut runner = TestRunner::new(Config {
        cases: 64,
        ..Config::default()
    });
    runner
        .run(
            &(generated_approval(), generated_links()),
            |(approval, links)| {
                let json = load(&render_forward(&approval, &links));
                let found = verify_forward(&json, &approval, &links)
                    .map_err(|e| TestCaseError::fail(format!("readback: {e}")))?;
                prop_assert_eq!(&found.grants, &indices(&approval, true));
                prop_assert_eq!(&found.withheld, &indices(&approval, false));
                let renamed = json
                    .replace(&format!("\"{}\"", links.tap().as_str()), "\"tap0\"")
                    .replace(&format!("\"{}\"", links.uplink().as_str()), "\"up0\"");
                check_accepts(&renamed, &approval).map_err(TestCaseError::fail)?;
                Ok(())
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
}

/// As mapped root in the gateway's namespace: builds the guest and the
/// remote end, loads the gate, starts a listener on the remote end (and on
/// the gateway) for each target, sends from the guest, and lists the table.
/// Builds the guest (`$G`) and the remote end (`$R`) as network namespaces
/// inside the gateway's, as mapped root there. No table is loaded.
const SETUP: &str = r#"unshare --net sleep 60 &
G=$!
unshare --net sleep 60 &
R=$!
trap 'kill $G $R 2>/dev/null || true' EXIT
# The namespaces exist once their sleep runs in them.
n=0
until [ "$(readlink /proc/$G/ns/net)" != "$(readlink /proc/self/ns/net)" ] &&
      [ "$(readlink /proc/$R/ns/net)" != "$(readlink /proc/self/ns/net)" ]; do
  n=$((n+1)); [ $n -lt 200 ] || exit 3; sleep 0.01
done
ip link set lo up
ip link add tap0 type veth peer name eth0 netns "$G"
ip link add up0 type veth peer name eth0 netns "$R"
ip addr add 10.0.2.1/24 dev tap0
ip -6 addr add fd00::1/64 dev tap0 nodad
ip addr add 198.51.100.1/24 dev up0
ip -6 addr add 2001:db8::1/64 dev up0 nodad
ip link set tap0 up
ip link set up0 up
# Both families forwarded by the kernel: only the gate refuses IPv6.
echo 1 > /proc/sys/net/ipv4/ip_forward
echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
nsenter -t "$G" -n ip link set lo up
nsenter -t "$G" -n ip addr add 10.0.2.2/24 dev eth0
nsenter -t "$G" -n ip -6 addr add fd00::2/64 dev eth0 nodad
nsenter -t "$G" -n ip link set eth0 up
nsenter -t "$G" -n ip route add default via 10.0.2.1
nsenter -t "$G" -n ip -6 route add default via fd00::1
# The gate refuses the guest's neighbour solicitations to the gateway, so
# the guest is given the gateway's address: its IPv6 then reaches the
# forward chain.
MAC=$(ip -o link show tap0 | sed -n 's|.*link/ether \([0-9a-f:]*\) .*|\1|p')
nsenter -t "$G" -n ip -6 neigh add fd00::1 lladdr "$MAC" dev eth0
nsenter -t "$R" -n ip link set lo up
nsenter -t "$R" -n ip addr add 198.51.100.7/24 dev eth0
nsenter -t "$R" -n ip addr add 198.51.100.8/24 dev eth0
nsenter -t "$R" -n ip -6 addr add 2001:db8::7/64 dev eth0 nodad
nsenter -t "$R" -n ip link set eth0 up
nsenter -t "$R" -n ip -6 route add fd00::/64 via 2001:db8::1
# Flows opened with no table loaded are not masqueraded.
nsenter -t "$R" -n ip route add 10.0.2.0/24 via 198.51.100.1
"#;

/// As mapped root in the gateway's namespace, after [`SETUP`]: loads the
/// gate, starts a listener on the remote end (and on the gateway) for each
/// target, sends from the guest, and lists the table.
const TRAFFIC: &str = r#"nft -f "$RULES"
TZ=UTC0 nft --json list table inet playpen >"$OUT/before.json"
i=0
LISTENERS=""
for t in "$@"; do
  i=$((i+1))
  case "$t" in
    10.0.2.1:*) "$BIN" probe listen "$t" --ms 20000 >"$OUT/listen$i" & ;;
    *) nsenter -t "$R" -n "$BIN" probe listen "$t" --ms 20000 >"$OUT/listen$i" & ;;
  esac
  LISTENERS="$LISTENERS $!"
  n=0
  until grep -q listening "$OUT/listen$i"; do n=$((n+1)); [ $n -lt 500 ] || exit 4; sleep 0.01; done
done
TRIES=""
for t in "$@"; do TRIES="$TRIES --try $t"; done
# shellcheck disable=SC2086
nsenter -t "$G" -n "$BIN" probe reach $TRIES >"$OUT/reach"
TZ=UTC0 nft --json list table inet playpen >"$OUT/after.json"
sleep 0.2
kill $LISTENERS
"#;

/// A table that lets every flow through and has conntrack track it, with
/// the gate's masquerade: a gate with wider grants, loaded before.
const OPEN: &str = "table inet playpen {
\tchain forward {
\t\ttype filter hook forward priority filter; policy accept;
\t\tct state established,related accept
\t}
\tchain postrouting {
\t\ttype nat hook postrouting priority srcnat; policy accept;
\t\toifname \"up0\" masquerade
\t}
}
";

/// After [`SETUP`]: loads [`OPEN`], opens a TCP flow from the guest to
/// each target and waits until each has carried 3 lines, then loads the
/// gate over it (and with `CUT=cut` closes the cut), and lets the flows go
/// on sending for 1.5 s.
const FLOWS: &str = r#"nft -f "$OPEN"
: >"$OUT/server.log"
nsenter -t "$R" -n python3 "$PEERS" serve "$OUT/server.log" "$@" &
S=$!
trap 'kill $G $R $S ${C:-} 2>/dev/null || true' EXIT
n=0
until [ "$(grep -c listening "$OUT/server.log" || true)" -ge $# ]; do
  n=$((n+1)); [ $n -lt 500 ] || exit 4; sleep 0.01
done
nsenter -t "$G" -n python3 "$PEERS" send "$OUT/client.log" "$@" &
C=$!
for t in "$@"; do
  n=0
  until [ "$(grep -cF "\"to\": \"$t\"" "$OUT/server.log" || true)" -ge 3 ]; do
    n=$((n+1)); [ $n -lt 500 ] || exit 5; sleep 0.01
  done
done
date +%s%N >"$OUT/load_start"
nft -f "$RULES"
if [ "$CUT" = cut ]; then nft add element inet playpen cut '{ 0 }'; fi
date +%s%N >"$OUT/loaded"
sleep 1.5
TZ=UTC0 nft --json list table inet playpen >"$OUT/after.json"
"#;

fn tmpdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("forward-gate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    dir
}

fn write(path: &Path, body: &str, mode: u32) {
    std::fs::write(path, body).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|e| panic!("{e}"));
}

/// Why the topology cannot be built here, if it cannot.
fn topology_skip_reason() -> Option<String> {
    if let Some(why) = skip_reason() {
        return Some(why);
    }
    let ok = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "ip",
            "link",
            "add",
            "a0",
            "type",
            "veth",
            "peer",
            "name",
            "b0",
        ])
        .output()
        .is_ok_and(|o| o.status.success());
    (!ok).then(|| "cannot make a veth pair in a user and network namespace (unshare, ip)".into())
}

/// The judge's decision on a TCP connection from the guest to `dest`.
fn judged(judge: &mut Judge, dest: SocketAddr) -> Outcome {
    let effect = Effect::StreamSend {
        peer: Some(StreamPeer::Inet(dest)),
        netns: Some(1),
        result: 1,
    };
    judge.judge(&Record { time: 1, effect })[0].outcome
}

/// An approved destination passes the gate, and refused ones are counted
/// dropped; the judge's network rules decide which is which. The IPv6
/// destination is approved, and the gate refuses and counts it: IPv6 is
/// not forwarded in this preview, and the readback says `not_assessed`.
#[test]
fn approved_traffic_passes_and_refused_traffic_is_counted() {
    if let Some(why) = topology_skip_reason() {
        eprintln!("SKIPPED: {why}");
        return;
    }
    let approval = approval(&["198.51.100.7:8000/tcp", "[2001:db8::7]:8000/tcp"], None);
    let targets = [
        "198.51.100.7:8000",
        "198.51.100.7:8001",
        "198.51.100.8:8000",
        "10.0.2.1:8000",
        "[2001:db8::7]:8000",
    ];
    let dir = run_topology(&approval, &targets);
    let reach: Vec<Value> = std::fs::read_to_string(dir.join("reach"))
        .unwrap_or_else(|e| panic!("{e}"))
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
        .collect();
    assert_eq!(reach.len(), targets.len(), "{reach:?}");
    let mut judge = Judge::new(
        Authorized {
            files: Files::default(),
            network: Network::new(approval.clone(), 1, None).expect("no end"),
            cgroups: Vec::new(),
            spend: playpen::observer::judge::Spend::default(),
        },
        0,
    );
    let after = std::fs::read_to_string(dir.join("after.json")).unwrap_or_else(|e| panic!("{e}"));
    let drops = parse_counters(&after).unwrap_or_else(|e| panic!("{e}"));
    for (i, target) in targets.iter().enumerate() {
        let dest: SocketAddr = target.parse().unwrap_or_else(|e| panic!("{e}"));
        let reached = reach[i]["reached"] == true;
        let listened = std::fs::read_to_string(dir.join(format!("listen{}", i + 1)))
            .unwrap_or_else(|e| panic!("{e}"));
        let accepted: Vec<&str> = listened
            .lines()
            .filter(|l| l.contains("accepted"))
            .collect();
        let outcome = judged(&mut judge, dest);
        let counted = drops
            .destinations
            .iter()
            .find(|d| {
                d.address == dest.ip().to_string()
                    && d.protocol == "tcp"
                    && d.port == Some(dest.port())
            })
            .map_or(0, |d| d.packets);
        println!(
            "{target}: judge {outcome:?}, reached {reached}, listener {accepted:?}, counted {counted} ({})",
            reach[i]
        );
        if dest.is_ipv4() {
            // The judge is the oracle for IPv4.
            assert_eq!(reached, outcome == Outcome::Permitted, "{target}");
        } else {
            // Approved, but not forwarded in this preview.
            assert_eq!(outcome, Outcome::Permitted, "{target}");
            assert!(!reached, "{target}");
        }
        if reached {
            // The remote end saw it, from the uplink's address.
            assert_eq!(accepted.len(), 1, "{target}: {listened}");
            assert!(
                accepted[0].contains("198.51.100.1:"),
                "{target}: {listened}"
            );
            assert_eq!(counted, 0, "{target}");
        } else {
            assert!(accepted.is_empty(), "{target}: {listened}");
            assert!(counted > 0, "{target}: not counted in {drops:?}");
        }
    }
    assert!(counter(&after, "grant_1").is_some_and(|n| n > 0), "grant_1");
    assert_eq!(
        counter(&after, "grant_2"),
        None,
        "the IPv6 grant has no counter"
    );
    assert!(drops.packets > 0);
    // The gate read back as loaded, before the traffic.
    let before = std::fs::read_to_string(dir.join("before.json")).unwrap_or_else(|e| panic!("{e}"));
    let found = verify_forward(&before, &approval, &links()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(found.grants, [0]);
    assert_eq!(found.withheld, [1]);
    assert_eq!(found.ipv6, Coverage::NotAssessed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The packets of the counter `name` in a listing, if it has one.
fn counter(json: &str, name: &str) -> Option<u64> {
    let listing: Value = serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}"));
    listing["nftables"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|i| i.get("counter"))
        .find(|c| c["name"] == name)
        .and_then(|c| c["packets"].as_u64())
}

/// Runs [`SETUP`] and [`TRAFFIC`] with the gate for `approval` and a TCP listener and
/// try for each of `targets`; its directory, with what it wrote.
fn run_topology(approval: &Approval, targets: &[&str]) -> PathBuf {
    let dir = tmpdir("traffic");
    let script = dir.join("topology.sh");
    write(
        &script,
        &format!(
            "#!/bin/sh\nset -eu\nBIN=\"$1\"; RULES=\"$2\"; OUT=\"$3\"; shift 3\n{SETUP}{TRAFFIC}"
        ),
        0o755,
    );
    let rules = dir.join("gate.nft");
    write(&rules, &render_forward(approval, &links()), 0o644);
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net"])
        .arg(&script)
        .arg(common::bin())
        .arg(&rules)
        .arg(&dir)
        .args(targets.iter().map(|t| format!("{t}/tcp")))
        .output()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    assert!(
        out.status.success(),
        "topology failed ({}): {}",
        out.status,
        text(&out.stderr)
    );
    dir
}

/// What is in force when the gate is loaded over the flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Over {
    /// The gate alone.
    Gate,
    /// The gate with the cut closed.
    Cut,
    /// The gate for an approval that has ended.
    Expired,
}

/// The lines each target's listener got before the gate was loaded, and
/// after it was loaded plus 100 ms.
fn delivered(dir: &Path, targets: &[&str]) -> Vec<(usize, usize)> {
    let read = |name: &str| {
        std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let ns = |name: &str| -> u64 {
        read(name)
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("{name}: {e}"))
    };
    let (start, loaded) = (ns("load_start"), ns("loaded") + 100_000_000);
    let log: Vec<Value> = read("server.log")
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
        .collect();
    targets
        .iter()
        .map(|t| {
            let times: Vec<u64> = log
                .iter()
                .filter(|r| r["to"] == *t)
                .filter_map(|r| r["at_ns"].as_u64())
                .collect();
            (
                times.iter().filter(|&&at| at < start).count(),
                times.iter().filter(|&&at| at > loaded).count(),
            )
        })
        .collect()
}

/// Flows the guest opened under a wider table that conntrack tracked, before
/// the gate was loaded: to a granted
/// address, to an address no grant approves, and over IPv6 to an address
/// the approval grants but the gate does not forward. Once the gate is
/// loaded, conntrack still tracks all three as established, and only the
/// granted one goes on; the others are dropped and counted, and their
/// listeners get nothing more. With the cut closed or the approval ended,
/// none goes on.
#[test]
fn flows_opened_before_the_gate_pass_only_by_a_grant() {
    if let Some(why) = topology_skip_reason() {
        eprintln!("SKIPPED: {why}");
        return;
    }
    if !Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        eprintln!("SKIPPED: python3 is not installed");
        return;
    }
    let targets = [
        "198.51.100.7:8000",
        "198.51.100.8:8000",
        "[2001:db8::7]:8000",
    ];
    let peers = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/forward_flows.py");
    for over in [Over::Gate, Over::Cut, Over::Expired] {
        let end = (over == Over::Expired).then_some("2026-01-01T00:00:00Z");
        let approval = approval(&["198.51.100.7:8000/tcp", "[2001:db8::7]:8000/tcp"], end);
        let dir = tmpdir(&format!("flows-{over:?}"));
        let script = dir.join("flows.sh");
        write(
            &script,
            &format!(
                "#!/bin/sh\nset -eu\nRULES=\"$1\"; OUT=\"$2\"; PEERS=\"$3\"; CUT=\"$4\"; OPEN=\"$5\"; shift 5\n{SETUP}{FLOWS}"
            ),
            0o755,
        );
        let rules = dir.join("gate.nft");
        write(&rules, &render_forward(&approval, &links()), 0o644);
        let open = dir.join("open.nft");
        write(&open, OPEN, 0o644);
        let out = Command::new("unshare")
            .args(["--user", "--map-root-user", "--net"])
            .arg(&script)
            .arg(&rules)
            .arg(&dir)
            .arg(&peers)
            .arg(if over == Over::Cut { "cut" } else { "-" })
            .arg(&open)
            .args(targets)
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
        assert!(
            out.status.success(),
            "{over:?}: flows failed ({}): {}",
            out.status,
            text(&out.stderr)
        );
        let after =
            std::fs::read_to_string(dir.join("after.json")).unwrap_or_else(|e| panic!("{e}"));
        let drops = parse_counters(&after).unwrap_or_else(|e| panic!("{e}"));
        let rows: Vec<(&str, usize, usize, u64)> = targets
            .iter()
            .zip(delivered(&dir, &targets))
            .map(|(target, (before, later))| {
                let dest: SocketAddr = target.parse().unwrap_or_else(|e| panic!("{e}"));
                let counted = drops
                    .destinations
                    .iter()
                    .find(|d| d.address == dest.ip().to_string() && d.port == Some(dest.port()))
                    .map_or(0, |d| d.packets);
                println!(
                    "{over:?} {target}: {before} lines before the load, {later} after, {counted} counted dropped"
                );
                (*target, before, later, counted)
            })
            .collect();
        for (target, before, later, counted) in rows {
            assert!(
                before >= 3,
                "{over:?} {target}: the flow did not run before the load"
            );
            if over == Over::Gate && target == targets[0] {
                assert!(later > 0, "{over:?} {target}: the granted flow stopped");
            } else {
                assert_eq!(later, 0, "{over:?} {target}: delivered after the load");
            }
            if over == Over::Gate && target != targets[0] {
                assert!(counted > 0, "{over:?} {target}: not counted in {drops:?}");
            }
        }
        match over {
            Over::Gate => {}
            Over::Cut => assert!(counter(&after, "cut").is_some_and(|n| n > 0), "cut"),
            Over::Expired => assert!(counter(&after, "late").is_some_and(|n| n > 0), "late"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
