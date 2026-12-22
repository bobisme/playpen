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
use playpen::lease::{Lease, Renewal, monotonic};
use playpen::netlink::put_lease;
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
        let json = load(&render_forward(&approval, &links(), false));
        let found = verify_forward(&json, &approval, &links(), false)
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

/// The leased gate as nft loaded it reads back, with its set empty; and a
/// gate with a lease and one without are not taken for each other, nor one
/// whose lease is held already, or comes after an accept.
#[test]
fn readback_of_a_leased_gate() {
    require_nft!();
    let approval = approval(
        &["198.51.100.7:8000/tcp", "192.0.2.0/30:8000-8002/udp"],
        Some("2026-12-01T12:34:56Z"),
    );
    let text = render_forward(&approval, &links(), true);
    let json = load(&text);
    let found = verify_forward(&json, &approval, &links(), true).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(found.grants, [0, 1]);
    check_accepts(&json, &approval).unwrap_or_else(|e| panic!("{e}"));
    let why = |json: &str, leased| {
        verify_forward(json, &approval, &links(), leased).expect_err("not the gate asked for")
    };
    assert!(why(&json, false).contains("lapsed") || why(&json, false).contains("differ"));
    let plain = load(&render_forward(&approval, &links(), false));
    assert!(why(&plain, true).contains("no lease rule"));
    let held = load(&text.replace(
        "\t\tflags timeout\n",
        "\t\tflags timeout\n\t\telements = { 0 timeout 1h }\n",
    ));
    assert!(why(&held, true).contains("the lease set is not empty"));
    // Each direction's rule, moved behind the accepts.
    for rule in [
        "\t\tiifname \"tap0\" meta mark != @lease counter name \"lapsed\" drop\n",
        "\t\toifname \"tap0\" meta mark != @lease drop\n",
    ] {
        let end = "\t}\n\tchain input {\n";
        assert!(text.contains(rule) && text.contains(end));
        let late = text.replace(rule, "").replace(end, &format!("{rule}{end}"));
        let e = why(&load(&late), true);
        assert!(e.contains("comes before the lease rule"), "{e}");
    }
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
                let json = load(&render_forward(&approval, &links, false));
                let found = verify_forward(&json, &approval, &links, false)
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
    let found =
        verify_forward(&before, &approval, &links(), false).unwrap_or_else(|e| panic!("{e}"));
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
    write(&rules, &render_forward(approval, &links(), false), 0o644);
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
        write(&rules, &render_forward(&approval, &links(), false), 0o644);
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

/// After [`SETUP`]: a UDP packet every millisecond from the guest to the
/// remote end, each with the time it was sent, and one TCP connection on
/// which both ends send every millisecond, while the gateway drives the
/// lease. `$T` is this test binary.
const LEASE: &str = r#"export OUT RULES
ROLE=receive nsenter -t "$R" -n "$T" --exact lease_roles --ignored >/dev/null 2>&1 &
A=$!
ROLE=send nsenter -t "$G" -n "$T" --exact lease_roles --ignored >/dev/null 2>&1 &
B=$!
ROLE=accept nsenter -t "$R" -n "$T" --exact lease_roles --ignored >/dev/null 2>&1 &
C=$!
ROLE=connect nsenter -t "$G" -n "$T" --exact lease_roles --ignored >/dev/null 2>&1 &
D=$!
trap 'kill $G $R $A $B $C $D 2>/dev/null || true' EXIT
ROLE=drive timeout -s KILL 50 "$T" --exact lease_roles --ignored --nocapture
"#;

/// nft in the gateway's namespace.
fn nft(args: &[&str]) -> String {
    let out = Command::new("nft")
        .env("TZ", "UTC0")
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("nft: {e}"));
    assert!(out.status.success(), "nft {args:?}: {}", text(&out.stderr));
    text(&out.stdout)
}

fn listing() -> String {
    nft(&["--json", "list", "table", "inet", "playpen"])
}

const MS: u64 = 1_000_000;

fn pause(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

/// Stops this whole process for `ms`, as a signal from outside would.
fn stop_for(ms: u64) {
    let me = std::process::id();
    let mut waker = Command::new("sh")
        .args([
            "-c",
            &format!("sleep {}.{:03}; kill -CONT {me}", ms / 1000, ms % 1000),
        ])
        .spawn()
        .unwrap_or_else(|e| panic!("{e}"));
    nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP).unwrap_or_else(|e| panic!("{e}"));
    let _ = waker.wait();
}

/// The gate loaded afresh, and its lease.
struct Gate {
    lease: Lease,
    /// Before each send in turn: stopped for so many milliseconds.
    stops: Vec<u64>,
    sends: usize,
}

impl Gate {
    fn load(rules: &str) -> Self {
        nft(&["-f", rules]);
        Self {
            lease: Lease::default(),
            stops: Vec::new(),
            sends: 0,
        }
    }

    fn renew(&mut self, end: u64) -> Renewal {
        let (stops, sends) = (&self.stops, &mut self.sends);
        self.lease.renew(end, monotonic, |ms, replace| {
            if let Some(&ms) = stops.get(*sends) {
                stop_for(ms);
            }
            *sends += 1;
            put_lease(ms, replace)
        })
    }
}

/// When each packet that arrived from `from` on had been sent.
fn arrived(out: &str, from: u64) -> Vec<u64> {
    std::fs::read_to_string(Path::new(out).join("arrived"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .filter(|at| *at >= from)
        .collect()
}

/// The last packet that passed, against the lease's `end`: never past the
/// margin, and not long before it either.
fn ended_at(out: &str, end: u64, what: &str) {
    while monotonic() < end + 400 * MS {
        pause(20);
    }
    let last = arrived(out, 0).last().copied().unwrap_or(0);
    let late = (i128::from(last) - i128::from(end)) / i128::from(MS);
    println!("OBS {what}: the last packet {late} ms after the lease's end");
    assert!((-500..=100).contains(&late), "{what}: {late} ms");
    let last = received(out, UDP_BACK, 0).last().copied().unwrap_or(0);
    let late = (i128::from(last) - i128::from(end)) / i128::from(MS);
    println!("OBS {what}: the last to the guest {late} ms after the lease's end");
    assert!(
        (-500..=100).contains(&late),
        "{what}, to the guest: {late} ms"
    );
}

/// What reaches the guest of the UDP flow: the remote end sends every
/// millisecond on its own once it knows the guest, whether or not the
/// guest's packets still come. So this shows the return direction's rule;
/// the TCP connection does not, for it stops both ways when either is shut.
const UDP_BACK: &str = "udp-at-guest";

/// Both directions of the TCP connection, by the file of who received.
const TCP: [&str; 2] = ["tcp-at-remote", "tcp-at-guest"];

/// When each piece that `who` received from `from` on had come.
fn received(out: &str, who: &str, from: u64) -> Vec<u64> {
    std::fs::read_to_string(Path::new(out).join(who))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .filter(|at| *at >= from)
        .collect()
}

/// Notes when each packet came.
fn note(socket: &std::net::UdpSocket, out: &str, who: &str) {
    let mut log = std::fs::File::create(Path::new(out).join(who)).unwrap_or_else(|e| panic!("{e}"));
    let mut buf = [0; 64];
    loop {
        // An ICMP error to what was sent is not the end of it.
        if socket.recv(&mut buf).is_ok() {
            writeln!(log, "{}", monotonic()).unwrap_or_else(|e| panic!("{e}"));
        }
    }
}

/// One end of the TCP connection: sends every millisecond, and notes when
/// anything came.
fn exchange(stream: std::net::TcpStream, out: &str, who: &str) {
    stream.set_nodelay(true).unwrap_or_else(|e| panic!("{e}"));
    let mut sender = stream.try_clone().unwrap_or_else(|e| panic!("{e}"));
    std::thread::spawn(move || {
        while sender.write_all(b"x").is_ok() {
            pause(1);
        }
    });
    let mut stream = stream;
    let mut log = std::fs::File::create(Path::new(out).join(who)).unwrap_or_else(|e| panic!("{e}"));
    let mut buf = [0; 4096];
    while std::io::Read::read(&mut stream, &mut buf).is_ok_and(|n| n > 0) {
        writeln!(log, "{}", monotonic()).unwrap_or_else(|e| panic!("{e}"));
    }
}

fn drive(rules: &str, out: &str) {
    let lapsed = || counter(&listing(), "lapsed").expect("the lapsed counter");
    // Closed until the grant, and counted.
    let mut gate = Gate::load(rules);
    std::fs::write(Path::new(out).join("gated"), "").unwrap_or_else(|e| panic!("{e}"));
    let from = monotonic();
    pause(400);
    assert!(lapsed() > 0, "no packet was refused: is anything sent?");
    assert_eq!(arrived(out, from), [0; 0], "before the grant");
    // Renewed over and over, nothing is dropped.
    assert_eq!(gate.renew(monotonic() + 1900 * MS), Renewal::Held);
    // The connection opens, once the lease lets it.
    let until = monotonic() + 10_000 * MS;
    while TCP.iter().any(|who| received(out, who, 0).is_empty()) {
        assert!(monotonic() < until, "no TCP connection");
        assert_eq!(gate.renew(monotonic() + 1900 * MS), Renewal::Held);
        pause(5);
    }
    let (before, from) = (lapsed(), monotonic());
    let mut end = 0;
    for _ in 0..200 {
        end = monotonic() + 2000 * MS;
        assert_eq!(gate.renew(end), Renewal::Held);
        pause(5);
    }
    assert_eq!(lapsed(), before, "dropped while the lease was renewed");
    let passed = arrived(out, from).len();
    println!("OBS renewals: 200, {passed} packets passed, none refused");
    assert!(passed > 200, "{passed}");
    for who in [TCP[0], TCP[1], UDP_BACK] {
        let n = received(out, who, from).len();
        println!("OBS renewals: {n} pieces, {who}");
        assert!(n > 200, "{who}: {n}");
    }
    // One element: the run's mark, with the timeout sent.
    let set = nft(&["--json", "list", "set", "inet", "playpen", "lease"]);
    let set: Value = serde_json::from_str(&set).unwrap_or_else(|e| panic!("{e}"));
    let elements = set["nftables"][1]["set"]["elem"].as_array().cloned();
    let elements = elements.unwrap_or_default();
    assert_eq!(elements.len(), 1, "{set}");
    assert_eq!(elements[0]["elem"]["val"], 0, "{set}");
    // nft lists whole seconds: 2 s less the time to the send.
    let timeout = elements[0]["elem"]["timeout"].as_u64();
    assert!(matches!(timeout, Some(1 | 2)), "{set}");
    ended_at(out, end, "not renewed");
    // The open connection too, each way: by when a piece came, as TCP sends
    // again what was lost.
    for who in TCP {
        let last = received(out, who, 0).last().copied().unwrap_or(0);
        let late = (i128::from(last) - i128::from(end)) / i128::from(MS);
        println!("OBS not renewed, {who}: the last piece {late} ms after the lease's end");
        assert!((-500..=100).contains(&late), "{who}: {late} ms");
    }
    // Gone for good.
    let from = monotonic();
    assert_eq!(gate.renew(monotonic() + 1000 * MS), Renewal::Lapsed);
    pause(300);
    assert_eq!(arrived(out, from), [0; 0], "after the lapse");
    for who in [TCP[0], TCP[1], UDP_BACK] {
        assert_eq!(received(out, who, from), [0; 0], "after the lapse: {who}");
    }

    // Stopped between the clock and the send: corrected, on time.
    for (stops, sends) in [(vec![0, 300], 3), (vec![0, 300, 300, 300], 5)] {
        let mut gate = Gate::load(rules);
        gate.stops = stops;
        assert_eq!(gate.renew(monotonic() + 2500 * MS), Renewal::Held);
        let end = monotonic() + 3000 * MS;
        let got = gate.renew(end);
        assert_eq!(got, Renewal::Held, "{:?}", gate.stops);
        assert_eq!(gate.sends, sends, "{:?}", gate.stops);
        ended_at(out, end, &format!("stopped {:?}", gate.stops));
    }
    // Each time: given up. And past the older end: refused, nothing added.
    let mut gate = Gate::load(rules);
    gate.stops = vec![0, 300, 300, 300, 300];
    assert_eq!(gate.renew(monotonic() + 2500 * MS), Renewal::Held);
    let got = gate.renew(monotonic() + 3000 * MS);
    assert!(matches!(got, Renewal::Cut(_)), "{got:?}");
    let mut gate = Gate::load(rules);
    gate.stops = vec![0, 1200];
    let end = monotonic() + 800 * MS;
    assert_eq!(gate.renew(end), Renewal::Held);
    assert_eq!(gate.renew(monotonic() + 3000 * MS), Renewal::Lapsed);
    ended_at(out, end, "stopped past the older end");

    // playpen's own cut beats the lease, in a race too.
    for round in 0..20 {
        let mut gate = Gate::load(rules);
        assert_eq!(gate.renew(monotonic() + 5000 * MS), Renewal::Held);
        let done = std::sync::atomic::AtomicBool::new(false);
        let cut = std::thread::scope(|s| {
            let gate = &mut gate;
            let renewing = s.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    assert_eq!(gate.renew(monotonic() + 5000 * MS), Renewal::Held);
                }
            });
            pause(5);
            let limit = std::time::Duration::from_secs(5);
            playpen::sandbox::close_egress_within(Path::new("nft"), limit)
                .unwrap_or_else(|e| panic!("{e}"));
            let cut = monotonic();
            pause(60);
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            renewing.join().unwrap_or_else(|_| panic!("renewing"));
            cut
        });
        // A packet sent just after may have been stamped before its send.
        let after = arrived(out, cut);
        assert_eq!(after, [0; 0], "round {round}: passed after the cut");
        // By when it came: one on its way as the cut was made may be late.
        let after = received(out, UDP_BACK, cut + 20 * MS);
        assert_eq!(after, [0; 0], "round {round}: to the guest after the cut");
        assert!(counter(&listing(), "cut").is_some_and(|n| n > 0));
    }
}

/// One of the processes of [`the_lease_on_a_real_gate`].
#[test]
#[ignore = "a helper process of the_lease_on_a_real_gate"]
fn lease_roles() {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let out = var("OUT");
    let role = var("ROLE");
    // Nothing of the guest's before the gate is loaded: a flow opened with
    // no table is not masqueraded, and the gate then cuts it off for good.
    while matches!(role.as_str(), "send" | "connect") && !Path::new(&out).join("gated").exists() {
        pause(5);
    }
    match role.as_str() {
        "send" => {
            let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap_or_else(|e| panic!("{e}"));
            let back = socket.try_clone().unwrap_or_else(|e| panic!("{e}"));
            std::thread::spawn(move || note(&back, &out, UDP_BACK));
            loop {
                let _ = socket.send_to(&monotonic().to_ne_bytes(), "198.51.100.7:8000");
                pause(1);
            }
        }
        "receive" => {
            let socket =
                std::net::UdpSocket::bind("198.51.100.7:8000").unwrap_or_else(|e| panic!("{e}"));
            let mut log = std::fs::File::create(Path::new(&out).join("arrived"))
                .unwrap_or_else(|e| panic!("{e}"));
            let mut buf = [0; 8];
            let mut answering = false;
            while let Ok((_, guest)) = socket.recv_from(&mut buf) {
                writeln!(log, "{}", u64::from_ne_bytes(buf)).unwrap_or_else(|e| panic!("{e}"));
                if !answering {
                    answering = true;
                    let back = socket.try_clone().unwrap_or_else(|e| panic!("{e}"));
                    std::thread::spawn(move || {
                        loop {
                            let _ = back.send_to(b"back", guest);
                            pause(1);
                        }
                    });
                }
            }
        }
        "accept" => {
            let listener =
                std::net::TcpListener::bind("198.51.100.7:8001").unwrap_or_else(|e| panic!("{e}"));
            let (stream, _) = listener.accept().unwrap_or_else(|e| panic!("{e}"));
            exchange(stream, &out, TCP[0]);
        }
        "connect" => {
            let to = SocketAddr::from(([198, 51, 100, 7], 8001));
            let patience = std::time::Duration::from_millis(100);
            loop {
                match std::net::TcpStream::connect_timeout(&to, patience) {
                    Ok(stream) => break exchange(stream, &out, TCP[1]),
                    // Closed until the first grant.
                    Err(_) => pause(5),
                }
            }
        }
        "drive" => drive(&var("RULES"), &out),
        _ => {}
    }
}

/// The lease as playpen puts it, on the gate as nft loaded it, with a packet
/// every millisecond: closed until granted, open without a drop while
/// renewed, closed at its end and then for good; ending on time when the
/// renewing process is stopped (SIGSTOP) between its clock and its send; and
/// never undoing a cut, playpen's own. An open TCP connection ends with the
/// lease too, and so does what the remote end sends to the guest by itself.
#[test]
fn the_lease_on_a_real_gate() {
    if let Some(why) = topology_skip_reason() {
        eprintln!("SKIPPED: {why}");
        return;
    }
    let dir = tmpdir("lease");
    let script = dir.join("lease.sh");
    write(
        &script,
        &format!("#!/bin/sh\nset -eu\nT=\"$1\"; RULES=\"$2\"; OUT=\"$3\"\n{SETUP}{LEASE}"),
        0o755,
    );
    let rules = dir.join("gate.nft");
    let approval = approval(&["198.51.100.7:8000/udp", "198.51.100.7:8001/tcp"], None);
    write(&rules, &render_forward(&approval, &links(), true), 0o644);
    let out = Command::new("unshare")
        .args(["--user", "--map-root-user", "--net"])
        .arg(&script)
        .arg(std::env::current_exe().unwrap_or_else(|e| panic!("{e}")))
        .arg(&rules)
        .arg(&dir)
        .output()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let said = text(&out.stdout);
    for line in said.lines().filter(|l| l.contains("OBS ")) {
        println!("{line}");
    }
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{}: {said}\n{}",
        out.status,
        text(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
