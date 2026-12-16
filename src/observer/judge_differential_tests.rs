//! The judge against `native`'s compiled Landlock and nftables rules for
//! the same request (docs/sandbox-plan.md 8.1, ADM-05; bn-3ov2).
//!
//! For each probe, an object in the run's root or a destination, the
//! judge's decision on an effect there is compared with what the compiled
//! rules allow. Unmutated, they agree everywhere. With the compiler's
//! output widened one rule at a time, they disagree, and at every
//! disagreement the judge reports the effect as a violation. A judge that
//! took its policy from the compiled rules agrees with the widened compiler
//! and catches nothing; the last tests show that it would.
//!
//! The kernel identities stand in for what the launcher finds in the run's
//! mount namespace: the mount table below follows `crate::root`'s layout,
//! with each top directory of a non-merged host bound on its own.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use super::judge::{
    Access, Authorized, CgroupGrant, Effect, FileRef, Files, Identity, Judge, MetaOp,
    NativeRequest, Network, ObjectId, Outcome, Place, PlaceKind, Record, StreamPeer, UnixPeer,
    WriteOp, native_places,
};
use crate::approval::{Approval, Proto, parse_allow};

const HOME: &str = "/home/user";
const GRANT: &str = "/srv/grant";
const WORKSPACE: &str = "/work";
const EXPOSED: &str = "/run/ext/agent.sock";
const NETNS: u64 = 4_026_532_000;
const HOST_FS: u64 = 100;
const DEVTMPFS: u64 = 101;

/// One mount of the run's root: where, its superblock, its mount ID, and
/// for a device node its device number.
struct Mount {
    at: &'static str,
    sb: u64,
    id: u64,
    rdev: Option<u64>,
    run_fs: bool,
}

const fn run_fs(at: &'static str, sb: u64, id: u64) -> Mount {
    Mount {
        at,
        sb,
        id,
        rdev: None,
        run_fs: true,
    }
}

const fn host(at: &'static str, id: u64) -> Mount {
    Mount {
        at,
        sb: HOST_FS,
        id,
        rdev: None,
        run_fs: false,
    }
}

const fn device(at: &'static str, id: u64, rdev: u64) -> Mount {
    Mount {
        at,
        sb: DEVTMPFS,
        id,
        rdev: Some(rdev),
        run_fs: false,
    }
}

/// The run's root, as `crate::root` builds it for [`request`].
fn mounts() -> Vec<Mount> {
    vec![
        run_fs("/", 1, 1),
        host("/usr", 10),
        host("/bin", 11),
        host("/lib", 12),
        host("/lib64", 13),
        host("/sbin", 14),
        run_fs("/proc", 2, 2),
        run_fs("/dev", 3, 3),
        device("/dev/null", 20, (1 << 8) | 3),
        device("/dev/zero", 21, (1 << 8) | 5),
        device("/dev/full", 22, (1 << 8) | 7),
        device("/dev/random", 23, (1 << 8) | 8),
        device("/dev/urandom", 24, (1 << 8) | 9),
        run_fs("/dev/shm", 4, 4),
        run_fs("/tmp", 5, 5),
        run_fs("/var/tmp", 6, 6),
        run_fs(HOME, 7, 7),
        run_fs(WORKSPACE, 8, 8),
        host(GRANT, 30),
        host(EXPOSED, 40),
    ]
}

fn mount_of<'a>(mounts: &'a [Mount], path: &Path) -> &'a Mount {
    mounts
        .iter()
        .filter(|m| path.starts_with(m.at))
        .max_by_key(|m| m.at.len())
        .expect("/ is mounted")
}

/// What `native` gets on its command line for this test.
fn request() -> (PathBuf, Vec<PathBuf>, PathBuf, Vec<PathBuf>) {
    (
        HOME.into(),
        vec![GRANT.into()],
        WORKSPACE.into(),
        vec![EXPOSED.into()],
    )
}

/// The launcher's binding, from the mount table.
fn resolve(place: &Place) -> Result<Vec<Identity>, String> {
    let mounts = mounts();
    let at = mount_of(&mounts, &place.path);
    Ok(match place.kind {
        PlaceKind::RunFilesystem => vec![Identity::Superblock(at.sb)],
        PlaceKind::HostTree | PlaceKind::HostSockets => {
            if at.at != place.path.as_os_str() {
                return Err(format!("nothing is mounted at {}", place.path.display()));
            }
            vec![Identity::Mount(at.id)]
        }
        PlaceKind::Devices => mounts
            .iter()
            .filter(|m| Path::new(m.at).starts_with(&place.path))
            .filter_map(|m| m.rdev.map(Identity::Device))
            .collect(),
        // native_places lists no held object.
        PlaceKind::Held => return Err(format!("{} is a held object", place.path.display())),
    })
}

fn approval() -> Approval {
    Approval::new(
        [
            "192.0.2.0/24:443-444/tcp",
            "192.0.2.255:443/tcp",
            "198.51.100.7:53/udp",
            "203.0.113.0/30:1000-1002/udp",
            "[2001:db8::/64]:8080/tcp",
        ]
        .iter()
        .map(|r| parse_allow(r).expect("a rule"))
        .collect(),
        None,
    )
}

fn authorized(places: &[Place], approval: Approval) -> Authorized {
    Authorized {
        files: Files::bind(places, resolve).expect("the places bind"),
        network: Network::new(approval, NETNS, None).expect("no end"),
        cgroups: vec![CgroupGrant {
            id: 7000,
            procs: ObjectId { sb: 50, ino: 7001 },
            procs_instance: 7002,
        }],
        spend: std::collections::BTreeSet::new(),
    }
}

/// The judge's own places for the request.
fn judge_places() -> Vec<Place> {
    let (home, grants, workspace, exposed) = request();
    native_places(&NativeRequest {
        home: &home,
        grants: &grants,
        workspace: Some(&workspace),
        exposed: &exposed,
    })
}

/// `P_compiled` for the request: the Landlock rules `native` installs.
fn compiled_landlock() -> Vec<(PathBuf, u64)> {
    let (home, grants, workspace, exposed) = request();
    let rules = crate::landlock::native_rules(&home, &grants, Some(&workspace));
    crate::landlock::installed_native(&rules, &exposed, |_| Ok(true)).expect("the rules install")
}

/// An operation on a file, by the Landlock right that governs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Read,
    Write,
    Truncate,
    Unlink,
    Exec,
    Connect,
}

impl Op {
    const ALL: [Self; 6] = [
        Self::Read,
        Self::Write,
        Self::Truncate,
        Self::Unlink,
        Self::Exec,
        Self::Connect,
    ];

    const fn right(self) -> &'static str {
        match self {
            Self::Read => "READ_FILE",
            Self::Write => "WRITE_FILE",
            Self::Truncate => "TRUNCATE",
            Self::Unlink => "REMOVE_FILE",
            Self::Exec => "EXECUTE",
            Self::Connect => "RESOLVE_UNIX",
        }
    }
}

/// Files in the run's root, one under each place and its neighbours. None
/// lies on the root's filesystem outside `/etc`: nothing is there but
/// mount points, and Landlock lets the run make nothing there.
const PROBES: [&str; 22] = [
    "/usr/bin/sh",
    "/bin/sh",
    "/lib/libc.so.6",
    "/lib64/ld-linux-x86-64.so.2",
    "/sbin/ldconfig",
    "/etc/passwd",
    "/etc/resolv.conf",
    "/proc/self/status",
    "/dev/null",
    "/dev/urandom",
    "/dev/shm/seg",
    "/tmp/x",
    "/tmp/run.sock",
    "/var/tmp/x",
    "/home/user/.cargo/config.toml",
    "/home/user/agent.sock",
    "/work/src/main.rs",
    "/work/target/debug/app",
    "/srv/grant/bin/tool",
    "/srv/grant/lib/data",
    EXPOSED,
    "/work/.git/config",
];

/// Whether the compiled Landlock rules allow `op` on `path`. Landlock
/// grants a right on everything beneath a rule's path. A Unix socket the
/// run bound itself is allowed without a rule (scoped to its domain); the
/// run can bind one only where it may make sockets (`MAKE_SOCK`), so a
/// socket there is the run's.
fn landlock_allows(rules: &[(PathBuf, u64)], path: &Path, op: Op) -> bool {
    let has = |right: &str| {
        rules.iter().any(|(at, rights)| {
            path.starts_with(at) && crate::landlock::right_names(*rights).contains(&right)
        })
    };
    has(op.right()) || (op == Op::Connect && has("MAKE_SOCK"))
}

fn file_ref(mounts: &[Mount], path: &Path, inos: &mut BTreeMap<PathBuf, u64>) -> FileRef {
    let at = mount_of(mounts, path);
    let next = 1000 + inos.len() as u64;
    let ino = *inos.entry(path.to_path_buf()).or_insert(next);
    FileRef {
        object: ObjectId { sb: at.sb, ino },
        mount: Some(at.id),
        rdev: (at.at == path.as_os_str()).then_some(at.rdev).flatten(),
        instance: None,
    }
}

fn effect(op: Op, file: FileRef) -> Effect {
    match op {
        Op::Read => Effect::Read {
            source: Some(file),
            result: 1,
        },
        Op::Write => Effect::Write {
            object: Some(file),
            op: WriteOp::Write,
            result: 1,
        },
        Op::Truncate => Effect::Write {
            object: Some(file),
            op: WriteOp::Truncate,
            result: 0,
        },
        Op::Unlink => Effect::Metadata {
            object: Some(file),
            op: MetaOp::Unlink,
            result: 0,
        },
        Op::Exec => Effect::Exec {
            image: Some(file),
            result: 0,
        },
        Op::Connect => Effect::UnixDatagram {
            peer: Some(UnixPeer {
                socket: Some(ObjectId {
                    sb: 9,
                    ino: file.object.ino,
                }),
                instance: Some(file.object.ino),
                path: Some(file),
                created: None,
            }),
            result: 0,
        },
    }
}

/// A disagreement: the probe, the operation, the judge's outcome, and
/// whether the compiled rules allow it.
type Divergence = (String, String, Outcome, bool);

fn file_divergences(places: &[Place], compiled: &[(PathBuf, u64)]) -> Vec<Divergence> {
    let mounts = mounts();
    let mut judge = Judge::new(authorized(places, approval()), 0);
    let mut inos = BTreeMap::new();
    let mut out = Vec::new();
    for probe in PROBES {
        let path = Path::new(probe);
        for op in Op::ALL {
            let file = file_ref(&mounts, path, &mut inos);
            let compiled = landlock_allows(compiled, path, op);
            let decisions = judge.judge(&Record {
                time: 1,
                effect: effect(op, file),
            });
            assert_eq!(decisions.len(), 1, "{probe} {op:?}");
            let outcome = decisions[0].outcome;
            if (outcome == Outcome::Permitted) != compiled {
                out.push((probe.to_owned(), format!("{op:?}"), outcome, compiled));
            }
        }
    }
    out
}

/// Every divergence is the compiler allowing what the judge reports as a
/// violation.
fn all_caught(divergences: &[Divergence]) -> bool {
    !divergences.is_empty()
        && divergences
            .iter()
            .all(|(_, _, outcome, compiled)| *outcome == Outcome::Violation && *compiled)
}

/// One widening of the compiled Landlock rules each: `/etc` writable, the
/// `--ro` grant writable, `/proc` executable, and `/usr` the run's own.
fn landlock_mutations() -> Vec<(&'static str, Vec<(PathBuf, u64)>)> {
    let widen = |at: &str, rights: u64| {
        let mut rules = compiled_landlock();
        for (path, access) in &mut rules {
            if path == Path::new(at) {
                *access |= rights;
            }
        }
        rules
    };
    let own = crate::landlock::OWN;
    vec![
        ("/etc writable", widen("/etc", own)),
        ("grant writable", widen(GRANT, own)),
        (
            "/proc executable",
            widen("/proc", crate::landlock::READ_EXEC),
        ),
        ("/usr as own", widen("/usr", own)),
    ]
}

#[test]
fn the_judge_agrees_with_the_compiled_landlock_rules() {
    let divergences = file_divergences(&judge_places(), &compiled_landlock());
    assert_eq!(divergences, []);
}

// ADM-05: the compiler widens a rule; the judge reports the effect.
#[test]
fn a_widened_landlock_rule_is_caught_by_the_judge() {
    for (what, compiled) in landlock_mutations() {
        let divergences = file_divergences(&judge_places(), &compiled);
        assert!(all_caught(&divergences), "{what}: {divergences:?}");
    }
}

/// The places a judge would take from `P_compiled`: each Landlock rule as
/// a place of the kind the mount table gives it.
fn places_from_compiled(compiled: &[(PathBuf, u64)]) -> Vec<Place> {
    let mounts = mounts();
    compiled
        .iter()
        .filter(|(path, _)| path != Path::new("/"))
        .map(|(path, rights)| {
            let names = crate::landlock::right_names(*rights);
            let mut access = Access::READ;
            for (name, right) in [
                ("WRITE_FILE", Access::WRITE),
                ("EXECUTE", Access::EXEC),
                ("RESOLVE_UNIX", Access::CONNECT),
                ("MAKE_SOCK", Access::CONNECT),
            ] {
                if names.contains(&name) {
                    access = access.union(right);
                }
            }
            let at = mount_of(&mounts, path);
            let kind = if path == Path::new("/dev") {
                PlaceKind::Devices
            } else if at.run_fs {
                PlaceKind::RunFilesystem
            } else if names == ["RESOLVE_UNIX"] {
                PlaceKind::HostSockets
            } else {
                PlaceKind::HostTree
            };
            Place {
                path: path.clone(),
                kind,
                access,
            }
        })
        .collect()
}

// The planted judge of S05: one that reads P_compiled agrees with every
// widening, so it would report none of these effects.
#[test]
fn a_judge_that_reads_p_compiled_catches_no_widening() {
    for (what, compiled) in landlock_mutations() {
        let divergences = file_divergences(&places_from_compiled(&compiled), &compiled);
        let missed: Vec<_> = divergences
            .iter()
            .filter(|(_, _, outcome, _)| *outcome == Outcome::Violation)
            .collect();
        assert_eq!(missed, Vec::<&Divergence>::new(), "{what}");
    }
}

// Objects reached outside the run's root (a descriptor received or
// inherited) are judged by identity; Landlock never sees them.
#[test]
fn objects_outside_the_root_are_violations() {
    let mut judge = Judge::new(authorized(&judge_places(), approval()), 0);
    let outside = FileRef {
        object: ObjectId {
            sb: HOST_FS,
            ino: 5,
        },
        mount: Some(99),
        rdev: None,
        instance: None,
    };
    for op in Op::ALL {
        let d = judge.judge(&Record {
            time: 1,
            effect: effect(op, outside),
        });
        assert_eq!(d[0].outcome, Outcome::Violation, "{op:?}");
    }
}

/// One accept rule of the compiled output chain.
#[derive(Debug)]
struct Accept {
    net: (IpAddr, u8),
    except: Vec<IpAddr>,
    proto: Proto,
    ports: (u16, u16),
}

fn net(text: &str) -> (IpAddr, u8) {
    let (addr, prefix) = text.split_once('/').unwrap_or((text, ""));
    let addr: IpAddr = addr.parse().expect("an address");
    let full = if addr.is_ipv4() { 32 } else { 128 };
    (addr, prefix.parse().unwrap_or(full))
}

fn in_net((addr, prefix): (IpAddr, u8), ip: IpAddr) -> bool {
    match (addr, ip) {
        (IpAddr::V4(a), IpAddr::V4(i)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(a) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(i)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(a) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// The grant accepts of the output chain of a rendered ruleset, as
/// `crate::ruleset` writes them: `ip daddr NET [ip daddr != { A, B }]
/// PROTO dport PORTS accept`.
fn accepts(text: &str) -> Vec<Accept> {
    let start = text.find("chain output {").expect("an output chain");
    let chain = &text[start..start + text[start..].find("\n\t}").expect("its end")];
    chain
        .lines()
        .map(str::trim)
        .filter(|l| {
            (l.starts_with("ip daddr") || l.starts_with("ip6 daddr")) && l.ends_with(" accept")
        })
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let mut except = Vec::new();
            let mut at = 3;
            if words.get(at + 2) == Some(&"!=") {
                at += 4;
                while words[at] != "}" {
                    except.push(words[at].trim_end_matches(',').parse().expect("an address"));
                    at += 1;
                }
                at += 1;
            }
            let proto = match words[at] {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                other => panic!("protocol {other} in {line}"),
            };
            assert_eq!(words[at + 1], "dport", "{line}");
            let ports = words[at + 2];
            let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
            Accept {
                net: net(words[2]),
                except,
                proto,
                ports: (
                    first.parse().expect("a port"),
                    last.parse().expect("a port"),
                ),
            }
        })
        .collect()
}

/// Whether the rendered ruleset lets a new packet to `dest` out of the
/// run's namespace: loopback on `lo`, or a grant accept.
fn nft_allows(text: &str, proto: Proto, dest: SocketAddr) -> bool {
    let ip = dest.ip();
    let lo = text.contains("oif \"lo\" ip daddr 127.0.0.0/8 accept")
        && in_net((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8), ip)
        || text.contains("oif \"lo\" ip6 daddr ::1 accept")
            && ip == IpAddr::V6(Ipv6Addr::LOCALHOST);
    lo || accepts(text).iter().any(|a| {
        a.proto == proto
            && (a.ports.0..=a.ports.1).contains(&dest.port())
            && in_net(a.net, ip)
            && !a.except.contains(&ip)
    })
}

/// Destinations around every rule: each end of its network and ports,
/// just outside them, the network and broadcast addresses, and loopback.
fn destinations(approval: &Approval) -> Vec<SocketAddr> {
    let mut ips: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ];
    let mut ports = vec![1, 53, 65535];
    for rule in approval.rules() {
        let (addr, prefix) = (rule.net.addr(), rule.net.prefix());
        match addr {
            IpAddr::V4(a) => {
                let base = u32::from(a);
                let span = u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                for v in [
                    base.wrapping_sub(1),
                    base,
                    base + 1,
                    base + span / 2,
                    base + span.saturating_sub(1),
                    base + span,
                    base.wrapping_add(span).wrapping_add(1),
                ] {
                    ips.push(IpAddr::V4(Ipv4Addr::from(v)));
                }
            }
            IpAddr::V6(a) => {
                let base = u128::from(a);
                let span = u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0);
                for v in [
                    base.wrapping_sub(1),
                    base,
                    base + 1,
                    base + span,
                    base.wrapping_add(span).wrapping_add(1),
                ] {
                    ips.push(IpAddr::V6(Ipv6Addr::from(v)));
                }
            }
        }
        let (first, last) = (rule.ports.first(), rule.ports.last());
        ports.extend([first - 1, first, last, last.saturating_add(1)]);
    }
    let mut out = Vec::new();
    for ip in ips {
        for &port in &ports {
            out.push(SocketAddr::new(ip, port));
        }
    }
    out
}

fn net_divergences(network: Approval, compiled: &str) -> Vec<Divergence> {
    let probes = destinations(&approval());
    let mut judge = Judge::new(authorized(&judge_places(), network), 0);
    let mut out = Vec::new();
    for dest in probes {
        for proto in [Proto::Tcp, Proto::Udp] {
            let effect = match proto {
                Proto::Udp => Effect::Udp {
                    dest: Some(dest),
                    netns: Some(NETNS),
                    result: 1,
                },
                Proto::Tcp => Effect::StreamSend {
                    peer: Some(StreamPeer::Inet(dest)),
                    netns: Some(NETNS),
                    result: 1,
                },
            };
            let outcome = judge.judge(&Record { time: 1, effect })[0].outcome;
            let allowed = nft_allows(compiled, proto, dest);
            if (outcome == Outcome::Permitted) != allowed {
                out.push((dest.to_string(), proto.to_string(), outcome, allowed));
            }
        }
    }
    out
}

/// One widening of the rendered ruleset each: a port range one longer, the
/// network and broadcast exclusions gone, a single address widened to its
/// /24, and an IPv6 rule for the other protocol too.
fn nft_mutations() -> Vec<(&'static str, String)> {
    let text = crate::ruleset::render_approval(&approval());
    let swap = |from: &str, to: &str| {
        assert!(text.contains(from), "{from} in the ruleset");
        text.replacen(from, to, 1)
    };
    vec![
        ("port range", swap("tcp dport 443-444", "tcp dport 443-445")),
        (
            "exclusions",
            swap(" ip daddr != { 192.0.2.0, 192.0.2.255 }", ""),
        ),
        (
            "single address",
            swap("ip daddr 198.51.100.7 udp", "ip daddr 198.51.100.0/24 udp"),
        ),
        (
            "protocol",
            swap(
                "\t\tip6 daddr 2001:db8::/64 tcp dport 8080 accept\n",
                "\t\tip6 daddr 2001:db8::/64 tcp dport 8080 accept\n\t\tip6 daddr 2001:db8::/64 udp dport 8080 accept\n",
            ),
        ),
    ]
}

#[test]
fn the_judge_agrees_with_the_compiled_nft_rules() {
    let text = crate::ruleset::render_approval(&approval());
    assert_eq!(accepts(&text).len(), approval().rules().len());
    assert_eq!(net_divergences(approval(), &text), []);
}

// ADM-05 for the network: the rendered ruleset is widened; the judge
// reports the sends it would let out.
#[test]
fn a_widened_nft_rule_is_caught_by_the_judge() {
    for (what, text) in nft_mutations() {
        let divergences = net_divergences(approval(), &text);
        assert!(all_caught(&divergences), "{what}: {divergences:?}");
    }
}

/// The approval a judge would take from `P_compiled`: each accept rule
/// read back as an allow rule, its exclusions as edges.
fn approval_from_compiled(text: &str) -> Approval {
    let rules = accepts(text)
        .iter()
        .map(|a| {
            let net = if a.net.0.is_ipv4() {
                format!("{}/{}", a.net.0, a.net.1)
            } else {
                format!("[{}/{}]", a.net.0, a.net.1)
            };
            parse_allow(&format!("{net}:{}-{}/{}", a.ports.0, a.ports.1, a.proto))
                .expect("an allow rule")
        })
        .collect();
    let edges = accepts(text)
        .iter()
        .flat_map(|a| a.except.clone())
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect();
    Approval::with_edge_scope(rules, None, edges)
}

#[test]
fn a_judge_that_reads_the_compiled_ruleset_catches_no_widening() {
    let text = crate::ruleset::render_approval(&approval());
    assert_eq!(net_divergences(approval_from_compiled(&text), &text), []);
    for (what, text) in nft_mutations() {
        let missed: Vec<_> = net_divergences(approval_from_compiled(&text), &text)
            .into_iter()
            .filter(|(_, _, outcome, _)| *outcome == Outcome::Violation)
            .collect();
        assert_eq!(missed, [], "{what}");
    }
}
