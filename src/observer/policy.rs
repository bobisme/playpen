//! The policy a launcher hands the observer service when it enrolls a run
//! (docs/sandbox-plan.md 14.17; bn-1szh).
//!
//! `--profile observed-native` states the run's `P_authorized` once, as
//! kernel identities: each place [`super::judge::native_places`] grants,
//! bound inside the run's mount namespace by the run's own setup before
//! release ([`Grant`]), the open objects the launcher holds for the run's
//! whole life, the run's network namespace, and the approval's rules,
//! edge addresses and end. The launcher writes this document into a
//! sealed memfd and passes it with the `ENROLL` request; the request names
//! its SHA-256 ([`digest`]), which the service checks against the bytes it
//! read before it enrolls the root. The service builds the run's judge
//! from it ([`PolicyDoc::authorized`]), with its own clock reading taken at
//! enrollment, so an approval's end becomes kernel time in the service,
//! not in the launcher (comment 1 of bn-1szh, from bn-3ov2).
//!
//! The document is text, one item per line, in a fixed order, so one
//! policy has one digest:
//!
//! ```text
//! playpen-policy 1
//! netns <inode>
//! ends <unix ns> | ends -
//! edge <IPv4>                                 (each, sorted)
//! allow <tcp|udp> <address> <prefix> <first> <last>   (each, in order)
//! grant <kind> <access bits> sb <dev>          (and mount, device, held)
//! spend <tcp|udp> <address> <prefix> <first> <last> [<name> ...]   (each, in order)
//! spend-untargeted 1                            (when a debit may check no target)
//! ledger-dir <dev> <ino>                        (with --pass-broker)
//! ```
//!
//! The last three are there only for a run with the pass broker (bn-285i):
//! the pass's destinations as the run started, one `spend` line for each
//! port range, which [`super::judge::Spend`] judges the broker's ledger
//! lines by, and the directory of the ledger, whose files' writes by the
//! broker the sensor captures. A document without them is the one this
//! version wrote before.
//!
//! A grant's kind is `run-fs`, `host-tree`, `devices`, `host-sockets` or
//! `held`; its identity `sb <dev>`, `mount <id>`, `device <rdev>` or
//! `held <dev> <ino>`. [`super::judge::Files::bind`] refuses an identity
//! the kind cannot have, as for any place.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use crate::approval::{AllowRule, Approval, EndsAt, Net, Ports, Proto};

use super::judge::{
    Access, Authorized, Clocks, Files, Identity, Network, ObjectId, Place, PlaceKind, Spend,
    SpendRule,
};

/// The first line of a policy document.
pub const MAGIC: &str = "playpen-policy 1";

/// The largest policy document the service reads.
pub const MAX_BYTES: usize = 1 << 20;

/// One place of the run's root bound to one kernel identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    /// What the place is.
    pub kind: PlaceKind,
    /// What the run may do there.
    pub access: Access,
    /// The identity it is bound to.
    pub identity: Identity,
}

impl Grant {
    /// The grant as words: `<kind> <access bits> <identity>`, as a
    /// document's `grant` line and the run's init report it.
    #[must_use]
    pub fn encode(&self) -> String {
        let head = format!("{} {}", kind_word(self.kind), self.access.bits());
        match self.identity {
            Identity::Superblock(d) => format!("{head} sb {d}"),
            Identity::Mount(m) => format!("{head} mount {m}"),
            Identity::Device(d) => format!("{head} device {d}"),
            Identity::Held(o) => format!("{head} held {} {}", o.sb, o.ino),
            Identity::Object { object, instance } => format!(
                "{head} object {} {} {}",
                object.sb,
                object.ino,
                instance.unwrap_or(0)
            ),
        }
    }

    /// The grant in `words`, as [`Grant::encode`] writes it.
    ///
    /// # Errors
    ///
    /// When it is not one.
    pub fn decode(words: &str) -> Result<Self, String> {
        let w: Vec<&str> = words.split(' ').collect();
        let g = parse_grant(&w)?;
        if g.encode() == words {
            Ok(g)
        } else {
            Err(format!("not a grant as written: {words:?}"))
        }
    }
}

/// A run's `P_authorized`, as the launcher states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDoc {
    /// The places, bound.
    pub grants: Vec<Grant>,
    /// The run's network namespace (its inode), where loopback is the
    /// run's.
    pub netns: u64,
    /// The approval's rules, in order.
    pub rules: Vec<AllowRule>,
    /// The approval's end.
    pub ends_at: Option<EndsAt>,
    /// The approval's edge addresses.
    pub edges: BTreeSet<Ipv4Addr>,
    /// What the pass broker may spend on (bn-285i); empty without one.
    pub spend: Spend,
    /// The ledger's directory (device as `stat` gives it, inode), with
    /// `--pass-broker`: the sensor captures the broker's writes there.
    pub ledger_dir: Option<(u64, u64)>,
}

const fn kind_word(k: PlaceKind) -> &'static str {
    match k {
        PlaceKind::RunFilesystem => "run-fs",
        PlaceKind::HostTree => "host-tree",
        PlaceKind::Devices => "devices",
        PlaceKind::HostSockets => "host-sockets",
        PlaceKind::Held => "held",
    }
}

fn kind_of(w: &str) -> Option<PlaceKind> {
    Some(match w {
        "run-fs" => PlaceKind::RunFilesystem,
        "host-tree" => PlaceKind::HostTree,
        "devices" => PlaceKind::Devices,
        "host-sockets" => PlaceKind::HostSockets,
        "held" => PlaceKind::Held,
        _ => return None,
    })
}

/// The SHA-256 of `bytes`, as 64 lower-case hex digits.
#[must_use]
pub fn digest(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let d = sha2::Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in &d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Whether `s` is a digest as [`digest`] writes it.
#[must_use]
pub fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl PolicyDoc {
    /// The policy of `approval` for a run in the network namespace
    /// `netns`, with `grants`.
    #[must_use]
    pub fn new(grants: Vec<Grant>, netns: u64, approval: &Approval) -> Self {
        Self {
            grants,
            netns,
            rules: approval.rules().to_vec(),
            ends_at: approval.ends_at,
            edges: approval.edge_addresses().clone(),
            spend: Spend::default(),
            ledger_dir: None,
        }
    }

    /// The same, for a run with the pass broker: what it may spend on, and
    /// the ledger's directory.
    #[must_use]
    pub fn with_broker(mut self, spend: Spend, ledger_dir: (u64, u64)) -> Self {
        self.spend = spend;
        self.ledger_dir = Some(ledger_dir);
        self
    }

    /// The document's bytes.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut s = format!("{MAGIC}\nnetns {}\n", self.netns);
        match self.ends_at {
            Some(e) => {
                let _ = writeln!(s, "ends {}", e.at().unix_timestamp_nanos());
            }
            None => s.push_str("ends -\n"),
        }
        for e in &self.edges {
            let _ = writeln!(s, "edge {e}");
        }
        for r in &self.rules {
            let _ = writeln!(
                s,
                "allow {} {} {} {} {}",
                r.proto.as_str(),
                r.net.addr(),
                r.net.prefix(),
                r.ports.first(),
                r.ports.last()
            );
        }
        for g in &self.grants {
            let _ = writeln!(s, "grant {}", g.encode());
        }
        for r in &self.spend.rules {
            let _ = write!(
                s,
                "spend {} {} {} {} {}",
                r.proto.as_str(),
                r.addr,
                r.prefix,
                r.first,
                r.last
            );
            for n in &r.names {
                let _ = write!(s, " {n}");
            }
            s.push('\n');
        }
        if self.spend.untargeted {
            s.push_str("spend-untargeted 1\n");
        }
        if let Some((dev, ino)) = self.ledger_dir {
            let _ = writeln!(s, "ledger-dir {dev} {ino}");
        }
        s
    }

    /// The document in `bytes`.
    ///
    /// # Errors
    ///
    /// When it is larger than [`MAX_BYTES`], not text, or a line is not
    /// one this version writes, in its place.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES {
            return Err(format!("{} bytes, more than {MAX_BYTES}", bytes.len()));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| "no final newline".to_owned())?;
        let mut lines = body.split('\n');
        if lines.next() != Some(MAGIC) {
            return Err(format!("the first line is not {MAGIC:?}"));
        }
        let num = |w: Option<&str>, what: &str| -> Result<u64, String> {
            w.and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| format!("{what}: not a number"))
        };
        let netns = {
            let l = lines.next().unwrap_or_default();
            let mut w = l.split(' ');
            if w.next() != Some("netns") {
                return Err(format!("expected netns, got {l:?}"));
            }
            let n = num(w.next(), "netns")?;
            if w.next().is_some() {
                return Err(format!("netns: extra words in {l:?}"));
            }
            n
        };
        let ends_at = {
            let l = lines.next().unwrap_or_default();
            match l.strip_prefix("ends ") {
                Some("-") => None,
                Some(n) => {
                    let ns: i128 = n
                        .parse()
                        .map_err(|_| format!("ends: not a number: {n:?}"))?;
                    let at = time::OffsetDateTime::from_unix_timestamp_nanos(ns)
                        .map_err(|e| format!("ends: {e}"))?;
                    Some(EndsAt::from_time(at))
                }
                None => return Err(format!("expected ends, got {l:?}")),
            }
        };
        let mut doc = Self {
            grants: Vec::new(),
            netns,
            rules: Vec::new(),
            ends_at,
            edges: BTreeSet::new(),
            spend: Spend::default(),
            ledger_dir: None,
        };
        // Sections in order: edges, rules, grants, spends, the untargeted
        // spend, the ledger's directory.
        let mut section = 0;
        for l in lines {
            let mut w = l.split(' ');
            let head = w.next().unwrap_or_default();
            let words: Vec<&str> = w.collect();
            match head {
                "edge" if section == 0 => {
                    let [a] = words[..] else {
                        return Err(format!("edge: {l:?}"));
                    };
                    let ip: Ipv4Addr = a.parse().map_err(|_| format!("edge: {l:?}"))?;
                    if !doc.edges.insert(ip) {
                        return Err(format!("edge twice: {l:?}"));
                    }
                }
                "allow" if section <= 1 => {
                    section = 1;
                    doc.rules
                        .push(parse_allow(&words).map_err(|e| format!("{e}: {l:?}"))?);
                }
                "grant" if section <= 2 => {
                    section = 2;
                    doc.grants
                        .push(parse_grant(&words).map_err(|e| format!("{e}: {l:?}"))?);
                }
                "spend" if section <= 3 => {
                    section = 3;
                    doc.spend
                        .rules
                        .push(parse_spend(&words).map_err(|e| format!("{e}: {l:?}"))?);
                }
                "spend-untargeted" if section <= 3 && words == ["1"] => {
                    section = 4;
                    doc.spend.untargeted = true;
                }
                "ledger-dir" if section <= 4 => {
                    section = 5;
                    doc.ledger_dir =
                        Some(parse_dir(&words).ok_or_else(|| format!("ledger-dir: {l:?}"))?);
                }
                _ => return Err(format!("unexpected line {l:?}")),
            }
        }
        if doc.encode().as_bytes() != bytes {
            return Err("not in the form this version writes".to_owned());
        }
        Ok(doc)
    }

    /// The approval the document states.
    #[must_use]
    pub fn approval(&self) -> Approval {
        Approval::with_edge_scope(self.rules.clone(), self.ends_at, self.edges.clone())
    }

    /// The run's `P_authorized`: the grants bound by
    /// [`Files::bind`], the network authority with its end taken at
    /// `clocks`. No cgroup and no spend target are granted: a move out of
    /// the run's cgroup and a broker spend are violations.
    ///
    /// # Errors
    ///
    /// When a grant's identity does not fit its kind, or the approval has
    /// an end and the clocks cannot place it.
    pub fn authorized(&self, clocks: Clocks) -> Result<Authorized, String> {
        let places: Vec<Place> = self
            .grants
            .iter()
            .enumerate()
            .map(|(i, g)| Place {
                path: PathBuf::from(format!("grant-{i}")),
                kind: g.kind,
                access: g.access,
            })
            .collect();
        let files = Files::bind(&places, |p| {
            let i: usize = p
                .path
                .to_str()
                .and_then(|s| s.strip_prefix("grant-"))
                .and_then(|n| n.parse().ok())
                .ok_or_else(|| format!("no grant for {}", p.path.display()))?;
            Ok(vec![self.grants[i].identity])
        })?;
        let network = Network::new(self.approval(), self.netns, Some(clocks))?;
        Ok(Authorized {
            files,
            network,
            cgroups: Vec::new(),
            spend: self.spend.clone(),
        })
    }
}

/// A `ledger-dir` line's device and inode.
fn parse_dir(w: &[&str]) -> Option<(u64, u64)> {
    let [d, i] = w else {
        return None;
    };
    Some((d.parse().ok()?, i.parse().ok()?))
}

fn parse_spend(w: &[&str]) -> Result<SpendRule, String> {
    let [proto, addr, prefix, first, last, names @ ..] = w else {
        return Err("spend: at least five words".to_owned());
    };
    let proto = match *proto {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return Err("spend: protocol".to_owned()),
    };
    let addr: IpAddr = addr.parse().map_err(|_| "spend: address".to_owned())?;
    let prefix: u8 = prefix.parse().map_err(|_| "spend: prefix".to_owned())?;
    let width = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > width {
        return Err("spend: prefix".to_owned());
    }
    let first: u16 = first.parse().map_err(|_| "spend: port".to_owned())?;
    let last: u16 = last.parse().map_err(|_| "spend: port".to_owned())?;
    if first == 0 || first > last {
        return Err("spend: ports".to_owned());
    }
    if names.iter().any(|n| n.is_empty()) {
        return Err("spend: name".to_owned());
    }
    Ok(SpendRule {
        proto,
        addr,
        prefix,
        first,
        last,
        names: names.iter().map(|n| (*n).to_owned()).collect(),
    })
}

fn parse_allow(w: &[&str]) -> Result<AllowRule, String> {
    let [proto, addr, prefix, first, last] = w[..] else {
        return Err("allow: five words".to_owned());
    };
    let proto = match proto {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return Err("allow: protocol".to_owned()),
    };
    let addr: IpAddr = addr.parse().map_err(|_| "allow: address".to_owned())?;
    let prefix: u8 = prefix.parse().map_err(|_| "allow: prefix".to_owned())?;
    let first: u16 = first.parse().map_err(|_| "allow: port".to_owned())?;
    let last: u16 = last.parse().map_err(|_| "allow: port".to_owned())?;
    Ok(AllowRule {
        net: Net::new(addr, prefix).map_err(|e| format!("allow: {e}"))?,
        ports: Ports::new(first, last).map_err(|e| format!("allow: {e}"))?,
        proto,
    })
}

fn parse_grant(w: &[&str]) -> Result<Grant, String> {
    let (kind, access, rest) = match w {
        [k, a, rest @ ..] => (*k, *a, rest),
        _ => return Err("grant: too short".to_owned()),
    };
    let kind = kind_of(kind).ok_or_else(|| "grant: kind".to_owned())?;
    let access = access
        .parse::<u8>()
        .ok()
        .and_then(Access::from_bits)
        .ok_or_else(|| "grant: access".to_owned())?;
    let n = |s: &str| s.parse::<u64>().map_err(|_| "grant: number".to_owned());
    let identity = match rest {
        ["sb", d] => Identity::Superblock(n(d)?),
        ["mount", m] => Identity::Mount(n(m)?),
        ["device", d] => Identity::Device(n(d)?),
        ["held", sb, ino] => Identity::Held(ObjectId {
            sb: n(sb)?,
            ino: n(ino)?,
        }),
        ["object", sb, ino, inst] => Identity::Object {
            object: ObjectId {
                sb: n(sb)?,
                ino: n(ino)?,
            },
            instance: Some(n(inst)?).filter(|&i| i != 0),
        },
        _ => return Err("grant: identity".to_owned()),
    };
    Ok(Grant {
        kind,
        access,
        identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> PolicyDoc {
        let approval = Approval::new(
            vec![AllowRule {
                net: Net::new("10.0.0.0".parse().unwrap_or_else(|e| panic!("{e}")), 24)
                    .unwrap_or_else(|e| panic!("{e}")),
                ports: Ports::new(443, 443).unwrap_or_else(|e| panic!("{e}")),
                proto: Proto::Tcp,
            }],
            Some(EndsAt::from_time(
                time::macros::datetime!(2030-01-01 00:00 UTC),
            )),
        );
        PolicyDoc::new(
            vec![
                Grant {
                    kind: PlaceKind::HostTree,
                    access: Access::READ_EXEC,
                    identity: Identity::Mount(77),
                },
                Grant {
                    kind: PlaceKind::RunFilesystem,
                    access: Access::OWN,
                    identity: Identity::Superblock(41),
                },
                Grant {
                    kind: PlaceKind::Devices,
                    access: Access::READ_WRITE,
                    identity: Identity::Device(259),
                },
                Grant {
                    kind: PlaceKind::Held,
                    access: Access::WRITE,
                    identity: Identity::Held(ObjectId { sb: 66, ino: 12 }),
                },
            ],
            4_026_531_840,
            &approval,
        )
    }

    /// A document decodes to what was encoded, and only the bytes this
    /// version writes decode.
    #[test]
    fn a_policy_round_trips_and_nothing_else_decodes() {
        let d = doc();
        let text = d.encode();
        assert_eq!(PolicyDoc::decode(text.as_bytes()), Ok(d.clone()));
        assert_eq!(d.approval().edge_addresses().len(), 2, "{text}");
        for bad in [
            text.replace("netns", "netns  "),
            text.replace("grant held 2", "grant held 16"),
            text.replace("grant held", "grant other"),
            text.replace("playpen-policy 1", "playpen-policy 2"),
            text.trim_end().to_owned(),
            format!("{text}grant run-fs 15 sb\n"),
            text.replace("ends ", "ends x"),
        ] {
            assert!(PolicyDoc::decode(bad.as_bytes()).is_err(), "{bad}");
        }
        // A grant cannot come before an edge.
        let lines: Vec<&str> = text.lines().collect();
        let mut moved = lines.clone();
        let edge = moved.remove(3);
        moved.push(edge);
        let moved = format!("{}\n", moved.join("\n"));
        assert!(PolicyDoc::decode(moved.as_bytes()).is_err(), "{moved}");
    }

    /// A document with the broker's lines round-trips, keeps them in their
    /// order, and grants the spends they list; out of order, or with a bad
    /// word, it does not decode (bn-285i).
    #[test]
    fn a_policy_with_the_broker_round_trips() {
        let spend = Spend {
            rules: vec![
                SpendRule {
                    proto: Proto::Tcp,
                    addr: "10.9.9.0".parse().unwrap_or_else(|e| panic!("{e}")),
                    prefix: 24,
                    first: 443,
                    last: 443,
                    names: vec!["api.example.com".into(), "b.example.com".into()],
                },
                SpendRule {
                    proto: Proto::Udp,
                    addr: "2001:db8::1".parse().unwrap_or_else(|e| panic!("{e}")),
                    prefix: 128,
                    first: 53,
                    last: 60,
                    names: Vec::new(),
                },
            ],
            untargeted: true,
        };
        let d = doc().with_broker(spend.clone(), (2049, 77));
        let text = d.encode();
        assert!(
            text.ends_with(
                "spend tcp 10.9.9.0 24 443 443 api.example.com b.example.com\nspend udp 2001:db8::1 128 53 60\nspend-untargeted 1\nledger-dir 2049 77\n"
            ),
            "{text}"
        );
        assert_eq!(PolicyDoc::decode(text.as_bytes()), Ok(d.clone()));
        let clocks = Clocks {
            wall: time::OffsetDateTime::now_utc(),
            mono: 1,
        };
        assert_eq!(d.authorized(clocks).map(|a| a.spend), Ok(spend));
        // Without the broker the document is the one written before.
        assert!(!doc().encode().contains("spend"));
        for bad in [
            text.replace("spend-untargeted 1\n", "spend-untargeted 0\n"),
            text.replace(" 443 443 ", " 443 442 "),
            text.replace("ledger-dir 2049 77", "ledger-dir 2049"),
            text.replace("spend udp", "spend icmp"),
            text.replace("ledger-dir 2049 77\n", "")
                .replace("spend tcp", "ledger-dir 2049 77\nspend tcp"),
            text.replace("grant held 66 12\n", "") + "grant held 66 12\n",
        ] {
            assert!(PolicyDoc::decode(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    /// The digest is SHA-256: the empty string's is the known one.
    #[test]
    fn the_digest_is_sha256_in_hex() {
        assert_eq!(
            digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert!(is_digest(&digest(b"x")));
        assert!(!is_digest("E3B0"));
    }

    /// The judge built from a document grants what it lists: a write to
    /// the held object is permitted by its identity alone, a write to
    /// another object on that filesystem is a violation, and a document
    /// whose held grant has no identity is refused.
    #[test]
    fn the_authorized_policy_grants_held_objects_by_identity() {
        use super::super::judge::{Effect, FileRef, Judge, Outcome, Record, WriteOp};
        let clocks = Clocks {
            wall: time::OffsetDateTime::now_utc(),
            mono: 1,
        };
        let policy = doc().authorized(clocks).unwrap_or_else(|e| panic!("{e}"));
        let mut judge = Judge::new(policy, 0);
        let write = |ino| Record {
            time: 5,
            effect: Effect::Write {
                object: Some(FileRef {
                    object: ObjectId { sb: 66, ino },
                    mount: Some(9),
                    rdev: None,
                    instance: None,
                }),
                op: WriteOp::Write,
                result: 3,
            },
        };
        let held = judge.judge(&write(12));
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].outcome, Outcome::Permitted, "{held:?}");
        let other = judge.judge(&write(13));
        assert_eq!(other[0].outcome, Outcome::Violation, "{other:?}");
        let mut bad = doc();
        bad.grants.push(Grant {
            kind: PlaceKind::Held,
            access: Access::WRITE,
            identity: Identity::Held(ObjectId { sb: 0, ino: 3 }),
        });
        assert!(bad.authorized(clocks).is_err());
        let mut wrong = doc();
        wrong.grants.push(Grant {
            kind: PlaceKind::HostTree,
            access: Access::READ,
            identity: Identity::Superblock(5),
        });
        assert!(wrong.authorized(clocks).is_err());
    }
}
