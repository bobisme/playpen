//! The reviewed launch configuration. Preserve Unix strings without losing bytes.
//!
//! Under the default profile the plan is `playpen.plan.v1`, unchanged, so
//! existing pins keep their digest. Under `--profile native` it is
//! `playpen.plan.v2`: the v1 keys and a `native` object with the authority
//! the profile gives the command (bn-1odz). A v1 digest never matches a
//! native run, so no pin reviewed without that object can start one.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use serde_json::{Value, json};

use super::{Checked, EXIT_REFUSED, Format, RunArgs, check, enforce_coverage};
use crate::approval::EndsAt;

fn unix_string(value: &OsStr) -> Value {
    value
        .to_str()
        .map_or_else(|| json!({"unix_bytes": value.as_bytes()}), |s| json!(s))
}

pub(super) fn scope(args: &RunArgs, checked: &Checked) -> Result<Value, String> {
    let cwd =
        std::env::current_dir().map_err(|e| format!("cannot resolve working directory: {e}"))?;
    let mut grants = checked.approval.rules().to_vec();
    grants.sort();
    grants.dedup();
    let paths = |v: &[std::path::PathBuf]| {
        v.iter()
            .map(|p| unix_string(p.as_os_str()))
            .collect::<Vec<_>>()
    };
    let pass = checked.from_pass.as_ref().map(|p| {
        json!({
            "file": unix_string(p.identity.file.as_os_str()), "id": p.identity.id,
            "digest": p.identity.digest.to_string(), "labels": p.identity.labels,
            "recheck_ms": p.watch.interval.as_millis(),
            "name_limits": p.name_limited, "coverage": p.coverage,
        })
    });
    let mut scope = json!({
        "schema": V1,
        "fixture": checked.fixture,
        "fail_on_drop": args.fail_on_drop,
        "instrumented_grants": args.report_grant_use.then(|| checked.approval.rules().iter()
            .take(crate::grant_use::counter_count(&checked.approval, true))
            .map(ToString::to_string).collect::<Vec<_>>()), "require_enforced": args.require_enforced,
        "command": args.command.iter().map(|a| unix_string(a)).collect::<Vec<_>>(),
        "cwd": unix_string(cwd.as_os_str()), "pass": pass,
        "allowed": grants.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "hosts": checked.host_texts(),
        "until": checked.approval.ends_at.map(EndsAt::to_rfc3339),
        "network": if args.no_network { "none" } else { "pasta" },
        "dns_stub": format!("{}:{}", crate::dns_stub::ADDRESS, crate::dns_stub::PORT),
        "loopback_addresses": checked.lo_addrs,
        "hide": paths(&args.hide), "expose": paths(&checked.exposed),
        "display": args.display, "display_paths": paths(&checked.display),
        "socket_guard": if args.without_landlock { "mounts_only" } else { "landlock" },
        "new_session": checked.new_session,
    });
    // Keep pre-existing plan digests valid for unchanged terminal behavior.
    if args.private_tty {
        scope["private_tty"] = json!(true);
    }
    // Likewise for runs without --pass-hosts; its entries are in `hosts`.
    if args.pass_hosts {
        scope["pass_hosts"] = json!(true);
    }
    // The same for runs without a packet capture.
    if let Some(path) = &args.capture {
        scope["capture"] = unix_string(path.as_os_str());
    }
    // And for runs without live drop lines.
    if args.live_drops {
        scope["live_drops"] = json!(true);
    }
    // And for runs that do not record the contacted destinations.
    if args.report_contacts {
        scope["report_contacts"] = json!(true);
    }
    // And for runs without the tripwire.
    if let Some(on_drop) = args.on_drop {
        scope["on_drop"] = json!(on_drop);
    }
    // And for runs that leave the pass's directory writable.
    if args.pass_dir_writable {
        scope["pass_dir_writable"] = json!(true);
    }
    // And for runs without the pass broker. The state directory is the one
    // the environment names, where the broker will write the witness.
    if let Some(b) = &checked.broker {
        scope["pass_broker"] = json!({
            "protocol": crate::broker::PROTOCOL,
            "hallpass_revision": crate::broker::HALLPASS_REVISION,
            "state_directory": unix_string(b.state.as_os_str()),
        });
    }
    // A native run is a v2 plan: the same keys and `native`. Nothing is
    // added to a default-profile plan, so its bytes and digest stay v1's.
    if let Some(native) = native(checked) {
        scope["schema"] = json!(V2);
        scope["native"] = native;
    }
    Ok(scope)
}

/// The schema of a default-profile plan.
const V1: &str = "playpen.plan.v1";
/// The schema of a `--profile native` plan: v1's keys and `native`.
const V2: &str = "playpen.plan.v2";

/// Sorted and without repeats, as Unix strings: the order of `--ro` does
/// not change what the command sees (grants at one depth are disjoint, and
/// the launch mounts the shallowest first).
fn path_set(objects: &[crate::grants::Object]) -> Vec<Value> {
    let mut paths: Vec<&OsStr> = objects.iter().map(|o| o.path.as_os_str()).collect();
    paths.sort_by_key(|p| p.as_bytes());
    paths.dedup();
    paths.into_iter().map(unix_string).collect()
}

/// Under `--profile native`: what the profile gives the command, from the
/// checked inputs the launch takes (`Checked`), or `None` for the default
/// profile. Paths, not device and inode numbers, which a remount can change.
/// The subordinate ID itself is not bound: each run takes a slot at launch.
/// `--env` is bound by name and source, never by value, so neither the
/// plan nor a refusal prints a value given on the command line; a later
/// option for a name decides and the earlier ones count for nothing, as
/// at launch ([`crate::environ::deciding`]).
fn native(checked: &Checked) -> Option<Value> {
    if !checked.native {
        return None;
    }
    // The options that decide at launch, one per name (`environ::build`).
    let env: Vec<Value> = crate::environ::deciding(&checked.env)
        .into_iter()
        .map(|arg| match arg {
            crate::environ::EnvArg::Pass(n) => json!({"name": unix_string(n), "source": "caller"}),
            crate::environ::EnvArg::Set(n, _) => json!({"name": unix_string(n), "source": "given"}),
        })
        .collect();
    let workspace = checked.workspace.as_ref().map(|w| {
        json!({
            "kind": checked.workspace_kind.name(),
            "path": unix_string(w.path.as_os_str()),
            "write_max": checked.write_max.map(|b| json!({"bytes": b.bytes, "inodes": b.inodes})),
        })
    });
    let mut native = json!({
        "profile": "native",
        "identity": if checked.workload.is_some() { "subordinate" } else { "caller" },
        "ro": path_set(&checked.grants),
        "readable_copies": path_set(&checked.substitutes),
        "workspace": workspace,
        "limits": checked.limits.map(|l| json!({"memory_max": l.memory_max, "tasks_max": l.tasks_max})),
        "env": env,
    });
    // The tests' hook adds `/open` to the private root (bn-cwk), so a plan
    // made without it does not match a run with it, nor the other way
    // round (review bn-1gw F3). Absent without it, so the digests of plans
    // made before stay valid.
    if checked.test_open_dir == crate::sandbox::TestOpenDir::Present {
        native["test_open_dir"] = json!(true);
    }
    Some(native)
}

fn digest(value: &Value) -> hallpass::Digest {
    hallpass::Digest::of(value.to_string().as_bytes())
}

/// The current plan's fields as one line, for comparing with the reviewed
/// plan. Long values are cut.
fn summary(plan: &Value) -> String {
    plan.as_object()
        .into_iter()
        .flatten()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| {
            let text = v.to_string();
            if text.chars().count() > 160 {
                let cut: String = text.chars().take(160).collect();
                format!("{k}={cut}...")
            } else {
                format!("{k}={text}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

pub(super) fn match_pin(args: &RunArgs, checked: &Checked) -> Result<(), String> {
    if let Some(expected) = args.expect_plan {
        let actual = digest(&scope(args, checked)?);
        if actual != expected {
            return Err(format!(
                "reviewed plan {expected} differs from current scope {actual}; review a new plan. \
                 The digest does not say which field differs. The current plan is: {}",
                summary(&scope(args, checked)?)
            ));
        }
    }
    Ok(())
}

/// What a v2 plan's `native` does not bind, said with every native preview.
const NATIVE_LIMITS: &str = " Under --profile native the plan is playpen.plan.v2 and its native field binds the profile, the identity, the --ro paths and the files shown as readable copies, the workspace and its write bound, the ceilings, each --env name with whether its value is the caller's or given, and the tests' PLAYPEN_TEST_OPEN_DIR hook; it does not bind --env values, the subordinate ID a run takes, or what the granted paths hold.";

pub(super) fn print(args: &RunArgs, format: Format) -> i32 {
    if args.profile == super::Profile::HostilePreview {
        return super::discovery::error(
            format,
            "refused",
            "refused: playpen plan does not cover --profile hostile-preview yet",
            EXIT_REFUSED,
        );
    }
    let scope = match check(args).and_then(|checked| {
        enforce_coverage(args, &checked)?;
        scope(args, &checked)
    }) {
        Ok(scope) => scope,
        Err(e) => {
            return super::discovery::error(
                format,
                "refused",
                &format!("refused: {e}"),
                EXIT_REFUSED,
            );
        }
    };
    let mut at_launch = "Helper availability, namespace setup, live pass validity and installation of the firewall are checked at launch.".to_owned();
    if scope.get("native").is_some() {
        at_launch.push_str(NATIVE_LIMITS);
    }
    let digest = digest(&scope);
    match format {
        Format::Json => outln!(
            "{}",
            json!({"advice":[], "plan":scope, "digest":digest.to_string(), "at_launch":at_launch})
        ),
        Format::Text | Format::Pretty => {
            let sep = if format == Format::Pretty { ": " } else { "  " };
            for (key, value) in scope.as_object().into_iter().flatten() {
                outln!("{key}{sep}{value}");
            }
            outln!("digest{sep}{digest}");
            outln!("{at_launch}");
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    use clap::Parser as _;
    use proptest::prelude::*;

    use super::super::{Checked, Cli, Cmd, RunArgs};
    use super::*;
    use crate::environ::EnvArg;

    /// One native run's inputs as `check` would hand them over, in the
    /// order and with the repeats a caller might give them.
    #[derive(Debug, Clone)]
    struct Inputs {
        native: bool,
        subordinate: bool,
        ro: Vec<Vec<u8>>,
        copies: Vec<Vec<u8>>,
        /// Overlay or copy, its path, its write bound in bytes.
        workspace: Option<(bool, Vec<u8>, u64)>,
        limits: Option<(u64, u64)>,
        /// Name and, for `NAME=VALUE`, the value.
        env: Vec<(Vec<u8>, Option<Vec<u8>>)>,
        /// `PLAYPEN_TEST_OPEN_DIR=on`.
        open_dir: bool,
    }

    /// The authority the inputs give, worked out apart from `native`:
    /// sets of paths, and for each `--env` name the source of its last
    /// option. Two inputs are the same plan exactly when these are equal.
    type Model = (
        bool,
        bool,
        BTreeSet<Vec<u8>>,
        BTreeSet<Vec<u8>>,
        Option<(bool, Vec<u8>, u64)>,
        Option<(u64, u64)>,
        BTreeMap<Vec<u8>, bool>,
        bool,
    );

    fn model(i: &Inputs) -> Model {
        if !i.native {
            return Default::default();
        }
        (
            true,
            i.subordinate,
            i.ro.iter().cloned().collect(),
            i.copies.iter().cloned().collect(),
            i.workspace.clone(),
            i.limits,
            i.env
                .iter()
                .map(|(n, v)| (n.clone(), v.is_some()))
                .collect(),
            i.open_dir,
        )
    }

    fn object(path: &[u8]) -> crate::grants::Object {
        crate::grants::Object {
            path: PathBuf::from(OsString::from_vec(path.to_vec())),
            dev: 1,
            ino: 2,
        }
    }

    fn args() -> RunArgs {
        let cli = Cli::try_parse_from(["playpen", "plan", "--no-network", "--", "true"])
            .unwrap_or_else(|e| panic!("{e}"));
        let Some(Cmd::Plan(args)) = cli.command else {
            panic!("not a plan");
        };
        args
    }

    fn checked(i: &Inputs) -> Checked {
        let native = i.native;
        Checked {
            fixture: None,
            new_session: false,
            approval: crate::approval::Approval::new(Vec::new(), None),
            hosts: Vec::new(),
            pass_hosts: None,
            lo_addrs: Vec::new(),
            from_pass: None,
            pass_dir: None,
            broker: None,
            exposed: Vec::new(),
            display: Vec::new(),
            workload: (native && i.subordinate).then(|| crate::identity::Workload {
                uid: 100_000,
                gid: 100_000,
                uids: (100_000, 65536),
                gids: (100_000, 65536),
                newuidmap: "/usr/bin/newuidmap".into(),
                newgidmap: "/usr/bin/newgidmap".into(),
            }),
            native,
            grants: i.ro.iter().map(|p| object(p)).collect(),
            substitutes: i.copies.iter().map(|p| object(p)).collect(),
            own_copy: None,
            workspace: i.workspace.as_ref().map(|(_, p, _)| object(p)),
            workspace_kind: match i.workspace {
                Some((true, ..)) => crate::workspace::Kind::Overlay,
                _ => crate::workspace::Kind::Copy,
            },
            write_max: i
                .workspace
                .as_ref()
                .map(|&(_, _, bytes)| crate::overlay::Bound {
                    bytes,
                    inodes: bytes / 4096,
                }),
            env: i
                .env
                .iter()
                .map(|(n, v)| {
                    let name = OsString::from_vec(n.clone());
                    match v {
                        Some(v) => EnvArg::Set(name, OsString::from_vec(v.clone())),
                        None => EnvArg::Pass(name),
                    }
                })
                .collect(),
            limits: i
                .limits
                .map(|(memory_max, tasks_max)| crate::cgroup::Limits {
                    memory_max,
                    tasks_max,
                }),
            test_open_dir: if i.open_dir {
                crate::sandbox::TestOpenDir::Present
            } else {
                crate::sandbox::TestOpenDir::Absent
            },
            observe: None,
        }
    }

    fn plan(i: &Inputs) -> Value {
        scope(&args(), &checked(i)).unwrap_or_else(|e| panic!("{e}"))
    }

    /// Few choices for each field, so that two draws are often the same
    /// authority given differently. One path is not UTF-8.
    fn path() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(b"/srv/a".to_vec()),
            Just(b"/srv/b".to_vec()),
            Just(b"/srv/a/c".to_vec()),
            Just(b"/srv/\xff".to_vec()),
        ]
    }

    fn inputs() -> impl Strategy<Value = Inputs> {
        let name = prop_oneof![Just(b"TOKEN".to_vec()), Just(b"MODE".to_vec())];
        let value = proptest::option::of(prop_oneof![
            Just(b"secret-one".to_vec()),
            Just(b"secret-two".to_vec()),
        ]);
        (
            prop_oneof![Just(true), Just(true), Just(true), Just(false)],
            any::<bool>(),
            proptest::collection::vec(path(), 0..4),
            proptest::collection::vec(path(), 0..2),
            proptest::option::of((
                any::<bool>(),
                path(),
                prop_oneof![Just(1u64 << 30), Just(1u64 << 31)],
            )),
            proptest::option::of((
                prop_oneof![Just(1u64 << 30), Just(8u64 << 30)],
                prop_oneof![Just(64u64), Just(4096u64)],
            )),
            proptest::collection::vec((name, value), 0..4),
            any::<bool>(),
        )
            .prop_map(
                |(native, subordinate, ro, copies, workspace, limits, env, open_dir)| {
                    // Native inputs only where the profile takes them, as `check`.
                    Inputs {
                        native,
                        subordinate: native && subordinate,
                        copies: if native && subordinate {
                            copies
                        } else {
                            Vec::new()
                        },
                        ro: if native { ro } else { Vec::new() },
                        workspace: workspace.filter(|_| native),
                        limits: limits.filter(|_| native),
                        env,
                        open_dir: native && open_dir,
                    }
                },
            )
    }

    /// A change of exactly one part of the authority.
    #[derive(Debug, Clone)]
    enum Change {
        Profile,
        Identity,
        AddRo,
        DropRo,
        AddCopy,
        Workspace,
        WorkspaceKind,
        WriteMax,
        Limits,
        MemoryMax,
        TasksMax,
        AddEnv,
        EnvSource,
        OpenDir,
    }

    fn change(before: &Inputs, what: &Change) -> Inputs {
        let mut o = before.clone();
        match what {
            Change::Profile => {
                o.native = !o.native;
                o.subordinate = false;
                o.ro.clear();
                o.copies.clear();
                o.workspace = None;
                o.limits = None;
                o.open_dir = false;
            }
            Change::Identity => {
                o.subordinate = !o.subordinate;
                o.copies.clear();
            }
            Change::AddRo => o.ro.push(b"/srv/new".to_vec()),
            Change::DropRo => {
                let first = o.ro.first().cloned().unwrap_or_default();
                o.ro.retain(|path| *path != first);
                if first.is_empty() {
                    o.ro.push(b"/srv/new".to_vec());
                }
            }
            Change::AddCopy => o.copies.push(b"/srv/new-copy".to_vec()),
            Change::Workspace => {
                o.workspace = match &o.workspace {
                    None => Some((false, b"/work".to_vec(), 1 << 30)),
                    Some((kind, path, bytes)) if path.as_slice() != b"/work" => {
                        Some((*kind, b"/work".to_vec(), *bytes))
                    }
                    Some(_) => None,
                }
            }
            Change::WorkspaceKind => {
                let ws = o
                    .workspace
                    .get_or_insert_with(|| (false, b"/work".to_vec(), 1 << 30));
                if before.workspace.is_some() {
                    ws.0 = !ws.0;
                }
            }
            Change::WriteMax => {
                let ws = o
                    .workspace
                    .get_or_insert_with(|| (false, b"/work".to_vec(), 1 << 30));
                if before.workspace.is_some() {
                    ws.2 += 4096;
                }
            }
            Change::Limits => {
                o.limits = match o.limits {
                    None => Some((8 << 30, 4096)),
                    Some(_) => None,
                }
            }
            Change::MemoryMax => {
                let lim = o.limits.get_or_insert((8 << 30, 4096));
                if before.limits.is_some() {
                    lim.0 += 1;
                }
            }
            Change::TasksMax => {
                let lim = o.limits.get_or_insert((8 << 30, 4096));
                if before.limits.is_some() {
                    lim.1 += 1;
                }
            }
            Change::AddEnv => o.env.push((b"NEW".to_vec(), None)),
            // The hook exists only under the native profile.
            Change::OpenDir => {
                o.open_dir = !o.open_dir;
                o.native |= o.open_dir;
            }
            Change::EnvSource => {
                let (name, value) = o
                    .env
                    .last()
                    .cloned()
                    .unwrap_or_else(|| (b"NEW".to_vec(), None));
                o.env.push((
                    name,
                    if value.is_some() {
                        None
                    } else {
                        Some(b"v".to_vec())
                    },
                ));
            }
        }
        o
    }

    fn any_change() -> impl Strategy<Value = Change> {
        prop_oneof![
            Just(Change::Profile),
            Just(Change::Identity),
            Just(Change::AddRo),
            Just(Change::DropRo),
            Just(Change::AddCopy),
            Just(Change::Workspace),
            Just(Change::WorkspaceKind),
            Just(Change::WriteMax),
            Just(Change::Limits),
            Just(Change::MemoryMax),
            Just(Change::TasksMax),
            Just(Change::AddEnv),
            Just(Change::EnvSource),
            Just(Change::OpenDir),
        ]
    }

    proptest! {
        /// Two runs have one digest exactly when they give the command the
        /// same authority: the order and repeats of `--ro`, and `--env`
        /// values, do not count; everything else does.
        #[test]
        fn the_digest_is_the_same_exactly_when_the_authority_is(a in inputs(), b in inputs()) {
            let (pa, pb) = (plan(&a), plan(&b));
            prop_assert_eq!(model(&a) == model(&b), digest(&pa) == digest(&pb), "{} / {}", pa, pb);
        }

        /// Reordering and repeating `--ro`, and changing `--env` values,
        /// keeps the digest.
        #[test]
        fn equivalent_choices_keep_the_digest(a in inputs()) {
            let mut b = a.clone();
            b.ro.reverse();
            b.ro.extend(a.ro.first().cloned());
            b.copies.reverse();
            for (_, v) in &mut b.env {
                if let Some(v) = v {
                    v.extend_from_slice(b"-changed");
                }
            }
            prop_assert_eq!(digest(&plan(&a)), digest(&plan(&b)));
        }

        /// Any one change of the native authority gives another digest, so
        /// a run with it is refused a pin of the reviewed plan.
        #[test]
        fn a_changed_authority_changes_the_digest(a in inputs(), c in any_change()) {
            let b = change(&a, &c);
            prop_assume!(a.native || b.native);
            prop_assert_ne!(model(&a), model(&b), "{:?}", c);
            prop_assert_ne!(digest(&plan(&a)), digest(&plan(&b)), "{:?}", c);
        }

        /// A plan shows no `--env` value, under any profile.
        #[test]
        fn no_env_value_is_in_the_plan(a in inputs()) {
            let text = plan(&a).to_string();
            prop_assert!(!text.contains("secret-"), "{}", text);
            prop_assert!(!summary(&plan(&a)).contains("secret-"));
        }
    }

    /// `--env` lists for the launch's environment: names playpen sets
    /// itself among them, values that would show up if they leaked.
    fn env_args() -> impl Strategy<Value = Vec<(Vec<u8>, Option<Vec<u8>>)>> {
        let name = prop_oneof![
            Just(b"TOKEN".to_vec()),
            Just(b"PATH".to_vec()),
            Just(b"HOME".to_vec()),
            Just(b"USER".to_vec()),
        ];
        let value = proptest::option::of(prop_oneof![
            Just(b"attacker".to_vec()),
            Just(b"other".to_vec()),
        ]);
        proptest::collection::vec((name, value), 0..5)
    }

    /// The caller's environment: any of the same names, with its own values.
    fn caller_env() -> impl Strategy<Value = Vec<(OsString, OsString)>> {
        proptest::collection::btree_map(
            prop_oneof![Just("TOKEN"), Just("PATH"), Just("HOME"), Just("USER")],
            prop_oneof![Just("/usr/bin"), Just("caller-value")],
            0..4,
        )
        .prop_map(|m| m.into_iter().map(|(k, v)| (k.into(), v.into())).collect())
    }

    fn native_inputs(env: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Inputs {
        Inputs {
            native: true,
            subordinate: true,
            ro: Vec::new(),
            copies: Vec::new(),
            workspace: None,
            limits: None,
            env,
            open_dir: false,
        }
    }

    /// The command's environment at launch for `inputs` and `caller`.
    fn launched(inputs: &Inputs, caller: &[(OsString, OsString)]) -> BTreeMap<OsString, OsString> {
        crate::environ::build(
            caller.iter().cloned(),
            std::path::Path::new("/home/c"),
            |_| true,
            &checked(inputs).env,
        )
    }

    /// The value of the last `--env NAME=VALUE` for each name, which the
    /// plan does not bind.
    fn given_values(inputs: &Inputs) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
        inputs.env.iter().cloned().collect()
    }

    proptest! {
        /// What the plan binds of `--env`, the values it leaves out, and
        /// the caller's environment decide the command's environment
        /// (review cr-350qg5): two lists with the same `native.env` and the
        /// same deciding values give the same environment, for any caller.
        #[test]
        fn the_bound_env_decides_the_launched_env(
            a in env_args(),
            b in env_args(),
            caller in caller_env(),
        ) {
            let (a, b) = (native_inputs(a), native_inputs(b));
            // The list as the plan binds it: only the last option per name.
            let mut last: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
            for (name, value) in a.env.iter().rev() {
                if !last.iter().any(|(n, _)| n == name) {
                    last.push((name.clone(), value.clone()));
                }
            }
            let reduced = native_inputs(last);
            prop_assert_eq!(&plan(&a)["native"]["env"], &plan(&reduced)["native"]["env"]);
            prop_assert_eq!(launched(&a, &caller), launched(&reduced, &caller));
            if plan(&a)["native"]["env"] == plan(&b)["native"]["env"]
                && given_values(&a) == given_values(&b)
            {
                prop_assert_eq!(launched(&a, &caller), launched(&b, &caller));
            }
        }

        /// The same, worked out apart from `build`: a name bound as
        /// "caller" has the caller's value, or else what it has without any
        /// `--env`; one bound as "given" has the last given value; every
        /// other name is as without `--env`. No earlier value survives.
        #[test]
        fn a_caller_sourced_name_never_keeps_an_earlier_value(
            a in env_args(),
            caller in caller_env(),
        ) {
            let a = native_inputs(a);
            let mut want = launched(&native_inputs(Vec::new()), &caller);
            let given = given_values(&a);
            for entry in plan(&a)["native"]["env"].as_array().into_iter().flatten() {
                let name = entry["name"].as_str().unwrap_or_default();
                let key = OsString::from(name);
                match entry["source"].as_str() {
                    Some("caller") => {
                        if let Some((_, v)) = caller.iter().find(|(k, _)| *k == key) {
                            want.insert(key, v.clone());
                        }
                    }
                    Some("given") => {
                        let v = given.get(name.as_bytes()).cloned().flatten().unwrap_or_default();
                        want.insert(key, OsString::from_vec(v));
                    }
                    other => prop_assert!(false, "source {:?}", other),
                }
            }
            prop_assert_eq!(launched(&a, &caller), want);
        }
    }

    /// A default-profile plan is v1, with exactly v1's keys, so existing
    /// pins keep their digest; a native one is v2, v1's keys and `native`.
    #[test]
    fn the_default_profile_keeps_v1_and_native_is_v2() {
        let v1_keys = [
            "allowed",
            "command",
            "cwd",
            "display",
            "display_paths",
            "dns_stub",
            "expose",
            "fail_on_drop",
            "fixture",
            "hide",
            "hosts",
            "instrumented_grants",
            "loopback_addresses",
            "network",
            "new_session",
            "pass",
            "require_enforced",
            "schema",
            "socket_guard",
            "until",
        ];
        let mut default = Inputs {
            native: false,
            subordinate: false,
            ro: Vec::new(),
            copies: Vec::new(),
            workspace: None,
            limits: None,
            env: vec![(b"TOKEN".to_vec(), Some(b"secret-one".to_vec()))],
            open_dir: false,
        };
        let p = plan(&default);
        assert_eq!(p["schema"], "playpen.plan.v1");
        let keys: Vec<&str> = p
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(keys, v1_keys);
        default.native = true;
        let n = plan(&default);
        assert_eq!(n["schema"], "playpen.plan.v2");
        assert_eq!(n["native"]["identity"], "caller");
        assert_eq!(
            n["native"]["env"],
            json!([{"name": "TOKEN", "source": "given"}])
        );
        let mut stripped = n;
        let o = stripped.as_object_mut().unwrap_or_else(|| panic!("object"));
        o.remove("native");
        o.insert("schema".into(), json!("playpen.plan.v1"));
        assert_eq!(stripped, p);
    }
}
