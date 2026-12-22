//! The command's identity under `--profile native` (docs/sandbox-plan.md,
//! sections 7.2 and 7.4).
//!
//! With the default profile the command is the caller: C's user namespace
//! maps its root to the caller, and X maps the caller back in a nested
//! namespace. Under `native`, C's user namespace maps two IDs: 0 to the
//! caller, as before, so C stays the owner of the network namespace and nft,
//! pasta and the DNS stub work unchanged; and [`INNER`] to one ID from the
//! caller's subordinate range (`/etc/subuid`, `/etc/subgid`). X switches to
//! [`INNER`] before it runs the command, so the command can neither read
//! the caller's private files nor signal the caller's processes.
//!
//! Only `newuidmap` and `newgidmap` may write a map naming subordinate IDs,
//! and they must run outside the new namespace: C forks a helper before it
//! unshares, and the helper maps C once C has (see `stage_c`). The helpers
//! fail when the caller has no range, when the launcher has `no_new_privs`
//! (their file capabilities are then not granted), and when the launcher
//! already runs inside a user namespace that does not map the range:
//! [`resolve`] checks each before anything runs and refuses with one
//! sentence (bn-2dz). `--identity caller` runs the command as the caller
//! instead, with the rest of the profile, and says so.
//!
//! Each run takes IDs of its own from the top of the ranges
//! ([`crate::slots`]); [`resolve`] checks the top ones, and the slot taken
//! is checked again with [`usable`].

use std::path::{Path, PathBuf};

/// The workload's user and group ID inside C's user namespace.
pub const INNER: u32 = 1000;

/// The command's host IDs and the tools that map them (`PLAYPEN_NEWUIDMAP`
/// and `PLAYPEN_NEWGIDMAP` override where the tools are).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    /// The command's user ID on the host: the top of the range until a
    /// slot is taken ([`crate::slots::take`]).
    pub uid: u32,
    /// The command's group ID on the host, likewise.
    pub gid: u32,
    /// The caller's subordinate user ID range (first ID, count).
    pub uids: (u32, u32),
    /// The caller's subordinate group ID range.
    pub gids: (u32, u32),
    /// `newuidmap`.
    pub newuidmap: PathBuf,
    /// `newgidmap`.
    pub newgidmap: PathBuf,
}

/// The first range for a user in a `subuid` or `subgid` file.
///
/// Entries in both files belong to a user and name it (`name`) or give its
/// user ID (`uid`) as a number. Blank lines, comments and malformed lines are
/// skipped, as shadow's tools do, and so is a range of no IDs. Returns the
/// first ID and the count.
#[must_use]
pub fn range(text: &str, name: &str, uid: u32) -> Option<(u32, u32)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find_map(|l| {
            let mut f = l.split(':');
            let (owner, start, count) = (f.next()?, f.next()?, f.next()?);
            if f.next().is_some() {
                return None;
            }
            let owner_matches = owner == name || owner.parse::<u32>().is_ok_and(|n| n == uid);
            let start: u32 = start.parse().ok()?;
            let count: u32 = count.parse().ok()?;
            (owner_matches && count > 0 && start.checked_add(count - 1).is_some())
                .then_some((start, count))
        })
}

/// Every range `text` (an `/etc/subuid` or `/etc/subgid`) gives the user
/// `name` or `uid`, not only the first [`range`] takes: an ID in any of
/// them can be taken by that user's user namespace (bn-1szh).
#[must_use]
pub fn all_ranges(text: &str, name: &str, uid: u32) -> Vec<(u32, u32)> {
    text.lines().filter_map(|l| range(l, name, uid)).collect()
}

/// The caller's subordinate ranges, every entry: user IDs, then group IDs.
///
/// It fails closed (bn-etm4), as the observer's install does: only a file
/// that does not exist gives no ranges. A file that exists but cannot be
/// read, a line that names the caller but does not parse
/// ([`crate::observer::install::ranges_refusal`]), and a user lookup that
/// fails or finds no entry ([`caller_name`]) each refuse, since a range
/// they hide could hold the observer service's IDs.
///
/// # Errors
///
/// One sentence that names the file, or the lookup, and why.
pub fn caller_all_ranges() -> Result<crate::observed::Ranges, String> {
    let uid = nix::unistd::getuid();
    let name = caller_name(
        uid.as_raw(),
        nix::unistd::User::from_uid(uid).map(|u| u.map(|u| u.name)),
    )?;
    Ok((
        file_ranges(Path::new("/etc/subuid"), &name, uid.as_raw())?,
        file_ranges(Path::new("/etc/subgid"), &name, uid.as_raw())?,
    ))
}

/// The caller's user name from its lookup (`lookup`).
///
/// For [`caller_all_ranges`]. Ranges are given by name as well as by UID, so
/// without the name the ranges by name could not be found: a lookup that
/// fails and one that finds no entry both refuse (review cr-mzja2m), as
/// install refuses an operator without a user entry.
///
/// # Errors
///
/// One sentence naming the UID and why.
pub fn caller_name(uid: u32, lookup: nix::Result<Option<String>>) -> Result<String, String> {
    const WHY: &str = "--profile observed-native cannot check the observer service's IDs against your subordinate ranges";
    match lookup {
        Ok(Some(name)) => Ok(name),
        Ok(None) => Err(format!(
            "{WHY}: your UID {uid} has no user entry, so its subordinate ranges by name cannot be found; run playpen as a user of this host"
        )),
        Err(e) => Err(format!(
            "{WHY}: the lookup of your user (UID {uid}) failed: {e}"
        )),
    }
}

/// Every range the subordinate-ID file at `path` gives the user `name` or
/// `uid`, for [`caller_all_ranges`]: none when the file does not exist.
///
/// # Errors
///
/// When the file exists but cannot be read, or has a line for the user
/// that does not parse.
pub fn file_ranges(path: &Path, name: &str, uid: u32) -> Result<Vec<(u32, u32)>, String> {
    let why = |what: String| {
        format!(
            "--profile observed-native cannot check the observer service's IDs against your subordinate ranges: {what}"
        )
    };
    let file = path.display().to_string();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(why(format!("{file} cannot be read: {e}"))),
    };
    if let Some(bad) =
        crate::observer::install::ranges_refusal(&text, &file, &[(uid, name.to_owned())])
    {
        return Err(why(bad));
    }
    Ok(all_ranges(&text, name, uid))
}

/// The ID a native run uses from a range: the last one, which is the least
/// likely to be in use by a rootless container engine started from the same
/// range (they hand IDs out from the start).
#[must_use]
pub const fn top((start, count): (u32, u32)) -> u32 {
    start + (count - 1)
}

/// The arguments of `newuidmap` or `newgidmap` for C (`pid`): 0 inside to
/// the caller's `own` ID, [`INNER`] inside to `workload`.
#[must_use]
pub fn map_args(pid: i32, own: u32, workload: u32) -> Vec<String> {
    vec![
        pid.to_string(),
        "0".into(),
        own.to_string(),
        "1".into(),
        INNER.to_string(),
        workload.to_string(),
        "1".into(),
    ]
}

/// What to do instead when a condition is not met on this host.
const OR_CALLER: &str =
    "or pass --identity caller to run the command as you, with everything else of the profile";

/// One condition of the separate ID, as `playpen doctor` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Condition {
    /// What is checked.
    pub name: &'static str,
    /// Whether it holds.
    pub ok: bool,
    /// What was found; when it does not hold, the refusal a run gives.
    pub detail: String,
}

/// The refusal when the launcher already has `no_new_privs`.
#[must_use]
pub fn no_new_privs_refusal() -> String {
    format!(
        "--profile native cannot give the command a separate ID: playpen already runs with no_new_privs (it was probably started inside another sandbox), so newuidmap and newgidmap do not get the file capabilities they need; run playpen outside that sandbox, {OR_CALLER}"
    )
}

fn no_new_privs() -> Result<String, String> {
    match nix::sys::prctl::get_no_new_privs() {
        Ok(false) => Ok("playpen runs without no_new_privs".into()),
        Ok(true) => Err(no_new_privs_refusal()),
        Err(e) => Err(format!(
            "--profile native cannot read playpen's no_new_privs flag: {e}"
        )),
    }
}

/// Whether a `uid_map` or `gid_map`, as this namespace reads it, maps `id`.
#[must_use]
pub fn maps(text: &str, id: u32) -> bool {
    text.lines().any(|line| {
        let f: Vec<u64> = line
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect();
        matches!(f[..], [inside, _, count] if (inside..inside + count).contains(&u64::from(id)))
    })
}

/// How many IDs a `uid_map` or `gid_map` maps in all.
#[must_use]
pub fn mapped_count(text: &str) -> u64 {
    text.lines()
        .filter_map(|line| line.split_whitespace().nth(2)?.parse::<u64>().ok())
        .sum()
}

/// Refuses when this user namespace maps a single user or group ID, as one
/// made by `unshare --map-root-user` or another sandbox does: no
/// subordinate ID can be mapped below it, whatever `/etc/subuid` says.
fn namespace_shape() -> Result<String, String> {
    for kind in ["uid", "gid"] {
        let path = format!("/proc/self/{kind}_map");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("--profile native cannot read {path}: {e}"))?;
        if mapped_count(&text) <= 1 {
            return Err(format!(
                "--profile native cannot give the command a separate ID: playpen runs inside a user namespace that maps only one {kind} ({}), as another sandbox or unshare --map-root-user makes, so no subordinate ID can be mapped below it; run playpen outside that namespace, {OR_CALLER}",
                text.split_whitespace().collect::<Vec<_>>().join(" ")
            ));
        }
    }
    Ok("this user namespace maps more than one ID".into())
}

/// The refusal when this namespace does not map the subordinate `id`.
#[must_use]
pub fn namespace_refusal(kind: &str, id: u32, map: &str) -> String {
    format!(
        "--profile native cannot give the command a separate ID: playpen runs inside a user namespace whose {kind}_map ({}) does not map {kind} ID {id} from your subordinate range, so it cannot be mapped for the command; run playpen outside that namespace, {OR_CALLER}",
        map.split_whitespace().collect::<Vec<_>>().join(" ")
    )
}

fn namespace(uid: u32, gid: u32) -> Result<String, String> {
    for (kind, id) in [("uid", uid), ("gid", gid)] {
        let path = format!("/proc/self/{kind}_map");
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("--profile native cannot read {path}: {e}"))?;
        if !maps(&text, id) {
            return Err(namespace_refusal(kind, id, &text));
        }
    }
    Ok(format!(
        "this user namespace maps user ID {uid} and group ID {gid}"
    ))
}

/// A subordinate range: the first ID and the count.
type Range = (u32, u32);

/// The caller's subordinate ranges: user IDs, then group IDs.
///
/// # Errors
/// When the caller has none, or the files cannot be read.
pub fn caller_ranges() -> Result<(Range, Range), String> {
    ranges()
}

/// The caller's ranges: user IDs, then group IDs.
fn ranges() -> Result<(Range, Range), String> {
    let uid = nix::unistd::getuid();
    let name = nix::unistd::User::from_uid(uid)
        .ok()
        .flatten()
        .map_or_else(String::new, |u| u.name);
    let read = |path: &str| {
        std::fs::read_to_string(path).map_err(|e| {
            format!("--profile native needs a subordinate range for you in {path}, which cannot be read: {e}; {OR_CALLER}")
        })
    };
    let missing = |path: &str| {
        format!(
            "--profile native needs a subordinate range for you ({}, uid {uid}) in {path}, and there is none; an administrator adds one with usermod --add-subuids and --add-subgids, {OR_CALLER}",
            if name.is_empty() { "no name" } else { &name }
        )
    };
    let uids =
        range(&read("/etc/subuid")?, &name, uid.as_raw()).ok_or_else(|| missing("/etc/subuid"))?;
    let gids =
        range(&read("/etc/subgid")?, &name, uid.as_raw()).ok_or_else(|| missing("/etc/subgid"))?;
    Ok((uids, gids))
}

fn tool(env: &str, name: &str) -> Result<PathBuf, String> {
    crate::tools::find(env, name)
        .map_err(|e| format!("--profile native {e}"))?
        .ok_or_else(|| {
        format!("--profile native needs {name} (shadow's uidmap tools), which was not found; {OR_CALLER}")
    })
}

fn no_collision(picked: (u32, u32)) -> Result<String, String> {
    let mut groups: Vec<u32> = nix::unistd::getgroups()
        .map_err(|e| format!("--profile native cannot list your groups: {e}"))?
        .into_iter()
        .map(nix::unistd::Gid::as_raw)
        .collect();
    groups.push(nix::unistd::getgid().as_raw());
    collision(picked.0, picked.1, nix::unistd::getuid().as_raw(), &groups).map_or_else(
        || {
            Ok(format!(
                "user ID {} and group ID {} are not yours",
                picked.0, picked.1
            ))
        },
        Err,
    )
}

/// Whether a slot's IDs can be the command's here: mapped in this user
/// namespace, and neither the caller's user ID nor one of its groups.
///
/// # Errors
/// The condition that does not hold.
pub fn usable(uid: u32, gid: u32) -> Result<(), String> {
    namespace(uid, gid)?;
    no_collision((uid, gid)).map(drop)
}

/// Checks every condition of the separate ID before anything runs, in the
/// order a run checks them, and finds the command's IDs and the tools.
///
/// # Errors
/// The first condition that does not hold, in one sentence that names it
/// and what to do.
pub fn resolve() -> Result<Workload, String> {
    no_new_privs()?;
    namespace_shape()?;
    let (uids, gids) = ranges()?;
    let picked = (top(uids), top(gids));
    namespace(picked.0, picked.1)?;
    let user_tool = tool("PLAYPEN_NEWUIDMAP", "newuidmap")?;
    let group_tool = tool("PLAYPEN_NEWGIDMAP", "newgidmap")?;
    no_collision(picked)?;
    Ok(Workload {
        uid: picked.0,
        gid: picked.1,
        uids,
        gids,
        newuidmap: user_tool,
        newgidmap: group_tool,
    })
}

/// Every condition of the separate ID on this host, for `playpen doctor`;
/// each is checked even when an earlier one does not hold, except what
/// needs the ranges.
#[must_use]
pub fn conditions() -> Vec<Condition> {
    let cond = |name, r: Result<String, String>| Condition {
        name,
        ok: r.is_ok(),
        detail: r.unwrap_or_else(|e| e),
    };
    let mut out = vec![
        cond("native: no_new_privs", no_new_privs()),
        cond("native: user namespace shape", namespace_shape()),
    ];
    let ranges = ranges();
    out.push(cond(
        "native: subordinate ranges",
        ranges.as_ref().map_or_else(
            |e| Err(e.clone()),
            |(u, g)| {
                Ok(format!(
                    "user IDs {}-{} and group IDs {}-{}",
                    u.0,
                    top(*u),
                    g.0,
                    top(*g)
                ))
            },
        ),
    ));
    if let Ok((u, g)) = ranges {
        out.push(cond("native: user namespace", namespace(top(u), top(g))));
        out.push(cond(
            "native: IDs not yours",
            no_collision((top(u), top(g))),
        ));
    }
    for (env, name, label) in [
        ("PLAYPEN_NEWUIDMAP", "newuidmap", "native: newuidmap"),
        ("PLAYPEN_NEWGIDMAP", "newgidmap", "native: newgidmap"),
    ] {
        out.push(cond(
            label,
            tool(env, name).map(|p| p.display().to_string()),
        ));
    }
    out
}

/// Why the command's IDs would leave it some of the caller's authority.
///
/// That is when its user ID is the caller's, or its group ID is the caller's
/// primary or a supplementary group: a host file of that group would stay
/// open to the command.
#[must_use]
pub fn collision(uid: u32, gid: u32, caller_uid: u32, caller_groups: &[u32]) -> Option<String> {
    if uid == caller_uid {
        return Some(format!(
            "--profile native refuses user ID {uid} from your subordinate range: it is your own user ID"
        ));
    }
    caller_groups.contains(&gid).then(|| {
        format!(
            "--profile native refuses group ID {gid} from your subordinate range: it is one of your groups, so the command would keep that group's access to your files; an administrator moves the range in /etc/subgid"
        )
    })
}

/// Checks a `uid_map` or `gid_map` as the namespace's process reads it:
/// exactly 0 to `own` and [`INNER`] to `workload`, one ID each, in any order.
///
/// # Errors
/// With the map's text when it holds anything else.
pub fn check_map(text: &str, own: u32, workload: u32) -> Result<(), String> {
    let mut lines: Vec<[u32; 3]> = Vec::new();
    for line in text.lines() {
        let f: Vec<u32> = line
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect();
        match f[..] {
            [inside, outside, count] if line.split_whitespace().count() == 3 => {
                lines.push([inside, outside, count]);
            }
            _ => return Err(format!("unexpected map line {line:?}")),
        }
    }
    lines.sort_unstable();
    if lines == [[0, own, 1], [INNER, workload, 1]] {
        Ok(())
    } else {
        Err(format!("unexpected map {:?}", text.trim()))
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_map_is_checked_for_one_id_and_counted() {
        let host = "         0          0 4294967295\n";
        assert!(maps(host, 165_535));
        assert_eq!(mapped_count(host), 4_294_967_295);
        let fake = "0 1000 1\n1 100000 65536\n";
        assert!(maps(fake, 0) && maps(fake, 65_536));
        assert!(!maps(fake, 65_537));
        assert_eq!(mapped_count(fake), 65_537);
        let single = "0 1000 1\n";
        assert_eq!(mapped_count(single), 1);
        assert!(!maps(single, 1));
        assert!(!maps("garbage\n", 0));
        let refusal = namespace_refusal("uid", 2999, "0 1000 1\n");
        assert!(
            refusal.contains("uid_map (0 1000 1)") && refusal.contains("--identity caller"),
            "{refusal}"
        );
        assert!(no_new_privs_refusal().contains("no_new_privs"));
    }

    use super::*;

    #[test]
    fn a_range_is_found_by_name_or_by_number() {
        let text = "# comment\n\nalice:100000:65536\nbob:165536:65536\n1001:231072:10\n";
        assert_eq!(range(text, "bob", 1000), Some((165_536, 65_536)));
        assert_eq!(range(text, "carol", 1001), Some((231_072, 10)));
        assert_eq!(range(text, "dave", 1002), None);
    }

    #[test]
    fn ids_that_are_the_callers_are_refused() {
        assert!(collision(165_535, 165_535, 1000, &[1000, 998]).is_none());
        let user = collision(1000, 165_535, 1000, &[1000]).unwrap_or_default();
        assert!(user.contains("your own user ID"), "{user}");
        let primary = collision(165_535, 1000, 1000, &[1000]).unwrap_or_default();
        assert!(primary.contains("one of your groups"), "{primary}");
        let extra = collision(165_535, 998, 1000, &[1000, 998]).unwrap_or_default();
        assert!(extra.contains("group ID 998"), "{extra}");
    }

    #[test]
    fn only_the_two_intended_extents_pass_the_map_check() {
        let good = "         0       1000          1\n      1000     165535          1\n";
        assert_eq!(check_map(good, 1000, 165_535), Ok(()));
        let reversed = "1000 165535 1\n0 1000 1\n";
        assert_eq!(check_map(reversed, 1000, 165_535), Ok(()));
        for bad in [
            "0 1000 1\n",
            "0 1000 1\n1000 165535 2\n",
            "0 1000 1\n1000 165534 1\n",
            "0 1000 1\n1000 165535 1\n2000 170000 1\n",
            "0 1000 1\n1000 165535 1 x\n",
            "",
        ] {
            assert!(check_map(bad, 1000, 165_535).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_subgid_entry_belongs_to_a_user_id_not_a_group_id() {
        // uid 1001 with primary group 1500: its subgid entry names 1001.
        let text = "1001:300000:10\n1500:400000:10\n";
        assert_eq!(range(text, "", 1001), Some((300_000, 10)));
    }

    #[test]
    fn the_first_usable_line_wins_and_bad_lines_are_skipped() {
        let text = "bob:x:10\nbob:5:0\nbob:1:2:3\nbob:4294967295:2\nbob:200000:5\nbob:300000:5\n";
        assert_eq!(range(text, "bob", 1000), Some((200_000, 5)));
    }

    /// Every entry for the user counts, by name or by number; others and
    /// malformed lines do not.
    #[test]
    fn all_of_a_users_ranges_are_found() {
        let text = "op:100000:65536\nother:200000:65536\n1000:300000:10\nop:400000:0\nop:x:1\n# op:500000:1\nop:600000:5\n";
        assert_eq!(
            all_ranges(text, "op", 1000),
            vec![(100_000, 65_536), (300_000, 10), (600_000, 5)]
        );
        assert_eq!(all_ranges(text, "nobody", 7), Vec::new());
    }

    /// A scratch directory of this test's own.
    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("playpen-subid-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("scratch directory");
        d
    }

    /// Only a missing file means no ranges (bn-etm4).
    #[test]
    fn a_missing_subordinate_file_gives_no_ranges() {
        let d = scratch("missing");
        assert_eq!(file_ranges(&d.join("subuid"), "op", 1000), Ok(Vec::new()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_readable_subordinate_file_gives_every_range_of_the_user() {
        let d = scratch("readable");
        let f = d.join("subuid");
        std::fs::write(
            &f,
            "op:100000:65536\nother:200000:10\n# op:x\n1000:300000:5\n",
        )
        .expect("write");
        assert_eq!(
            file_ranges(&f, "op", 1000),
            Ok(vec![(100_000, 65_536), (300_000, 5)])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A file that exists but cannot be read refuses, naming the file and
    /// the error, where it once gave no ranges and let the check pass.
    #[test]
    fn an_unreadable_subordinate_file_refuses() {
        let d = scratch("unreadable");
        // A directory in the file's place: EISDIR, whoever runs the test.
        let dir = d.join("subuid");
        std::fs::create_dir(&dir).expect("mkdir");
        let e = file_ranges(&dir, "op", 1000).expect_err("a directory passed");
        assert!(
            e.contains(&format!("{} cannot be read", dir.display())),
            "{e}"
        );
        assert!(e.contains("Is a directory"), "{e}");
        // A file of mode 000: EACCES, unless the test runs as root.
        let locked = d.join("subgid");
        std::fs::write(&locked, "op:100000:65536\n").expect("write");
        std::fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o000))
            .expect("chmod");
        if !nix::unistd::geteuid().is_root() {
            let e = file_ranges(&locked, "op", 1000).expect_err("an unreadable file passed");
            assert!(
                e.contains(&format!("{} cannot be read", locked.display())),
                "{e}"
            );
            assert!(e.contains("Permission denied"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A line for the user that does not parse refuses: what it grants is
    /// not known. A bad line for another user is not the caller's concern.
    #[test]
    fn a_line_for_the_user_that_does_not_parse_refuses() {
        let d = scratch("malformed");
        let f = d.join("subuid");
        for (bad, line) in [
            ("op:100000:65536\nop:x:10\n", 2),
            ("1000:100000\n", 1),
            ("op:4294967295:2\n", 1),
            ("op:1:2:3\n", 1),
        ] {
            std::fs::write(&f, bad).expect("write");
            let e = file_ranges(&f, "op", 1000).expect_err(bad);
            assert!(
                e.contains(&format!("{} line {line}, for operator 1000", f.display())),
                "{bad:?}: {e}"
            );
        }
        std::fs::write(&f, "other:x:10\n2000:1\nop:100000:0\nop:7:1\n").expect("write");
        assert_eq!(file_ranges(&f, "op", 1000), Ok(vec![(7, 1)]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Without its name a user's ranges by name cannot be found: no entry
    /// and a failed lookup both refuse (review cr-mzja2m).
    #[test]
    fn a_caller_without_a_user_entry_is_refused() {
        assert_eq!(caller_name(1000, Ok(Some("op".into()))), Ok("op".into()));
        let none = caller_name(1000, Ok(None)).expect_err("no entry passed");
        assert!(none.contains("UID 1000 has no user entry"), "{none}");
        let failed =
            caller_name(1000, Err(nix::errno::Errno::EIO)).expect_err("a failed lookup passed");
        assert!(
            failed.contains("the lookup of your user (UID 1000) failed"),
            "{failed}"
        );
    }

    #[test]
    fn the_top_of_a_range_is_its_last_id() {
        assert_eq!(top((100_000, 65_536)), 165_535);
        assert_eq!(top((7, 1)), 7);
        assert_eq!(top((4_294_967_294, 2)), u32::MAX);
    }

    #[test]
    fn the_map_names_the_caller_and_the_workload() {
        assert_eq!(
            map_args(42, 1000, 165_535),
            ["42", "0", "1000", "1", "1000", "165535", "1"]
        );
    }
}
