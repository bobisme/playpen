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
//! refuse when the caller has no range, when the launcher has
//! `no_new_privs` (their file capabilities are then not granted), and when
//! the launcher already runs inside a user namespace that maps one ID.
//!
//! Until each run gets an ID of its own, every native run uses the top ID of
//! the caller's range.

use std::path::PathBuf;

/// The workload's user and group ID inside C's user namespace.
pub const INNER: u32 = 1000;

/// The command's host IDs and the tools that map them (`PLAYPEN_NEWUIDMAP`
/// and `PLAYPEN_NEWGIDMAP` override where the tools are).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    /// The command's user ID on the host.
    pub uid: u32,
    /// The command's group ID on the host.
    pub gid: u32,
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

/// Finds the caller's ranges and the mapping tools, or says what is missing.
///
/// # Errors
/// When the caller's name cannot be found, a file cannot be read, the
/// caller has no range in it, or a tool is missing.
pub fn resolve() -> Result<Workload, String> {
    let uid = nix::unistd::getuid();
    let name = nix::unistd::User::from_uid(uid)
        .ok()
        .flatten()
        .map_or_else(String::new, |u| u.name);
    let read = |path: &str| {
        std::fs::read_to_string(path).map_err(|e| {
            format!("--profile native needs a subordinate range for you in {path}, which cannot be read: {e}")
        })
    };
    let missing = |path: &str| {
        format!(
            "--profile native needs a subordinate range for you ({}, uid {uid}) in {path}, and there is none; an administrator adds one with usermod --add-subuids and --add-subgids",
            if name.is_empty() { "no name" } else { &name }
        )
    };
    let uids =
        range(&read("/etc/subuid")?, &name, uid.as_raw()).ok_or_else(|| missing("/etc/subuid"))?;
    let gids =
        range(&read("/etc/subgid")?, &name, uid.as_raw()).ok_or_else(|| missing("/etc/subgid"))?;
    let tool = |env: &str, name: &str| {
        crate::tools::find(env, name).ok_or_else(|| {
            format!("--profile native needs {name} (shadow's uidmap tools), which was not found")
        })
    };
    let picked = (top(uids), top(gids));
    let mut groups: Vec<u32> = nix::unistd::getgroups()
        .map_err(|e| format!("--profile native cannot list your groups: {e}"))?
        .into_iter()
        .map(nix::unistd::Gid::as_raw)
        .collect();
    groups.push(nix::unistd::getgid().as_raw());
    if let Some(why) = collision(picked.0, picked.1, uid.as_raw(), &groups) {
        return Err(why);
    }
    Ok(Workload {
        uid: picked.0,
        gid: picked.1,
        newuidmap: tool("PLAYPEN_NEWUIDMAP", "newuidmap")?,
        newgidmap: tool("PLAYPEN_NEWGIDMAP", "newgidmap")?,
    })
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
