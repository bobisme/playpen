//! Read-only grants under `--profile native` (`--ro PATH`; docs/sandbox-plan.md,
//! section 7.1; bn-m3v).
//!
//! Each granted directory or file appears inside at the path it has on the
//! host, read-only, without setuid programs or device nodes. The host path
//! matters: an install that links to its own absolute path, as mise's
//! Python does, silently falls back to something else when bound elsewhere.
//!
//! The command's subordinate ID reads the caller's files through their
//! "other" bits, so a file packed `0640` in a crate archive would stop a
//! build. P finds such files before anything runs ([`scan`]); stage I shows
//! a readable copy of each in its place, up to [`COPY_CAP`] bytes in all,
//! and the report lists them. A directory the command could not search, or
//! copies beyond the cap, are refused with a list instead.
//!
//! P records each grant's and substitute's device and inode ([`Object`]).
//! Stage I opens them again without following any link, a substitute only
//! beneath its grant, and refuses an object that is not the one P checked:
//! a parent swapped for a link after the check cannot lead elsewhere
//! (review cr-2p5dkj).

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

/// The most bytes of readable copies one run makes; they live in memory.
pub const COPY_CAP: u64 = 64 * 1024 * 1024;

/// How many paths a refusal lists.
const LISTED: usize = 10;

/// Directories a grant may not lie in: the private root brings them in
/// already, read-only, or makes them for the run.
const UNDER: [&str; 8] = [
    "/usr", "/bin", "/lib", "/lib64", "/sbin", "/proc", "/dev", "/sys",
];

/// Directories the private root shows read-only from the host, where they exist.
const SHOWN: [&str; 5] = ["/usr", "/bin", "/lib", "/lib64", "/sbin"];

/// Whether the private root shows `path` already, read-only, at its place.
///
/// It does when the path lies, canonically, under one of the host
/// directories the root brings in. Such a path needs no `--ro` grant, and
/// is refused one.
#[must_use]
pub fn shown_by_root(path: &Path) -> bool {
    std::fs::canonicalize(path).is_ok_and(|p| SHOWN.iter().any(|s| p.starts_with(s)))
}

/// Directories the private root makes, which a grant may not replace.
const BUILT: [&str; 5] = ["/etc", "/tmp", "/var", "/var/tmp", "/home"];

/// Checks one `--ro` path and returns it canonical.
///
/// # Errors
/// When it does not exist, is `/`, is or holds one of `homes` (see
/// [`homes`]), is a directory the private root makes, or lies where the
/// root brings in the host's tree already.
pub fn check(given: &Path, homes: &[PathBuf]) -> Result<PathBuf, String> {
    let shown = given.display();
    let path = std::fs::canonicalize(given).map_err(|e| format!("--ro {shown}: {e}"))?;
    let at = path.display();
    if path == Path::new("/") {
        return Err(format!(
            "--ro {shown}: granting / would bring in the whole host"
        ));
    }
    if let Some(home) = homes.iter().find(|h| h.starts_with(&path)) {
        return Err(format!(
            "--ro {shown}: {at} is or holds your home {}; grant the directories in it the command needs, such as ~/.cargo/registry",
            home.display()
        ));
    }
    if BUILT.iter().any(|b| path == Path::new(b)) {
        return Err(format!(
            "--ro {shown}: the private root makes {at} for the run; grant what in it the command needs"
        ));
    }
    if let Some(top) = UNDER.iter().find(|u| path.starts_with(u)) {
        return Err(format!(
            "--ro {shown}: {at} is under {top}, which the private root brings in read-only already or keeps out"
        ));
    }
    let meta = std::fs::metadata(&path).map_err(|e| format!("--ro {shown}: {e}"))?;
    if !(meta.is_dir() || meta.is_file()) {
        return Err(format!(
            "--ro {shown}: {at} is neither a directory nor a regular file"
        ));
    }
    Ok(path)
}

/// A host object as P checked it: its canonical path, and the device and
/// inode stage I must find there again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Canonical host path.
    pub path: PathBuf,
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
}

impl Object {
    fn at(path: PathBuf, meta: &std::fs::Metadata) -> Self {
        Self {
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// The homes no grant may be or hold.
///
/// They are the caller's from the account database (required: `HOME` may
/// be unset or point elsewhere), `HOME` as given, and the command's private
/// home at `private`; each canonical where it exists on the host.
///
/// # Errors
/// When the account database has no home for the caller.
pub fn homes(env_home: Option<&Path>, private: &Path) -> Result<Vec<PathBuf>, String> {
    let account = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|u| u.dir)
        .filter(|d| d.is_absolute())
        .ok_or("--ro needs your home directory from the account database, which has none for you; nothing was granted")?;
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut out = vec![canonical(&account), account];
    if let Some(h) = env_home.filter(|h| h.is_absolute()) {
        out.push(canonical(h));
        out.push(h.to_path_buf());
    }
    out.push(private.to_path_buf());
    out.dedup();
    Ok(out)
}

/// Checks every `--ro` path: canonical, in order, without repeats.
///
/// # Errors
/// As [`check`].
pub fn check_all(given: &[PathBuf], homes: &[PathBuf]) -> Result<Vec<Object>, String> {
    let mut out: Vec<Object> = Vec::new();
    for g in given {
        let p = check(g, homes)?;
        if out.iter().any(|o| o.path == p) {
            continue;
        }
        let meta =
            std::fs::symlink_metadata(&p).map_err(|e| format!("--ro {}: {e}", g.display()))?;
        out.push(Object::at(p, &meta));
    }
    // Shallowest first, so a grant inside another is mounted on top of it.
    out.sort_by_key(|o| o.path.components().count());
    Ok(out)
}

/// What the command's ID could not read in the grants.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Unreadable {
    /// Regular files without read for others, with their sizes.
    pub files: Vec<(Object, u64)>,
    /// Directories without read and search for others.
    pub dirs: Vec<PathBuf>,
}

/// Whether others can read a file with `mode`.
#[must_use]
pub const fn file_readable(mode: u32) -> bool {
    mode & 0o004 != 0
}

/// Whether others can list and search a directory with `mode`.
#[must_use]
pub const fn dir_searchable(mode: u32) -> bool {
    mode & 0o005 == 0o005
}

/// Walks `root` without following links and lists what others cannot read.
///
/// # Errors
/// When a directory cannot be listed by the caller either.
pub fn scan(root: &Path, out: &mut Unreadable) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(p) = pending.pop() {
        let meta = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("--ro: cannot inspect {}: {e}", p.display()))?;
        let mode = meta.permissions().mode();
        if meta.is_file() {
            if !file_readable(mode) {
                let size = meta.size();
                out.files.push((Object::at(p, &meta), size));
            }
        } else if meta.is_dir() {
            if !dir_searchable(mode) {
                out.dirs.push(p);
                continue;
            }
            let entries = std::fs::read_dir(&p)
                .map_err(|e| format!("--ro: cannot list {}: {e}", p.display()))?;
            for entry in entries {
                let entry = entry.map_err(|e| format!("--ro: cannot list {}: {e}", p.display()))?;
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

fn listed(paths: impl Iterator<Item = String>, total: usize) -> String {
    let mut shown: Vec<String> = paths.take(LISTED).collect();
    if total > LISTED {
        shown.push(format!("and {} more", total - LISTED));
    }
    shown.join(", ")
}

/// The files to show as readable copies, after checking what [`scan`]
/// found against the cap.
///
/// # Errors
/// When a directory cannot be searched by the command, or the copies would
/// pass [`COPY_CAP`].
pub fn substitutes(found: Unreadable) -> Result<Vec<Object>, String> {
    if !found.dirs.is_empty() {
        return Err(format!(
            "--ro: the command's ID could not list or search {} granted director{} ({}); grant a narrower path, or make them readable with chmod o+rx",
            found.dirs.len(),
            if found.dirs.len() == 1 { "y" } else { "ies" },
            listed(
                found.dirs.iter().map(|d| d.display().to_string()),
                found.dirs.len()
            )
        ));
    }
    let bytes: u64 = found.files.iter().map(|(_, s)| s).sum();
    if bytes > COPY_CAP {
        let mut big = found.files;
        big.sort_by_key(|f| std::cmp::Reverse(f.1));
        return Err(format!(
            "--ro: {} granted file(s) are not readable by the command's ID, and readable copies of them would take {} MiB, more than the {} MiB playpen makes; largest: {}; grant a narrower path, or make them readable with chmod o+r",
            big.len(),
            bytes.div_ceil(1024 * 1024),
            COPY_CAP / (1024 * 1024),
            listed(
                big.iter()
                    .map(|(o, s)| format!("{} ({} KiB)", o.path.display(), s.div_ceil(1024))),
                big.len()
            )
        ));
    }
    let mut files: Vec<Object> = found.files.into_iter().map(|(o, _)| o).collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Scans every grant and returns the files to substitute.
///
/// # Errors
/// As [`scan`] and [`substitutes`].
pub fn plan(grants: &[Object]) -> Result<Vec<Object>, String> {
    let mut found = Unreadable::default();
    for g in grants {
        scan(&g.path, &mut found)?;
    }
    substitutes(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_are_read_through_the_other_bits() {
        assert!(file_readable(0o644) && file_readable(0o604));
        assert!(!file_readable(0o640) && !file_readable(0o600));
        assert!(dir_searchable(0o755) && dir_searchable(0o705));
        assert!(!dir_searchable(0o750) && !dir_searchable(0o701) && !dir_searchable(0o704));
    }

    #[test]
    fn unreadable_files_become_substitutes_up_to_the_cap() {
        let obj = |p: &str| Object {
            path: p.into(),
            dev: 1,
            ino: 2,
        };
        let found = Unreadable {
            files: vec![(obj("/g/b"), 10), (obj("/g/a"), 20)],
            dirs: vec![],
        };
        assert_eq!(substitutes(found), Ok(vec![obj("/g/a"), obj("/g/b")]));
        let over = Unreadable {
            files: vec![(obj("/g/big"), COPY_CAP), (obj("/g/one"), 1)],
            dirs: vec![],
        };
        let e = substitutes(over).err().unwrap_or_default();
        assert!(
            e.contains("largest: /g/big") && e.contains("chmod o+r"),
            "{e}"
        );
        let dirs = Unreadable {
            files: vec![],
            dirs: (0..12).map(|i| PathBuf::from(format!("/g/d{i}"))).collect(),
        };
        let e = substitutes(dirs).err().unwrap_or_default();
        assert!(
            e.contains("12 granted directories") && e.contains("and 2 more"),
            "{e}"
        );
    }

    #[test]
    fn grants_that_would_undo_the_root_are_refused() {
        let home = std::env::temp_dir();
        for bad in ["/", "/usr/lib", "/proc", "/dev", "/sys", "/etc", "/tmp"] {
            assert!(check(Path::new(bad), &[]).is_err(), "{bad}");
        }
        assert!(check(Path::new("/nonexistent-playpen-grant"), &[]).is_err());
        let homes = [home.clone()];
        let e = check(&home, &homes).err().unwrap_or_default();
        assert!(e.contains("is or holds your home"), "{e}");
        if let Some(parent) = home.parent() {
            assert!(check(parent, &homes).is_err());
        }
        assert!(check(Path::new("/etc/ssl"), &[]).is_ok() || !Path::new("/etc/ssl").exists());
    }

    #[test]
    fn the_account_home_is_protected_whatever_home_says() {
        let account = nix::unistd::User::from_uid(nix::unistd::getuid())
            .ok()
            .flatten()
            .map(|u| u.dir);
        let Some(account) = account else { return };
        let homes = homes(
            Some(Path::new("/nonexistent-home")),
            Path::new("/home/user"),
        )
        .unwrap_or_default();
        assert!(homes.contains(&account), "{homes:?}");
        if account.exists() {
            let e = check(&account, &homes).err().unwrap_or_default();
            assert!(e.contains("is or holds your home"), "{e}");
        }
        let unset = super::homes(None, Path::new("/home/user")).unwrap_or_default();
        assert!(unset.contains(&account) && unset.contains(&PathBuf::from("/home/user")));
    }
}
