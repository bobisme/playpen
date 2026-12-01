//! Which hallpass commit playpen is built against, from `Cargo.lock` and,
//! for a registry source, from the unpacked crate's `.cargo_vcs_info.json`.
//!
//! Shared by `build.rs` and by `tests/build_revision.rs`, which drives it
//! against lock files and registry directories written by the test.
//!
//! For a registry source the commit is the `git.sha1` that `cargo publish`
//! wrote to `.cargo_vcs_info.json` in the unpacked crate under
//! `$CARGO_HOME/registry/src/*/hallpass-<version>/`. For a git source it is
//! the commit after `#` in the source. Anything else is an error: the
//! revision is never guessed.
//!
//! An unpacked registry crate is used only when the `.crate` file cargo
//! downloaded for it, `$CARGO_HOME/registry/cache/<registry>/hallpass-<version>.crate`,
//! has the SHA-256 that `Cargo.lock` locks as the package's `checksum`. So a
//! stale or other copy of the same version unpacked in another registry
//! directory fails the build instead of naming its commit. (The unpacked
//! files themselves are trusted as cargo trusts them: cargo builds from that
//! same directory.)

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

/// Where hallpass comes from, as `Cargo.lock` says.
#[derive(Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// A registry (crates.io), with the SHA-256 of the `.crate` file that
    /// `Cargo.lock` locks; the commit is in the unpacked crate.
    Registry { checksum: &'a str },
    /// A git checkout at this commit.
    Git(&'a str),
}

/// The locked hallpass package.
#[derive(Debug, PartialEq, Eq)]
pub struct Locked<'a> {
    pub version: &'a str,
    pub source: Source<'a>,
}

/// The revision and the files it was read from (empty for a git source).
#[derive(Debug, PartialEq, Eq)]
pub struct Revision {
    pub sha1: String,
    pub files: Vec<PathBuf>,
}

/// The hallpass commit for the lock file `lock`, looking for an unpacked
/// registry crate under `cargo_home`.
///
/// # Errors
///
/// No single hallpass package in the lock, a source that is neither a
/// registry nor a git commit, or a registry crate whose commit cannot be
/// read or is not the same in every registry directory.
pub fn revision(lock: &str, cargo_home: &Path) -> Result<Revision, String> {
    let locked = locked_hallpass(lock)?;
    match locked.source {
        Source::Git(rev) => Ok(Revision {
            sha1: rev.to_owned(),
            files: Vec::new(),
        }),
        Source::Registry { checksum } => registry_revision(cargo_home, locked.version, checksum)
            .map_err(|e| format!("hallpass {}: {e}", locked.version)),
    }
}

/// The `hallpass` package's version and source in `Cargo.lock`.
///
/// # Errors
///
/// No hallpass package, more than one, or one without a version or with a
/// source this file does not know.
pub fn locked_hallpass(lock: &str) -> Result<Locked<'_>, String> {
    let mut blocks = lock
        .split("[[package]]")
        .filter(|block| block.lines().any(|l| l.trim() == "name = \"hallpass\""));
    let block = blocks.next().ok_or("no package named hallpass is locked")?;
    if blocks.next().is_some() {
        return Err("more than one hallpass package is locked".to_owned());
    }
    let field = |key: &str| {
        block.lines().find_map(|l| {
            l.trim()
                .strip_prefix(key)
                .and_then(|r| r.strip_prefix(" = \""))
                .and_then(|r| r.strip_suffix('"'))
        })
    };
    let version = field("version").ok_or("the hallpass package has no version")?;
    let source = field("source")
        .ok_or("the hallpass package has no source (a path dependency names no commit)")?;
    let source = if let Some(git) = source.strip_prefix("git+") {
        // As before the registry release: the commit after `#`.
        let rev = git
            .split_once('#')
            .map(|(_, rev)| rev)
            .filter(|rev| rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| format!("the git source {source:?} names no 40-character commit"))?;
        Source::Git(rev)
    } else if source.starts_with("registry+") || source.starts_with("sparse+") {
        let checksum = field("checksum")
            .filter(|c| c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .ok_or("the registry package hallpass has no 64-character checksum")?;
        Source::Registry { checksum }
    } else {
        return Err(format!("hallpass has an unknown source {source:?}"));
    };
    Ok(Locked { version, source })
}

/// The `git.sha1` of every `.cargo_vcs_info.json` of hallpass `version`
/// unpacked under `home/registry/src/*/`. There must be at least one; for
/// each, the downloaded `home/registry/cache/<registry>/hallpass-<version>.crate`
/// must have the SHA-256 `checksum` that the lock gives, its JSON must hold a
/// commit, and all commits must agree. The files read are returned, the
/// `.crate` files with them.
///
/// # Errors
///
/// The registry directory cannot be listed, no registry has the version
/// unpacked, a copy has no downloaded `.crate` or one with another checksum,
/// a JSON file cannot be read or has no valid `git.sha1`, or two copies name
/// different commits.
pub fn registry_revision(home: &Path, version: &str, checksum: &str) -> Result<Revision, String> {
    let src = home.join("registry").join("src");
    let entries = std::fs::read_dir(&src)
        .map_err(|e| format!("cannot list {} for the unpacked crate: {e}", src.display()))?;
    let mut registries: Vec<PathBuf> = entries
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot list {}: {e}", src.display()))?;
    registries.sort();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut first: Option<(String, PathBuf)> = None;
    for registry in registries {
        let krate = registry.join(format!("hallpass-{version}"));
        if !krate.is_dir() {
            continue;
        }
        let name = registry.file_name().unwrap_or_default();
        let download = home
            .join("registry")
            .join("cache")
            .join(name)
            .join(format!("hallpass-{version}.crate"));
        check_download(&krate, &download, checksum)?;
        let file = krate.join(".cargo_vcs_info.json");
        let text = std::fs::read_to_string(&file)
            .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        let this = vcs_sha1(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        match &first {
            Some((sha1, first_file)) if *sha1 != this => {
                return Err(format!(
                    "{} says commit {sha1} but {} says {this}; remove the stale copy",
                    first_file.display(),
                    file.display()
                ));
            }
            Some(_) => {}
            None => first = Some((this, file.clone())),
        }
        files.push(download);
        files.push(file);
    }
    let (sha1, _) = first.ok_or_else(|| {
        format!(
            "no registry under {} has hallpass-{version} unpacked (run cargo fetch)",
            src.display()
        )
    })?;
    Ok(Revision { sha1, files })
}

/// The unpacked crate `krate` was downloaded as `download`, whose SHA-256
/// must be the lock's `checksum`.
fn check_download(krate: &Path, download: &Path, checksum: &str) -> Result<(), String> {
    let bytes = std::fs::read(download).map_err(|e| {
        format!(
            "{} has no downloaded {} to check against the checksum in Cargo.lock ({e}); remove {} and run cargo fetch",
            krate.display(),
            download.display(),
            krate.display()
        )
    })?;
    let sum = Sha256::digest(&bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        });
    if sum == checksum {
        Ok(())
    } else {
        Err(format!(
            "{} has SHA-256 {sum}, not the checksum {checksum} that Cargo.lock locks: {} is a stale or other copy; remove it and {} and run cargo fetch",
            download.display(),
            krate.display(),
            download.display()
        ))
    }
}

/// The `git.sha1` of a `.cargo_vcs_info.json`: 40 lowercase hex characters.
///
/// # Errors
///
/// Not JSON, no `git.sha1` string, or a value that is not 40 lowercase hex
/// characters.
pub fn vcs_sha1(text: &str) -> Result<String, String> {
    let info: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let sha1 = info
        .get("git")
        .and_then(|g| g.get("sha1"))
        .and_then(serde_json::Value::as_str)
        .ok_or("no git.sha1 string")?;
    if sha1.len() == 40 && sha1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(sha1.to_owned())
    } else {
        Err(format!(
            "git.sha1 {sha1:?} is not 40 lowercase hex characters"
        ))
    }
}
