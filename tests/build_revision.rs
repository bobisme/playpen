//! The rules `build.rs` uses to name the hallpass commit, driven against
//! lock files and registry directories written by the test.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};

#[path = "../build/hallpass_revision.rs"]
mod hallpass_revision;

use hallpass_revision::{Locked, Source, locked_hallpass, revision, vcs_sha1};

const SHA: &str = "c49daca22181193d5b0299a6767336c96d3707f8";
const OTHER: &str = "7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff";
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// What the test writes as each downloaded `.crate` file.
const CRATE: &[u8] = b"a downloaded hallpass crate";

/// The SHA-256 of `bytes`, as `Cargo.lock` writes a checksum.
fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// A lock file with one hallpass package of `version` from `source` (no
/// source line when `None`).
fn lock(version: &str, source: Option<&str>) -> String {
    let source = source.map_or_else(String::new, |s| format!("source = \"{s}\"\n"));
    format!(
        "version = 4\n\n[[package]]\nname = \"clap\"\nversion = \"4.6.8\"\nsource = \"{REGISTRY}\"\n\n[[package]]\nname = \"hallpass\"\nversion = \"{version}\"\n{source}checksum = \"{}\"\n",
        sha256(CRATE)
    )
}

/// A new, empty `CARGO_HOME` for one test.
fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "playpen-build-revision-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("registry").join("src")).unwrap_or_else(|e| panic!("{e}"));
    dir
}

/// Unpacks a hallpass `version` under `registry` with this
/// `.cargo_vcs_info.json`, downloaded as [`CRATE`]. Returns the `.crate`
/// and the JSON file.
fn unpack(home: &Path, registry: &str, version: &str, vcs_info: &str) -> [PathBuf; 2] {
    unpack_from(home, registry, version, vcs_info, Some(CRATE))
}

/// As [`unpack`], downloaded as `download` (no `.crate` when `None`).
fn unpack_from(
    home: &Path,
    registry: &str,
    version: &str,
    vcs_info: &str,
    download: Option<&[u8]>,
) -> [PathBuf; 2] {
    let cache = home.join("registry").join("cache").join(registry);
    std::fs::create_dir_all(&cache).unwrap_or_else(|e| panic!("{e}"));
    let crate_file = cache.join(format!("hallpass-{version}.crate"));
    let _ = std::fs::remove_file(&crate_file);
    if let Some(bytes) = download {
        std::fs::write(&crate_file, bytes).unwrap_or_else(|e| panic!("{e}"));
    }
    let krate = home
        .join("registry")
        .join("src")
        .join(registry)
        .join(format!("hallpass-{version}"));
    std::fs::create_dir_all(&krate).unwrap_or_else(|e| panic!("{e}"));
    let file = krate.join(".cargo_vcs_info.json");
    std::fs::write(&file, vcs_info).unwrap_or_else(|e| panic!("{e}"));
    [crate_file, file]
}

fn info(sha: &str) -> String {
    format!("{{\n  \"git\": {{\n    \"sha1\": \"{sha}\"\n  }},\n  \"path_in_vcs\": \"\"\n}}")
}

#[test]
fn a_registry_crate_names_the_commit_it_was_published_from() {
    let home = home("registry");
    let files = unpack(&home, "index.crates.io-1", "0.2.0", &info(SHA));
    // Another version beside it is not read.
    unpack(&home, "index.crates.io-1", "0.1.0", &info(OTHER));
    let found = revision(&lock("0.2.0", Some(REGISTRY)), &home).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(found.sha1, SHA);
    assert_eq!(found.files, files);
    let sparse = revision(
        &lock("0.2.0", Some("sparse+https://index.crates.io/")),
        &home,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(sparse.sha1, SHA);
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn every_registry_copy_must_agree() {
    let home = home("agree");
    let a = unpack(&home, "index.crates.io-1", "0.2.0", &info(SHA));
    let b = unpack(&home, "mirror-2", "0.2.0", &info(SHA));
    let found = revision(&lock("0.2.0", Some(REGISTRY)), &home).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(found.sha1, SHA);
    assert_eq!(found.files, [a, b].concat());
    unpack(&home, "mirror-2", "0.2.0", &info(OTHER));
    let e = revision(&lock("0.2.0", Some(REGISTRY)), &home)
        .err()
        .unwrap_or_default();
    assert!(e.contains(SHA) && e.contains(OTHER), "{e}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_missing_or_bad_commit_fails_and_is_never_guessed() {
    let home = home("bad");
    let e = revision(&lock("0.2.0", Some(REGISTRY)), &home)
        .err()
        .unwrap_or_default();
    assert!(e.contains("no registry under"), "{e}");
    for (bad, why) in [
        (info(&SHA.to_uppercase()), "lowercase hex"),
        (info(&SHA[..39]), "lowercase hex"),
        (info(&format!("{}g", &SHA[..39])), "lowercase hex"),
        ("{\"path_in_vcs\": \"\"}".to_owned(), "no git.sha1"),
        ("{\"git\": {\"sha1\": 7}}".to_owned(), "no git.sha1"),
        ("not json".to_owned(), "not JSON"),
    ] {
        unpack(&home, "index.crates.io-1", "0.2.0", &bad);
        let e = revision(&lock("0.2.0", Some(REGISTRY)), &home)
            .err()
            .unwrap_or_default();
        assert!(e.contains(why), "{bad}: {e}");
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn only_the_download_the_lock_checksums_is_read() {
    let home = home("checksum");
    unpack(&home, "index.crates.io-1", "0.2.0", &info(SHA));
    let lock = lock("0.2.0", Some(REGISTRY));
    assert_eq!(revision(&lock, &home).map(|r| r.sha1), Ok(SHA.to_owned()));
    // A stale or other copy of the same version in another registry
    // directory: its download is not the locked one, so the build fails
    // even though its commit would be read without complaint.
    unpack_from(
        &home,
        "other-2",
        "0.2.0",
        &info(OTHER),
        Some(b"another crate"),
    );
    let e = revision(&lock, &home).err().unwrap_or_default();
    assert!(
        e.contains("not the checksum") && e.contains("other-2"),
        "{e}"
    );
    // An unpacked copy with no download to check fails too.
    unpack_from(&home, "other-2", "0.2.0", &info(SHA), None);
    let e = revision(&lock, &home).err().unwrap_or_default();
    assert!(e.contains("has no downloaded"), "{e}");
    // A lock with no checksum for a registry package fails.
    let bare = lock.replace(&format!("checksum = \"{}\"\n", sha256(CRATE)), "");
    let e = revision(&bare, &home).err().unwrap_or_default();
    assert!(e.contains("no 64-character checksum"), "{e}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_git_source_keeps_its_commit() {
    let home = home("git");
    let git = format!("git+https://github.com/bobisme/hallpass?rev={OTHER}#{OTHER}");
    let found = revision(&lock("0.2.0", Some(&git)), &home).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(found.sha1, OTHER);
    assert_eq!(found.files, Vec::<PathBuf>::new());
    assert_eq!(
        locked_hallpass(&lock("0.2.0", Some(&git))),
        Ok(Locked {
            version: "0.2.0",
            source: Source::Git(OTHER),
        })
    );
    let short = "git+https://github.com/bobisme/hallpass#7c06ea8";
    assert!(revision(&lock("0.2.0", Some(short)), &home).is_err());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn any_other_lock_fails() {
    let home = home("other");
    unpack(&home, "index.crates.io-1", "0.2.0", &info(SHA));
    let no_source = revision(&lock("0.2.0", None), &home)
        .err()
        .unwrap_or_default();
    assert!(no_source.contains("no source"), "{no_source}");
    let path = revision(&lock("0.2.0", Some("path+file:///x")), &home)
        .err()
        .unwrap_or_default();
    assert!(path.contains("unknown source"), "{path}");
    let twice = format!(
        "{}\n[[package]]\nname = \"hallpass\"\nversion = \"0.1.0\"\nsource = \"{REGISTRY}\"\n",
        lock("0.2.0", Some(REGISTRY))
    );
    let e = revision(&twice, &home).err().unwrap_or_default();
    assert!(e.contains("more than one"), "{e}");
    let e = revision("version = 4\n", &home).err().unwrap_or_default();
    assert!(e.contains("no package named hallpass"), "{e}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn the_vcs_info_of_the_published_crate_parses() {
    assert_eq!(vcs_sha1(&info(SHA)), Ok(SHA.to_owned()));
}
