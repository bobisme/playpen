//! Records the hallpass commit that playpen is built against as the
//! compile-time variable `PLAYPEN_HALLPASS_REVISION`, so `playpen version`
//! and the pass broker's `hello` can name the ledger format they write.
//! The rules are in `build/hallpass_revision.rs`.
//!
//! It also compiles the observer's BPF sensor into `$OUT_DIR/sensor.bpf.o`
//! (`build/sensor.rs`), and records `PLAYPEN_QUALIFY_SUITE_ID`: a hash of
//! the package's version and of the sources of the observed-native
//! qualification, its suite (`tests/observed_qualify.rs`), its coverage
//! table and its rows, which qualify and the suite are both built with,
//! so qualify can tell a suite built from another source (independent
//! review F6 of bn-2rlo).

#![allow(
    clippy::disallowed_methods,
    reason = "the build runs clang and llvm-strip at build time, never on a run's path (bn-3cwg)"
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};

#[path = "build/hallpass_revision.rs"]
mod hallpass_revision;
#[path = "build/sensor.rs"]
mod sensor;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_owned());
    let lock = Path::new(&dir).join("Cargo.lock");
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "cargo:rerun-if-changed=Cargo.lock");
    let _ = writeln!(out, "cargo:rerun-if-changed=build/hallpass_revision.rs");
    let _ = writeln!(out, "cargo:rerun-if-env-changed=CARGO_HOME");
    let text = std::fs::read_to_string(&lock)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", lock.display()));
    let found = hallpass_revision::revision(&text, &cargo_home())
        .unwrap_or_else(|e| panic!("{}: {e}", lock.display()));
    for file in &found.files {
        let _ = writeln!(out, "cargo:rerun-if-changed={}", file.display());
    }
    let _ = writeln!(
        out,
        "cargo:rustc-env=PLAYPEN_HALLPASS_REVISION={}",
        found.sha1
    );
    let suite_id = qualify_suite_id(Path::new(&dir), &mut out);
    let _ = writeln!(out, "cargo:rustc-env=PLAYPEN_QUALIFY_SUITE_ID={suite_id}");
    let _ = writeln!(out, "cargo:rerun-if-changed=build/sensor.rs");
    let _ = writeln!(out, "cargo:rerun-if-env-changed=CLANG");
    let _ = writeln!(out, "cargo:rerun-if-env-changed=LLVM_STRIP");
    for input in sensor::INPUTS {
        let _ = writeln!(out, "cargo:rerun-if-changed={input}");
    }
    let out_dir = std::env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR is not set"));
    sensor::build(Path::new(&dir), Path::new(&out_dir)).unwrap_or_else(|e| panic!("{e}"));
}

/// The sources of the observed-native qualification [`qualify_suite_id`]
/// hashes.
const QUALIFY_SOURCES: [&str; 3] = [
    "tests/observed_qualify.rs",
    "src/observer/coverage.json",
    "src/qualification/observed.rs",
];

/// The first 16 bytes, in hex, of the SHA-256 of the package's version
/// and each of [`QUALIFY_SOURCES`] (its length, then its bytes).
fn qualify_suite_id(dir: &Path, out: &mut impl std::io::Write) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(
        std::env::var("CARGO_PKG_VERSION")
            .unwrap_or_default()
            .as_bytes(),
    );
    for rel in QUALIFY_SOURCES {
        let _ = writeln!(out, "cargo:rerun-if-changed={rel}");
        let path = dir.join(rel);
        let bytes =
            std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    let mut id = String::new();
    for b in &h.finalize()[..16] {
        let _ = std::fmt::Write::write_fmt(&mut id, format_args!("{b:02x}"));
    }
    id
}

/// `$CARGO_HOME`, or `~/.cargo` when it is unset, as cargo itself does.
fn cargo_home() -> PathBuf {
    if let Some(home) = std::env::var_os("CARGO_HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(home);
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| panic!("neither CARGO_HOME nor HOME is set"));
    Path::new(&home).join(".cargo")
}
