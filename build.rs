//! Records the hallpass commit that playpen is built against as the
//! compile-time variable `PLAYPEN_HALLPASS_REVISION`, so `playpen version`
//! and the pass broker's `hello` can name the ledger format they write.
//! The rules are in `build/hallpass_revision.rs`.
//!
//! It also compiles the observer's BPF sensor into `$OUT_DIR/sensor.bpf.o`
//! (`build/sensor.rs`).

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
    let _ = writeln!(out, "cargo:rerun-if-changed=build/sensor.rs");
    let _ = writeln!(out, "cargo:rerun-if-env-changed=CLANG");
    let _ = writeln!(out, "cargo:rerun-if-env-changed=LLVM_STRIP");
    for input in sensor::INPUTS {
        let _ = writeln!(out, "cargo:rerun-if-changed={input}");
    }
    let out_dir = std::env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR is not set"));
    sensor::build(Path::new(&dir), Path::new(&out_dir)).unwrap_or_else(|e| panic!("{e}"));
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
