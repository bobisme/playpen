//! Builds the observer's BPF sensor (`src/observer/bpf/sensor.bpf.c`) into
//! `$OUT_DIR/sensor.bpf.o`, which `src/observer/load.rs` embeds.
//!
//! The build needs only clang and llvm-strip (`CLANG` and `LLVM_STRIP`
//! name others). The libbpf headers the program includes are vendored
//! under `src/observer/bpf/include/bpf/` (libbpf 1.8.0), and the kernel
//! types come from `src/observer/bpf/vmlinux.h`, generated from the BTF of
//! Linux 7.3.6-arch1-2 by `src/observer/bpf/gen_vmlinux.c`. CO-RE relocates
//! every field access against the running kernel's BTF at load, so the
//! header does not tie the object to that kernel. The header's SHA-256 is
//! pinned below: a changed header fails the build until the pin is changed
//! with it.
//!
//! Debug information is stripped (`llvm-strip -g`); the BTF and its CO-RE
//! records stay. Source paths in the BTF are relative to the package root.

use std::path::Path;
use std::process::Command;

use sha2::{Digest as _, Sha256};

/// SHA-256 of `src/observer/bpf/vmlinux.h`.
pub const VMLINUX_H_SHA256: &str =
    "d7c44802f13d4c6d68ab7891e51cee97df89434a1993cdd3a691be9040f1e514";

/// The files the object is built from, relative to the package root.
pub const INPUTS: &[&str] = &[
    "src/observer/bpf/sensor.bpf.c",
    "src/observer/bpf/vmlinux.h",
    "src/observer/bpf/include/bpf/bpf_helpers.h",
    "src/observer/bpf/include/bpf/bpf_helper_defs.h",
    "src/observer/bpf/include/bpf/bpf_tracing.h",
    "src/observer/bpf/include/bpf/bpf_core_read.h",
    "src/observer/bpf/include/bpf/bpf_endian.h",
    "tests/bpf/verdict_unix_send.bpf.c",
];

/// Compiles the sensor into `out/sensor.bpf.o`, and these test-only
/// objects, which only the guest tests embed:
///
/// - `tests/bpf/verdict_unix_send.bpf.c` into `out/verdict_unix_send.bpf.o`
///   for `tests/guest_sensor.rs`;
/// - the sensor with `SENSOR_TEST` (a live-lineage map of 64 entries and
///   the `tcfg` map that injects a storage failure or skips the second
///   stage) into `out/sensor_test.bpf.o`, and with `SENSOR_PLANT_SKIP_THREADS`
///   as well (threads get no origin) into `out/sensor_skip_threads.bpf.o`,
///   for `tests/guest_origin.rs`.
///
/// # Errors
///
/// A message naming what failed: the header's digest, or the compiler or
/// strip step with its status.
pub fn build(root: &Path, out: &Path) -> Result<(), String> {
    let header = root.join("src/observer/bpf/vmlinux.h");
    let bytes =
        std::fs::read(&header).map_err(|e| format!("cannot read {}: {e}", header.display()))?;
    let sum = Sha256::digest(&bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        });
    if sum != VMLINUX_H_SHA256 {
        return Err(format!(
            "{} has SHA-256 {sum}, not the pinned {VMLINUX_H_SHA256} (build/sensor.rs)",
            header.display()
        ));
    }
    let sensor = "src/observer/bpf/sensor.bpf.c";
    compile(root, sensor, &[], &out.join("sensor.bpf.o"))?;
    compile(
        root,
        sensor,
        &["-DSENSOR_TEST"],
        &out.join("sensor_test.bpf.o"),
    )?;
    compile(
        root,
        sensor,
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_SKIP_THREADS"],
        &out.join("sensor_skip_threads.bpf.o"),
    )?;
    compile(
        root,
        "tests/bpf/verdict_unix_send.bpf.c",
        &[],
        &out.join("verdict_unix_send.bpf.o"),
    )
}

/// Compiles `source` (relative to `root`) with the preprocessor `defines`
/// into `object` and strips its debug information.
fn compile(root: &Path, source: &str, defines: &[&str], object: &Path) -> Result<(), String> {
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".to_owned());
    let status = Command::new(&clang)
        .current_dir(root)
        .args([
            "-g",
            "-O2",
            "-target",
            "bpf",
            "-D__TARGET_ARCH_x86",
            "-Wall",
            "-Werror",
            "-Wno-missing-declarations",
            "-fdebug-compilation-dir=.",
            "-Isrc/observer/bpf",
            "-Isrc/observer/bpf/include",
        ])
        .args(defines)
        .args(["-c", source, "-o"])
        .arg(object)
        .status()
        .map_err(|e| format!("cannot run {clang}: {e}"))?;
    if !status.success() {
        return Err(format!("{clang} failed to compile {source}: {status}"));
    }
    let strip = std::env::var("LLVM_STRIP").unwrap_or_else(|_| "llvm-strip".to_owned());
    let status = Command::new(&strip)
        .arg("-g")
        .arg(object)
        .status()
        .map_err(|e| format!("cannot run {strip}: {e}"))?;
    if !status.success() {
        return Err(format!(
            "{strip} -g failed on {}: {status}",
            object.display()
        ));
    }
    Ok(())
}
