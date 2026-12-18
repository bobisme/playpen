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
    "tests/bpf/inject.bpf.c",
    "tests/bpf/refuse_cgroup_write.bpf.c",
];

/// The test-only sensors: their defines and object names (see [`build`]).
const TEST_SENSORS: &[(&[&str], &str)] = &[
    (&["-DSENSOR_TEST", "-DRB_BYTES=4096"], "sensor_ring4k.bpf.o"),
    (&["-DSENSOR_TEST", "-DKARGS_TASKS=1"], "sensor_kargs1.bpf.o"),
    (
        &["-DSENSOR_TEST", "-DKARGS_TASKS=1", "-DKARGS_DEPTH=2"],
        "sensor_kargs1_depth2.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DLINEAGE_ENTRIES=16"],
        "sensor_lineage16.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_SLOW_STAGE2=20000"],
        "sensor_slow_stage2.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_DEST_ONLY"],
        "sensor_dest_only.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_ZERO_READ_INODE"],
        "sensor_zero_read_inode.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_FINAL_ONLY"],
        "sensor_final_only.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_THREAD_CONNECT"],
        "sensor_thread_connect.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_FIFO"],
        "sensor_no_fifo.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_UDP_PEER"],
        "sensor_udp_peer.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_GSO"],
        "sensor_no_gso.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_UDP_ANY_HEADER"],
        "sensor_udp_any_header.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_FSYNC_ORACLE"],
        "sensor_fsync_oracle.bpf.o",
    ),
    (
        &[
            "-DSENSOR_TEST",
            "-DSENSOR_FSYNC_ORACLE",
            "-DSENSOR_PLANT_FSYNC_ENTRY_ONLY",
        ],
        "sensor_fsync_entry_only.bpf.o",
    ),
    (&["-DSENSOR_TEST", "-DDIO_ENTRIES=1"], "sensor_dio1.bpf.o"),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_GUARD"],
        "sensor_no_guard.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DDIO_DONE_ENTRIES=1", "-DSENSOR_DIO_HOLD"],
        "sensor_dio_done1.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_RELEASE"],
        "sensor_no_release.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_BACKSTOP"],
        "sensor_no_backstop.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_PENDING"],
        "sensor_no_pending.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_NEXT_CHECK"],
        "sensor_no_next_check.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_MMSG"],
        "sensor_no_mmsg.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_ULP_IGNORED"],
        "sensor_ulp_ignored.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_XDP"],
        "sensor_no_xdp.bpf.o",
    ),
    // bn-1bh9: no packet-device record, and one that names a driver only
    // by the loader's table of built-in drivers' operations.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_DEVICE"],
        "sensor_no_device.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_DEVICE_NO_OWNER"],
        "sensor_device_no_owner.bpf.o",
    ),
    // bn-g5qr: no cgroup move record; and the same with no guard, so that
    // a run task may write cgroup.procs.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_CGROUP_ATTACH"],
        "sensor_no_cgroup_attach.bpf.o",
    ),
    (
        &[
            "-DSENSOR_TEST",
            "-DSENSOR_PLANT_NO_GUARD",
            "-DSENSOR_PLANT_NO_CGROUP_ATTACH",
        ],
        "sensor_no_guard_no_cgroup_attach.bpf.o",
    ),
    // bn-g5qr, review th-2qa4ev: a move record that trusts the tracepoint
    // (every move moved), and one that looks only at the task it names.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_MOVE_UNCHECKED"],
        "sensor_move_unchecked.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_MOVE_NAMED_ONLY"],
        "sensor_move_named_only.bpf.o",
    ),
    // bn-314v: no shared writable mapping refused, no mapping refused for
    // its file's reads, and a PROT_NONE mapping of an unreadable file let
    // through at mmap_file.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_MAP_WRITE"],
        "sensor_no_map_write.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_MAP_READ"],
        "sensor_no_map_read.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_MAP_NONE_ALLOWED"],
        "sensor_map_none_allowed.bpf.o",
    ),
    // The independent review of bn-314v: no fail-closed refusal for a task
    // whose run's policy is missing (S1), and userfaultfd and io_uring
    // allowed (N3).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_FAIL_CLOSED"],
        "sensor_no_fail_closed.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_ANON_ALLOWED"],
        "sensor_anon_allowed.bpf.o",
    ),
    // Review th-bhenz7 of cr-cdsjm3: every S_PRIVATE tmpfs inode the run's.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_PRIVATE_OWNED"],
        "sensor_private_owned.bpf.o",
    ),
    // bn-1774: no creation record of a run's memfd.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_MEMFD_NEW"],
        "sensor_no_memfd_new.bpf.o",
    ),
    // bn-285i (review th-3jwom3): a sensor whose helper threads' calls get no
    // vfs_write session, as when the tracer skips a task with no return
    // stack.
    (
        &["-DSENSOR_TEST", "-DSENSOR_TEST_HELPER_NO_SESSION"],
        "sensor_helper_no_session.bpf.o",
    ),
    // bn-1774's fix round (independent review F1): the probe that reaches
    // memfd_new from mprotect, with the memfd_create gate and without it.
    (
        &["-DSENSOR_TEST", "-DSENSOR_TEST_MEMFD_PROBE"],
        "sensor_memfd_probe.bpf.o",
    ),
    (
        &[
            "-DSENSOR_TEST",
            "-DSENSOR_TEST_MEMFD_PROBE",
            "-DSENSOR_PLANT_MEMFD_ANY_CALL",
        ],
        "sensor_memfd_probe_any_call.bpf.o",
    ),
    // bn-3r89: no record of a run task's io_uring use; and none of a ring's
    // mapping removed (review th-3jtn35).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_IO_URING"],
        "sensor_no_io_uring.bpf.o",
    ),
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_URING_UNMAP"],
        "sensor_no_uring_unmap.bpf.o",
    ),
    // bn-3r89: no record of a shared writable mapping a policy run held
    // from before its enrollment.
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_SHARED_HELD"],
        "sensor_no_shared_held.bpf.o",
    ),
    // ... and one that tests VM_WRITE instead of VM_MAYWRITE (review of
    // round 5: a mapping protected PROT_NONE before the walk).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_SHARED_PROT"],
        "sensor_shared_prot.bpf.o",
    ),
    // ... and one whose walk never says a root's memory is shared with a
    // process outside its thread group (review th-2k8y74).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_MM_SHARED_IGNORED"],
        "sensor_mm_shared_ignored.bpf.o",
    ),
    // ... and one whose walk can make no root's watch entry, as when the
    // kernel has no memory for it (review of round 8; independent review,
    // finding 3).
    (
        &["-DSENSOR_TEST", "-DSENSOR_TEST_VMSHARE_FAIL"],
        "sensor_vmshare_fail.bpf.o",
    ),
    // ... and one that marks no watched root for a task it makes sharing
    // its memory (independent review, finding 4).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_VM_WATCH"],
        "sensor_no_vm_watch.bpf.o",
    ),
    // ... and one whose walk does not flag a root with a second thread
    // (review fr1 of bn-3r89, N1).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_WALK_THREADS_IGNORED"],
        "sensor_walk_threads_ignored.bpf.o",
    ),
    // ... and one whose walk does not look at a root's io_uring task
    // context (independent review, finding 1).
    (
        &["-DSENSOR_TEST", "-DSENSOR_PLANT_NO_URING_TASK"],
        "sensor_no_uring_task.bpf.o",
    ),
    // The hot programs as fentry and fexit programs, as before 14.22
    // (bn-1jih), for guest_recursion's comparison of the records.
    (
        &["-DSENSOR_TEST", "-DSENSOR_HOT_TRAMPOLINE"],
        "sensor_hot_trampoline.bpf.o",
    ),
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
///   for `tests/guest_origin.rs`;
/// - for `tests/guest_origin_corpus.rs` (bn-znw9), the sensor with
///   `SENSOR_TEST` and `kargs` sized for one task (`KARGS_TASKS=1`) into
///   `out/sensor_kargs1.bpf.o`, and that two sessions deep
///   (`KARGS_DEPTH=2`, the plant) into `out/sensor_kargs1_depth2.bpf.o`;
/// - for `tests/guest_collect.rs`, the collector's loss tests: the sensor
///   with `SENSOR_TEST` and a 4 KiB ring (`RB_BYTES=4096`) into
///   `out/sensor_ring4k.bpf.o`, with a lineage map of 16 entries
///   (`LINEAGE_ENTRIES=16`) into `out/sensor_lineage16.bpf.o`, and with an
///   empty `bpf_loop` of 20,000 iterations in the second stage of run tasks
///   (`SENSOR_SLOW_STAGE2=20000`) into `out/sensor_slow_stage2.bpf.o`; and
///   `tests/bpf/inject.bpf.c`, which puts a record of the test's choosing
///   into a sensor's ring, into `out/inject.bpf.o` (also used by
///   `tests/guest_controls.rs`, bn-flf6);
/// - for `tests/guest_effects.rs`, three planted sensors: one that names a
///   splice's or copy's destination as its source
///   (`SENSOR_PLANT_DEST_ONLY`) into `out/sensor_dest_only.bpf.o`, one
///   whose read records lack the inode number
///   (`SENSOR_PLANT_ZERO_READ_INODE`) into `out/sensor_zero_read_inode.bpf.o`,
///   and one whose exec records name only the final file
///   (`SENSOR_PLANT_FINAL_ONLY`) into `out/sensor_final_only.bpf.o`;
///   two more for the peer and FIFO tests (bn-14b9): one that binds a
///   stream send to its thread's last connection instead of its socket's
///   (`SENSOR_PLANT_THREAD_CONNECT`) into
///   `out/sensor_thread_connect.bpf.o`, and one that writes no `K_FIFO`
///   record (`SENSOR_PLANT_NO_FIFO`) into `out/sensor_no_fifo.bpf.o`;
///   and two for the UDP tests (bn-2f2p): one that names a send's
///   destination from its socket's peer at exit (`SENSOR_PLANT_UDP_PEER`)
///   into `out/sensor_udp_peer.bpf.o`, and one that ignores every GSO
///   segment size (`SENSOR_PLANT_NO_GSO`) into `out/sensor_no_gso.bpf.o`,
///   and one that takes a destination from a header with IPv4 options or an
///   IPv6 extension header (`SENSOR_PLANT_UDP_ANY_HEADER`) into
///   `out/sensor_udp_any_header.bpf.o`;
/// - for `tests/guest_writes.rs` (bn-28xt): the sensor with the fsync
///   oracle, which records the file ext4's fsync was called on and holds
///   each fsync after its entry read (`SENSOR_FSYNC_ORACLE`), into
///   `out/sensor_fsync_oracle.bpf.o`, and with it a sensor whose fsync
///   exit names the entry's file whatever the call synced
///   (`SENSOR_PLANT_FSYNC_ENTRY_ONLY`) into
///   `out/sensor_fsync_entry_only.bpf.o`; a sensor that can track one
///   asynchronous direct I/O request at a time (`DIO_ENTRIES=1`) into
///   `out/sensor_dio1.bpf.o`; and one that can hand over one completion
///   at a time and holds each (`DIO_DONE_ENTRIES=1`, `SENSOR_DIO_HOLD`)
///   into `out/sensor_dio_done1.bpf.o`;
/// - for `tests/guest_guard.rs` (bn-37h7), and for the cgroup widening of
///   `tests/guest_controls.rs` (bn-flf6): a sensor whose guard programs
///   attach and refuse nothing (`SENSOR_PLANT_NO_GUARD`) into
///   `out/sensor_no_guard.bpf.o`;
/// - for `tests/guest_observed.rs` (bn-1yt3):
///   `tests/bpf/refuse_cgroup_write.bpf.c`, an LSM program that refuses
///   one UID's writes to `cgroup.freeze` and `cgroup.kill`, into
///   `out/refuse_cgroup_write.bpf.o`; and for its socket release cases
///   (bn-1wy5), a sensor that writes no release (`SENSOR_PLANT_NO_RELEASE`),
///   of a socket or a memfd, into `out/sensor_no_release.bpf.o`; and for
///   its memfd cases (bn-1774), a sensor that writes no memfd creation
///   record (`SENSOR_PLANT_NO_MEMFD_NEW`) into
///   `out/sensor_no_memfd_new.bpf.o`, and the probe that reaches the memfd
///   creation from `mprotect` (`SENSOR_TEST_MEMFD_PROBE`) into
///   `out/sensor_memfd_probe.bpf.o`, the same without the `memfd_create`
///   gate (`SENSOR_PLANT_MEMFD_ANY_CALL`) into
///   `out/sensor_memfd_probe_any_call.bpf.o`; and for its `io_uring` cases
///   (bn-3r89), a sensor that writes no `K_IO_URING` record
///   (`SENSOR_PLANT_NO_IO_URING`) into `out/sensor_no_io_uring.bpf.o`, and
///   one that writes none of a ring's mapping removed
///   (`SENSOR_PLANT_NO_URING_UNMAP`) into `out/sensor_no_uring_unmap.bpf.o`,
///   and one that writes no record of a shared writable mapping a policy
///   run held from before its enrollment (`SENSOR_PLANT_NO_SHARED_HELD`)
///   into `out/sensor_no_shared_held.bpf.o`, and one that finds such a
///   mapping by `VM_WRITE` rather than `VM_MAYWRITE`
///   (`SENSOR_PLANT_SHARED_PROT`) into `out/sensor_shared_prot.bpf.o`,
///   and one whose walk never flags a root's memory shared with a process
///   outside its thread group (`SENSOR_PLANT_MM_SHARED_IGNORED`) into
///   `out/sensor_mm_shared_ignored.bpf.o`, one whose walk can make no
///   root's watch entry (`SENSOR_TEST_VMSHARE_FAIL`) into
///   `out/sensor_vmshare_fail.bpf.o`, one that marks no watched root
///   (`SENSOR_PLANT_NO_VM_WATCH`) into `out/sensor_no_vm_watch.bpf.o`, one
///   whose walk does not flag a root with a second thread
///   (`SENSOR_PLANT_WALK_THREADS_IGNORED`) into
///   `out/sensor_walk_threads_ignored.bpf.o`, and
///   one whose walk does not look at a root's `io_uring` task context
///   (`SENSOR_PLANT_NO_URING_TASK`) into `out/sensor_no_uring_task.bpf.o`;
/// - for `tests/guest_observed.rs`'s stop cases (bn-g5qr): a sensor that
///   writes no cgroup move record (`SENSOR_PLANT_NO_CGROUP_ATTACH`) into
///   `out/sensor_no_cgroup_attach.bpf.o`; and for `tests/guest_cgroup.rs`,
///   the same whose guard refuses nothing as well (`SENSOR_PLANT_NO_GUARD`,
///   so a run task may write `cgroup.procs`) into
///   `out/sensor_no_guard_no_cgroup_attach.bpf.o`; and two whose move
///   record does not establish which tasks moved: one that takes every
///   move as made (`SENSOR_PLANT_MOVE_UNCHECKED`) into
///   `out/sensor_move_unchecked.bpf.o`, one that looks only at the task the
///   tracepoint names (`SENSOR_PLANT_MOVE_NAMED_ONLY`) into
///   `out/sensor_move_named_only.bpf.o`.
///
/// The sensor refuses each of those twenty-seven defines without `SENSOR_TEST`
/// (`#error`), so none can reach the released object.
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
    for (defines, name) in TEST_SENSORS {
        compile(root, sensor, defines, &out.join(name))?;
    }
    compile(
        root,
        "tests/bpf/inject.bpf.c",
        &[],
        &out.join("inject.bpf.o"),
    )?;
    compile(
        root,
        "tests/bpf/refuse_cgroup_write.bpf.c",
        &[],
        &out.join("refuse_cgroup_write.bpf.o"),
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
