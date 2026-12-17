# Spike S08: missing observation never produces a clean report

Throwaway spike code for plan §14.14 and §15 S08 (bn-253y). It goes once the journal and evaluator have
tests of their own (§15: "When the feature is built, the spike's check becomes one of its tests and the
script goes"). The harness follows the S06 spike's (`docs/spikes/s06/`, removed by bn-znw9; in the history before it).

## Rerun

Needs KVM, QEMU (with the `blkdebug` block driver), clang, gcc, libbpf, e2fsprogs and python3 on an x86_64
host whose `/boot/vmlinuz-linux` is the running kernel (its BTF builds `vmlinux.h`). No root on the host;
root only inside the guest.

```sh
S08_DIR=/some/empty/scratch/dir bash docs/spikes/s08/cycle.sh RUN
bash docs/spikes/s08/plants.sh /some/empty/scratch/dir RUN
```

`S08_DIR` must be an existing directory given in canonical form, outside the repository, not `/`
or a direct child of it, and not `$HOME` or a direct child of it. It must be new and empty for
each cycle: `cycle.sh` writes the `.s08-scratch` marker with a token of that cycle, and `build.sh`,
`stage.sh` and `fetch.sh` run only inside that cycle (they check the token). Otherwise the scripts
refuse before writing or deleting anything (`guard.sh`). `RUN` must be letters, digits, `_` or `-`.
`boot.sh` refuses to start beside another `qemu` or with 40 GiB or less of available memory. The
cycle takes about two minutes. Results land in `$S08_DIR/RUN/`. `cycle.sh` exits non-zero if a stage
failed or `verify.sh` failed: QEMU's exit status, the guest's end marker, for every test in `tests.txt`
its harness log, truth file and end record, every program attached in every sensor load, no timeout or
setup failure, verdicts from the unplanted evaluator, and exactly one analyzer result per test, each
`ok`. `plants.sh` exits non-zero unless every plant is caught and the unmodified copy passes.

## What runs

In the guest, for each test of `tests.txt`, `harness NAME` starts:

- `loader`: loads the sensor as a new epoch (a random 64-bit number), pins its maps under
  `/sys/fs/bpf/s08` and attaches its 4 programs. The links are not pinned, so the programs detach when
  the loader dies.
- `collector`: reads the pinned ring and the loss counters outside it, writes one journal per run and
  freezes the cgroup of each run it finds a loss for.
- the groups, each a `work` process tree in its own cgroup. The harness enrolls a group as a run: it
  writes the run registry (key, starting sequence number, recursion misses at enrollment), the run's
  counters and the root's origin through its pidfd.

On the host, `evaluate.py` classifies each journal, as it reached the disk, as `clean`, `findings` or
`incomplete`. `analyze.py` checks the verdicts and the isolation against the ground truth: the
workload's own log of its tasks and writes, the harness's log of what it did and forced and of the
kernel's frozen state, and the eio disk image.

## Files

| File | What it is |
|---|---|
| `src/sensor.bpf.c` | The BPF object: origin in task storage set at `lsm/task_alloc` with a live-lineage entry (a failed insertion is counted as loss and marked with an incident), the second stage at `tp_btf/task_newtask`, `lsm/task_free`, `lsm/file_permission` for marker writes. Each record of a run takes the run's next sequence number before it reserves ring space; a failed reservation is counted in the run's counters. Writes to `/mark/corrupt` and `/mark/short` emit a record the decoder must reject (fault injection); `S08_SLOWTRACE` puts an empty `bpf_loop` in the second stage |
| `src/common.h` | Ring record, run counters, run registry and journal layouts |
| `src/loader.c` | Loads, pins, attaches, waits; SIGTERM prints each program's recursion misses |
| `src/collector.c` | The collector (header comment). Fault injection `S08_TEAR`; planted recovery faults `S08_NAIVE` and `S08_NOEPOCH` |
| `src/harness.c` | The scenarios (one per test) and the supervisor's part: enrollment, the run's end in the registry, signals to the collector and loader, the kill after a freeze. Its `H` records are ground truth |
| `src/work.c` | The workloads. Each task writes its truth line (pidfs inode, label, each marker write) to `truth-NAME.log` |
| `src/util.h`, `src/gen_vmlinux.c` | Helpers; `vmlinux.h` from kernel BTF (copied from S06) |
| `tests.txt` | The test list: name, environment, and the expected verdict, cgroup state and exit per group |
| `evaluate.py` | The evaluator (docstring: every rule that makes a run incomplete); `--plant` gives the broken evaluators `plants.sh` uses |
| `analyze.py` | Checks C1-C7 (docstring) and, per test, that the forced failure happened (C4) |
| `verify.sh` | Pass or fail for one run; `cycle.sh` exits with its status |
| `plants.sh` | 16 planted failures on copies of a finished run (each must fail) and the unmodified copy (must pass) |
| `build.sh`, `stage.sh`, `boot.sh`, `init.sh`, `fetch.sh`, `cycle.sh`, `guard.sh` | Build, make the disks rootlessly, boot the guest, guest init, read the disks with `debugfs`, all in one; the `S08_DIR` check |
| `results/` | From the cited run (run1, 2026-12-04): `verdicts.txt`, `analysis.txt`, `verify.txt`, `log.txt` (the guest's console summary); `repeats.txt` (the analyzer results of two repeats); `plants.txt` (`plants.sh` on the cited run). `verdicts.txt`, `analysis.txt` and `verify.txt` were made again on the host after the three runs, with the final `analyze.py`, which adds one information line to the restart tests; the guest-side code did not change |

## Not kept here

The disk images, the journals, the harness logs, the truth files and the serial log of the cited run
stay out of the tree. Their SHA-256, for matching a kept copy:

| File | SHA-256 |
|---|---|
| `root.img` | `e25ec23671c4f2a63fdffc545efdbc17a980ff2cbd72c7f3001e9cb6fb4ae77d` |
| `out.img` (after the run) | `e33e2f11f5540cd94bc321d0efce125d9e6b44cfe7d6b21a0773e66f82d58752` |
| `tiny.img` (after the run) | `0cee0edfdf5e99afb30ca5ff1995b19a2091cbbdafb1b10fdd5b33a5ff81d12a` |
| `eio.img` (after the run) | `7decb5010b8009f210445ff6965f558f7ded23be4177d7336b2d5f35308f3345` |
| `serial-run1.log` | `ce3c05fcd51b16f75a86a93f0f321f76f1c8c57665ecd2831f31b1edaa1b09a6` |
| the fetched journals, concatenated (`cat j-*.bin u-*.bin tiny/*.bin eio/*.bin` in `run1/`) | `7b234ab3ca3fc3ce91f8e944f420401d8df2a9bbe0da96c1607968e27dcf7c60` |
| the truth files, concatenated (`cat truth-*.log`) | `31cd6bb83770f7704bf64e75cd32b6a640269927cbdd4c4eb90381828cb6cfef` |
| the harness logs, concatenated (`cat h-*.log`) | `fad7ba6cab3e48662d3a1c8a181f260ae2555f04479015175022184eda83d1e4` |
| the collector status logs, concatenated (`cat cstatus-*.log`) | `784e7ce560145f8f79080bac2603ceab3037cb044af05df0c817ca5afc5095b7` |

The concatenations take the files in the glob order of the `en_US.UTF-8` locale.

A rerun does not give the same hashes: the images carry timestamps and UUIDs, and the journals carry
epochs, keys, PIDs and times. Compare the analysis instead.

Versions: Linux `7.3.6-arch1-2` (host and guest), clang 23.1.5, gcc 16.2.1, libbpf 1.8.0, QEMU 11.1.3,
e2fsprogs 1.47.4, Python 3.14.5.
