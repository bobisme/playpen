# Spike S07: which file, process and socket effects the hooks establish

Throwaway spike code for plan §14.12 and §15 S07 (bn-24im). It goes once the sensor's own tests
replace it (§15: "When the feature is built, the spike's check becomes one of its tests and the
script goes").

## Rerun

Needs KVM, QEMU (with the `blkdebug` block driver), clang, gcc, libbpf, liburing, e2fsprogs, zstd
and python3 on an x86_64 host whose `/boot/vmlinuz-linux` is the running kernel (its BTF builds
`vmlinux.h`). No root on the host; root only inside the guest.

```sh
S07_DIR=/some/empty/scratch/dir bash docs/spikes/s07/cycle.sh paths,overlay,bench RUN
```

`S07_DIR` must be an existing directory given in canonical form, outside the repository, not `/`
or a direct child of it, and not `$HOME` or a direct child of it. It must be new and empty for
each cycle: `cycle.sh` writes the `.s07-scratch` marker with a token of that cycle, and `build.sh`,
`stage.sh` and `fetch.sh` run only inside that cycle (they check the token). Otherwise the scripts refuse before
writing or deleting anything (`guard.sh`). `boot.sh` refuses to start beside another `qemu` or with
40 GiB or less of available memory. The run takes about five minutes. Results land in
`$S07_DIR/RUN/`. `cycle.sh` exits non-zero unless QEMU exited 0, the guest reached its end marker,
every test printed one `RESULT` line and all were ok, every program attached, the third-round events named the right objects, every bench run
exited 0 with the expected program count, and the host's read of the disks matched (`verify.sh`,
`hostcheck.sh`).

## Files

| File | What it is |
|---|---|
| `src/sensor.bpf.c` | The BPF object: LSM, `fentry`/`fexit` and tracepoint programs. Observe only; emits for enrolled thread groups (and, for three completion hooks, for any task, marked) |
| `src/loader.c` | Loads the object; `paths` runs each driver test enrolled and prints its events; `bench` and `bench-enrolled` alternate detached and attached runs; `S07_SKIP` names programs to leave out |
| `src/driver.c`, `src/round2.inc` | One effect path per invocation, a positive or a failed control, with its own ground-truth check; also the loopback receivers and the cooperative target processes |
| `src/sysloop.c` | The syscall-heavy unrelated workload |
| `src/gen_vmlinux.c`, `src/proto.c` | Write `vmlinux.h` from kernel BTF; print a function's BTF prototype |
| `build.sh`, `stage.sh`, `genbuild.py`, `boot.sh`, `init.sh`, `fetch.sh`, `cycle.sh` | Build, make the disks rootlessly, boot the guest, guest init, read the results disk, all in one |
| `guard.sh` | The `S07_DIR` check that `build.sh`, `stage.sh` and `cycle.sh` run first |
| `verify.sh` | Pass or fail for one run; `cycle.sh` exits with its status |
| `bindcheck.py` | Checks that the third-round tests' events name the right object: UDP destination, Unix peer socket, the file of an `fsync`, the file of an `mprotect` |
| `analyze.py`, `bench.py`, `hostcheck.sh` | Per-test hook summary, overhead summary, host-side read of the work, EIO and tiny disks against the expected content (exit 1 on any mismatch) |
| `coverage-draft.json` | The §14.12 table in `coverage.json` shape |
| `results/` | From the cited run: `summary.txt`, `overlay.txt`, `hostcheck.txt`, `bench-summary.txt`, `verify.txt`, `bindcheck.txt`, `versions.txt`, target logs |

## Not kept here

The disk images, the raw event log and the serial log of the cited run (run15, 2026-12-04) stay out
of the tree. Their SHA-256, for matching a kept copy:

| File | SHA-256 |
|---|---|
| `root.img` | `9cc62499003ccc9f6c8db2a3009294f50e00e29d135219ccd1f962c63816de53` |
| `work.img` (after the run) | `020185f51eea70c880d817a56a4e2a0e3ce2ccff5b53635a9e5d07529e9b35fa` |
| `out.img` (after the run) | `86f84da7329030e5e34e870ab4fd985d546732fb1b0c1e1a7677cba4b51d6a5b` |
| `tiny.img` (after the run) | `7b148a0095981dbedba7552db43b42845f1232dd5607d98265899b7750d5bb9e` |
| `eio.img` (after the run) | `54d2e928b18b709bb69fbad3d5dda1874d917101d53e0164640f4d27ffe2950e` |
| `paths.txt` (raw events) | `f480dacd1c0a2724a2eccb0532ba1c51727e29af6c27045362077b54c1e8e1d0` |
| `serial-run15.log` | `5954bce59652a6ca310ffda3e7c5b7cb7c36b877fa459d287fb3debf367483b6` |

A rerun does not give the same hashes: the images carry timestamps and UUIDs. Compare the results
files instead.
