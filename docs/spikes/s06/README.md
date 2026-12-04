# Spike S06: origin and identity under concurrency and ID reuse

Throwaway spike code for plan §14.13 and §15 S06 (bn-229s). It goes once the sensor's own tests
replace it (§15: "When the feature is built, the spike's check becomes one of its tests and the
script goes"). The harness follows `docs/spikes/s07/`.

## Rerun

Needs KVM, QEMU, clang, gcc, libbpf, liburing, e2fsprogs and python3 on an x86_64 host whose
`/boot/vmlinuz-linux` is the running kernel (its BTF builds `vmlinux.h`). No root on the host; root
only inside the guest.

```sh
S06_DIR=/some/empty/scratch/dir bash docs/spikes/s06/cycle.sh RUN
```

`S06_DIR` must be an existing directory given in canonical form, outside the repository, not `/`
or a direct child of it, and not `$HOME` or a direct child of it. It must be new and empty for
each cycle: `cycle.sh` writes the `.s06-scratch` marker with a token of that cycle, and `build.sh`,
`stage.sh` and `fetch.sh` run only inside that cycle (they check the token). Otherwise the scripts
refuse before writing or deleting anything (`guard.sh`). `RUN` must be letters, digits, `_` or `-`.
`boot.sh` refuses to start beside another `qemu` or with 40 GiB or less of available memory. The
cycle takes about 20 seconds. Results land in `$S06_DIR/RUN/`. `cycle.sh` exits non-zero if a stage
failed or `verify.sh` failed: QEMU's exit status, the guest's end marker, for every test in
`tests.txt` its output, every program attached, every group's exit status 0, no timeout, and exactly
one analyzer result with the expected verdict (`ok`, and `planted-detected` for the planted sensor).

## Files

| File | What it is |
|---|---|
| `src/sensor.bpf.c` | The BPF object: origin in task storage set at `lsm/task_alloc` (refuses with `-ENOMEM`), second stage at `tp_btf/task_newtask`, `lsm/task_free`, `sched_process_fork` and `sched_process_exec` for comparison, `lsm/file_permission` for marker writes, `fexit/vfs_write` to count recursion misses. `-DPLANT_NOTHREAD` builds the planted variant that skips threads |
| `src/loader.c` | One sensor load per test: starts each group at once, enrolls a group with `RUN > 0` through its pidfd, prints every event, the counters and each program's recursion misses |
| `src/driver.c` | The workloads. Each task it creates writes its real lineage to `/out/truth.log`: its own pidfs inode (`pidfd_open` and `fstat`), its creator's, its run as the loader stated it, and each marker write's file inode |
| `src/gen_vmlinux.c` | Writes `vmlinux.h` from kernel BTF (copied from S07) |
| `tests.txt` | The test list: name, environment, groups. The guest runs it; `verify.sh` and `analyze.py` read it |
| `build.sh`, `stage.sh`, `boot.sh`, `init.sh`, `fetch.sh`, `cycle.sh` | Build, make the disks rootlessly, boot the guest, guest init, read the results disk, all in one |
| `guard.sh` | The `S06_DIR` check that `build.sh`, `stage.sh`, `fetch.sh` and `cycle.sh` run first |
| `analyze.py` | Joins the sensor's events with the driver's truth by pidfs inode and file inode; one `RESULT` per test. It also checks each run task's stored birth and parent birth against the truth's creator |
| `verify.sh` | Pass or fail for one run; `cycle.sh` exits with its status |
| `plants.sh` | `plants.sh S06_DIR RUN`: planted failures of `analyze.py` and `verify.sh` on copies of a finished run (each must fail, the unmodified copy must pass); P9 and P10 change a stored parent birth, in a second-stage event and in a `task_free` incident |
| `results/` | From the cited run (run4): `analysis.txt`, `verify.txt`, `log.txt` (the guest's console summary); `repeats.txt` (run5 and run6); `plants.txt` (`plants.sh` on run4) |

## Not kept here

The disk images, the raw event files and the serial log of the cited run (run4, 2026-12-04) stay
out of the tree. Their SHA-256, for matching a kept copy:

| File | SHA-256 |
|---|---|
| `root.img` | `d9144d26e1db8dc73b5ff14be66fe1c0ebba1f31a67c821489a2e9326a0069c5` |
| `out.img` (after the run) | `56ac8da13fcbae9d43ba5b14e659470d70aa1aa64af19d00980cd30c05677c22` |
| `serial-run4.log` | `fad59431b65403ee61896ce0d31b0c127521f4544aa3575b8c949b630d6a4ffe` |
| `truth.log` | `247e35dee7ec0812364a15990cc2bb3372966fdb7c2995410c8e5efcd75a735c` |
| `storm.txt` | `5daaec9e5097e084c93152886ad6dd8a472dd5c50a589c4f6ee31b433a9066cd` |
| `threads.txt` | `15580aa8f371fe37eb85c682e55fb0aed12ba0545e94ce643f883d4eec7fcdfa` |
| `iouring.txt` | `e73fdba6f4d48b9bccbaed61c5faab6b2682a3a523adfe4e5c1ffb2cd25ab52e` |
| `intocg.txt` | `498bb2f4519c8b5ac667b00d2cc51cdecc83ed48d1366b5adc855973712d7d82` |
| `inject.txt` | `d0753dd5c13ca64e1af9c3ccb8dfa7a4fa1c04365766c1a158c859a7c88f7ac0` |
| `nonleader.txt` | `1b5cd3e67cb59da6ef2646000c18f9023cc710c7439fc90981425872330f6f34` |
| `reparent.txt` | `5dd9b2a86e0eb2b863e6393094957183e938753cd23f1bd043ecbcf16decfbf6` |
| `creds.txt` | `5d3ff51bbf40f03626bc074add88df5adc0a9b6c5efb69a9df20658ad7c13aba` |
| `pidns.txt` | `cae2910ccc2219c211599f0240dab95b6a4033f2b3034795bf4e0097dbf47cac` |
| `cgmove.txt` | `526961904d91ea944ea45443663ed1c0671e214109abd90762c640ae8256cfa9` |
| `nstrans.txt` | `7df88be6cc22ca1db0492e95cf97b9e3f57326682623195e9c21b43a471c5a2b` |
| `short.txt` | `e02e595f0072a0320407d5a3e0ffdcda0fa3e87ece95cd810691e041179e7987` |
| `idreuse.txt` | `d13d648f03eddf6cd6bc129f070e116cfab1b385411f9eb6596b47d1fc3a73a4` |
| `live.txt` | `12d93838ea7615e2d9613069ffa42597bd9168e77a7b6a2c6a373ff88bfa1eb6` |
| `pidreuse.txt` | `dd63e0c89e2a2e5ebccc91a4c0ed46d2699caf7f048c2eef849b42a184b524ca` |
| `capacity.txt` | `ab917a2f00277b1f689e312a39d8d1f2029f83911ef472b8866db53864af0012` |
| `capincident.txt` | `4c842819d9c96b96940e7c392e5f245c148bbb4f87daffe8b2ce694d8dff20db` |
| `rate.txt` | `974a0700358bf3423bca2c77eb652321c7a56a9c00e6722a8d24e8233db417e8` |
| `ratesmall.txt` | `d56e115527d35a832ab31056e82be6272b1c20e799aa102f950eb34064904342` |
| `plant.txt` | `0a9ca83a19a13b57ec4d8513f65bc50b9d5121695d6e556c5568544c343ff8b0` |

A rerun does not give the same hashes: the images carry timestamps and UUIDs, and the events carry
PIDs and times. Compare the analysis instead.

Versions: Linux `7.3.6-arch1-2` (host and guest), clang 23.1.5, gcc 16.2.1, libbpf 1.8.0, liburing
2.15, QEMU 11.1.3, e2fsprogs 1.47.4, Python 3.14.10.
