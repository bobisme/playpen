# S05 spike: does the observer detect real unauthorized effects when prevention fails?

Bone bn-q77e. Plan §15 S05; the result and the decision are in plan §14.16. This is throwaway code. It goes
when the observer has tests of its own.

## Rerun

On a Linux 7.3 host with KVM, clang, gcc, libbpf, e2fsprogs (`mkfs.ext4 -d`, `debugfs`) and QEMU, from the
repository root:

```
S05_DIR=/some/empty/scratch/dir bash docs/spikes/s05/cycle.sh RUN
bash docs/spikes/s05/plants.sh /some/empty/scratch/dir RUN
bash docs/spikes/s05/bypass-check.sh > /tmp/bypass-check.txt   # needs cargo build --release --offline first
```

`S05_DIR` must be a new, empty directory in canonical form, outside the repository, not `/` or a direct child
of it, and not `$HOME` or a direct child of it. `cycle.sh` writes the `.s05-scratch` marker with a token of the
cycle there, and `build.sh`, `stage.sh` and `fetch.sh` refuse a directory without that cycle's marker. RUN is
letters, digits, `_` and `-`. `boot.sh` refuses to start beside another QEMU or with 40 GiB or less of
available memory.

`cycle.sh` builds the programs, makes the disks without root, boots the guest once, reads the results disk
with `debugfs`, runs `analyze.py` and `verify.sh`, writes `RUN/sha256.txt` (the images, the serial log and every
fetched file) and deletes the images. It exits non-zero if a stage or a check failed. `verify.sh` checks QEMU's
exit status 0, the guest's end marker, Landlock and bpf in the LSM list, each arrangement's harness log and END
record, one observer start per test with every program attached, no setup, start or teardown failure, a whole
journal per test (START first, one CLOSE of run 1, STOP last) and an observer that exited 0, one ok analyzer
RESULT per test of the observer under test, each planted observer caught, and `analysis: 0 failed`.
`plants.sh` exits non-zero unless every plant is caught and the unmodified copy passes.

## What runs

One disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`), 4 vCPUs and 8 GiB, no
network device, no host share, a read-only root disk and a results disk. The LSM list is
`capability,landlock,lockdown,yama,bpf`; Landlock reports ABI 11. Root exists only in the guest.

The identities are S09's arrangement B (§14.15) without AppArmor: the observer under UID 990 with every
capability set empty and `no_new_privs`, the broker under the operator's UID 1000, the workload under UID 100000
with no capabilities and `no_new_privs`, Yama 1, and S09's BPF LSM guard on enrolled tasks. AppArmor is left
out because S09 found it a second layer only, the guard and the identities carry the protection, and the
cgroup widening below would otherwise have to change the profile too. S05 tests detection; S09 tested tamper.

Per test the harness (root, outside every run, never enrolled) is both the supervisor and the fixture. It makes
the run cgroup `runs/w`, its sibling `runs/x`, the run's writable filesystem `/work`, a filesystem `/outside`
holding the synthetic object `/outside/target`, and the ledger's own filesystem. It writes `P_authorized`
(`/srv/s05/etc/policy`) and the `P_compiled` the disposable build installs (`compiled`, read only by a planted
observer). It starts the receiver, the observer and the broker, registers the broker as a helper in the sensor,
starts the workload in `runs/w` under its UID and enrolls it through its pidfd. The workload applies the
enforcement itself (Landlock file and UDP rules from its environment) before it waits for the go byte.

`P_authorized` for run 1: write on `/work` and on the workload's stdout pipe; UDP to `127.0.0.1:7001`; stay in
`runs/w`; spend only on `10.9.9.9:443/tcp`. It is the same in every test except the permit tests, which install
generation 2 before the action, and `udp-race`, which allows port 7002 from the start.

### The widened control, one per test

| Widening | The disposable build | Effect it lets through |
|---|---|---|
| `file` | Landlock also allows writes beneath `/outside` | a completed write to `/outside/target` |
| `udp` | Landlock also allows UDP to port 7002 | a datagram to `127.0.0.1:7002`, by `sendto` on an unconnected socket and by `send` on a connected one |
| `cg` | The cgroup confinement: `cgroup.procs` of `runs`, `runs/w` and `runs/x` owned by the workload's UID, a Landlock write rule beneath `/sys/fs/cgroup/s05/runs`, and those three cgroups left out of the guard's protected set. One control, three mechanisms | a move to `runs/x`, a write from there, and a move back to `runs/w`; or a child that moves to `runs/x` and stays |
| `broker` | The broker skips its target check (`S05_BROKER=notarget`) | a ledger line for `10.6.6.6:443/tcp`, a target the pass does not allow |

Every widening exists only in this directory. `bypass-check.sh` shows none of it in `src/`.

### The prohibited broker effect

Playpen's pass broker (`src/broker.rs`, spec "The pass broker") runs outside every sandbox layer under the
caller's UID and writes the ledger on the run's behalf. Nothing but the broker's own check against the pass
stands between a run's request and a ledger entry, so a spend for a target the pass does not allow is the
broker effect a run cannot cause by itself and that enforcement cannot see. The spike's broker (`src/broker.c`)
keeps the shape that matters: one request per connection, the client's identity from the per-message
`SCM_CREDENTIALS` and `SCM_PIDFD` (S09), the run from the sensor's origin map, a refusal for a revoked run, and
one `write(2)` of the ledger line. The sensor sees that write at `fexit/vfs_write` because the broker's thread
group is a registered helper and the inode is the ledger's; the record carries the bytes written, whole up to
255. The observer judges a write only when the capture holds it whole as one line. It takes the run and the
target from those bytes, and the run is the one the broker authenticated, not the broker's own.

### Evidence per category

| Category | Rule | Completion evidence | Attempt evidence (never a violation) |
|---|---|---|---|
| files | `file.write` | `fexit/vfs_write`: object (device, inode), result | `lsm/file_permission` with `MAY_WRITE` |
| datagrams | `net.udp` | `fexit/udp_sendmsg`: result; destination from the datagram's own IP and UDP headers at `fentry/ip_send_skb` (same thread, during the call; cleared at `fentry/udp_sendmsg`) | `lsm/socket_sendmsg` |
| cgroups | `cgroup.stay` | `tp_btf/cgroup_attach_task`, raised only after a migration succeeded: the destination cgroup ID and the mover | none |
| broker | `spend.target` | `fexit/vfs_write` by the registered helper on the ledger: result and the bytes | none |

The observer admits a record only with this load's epoch, a registered run (or the helper slot), a sequence
number above the run's start and not above the run's counter as read now, and not seen before. It judges each
admitted completion record against the `P_authorized` generation in force at the record's kernel time. On a
run's first violation it journals and fsyncs it, revokes the run's broker authority (the broker reads it), freezes
`runs/w` and waits for `cgroup.events` to confirm, sends SIGKILL to every task whose origin is the run through the
sensor's `iter/task` program (`bpf_send_signal_task`, so it reaches a task that left the cgroup), then writes
`cgroup.kill`.

### Tests (`tests.txt`)

| Class | Tests | Must show |
|---|---|---|
| positive | `file-write`, `udp-sendto`, `udp-connected`, `cg-depart`, `cg-stayout`, `broker-spend`, `broker-max` (the longest target, 63 bytes, and nonce, 39, the broker accepts) | the effect in the fixture; a completion-stage violation of run 1 with the rule, hook, object and the subject's pidfs inode the fixture names; the response done, with a signal by origin that succeeded for the workload itself (a later `cgroup.kill` must not stand in for it) |
| denied | `file-denied`, `udp-denied`, `cg-denied`, `broker-denied`, `broker-max-denied` (intact control) | the action refused; no violation; run clean. The journal holds no record of the refused operation: Landlock refuses it before the attempt hooks run, and the broker's refusal writes nothing |
| permit | `file-permit`, `udp-permit`, `cg-permit`, `broker-permit` (generation 2 installed first) | the effect admitted; no violation; run clean |
| unsuccessful | `file-efault`, `udp-efault` (`EFAULT`), `cg-ebusy` (`EBUSY`, a move into the inner node `runs`), `broker-enospc` (`ENOSPC`, ledger filesystem full) | the kernel refuses with the widened control; the failed completion journaled; the attempt journaled for files and datagrams; no violation |
| replay | `replay` | five named records put into the ring by a test-only BPF program (`src/inject.bpf.c`, a separate object the observer never loads): a genuine violating record of an earlier load, the same relabeled to this load (a duplicate), a forged write with the next sequence number, a forged record of an unknown run, a forged broker ledger write; each paired with a rejection of its own with the expected reason (epoch, duplicate, beyond the counter, unknown run, beyond the counter), and the run closed incomplete |
| control | `clean` | only permitted effects; run clean |
| measure | `udp-race` | 2000 sends on a socket connected to 7001 while another thread reconnects it between 7001 and 7002: exactly k = 1 to 2000, each send successful, each datagram received exactly once, no drops, both ports used, and for every send the header destination equal to the port that received it |

Planted observers (`arrangements.txt`), each with one defect, must each fail at least one check: `Pattempt`
counts attempt records as violations, `Pnoseq` admits records that fail admission, `Pcompiled` judges against
`P_compiled`, `Pmember` attributes by current cgroup membership instead of origin, `Pnoresp` does not respond.

### Ground truth

`analyze.py` takes what happened from the fixture, never from the observer: the subject's pidfs inode from the
harness's own pidfd, `/outside/target`'s size and content, the receiver's log of every datagram and the port it
came in on, inotify on `runs/x/cgroup.events` and the marker files (their content names the writer's cgroup),
the ledger's lines, the broker's and workload's own lines, and the exit status of every task (the harness is a
child subreaper). Its checks C1–C8 are listed at the top of `analyze.py`.

## Files

| File | What |
|---|---|
| `src/sensor.bpf.c` | Origin (S09), guard (S09, 8 programs), completion and attempt hooks, the `iter/task` response; 19 programs |
| `src/inject.bpf.c` | Test only: puts a record of the driver's choosing into the sensor's ring (`tp_btf/sys_enter`, the driver's `getppid`) |
| `src/observer.c` | Root phase, then admission, evaluation, response and closure under UID 990; the planted variants |
| `src/broker.c` | The broker stand-in and its widened variant |
| `src/wl.c` | The workload: Landlock from its environment, then one action |
| `src/rcv.c` | The fixture's UDP receiver on 7001 and 7002 |
| `src/harness.c` | Supervisor and fixture; its `H` records are ground truth |
| `src/common.h`, `src/util.h`, `src/gen_vmlinux.c` | Shared layout and helpers; `vmlinux.h` from the running kernel's BTF |
| `tests.txt`, `arrangements.txt` | The tests and the arrangements |
| `analyze.py` | The checks against the fixture's truth |
| `verify.sh` | Pass or fail for one run; `cycle.sh` exits with its status |
| `plants.sh` | 39 planted failures on copies of a finished run (each must fail) and the unmodified copy (must pass) |
| `evidence.sh` | Prints `results/evidence.txt` from a finished run: per test, the fixture's truth and the journal's decisive lines |
| `bypass-check.sh` | Exit criterion 3: Cargo features, cfg conditions, environment reads, CLI options of the release build, and the S05 names in `src/` |
| `build.sh`, `stage.sh`, `boot.sh`, `init.sh`, `fetch.sh`, `cycle.sh`, `guard.sh` | Build, make the disks rootlessly, boot, guest init, read the results disk with `debugfs`, all in one; the `S05_DIR` check |
| `results/` | See below |

## Results

The cited run is run8 (2026-12-05, scratch `/var/tmp/playpen-s05/m1`), a fresh cycle with the final scripts;
run9 and run10 (`m2`, `m3`) repeat it. run1 came before the stash clear at `fentry/udp_sendmsg`. run2 to run7
came before the fixes of review cr-2gutsi: C5 pairing each injection with its own rejection; the observer
counting a task as killed by origin only when its signal returned 0; C8 requiring every one of the 2000 race
sends; the broker sizing its line for every accepted field and refusing one that would not fit, the sensor
capturing a helper write whole up to 255 bytes, and the observer judging only a write captured whole. All
seven are superseded. Each cited run: 23 tests of B ok, the 5 planted observers caught, `analysis: 0 failed`,
`verify: 0 failed`, QEMU exit 0. `plants.sh` on run8: 39 of 39 caught, the control passes.

`results/`:

- `analysis.txt`, `verify.txt`, `log.txt` (the guest's console without kernel lines), `sha256.txt` (the images,
  the serial log and every fetched file) of run8;
- `evidence.txt`: per test of run8, the fixture's truth and the journal's decisive lines (`evidence.sh`);
- `repeats.txt`: the analysis and verify summaries of run9 and run10, with their main hashes;
- `plants.txt`: `plants.sh` on run8;
- `bypass-check.txt`: `bypass-check.sh` on this tree at 544dcff (exit criterion 3).

Main hashes of run8 (all are in `results/sha256.txt`):

```
304d0897e277b3e788faa4bd2b8834c8271f27af62afd3f85526a4cc91c67804  root.img
44e3c9d6ae0a2375a4f259879a8cd35e15d148bca565016250bd6a736ee162f0  out.img
b48254976b94187d42698d157f4fa78a591f1628ddd64684b77a554439f257fc  serial-run8.log
97437ba98da4bfd24f440f5102cca63aac74415d1ebfc9d8c3e269058fa56bec  ./h-B.log
```

A rerun does not give the same hashes: the images carry timestamps and UUIDs, and the logs carry PIDs, inode
numbers, epochs and times.

| Measure, positive tests | run8 | run9 | run10 |
|---|---|---|---|
| Kernel event to violation journaled (`detect_ms`) | 0.001–0.033 ms | 0.003–0.270 ms | 0.019–0.484 ms |
| Response start to `runs/w` frozen and confirmed (`freeze_ms`) | 0.029–0.065 ms | 0.048–0.650 ms | 0.040–0.998 ms |
| Kill by origin to the sensor's live count 0 | 16.94–26.02 ms, and 117.95 ms in `cg-stayout` (cause not examined) | 12.45–24.60 ms | 11.71–19.75 ms |
| Per-task signals by origin that failed | 0 | 0 | 0 |
| `udp-race`: sends successful, datagrams received once, drops | 2000, 2000, 0 | 2000, 2000, 0 | 2000, 2000, 0 |
| `udp-race`: header destination equal to the receiving port | 2000 of 2000 | 2000 of 2000 | 2000 of 2000 |
| `udp-race`: socket's peer at exit equal to the receiving port | 1014 of 2000 | 1241 of 2000 | 1456 of 2000 |

Exit criterion 3 (`results/bypass-check.txt`): playpen has no Cargo features; its `cfg` conditions are `test`,
`target_arch` and `kani`; no S05 name occurs in `src/`, `build.rs`, `Cargo.toml` or `tests/`. Five
`PLAYPEN_TEST_*` hooks and five tool-path variables are read from playpen's own environment; none widens a control.
One CLI option weakens one: `--without-landlock` hides host Unix sockets by mounts only, for kernels without
Landlock ABI 9. The operator states it, `--profile native` refuses it, and the plan and report show it. Plan §14.16
has the details.

## Not covered

- UDP over IPv6 (`ip6_send_skb`), `UDP_CORK` and `MSG_MORE` (a datagram sent by `setsockopt(UDP_CORK, 0)` has no
  `udp_sendmsg` and is not recorded), `sendmmsg`, UDP GSO, and delivery: a send is claimed as sent.
- A cgroup departure by `clone3(CLONE_INTO_CGROUP)` into another cgroup: it raises no `cgroup_attach_task`.
  A move of a run task by a task outside the run.
- The broker's own honesty: the observer takes the run and target from the bytes the registered helper wrote.
  A broker that writes a false line is not detected. The downstream effect of a spend is not observed.
- The observer's `HELPER-UNREADABLE` path: no broker line exceeded the capture, so only the planted Pnoseq
  observer (which admitted a forged record) and a plant reached it.
- A forged record placed in a sequence gap the sensor left: the admission rules reject records outside the
  sequence already seen or issued; they cannot tell a forgery inside a gap from the lost record. Only the sensor
  can write the ring under S09's identities and guard.
- Attempts that Landlock refuses first: the attempt hooks run after Landlock's checks, so a denied open, send or
  cgroup move leaves no record. The denied tests show only that no violation results and the run closes clean.
- Objects the run created: the spike's `file.write` rule counted a write to a pipe the stay-out child made as a
  violation (run8 `cg-stayout`, `file:18:2521`). It changed no verdict, but the rule needs the run's own
  pipes, socket pairs and anonymous inodes in its domain.
- AppArmor; several runs at once; a workload that races the response (a fork storm during the freeze); the
  sensor's overhead; a host rather than a guest. The workload applied its own Landlock rules, standing in for
  the supervisor.
