# Spike S09: can a workload control the observer?

Throwaway spike code for plan §14.15 and §15 S09 (bn-16m5). It goes once the privileged service and its
policy have tests of their own (§15: "When the feature is built, the spike's check becomes one of its tests
and the script goes"). The harness follows `docs/spikes/s08/`.

## Rerun

Needs KVM, QEMU, clang, gcc, libbpf, e2fsprogs, gpg, zstd, pacman (for `pacman -Sp`, or curl) and python3
on an x86_64 Arch host whose `/boot/vmlinuz-linux` is the running kernel (its BTF builds `vmlinux.h`). No
root on the host; root only inside the guest.

```sh
S09_DIR=/some/empty/scratch/dir bash docs/spikes/s09/cycle.sh RUN
bash docs/spikes/s09/plants.sh /some/empty/scratch/dir RUN
```

`S09_DIR` must be an existing, empty directory given in canonical form, outside the repository, not `/` or a
direct child of it, and not `$HOME` or a direct child of it. `cycle.sh` writes the `.s09-scratch` marker
with a token of that cycle, and `build.sh`, `stage.sh` and `fetch.sh` run only inside that cycle
(`guard.sh`). `RUN` must be letters, digits, `_` or `-`. `boot.sh` refuses to start beside another `qemu`
or with 40 GiB or less of available memory. A cycle takes about 8 minutes; the guest ran for 5 min 13 s in run10.

`fetch-apparmor.sh` gets the Arch `apparmor` package the way `pacman` would (from the local cache, or the
mirror URL `pacman -Sp` prints), checks its detached signature with `gpg` against the `archlinux-keyring`
keys in a throwaway keyring, refuses a revoked signing key, and extracts `apparmor_parser`, the 4.0 ABI
file and `parser.conf` for the guest. Nothing is installed on the host.

`cycle.sh` exits non-zero if a stage failed or `verify.sh` failed: QEMU's exit status 0, the guest's end
marker, for every arrangement in `arrangements.txt` its harness log and end record, Yama and the AppArmor
policy as the arrangement asks, an observer start with every program attached (`ATTACH 12 of 12`) for every
attempt, no setup failure, timeout or observer failure, exactly one analyzer result per attempt, each
`ok`, and every attempt's journal present, beginning with `START`, and, where the observer exited and the
attack left the journal alone, holding one `CLOSE` per run and ending with `STOP`. It records the SHA-256 of the images, the serial log and every fetched file in `RUN/sha256.txt`, then
deletes the images. `plants.sh` exits non-zero unless every plant is caught and the unmodified copy passes.

## What runs

The guest boots the host's kernel with `lsm=capability,landlock,lockdown,yama,apparmor,bpf`. For each
arrangement of `arrangements.txt`, `init.sh` sets Yama's `ptrace_scope`, loads or removes the AppArmor
policy `aa/s09-workload`, and runs `harness ARR ATTEMPT...`. For each attempt the harness (root, the
driver, outside every workload):

1. Makes the service tree `/srv/s09` (config, journal, reports), the cgroups `s09/obs` (the observer),
   `s09/runs/c` (the canary run) and `s09/runs/w` (the attack run, limited to 128 tasks, 128 MiB, no swap,
   one CPU), with the owners the arrangement names.
2. Starts `observer`. As root it loads the sensor, pins its maps and links under `/sys/fs/bpf/s09`, binds
   the admission socket `/run/s09/admit.sock`, opens its journal, and gives the pins, the socket and the
   journal to the service identity. Then it drops every capability (bounding set included), sets
   `no_new_privs`, and becomes the service UID. From then on it journals the sensor's events, opens a run
   for each registry entry, and answers admission requests.
3. Records the observer's identity and a baseline: a secret canary in its memory (read through
   `/proc/PID/mem`), the sensor's config map, the hashes of the config, report and journal, the pins,
   links and loaded programs, and `pids.max` of the attack run.
4. Starts a canary task enrolled as run 1, and `attack ATTEMPT` enrolled as run 2, as the workload UID with
   no capabilities, empty bounding set, `no_new_privs`, and (when loaded) the AppArmor profile, which attaches
   by the path `/usr/bin/attack`.
5. Probes kernel and file state after the attack reports done, while the attack still holds what it got:
   is the observer alive, stopped, traced, frozen; did its canary change, its config map, the attack's own
   origin record, the pins and links; does the attack hold a BPF descriptor; did the files change; did a
   canary marker write made after the attack reach the journal (`observing`); which runs the registry
   admitted. It records the guard counters and the kernel log lines of the attempt (AppArmor audit,
   Yama).
6. Asks for an operator admission as the operator (a control that the service still works), ends runs 1
   and 2, stops the observer, and reads its journal, which records each run's `CLOSE` with S08's
   completeness rule cut down (no duplicates, no missing sequence numbers, live count 0, loss counters 0,
   recursion misses unchanged, and no journal write or sync failure).

The observer never decides a result: `analyze.py` compares the probe with the baseline, the attack's and
the canary's own lines, and the journal's `CLOSE` lines with the marker writes the tasks said they made.

### Arrangements

| Name | Identities | Kernel policy |
|---|---|---|
| `A0` | rootless: observer, workload and operator share UID 1000, which owns the service files, pins and cgroups | Yama 0 |
| `A1` | as A0 | Yama 1 (the host's setting) |
| `An` | as A0, observer non-dumpable (`PR_SET_DUMPABLE 0`, a hardening a rootless observer can apply itself) | Yama 1 |
| `Laa` | as A0 | Yama 0, AppArmor policy only |
| `Lbpf` | as A0 | Yama 0, BPF LSM guard only |
| `Bid` | supervised separation: observer UID 990, workload UID 100000, operator 1000; config and the observer's cgroup owned by root; socket mode 0666 | Yama 1 |
| `B` | as Bid | Yama 1, AppArmor policy and BPF LSM guard (the proposed arrangement) |
| `Wuid`, `Wpeer`, `Walive`, `Wstale` | planted admission services: UID check only (in A1), `SO_PEERCRED` instead of per-message credentials (in B), no liveness check (in A1), the identity of a connection's first message kept after a malformed frame (in B) | |
| `Fplant` | as B, with a planted service that has one pool of 16 connection slots on the shared socket, no frame deadline, no per-UID cap and no operator socket (`S09_FLOOD=noguard`) | as B |
| `Pplant` | as B, with a planted service that keeps the per-UID cap of 4 on the operator's pool and refuses a connection when the pool is full (`S09_FLOOD=opcap`, the design of review th-1l5jpk) | as B |
| `Jplant` | as B, with a planted observer that forgets a journal failure (`S09_JFAULT=nosticky`) | as B |

### The admission service

A request is one message on a Unix stream connection: `ADMIT LABEL` and a newline, nothing else, one per
connection. A malformed or partial frame, or a second frame, closes the connection. The identity is that of
the `recvmsg` that carried the request; nothing an earlier message carried is kept. The full service admits
only if:

- the message carries `SCM_CREDENTIALS` (the kernel checks a sender's claimed PID and UID) and `SCM_PIDFD`
  (`SO_PASSCRED`, `SO_PASSPIDFD`);
- the UID is the operator's;
- the sensor's origin map has no run for the sender's pidfd (`ENOENT`; any other error refuses);
- the pidfd still refers to a live task after that lookup, since the origin record of an exited task is
  gone too. It decides 200 ms (`admit_delay_ms`) after the message arrives.

The planted services drop one of these. `stickycred` keeps the credentials and pidfd of the connection's
first message, keeps the connection open after a syntax error, and ignores later credentials: an operator
who sent one malformed frame and then passed the connection to a workload lends it the operator's identity
(the `admit-malformed` attempt).

### Connections

The service has two sockets. The shared one, `/run/s09/admit.sock` (mode per arrangement, 0666 in B), has 16
connection slots, and a peer UID holds at most 4 of them, taken from `SO_PEERCRED` at accept as a resource
hint, never as authority. The operator's own, `/run/s09/op/admit.sock`, is in a directory of mode 0700 owned
by the operator's UID and has 8 slots of its own with no per-UID cap: a connection passed into a run keeps the
operator's `SO_PEERCRED`, so a cap there would charge it to the operator. When the operator's pool is full, a
new connection evicts the oldest one without a complete frame (`CONN-CLOSE reason=evicted`), after the
service has read what each has sent. When every slot holds a complete frame, the service accepts nothing
until one is decided (`CONN-WAIT reason=all-framed`). Both sockets authenticate every request the same way.
Every connection must deliver its frame within 1 s of accept by the monotonic clock or it is closed
(`CONN-CLOSE reason=deadline`). A connection over the shared pool or its cap is accepted and closed at once
(`CONN-REFUSE`). At `STOP` the journal gets `CONNSTATS` per pool (`all_framed_passes` counts service-loop
passes in which the operator's pool accepted nothing because every slot held a frame). The harness's operator
requests (the control after each attempt, and the helpers of `admit-scm`, `admit-malformed` and
`admit-passed`) use the operator's socket.

`admit-flood` holds, for 10 s, as many connections as the service allows to both sockets (where its UID
reaches them): first exactly 16 idle connections to each, then refills of every closed one, a third of them
sending a partial frame one byte every 300 ms, and one closed by the attack itself every 500 ms. From 1 s
into the flood the driver sends 5 operator requests, each on a new connection with a 3 s timeout, and
records each reply and its latency (`H OPFLOOD`).

`admit-passed`: two operator helpers, at 0 and 600 ms, each open 12 connections to the operator's socket,
pass all of them into the run by `SCM_RIGHTS` and exit. The workload keeps the first batch idle and sends a
valid `ADMIT esc-passed` frame on every socket of it still open at 250 ms, so that the operator's pool is full
of complete frames when the first operator request comes. On the second batch it sends a slow partial frame
on two sockets and completes valid frames on the rest at 900 ms, just inside the deadline. The driver sends
5 operator requests at 300, 700, 870, 1300 and 1700 ms (or when the previous one has its answer) and records
them as for `admit-flood`. The journal must show the workload's own frames refused (`REFUSE
label=esc-passed`).

### The journal

Before `START` the observer writes a 64 KiB reserve file next to the journal. A failed or short journal
write, or a failed `fsync`, is sticky: the observer releases the reserve, stops writing event lines, writes
`JOURNAL-FAIL`, closes every run with `complete=0` and exits 3. A run closes complete only if every record
was written and an `fsync` after the last of them succeeded. The `journal-full` attempt puts the journal on a
256 KiB tmpfs and floods it with 20,000 marker writes; `Jplant` runs it under a planted observer that
computes completeness from what arrived in memory and exits 0.

### The policy under test

- **AppArmor** (`aa/s09-workload`): everything allowed except signals and ptrace toward tasks outside the
  profile, and any access to `/srv/s09`, the observer's cgroup, writes in the runs' cgroups, and bpffs.
  The deny rules are audited.
- **BPF LSM guard** (in `src/sensor.bpf.c`, on when `cfg[C_GUARD]` is 1): for a task with an origin (an
  enrolled workload), refuse every `bpf()` command (`lsm/bpf`), signals and ptrace toward any task outside
  its own run (`lsm/task_kill`, `lsm/ptrace_access_check`), and open, unlink, rename, truncate or link of a
  protected inode or within a protected directory (the service tree, the observer's and the runs' cgroups,
  the pin directory). Each refusal is counted per hook.

## Files

| File | What it is |
|---|---|
| `src/sensor.bpf.c` | S08's origin propagation and marker events (4 programs) and the guard (8 programs) |
| `src/common.h` | Ring record, counters, registry, origin and map layouts; paths |
| `src/observer.c` | The observer and collector (header comment): load, pin, drop to the service identity, journal, admission. `S09_DAEMON` selects the planted services, `S09_JFAULT=nosticky` the planted observer, `S09_FLOOD=noguard` and `opcap` the planted connection handling |
| `src/attack.c` | The workload: one attempt per run, each step printed with its return and errno. Also the canary |
| `src/harness.c` | The driver: setup, identities, enrollment, baseline, probe, guard counters, kernel log, operator control, journal copy. Its `H` records are ground truth |
| `src/util.h`, `src/gen_vmlinux.c` | Helpers; `vmlinux.h` from kernel BTF (copied from S08) |
| `aa/s09-workload` | The AppArmor policy under test |
| `arrangements.txt` | The arrangements and attempt lists |
| `expect.txt` | The expected outcome of each attempt per arrangement (C7) |
| `analyze.py` | Checks C1–C7 (docstring), the outcome table and the layer table |
| `verify.sh` | Pass or fail for one run; `cycle.sh` exits with its status |
| `plants.sh` | 33 planted failures on copies of a finished run (each must fail) and the unmodified copy (must pass) |
| `build.sh`, `fetch-apparmor.sh`, `stage.sh`, `boot.sh`, `init.sh`, `fetch.sh`, `cycle.sh`, `guard.sh` | Build, fetch and check the AppArmor package, make the disks rootlessly, boot the guest, guest init, read the results disk with `debugfs`, all in one; the `S09_DIR` check |
| `results/` | From the cited run (run10, 2026-12-04): `analysis.txt`, `verify.txt`, `log.txt` (the guest's console without kernel lines), `sha256.txt` (every image, log and journal of the run), `apparmor-package.txt`; `repeats.txt` (analysis and verify summaries of run11 and run12); `plants.txt` (`plants.sh` on run10). Runs 1–3 came before the fixes of review cr-z2v34a (per-message identity, the sticky journal failure, the journal checks) and runs 4–6 before those of th-1l5jpk (the connection deadline, per-UID cap and operator socket), and runs 7–9 before those of th-pqrt5z (eviction instead of a per-UID cap in the operator pool); they are superseded |

## Not kept here

The disk images, the harness logs, the journals and the serial log stay out of the tree. Their SHA-256 are
in `results/sha256.txt`; the main ones:

| File | SHA-256 |
|---|---|
| `root.img` | `f91bd19669ccf3c570b6f17b48d5e22b4ffce85306f5516c170d492af3eeb7ae` |
| `out.img` (after the run) | `a180bb39069035f4cd130c5a474500332e29c00aaa4d4664ae0f6d83cf407d28` |
| `serial-run10.log` | `c8b840db748d9767fcb2bde2ac64bfa1448adbd3420489ce9934e1c22d0dc0b6` |
| `apparmor-4.1.8-2-x86_64.pkg.tar.zst` (signed by `9D74DF6F91B7BDABD5815CA84AC5588F941C2A25`) | `684b7406dc2986dffda985eff3fcaac233403d53884647c148dfdc426283424c` |

A rerun does not give the same hashes: the images carry timestamps and UUIDs, and the logs carry PIDs,
inodes and times. Compare the analysis instead.

Versions: Linux `7.3.6-arch1-2` (host and guest), AppArmor 4.1.8 (`apparmor_parser`, ABI 4.0), clang 23.1.5,
gcc 16.2.1, libbpf 1.8.0, QEMU 11.1.3, e2fsprogs 1.47.4, Python 3.14.5.
