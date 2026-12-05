# S16 spike (reduced): a rootless Firecracker vertical slice for the hostile preview

Bone bn-3ccv. Plan §15 S16 ("Reduced S16"); the result and the decision are in plan §14.18. This is throwaway
code. It goes when the hostile backend has tests of its own.

## Rerun

On a Linux host with KVM, `newuidmap` and a subordinate range of 65,536 IDs, a user manager that delegates
`memory pids`, pasta, nft, gcc with static glibc, e2fsprogs (`mkfs.ext4 -d`), QEMU, and an offline Cargo cache for
this repository, from the repository root:

```
bash docs/spikes/s16/fetch.sh | tee /var/tmp/playpen-s16/fetch.txt     # each download in its own new directory
bash docs/spikes/s16/cycle.sh NAME /var/tmp/playpen-s16/fetch.txt
```

`fetch.sh` downloads the pinned artifacts and checks them (below). `cycle.sh` makes
`/var/tmp/playpen-s16/cycle-NAME` (new, empty; `guard.sh` refuses anything else), builds, runs three pairs of
boots (pair 1 is the cited run, 2 and 3 repeat it), runs `verify.py` on each pair, runs `plants.sh`, boots the
nested guest of the group-restricted half once, and writes `results/` there with the SHA-256 of every evidence
file. Before every boot, the microVMs included, `guard.sh` refuses to start beside a QEMU process, beside another
Firecracker, or with 40 GiB or less available, and `cycle.sh` waits until all three hold. No step needs root on the host. Files the VMM's ID
owns are removed inside the run's user namespace; a plant that leaves them (`keep-vsockdir`, `writable-input`)
leaves files under the subordinate ID that the operator removes through `unshare --map-users` as well.

## Artifacts (`fetch.sh`)

| Artifact | Source | Check |
|---|---|---|
| Firecracker v1.18.0, `firecracker-v1.18.0-x86_64.tgz` | GitHub release | SHA-256 `1ac8eec8…6623cd` equals the release's published `.sha256.txt` and the pin; the binary `b33f46cd…602a2ba`; every member against the tarball's `SHA256SUMS`. No signature is published; the `v1.18.0` tag is annotated and unsigned (GitHub API, 2026-12-04) |
| Seccomp filter source | `seccomp-filter-v1.18.0-x86_64.json` from the same tarball | covered by `SHA256SUMS`; identical to `resources/seccomp/x86_64-unknown-linux-musl.json` at the tag |
| Guest kernel `vmlinux-6.1.155` and its `.config` | Firecracker CI bucket `spec.ccfc.min/firecracker-ci/v1.15/x86_64/` | no published checksum or signature; the bucket listing's ETag (MD5 of a single-part upload) `44d1aea8…7ca550`, and SHA-256 `e20e46d0…af3d4f2`, which equals §14.4's independent fetch of 2026-11-28 |
| Root file system `ubuntu-24.04.squashfs` (Ubuntu 24.04, Python 3.12.3) | the same bucket | the ETag `0dc0850c…db7703b2`, pinned SHA-256 `68321e04…aadd244f` |

The CI bucket has no v1.16 to v1.18 directories; v1.15 is the newest. The kernel is one of the two guest kernels
upstream tests (5.10 and 6.1).

## What runs

### The host half: `/dev/kvm` world-accessible (`0666`), this host

```
launch.sh (operator, UID 1000)
  ground-truth listeners on the host's 127.0.0.1: approved port, refused port (TCP and UDP), stream port
  systemd-run --user --scope -p Delegate=yes  ->  scope.sh
     leaves sup (scope.sh) and vmm (memory.max 768M, swap 0, pids.max 128)
     unshare: user namespace 0 -> operator, 1..65536 -> subordinate range (newuidmap/newgidmap),
              network, mount and PID namespaces, its own /proc    ->  super.sh (namespace root, PID 1)
     pasta attaches to super.sh's network namespace (the gateway maps to the host's loopback)
  super.sh:  tap0 (persistent, owner and group: the VMM's ID 65000, host UID 164999), 192.0.2.1/30, forwarding
             the gate: Playpen's grant model compiled for the forward hook (gate/), loaded with nft
             the jail probes, the control and export receiver (host/ctl.py), then the VMM:
  vmmjail -> joins the vmm leaf; new mount and PID namespaces; a tmpfs root with eight entries
             (firecracker, vmlinux, initrd, rootfs.squashfs, input.ext4, vm.json, dev/kvm, dev/net/tun,
             run/vsock), pivot_root, the old root detached, / read-only; bounding set emptied, groups
             cleared, setresgid/setresuid 65000, every capability set empty, no_new_privs; Landlock ABI 11
             (17 file rights, TCP and UDP, abstract sockets and signals scoped) granting only those paths;
             a filter refusing ioctl(TUNSETPERSIST) with EPERM; exec
  firecracker --no-api --config-file /vm.json      (its own per-thread seccomp filters; no API socket; no MMDS)
```

The guest: the CI kernel, an initrd holding only `/init` (`src/init.c`), the CI root file system as a read-only
drive (squashfs cannot be written at all), and the input image (ext4, made with `mkfs.ext4 -d` from `guest/`) as
a second read-only drive. `/init` mounts both, gives `/tmp` and `/run` tmpfs, and runs
`python3 -I /run/input/workload.py MODE` chrooted as guest root. The guest's only channels are its serial
console, `eth0` on `tap0`, and vsock (Firecracker's Unix-socket backend: guest ports 5000 and 5001 reach
`ctl.py`'s sockets in the VMM's `run/vsock`).

The two receivers of guest output run in the supervisor stage, in a cgroup leaf of their own (`rcv`:
`memory.max` 128 MiB, no swap, `pids.max` 32). `host/ctl.py` serves every vsock connection from one thread with
a selector. It keeps at most 4 connections open and accepts at most 32 in a run, and closes the rest at once.
An export's header must arrive within 5 s, and no connection may stay idle longer than 5 s (exports) or 20 s
(control). Each refusal and each timeout is counted in `receiver.json`, with the most connections open at once
and the receiver's peak RSS. `host/serial.py` reads the VMM's output 16 KiB at a time, keeps at most 400 bytes
of a line and counts the rest, and stops logging after 256 KiB in all but keeps draining and counting, so the
VMM never blocks. It writes `serial.json` with the counts and its peak RSS. A count of abuse, or output over the
total cap, marks the run failed (C15, C17), even when the guest ends normally afterwards.

The ground-truth listeners (`host/listen.py`) also receive guest traffic: whatever the gate passes, through
pasta, to the host's loopback. They run in a transient scope of their own (`MemoryMax` 64 MiB, no swap,
`TasksMax` 8) with at most 64 open files. They use one selector thread. They keep at most 8 TCP connections open
and accept at most 32 in a run. Each connection gets at most 4 KiB, or 64 KiB on the stream port. At most 64
datagrams are logged. A connection idle for 10 s is closed. That is counted as idle, not as abuse, because the
cut and the expiry leave the stream connection half-open by design. `listener.json` holds the counts, the most
connections open at once, the open-files limit and the peak RSS (C19, C20).

Every host-side reader of guest-controlled input, swept after review cr-2kzoxh:

| Reader | Input the guest controls | Bound |
|---|---|---|
| `host/ctl.py` | vsock connections, control lines, export headers and bytes | caps, deadlines, counts; `rcv` leaf (C15, C16) |
| `host/serial.py` | the serial console, and Firecracker's log | 16 KiB reads, 400-byte lines, 256 KiB total; `rcv` leaf (C17, C18) |
| `host/listen.py` | TCP and UDP that the gate passes | caps, idle deadline, counts; own scope, 64 files (C19, C20) |
| `snap.sh` (run by `ctl.py` at READY, in `rcv`) | `/proc` of the VMM: its tasks, descriptors, vsock directory, mounts | tasks by the vmm leaf's `pids.max`; listings to 256 entries and 64 KiB |
| `launch.sh`'s watcher (`ps -u` the VMM's UID) | the VMM's tasks | the vmm leaf's `pids.max` |
| The gate in the kernel | refused destinations add elements to the drop sets | Playpen's set sizes (1024 elements each) |
| `verify.py` and `gate readback` (after the run) | the files above, the received exports, the nft JSON | the producers' bounds; the archive's members and sizes are bounded before it is read |
| pasta (upstream, not changed) | all guest traffic to the host | not bounded by the spike |
| conntrack in the run's network namespace | guest connections | the kernel's global `nf_conntrack_max`, shared with the host; not bounded by the spike |

Mode `main`: readiness; writes to the root and the input (both refused) and a remount of the input read-write
(refused); the toolchain command, `python3 -m zipapp` on the input's app, then the archive run and its tests;
one approved TCP destination, one refused TCP and one refused UDP destination; two exports over vsock (the
archive, and 64 MiB of random bytes for throughput); a read of the whole root drive with the guest's cache
dropped; a stream of numbered lines to the approved stream port, which `ctl.py` cuts 1.5 s after the stream
starts by adding the cut mark to the ruleset's cut set. Mode `expiry`: readiness and an 8 s stream; the
approval ends 5 s after the ruleset is compiled.

### The gate (`gate/`)

A small crate that links the `playpen` library unchanged. Reused: `approval::parse_allow` and `EndsAt::parse`
(the grant model and its checks), `approval::excluded_addrs`, `ruleset::end_second`, the table, set and counter
names, and the readback of the counters (`ruleset::parse_counters`, `ruleset::parse_refused_after_end`). Not
reusable as it stands: `ruleset::render_instrumented` writes the grants on the `output` hook and leaves
`forward` empty, its pieces (`match_expr`, `end_rules`, `record_drops`, `declarations`) are private, and
`nft_readback::verify_policy` checks the output-hook shape (plan §14.6 predicted this). So `gate render` writes
the forward chain in the output chain's order: the time rule and the cut rule, guest egress counted and replies
dropped; then `ct state established,related accept` for each direction; then the grants
(`iifname tap0 oifname UPLINK ... counter name grantN accept`); then the refusal path that records each refused
destination in the drop sets and counts it in `dropped`, and rejects. `gate readback` reads the loaded table
back as JSON and checks, independently of the text loaded: the forward policy is drop; in each direction the
cut rule (and with an end time, the time rule) comes before the established accept and before every other
accept; and the accepts other than the established ones are exactly the approval's grants.

Two things the forward topology needs that the output topology did not: the refusals' ICMP errors leave through
the `output` hook, so `output` accepts `icmp destination-unreachable` to `tap0`; and NAT (`masquerade` on the
uplink in `postrouting`), since the guest's source address is not pasta's.

### The group-restricted half: `/dev/kvm` `0660 root:kvm`, nested guest (`nested/`)

Nested KVM is available here (`kvm_amd` `nested=1`). The Ubuntu image's signing key could not be fetched
(git.launchpad.net returns 403), so the guest is Arch: the host's kernel image (`7.3.6-arch1-2`) booted in QEMU
with 4 vCPUs and 4 GiB, no network device, no host share, a read-only root disk made from the host's binaries,
KVM loaded from the host's modules, and `/dev/kvm` set to `0660 root:kvm`, Ubuntu's mode. The operator `op`
(UID 1000, subordinate range 100000–165535) is in group `kvm`. Each candidate runs the same `vmmjail` jail and
Firecracker build as the host half, less the network, vsock and drives, and boots to the initrd's marker:

| Trial | Arrangement |
|---|---|
| T0, T1 | controls without a jail: `op` without and with group `kvm` opens `/dev/kvm` |
| K1 `sub` | the host half's arrangement: subordinate-ID VMM, supplementary groups cleared |
| K2 `caller` | caller-mapped: a user namespace mapping `op` alone to its root (setgroups denied, so `op`'s groups stay); the VMM keeps `op`'s IDs and groups, with every capability set empty, in the same empty mount view under Landlock and the filter |
| K3 `fd` | K1 with `/dev/kvm` opened by the launcher (which still has `op`'s groups) and inherited as descriptor 3 |
| K4 `sub-acl` | K1 after root, standing in for the installed service at its start, adds `user:164999:rw` to `/dev/kvm`'s ACL |
| K5 `sub-0666` | K1 with `/dev/kvm` set to `0666` (control: the guest itself is not the cause) |

## Checks (`verify.py`) and plants (`plants.sh`)

Every check decides on evidence the guest cannot write, with one exception: in C02 the exit codes of the
archive's run and tests are the guest's own report. The host checks the archive itself, member by member,
against the pinned inputs, but it does not run the tests. The guest's other lines only corroborate. An `e` suffix
is the same check on the expiry run.

| Check | Decides on | Planted negative (`plants.sh`) |
|---|---|---|
| C01 boot | `S16 INIT` on serial, READY and DONE over vsock, VMM exit 0 | `no-initrd`: no initrd in the VM's config |
| C02 toolchain command and artifact | host: the exported archive's members are exactly the input's `app.py` and `test_app.py` and the `__main__.py` zipapp writes, byte for byte (members and sizes bounded before reading), and its SHA-256 equals the guest's claim; guest-attested: the TOOL line (zipapp, run, tests all exit 0) | `corrupt-export`: the receiver changes one byte; `foreign-archive`: the guest adds a member after zipapp, with a matching claim |
| C03 read-only images | SHA-256 of the root image, kernel, initrd, Firecracker and the run's input image, before and after, on the host | `writable-input`: input drive writable, bound read-write, owned by the VMM's ID |
| C04 approved destination | the host listener received `approved NONCE`; the grant's counter | `no-approved`: the grant left out |
| C05 refused destination | the host listener received nothing on the refused port (TCP or UDP); `dropped` and the drop set hold both | `refused-allowed`: the refused port granted |
| C06 cut ahead of established | ≥5 stream lines before the cut, none more than 0.2 s after it on the host listener; the `cut` counter; the readback's order | `established-first`: the established accept rendered ahead of the end rules |
| C07 expiry ahead of established | the same against the approval's end second; the `late` counter | `established-first` on an expiry run |
| C08 export bounded | both exports received whole, sizes and SHA-256 equal to the claims, files present | `corrupt-export` |
| C09 TUNSETPERSIST | `jprobe` in the VMM's jail, as its ID, attached to `tap0` as Firecracker does and got EPERM from TUNSETPERSIST; `tap0` still there | `no-tunfilter`: the jail without the filter |
| C10 no host mount of guest output | every drive read-only in the VM's config; no mount table (the supervisor's at READY and at the end, the VMM's, the host's) names the exports | `mount-export`: the supervisor bind-mounts export 1; `writable-input` |
| C11 VMM identity and jail | `/proc` of every VMM thread as the supervisor saw it at READY: IDs 65000, no groups, every capability set empty, no_new_privs, seccomp mode 2 with ≥2 filters; `ps` on the host: the VMM under UID 164999; the VMM's root, its `/dev`, and its cgroup leaf | `as-root`, `keep-groups`, `no-seccomp` (Firecracker's `--no-seccomp`), `extra-bind`, `no-cgroup` |
| C12 Landlock | `jprobe` in the jail could not create a regular file in the VMM's own vsock directory, which its owner's mode allows | `no-landlock` |
| C13 PID namespace | the VMM's `NSpid` shows PID 1 of its own namespace | `no-pidns` |
| C14 teardown | after the run: no process under UID 164999 (the same query found the VMM while it ran), no process holding the run's network namespace, the scope and its cgroup gone, pasta gone, the vsock directory removed, the vmm and rcv leaves empty and removed | `keep-vsockdir` |
| C15 vsock receiver saw no abuse | `receiver.json`: no connection refused over a cap, no deadline passed, no bad header, no refused export, no control overflow | `vsock-flood`: the guest holds 40 export and 6 control connections, two with partial headers and one with 5000 header bytes and no newline |
| C16 vsock receiver bounded | at most 4 connections open at once, the receiver's peak RSS at most 64 MiB, the rcv leaf removed. `vsock-flood` must leave it passing | `vsock-flood-nocap`: the same flood against a receiver without caps or deadlines |
| C17 serial output within its cap | `serial.json`: at most 256 KiB received | `serial-noline`: 6 MiB with no newline, then a newline and a normal end; `serial-flood`: 6 MiB of 80-byte lines |
| C18 serial reader bounded | the serial reader's peak RSS at most 24 MiB. `serial-noline` and `serial-flood` must leave it passing | `serial-noline-unbounded`: the 6 MiB line against the first, line-by-line reader |
| C19 host listener saw no abuse | `listener.json`: no connection refused over a cap, none over its byte cap, no datagram unlogged | `tcp-flood`: the guest holds 40 TCP connections to the approved port for 7 s |
| C20 host listener bounded | at most 8 connections open at once, peak RSS at most 48 MiB, the open-files limit 64, its scope gone after the run. `tcp-flood` must leave it passing | `tcp-flood-nocap`: the same flood against listeners without caps or the idle deadline |

`nested/verify.py` states the expected outcome of each nested trial; T0, K1 and K3 are the negatives of T1, K4
and K2.

## Files

| File | What |
|---|---|
| `fetch.sh` | Downloads and checks the pinned artifacts |
| `guard.sh` | The scratch-directory guard and the boot check (no QEMU, more than 40 GiB available) |
| `build.sh` | Checks the pins again, builds `vmmjail`, `jprobe` and `init` (static), the initrd, the input image and the gate |
| `cycle.sh`, `launch.sh`, `scope.sh`, `super.sh`, `snap.sh` | One cycle; one boot (host side, scope, supervisor stage, the VMM snapshot) |
| `src/vmmjail.c` | The launcher-built jail and its plant switches |
| `src/jprobe.c` | Probes run in the jail in Firecracker's place |
| `src/init.c`, `guest/` | The guest's `/init`; the workload and its input app |
| `host/` | Listeners (`listen.py`), the vsock receiver (`ctl.py`), the serial reader, the host read baseline |
| `gate/` | The forward gate from Playpen's grant model |
| `verify.py`, `plants.sh` | The checks; the planted negatives |
| `nested/` | The group-restricted half: `stage.sh` (root disk), `run.sh` (boot), `init.sh`, `trial.sh`, `jail.sh`, `verify.py` |
| `results/` | See below |

## Results

The cited run is pair 1 of cycle `c3` (2026-12-05, scratch `/var/tmp/playpen-s16/cycle-c3`), a fresh cycle at
commit d08cf7b with nothing uncommitted under `docs/spikes/s16`. It used the fetch of 2026-12-04 23:02, which
`build.sh` checked against the pins again. The gate was built against the playpen library exported from that
commit (`git archive`), not the working tree. Pairs 2 and 3 repeat it. Each pair: `verify: 34 checks, 0
failed`. `plants.sh`: 25 of 25 plants caught (`plants: 0 missed`). Each failed at least the check it targets,
and the bound plants left their bound's check passing. The nested guest: `nested: 9 expectations, 0 differ`.
`cycle.sh` exited 0.

Earlier cycles are superseded by review cr-2kzoxh:

- `c1`: the vsock receiver started a thread per connection with no cap or deadline, the serial reader held a
  whole line in memory, and C02 decided on the guest's own report;
- `c2`: the host's TCP listener kept every accepted connection with no cap and no idle deadline, outside any
  limited cgroup.

What the bound plants showed in `c3`:

| Plant | Result |
|---|---|
| `vsock-flood` | The guest opened 46 connections. The receiver refused 27 over the open cap and 16 over the run cap, timed out 3, and counted 4 bad headers, so C15 failed. At most 4 were open at once, peak RSS 17.9 MiB, so C16 passed |
| `vsock-flood-nocap` | 46 open at once, so C16 failed |
| `tcp-flood` | The guest opened 40 connections to the approved port. The listener refused 24 over the open cap and 10 over the run cap, so C19 failed. At most 8 were open, peak RSS 15.0 MiB, and the open-files limit was 64, so C20 passed |
| `tcp-flood-nocap` | 40 open at once, so C20 failed |
| `serial-noline` | 6 MiB with no newline was over the cap, so C17 failed. 259,962 bytes of the long line were discarded. The reader peaked at 14.9 MiB, so C18 passed |
| `serial-flood` | The same at 14.8 MiB |
| `serial-noline-unbounded` | The line-by-line reader reached the rcv leaf's 128 MiB limit and was OOM-killed, so C18 failed. Locally the same reader peaked at 30 MiB on a 6 MiB line, against 13.9 MiB for the bounded one |
| `foreign-archive` | Members `__main__.py, app.py, extra.py, test_app.py` against the inputs `__main__.py, app.py, test_app.py`. The SHA-256 equalled the claim, and C02 failed anyway |

Some plants also failed checks they do not target. The serial plants failed C01, C02, C04 to C06, C08 and C15:
Firecracker's serial port runs at about 120 KB/s, so 6 MiB took about 50 s, the guest's control connection
passed its 20 s idle deadline, and the guest lost its channel. `tcp-flood` failed C04 and C06 because the flood
used up the listener's 32 connections for the run.

`results/`:

- `env.txt`, `build.txt` (versions, the artifact and build hashes), `launch.txt`;
- `verify-1.txt` (cited), `verify-2.txt`, `verify-3.txt`, with the measurements;
- `main-1/`, `expiry-1/`: the cited pair's text evidence (serial log and `serial.json`, vsock events and
  `receiver.json`, listener log, ruleset, nft JSON and readback, the VMM snapshot, mount tables, probes,
  cleanup);
- `plants.txt`; `nested.txt` and `nested/serial-cycle.log`;
- `sha256.txt`: every file of the cycle's runs, build, artifacts and nested guest.

Main hashes (all are in `results/sha256.txt`):

```
b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba  art/firecracker
e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2  art/vmlinux
68321e0482baeb3844dafe8a6b08a6902401a7afc41fbfd8c3d9ea08aadd244f  art/rootfs.squashfs
3119b2183dffa16d5e0bd245f788e6cde5f103bf909049469e16d2540af6feb1  build/vmmjail
9920ba7687736bda5008e066b6c5d52815982a6b1e5d207a26b76b9c7e62dc58  build/initrd.cpio
45a7ad1495daa8c750d5b9865adda4d453ded191718b1b2509c0b93e1d47b654  build/input.ext4
37297af4f588493619444ad46ae78dec0f1d84113184fd47cd99432444f635e9  build/gate
2b5c4932c4339e5d4a3dde5f5d0e0b209ebef4ec18aba55495bda05f92629f90  runs/main-1/serial.log
b9c3ce2859fef7e122c901953f8dbe121845e9d537790dfeb2f3fa742801092a  runs/main-1/serial.json
eec42dbd88f925e1789829db1703e8bc28bd1d16d02893002396be0f4287aca1  runs/main-1/events.log
ba44d0666c6245c760caef61a6c7bfa8af3d43686c51654b1e27910821d86498  runs/main-1/receiver.json
38c11544fcaefba4a7625cdf0e52b252ea222d89c686cd81c8c504ad27e7102c  runs/main-1/listener.log
4ca23698d9b2f46d498b1f3c8832dea4488a63b5fd9396cacd634955550a0751  runs/main-1/listener.json
74d2556dff7540dffcd8b40786bfd0a7ca05dde9c5cff7a9b196c3e542fa16b4  runs/main-1/readback.txt
6dc54cbaee5aad90e3ee05d8d73771420fde29e5ed9bfe76ee24fa48f8e12727  runs/main-1/exports/1.bin
2d209b1c5b2736b29b8d7c24ce99b9e6852a3bdcfd1fd6fa0256189ee459701a  runs/expiry-1/serial.log
33695c12ffe56c255832286650ad9374a807325725eddaa277c6b42a7b7e4a01  runs/expiry-1/listener.log
76b6ced1a99ea3e1d1792b0ebda52e6c66ca7c02a77be96a7d377d81c63cbb7b  nested/root.img
9fe638e2af0afb5bd2f262e6f79df36d4d55415a0ad8854b689fa39c537b4c18  nested/serial-cycle.log
```

A rerun gives the same artifact hashes, but not the same build, image or log hashes. The images carry
timestamps and UUIDs, and the logs carry times, PIDs, ports and nonces.

| Measure | Pair 1 (cited) | Pair 2 | Pair 3 |
|---|---|---|---|
| Cold start (launch of the VMM to init on serial), main / expiry | 0.590 / 0.597 s | 0.589 / 0.618 s | 0.588 / 0.596 s |
| Readiness (to READY over vsock), main / expiry | 0.656 / 0.663 s | 0.656 / 0.688 s | 0.657 / 0.657 s |
| VMM exit to cleanup verified, main | 0.709 s | 0.850 s | 0.906 s |
| VMM memory peak, main | 193 MiB | 196 MiB | 201 MiB |
| Peak RSS, vsock receiver / serial reader / listener, main | 18.1 / 13.5 / 15.1 MiB | 18.2 / 13.5 / 15.0 MiB | 18.2 / 13.5 / 15.1 MiB |
| 64 MiB export, host-measured | 670 MiB/s | 711 MiB/s | 659 MiB/s |
| Root drive read, guest cache dropped (guest-claimed) | 7356 MiB/s | 7356 MiB/s | 7356 MiB/s |
| The same file read on the host (page cache) | 25746 MiB/s | 25746 MiB/s | 25746 MiB/s |

The guest reads its 103 MiB root drive in about 0.014 s and reports the time to the millisecond, so the three
equal block-read figures are 0.014 s each. That read is too short to give a precise rate.

The rcv leaf's peak memory, 83 to 86 MiB in main runs, is mostly the page cache of the 64 MiB export that the
receiver wrote. The leaf's memory counter includes the page cache.

The development cycles (`cycle-dev*`) are not cited. They found and fixed these problems:

- the input mount point;
- the VMM snapshot reading the host's `/proc`;
- the guest's page cache in the block read;
- Firecracker's vsock not passing a half-close (exports are now framed by the claimed size);
- the receiver dropping an export whose header arrived alone;
- the `writable-input` plant failing for file ownership rather than for the check;
- the serial floods too large to finish within the VMM's 120 s limit;
- a run that collided with another cycle's microVM under the same host UID (the boot check now also waits for
  any Firecracker).

Plants `keep-vsockdir` and `writable-input` leave files owned by the subordinate ID in the cycle directory.
`sha256.txt` could not list `runs/plant-keep-vsockdir-main/vsock`, which is that plant's point.

## Not covered

- A guest-root test is not proof against VMM or KVM exploitation. The guest ran as root and was refused what the
  slice tests; nothing here exercises a Firecracker or KVM bug, and a VMM escape would hold the VMM's ID, its
  jail and its descriptors (`/dev/kvm`, `/dev/net/tun` attached to `tap0`, the images, the vsock sockets).
- The TUNSETPERSIST check runs `jprobe` in the VMM's jail, not Firecracker: the launcher's filter is the same
  for both. That Firecracker's own filters also refuse it is read from the filter source (no rule for
  `0x400454cb` in any thread; the default action is to trap), not executed.
- The archive's run and tests on the host: C02 checks the exported archive's content, but the exit codes of its
  run and tests are the guest's report.
- Serial floods faster or longer than about 6 MiB: Firecracker's serial port gave about 120 KB/s, so the VMM's
  120 s limit bounds what a guest can send. vsock floods by more than 46 connections, TCP floods by more than 40,
  or floods of many short-lived connections. pasta and the kernel's connection tracking (a global limit shared with
  the host) are not bounded by the spike.
- Rust, Node and shell workloads; VMM and broker crashes; malicious
  images or control messages; identity reuse; revocation of the vsock channel; inbound traffic (pasta forwards
  no port); IPv6; MMDS (not configured); the API socket (`--no-api`). The jail was not compared with the upstream
  jailer deployment item by item (§11.1).
- Ubuntu itself: the group-restricted half ran on Arch with Ubuntu's device mode. Debian and Fedora were not
  checked.
- Host kernels other than 7.3.6 (the host, and the nested guest's L1).
- The block-read and toolchain timings are the guest's own and are reported as such.
