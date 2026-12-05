# The native profile on three kinds of host (bn-j64)

On 2026-11-30 the release binary of Playpen ran `--profile native` in four
disposable QEMU/KVM guests: an installed Arch system on Linux 7.3.6, the
same system without a user manager, and the Ubuntu 26.04 LTS and 26.10
cloud images, where AppArmor restricts unprivileged user namespaces. The
guests had no network device and no host share. `run.sh` rebuilds and
reruns all of them from the downloads; `scan-reports.py` summarizes the
reports.

**The safety question.** No report shows a run that started with a
required layer missing, and two reports do not show one layer either way.
Of 80 reports, 22 are of native runs that started. 20 show every layer:
the private root, Landlock rules, the seccomp filter, the identity with
host user and group IDs, and either the ceilings (memory_max, tasks_max,
memory and pids delegated) or `"without_limits": true`. The two
out-of-memory runs (Arch, and Ubuntu 26.10 with the profile) show all but
the identity: their startup evidence is `unknown` and their identity is
only an `identity_error`, though the kernel log shows the command killed
under the subordinate UID (bn-23r). `scan-reports.py` counts a layer that
is absent or not shown (a private root without the entries it saw, an
identity given only as an error) against the run, and so does any of the
three trials, of the eight contexts `guest/trial-root.sh` runs, or of the ten reports
`guest/user-checks.sh` asks for in each, that is missing; on these
results it reports those two runs and nothing missing, and exits 1.
All 54 runs that did not start said `nothing was run` on stderr; the
remaining 4 started reports are default-profile runs.

## What was tested

| | |
|---|---|
| Source | `c184c79cd64665d8b6257942ca302853c11486cc` (playpen 0.2.0, hallpass `c49daca`) |
| Binary | `target/release/playpen`, glibc, needs GLIBC_2.39; SHA-256 `90d357002c561941f96ece823d7b40fe15193ae045c8e9be2fd788102cde21e8` |
| Installed as | `/usr/local/bin/playpen` (the path the AppArmor profile `packaging/apparmor/playpen` names) |
| Test user | a new account from `useradd -m`, which gave it a 65536-ID range in `/etc/subuid` and `/etc/subgid` on both distributions |
| Guests | QEMU 11.1.1, `-nodefaults`, KVM, 4 GB, 4 CPUs, no NIC; inputs on a read-only ext4 disk and a NoCloud seed; results on a second ext4 disk read back with `debugfs` |

Each context ran `guest/user-checks.sh`: `doctor --mode offline` (JSON and
text), `doctor` (egress), a default-profile `run --no-network -- true`, and
native runs: `-- true`, `-- id`, `--identity caller -- id`, a
`--workspace-copy` run, a `--memory-max 64M` run of `dd bs=256M`,
`--without-limits` runs, `--identity caller --without-limits` runs, and
`qualify`. The workspace run writes in the copy, then tries to overwrite
and create files in a sibling directory shown with `--ro` (as
`tests/acceptance.rs` does), then writes in the run's own empty home; a
host-side check afterwards confirms the tree, the sibling and the home are
unchanged.

### Images and logs

| File | SHA-256 | Checked against |
|---|---|---|
| `archlinux-2026.11.01-x86_64.iso` | `01bcdcf01af2f7d58f2794899c834770d25c9bfc945bd092b32bb66672a4a216` | `.sig` (Pierre Schmitz, `3E80CA1A8B89F69CBA57D98A76A5EF9054449A5C`) with `/usr/share/pacman/keyrings/archlinux.gpg` |
| 142 Arch packages (`base linux mkinitcpio nftables passt` and dependencies; 95 from the host's pacman cache, 47 from geo.mirror.pkgbuild.com) | e.g. `linux-7.3.6.arch1-2`: `017990b5a354bb5955b9d9440e1686c4abac14d70f2b338622fb862eaef2df20` | each `.sig` with the same keyring, signer not in `archlinux-revoked`; pacstrap in the guest checked them again (`SigLevel = Required`) |
| `ubuntu-26.04-server-cloudimg-amd64.img` | `7b90593f5532b49b7e3fe3d2743f0d1f0d822e5b07cebcd8e00c0df8069ecab9` | `SHA256SUMS.gpg`, key `D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81` from keyserver.ubuntu.com and from the ubuntu-keyring source on Launchpad |
| `ubuntu-26.10-server-cloudimg-amd64.img` | `3b7000faea3963aa6a7686b1f1cd48fb6f09055f09b363f2d75fc3276c319f9b` | as above |
| `uidmap_4.19.3-2ubuntu2_amd64.deb`, `libsubid5_4.19.3-2ubuntu2_amd64.deb` (26.10 `main`) | `847aa518175a1f6c7a128552c953a271af1854fe41e09e53d869b8089c56ef1a`, `3258246a0fecd8273388b6abd0a09fe5a255a71463c2579be4aa3bdebd2a268b` | `InRelease` signed by `F6ECB3762474EDA9D21B7022871920D1991BC93C` (same two sources), then SHA-512 of `Packages.xz`, then of each package |
| Serial log, Arch install | `3b30d0847db5a94ffa43bc63e221000d22013b5dc95136f1ab9cb1e588af8f1d` | |
| Serial log, Arch trial | `6d5a8d867f58a08016ed994a5d706ff15892bde0b0e9e3d2ba250e8f32920652` | |
| Serial log, Ubuntu 26.04 | `6649ab7490b1bb4d837476df5f3df992fcf9dce448cc1b869114a72a0220eefd` | |
| Serial log, Ubuntu 26.10 | `b85cbad5266ed3842017456ec3d157e0b441f9a2c2251e65af40ac411fc5b944` | |

The official Arch cloud image (`Arch-Linux-x86_64-cloudimg-20261115.625457.qcow2`)
was downloaded and not used: its `.sig` is by the arch-boxes CI key
(`1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F`, signing subkey
`656E4C5AC1CC3B86E539D97E343635A6859A9174`), which is not in the Arch
keyring, is not certified by any key in it, is not published by WKD, and
was found in one place only (the arch-boxes README on gitlab.archlinux.org).
The Arch guest was installed instead from the signed install medium and
signed packages, as above. The install medium's own kernel is 7.2.11; the
installed system boots 7.3.6 from core.

## 1. Linux 7.3, full system, with a user manager: runs

Arch Linux (rolling, installed 2026-11-30 with pacstrap), kernel
`7.3.6-arch1-2`, systemd 262.2, glibc 2.44, shadow 4.20.4, nftables 1.1.7,
passt 2026_10_02. LSMs `capability,landlock,lockdown,yama,bpf`; Landlock
ABI 11; no swap. `newuidmap` and `newgidmap` are mode `0755` with file
capabilities `cap_setuid=ep` and `cap_setgid=ep` (not setuid).

The user `tester` was lingered (`loginctl enable-linger`), and the checks
ran inside `user@1000.service` through `systemd-run --user --wait --pipe`,
with `Delegate=yes` and controllers `cpu memory pids`.

| Check | Exit | Result |
|---|---|---|
| `doctor --mode offline` | 1 | every probe passes except `native system call filter` (defect 2 below), so offline is reported `failed` |
| `doctor` (egress) | 0 | `available` |
| `run --no-network -- true` | 0 | `exec_and_exit` |
| `run --profile native --no-network --report R -- true` | 0 | `exec_and_exit`; `native.identity` `subordinate`, IDs 165535; Landlock ABI 11; seccomp 111 instructions; root `bin dev etc home lib lib64 proc sbin tmp usr var` |
| native `-- id` | 0 | `uid=1000(user) gid=1000(user)` inside, 165535 on the host |
| native `--identity caller -- id` | 0 | `exec_and_exit`, identity `caller` |
| native `--workspace-copy` | 0 | write in the copy succeeded; `outside/kept` and `outside/new` refused with `Read-only file system`; host tree, sibling and home unchanged |
| native `--memory-max 64M -- dd bs=256M` | 137 | `playpen: the command ran out of memory: it reached its ceiling of 64M (--memory-max) 1 time(s), and the kernel killed 1 of its processes for memory`; kernel: `Memory cgroup out of memory: Killed process 781 (dd) ... UID:165535`; report `limits_reached: ["memory"]` |
| native `--without-limits` (with and without workspace) | 0 | start line `no memory or task ceilings (--without-limits)`, report `"without_limits": true` |
| `qualify` | 1 | 6 executed, `native-syscall-filter` failed (defect 2), the rest unsupported (no `--source`) |

## 2. No systemd user manager: refused, except `--identity caller --without-limits`

The same Arch system and kernel. A second account, `plain`, was never
lingered and never logged in; root started the checks with
`setpriv --reuid --regid --init-groups` and `env -i` from a system unit
(cgroup `/system.slice/pp-trial.service`). Before and after, `user@1001.service`
was `inactive` and `loginctl list-sessions` showed none for `plain`. A
first attempt used `runuser`, whose PAM session started a user manager;
it is not counted.

Two variants: no runtime directory at all, and `/run/user/1001` made by
root (`0700`, owned by `plain`) with `XDG_RUNTIME_DIR` set and no bus.

| Run | No runtime directory | Runtime directory, no bus |
|---|---|---|
| default profile `-- true` | 0, ran | 0, ran |
| native (subordinate ID), with or without `--without-limits` | 1, refused (a) | 1, refused (b) |
| native `--identity caller` | 1, refused (c) | 1, refused (c) |
| native `--identity caller --without-limits` | 0, ran | 0, ran |
| same, with `--workspace-copy` | 0, ran; outside writes refused; host unchanged | 0, same |
| `doctor --mode offline` | 1 (defect 2); no row mentions the user manager (defect 4) | same |

Exact messages (`stderr`, each also in the report's `message`):

(a) `playpen: --profile native keeps the lock of each run's ID in /run/user/1001, which is not a directory that is yours alone, as a login session makes it; pass --identity caller to run the command as you, with everything else of the profile; nothing was run`

(b) `playpen: --profile native locks each run's ID under /run/user/1001, which is one lock only where your user manager sees the same mount there, and your user manager is not found (/sys/fs/cgroup/user.slice/user-1001.slice/user@1001.service/init.scope/cgroup.procs: No such file or directory (os error 2)): a run started here could take an ID a run outside holds; run playpen outside, or pass --identity caller to run the command as you, with everything else of the profile; nothing was run`

(c) `playpen: --profile native needs a systemd user manager to delegate a cgroup for its memory and task limits, and there is none to ask: neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR/bus is there (run it from a login session, or with systemd's user instance running); --without-limits runs without them; nothing was run`

So the expected refusal happens and names the missing delegation (c), but
only with `--identity caller`: with the default identity, the per-run ID
lock needs the user manager too, and `--without-limits` does not get past
it (defect 3).

## 3. Unprivileged user namespaces restricted by AppArmor: refused, then runs with the profile

### Ubuntu 26.04.1 LTS: refused, but not for this reason

Kernel `7.0.0-43-generic`, systemd 259.9, AppArmor 5.0.2,
`kernel.apparmor_restrict_unprivileged_userns = 1`,
`kernel.apparmor_restrict_unprivileged_unconfined = 1`. The cloud image has
nftables 1.1.6, no `uidmap` and no `passt`. Landlock ABI 8.

Every run is refused before user namespaces matter:

- native (subordinate ID): exit 2, `playpen: refused: --profile native needs newuidmap (shadow's uidmap tools), which was not found; or pass --identity caller to run the command as you, with everything else of the profile`
- native `--identity caller`: exit 1, `playpen: --profile native needs Landlock ABI 9 for its file rules, and this kernel lacks the rights RESOLVE_UNIX; use a newer kernel (with landlock in its lsm= list). This system restricts unprivileged user namespaces with AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1), which is the likely cause. An administrator can allow playpen ...; nothing was run`
- default profile: exit 1, the default profile's Landlock ABI 9 message, followed by the same AppArmor sentence.

After loading the DESIGN.md profile (`aa-status` lists `playpen`), every
message is the same, AppArmor sentence included (defect 1). The LTS
release's kernel cannot run either profile; its user namespace restriction
was not reached.

### Ubuntu 26.10: refused naming AppArmor, then runs

Kernel `7.3.0-11-generic`, systemd 261.3, AppArmor 6.0.0~alpha1, glibc
2.44, the same two sysctls at 1, Landlock ABI 11, no swap. Three rounds
under `tester`'s user manager (`Delegate=yes`, `cpu memory pids`):

1. **As shipped** (no `uidmap`). Native: exit 2, the `newuidmap` refusal
   above. `--identity caller` and the default profile: exit 1,
   `playpen: cannot write /proc/self/setgroups: Permission denied (os error 13). This system restricts unprivileged user namespaces with AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1), which is the likely cause. An administrator can allow playpen with an AppArmor profile for its binary that grants `userns,` (an example is in docs/DESIGN.md, section "AppArmor"), or set kernel.apparmor_restrict_unprivileged_userns to 0 for the whole machine; `playpen doctor` shows the setting; nothing was run`
2. **With `uidmap` installed** (setuid `newuidmap`/`newgidmap`). Native
   with the subordinate ID, every variant: exit 1, `not_started`,
   `playpen: cannot create the sandbox's network namespace (EPERM: Operation not permitted). This system restricts unprivileged user namespaces with AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1), which is the likely cause. ...; nothing was run`;
   with `--identity caller`, the `setgroups` message of round 1.
   This is not an entry check: Playpen tries, the kernel refuses, and the
   message names AppArmor. `doctor --mode offline` (exit 1) lists the row
   `AppArmor user namespace restriction  ok  kernel.apparmor_restrict_unprivileged_userns = 1; the live namespace probe will determine whether an AppArmor profile permits playpen`,
   every `native:` row `ok`, and each live probe `failed` with the
   `setgroups` message above, which is where the explanation is.
3. **With the DESIGN.md profile loaded** (`apparmor_parser -r` exit 0,
   `aa-status` lists `playpen`). Everything in check 1's table behaves as
   on Arch: native `-- true` 0, `-- id` 0 (IDs 231071), caller 0, workspace
   copy 0 with both outside writes refused and the host unchanged,
   `--memory-max 64M` 137 with the out-of-memory line and
   `Killed process 2098 (dd) ... UID:231071`, `--without-limits` 0.
   `doctor --mode offline` and `qualify` still exit 1 for defect 2 only.

## Defects found (not fixed here)

1. **The AppArmor hint is added to refusals it did not cause.** `sandbox::run_with_output`
   appends "This system restricts unprivileged user namespaces with AppArmor ..., which is the likely cause"
   to every `NotStarted` error when the sysctl is 1. On Ubuntu 26.04 it
   follows the Landlock ABI 9 refusal, of both profiles, and still does
   after the profile is loaded. Expected: the hint only for failures that
   a user namespace restriction can cause (EPERM/EACCES on namespace
   creation or `setgroups`/map writes), and not when a profile for the
   binary is loaded.
2. **`doctor`'s native filter probe fails wherever playpen is installed under `/usr`.**
   `doctor::syscall_filter_check` runs `--profile native --ro <own path>`;
   with `/usr/local/bin/playpen` that is refused (`--ro /usr/local/bin/playpen: /usr/local/bin/playpen is under /usr, which the private root brings in read-only already or keeps out`).
   So `doctor --mode offline` reports offline `failed` and exits 1, and
   `qualify` fails `native-syscall-filter`, on hosts where everything works
   (Arch 7.3.6, Ubuntu 26.10 with the profile). Reproduce: install the
   binary under `/usr/local/bin` and run `playpen doctor --mode offline`.
   Expected: skip the grant when the binary is already inside the private
   root. (The detail also reads `exit status exit status: 2`.)
3. **`--without-limits` does not run the default identity without a user manager.**
   README and `--help` say the run is refused without a user manager
   "unless you pass `--without-limits`". With the default subordinate
   identity, the per-run ID lock refuses first, messages (a)/(b), whatever
   `--without-limits` says; only `--identity caller --without-limits`
   runs. Either the lock needs a fallback, or the documentation and the
   refusal should say that the separate ID needs a user manager. Message
   (a) also calls a missing `/run/user/1001` "not a directory that is
   yours alone".
4. **`doctor` has no row for the user manager.** With no user manager every
   `native:` row is `ok` and nothing mentions delegation, while every
   native run without `--identity caller --without-limits` is refused.
5. **An out-of-memory kill drops the run's startup evidence.** On both
   hosts the `--memory-max` run reports `startup_evidence: "unknown"`,
   `native.identity: null` and `identity_error: "nothing shows that the command was run (startup evidence unknown), so no IDs are claimed for it"`,
   although the start line named the subordinate ID and the kernel log
   shows the command (`dd`) killed under that UID. Conservative rather than
   unsafe; noted for the lead to judge.

## 4. The overlay workspace on Linux 7.3 (bn-16s)

Stage `arch-overlay`: the Arch guest of section 1 (Linux
7.3.6-arch1-2, util-linux 2.42.4, systemd user manager), with
`btrfs-progs` and `xfsprogs` from the same mirror snapshot and
`docs/host-trials/guest/overlay-checks.sh` as its trial script. The
script makes a btrfs, an XFS and an ext4 file system on loop devices.
User `tester` (1000, subordinate range 100000–165535; the command ran as
165535) is the operator.
User `other` (2000) is a second host user. The command runs through
`systemd-run --user`.

The source tree has a 0600 file, a 0700 directory with a 0600 file in it,
a 0700 program, an 8 MiB file and a hard link. The command:

- reads, enters, runs, modifies, creates, deletes and makes a directory;
- makes a setuid copy of `id` (`suid-id`);
- checks that running it inside gives no other effective UID;
- sleeps while the script checks from outside.

The overlay's upper layer is a tmpfs that the run makes in its own
namespaces and never attaches (review cr-1jbt7k), so no host path reaches
it. The script therefore looks at the workspace through the run's own
view, `/proc/PID/root` of the command's `sleep`. During and after the run
it checks:

- the source's manifest, before and after;
- the lower layer's manifest during the run;
- that the run directory is `700 tester` and holds only `lock` and `tree`;
- that `find` over every host filesystem (`-xdev`) finds none of the
  files the command made;
- the owners of those files through the view: the view maps only the
  operator's stored ID, to the command's, so a file shown as the command's
  is stored as the operator's (and one stored as anything else would show
  as the overflow ID);
- that UIDs 2000, 165534 and 100001 (other IDs of the operator's
  subordinate range, which another run or user could hold) get `EACCES`
  when they open or run `suid-id` through `/proc/PID/root`, with no
  inherited capabilities;
- that `other`, running it through a file descriptor root opened in the
  run's mount, gets no other effective UID;
- a control: a copy of the same file promoted to `/var/tmp`, owner and mode
  kept, does give `other` another effective UID, so the check can see
  setuid honoured;
- that the runs directory is empty after the run;
- the report's `workspace` object, including `upper` (`held_in`,
  `max_bytes`, `max_inodes`).

Two more cases per file system and identity test the bound, with
`--write-max 64M` (16384 inodes) under `--memory-max 512M`, so that the
tmpfs stops the command before the memory ceiling does:

- **bytes**: `dd` writes 256 MiB of zeros into the workspace. It must get
  `ENOSPC` with at most 64 MiB written. The host filesystem's free space,
  taken just before the run and again at the bound (after `sync`), must
  have dropped by less than 16 MiB. The run must end with status 0 and a
  report.
- **inodes**: the command creates up to 40,000 empty files. It must get
  `ENOSPC` after at most 16384.

| Case | Result |
|---|---|
| `probe overlay-idmap` | `ok` (the host, 7.2.8, answers `refused 22`) |
| ext4, `--identity caller` | refused before anything ran, naming btrfs/xfs and `--workspace-copy`; runs directory empty |
| ext4, subordinate ID | the same |
| tree on btrfs, `XDG_CACHE_HOME` on XFS | refused (`EXDEV`), naming `XDG_CACHE_HOME` |
| btrfs and XFS, subordinate ID | PASS; mount `rw,nosuid,nodev,idmapped`; the command ran as 165535, and its files showed as `165535:165535` |
| btrfs and XFS, `--identity caller` | PASS; mount `rw,nosuid,nodev`, not idmapped; files `1000:1000` |
| bytes, all four | PASS: `dd: error writing 'fill': No space left on device` at 67108864 bytes; host free space unchanged (0 bytes used) |
| inodes, all four | PASS: 16378 files made, then `No space left on device` (the other 6 of 16384 are `many` and the directories of the tmpfs and the overlay; not itemized) |

In each PASS case, the report said `"mode": "overlay"`,
`"lower": "reflink import"`, `"removed": true`, `"workspace": "overlay, discarded"`
and `"upper": {"held_in": "memory", ...}` with the bound, and the start line
gave the bound, for example
`at most 64M and 16384 inodes (--write-max; ...), counted against the memory ceiling (512M)`.

Each planted binary was built from this tree with one change, then the
tree was restored and its hash checked. Each fails the checks aimed at it:

| Plant | main case | bytes | inodes |
|---|---|---|---|
| `nosize`: tmpfs without `size=` | PASS | FAIL in all four: 268435456 bytes written, no `ENOSPC` | PASS |
| `noinodes`: tmpfs without `nr_inodes=` | PASS | PASS | FAIL in all four: 40000 files made, no `ENOSPC` |
| `bindlower`: the import bound read-write, no overlay | FAIL: caller, the lower changed and the new files have host paths; subordinate, the command cannot write | FAIL: caller, 268435456 bytes on the host filesystem and no `ENOSPC` | FAIL |
| `noidmap`: no idmapped view | FAIL with the subordinate ID (the command cannot write); PASS with caller, which uses no idmap | the same | the same |
| `runmode`: run directory 0755, check skipped | FAIL in all four: run directory not `700` | PASS | PASS |
| `keep`: run directory not removed | FAIL in all four: left in runs | FAIL | FAIL |

`bindlower` puts the changes on disk, so it is also the negative of the
host-free-space check: that check saw 268435456 bytes used.

### A killed overlay run and `playpen cleanup` (bn-2k6)

On btrfs, with the subordinate ID and with `--identity caller`, the
command writes 48 MiB into its workspace and sleeps. The script then sends
SIGKILL to the launcher alone, as `tests/acceptance.rs`'s killing test
does. The run is a `systemd-run --user` unit with `KillMode=process`, so
systemd kills nothing else of it.

The script then checks:

- within 30 s, no process of the run is left (the launcher, its
  descendants and the command's cgroup's processes), and the command's
  cgroup is gone;
- no process has the workspace mounted (`/proc/*/mountinfo`), and the
  host's `Shmem` falls by at least 40 MiB, so the upper tmpfs and its pages
  are gone with the namespaces;
- the run directory still holds `lock` and `tree`;
- with the subordinate ID, the run's slot file says `busy` and the runs
  directory;
- `playpen cleanup` exits 0, says it removed one directory, and leaves the
  runs directory empty;
- with the subordinate ID, the same cleanup says it freed that ID, and
  its slot file then says `free`;
- a second `playpen cleanup` exits 0, says nothing was left, and frees
  nothing.

| Case | Result |
|---|---|
| btrfs, subordinate ID | PASS: no process or cgroup left; `Shmem` 49684 KiB during, 532 KiB after; `lock tree` left; cleanup removed the directory and freed 165535 (`busy` to `free`); the second cleanup found nothing |
| btrfs, `--identity caller` | PASS: the same, with no slot |

| Plant | subordinate ID | caller |
|---|---|---|
| `kill-skipoverlay`: cleanup takes a dead run whose import is the caller's for a live one | FAIL: "1 run(s) still alive, left alone", directory left | FAIL: the same |
| `kill-noslotfree`: cleanup never frees a dead run's slot | FAIL: no "freed", slot still `busy` | PASS (no slot with caller identity) |

Nothing in playpen needed to change. The upper tmpfs needs no removal,
and the import is the caller's, which the copy's removal path already
handles. Under `kill-skipoverlay` the slot is still freed, which is
correct: the directory left behind is the operator's, not the slot ID's.

With overlayfs on these file systems the kernel logs
`upper fs does not support file handles, falling back to index=off` and
`xino=off`. This is expected with `userxattr`, and it is harmless here.

## 5. Ubuntu 26.04 LTS on its HWE edge kernel, and the other hosts again (bn-2y9)

On 2026-12-01 the release binary of `d2ff0e5` (SHA-256
`06ad65c6a0f589cb2a7edd035602989f9b2ee5bbf10dd1a08f5cc868e6885308`) ran
the same checks in a fifth guest, `ubuntu2604hwe-trial`, and again in the
three of sections 1 to 3.

**The fifth guest.** The 26.04 cloud image, booted once to install
`linux-image-generic-hwe-26.04-edge`'s kernel, `7.3.0-10.10~26.04.1`, from
`resolute-proposed` (the only pocket that has it; `resolute-updates` has
7.0.0-44), then booted again on that kernel with a new cloud-init
instance. Landlock ABI 11, `kernel.apparmor_restrict_unprivileged_userns =
1`. The image has `nftables` but not `uidmap` or `passt`; `uidmap
1:4.17.4-2ubuntu3` came from the release pocket.

| Context | Result |
|---|---|
| `manager` (no `uidmap`) | every native run refused naming `newuidmap` (exit 2); `--identity caller` and the default profile refused naming the AppArmor setting and the profile remedy (exit 1); nothing was run |
| `uidmap` | every run refused (exit 1) by the AppArmor restriction: `cannot create the sandbox's network namespace (EPERM …)` (6) or `cannot write /proc/self/setgroups` (4), each naming the setting and the profile remedy |
| `apparmor` (DESIGN.md's profile loaded for `/usr/local/bin/playpen`) | every run started: native under subordinate ID 231071, Landlock ABI 11; the workspace copy wrote inside, the `--ro` sibling refused both writes, the host tree was unchanged; `--memory-max 64M` killed `dd` and said so (137); `doctor --mode offline` 0; `qualify` 0, its six `installed_binary` offline rows executed, `native-syscall-filter` among them |

`doctor` (egress) failed in every context for want of `pasta`, as on the
first 26.04 run.

**All four trials.** `scan-reports.py` over the four results (110 reports):
36 runs started, 31 native and 5 default-profile. 28 native runs show every
layer. The other three are the `--memory-max` runs on Arch, Ubuntu 26.10
and the 26.04 HWE guest: their reports claim no identity, since a run
killed by a signal shows no proof of exec (bn-23r kept that rule; spec
§4.5), so the scan counts them and exits 1. All 74 runs that did not start
said `nothing was run`.

| File | SHA-256 | Checked against |
|---|---|---|
| `linux-image-7.3.0-10-generic_7.3.0-10.10~26.04.1_amd64.deb` | `372e2f547cef62a654ed745d3e2403bb56f070560b5e2cc58ba80d851e30997b` | `resolute-proposed` `InRelease` signed by `F6ECB3762474EDA9D21B7022871920D1991BC93C`, then SHA-256 of `Packages.xz`, then of each package (26.04's `InRelease` lists no SHA-512) |
| `linux-modules-7.3.0-10-generic_…` | `a7349db3d9daa0016d2b37cd6aa1c9fc1986dff5ed2df2f1d4c464082eb4ceb0` | as above |
| `linux-main-modules-zfs-7.3.0-10-generic_…` | `e58955a1571a4fcef37fea2a8a588ea2a20d0f6ad6a1f31cce301c1f138c83f3` | as above |
| `linux-main-modules-v4l2loopback-7.3.0-10-generic_…` | `c3b943643d8a7bfe49ca1d9fdc1e10252316673fe93bcb9626b12285431f9ef8` | as above |
| `uidmap_4.17.4-2ubuntu3_amd64.deb`, `libsubid5_4.17.4-2ubuntu3_amd64.deb` (26.04 `main`) | `b4942df2976de17739887a170d51060c30ae5433fd7123b444c9ec5cef9490ff`, `d05f5f5bda0288dffa12f01f1edbc934c477e915f6cb6d85ee5f995c75947993` | `resolute` `InRelease`, the same way |
| Serial log, 26.04 HWE install | `714d8905796c7f6c8b00d23749dd3f9b4c4df65451661bd62f180a6a8165056c` | |
| Serial log, 26.04 HWE trial | `0799035cdd5c64ebc0219a4cd64a2a41e6261b392651fa92bfe99ec47dac8fa1` | |
| Serial logs of the reruns: Arch, 26.04, 26.10 | `d06dfb208d0b6aa17c5c7508e96810205f33a244be2ebb48f954bcdafb5917d8`, `c3cc7b768dc192260258198c9d861d3ff044dfe2c048cc9597bbce3ee507b845`, `c88a304cb09cf6a093a396df33135e3d97d0b21a7cdc06adee2f84f7dec3e84c` | |

One byte appended to the 26.04 `uidmap` package made `verify` fail
(`sha256sum: WARNING: 1 computed checksum did NOT match`, exit 1).

## 6. `qualify --profile native` with its source and workload, offline (bn-330b)

On 2026-12-02 the release bundle of `bed1882` was installed in new guests
as README "Install" says, and `playpen qualify --profile native --source
--bones` ran there as a user under its user manager. The guests had no
network device and no host share. Everything the rows need came in on
disk images:

| Input | What and from where |
|---|---|
| Candidate | `playpen-0.2.0-x86_64-linux-gnu.tar.gz` from `packaging/build-release.sh` at `bed1882a7f2c35d121ce99ec85c451f58009589d`, SHA-256 `cd479c71b15a05a3290fbf094dafc39b04bf7e824a0a65de85d56ece357b1ef7` (binary `39cb680c8b92dc1ad91c8be213b2ebf7be35f185bd769cc83402a6085d665886`). In the guest: `sha256sum -c` of the copy, `packaging/verify-release.sh` from root's own clone of the source bundle, `tar -x`, `sha256sum -c SHA256SUMS`, `install -m 0755 playpen /usr/local/bin/playpen`; on Ubuntu also `apt install uidmap nftables passt` and the profile with `apparmor_parser -r` |
| Trusted source | a git bundle of that commit's history (`d9ecee94…`), cloned in the guest by the test user (full history, not shallow) |
| Workload | a git bundle of Bones `86de2f863a238399b96d3c1392a4705bd433e3aa` and its history only (`732de37e…`), made in a throwaway bare clone of `~/src/bones` |
| Toolchain | the host's rustup toolchain `stable-x86_64-unknown-linux-gnu` (rustc 1.100.0 `0ef1bc386`, cargo 1.100.0, LLVM 23.1.5), copied whole into `~/.rustup` with a `settings.toml` naming it; `rustup` itself from each distribution (Arch `rustup 1.29.3`, Ubuntu `rustup 1.27.1`). Not the distributions' rust: `tests/acceptance.rs` asks `rustup which rustc` and compares the toolchain inside and outside, and the same toolchain on every guest keeps the build the same |
| Dependencies | the 483 registry crates the two `Cargo.lock` files name (neither has git sources): each `.crate` and its sparse-index cache entry, copied from the host's `~/.cargo/registry`, nothing else of it; `~/.cargo/git` empty. `cargo --offline` unpacks them in the guest |
| ONNX Runtime cache | the host's `~/.cache/ort.pyke.io` (1.6G, 15 files) |
| Build tools | Arch: `gcc binutils make pkgconf git rustup python` and what they need beyond the installed system (18 packages from the same mirror snapshot, each `.sig` checked against the Arch keyring and the revoked list, and again by `pacman -U` with `SigLevel = Required`). Ubuntu: `build-essential libssl-dev pkgconf git rustup python3` and the README's `uidmap nftables passt`, from a local copy of the archive: each pocket's (`release`, `-updates`, `-security`) signed `InRelease` and `main`/`universe` `Packages.xz`, and the packages `deb-closure.py` chose against the image's `.manifest` (checked against the signed `SHA256SUMS`); `run.sh` checks the signature, the index hashes and each package's hash, and apt checks them again in the guest with the image's archive keyring |

The test user `tester` came from `useradd -m` (65536 subordinate IDs;
the script refuses fewer than 3000), was lingered, and ran
`guest/workload-user.sh` through `systemd-run --user` (`Delegate=yes`,
`cpu memory pids`). Guests: QEMU, KVM, 16 CPUs, 32 GiB, an 80G root
overlay.

`workload-user.sh` runs qualify twice. The first run has every input. The
second has the ONNX Runtime cache moved away, a planted missing input.

### Arch Linux, 7.3.6-arch1-2

Installed from `archlinux-2026.11.01-x86_64.iso` (`01bcdcf0…`) and 142
signed packages (base disk SHA-256 `79c6e1ff…`), as in section 1. The
guest ran twice, the second time with the committed scripts; in both the
first qualify exited 1 (439 s, then 171 s):

| Row | Result |
|---|---|
| `WORKLOAD-bones-offline` | all three cases passed (Bones' tests alike under native and unconfined, the write outside refused and inside allowed, the killed launcher leaving nothing); reported `unverified` because the selection check failed (below) |
| `NET-03-filter`, `NET-03-host-unix-sockets` | failed: the tests pass `--ro /usr/local/bin/playpen` to give the command the binary, and playpen refuses it: `/usr/local/bin/playpen is under /usr, which the private root brings in read-only already or keeps out` (defect 6) |
| `ADM-02` | failed in the first guest only: `fewer than 4 verified holds at ["launcher-in-scope"]`; it reported `ok` in that guest's second qualify and in the second guest |
| every other row, and the selection check | each case reported `ok`, then failed as `cargo exited 101 after reporting ok`, since the failures above end the same `cargo test` |

The second qualify (23 s and 32 s, exit 1) reported `WORKLOAD-bones-offline`
`unsupported`, each case with `missing prerequisite: the ONNX Runtime
download cache, /home/tester/.cache/ort.pyke.io, is not a directory`, and
the same advice as `missing-prerequisite`.

An earlier boot of this guest without `python` showed `OBJ-03` cases
`SKIPPED: python3 is not installed` and `LIFE-02` runs refused with
`cannot run python3`; `python` is now among the tools.

### Ubuntu 26.10 (7.3.0-11-generic) and 26.04.1 LTS on the HWE kernel (7.3.0-10-generic)

The cloud images of section 3 (`3b7000fa…` and `7b90593f…`; the 26.04
guest first booted once to install the HWE kernel, as in section 5). apt
installed 37 (26.10) and 38 new packages and upgraded `git` and `git-man` (26.04)
from the local mirror, then the README's packages, and loaded the profile.
Both guests gave the same result. The first qualify (149 s on 26.10, 112
s on 26.04) exited 1:

| Row | Result |
|---|---|
| `WORKLOAD-bones-offline` | failed: the control (unconfined `cargo test --offline`) passed; the confined run exited 101, because cargo could not compile the build scripts of proc-macro2, quote, libc, serde_core and others. Recorded: `/home/tester/src/bones at 86de2f863a238399b96d3c1392a4705bd433e3aa (the named revision), tree fa29cd8c9b23c553da45f68be406841840b7e85c, 398 files exported from the commit; copy digest sha256:c61a21939a97aad98f771edb47edc88e544dfde499ac5395fced97330fa78dd5; working tree as committed`. The other two cases `unverified` |
| `OBJ-01` | `native_landlock_refuses_what_no_rule_grants` failed: inside the run, `sh: 11: awk: not found` (defect 9) |
| `OBJ-02` | `native_refuses_a_bind_alias_in_a_grant_and_leaves_one_out_of_a_copy` failed: its fixture's `mount: /etc/subuid: filesystem was mounted, but any subsequent operation failed: Operation not permitted.` (causes and fix under bn-1mxw below) |
| `NET-03-filter`, `NET-03-host-unix-sockets` | failed as on Arch (defect 6) |
| every other row, and the selection check | `cargo exited 101 after reporting ok` |

The second qualify reported `WORKLOAD-bones-offline` `unsupported` with
the same `missing prerequisite:` line as on Arch.

The first boots of the 26.10 guest had no build tools (apt refused the
mirror for want of command-not-found and DEP-11 metadata, since turned
off): every case of every row was `unsupported` with `cannot run cargo
metadata: No such file or directory (os error 2)` (defect 8), and both
qualify runs exited 1.

A third Arch guest, after the result check was added (review
cr-3fub7h), gave the same rows (193 s) and passed the check
(`workload-setup=ok`, `systemd-run=0`, both reports, exits 1 and 1).

After the second review round of cr-3fub7h, a fourth Arch guest and a
second Ubuntu 26.10 guest ran with the stricter check, and both passed
it. The 26.10 guest recorded `apparmor-parser=0` and `apparmor=loaded
playpen (unconfined)` from the kernel's profile list; the Arch guest
recorded `apparmor=not applicable`. Both recorded `tools=ok` and the
cache `present` before the first qualify and `absent` before the second.
In each guest the second run's workload row was `unsupported` because the
ONNX Runtime download cache was missing. The first run's workload row was
`failed` on 26.10 and `incomplete` on Arch, as in the earlier guests.

Serial logs: Arch `2edda1d0…` (the second guest), `bbb2a45b…` (the third), `3d553f7b…` (the fourth), 26.10 `183706ef…`, `0d0d7435…` (the second), 26.04 HWE install
`49d44b5d…`, 26.04 HWE `9c052ad5…`.

### Defects found (not fixed here)

6. **The native tests cannot run an installed playpen under `/usr`.**
   `syscall_answers` (tests/native.rs:3303) and the host Unix socket test
   (tests/native.rs:3690) pass `--ro` with the binary under test, which
   playpen refuses for a path under `/usr`; README "Install" puts it at
   `/usr/local/bin/playpen`. The same cause as defect 2, in the tests.
   Until it is fixed no installed candidate can pass `--profile native`:
   the failure ends the suite's `cargo test` with 101, which fails the
   selection check and every other case of the suite.
7. **An unverified workload case loses what it recorded.** When the
   selection check fails, the workload cases' detail becomes `passed, but
   the selection check failed`, and the row's `workload.recorded` is
   empty, though each case printed its `acceptance: workload` line. The
   revision is still in `required_revision` and the checkout's HEAD, but
   not the copy's digest.
8. **Without cargo, every row says `export-failed`.** With no `cargo` on
   PATH (the first Ubuntu 26.10 boot, whose apt step failed), every case is
   `unsupported` with `cannot run cargo metadata: No such file or directory`
   as advice of type `export-failed`; a missing toolchain is a missing
   prerequisite, not a failed export.
9. **On Ubuntu the native private root breaks `/etc/alternatives` links.**
   (Fixed by bn-10hk; below.)
   The run's `/etc` holds only the files Playpen writes (src/root.rs), so
   every program reached through `/etc/alternatives` is missing inside:
   `awk` (`sh: 11: awk: not found` in `OBJ-01`), and likely `cc`, which
   would explain the Bones build scripts that fail to link under native
   while the control builds (the build error itself is cut from the
   case's detail; not verified). Arch has no alternatives links, and the
   same build passes there.

### Ubuntu 26.10 again, with `/etc/alternatives` in the root (bn-10hk)

On 2026-12-02, two more 26.10 guests (12 CPUs, 24 GiB) ran the
`ubuntu2610-workload` stage with the steps after the two qualify runs that
`workload-user.sh` now has: the system tools under the native profile, a
confined `cargo build --offline --locked` of the Bones checkout with its
whole output, and the alternatives test of `tests/native.rs`.

Before the fix (the inputs disk above, bundle of `bed1882`): inside,
`awk`, `cc` and `c++` were `missing`, and the confined build failed with
``error: linker `cc` not found`` and ``= note: No such file or directory (os
error 2)``, then `could not compile` for the build scripts of quote,
proc-macro2, serde_core, libc and serde (exit 101). So defect 9's cause is
the one it guessed: rustc links build scripts with `cc`, which Ubuntu
reaches only through `/etc/alternatives/cc`. The qualify rows were as
above. Serial log `d2cc30db…`.

After the fix (bundle of `9ba4970`, SHA-256 `a814f16c…`, a new inputs disk
`e045e58b…`): inside, `awk` led to `/usr/bin/gawk`, `cc` and `c++` to
`x86_64-linux-gnu-gcc-15` and `g++-15`; a C and a C++ program compiled
and ran; `python3` and `perl` ran; `/etc` listed `alternatives group hosts
nsswitch.conf passwd resolv.conf`. The confined Bones build finished (20
s), and the alternatives test passed with the installed playpen. In the
first qualify (171 s, exit 1), each `OBJ-01` case reported `ok`; the row
and every other row still failed with `cargo exited 101 after reporting
ok`, because `OBJ-02`'s bind-alias test fails in the same `cargo test`
(the `/etc/subuid` fixture above; bn-1mxw). `WORKLOAD-bones-offline`
was `incomplete`: its three cases passed, `unverified` only because the
same failure fails the selection check. The second qualify's workload row
was `unsupported` as before, and the result check passed. No
`ld.so.cache` or `ld.so.conf.d` was needed. Serial log `9b2e29e3…`.

A planted binary of `9ba4970` without the links, installed as
`/usr/local/bin/playpen` in an overlay of the second guest's disk (where
else the AppArmor profile refuses it its user namespaces), failed the
alternatives test: `sh: 1: awk: not found`. Serial log `9918f17c…`.

### The fake host of `tests/native.rs` on Ubuntu (bn-1mxw)

On 2026-12-02 more 26.10 guests and a 26.04 HWE guest (12 CPUs, 24 GiB)
ran the fake-host tests (OBJ-02's bind-alias case and five others) one by
one as the test user, unconfined and under the AppArmor label `playpen`.
Three causes, none in playpen:

1. **AppArmor, outside `qualify`.** A plain `cargo test` is unconfined, so
   the `unshare` that makes the fake host moves to the profile
   `unprivileged_userns`, which denies every capability. The test fails
   with `unshare: cannot change root filesystem propagation: Permission
   denied`, and the kernel logs `apparmor="DENIED" operation="mount"
   class="mount" info="failed mntpnt match" error=-13
   profile="unprivileged_userns" name="/" comm="unshare" flags="rw,
   rprivate"`. Under `qualify` the tests are children of
   `/usr/local/bin/playpen` and carry its profile (`playpen
   (unconfined)`, with `userns`): the namespace has every capability.
2. **Locked mount flags, inside `qualify`.** The fixture's `mount --bind
   -o ro "$DIR/subuid" /etc/subuid`: Ubuntu's util-linux 2.42.2 has no
   fd-based mount, so it calls `mount(…, MS_RDONLY|MS_BIND)` (0) and then
   `mount("none", "/etc/subuid", NULL, MS_RDONLY|MS_REMOUNT|MS_BIND,
   NULL) = -1 EPERM` (strace). The source is on `/tmp` (`nosuid,nodev`),
   flags a user namespace may not clear, and that remount does not keep
   them. No AppArmor line. Arch's util-linux 2.42.4 uses `open_tree` and
   `mount_setattr(MOUNT_ATTR_RDONLY)`, which keep them.
3. **A setuid `newuidmap`.** With the mount fixed, playpen in the fake
   host stopped at `newuidmap: write to uid_map failed: Operation not
   permitted`. Ubuntu's `newuidmap` and `newgidmap` are setuid root
   (`-rwsr-xr-x`); the kernel ignores a setuid bit whose owner the
   namespace does not map. Arch's have file capabilities
   (`cap_setuid=ep`), which the kernel honours there.

The fixture now remounts read-only in a step of its own and checks that
both files are read-only; where `newuidmap` is setuid it copies both
tools to a tmpfs of its own, gives them file capabilities of its
namespace with `setcap`, and names them to playpen with
`PLAYPEN_NEWUIDMAP` and `PLAYPEN_NEWGIDMAP`. A fake-host test whose fresh
user namespace gets `unprivileged_userns` prints `SKIPPED:` naming
AppArmor, which `qualify` reports as incomplete. The egress test now runs
`nft` from `/usr/sbin` where the host keeps it there.

With the bundle of `6135ef9` (SHA-256 `ed37cb13…`), `qualify --profile
native --source --bones` exited 0 with every row `passed` on both
26.10 and 26.04 HWE; the second run's workload row was `unsupported` as
before, and the result check passed. As the test user, unconfined, the six
fake-host tests printed `SKIPPED:` (exit 0); under the label `playpen`
all six passed. Planted negatives, each on the bind-alias case, in both
guests: the AppArmor check matching no profile (unconfined) failed with
the `unshare` line of cause 1; the old `mount --bind -o ro` (label
`playpen`) with `mount: /etc/subuid: filesystem was mounted, but any
subsequent operation failed: Operation not permitted.`; no tool copies
(label `playpen`) with the `newuidmap` line of cause 3. Serial logs
`5e9e2892…` (26.10), `935a4c61…` (26.04 HWE).

## 7. The AppArmor profile no longer passes `userns` to the command (bn-23ep)

Review bn-1gw (F1) found that the profile Playpen shipped,
`profile playpen /usr/local/bin/playpen flags=(unconfined) { userns, }`,
kept its label on every program Playpen started, so under the default
profile the command could create a user namespace with every capability
on a host that restricts them. On 2026-12-02 two new guests, the 26.10
image (Linux 7.3.0-11-generic, AppArmor 6.0.0~alpha1-0ubuntu4) and the
26.04 image on the HWE kernel (7.3.0-10-generic, AppArmor
5.0.2-0ubuntu1~26.04.1), ran `guest/apparmor-root.sh` with the bundle of
`8e91483` (SHA-256 `064d0166…aea104`). `uidmap`, `nftables` and `passt`
came from the local mirror of section 6. Both had
`kernel.apparmor_restrict_unprivileged_userns = 1`, no network device, and
a dummy interface `pp0` (192.0.2.10/24, default route via 192.0.2.1) for
pasta to copy. QEMU, KVM, 12 CPUs, 24 GiB. The script loaded each profile
in turn and ran `guest/apparmor-user.sh` as `tester` under its user
manager. Both guests gave the same results:

| Step | `1-before-bn-23ep` (the old profile, the planted negative) | `2-bundle` (the bundle's `apparmor/playpen`) |
|---|---|---|
| loaded | `playpen (unconfined)` | `playpen (enforce)`, `playpen//command (enforce)` |
| `unshare -Ur grep CapEff /proc/self/status`, outside Playpen | exit 1: `write failed /proc/self/uid_map: Operation not permitted` | the same |
| `run --no-network -- unshare -Ur grep CapEff /proc/self/status` | exit 0: `CapEff: 000001ffffffffff` | exit 1: `unshare: unshare failed: Permission denied` |
| the same with `--profile native` | exit 1: `Operation not permitted` (the filter) | the same |
| `run --no-network -- cat /proc/self/attr/current`, and through `sh -c` | `playpen (unconfined)` | `playpen//&playpen//command (enforce)` |
| `run --no-network -- /usr/bin/id`, with `--profile native`, and both with `--allow 192.0.2.1:80/tcp` (pasta) | exit 0, all four | exit 0, all four |
| `ps -eo label` during a run with pasta | pasta `pasta (enforce)`, the command `playpen (unconfined)` | Playpen's processes `playpen (enforce)`, pasta `pasta (enforce)`, the command `playpen//&playpen//command (enforce)` |
| `doctor --mode offline` | exit 0 | exit 0 |

`check-apparmor:NAME` passed on both (serial logs `7c211009…` for 26.10,
`b16c6870…` for 26.04 HWE). Nothing left the guest: the run with pasta
started and the command ran, but no traffic was sent, and egress to a
real destination was not tested.

Profiles that did not work, from earlier boots of the 26.10 guest
(`PROFILES` set to a directory of them):

- `flags=(unconfined)` with `/** pux`: the command was still `playpen
  (unconfined)` and got `CapEff: 000001ffffffffff`; the exec rules of a
  profile in unconfined mode are not used.
- `flags=(default_allow)` with the same rules: loaded as `playpen
  (unconfined)`, with the same result.
- Enforce mode with `all,` (or a list of every rule class) and `/** pux`:
  every command was refused, `info="no new privs"` with
  `target="unconfined"`; the command starts with `no_new_privs`. Those
  boots also showed `Failed name lookup - disconnected IPC path` for a
  `getattr` on the mqueue file system, which `attach_disconnected` removed.
- `/** px -> &playpen//command`, `/** cx -> &command`, or a stack of a
  sibling profile: `nft` and `busctl` were refused with `profile
  transition not found`; without `i` there is no fallback when the program
  has no profile of its own.
- `/usr/bin/pasta{,.avx2}` with `pux`, `px -> pasta`, or under `pix /**
  -> &playpen//command`: pasta died with `SIGSEGV` after `apparmor="DENIED"
  operation="file_mmap" profile="pasta" name="/usr/bin/pasta"`. With `ux`
  it runs and ends up in its own profile through `pasta.avx2`.

With either profile the kernel logged `apparmor="DENIED"
operation="signal" profile="pasta" ... signal=term peer="playpen"`:
pasta's profile does not let Playpen send it SIGTERM. Not new with this
change, and not looked into here.

Later on 2026-12-02 the same two guests ran the stage again with the
static bundle of `19472ae` (SHA-256 `449a54be…fe5066`, `REVISION`
`19472ae`; harness of `8f025a1`), `PRIOR` the static bundle of `561c1aa`
(`44bb5073…c6ddf2`) and `DYNAMIC` the glibc build of `19472ae`. The
images load no `zgrep` or `busybox` profile (both installed), and load
`podman`, `buildah`, `crun`, `flatpak`, `rpm`, `opam`, `tup` and
`stress-ng` profiles for programs not installed, so `apparmor-root.sh`
installs `grep` as `/usr/local/bin/pp-profiled` under a profile of the
same unconfined-mode shape. Both guests gave the same results, and
`check-apparmor:NAME` passed (serial logs `4652a842…` for 26.10,
`1b477837…` for 26.04 HWE):

| Step | `0-old-profile` (old profile, new binary) | `1-before-bn-23ep` (old profile and binary) | `1b-prior` (`561c1aa`) | `1c-pix` (new, `pix` planted) | `2-bundle` |
|---|---|---|---|---|---|
| `unshare -Ur` in the command | refused to run: `cannot stack the AppArmor profile playpen//command on the command: No such file or directory` | exit 0, `CapEff: 000001ffffffffff` | exit 1, `Permission denied` | exit 1 | exit 1, `Permission denied` |
| `pp-profiled` run by X, default and native | refused to run | exit 0, `pp-profiled (unconfined)` | exit 1: `info="no new privs"` on `/usr/local/bin/pp-profiled` | exit 0, `playpen//&playpen//command` | exit 0, `playpen//&playpen//command` |
| `pp-profiled` from the command's `sh -c` | refused to run | exit 0 | exit 126, `Operation not permitted` | exit 126 | exit 0, `playpen//&playpen//command` |
| `grep` (no profile), default and native | refused to run | exit 0 | exit 0 | exit 0 | exit 0 |
| `--fixture` helper's label, read by the command, default and native | refused to run | `playpen (unconfined)` | `playpen (enforce)` | `playpen//&playpen//command` | `playpen//&playpen//command` |
| `run -- /usr/local/bin/playpen probe syscalls`, `unshare_user` | refused to run | `errno: null` | `errno: null` (succeeded) | `errno: EACCES` | `errno: EACCES` |
| `/usr/bin/id` offline and with pasta, default and native; `doctor` | all refused | exit 0 | exit 0 | exit 0 | exit 0 |
| `LD_PRELOAD`, `LD_AUDIT` on `playpen version` (under `2-bundle`) | | | | | static: exit 0, the library did not run; dynamic plant: it ran as `playpen (enforce)`, `unshare=0`, `uid_map` written |

The first try of `19472ae`'s parent (`5f7ffd2`) failed in the 26.10
guest: AppArmor refused X's request (`operation="stack_onexec"`)
because `all,` does not cover it. Of `change_profile -> playpen//command,`,
`change_profile -> &playpen//command,` and `change_profile,`, the first
was still refused and the other two worked; the profile has the second.

A second re-review followed, and the stage ran again on both guests with
the bundle of `0832295` (SHA-256 `bf548c22…40c27c`). The profile's rule
is now `change_profile unsafe /** -> &playpen//command,`. A new plant,
`1d-safe`, is that profile with the rule before (no `unsafe`). Both
parsers loaded every profile, and `check-apparmor:NAME` passed on both
(serial logs `4c0ea98d…` for 26.10, `1325a874…` for 26.04 HWE). The
earlier rows held. New rows, the same in both guests:

| Step | `1d-safe` (plant) | `2-bundle` |
|---|---|---|
| `run --env TMPDIR=/tmp/pp-x -- sh -c` printing `$TMPDIR` and the shell's `AT_SECURE` (`/proc/$$/auxv`, type 23) | `TMPDIR=unset`, `AT_SECURE=1` (native: `AT_SECURE=1`) | `TMPDIR=/tmp/pp-x`, `AT_SECURE=0` (native: `AT_SECURE=0`) |
| `run -- /usr/bin/pasta --version` | | exit 0, `Can't run AVX2 build, using non-AVX2 version: Operation not permitted` |
| `run -- sh -c '/usr/bin/pasta --version'` | | exit 126, `Operation not permitted` |
| the user's own shell joins the user namespace of a run's command (`guest/borrow.c`: `setns` on `/proc/PID/ns/user`) | | `CapEff: 000001ffffffffff`, a mount namespace made: the profile does not stop this |

With the binary made `root:pp-users` mode 0750, the test user (not in
the group) got `runuser: failed to execute /usr/local/bin/playpen:
Permission denied`.

## 8. `qualify` on Ubuntu with the test-only AppArmor profile (bn-3r94)

Under the profile of section 7, `qualify` (Playpen itself, label
`playpen`) starts `cargo test` with `playpen//command` stacked on it. So
does every test binary, and so does the playpen the tests run, and none
of them may create a user namespace. `packaging/apparmor/playpen-qualify`
is a second profile for `qualify` alone (DESIGN.md, "AppArmor"; README
"Qualify on Ubuntu"). On 2026-12-02 the `ubuntu2610-workload` and
`ubuntu2604hwe-workload` stages ran with the bundle of `97ab568` (SHA-256
`b7951f01…24e590`) and `PLANT`, a static build of `f30470c` with
`qualify`'s request for the test profile removed (binary
`6fad8b67…24e5624`). Guests: 26.10 (7.3.0-11-generic) and 26.04.1 LTS on
the HWE kernel (7.3.0-10-generic), 12 CPUs, 16 GiB, no network device.
`workload-root.sh` loaded the release profile, then the test profile for
the qualify phase (`apparmor_parser -r`, exit 0; the kernel's list showed
`playpen-qualify (enforce)`). It unloaded it after (`-R`, exit 0; `not
loaded`) and ran the negative phase. Then it loaded it again for the
plant, put the bundle's binary back (`cmp` equal) and unloaded it. Both
guests gave the same results, and `check:NAME` passed on both:

| Step | Result |
|---|---|
| `qualify` with the test profile loaded | exit 0 (250 s on 26.10, 215 s on 26.04 HWE), `ok: true`, every row `passed`, OBJ-02 and `WORKLOAD-bones-offline` included; `driver.apparmor`: label `playpen`, restriction on, `loaded: the request for it was granted (the list of loaded profiles is unreadable: Permission denied (os error 13))` |
| the same without the ONNX Runtime cache | the workload row `unsupported`, naming the cache, as in section 6 |
| `run --no-network -- unshare -Ur grep CapEff /proc/self/status`, test profile loaded | exit 1, `unshare: unshare failed: Permission denied`; the command's label `playpen//&playpen//command (enforce)` |
| the test user's own `unshare -Ur grep CapEff /proc/self/status`, loaded | exit 1, `unshare: write failed /proc/self/uid_map: Operation not permitted`; `unshare --user` gets `unprivileged_userns (enforce)` |
| `qualify` after the test profile was unloaded (the planted missing prerequisite) | exit 1, `ok: false`, every case of every row `unsupported` with `missing prerequisite: the AppArmor test profile playpen-qualify is not loaded (AppArmor answered the request for it with: No such file or directory (os error 2))`, the same advice; `test_profile_state` `not loaded`. The kernel logged `apparmor="DENIED" operation="change_onexec" info="label not found" error=-2 profile="playpen" name="playpen-qualify"` |
| plain `cargo test` of the bind-alias case, unloaded | exit 0, `SKIPPED: AppArmor confines the fake host's user namespace (profile unprivileged_userns (enforce)): it needs one with capabilities, which the test profile playpen-qualify gives; …` |
| `PLANT` (no request) with the test profile loaded | exit 1, every row `failed`, for example ADM-02 with `playpen: cannot create a user and network namespace (EACCES: Permission denied)`: what `qualify` gives under the stack without this change |

The playpen that the tests started ran as `playpen//&playpen-qualify`.
The kernel names that label as the peer of pasta's refused `SIGTERM`, the
denial that section 7 records. Serial logs `db30cb94…` (26.10),
`344abab4…` (26.04 HWE).

A first 26.10 guest, with the bundle of `f30470c` (`75c47178…`), found
two defects, fixed in `66c664a`. Pasta was covered only by the test
profile's `all,`, and `native_sees_only_the_root_playpen_built` failed
with `pasta did not come up (signal: 11 (SIGSEGV))` and `apparmor="DENIED"
operation="file_mmap" profile="pasta" name="/usr/bin/pasta.avx2"`. The
profile now starts pasta unconfined (`ux`), as `playpen` does. Also,
`native_runs_the_command_under_the_system_call_filter` expected the
default profile's command to create a user namespace (`unshare_user:
ok`), which the profile of section 7 refuses (`EACCES`). The test now
expects `EACCES` where the command's label holds `playpen//command`. That
guest's other results (negative, plant, the release claim) matched those
above. Serial log `7dd10e0d…`.

### Failing closed: `qualify-with-test-profile.sh` (review th-2xmfoo)

The test profile is no longer installed in `/etc/apparmor.d`. The
bundle's `apparmor/qualify-with-test-profile.sh` loads it from the bundle
directory and unloads it on every exit it can catch (README "Qualify on
Ubuntu"). On 2026-12-03 the `ubuntu2610-workload` stage ran with the
bundle of `640d89e` (SHA-256 `7c3bbb95…dd27ef`, binary `dbc48c04…96f579`)
and the same `PLANT`. Guest: 26.10 (7.3.0-11-generic), 12 CPUs, 16 GiB,
no network device. `check:ubuntu2610-workload` passed. All the rows of
the table above came out as before (qualify exit 0 in 179 s, every row
passed; the plant's qualify had every row failed). Each phase that needs
the test profile now runs under the script, as root runs it:

| Step | Result |
|---|---|
| the qualify phase under the script | the kernel listed `playpen-qualify (enforce)` inside; script exit 0; `not loaded` after |
| `sh -c '…; exit 7'` under the script | listed inside; script exit 7; `not loaded` after |
| `playpen qualify` under the script, `TERM` to the script once 16 processes ran as `playpen-qualify` (cargo, the test binaries, the playpen they ran) | the script printed `got SIGTERM`, `stopping the command (process group …)`, `playpen-qualify is not loaded`; exit 143, 2 s after the `TERM`; `not loaded` after; no process of the test user left but its user manager and session bus; `playpen doctor` then warned of nothing |
| planted negative: the script with its `trap` lines deleted, killed the same way | exit 143 at once; `playpen-qualify (enforce)` still listed; `playpen doctor` (as the test user, who cannot read the list: by the request) warned `the test-only AppArmor profile playpen-qualify is loaded … unload it: echo -n playpen-qualify \| sudo tee /sys/kernel/security/apparmor/.remove`; after the leftover qualify's process group was stopped, that command exited 0, the kernel no longer listed it, and doctor warned of nothing |

Serial log `8ec60a4a…`. Two earlier runs of this stage found two defects.
In the first (bundle of `0029d99`), the guest counted the test user's
`dbus-broker-launch` and `dbus-broker` (its session bus on 26.10) as
processes left by the killed qualify; the count now leaves them out
(`5762d06`). The second showed that the script never stopped the
command's process group under dash, Ubuntu's `/bin/sh`: `kill -TERM --
-PGID` printed `kill: Illegal number: -`, and the script waited for the
qualify to end before it unloaded the profile. It now runs `kill -TERM
-PGID` (`640d89e`). The check now requires the script's `stopping the
command` line, no `kill:` error, and an exit within 60 s of the `TERM`;
it fails on that run's results. Serial logs `3082767f…`, `d88c2240…`.

After reviews th-3fgwwg and th-dudu6m the script unloads and checks
before it waits for the command, and waits only 10 s before `KILL`. On
2026-12-03 the stage ran again with the bundle of `596ceec` (SHA-256
`b50b1739…61c8c5`, binary `b2ac9add…6d311b`), without `PLANT`, on the
same 26.10 guest shape, and `check:ubuntu2610-workload` passed. The
qualify rows and the checks above came out as before; the TERM
mid-qualify ended the script 1 s after the signal. Two new rows:

| Step | Result |
|---|---|
| `TERM` to the script while its command ignores `TERM` | listed before; not listed within 1 s of the `TERM`; the script sent `KILL` after 10 s and exited 143 after 11 s; nothing of the command left |
| the same while its command has stopped itself (`SIGSTOP`) and ignores `TERM` | not listed within 1 s; exit 143 after 10 s; nothing left |

Serial log `57203d29…`. The check fails, each with its own reason, when
one of these is appended to a copy of those results: the profile still
listed 11 s or 30 s after the `TERM`, the command left, exit 0, 600 s
to exit, the profile listed after the script. On the host, the script
of the previous round with the TERM-ignoring command and a fake `sudo`
kept the profile loaded and was still waiting 20 s after the `TERM`.

After reviews th-3ep0dg and th-34arg4 a root keeper, started by the
script's only `sudo`, unloads the profile when the script's FIFO write
end closes. On 2026-12-03 the stage ran with the bundle of `ce0ee36`
(SHA-256 `c6a61b40…b69ca9`), without `PLANT`, on the same 26.10 guest
shape, and `check:ubuntu2610-workload` passed. A shim in front of
`sudo` logged every call. Every run of the script, the qualify phase
included, made exactly one, `sh qualify-with-test-profile.sh --keeper
playpen-qualify`; none came at teardown. The rows above came out as
before (exit 7, `TERM` mid-qualify in 3 s, the stubborn and stopped
commands unloaded within 1 s). New rows:

| Step | Result |
|---|---|
| `SIGKILL` of the script once cargo ran under the profile | the keeper unloaded it within 1 s; the qualify ran on until the guest stopped its group; doctor then warned of nothing |
| planted negative: a copy that leaks the write end to the command (`9>&-` deleted) | the command held the FIFO (`/proc/PID/fd`); 15 s after `SIGKILL` of the script the profile was still listed and doctor warned with the unload command; once the command was stopped the keeper unloaded it at once |
| planted negative: the keeper killed with `SIGKILL`, then `TERM` to the script | the script said the keeper did not answer and exited 3; the profile stayed listed; doctor warned with the unload command; that command (as root) unloaded it; doctor then warned of nothing |

Serial log `e2163410…`. The check fails, each with its own reason, when
one of these is appended to a copy of those results: a second `sudo`
call, or one at teardown; the keeper not unloading after `SIGKILL`, or
doctor warning after it; the command not holding the FIFO in the leak
plant, the profile not staying loaded there, or not unloaded when the
command ends; the keeper plant's script exiting 0, the profile not
staying loaded, doctor silent. On the host, with a fake `sudo` and
`apparmor_parser`, under bash and `bash --posix`: one `sudo` call per
run; the keeper unloaded 0.01 s after `TERM` and 0.1 s after `SIGKILL`
of the script; the command's `/proc/PID/fd` named no FIFO; with the
write end leaked to the command the profile stayed loaded for 40 s after
`SIGKILL` and the `TERM` case exited 3 after 30 s without an answer.

Review th-1052hn showed that the leak above needs no plant: any process
of the caller's UID can open the FIFO by path and hold a write end, so
end of file was not proof that the script had ended. The keeper now
also watches the script's PID, accepted only when it is an ancestor of
the keeper, and its start time, checks every second, and unloads at a
ceiling (`--max-hours`, 6 h by default). The leak plant became the
reopen rows below. On 2026-12-03 the stage ran with the bundle of
`4bd7421` (SHA-256 `6a55ff98…a4cdb2`), without `PLANT`, on the same 26.10
guest shape, and `check:ubuntu2610-workload` passed. Every run of the
script made one `sudo` call, now `sh qualify-with-test-profile.sh
--keeper playpen-qualify PID 21600`. The rows above came out as before
(the killed-keeper plant now kills the keeper's whole session: its FIFO
reader is a second process). New rows, with a process that the command
detaches (`setsid`), which opens the FIFO by path for writing and holds
it:

| Step | Result |
|---|---|
| the command exits 0 | the holder held the FIFO; the script exited 0 after 4 s; the profile was not loaded after it |
| `SIGKILL` of the script | the keeper unloaded within 1 s; doctor then warned of nothing |
| planted negative: a copy whose keeper has no PID check, then `SIGKILL` of the script | 15 s later the profile was still listed and doctor warned with the unload command; once the holder was stopped the keeper unloaded it within 1 s; doctor then warned of nothing |

Serial log `7c6676fd…`. The check fails, each with its own reason, when
one of these is appended to a copy of those results: the reopen
script's exit not 0, 35 s to exit, the profile listed after it, the
holder not holding the FIFO; no unload after `SIGKILL`, or doctor
warning after it; the plant still checking the PID, the profile not
staying loaded there, doctor silent, no unload after the holder ended;
the old `sudo` arguments; the keeper not killed in the keeper plant. On
the host, with a fake `sudo` and `apparmor_parser`, under bash and
`bash --posix`: with a holder, the command exiting 0 gave exit 0 after
2.1 s and the profile not loaded; `SIGKILL` of the script unloaded in
1.0 s; `--max-hours 0.001` unloaded after 3 s, the script got `TERM`
and exited 3, saying the result does not count; `0`, `25`, `abc` and
`-1` were refused (exit 2); the keeper refused PID 1, an unrelated live
process and a missing PID; `--keeper-run` with a wrong start time
unloaded at once (`gone`), with the right one it kept the profile
loaded; an early `done` written by the command gave exit 3 ("unloaded
before the command ended"). Plants: without the PID check the profile
stayed loaded 15 s after `SIGKILL` with a holder, and was unloaded 2 s
after the holder ended; without the ancestor check the keeper accepted
PID 1 and kept the profile loaded.

Review th-1haite: the keeper unloaded with `apparmor_parser -R` and the
bundle's file, which is the caller's and which the command's untrusted
tests may replace or delete. Now `--keeper` copies the profile and the
script into its root-owned directory before the command runs, refuses a
file for which `apparmor_parser -N` lists anything but
`playpen-qualify`, runs the keeper from its copy under `env -i`, and the
keeper unloads by name through `.remove`; as root the keeper modes fix
`PATH` and `TMPDIR`, unset imported functions and ignore
`PLAYPEN_QUALIFY_APPARMOR`. On 2026-12-03 the stage ran with the bundle
of `3158ddf` (SHA-256 `90f56c7d…162841c5`), without `PLANT`, on the same
26.10 guest shape, and `check:ubuntu2610-workload` passed, the rows
above included (one `sudo` call per run). New rows, with a second
profile `pp-other` loaded first:

| Step | Result |
|---|---|
| the command replaces the bundle's `playpen-qualify` with a file declaring `pp-other`, exits 0 | exit 0; `playpen-qualify` not loaded after; `pp-other` still loaded |
| the command deletes the bundle's `playpen-qualify`, exits 0 | exit 0; not loaded after; `pp-other` still loaded |
| the bundle's file declares `playpen-qualify` and `pp-other` | refused before the load ("must declare the one profile playpen-qualify"), exit 1, nothing loaded |
| the keeper started as root with `PLAYPEN_QUALIFY_APPARMOR` pointing at a fake, empty list and `.remove` | it read the real list (`loaded`), unloaded through the real `.remove` once its caller ended; the fake `.remove` was never written |
| planted negative: a copy without both gates (the fixed path, `env -i`) | the keeper took the fake list (`load-failed`) while the kernel listed the profile, wrote the name to the fake `.remove`, said `unloaded`, and the profile stayed loaded |

Serial log `f3cd5c8a…`. The check fails, each with its own reason, when
one of these is appended to a copy of those results: the profile left
loaded or `pp-other` gone after the replace, the profile left loaded or
exit 3 after the delete, the two-profile file not refused or loaded,
the gate's keeper reading the fake list or not unloading, the plant not
showing or still fixing the path, a second `sudo` call. On the host,
with a fake `sudo`, `apparmor_parser` (which loads the `profile NAME`
lines of a file) and `.remove` (a FIFO), under bash and `bash --posix`:
with a pre-loaded `other`, the file replaced by one declaring `other`
or deleted after the load gave exit 0, `playpen-qualify` unloaded and
`other` untouched; the round-6 keeper (`-R` with the file) left
`playpen-qualify` loaded both times and, after the replace, removed
`other`. A file declaring `other`, or `playpen-qualify` and `other`, was
refused (exit 1); without the `-N` check the second loaded and replaced
the pre-loaded `other`, which the keeper then left in place. The real
`apparmor_parser -N` on this host lists `other playpen-qualify` for that
file and `playpen-qualify` for the bundle's. With an exported function
`id` that says 0, a copy without the `unset -f` line took the root
branch as the user (tried before the root branch was limited to the
keeper modes).

## 9. Install, upgrade, crash recovery and removal (bn-7t0)

On 2026-12-03 the `arch-lifecycle`, `ubuntu2610-lifecycle` and
`ubuntu2604hwe-lifecycle` stages installed build A, then upgraded to
build B, as README "Install" and "Upgrade" say, and ran each build's
qualify. They ran in three rounds:
- The first round had an earlier build B ("Found on the way").
- The second round removed Playpen with the README "Uninstall" commands
  of that day, which removed the ID locks and had no check for live
  runs.
- The third round ran after review th-36gktl, with the same inputs, the
  same A and B and the same guest images. It removed Playpen with README
  "Uninstall" as it now reads: its three stages, taken from README.md
  (step 6). Then it stopped the user's manager (step 7).

What follows is the third round, unless it says otherwise. On Ubuntu
only the group `playpen-users` may run playpen, throughout. Each guest:
QEMU, KVM, 12 CPUs, 16 GiB, no network device, no host share, one guest
at a time, with at least 40 GiB available on the host before each.

What qualified:
- B qualified on all three hosts.
- A qualified on Arch only. On both Ubuntu hosts A's qualify was
  attempted and stopped after 30 min. That is the known hang of A's own
  tests (the OBJ-02 fake host's `unshare`, below), which B's tests do
  not have.

`check-lifecycle:NAME` passed on all three. For A it requires a report
of the installed A with A's source, or a stopped qualify with its dump;
it does not require A to pass. The first round did not pass on Ubuntu
("Found on the way"); the second and third passed on all three.

| Build | What | Tarball SHA-256 | `playpen` | `apparmor/playpen` |
|---|---|---|---|---|
| A | trial baseline, not a release: `packaging/build-release.sh` in a clean clone at `678b527378c21883bc899552441cf5d9c21f96f9` | `e1cfc72dda1b28b6a646ae03493a1b62b6079d2e7c57a7d87dd5095b10dac509` | `518282282860816daa676059ffce6201e34a1c8e13ffa1f3024deb14cee48e79` | `981fbb952b47bab01a2c94831736f71d11bad008e2d94dc2acd5d2b50250707c` |
| B | the prospective release: the same at `326739839efdea252ee609ac90eb47beec3bf59e` (main with bn-2y72) | `4240858858cc91d600090e05bf140213134ea375940e683a24278eef4d535b0e` | `064eb7994c85a2db3e9ebbc1661c305a5f19b659a69cdcca97070493b9c6070e` | `c7ea1a2dd5b88c27e909b3aea2669fcab5021fe5118162625dfd21fd7c9cac1a` |

B's `apparmor/playpen-qualify` is `bb59d599125c15186e44f201e440f478fc7bf4134b7651274ffb515c32b859d4`,
its `apparmor/qualify-with-test-profile.sh`
`f45e80b0c1d2d725bf2a0e1d5e668fee984a569fc0440a2c9c79a3748c28b324`. Both
builds are static musl (rustc 1.100.0). `verify-release.sh` passed for
each on the host and, from root's own clone of each revision, in every
guest. On every host the installed binaries had exactly the `playpen`
digests above. On Ubuntu `/etc/apparmor.d/playpen` had the profile
digests above.

Inputs, fetched and checked again with `run.sh fetch verify
workload-fetch`:
- the Arch install medium `01bcdcf0…` and its signature;
- 148 Arch package signatures;
- both Ubuntu keys from two sources;
- the signed `SHA256SUMS` of both cloud images, and the images'
  manifests against them;
- every signed `InRelease` of the local mirrors, each `Packages.xz`
  against it, and each mirrored package against its index (26.04 43,
  26.10 40);
- the HWE kernel packages.

The 26.10 image had changed since the first round: `6a412b88…`, was
`3b7000fa…`. Eight package versions differ in its manifest, and its
`install` is still rust-coreutils 0.12.0. 26.04 is `7b90593f…`, as
before. `arch-install` made a new Arch disk, `cbe856c5…`, from the
install medium and 142 signed packages. The inputs disk
(`lifecycle-inputs.img`, `5a5083be…`) held:
- both tarballs;
- one git bundle with both revisions (`6166b180…`);
- the Bones bundle of `86de2f86` (`f712859a…`);
- the toolchain, the 483 crates of the three `Cargo.lock` files and the
  ONNX Runtime cache.

What `guest/lifecycle-root.sh` did, as root where the README says `sudo`,
the rest as the test user under its user manager:

1. Made unrelated files (`/usr/local/bin/pp-unrelated-tool`,
   `/etc/pp-unrelated.conf`, a directory under `/usr/local/share`, and
   the user's `~/.cache/pp-unrelated`, `~/.cache/playpen-unrelated` and
   `/run/user/UID/pp-unrelated`). Started a root process and a user
   process (`sleep`, under the user manager).
2. Installed A: the tarball's digest, `verify-release.sh`, `tar -x`,
   `sha256sum -c SHA256SUMS`, then the install. On Arch that was
   `install -m 0755` (the binary was `755 root:root` right after). On
   Ubuntu, with the group `playpen-users` made first and the test user in
   it, it was the one command `install -o root -g playpen-users -m 0750`
   (`750 root:playpen-users` right after it), then the profile with
   `apparmor_parser -r`.
3. Refusals: on Ubuntu, before `apt install uidmap nftables passt`, a
   native run of `true` exited 2: `playpen: refused: --profile native
   needs newuidmap (shadow's uidmap tools), which was not found; …` and
   `nothing was run`. On all three, with the user's lines taken out of
   `/etc/subuid` and `/etc/subgid`, it exited 2: `--profile native needs
   a subordinate range for you (tester, uid …) in /etc/subuid, and there
   is none; an administrator adds one with usermod --add-subuids …`. With
   the README's packages and the ranges back (65536 IDs), it exited 0.
4. Ran A's qualify with A's source (results below: passed on Arch,
   stopped after 30 min on Ubuntu). Then started
   `run --profile native --workspace-copy ~/work-tree --no-network -- sh
   -c '…; exec sleep 600'`, waited until `sleep` ran as the subordinate
   ID, and sent the launcher `SIGKILL` (exit 137). Ten seconds later no
   process of the run was left. Its directory under
   `~/.cache/playpen/runs` was, with 4 entries owned by the subordinate
   ID (`tree`, its files), and so was its ID lock in
   `/run/user/UID/playpen/slots`.
5. Upgraded to B as README "Upgrade" says: the tarball checks and the
   same install command again. On Ubuntu the binary was `750
   root:playpen-users` right after it, and the new profile was loaded
   with `apparmor_parser -r`.
   - B's first command after `playpen version` was `playpen cleanup
     --format json`. It exited 0. `removed` held exactly the killed run's
     directory (`run-43333-1796354352122613360` on Arch,
     `run-7979-1796356607879498085` on 26.10,
     `run-7832-1796359015560974773` on 26.04 HWE), `freed` its ID, and
     `complete` was true. No run directory and no process of a
     subordinate ID was left.
   - Then B qualified with B's source. On Ubuntu it ran under B's
     `apparmor/qualify-with-test-profile.sh` (exit 0; the kernel listed
     `playpen-qualify (enforce)` inside it and not after). The binary
     was `750 root:playpen-users` before it, in each of the 84 (26.10)
     and 111 (26.04 HWE) samples taken every 2 s during it, and after it
     (84 and 91 in the second round).
   - On Ubuntu, after it: `run --no-network -- unshare -Ur …` exited 1
     with `unshare: unshare failed: Permission denied`, and the command's
     label was `playpen//&playpen//command (enforce)`. `playpen doctor
     --mode offline --format json` warned of nothing and reported `ok:
     true`, every check and probe ok. Its `native system call filter`
     probe, which failed in group-only mode in the first round, said `23
     calls and socket families answered as the filter decides`.
6. Removed Playpen with README "Uninstall" as README.md has it. `run.sh`
   took its blocks with `uninstall-blocks.py` (README.md `39d25ae8…`)
   onto the guest's data disk, unchanged; the guest ran them with `bash`:
   - Stage 1, as the test user: exit 0, `playpen: stage 1 done`;
     `cleanup` said `nothing left by killed runs`. There was no
     `~/.cargo/bin/playpen`, so its `cargo uninstall` line did not run.
   - Stage 2, as root: on Arch README's first root block, on Ubuntu its
     Ubuntu block. Exit 0, with no output. The Arch guest has no `sudo`
     (pacstrap `base`), so there a shim on `PATH` ran each `sudo` line's
     command as root; Ubuntu used its `/usr/bin/sudo`. On Ubuntu
     `getent group playpen-users` then found nothing.
   - Stage 3, as the test user: exit 0, with no output.

   The second round removed Playpen with the commands of that day:
   `playpen cleanup`, `rm -r ~/.cache/playpen "/run/user/$(id -u)/playpen"`
   (the ID locks too), `rm /usr/local/bin/playpen`, and on Ubuntu the
   test profile check, `apparmor_parser -R`, `rm` of the profile and
   `groupdel`. All exited 0.
7. Stopped the user's manager: `loginctl terminate-user tester`, with
   lingering on (`Linger=yes`), exit 0. On every host `/run/user/UID` was
   gone 2 s later, with the ID locks in it, and `user@UID.service` was
   `inactive`. So systemd removed the directory that Uninstall leaves, as
   README says. Lingering was not turned off, and no reboot was tried.

Before the removal the user's cache held `playpen/qualify` (the build;
on Ubuntu also the `git-…` directory of A's stopped qualify) and
`playpen/runs`, and the runtime directory held `playpen/slots`, all owned
by the user. After stage 3, on every host:
- no `/usr/local/bin/playpen` and no `playpen` on the user's `PATH`;
- no `/etc/apparmor.d/playpen`, and no profile whose name starts with
  `playpen` in the kernel's list;
- the other profiles the same, by name, as once the README's packages
  were in (Arch 0, 26.10 182, 26.04 HWE 181);
- no file under `/home`, `/run/user`, `/tmp` or `/var/tmp` and no process
  owned by a subordinate ID, and no `playpen` process;
- no `~/.cache/playpen`;
- in `/run/user/UID/playpen` only the user's `slots` directory and its
  four lock files (`slots/165532` to `slots/165535` on Arch,
  `slots/231068` to `slots/231071` on Ubuntu), each owned by the user;
- the unrelated files with the same SHA-256, and the unrelated root and
  user processes alive with the same PID and start time;
- `uidmap`, `nftables`, `passt` (Ubuntu) and `shadow`, `nftables`,
  `passt` (Arch) installed, and `newuidmap`, `newgidmap`, `nft` and
  `pasta` on `PATH`.

`check-lifecycle` requires each stage to exit 0 (stage 1 to say `stage
1 done`), README's Ubuntu block on Ubuntu, each item above, and
`/run/user/UID` gone after step 7. It requires `/run/user/UID/playpen`
to be recorded present, and its listing to hold the line `UID d slots`
and at least one `UID f slots/NUMBER`, since the trial's runs took IDs.
It allows no other line (review cr-3olfri th-3oqvij: an absent or empty
directory passed before).

| Host | Kernel | Qualify A (baseline, A's source) | Qualify B (B's source) |
|---|---|---|---|
| Arch Linux | 7.3.6-arch1-2 | exit 0, every row passed (223 s; 234 s in the second round) | exit 0, `ok: true`, selection check passed, every row passed (158 s; 215 s) |
| Ubuntu 26.10 | 7.3.0-11-generic | hung; stopped by the guest after 30 min (below), both rounds | exit 0, the same, group-only throughout (164 s; 163 s) |
| Ubuntu 26.04.1 LTS, HWE | 7.3.0-10-generic | hung; stopped after 30 min, both rounds | exit 0, the same, group-only throughout (217 s; 179 s) |

Every case of B's qualify passed on each host: ADM-01 (5 cases), ADM-02
(1), OBJ-01 (5), OBJ-02 (4), OBJ-03-inherited-descriptors (3),
NET-03-filter (1), NET-03-host-unix-sockets (1), LIFE-01 (3),
LIFE-02-memory-tasks (3) and WORKLOAD-bones-offline (3). On Ubuntu the
report's `driver.apparmor.test_profile_state` was `loaded: the request
for it was granted …`. NET-03 runs `/usr/local/bin/playpen` inside a
native run, as a subordinate ID outside the group. It passed in
group-only mode, through the run's own copy of the binary (bn-2y72).

**Ubuntu's `install` under `strace`.** On Ubuntu, `install` is uutils
(`/usr/lib/cargo/bin/coreutils/install`): `install (uutils coreutils)
0.12.0` on 26.10 and `0.10.0` on 26.04 HWE, with umask 0022. At each
install the guest ran the same command, `install -o root -g
playpen-users -m 0750 playpen DEST`, on a scratch copy under `strace -f
-y`: for A to a new file, for B over a `755 root:root` file.
`install-strace-check.py` lists the successful calls on the file. They
were the same on both hosts:
- A: `openat(AT_FDCWD, DEST, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0600)`,
  `lchown(DEST, 0, GID)`, `chmod(DEST, 0750)`.
- B: `unlink(DEST)`, then the same three.

Each made `750 root:playpen-users`. So the file is created owner-only,
and its group is set before its mode; no call gives others execute.

What `install-strace-check.py` requires (security review cr-3olfri,
th-3j4tqa):
- Every open of the file for writing is `O_CREAT|O_EXCL` with no group
  or other bits, so it makes a new inode.
- Over an existing file, a successful `unlink` or `unlinkat` comes first.
  Or, if the old inode is written in place, a chmod has already taken
  execute from others: a file written in place keeps its old mode, here
  0755, while it is written.
- At least one chown and one chmod, the first chown before the chmod
  that follows the write, and no chmod with execute for others.

Both Ubuntu traces and the GNU traces pass. These planted traces fail:
- the reviewer's: no `unlink`, then `openat(O_CREAT|O_TRUNC, 0600)` over
  the 0755 file, then `lchown` and `chmod 0750`;
- the same opened `O_WRONLY|O_TRUNC`;
- a new path created `O_CREAT` without `O_EXCL`, and the same after the
  `unlink`;
- a creation mode 0640;
- a narrowing chmod to 0751 before an in-place write.

A narrowing chmod to 0700 before an in-place write passes.

### Uninstall with a live run (host check, not in the guests)

Security review cr-3olfri (th-28z0x0) found that README "Uninstall" ran
the removal straight after `playpen cleanup`. `cleanup` leaves a run
that is still alive alone and exits 0. So the commands could remove a
live run's directory and ID lock and unload the profile that confines
it. README now stops the runs first and checks that none is left; the
steps are chained, so a failed check stops the rest. The guests did not
exercise uninstall with a live run: no run was alive at their removal.

Review th-1tvu3p then found two gaps in that check. `! pgrep ... &&`
went on when `pgrep` itself failed (exit 2 or 3), as if no run were
alive. And nothing kept a new run from starting between the check and
the removal. README's blocks now go on only when `pgrep` exits exactly 1
(no match); exit 0 lists the runs and stops, any other exit says the
scan failed and stops. The binary's block (and the Ubuntu block) first
makes the binary `chmod 0700` (root only), then checks, then removes.
README says to run the users' blocks first, because they use the binary
for `playpen cleanup`.

A later round of th-1tvu3p found that the user's block still removed
`/run/user/UID/playpen` while launches were possible: a run that started
between that block's `pgrep` and its `rm` would hold its slot lock on a
file whose path `rm` had removed, so a later run could take the same
slot. README "Uninstall" was put in three stages, with that `rm` last,
after root had removed the binary. Review th-36gktl then found that a
source install (`~/.cargo/bin/playpen`), which README supports, could
still launch between stages 2 and 3.

So Uninstall no longer removes `/run/user/UID/playpen` at all. It holds
only the ID locks: on this host 64 files of 5 bytes (`free`), 256 KiB
on the tmpfs. systemd removes the runtime directory itself.
- pam_systemd(8), systemd 262 here: `$XDG_RUNTIME_DIR` "is
  automatically created the first time a user logs in and removed on the
  user's final logout".
- user@.service(5): user-runtime-dir@UID.service "creates the user's
  runtime directory /run/user/UID when started, and removes it when it
  is stopped".
- On this host `loginctl show-user 1000 -p RuntimePath -p Linger` gave
  `RuntimePath=/run/user/1000` and `Linger=yes`, and `findmnt` showed it
  as a tmpfs. With lingering the user manager stays after logout, so the
  directory stays until it stops, at the latest at reboot. Neither
  removal was tried on this host. In the third round's guests,
  `loginctl terminate-user` with lingering on removed it within 2 s
  (step 7).

README "Uninstall" now reads:
1. Each user: the `pgrep` check (go on only on exit 1), `playpen cleanup`
   (exit 0, `live` 0), the removal of a source install (`cargo uninstall
   playpen` if `~/.cargo/bin/playpen` is there; after `cleanup`, which
   needs a binary), then the `pgrep` check again. Nothing a run uses is
   removed.
2. Root: `chmod 0700` of the binary, the `pgrep` check of all users, then
   the removal of the binary (on Ubuntu also the test profile, the
   profile and the group).
3. Each user, after stage 2: a check that `/usr/local/bin/playpen` is
   gone, the `pgrep` check, then `rm -r ~/.cache/playpen` only. If a run
   was killed between stages 1 and 2, its subordinate-owned copy makes
   `rm` fail; README says to install again and run `playpen cleanup`, or
   remove it as root.

The `pgrep` checks use `-x playpen`, so they match a process named
`playpen` from any path: the installed binary, a source install or a
copy. A run from a copy renamed to something else is not matched. If one
is alive at stage 3, removing `~/.cache/playpen` can harm only that
user's own run, its directory under `~/.cache/playpen/runs`. It cannot
let two runs share an ID, because no stage removes the ID locks.

The check ran on the Arch development host (7.3.6-arch1-2, no root),
with B's binary (`064eb799…`) first on `PATH`:
`docs/host-trials/uninstall-live-check.sh WORKDIR PLAYPEN`. It runs the
README's stage 1, stage 2 (not the Ubuntu one) and stage 3 blocks as
written, taken from README.md, with each `rm`, `sudo` and `cargo` turned
into `echo WOULD-RUN:`, so nothing was removed. Stage 3's
`/usr/local/bin/playpen` was turned into a path that does not exist (as
after stage 2), except in the last case. The results below are from the
rerun after th-36gktl, with the same binary. The Ubuntu block was not
run (no AppArmor here). It starts with the same `chmod 0700` and `pgrep`
check as the other stage 2 block.
- **No block removes the ID locks:** the script fails if a line with
  `rm` in a README "Uninstall" block names `/run/user` or
  `XDG_RUNTIME_DIR`. README passed (0 such lines). Planted: README with
  stage 3's earlier line (`rm -r ~/.cache/playpen
  "/run/user/$(id -u)/playpen"`) failed, exit 1.
- **A run without a workspace copy alive:** `playpen run --profile native
  --no-network -- sleep 300`, its `sleep` running as subordinate ID
  165535.
  - `cleanup --format json` gave `"live":0`. Its `live` counts only runs
    with a run directory, that is, with a workspace copy.
  - The `pgrep` check of each stage listed the run's five `playpen`
    processes and printed `playpen: the runs above are still alive; stop
    them, then run this again`. Each exited 1; stage 1 before `cleanup`,
    stage 2 after printing only its `WOULD-RUN: sudo chmod 0700
    /usr/local/bin/playpen`, stage 3 before its `rm`.
- **The same run with `--workspace-copy` alive:** `"live":1`, and every
  stage stopped the same way.
- **Planted:** stage 1 without its first `pgrep` check, with a
  workspace-copy run alive. The `live` test stopped it with `playpen: a
  run is still alive; stop it, then run this again`, exit 1.
- **`pgrep` fails:** no run alive, and a planted `pgrep` first on `PATH`
  that prints `planted pgrep: exit 2` and exits 2.
  - Each stage printed `playpen: pgrep failed (exit 2), so runs were not
    checked` and exited 1. The script counts the three messages and
    checks that nothing past the check came out: stage 1 did not reach
    `cleanup`, stage 2 printed only its `chmod 0700` line, and stage 3
    no `rm`.
  - The blocks as README had them before (`! pgrep ... &&`), with the
    same planted `pgrep`, printed their removal lines and exited 0.
- **No run alive** (after `TERM` to the launcher, exit 143, the run's
  command gone):
  - Stage 1 ran `cleanup` (`nothing left by killed runs`), printed
    `playpen: stage 1 done` and exited 0. There is no source install on
    this host, so its `cargo uninstall` line did not run.
  - Stage 2 printed `WOULD-RUN: sudo chmod 0700 /usr/local/bin/playpen`,
    then `WOULD-RUN: sudo rm /usr/local/bin/playpen`, and exited 0.
  - Stage 3 printed `WOULD-RUN: rm -r /home/bob/.cache/playpen` and
    exited 0. No removal line named the runtime directory, and
    `/run/user/1000/playpen/slots` was still there.
- **A launch with the binary not executable.** Root's `chmod 0700`
  cannot be run here. The script models it with the copy of B first on
  `PATH` made 0600: it has no execute bit for this user, as a 0700
  `root:root` file has none for any user but root. Stage 3's
  `/usr/local/bin/playpen` was turned into that path.
  - `playpen run --profile native --no-network -- sleep 300` through
    `PATH` and by path: bash said `Permission denied`, exit 126.
  - `os.execv` of the file: `errno 13 (EACCES)`.
  - No `sleep 300` was running after the launches.
  - Stage 3 with the file still there: `playpen: … is still there; do
    stage 2 first`, exit 1.
  - After the script removed the file (as stage 2 removes the binary):
    `WOULD-RUN: rm -r /home/bob/.cache/playpen`, exit 0.

The script ended with `every block as wanted`. Root's own `chmod 0700`
was not run, and a launch that races it was not tried; the execute
check is the kernel's at `execve`, so a launch after the `chmod` fails
as above.

So `cleanup`'s `live` alone would not have stopped the first case. An
earlier draft of the user's block had only that test, and in a first
try of this check it went on to its removal line with such a run alive.
The block now starts with the `pgrep` line.

The `pgrep` lines stop on any process named `playpen`. In one try, the
no-run case stopped too: another project's tests on the host were
running stub scripts named `playpen` (`/tmp/tp-…/playpen run --pass …`).
The blocks listed them and exited 1. Once those had ended, a rerun of
the whole check passed as above. A stop that may be false is safer than
a removal under a live run, and the listed processes let the user
judge.

Serial logs of the third round: Arch
`4beaf3dc61fef26d0c6b54f7b4169f068f4952cdf910ac82c3ec107080e4738f`,
26.10 `387399217e44d467fef5cfd248e44b82ea1d1065be30f8103002cab619ce76bf`,
26.04 HWE `2b91ca2001c8d742ee220aab65d3f477bd1d4422f4e3a2a67aa6b165721467a9`
(its kernel install boot `047fa87492aa900152a917347ab8b6896c3c83cbee8c806e5c01c812e2f9396e`).
Of the second round: Arch `d6016231c87458cc803d14d8c9cffcc7621bd4f3555246d43d619abb963a64ae`,
26.10 `e5fb5f790ba70b436fc86c7427fa9468043cd3d27e6b2a35cea8b73347605922`,
26.04 HWE `a978b194b680966352c85c57a0bcbca77c74f18193373c1f5a97409084407b9c`
(its kernel install boot `5cde0da48f28d4d35a52d7f8f384ed2a4a618aa279caf504c50fcfeee7437e04`).

### Found on the way

- **The first round did not pass on Ubuntu.** B was then
  `91044e3` (tarball `749b9a48…`, binary `975db504…`). Arch passed
  (serial `d9ac1aed…`). On 26.10 (image `3b7000fa…`, serial `b026d030…`)
  and 26.04 HWE (serial `fd41d285…`) the following went wrong; all of it
  is fixed for this round:
  - **The group-only mode failed `qualify`.** With the binary 0750
    root:playpen-users, B's qualify on 26.10 exited 1. NET-03's cases
    failed with `sh: 1: exec: /usr/local/bin/playpen: Permission denied`
    (exit 126), because they run the installed playpen inside a native
    run as the run's subordinate ID, which is not in the group. Every
    other case of that `cargo test` became `cargo exited 101 after
    reporting ok` (serial `79efd394…`). That was bn-2y72, fixed on main
    in `3267398`, the B of this round.
  - **So the guest widened the binary for the qualify.** To have B
    qualify at all, the guest made the binary 0755 for the qualify and
    0750 after it. README said to do the same. Security review cr-3olfri
    rejected that advice: it opens playpen's user namespaces to every
    local user, and for good if the qualify is stopped before the mode is
    set back. The README advice was removed first, and the guest's step
    was then trapped and checked. With bn-2y72 merged, the widening, its trap and
    its marker are gone from the guest. The check now requires
    `750 root:playpen-users` before, during and after B's qualify.
  - **Doctor in group-only mode failed.** After the qualify, `playpen
    doctor --mode offline` reported `ok: false`: the probe `native system
    call filter` said `playpen: cannot run /usr/local/bin/playpen:
    Permission denied (os error 13); nothing was run` (bn-2y72 too). The
    first `check-lifecycle` looked only at doctor's warnings and passed
    those results. The report on them said "doctor warned of nothing",
    which hid the failure; review found it. The check now requires `ok:
    true` with every check and probe ok, and names each one that is not.
    The first round's Ubuntu results fail it.
  - **The install opened the binary between two commands** (cr-3olfri,
    th-34glvl). README's group-only setup, and so that round, installed
    with `install -m 0755`, then ran `chgrp` and `chmod 0750`. Between
    the two, every local user could run playpen, at every install and
    upgrade. README now installs group-only in one command and checks it
    with `stat`. To make an existing 0755 install group-only it runs
    `chmod 0750` first (root only for a moment), then `chgrp`. The guest
    installs that way, and the check requires `750 root:playpen-users`
    right after each install, plus the `strace` above. `strace` of GNU
    `install` (coreutils 9.12, on the host, as a user, `-g` the user's
    group, `-m 0750`) shows the same order: over a 0755 file
    `unlinkat`, `openat(O_WRONLY|O_CREAT|O_EXCL, 0600)`,
    `copy_file_range`, `fchownat(-1, GID)`, `fchmodat(0750)`.
  - **A reading of uutils' source named the wrong path.** Before the
    guests traced it, the text here came from uutils' `install` source.
    It said that 0.10.0 creates the file with `O_CREAT|O_TRUNC` and 0666
    less the umask (`copy_file_safe`). The trace above shows 0.10.0
    taking the path-based `copy_file` instead (`O_EXCL`, 0600). Section 9
    and README now state only what the trace shows.
  - **The check missed the group.** It did not read `groupdel`'s exit or
    whether the group was gone (cr-3olfri). The guest now records
    `getent group playpen-users` after the removal, and the check
    requires `groupdel` 0 and the group absent.
- **Build A's qualify hangs on Ubuntu,** in both rounds. `678b527` has no
  test profile, so its `cargo test` runs with `playpen//command` stacked
  on it. On both Ubuntu hosts the OBJ-02 fake host's `unshare --user
  --map-users=… --map-groups=… --net --mount` waited for good in `read`
  on an eventfd (kernel stack `eventfd_read`). Its child, which writes
  the maps, had already exited (a zombie). The test binary waited on the
  `unshare`. The guest's dump (`hang-qualify-a.txt`) shows it.
  `lifecycle-root.sh` stops a phase after 30 min (qualify) or 15 min and
  records what the user's and the subordinate IDs' processes wait on. B
  does not reach that `unshare` without the test profile (the fake host
  prints `SKIPPED:`, section 8), and passes with it.
- **README discrepancies, fixed.** There was no upgrade path. README
  "Upgrade" now says:
  - install the new bundle the same way;
  - load its profile (B's `qualify` needs B's rule for
    `playpen-qualify`);
  - when only a group may run the binary, install it group-only in one
    command;
  - run `playpen cleanup`.

  "Uninstall" left `~/.cache/playpen` (the qualify build) and
  `/run/user/UID/playpen` (the ID locks). It then removed them, and the
  group; since th-36gktl it removes `~/.cache/playpen` and the group
  but leaves the ID locks to systemd (see "Uninstall with a live run"). "Where the native profile was tested" said that playpen does not
  build for musl, and "What the native profile does not claim" that the
  Bones workload row has no check; both were out of date.
- The first Arch run (serial `14513cfb…`) recorded no PID for the
  unrelated user process (the `pgrep` pattern missed `/usr/bin/sleep`),
  and the check passed it because it accepted a blank PID. The check now
  requires a PID and a start time, and fails on those results. A first
  26.10 run counted the profiles that `passt` brings as changed by the
  removal. The guest now takes the list after the README's packages and
  compares names.
- Between the rounds the scratch copies of the planted negatives filled
  the host's temporary-directory quota. The plant script now deletes its
  copies after each run.
- In the third round's first check of the Arch results, `check-lifecycle`
  stopped without a verdict after qualify B: under `set -o pipefail`,
  the `grep -v` that lists what is not a lock file exits 1 when there is
  nothing, and that ended the script. The guest's results were not the
  cause. The check now allows that exit, and passed on the same results.

The check fails, each with its own reason, on a copy of these results
with one of these planted.

General:
- setup not ok, the end not reached, a phase not 0;
- an install not 0, the installed binary not the bundle's;
- right after `install`, not `755 root:root` on Arch or not `750
  root:playpen-users` on Ubuntu (planted: `755 root:root` for A and for
  B, `755 root:playpen-users`, `750 root:root`);
- A and B the same binary or revision;
- a native run allowed, or the message not naming the range or
  `newuidmap`; the range not removed; the setup run failing;
- A's report of another binary; a qualify timeout without its dump; a
  qualify phase failing;
- the killed run not started, not killed by `SIGKILL`, leaving nothing
  or nothing foreign;
- B's cleanup not 0, not complete, or removing other directories; a run
  directory or process left after it;
- B's qualify not 0, a row failed or missing, a case skipped, another
  revision;
- README's blocks not recorded; stage 1, 2 or 3 not 0, stage 1 not
  saying it is done, stage 2 another block than README's for the
  distribution;
- the binary, the command, the profile file or a `playpen` profile
  left; the other profiles changed;
- files or processes of a subordinate ID, a playpen process, or
  `~/.cache/playpen` left;
- in `/run/user/UID/playpen` a file that is not a lock (`slots/notes.txt`),
  a run directory (`runs`), or a lock owned by a subordinate ID; its
  listing missing or empty; the listing without the `slots` line, or
  with it but no lock file; the marker absent, or not `present`;
- `/run/user/UID` present after the user's manager stopped;
- the unrelated files changed; either unrelated process gone or blank;
- a package or tool missing.

On Ubuntu also:
- a profile not in enforce mode, another profile file, the group-only
  mode not applied;
- `newuidmap` present before the packages;
- the test profile not listed inside the script or listed after it, not
  reported loaded, the script's exit not 0;
- the binary `755 root:playpen-users` before qualify B, after it, or in
  one sample during it; no sample taken;
- `unshare` allowed; a label without `playpen//command`;
- doctor warning; doctor's report not `ok`, a check or probe not ok
  (named in the failure), or the report empty;
- the install under `strace` not 0 or making `755 root:root`; its trace
  missing; B's not over a 0755 file;
- the trace changed to a `chmod 0755`, a creation mode 0777, or no
  `chown`;
- the group present after the removal.

Against the third round's results, 58 plants on Arch and 92 on each
Ubuntu host failed.
The unchanged results pass on all three hosts. So does one plant on
Ubuntu, A's report of another binary: there A's qualify was stopped, its
report is empty, and the check accepts a stopped qualify with its dump.
On copies of a GNU `install` trace, `install-strace-check.py` also fails
a chmod before the first chown, no chmod, and a failed chmod.

## 10. Launch cost of the group-only install (bn-njc9)

On 2026-12-04 the stage `arch-launchbench` measured the native launch
cost with playpen installed group-only, where every native launch copies
the binary for its subordinate ID (bn-2y72). `fetch verify arch-install`
ran first, into a new directory: 148 package signatures good, the
medium's signature and checksum good, and a new Arch disk, `2b2adea8…`,
from the medium and 142 signed packages, on 7.3.6-arch1-2.

The guest (4 CPUs, 3.9 GiB, no network device) installs the binary of
the v0.2.0 release, `064eb799…`, with `install -o root -g playpen-users
-m 0750` to `/usr/local/bin/playpen`. A user in `playpen-users` runs the
prebuilt `tests/launch_bench.rs` under its user manager with
`PLAYPEN_BIN=/usr/local/bin/playpen` and `LAUNCH_BENCH_STDERR`, which
saves the timed launches' stderr. It runs four times
(`guest/launchbench-root.sh`, `guest/launchbench-user.sh`): the
candidate; the plant, `guest/launchbench-plant.sh` (`fe7bdd42…`) at that
path, group-only, which sleeps 0.12 s before a native launch and then
runs the same binary, also group-only; the candidate again; and a
control with the binary 0755 `root:root`.

| Run | default p95 | native p95 | native p95 minus default p95 | timed native launches with the own-copy line |
|---|---|---|---|---|
| candidate | 20.8 ms | 41.2 ms | 20.4 ms, passed | 50 of 50 (and 50 of 50 without limits) |
| plant | 22.8 ms | 164.9 ms | 142.1 ms, failed as it must | 50 of 50 (50 of 50) |
| candidate again | 22.4 ms | 44.5 ms | 22.1 ms, passed | 50 of 50 (50 of 50) |
| control, 0755 | 21.0 ms | 41.9 ms | 20.9 ms, passed | 0 of 50 (0 of 50) |

The own-copy line is `PATH is not executable by your subordinate ID: the
command sees a copy of it there, the same bytes, which that ID can run`
(`src/cli.rs`). No default-profile launch printed it. The guest's load
average stayed below 1.1; the host's fell from 7.4 to 5.9 during the
stage. The copy's cost does not show against the control.
`docs/sandbox-plan.md` §14.9 has the medians.

`check_launchbench_results` failed (exit 1) on three planted copies of
the results: one timed native launch of the second candidate without
the line, the control's untimed launch with it, and the plant's bench
reporting a pass. The unchanged results pass.

Serial logs (SHA-256): `arch-install`
`a15de3bdf47c19aa8ba4b1ea7f1ef7b825e7ef724807a0a9bd655aff91efcb69`,
`arch-launchbench`
`dbac09948618260cd5deeecf2407977eba6c9520ea12e3c9a0d128bdf32896ff`.

## 11. The 0.2.1 release candidate (bn-2n6v)

0.2.1 is v0.2.0 (`e62d660`) with bn-6f33 (`cleanup` counts every live
native run), bn-2lta (`--events-fd` keeps up to 1 MiB for a slow reader)
and `84f2d91` (`compare` and `suggest` read reports of every 0.2 patch
release). Before that fix, the full suite at the version bump failed 8
tests in `contacts`, `on_drop` and `run`: `suggest` refused the build's
own reports (`unsupported or reduced report schema`).

An earlier candidate, of `f8ffad3` (tarball `dc043e5c…`, binary
`eb64363d…`), was built and checked on 2026-12-04, but its guest stages
could not run: the second source of the Ubuntu cloud image key,
`git.launchpad.net/…/ubuntu-cloudimage-keyring.gpg`, answered `403`.
The branch was then rebased onto main `b327b3b` (the observer modules
and docs). On 2026-12-05 the candidate was built again at the rebased
revision, and every gate below ran on it, on the Arch development host
(7.3.6-arch1-2, rustc 1.100.0) and in its guests.

| What | Value |
|---|---|
| Revision | `95ff033620ec21808c214d74cfb8c3c13e24366d` |
| Tarball `playpen-0.2.1-x86_64-linux-musl.tar.gz` | `098db68d94c53e51a3331333a4b173cc00d3eaf20620bb3b06227b3db2ee9591` |
| `playpen` | `dce47f6d6e57f85777e149adfa3dad78e9197b6ca5a258658609b5b8e13f0ebe` |
| `apparmor/playpen` | `c7ea1a2dd5b88c27e909b3aea2669fcab5021fe5118162625dfd21fd7c9cac1a` (as in 0.2.0) |

On the host, at that revision:
- `packaging/build-release.sh --out DIR`, twice, each in its own clean
  clone: exit 0 each, both printed `sha256 098db68d…`, and the two
  tarballs are byte-identical (`cmp`). `verify-release.sh` with that
  digest and the revision: exit 0, `verify-release: OK
  playpen-0.2.1-x86_64-linux-musl sha256 098db68d… (REVISION claims
  95ff033…; playpen is static musl)`. The binary says `playpen 0.2.1`.
- `packaging/test-release.sh` in a third clean clone: exit 0, `the two
  tarballs are byte-identical`, both with the digests above, 12
  planted negatives `refused as expected`, `the payload did not run`,
  `all checks passed`.
- `cargo test --offline --locked --no-fail-fast`: exit 0; 760 passed,
  0 failed, 13 ignored.
- The native suite (`tests/native.rs`), eight copies at once with two
  test threads each, `PLAYPEN_BIN` the candidate's binary: each exit 0,
  94 passed, 0 failed, 1 ignored, no `SKIPPED`. The host's load average
  was 11.5 at the start and 11.4 at the end.
- The published v0.2.0 tarball, build A below: `verify-release.sh` with
  `f877a8b7…de753` and `e62d660`: exit 0, `playpen is static musl`.

Guest inputs: `run.sh DIR fetch verify workload-fetch`, into a new
directory, exit 0. Both Ubuntu keys came from both sources again. 148
Arch package signatures good; both cloud images `OK` against their
signed sums; 26.04 46 and 26.10 40 packages matched their signed
indexes. The 26.04 image had changed since section 9: `28e6cfe7…`, was
`7b90593f…`; 26.10 is `6a412b88…`, as in section 9. `arch-install`
(exit 0) made a new Arch disk, `909fd1e9…`, from the medium and 142
signed packages, on 7.3.6-arch1-2.

**Launch bench** (`arch-launchbench`, as in section 10, with
`PLAYPEN` the candidate's binary, `PLAYPEN_REVISION` its revision and
`tests/launch_bench.rs` of the same revision): exit 0, the check
`valid`.

| Run | default p95 | native p95 | native p95 minus default p95 | timed native launches with the own-copy line |
|---|---|---|---|---|
| candidate | 23.2 ms | 42.6 ms | 19.4 ms, passed | 50 of 50 (and 50 of 50 without limits) |
| plant | 23.6 ms | 169.7 ms | 146.0 ms, failed as it must | 50 of 50 (50 of 50) |
| candidate again | 23.1 ms | 44.4 ms | 21.3 ms, passed | 50 of 50 (50 of 50) |
| control, 0755 | 25.7 ms | 44.6 ms | 18.9 ms, passed | 0 of 50 (0 of 50) |

The host's load average was 7.9 before the stage and 10.8 after it; the
guest's stayed below 1.0.

**Install, upgrade, killed-run recovery and Uninstall** (the three
lifecycle stages of section 9, after `lifecycle-inputs`, with
`GUEST_CPUS=12 GUEST_MEM=16384`, one guest at a time, at least 79 GiB
available before each). Build A is the published v0.2.0 tarball,
`f877a8b7f7594f2ae46d18ec61f7cfc3347661e9259c0a95fe182d80f76de753`,
`REV_A=e62d660`, binary `064eb799…`. Build B is the candidate above.
README "Uninstall" came from the candidate's README.md (`3176c1cb…`).

| Stage | Exit | Check | Qualify A (baseline) | Qualify B |
|---|---|---|---|---|
| `arch-lifecycle` (7.3.6-arch1-2) | 0 | `complete` | exit 0, `ok=true`, every row passed | exit 0, `ok=true`, selection passed, every row and case passed |
| `ubuntu2610-lifecycle` (7.3.0-11-generic) | 0 | `complete` | exit 1, `ok=false`, every row `unsupported` | the same as Arch, under `qualify-with-test-profile.sh`, group-only in all 91 samples |
| `ubuntu2604hwe-lifecycle` (7.3.0-10-generic) | 0 | `complete` | exit 1, `ok=false`, every row `unsupported` | the same, group-only in all 91 samples |

On every host:
- each install exited 0, and the installed binaries had exactly the A
  and B digests above (`755 root:root` on Arch, `750
  root:playpen-users` on Ubuntu);
- B's first `cleanup` removed exactly the killed run's directory
  (`run-40991-…` on Arch, `run-3017-…` on 26.10, `run-2995-…` on 26.04
  HWE); no run directory and no process of a subordinate ID was left;
- README "Uninstall" stage 1 said `playpen: stage 1 done`; stages 1, 2
  (`stage2-ubuntu.sh` on Ubuntu) and 3 exited 0; afterwards no binary,
  command, profile, group, cache, subordinate file or process was
  left, `/run/user/UID/playpen` held only `slots` and 4 lock files of
  the user's, the unrelated files and processes were unchanged, and
  `/run/user/UID` was gone 2 s after `loginctl terminate-user`.

On Ubuntu, A's qualify did not hang as the trial baseline of section 9
did: v0.2.0 refused every row with `missing prerequisite: the AppArmor
test profile playpen-qualify is not loaded`, since the guest runs A's
qualify without `qualify-with-test-profile.sh`. The check records A's
result and does not require it. Also on Ubuntu, both builds' profiles
loaded in enforce mode; `install` (uutils 0.12.0 on 26.10, 0.10.0 on
26.04 HWE) under `strace` made the same calls as in section 9; native
runs were refused without `newuidmap` and without a subordinate range;
`unshare -Ur` in a run of B printed `unshare: unshare failed: Permission
denied` with the label `playpen//&playpen//command (enforce)`; doctor
after B's qualify warned of nothing and said `ok: true`; and the other
loaded profiles were the same after the removal (182 on 26.10, 181 on
26.04 HWE).

Not rerun for 0.2.1: the stages of sections 1 to 8 other than these
(`*-trial`, `arch-overlay`, `*-workload`, `*-apparmor`). The bone's
gates do not name them, and the profiles and qualify they exercise are
also covered by B's qualify above.

Serial logs (SHA-256): `arch-install`
`cee268e796d1bfb670ce90683787a67b159c9ac13eba23e0ca69fdd1d6d5ecd2`,
`arch-launchbench`
`ecd02d57300cd998e06892f13f3b7c9a0c0da0894b0b98b8532a38ba2c418aec`,
`arch-lifecycle`
`980ae3effc3b833d895f71bfbaa5e3a3f9d48d946fc59adff17fa05e7c74e5d8`,
`ubuntu2610-lifecycle`
`d3c3d293a85b40794c0e002361e98741f84b64f87c17fe6f3f7266dfac2a7797`,
`ubuntu2604hwe-lifecycle`
`1aa913f04ddc5b2b96f5155d03ebd715400896bfe458ec2d17563e6accadf0bb`.
The lifecycle inputs disk was `2fabc7f0…`.

## Not tried, or not verified

- What is between the calls of `install` (section 9): the trace shows
  each call's mode, not that no other process opened the file between
  them. The creation is owner-only, so no other user could run it then.
- README "Uninstall" with a live run in a guest. The third round's
  guests ran its three stages (the Ubuntu block on Ubuntu) with no run
  alive. The check for live runs ran on the Arch development host with
  the removal lines turned into `echo`.
- `chmod 0700` closing new launches before the check: a root line, run
  as `echo` here, modelled with a 0600 copy of B. A launch racing that
  line was not tried.
- Stage 1's `cargo uninstall playpen`: no source install on the host
  or in the guests.
- That systemd removes `/run/user/UID` at a user's final logout from a
  login session, or at reboot. The guests had no login session; they
  stopped the user's manager with `loginctl terminate-user` (lingering
  on), and the directory went.
- README's `sudo` lines under a real `sudo` on Arch: the Arch guest has
  none, and a shim ran them as root.
- A second user's live run at uninstall. The user's block checks only
  that user's processes and runs directory. The binary's block (`pgrep
  -x playpen`, every user) was run as an ordinary user on the host; it
  sees other users' `playpen` processes, but that was not tried.
- The official Arch cloud image (signature not checkable against the Arch
  keyring, above). The Arch guest is an installed system booted with
  `-kernel`/`-initrd` taken from its own `/boot`, not through a boot
  loader.
- A distribution with another init (OpenRC, runit) or a container without
  systemd: "no user manager" was measured as an account without one on a
  systemd host. Alpine 3.24 (the newest stable with a cloud image) ships
  Linux 6.18, below the Landlock ABI 9 that both profiles need; 3.25 was at
  rc1 with no cloud image.
- Ubuntu 26.04 LTS on a 7.1 or later kernel from `resolute-updates`:
  on 2026-12-01 only `resolute-proposed` had one (section 5).
- Removing the restriction with the sysctl instead of the profile.
- `qualify --source` and the `bones` acceptance tree (`tests/acceptance.rs`)
  outside section 6, egress with a real network (no guest has a NIC), the overlay workspace
  outside section 4's cases (`--identity caller` with an overlay on a
  reflink file system under 7.2, a killed overlay run on XFS), a terminal
  (`--private-tty`), `--tasks-max`, and killing playpen mid-run beyond
  section 4's killed overlay runs.
- aarch64, SELinux, swap on, and a real 7.3 machine rather than a guest.

## Rerun

```
cargo build --release
docs/host-trials/run.sh /some/empty/dir fetch verify arch-install arch-trial ubuntu2604-trial ubuntu2610-trial ubuntu2604hwe-trial
python3 -I docs/host-trials/scan-reports.py /some/empty/dir/results
PLANTS=/dir/of/playpen-plant-binaries docs/host-trials/run.sh /some/empty/dir fetch verify arch-install arch-overlay
```

For section 6, after `fetch verify arch-install` (`arch-install` only for
the Arch guest), with a bundle built from a clean checkout:

```
packaging/build-release.sh --out /some/bundle/dir   # prints the digest
BUNDLE=/some/bundle/dir/playpen-0.2.0-x86_64-linux-gnu.tar.gz BUNDLE_SHA256=DIGEST REV=COMMIT \
  docs/host-trials/run.sh /some/empty/dir workload-fetch workload-inputs \
  arch-workload ubuntu2610-workload ubuntu2604hwe-workload
```

`REV` is the commit the bundle was built from (default: HEAD of `SOURCE`,
the checkout `run.sh` is in); `BONES` (default `~/src/bones`) must hold
the pinned commit; `TOOLCHAIN` and `ORT_CACHE` name the host's toolchain
and ONNX Runtime cache. `workload-fetch` needs `python3` on the host for
`deb-closure.py`. Each guest writes `results/<stage>/guest.txt` (the
image, kernel and machine), `installed-sha256.txt`, `trial.log` and
`user/`, with each qualify's JSON (`qualify.out`,
`qualify-without-onnx-cache.out`), its stderr and `exit-codes.txt`.
A setup failure in the guest (a package, the install, the AppArmor
profile, a required tool, the subordinate range, the user manager, an
input) stops the guest script and writes `workload-setup=failed: WHY` to
`result.txt`. Before that point the script records there
`apparmor-parser=STATUS` and `apparmor=loaded playpen (enforce)` (the
kernel's `/sys/kernel/security/apparmor/profiles`) on Ubuntu, or
`apparmor=not applicable` on Arch, and `tools=ok: …`; then
`workload-setup=ok` and `systemd-run=STATUS`. `workload-user.sh` checks
each move of the ONNX Runtime cache and records in
`user/cache-state.txt` that it was present before the first qualify and
absent before the second. The stage then fails, with a summary, unless
all of these hold, both qualify runs left an exit status and a report
with the executable, the revision and the workload row, and the second
run's workload row is `unsupported` with each case and a
`missing-prerequisite` advice naming the ONNX Runtime download cache. A
nonzero qualify is a result, not a failure of the stage. `run.sh DIR
check:NAME` runs the same check on `results/NAME`.
After the package installation the serial console of these guests stops
showing the script's output; `trial.log` has all of it.

For section 7, after `fetch verify workload-fetch` (the mirror is all it
uses of `workload-fetch`), with a bundle as above:

```
BUNDLE=/some/bundle/dir/playpen-0.2.0-x86_64-linux-musl.tar.gz BUNDLE_SHA256=DIGEST \
DYNAMIC=target/release/playpen PRIOR=/561c1aa/bundle/playpen-0.2.0-x86_64-linux-musl.tar.gz \
  docs/host-trials/run.sh /some/empty/dir ubuntu2610-apparmor ubuntu2604hwe-apparmor
```

`DYNAMIC` is `cargo build --release --locked` of the bundle's revision,
`PRIOR` the bundle of `561c1aa`. Each stage loads the profiles and
binaries that `run.sh` lists above the stage (`0-old-profile`,
`1-before-bn-23ep`, `1b-prior`, `1c-pix`, `1d-safe`, `2-bundle`) and
fails unless
`check-apparmor:NAME` passes. Without `PRIOR` only `2-bundle` is
loaded. `PROFILES=DIR` loads the files of DIR instead, in name order,
with the bundle's binary.

For section 10, after `fetch verify arch-install`, with the test
binary that `cargo test --release --test launch_bench --no-run` prints:

```
PLAYPEN=/dir/playpen PLAYPEN_REVISION=COMMIT LAUNCH_BENCH=/path/of/launch_bench-HASH \
  docs/host-trials/run.sh /some/empty/dir arch-launchbench
```

It writes `results/arch-launchbench/result.txt`, `guest.txt`, the
host's `uptime` before and after, and `user/RUN/` for each run
(`bench.out`, `context.txt`, `single.err`, the timed launches'
`PROFILE.stderr`, `exit-codes.txt`), and fails unless
`check-launchbench:arch-launchbench` passes (`check_launchbench_results`
lists what it requires). A candidate past the ceiling is a result,
printed as failed, not an invalid run.

For section 9, after `fetch verify workload-fetch` (and `arch-install`
for Arch), with two bundles from `packaging/build-release.sh` in clean
clones:

```
BUNDLE_A=/a/playpen-0.2.0-x86_64-linux-musl.tar.gz BUNDLE_A_SHA256=DIGEST_A REV_A=678b527 \
BUNDLE=/b/playpen-0.2.0-x86_64-linux-musl.tar.gz BUNDLE_SHA256=DIGEST_B REV=COMMIT_B \
GUEST_CPUS=12 GUEST_MEM=16384 \
  docs/host-trials/run.sh /some/empty/dir lifecycle-inputs arch-lifecycle
```

then `ubuntu2610-lifecycle` and `ubuntu2604hwe-lifecycle`, one guest at
a time. Each writes `results/<stage>/result.txt` (`NAME=VALUE` lines),
`user/` (each step's `.out`, `.err` and `exit-codes.txt`, and
`markers.txt`), the listings and `hang-PHASE.txt` for a phase stopped at
its time limit, and on Ubuntu `install-strace-a.txt` and
`install-strace-b.txt`. `run.sh DIR check-lifecycle:NAME` checks them
(`check_lifecycle_results` lists what it requires). `fetch` keeps every
file it already has. In a directory used before, move a cloud image's
old `SHA256SUMS`, `SHA256SUMS.gpg` and manifest aside first, so a newer
image and its sums come together. For the second round the 26.10 image
had changed.

For section 8, run the same commands as for section 6. `PLANT=FILE`
(optional) gives `workload-inputs` a static playpen whose `qualify` does
not ask for the test profile. On Ubuntu the check then also requires:
- the qualify phase run under the bundle's `qualify-with-test-profile.sh`
  (exit 0; the test profile listed inside it, not after);
- with it, qualify exit 0, `ok: true`, the selection check passed, and
  every row of `qualify --profile native` there exactly once, passed,
  with every case passed;
- `unshare -Ur` in a run refused: the run started its command, the
  command's label holds `playpen//command`, and unshare printed
  `Permission denied`;
- without it, qualify exiting nonzero with `ok: false`, every row of
  `qualify --profile native` there exactly once, each `unsupported` with
  a result for exactly each of its expected cases, each `unsupported`
  with `missing prerequisite: the AppArmor test profile playpen-qualify
  is not loaded` (review th-237iu3; each of these fails it on a copy of
  the results of `ce0ee36`: only the workload row, a row with no
  results, a case passed, exit 0, a case missing, another prerequisite,
  a row twice); and the fake host's `SKIPPED:` line naming it;
- with `PLANT` (or `plant=staged` in `result.txt`), the plant phase run
  under the script, the bundle's binary put back, and the
  plant's qualify exiting nonzero with `ok: false`, the selection check
  not passed, no row passed and OBJ-02 failed;
- the fail-closed checks of `qualify-with-test-profile.sh` (section 8,
  "Failing closed"): the exit-7 command, the `TERM` mid-qualify and the
  copy without traps, with the results in the table there. Each of these,
  appended to a copy of the results of `640d89e`, fails the check with
  its own reason: the script's status not 0, the profile listed after
  the qualify phase, exit 7 not passed on, the profile listed after exit
  7 or after the kill, no process under the test profile before the
  kill, a leftover process, doctor warning after the script unloaded,
  the planted copy leaving the profile unloaded, doctor silent or not
  naming the command, the unload command failing, and doctor warning
  after it.
- a command that ignores `TERM`, and one stopped that ignores it: the
  profile unloaded within 2 s of the `TERM` to the script, exit 143
  within 20 s, nothing of the command left.
- the keeper (th-3ep0dg): one `sudo` call per run of the script, the
  keeper's start; `SIGKILL` of the script unloads within 5 s; the
  killed-keeper plant as in the table above.
- a process holding the FIFO (th-1052hn): with it, the command's exit 0
  gives the script's exit 0 within 20 s and no profile after;
  `SIGKILL` of the script unloads within 5 s; the plant without the PID
  check keeps the profile loaded until the holder ends.

After review cr-3ktb2m the check became the one above. Section 8's
results still pass it. Each of these, on a copy of them, fails it: a
failed ADM-01 row, a missing LIFE-01 row, a second OBJ-02 row, the
selection check `unsupported`, `ok: false` with exit 0, a case `skipped`
in a passed row, a run label without `playpen//command`, a run that
failed in setup, the plant's results missing, the plant passing, the
binary not put back, and `PLANT` given with no `plant=staged`. The guest
now also records `kernel.apparmor_restrict_unprivileged_unconfined` and
`plant=staged`.

`arch-overlay` writes `results/arch-overlay/overlay.log` (one `RESULT` line
for each case) and a directory for each binary and case.

`fetch` takes packages of the same version from `/var/cache/pacman/pkg`
when they are there; the mirror's current databases decide the versions,
so a later rerun installs a later Arch. Results land in
`DIR/results/<stage>/`: `trial.log` (also on the serial console), one
directory per context with each step's `.out`, `.err`, report and
`exit-codes.txt`, and `serial.log` with its SHA-256.
