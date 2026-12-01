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
| Installed as | `/usr/local/bin/playpen` (the path DESIGN.md's AppArmor profile names) |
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

## Not tried, or not verified

- The official Arch cloud image (signature not checkable against the Arch
  keyring, above). The Arch guest is an installed system booted with
  `-kernel`/`-initrd` taken from its own `/boot`, not through a boot
  loader.
- A distribution with another init (OpenRC, runit) or a container without
  systemd: "no user manager" was measured as an account without one on a
  systemd host. Alpine 3.24 (the newest stable with a cloud image) ships
  Linux 6.18, below the Landlock ABI 9 that both profiles need; 3.25 was at
  rc1 with no cloud image.
- Ubuntu 26.04 LTS with a kernel of 7.1 or later (no HWE kernel yet), so
  the LTS release's user namespace restriction itself was not reached; it
  was reached on 26.10 with the same AppArmor sysctls.
- Removing the restriction with the sysctl instead of the profile.
- `qualify --source`, the `bones` acceptance tree (`tests/acceptance.rs`),
  egress with a real network (no guest has a NIC), the overlay workspace,
  a terminal (`--private-tty`), `--tasks-max`, and killing playpen mid-run.
- aarch64, SELinux, swap on, and a real 7.3 machine rather than a guest.

## Rerun

```
cargo build --release
docs/host-trials/run.sh /some/empty/dir fetch verify arch-install arch-trial ubuntu2604-trial ubuntu2610-trial
python3 -I docs/host-trials/scan-reports.py /some/empty/dir/results
```

`fetch` takes packages of the same version from `/var/cache/pacman/pkg`
when they are there; the mirror's current databases decide the versions,
so a later rerun installs a later Arch. Results land in
`DIR/results/<stage>/`: `trial.log` (also on the serial console), one
directory per context with each step's `.out`, `.err`, report and
`exit-codes.txt`, and `serial.log` with its SHA-256.
