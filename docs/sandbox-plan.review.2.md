# Review 2 of `docs/sandbox-plan.md`

**Reviewed:** `docs/sandbox-plan.md` as committed in `e1b4fee` (1,828 lines, post-Review 1), against Playpen's source tree (`src/sandbox.rs`, `src/landlock.rs`, `src/pasta.rs`, `src/ruleset.rs`, `src/broker.rs`, `docs/DESIGN.md`) and Review 1's evidence bundle (`docs/sandbox-plan.review.1.spikes.zip`).  
**Date:** 2026-11-28.  
**Evidence bundle:** `docs/sandbox-plan.review.2.spikes.zip` (six probe suites, exact captured outputs, `SHA256SUMS`, and verified standalone + combined patches).

## Executive Summary

The plan after Review 1 is unusually rigorous in its threat model, separation of evidence stages, and empirical discipline. Review 1 successfully replaced "unavailable" 6.18-sandbox results with real Linux 7.2/7.3 primitive measurements, identified the subordinate-ID + ID-mapped overlay design, and scoped down the installed service.

The remaining weaknesses are **composition bugs, observer blind spots, and newly introduced kernel/operational contradictions** that only surface when the individual primitives from Review 1 are wired together against Playpen's actual codebase and real Linux 7.2/7.3 behavior. Six new probe programs (four inside disposable Linux 7.2.8 KVM guests with full BPF LSM, overlayfs, `tun`, and `pasta`, and two in unprivileged userspace) plus codebase inspection and upstream verification surfaced twelve concrete flaws:

1. **The `native` default breaks Playpen's own `pasta` networking and `--pass-broker`.** Putting `0 -> subuid; 65536 -> operator` in the network user namespace causes `pasta` to exit `1` (**measured [`spike_c4`]**); `pasta` succeeds only when the caller UID maps to UID `0` of the network user namespace. Meanwhile, Playpen's shipped `--pass-broker` (`src/broker.rs:244,809`) creates `0700`/`0600` paths and rejects any peer whose `SO_PEERCRED` UID differs from `getuid()`, so switching `native` to subordinate-ID breaks `--pass-broker` out of the box. Decoupling `userns_net` (`0 -> caller`) from a sibling `userns_wl` (`newuidmap`) fixes `pasta` and strengthens firewall isolation.
2. **§7.7's crash-handling design has two hard defects.** First, `PIDFD_INFO_COREDUMP` is *not* populated in pipe mode, file mode, or under `RLIMIT_CORE=1` (**measured [`spike_a2`, `spike_c`]**); crashes must be read from `PIDFD_INFO_EXIT`. Second, `RLIMIT_CORE=1` does not stop `@`/`@@` coredump sockets (**measured [`spike_c`]**), which `systemd 258+` is rolling out across Linux 7.x distributions (Arch, Fedora)—so refusing `@@` hosts bricks rootless `native` on its own target floor. Crucially, we measured that a 5-line BPF LSM `unix_stream_connect` check on `PF_DUMPCORE` blocks `@@` coredumps inline (**measured [`spike_c3`]**), eliminating the need for a host coredump receiver daemon in `observed-native`.
3. **§8.8's "enforcement divergence" classification is logically inconsistent with inline BPF LSM refusal.** On Fedora (`...bpf,landlock...`) for files—and on *every* Linux host for `lsm/socket_connect` vs `nftables`—BPF runs *before* the primary boundary. When BPF refuses inline, the primary boundary never runs and the completion probe never fires, making it impossible to distinguish a normal blocked attempt from a primary-boundary defect. Inline refusal must be separated from divergence qualification.
4. **The BPF observer's origin propagation and write hooks have major blind spots.** `tp_btf/sched_process_fork` cannot fail closed on storage allocation failure and **completely misses `io_uring` `PF_USER_WORKER` threads** (**measured [`spike_c`]**); `lsm/task_alloc` fixes both (`fork()` fails atomically with `ENOMEM`, and `PF_USER_WORKER` inherits origin). `clone3(CLONE_INTO_CGROUP)` does not fire `cgroup_attach_task` (**measured [`spike_c`]**), so reading `bpf_get_current_cgroup_id()` in fork hooks records the *parent's* cgroup instead of the child's. And `fexit/vfs_write` missed **six of seven** standard write paths (`writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, `mmap` stores) plus `io_uring` `IORING_OP_WRITE` (**measured [`spike_c`]**).
5. **OverlayFS + ID-mapping opens an SUID-operator privilege escalation path and breaks a naive superblock BPF guard.** An unprivileged workload can `fchmod(04755)` a file in the overlay and persist `S_ISUID=1` in `upperdir` (**measured [`spike_c2`]**)—which on 7.3 ID-mapped overlay is owned by the host operator! And overlay copy-up fires `lsm/file_open` four times across `MERGED`, `UPPER` (`FMODE_BACKING`), and `LOWER`, so a merged-only superblock guard breaks copy-up with `EACCES` (**measured [`spike_c`]**), proving §8.1's superblock predicate is sound *only* if `upperdir` lives on a dedicated per-run superblock.
6. **Subordinate-ID concurrency, Firecracker `/dev/kvm` + `TUNSETPERSIST`, and a single global 7.3 kernel floor have unaddressed operational traps.** Reusing `/etc/subuid` base `100000` collides across parallel Playpen runs and with rootless Podman/Docker containers. Firecracker opens `/dev/kvm` by path (unreachable by a subordinate-ID VMM on `0660 root:kvm` hosts like Debian/Ubuntu/Fedora/RHEL), and a `CapEff=0` VMM attaching via `TUNSETIFF` can still delete `tap0` via `ioctl(TUNSETPERSIST, 0)` (**measured [`spike_c4`]**). Finally, `network-only` needed 7.1 only because it lacked a mount namespace; decoupling per-profile floors lets `hostile` stay on Firecracker-validated 6.18 LTS while `native`/`observed-native` leverage 7.3 (the leading 2026 LTS candidate).

Twelve prioritized changes follow: Changes #1–#6 are high-impact low-effort fixes; Changes #7–#10 are high-impact architectural additions; Changes #11–#12 are medium-impact hardening and evidence updates.

### Evidence classes used below

| Tag | Meaning |
|---|---|
| **measured** | Executed on Linux `7.2.8-arch1-2` (x86_64) in unprivileged userspace (`spike_a`, `spike_a2`) or inside disposable KVM guests with no NIC and no host filesystem share (`spike_c`..`spike_c4`). Archived in `docs/sandbox-plan.review.2.spikes.zip`. |
| **source** | Verified directly in Playpen's committed source (`src/broker.rs`, `src/sandbox.rs`, `src/landlock.rs`, `src/pasta.rs`, `src/ruleset.rs`, `docs/DESIGN.md`) or Linux kernel UAPI headers (`/usr/include/linux/pidfd.h`, `/usr/include/linux/sched.h`). |
| **research** | Verified via upstream Linux/systemd/Firecracker documentation and mailing-list reports on 2026-11-28. |

### Applying the diffs

Every diff below was generated by `patches/build_patches.py` and verified with `git apply --check` against `docs/sandbox-plan.md` (`e1b4fee`) **both individually and sequentially in combination** (`patches/sandbox-plan.review.2.patch` in the evidence bundle). No two changes have overlapping lines or context. New reference labels (`[P11]`, `[L18]`, `[L19]`, `[O16]`) are defined in Change #12.

---

## Proposed Changes

### High Impact, Low Effort

#### [High Impact, Low Effort] Change #1: Fix §7.7's broken `PIDFD_INFO_COREDUMP` guidance and close the `systemd 258+` `@@` coredump-socket trap

**Current State:**
§7.7 instructs the launcher to set soft and hard `RLIMIT_CORE=1`, refuses hosts with coredump-socket patterns (`@...`) for strong native profiles unless the installed service provides a run-scoped receiver, and directs the supervisor: *"Record that a crash occurred from the pidfd's coredump information, not from the host handler."*

**Proposed Change:**
1. Direct crash recording to `PIDFD_INFO_EXIT` (`WIFSIGNALED`/`WTERMSIG`), not `PIDFD_INFO_COREDUMP`.
2. For `observed-native` on `@`/`@@` coredump-socket hosts, block host coredump-socket connections inline in the observer's BPF LSM `unix_stream_connect` hook whenever an enrolled task has `PF_DUMPCORE` (`0x200`) set—eliminating any need to build a host-wide coredump receiver daemon.
3. For rootless `native` on `@@` hosts (`systemd 258+`), set `RLIMIT_CORE=0` so `systemd-coredumpd` does not persist the memory image, explicitly report the residual crash-metadata disclosure to the host daemon, and refuse only when the caller asks for strict crash-metadata isolation (directing them to `observed-native` or `hostile`).
4. Update S13's exit criteria to match.

**Rationale:**
- **measured [`spike_a2`, `spike_c` EXP 1]**: Across all 16 combinations of `{@@, @, pipe, file}` × `{inf, rlim0, rlim1, nondumpable}` on Linux 7.2.8, `PIDFD_INFO_COREDUMP` (`mask` bit `0x10`) was populated **only** when a socket-mode dump actually ran (`has_cd_info=1, cd_mask=0x5`). For pipe mode, file mode, and *every* dump aborted by `RLIMIT_CORE=1`, `has_cd_info=0`, `cd_mask=0x0`, `cd_sig=0`, and `wcoredump=0`. Following §7.7 literally would drop crash reporting on every pipe/file host.
- **measured [`spike_c` EXP 1]**: Confirmed that `RLIMIT_CORE=0` and `RLIMIT_CORE=1` do **not** stop `@` or `@@` coredump sockets (`sock_conn=1` in both cases; only `PR_SET_DUMPABLE=0` stopped them, which `execve` resets).
- **research**: `systemd 258+` (`systemd-coredumpd.service` + `systemd-coredump-register.service`) switches modern Linux 7.x distributions (Arch, Fedora—the exact distributions meeting Playpen's 7.3 floor) from pipe mode to `@@/run/systemd/coredumpd/kernel`. Refusing every `@@` host would break rootless `native` across its primary target distributions.
- **measured [`spike_c3` T4b]**: When an enrolled process crashed under `core_pattern=@@/run/cd3.sock`, the kernel's coredump connect path hit `lsm/unix_stream_connect` in the crashing task's context with `PF_DUMPCORE` (`0x200`) set in `task->flags`; returning `-EACCES` blocked the connection completely (`sock_conn=0, lsm_denied=1`).

**Benefits:**
- Prevents silent crash-reporting failure on pipe/file hosts under `RLIMIT_CORE=1`.
- Keeps rootless `native` usable as Arch/Fedora roll out `systemd-coredumpd` `@@` socket mode, while keeping disclosure honest.
- Gives `observed-native` a 5-line kernel-enforced `@@` coredump block with zero host `core_pattern` mutation and no custom receiver daemon.

**Trade-offs:**
- Rootless `native` on a `@@` host still leaks crash metadata (PID/signal/exe) to `systemd-coredumpd` unless the user chooses `observed-native` or `hostile`.
- `PF_DUMPCORE` is an internal kernel task flag (`0x00000200`) and must be verified per qualified kernel in S13.

**Implementation Notes:**
Because `PIDFD_INFO_EXIT` returns `exit_code` in standard `wait(2)` status format (`WIFSIGNALED(info.exit_code)` / `WTERMSIG(info.exit_code)`), the supervisor obtains crash signals identically across `file`, `pipe`, and `@@` modes. In `observed-native`, scope the `unix_stream_connect` denial strictly to enrolled origins with `task->flags & PF_DUMPCORE` so normal `AF_UNIX` broker traffic is untouched.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -451,7 +451,7 @@
 
 Inventory effects induced through kernel or service helpers rather than a normal workload child: key upcalls, crash handlers, configured binary-format interpreters, and filesystem daemons. Their ancestry may not carry the workload's origin. A host helper's existence is not necessarily an escape, but its permitted effects and attribution must be part of the contract.
 
-Do not rely on `RLIMIT_CORE=0` to suppress host crash processing: Linux ignores that limit for piped core dumps, and on the measured host the root handler still ran and journaled the crash with the limit at zero (§14.4). Nor is setting non-dumpable once a general solution across exec. Use the kernel's own recursion guard instead: when `core_pattern` is a pipe, a core limit of exactly 1 aborts the dump before the helper is started, and the same limit is below the minimum size of a file-pattern core. The launcher sets the soft and hard `RLIMIT_CORE` to 1 before release; an unprivileged workload cannot raise a hard limit, and the measured handler did not run. Read `core_pattern` at admission and bind its mode into the profile. A coredump-socket pattern (`@...`) has no such opt-out in the inspected source and is skipped only for non-dumpable tasks, a state an ordinary exec resets; a strong native profile refuses that host unless the installed service provides a run-scoped receiver. Record that a crash occurred from the pidfd's coredump information, not from the host handler. Do not change global crash policy silently. [L8] [L10] [L13] [L15]
+Do not rely on `RLIMIT_CORE=0` to suppress host crash processing: Linux ignores that limit for piped core dumps, and on the measured host the root handler still ran and journaled the crash with the limit at zero (§14.4). Nor is setting non-dumpable once a general solution across exec. For pipe and file `core_pattern` modes, use the kernel's own recursion guard instead: when `core_pattern` is a pipe, a core limit of exactly 1 aborts the dump before the helper is started, and the same limit is below the minimum size of a file-pattern core. The launcher sets the soft and hard `RLIMIT_CORE` to 1 before release; an unprivileged workload cannot raise a hard limit, and the measured handler did not run. Read `core_pattern` at admission and bind its mode into the profile. A coredump-socket pattern (`@` or `@@`, which `systemd 258+` enables by default on current distributions) ignores `RLIMIT_CORE=0` and `RLIMIT_CORE=1` in the kernel, as measured on Linux 7.2 (§14.5). In `observed-native`, block host coredump-socket connections in the kernel from the observer's BPF LSM `unix_stream_connect` hook whenever an enrolled task has `PF_DUMPCORE` set (measured in §14.5; no custom host coredump receiver daemon is required). In rootless `native` on a `@@` host, set `RLIMIT_CORE=0` so `systemd-coredumpd` does not persist the core image, record the residual crash-metadata disclosure to the host daemon in the report, and refuse only when the caller requires strict crash-metadata isolation (directing them to `observed-native` or `hostile`). Record that a crash occurred from `PIDFD_INFO_EXIT` (`WIFSIGNALED`/`WTERMSIG`), not `PIDFD_INFO_COREDUMP`: as measured on Linux 7.2 (§14.5), `PIDFD_INFO_COREDUMP` is populated only when a socket-mode dump actually runs and is empty (`mask` bit unset) for pipe mode, file mode, and every dump aborted by `RLIMIT_CORE=1`. Do not change global crash policy silently. [L8] [L10] [L13] [L15]
 
 Configured `binfmt_misc` interpreters can be pinned outside a changed filesystem view. Inventory and qualify relevant registrations and their resulting executable identity; merely hiding their path is insufficient. Disable unneeded helper triggers within the workload policy. The microVM configuration must account separately for guest helpers and host processing of a VMM crash. [L9]
 
@@ -1085,7 +1085,7 @@
 
 On a disposable host, inventory piped crash handlers, binfmt registrations, key upcalls, and any allowed filesystem/service helpers. Use small cooperative crashing/interpreter fixtures and an external host log; do not modify a production machine's global policies. Test origin propagation or explicit broker/helper association, storage limits, and secret exposure.
 
-**Exit:** forbidden helper paths are prevented; authorized helper effects are bounded and identifiable; unsupported native configurations refuse the relevant profile. Cover the three `core_pattern` modes (file, pipe, socket); the measured facts that a zero core-size limit does not stop a piped handler and a hard limit of 1 does; and a test that the workload cannot undo the control across exec, credential changes, and new threads. [L8] [L9] [L10]
+**Exit:** forbidden helper paths are prevented; authorized helper effects are bounded and identifiable; unsupported native configurations refuse the relevant profile. Cover the three `core_pattern` modes (file, pipe, `@`/`@@` socket); verify that `RLIMIT_CORE=1` suppresses pipe and file dumps while failing to stop socket mode, that `observed-native`'s BPF LSM `PF_DUMPCORE` gate blocks socket-mode dumps without a host receiver, that crash reporting reads `PIDFD_INFO_EXIT` rather than `PIDFD_INFO_COREDUMP`, and that the workload cannot undo the control across exec, credential changes, and new threads. [L8] [L9] [L10] [L15]
 
 ### S14 — Artifact staging and promotion
 
````

---

#### [High Impact, Low Effort] Change #2: Resolve §8.8's logical contradiction between inline BPF LSM refusal and "enforcement divergence" detection

**Current State:**
§8.8 defines "Primary boundary allows, observer refuses" as **Enforcement divergence** (*"a defect in `P_compiled` or `B_installed`. It fails qualification exactly as an escape would."*), while also noting that where `bpf` precedes `landlock` in `/sys/kernel/security/lsm` (as on Fedora), an observer refusal does not imply Landlock allowed it, and concludes: *"Derive divergence from the completion probe, not from hook order."*

**Proposed Change:**
Split inline BPF LSM refusals into two distinct findings based on verified hook ordering:
1. **`enforcement_divergence`** — only when the primary boundary is guaranteed to have run and allowed the operation *before* the observer hook (e.g., Landlock on a `landlock,...,bpf` host).
2. **`observer_inline_denial`** — defense-in-depth refusal when BPF runs before the primary boundary (e.g., `bpf,...,landlock` on Fedora, or `lsm/socket_connect` before `nftables` on *every* host), where primary-boundary divergence cannot be inferred because the primary boundary never executed.

Require qualification to verify primary-boundary parity via observe-only fixture runs (with inline observer refusal disabled) so primary-boundary defects reach completion probes on every distribution regardless of LSM order.

**Rationale:**
- **measured [`spike_c2` T5c]**: On Arch (`capability,landlock,lockdown,yama,bpf`), a Landlock-denied `open()` returned `-EACCES` and fired BPF `lsm/file_open` `0` times (LSM short-circuiting confirmed).
- By symmetry, on Fedora (`...bpf,landlock...`), when BPF refuses inline before Landlock runs, Landlock never executes and the completion probe never fires—so deriving divergence from the completion probe is logically impossible whenever inline refusal is active.
- Worse, for **networking**, `lsm/socket_connect` and `lsm/socket_sendmsg` *always* execute in the socket layer before any packet ever reaches `nftables` output/forward hooks on *every* Linux host. Treating every inline `socket_connect` denial as an "enforcement divergence" would flag every ordinary blocked connection as a fatal qualification failure.

**Benefits:**
- Eliminates guaranteed false-positive "enforcement divergence" failures on Fedora and on all network hooks.
- Preserves inline defense-in-depth in production while keeping divergence testing sound across all LSM stackings.

**Trade-offs:**
- Adds a fourth finding class (`observer_inline_denial`) to report v2 and requires recording `/sys/kernel/security/lsm` order in `coverage.json` and admission evidence.

**Implementation Notes:**
Note also that `may_open()` calls DAC and `security_inode_permission` before `security_file_open`, while Landlock's file-open check runs in `file_open`. Recording exact hook order in `coverage.json` prevents subtle cross-distro drift.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -561,20 +561,23 @@
 
 Detection that reports after the fact has a window: the data is read or the packet is sent before any response runs, and a kill signal does not undo an operation already in flight (§9.5; upstream sensor documentation states the same limit [O14]). Where the observer's hook runs before the operation and can return an error, use it: evaluate `P_authorized` for enrolled origins in the hook and refuse. The fixture in §14.4 did this from a BPF LSM `file_open` program keyed by the same task-storage origin that drives attribution.
 
-That gives three outcomes per operation instead of two, each a distinct report finding:
+Inline refusal and enforcement-divergence detection are separate properties and must not be conflated. LSM hooks run in `/sys/kernel/security/lsm` order and short-circuit on the first refusal (measured on Arch in §14.5: a Landlock-denied open never reached BPF `lsm/file_open`), while `lsm/socket_connect` always runs before the `nftables` output hook on every Linux host. When BPF refuses inline before a primary boundary runs—as on Fedora (`...bpf,landlock...`) for files and on every host for `nftables`—the primary boundary never executes and the completion probe never fires, so inline refusal cannot prove that the primary boundary would have allowed the operation.
+
+Report four distinct outcomes instead of three:
 
 | Outcome | Meaning | Finding |
 |---|---|---|
-| Primary boundary refuses | Normal prevention. | Blocked attempt. |
-| Primary boundary allows, observer refuses | The mount, Landlock, seccomp, or firewall layer diverged from `P_authorized`. No effect occurred. | **Enforcement divergence**: a defect in `P_compiled` or `B_installed`. It fails qualification exactly as an escape would. |
-| Both allow, completion observed outside policy | The effect happened. | Successful violation; respond per §9.5. |
-
-Keep the completion-stage probe even where an inline refusal exists: the refusal shows what was stopped, not that nothing else got through. The positive control of §16.1 then needs a fixture switch that disables only the observer's refusal, so that the detect-only path stays exercised.
+| Primary boundary refuses before observer hook | Normal prevention (e.g., seccomp, mount absence, or Landlock when `landlock` precedes `bpf`). | Blocked attempt. |
+| Observer refuses inline, primary boundary strictly preceded it | Primary boundary (e.g., Landlock on a `landlock,...,bpf` host) allowed an out-of-policy operation that the observer stopped. | **Enforcement divergence**: a defect in `P_compiled` or `B_installed`. Fails qualification like an escape. |
+| Observer refuses inline, primary boundary runs later or order unproven | Defense-in-depth refusal (e.g., `bpf` precedes `landlock` on Fedora, or `lsm/socket_connect` before `nftables`). | **Observer inline denial**: operation prevented; does not prove primary-boundary divergence. |
+| Completion observed outside policy | The effect happened. | Successful violation; respond per §9.5. |
+
+Keep the completion-stage probe even where an inline refusal exists: the refusal shows what was stopped, not that nothing else got through. In qualification (and for divergence testing on hosts where `bpf` precedes `landlock` or for `nftables`), run a fixture mode with inline observer refusal disabled so any primary-boundary defect reaches the completion probe and triggers both positive-control detection and divergence failure.
 
 Constraints to design for from the start:
 
 - **Hook availability is a per-host fact.** A BPF LSM program can attach without error and never run when `bpf` is not in the active LSM list; check `/sys/kernel/security/lsm` at admission, not attachment success. It was active on the measured host. Distribution defaults differ, and at least one major distribution has shipped release kernels without it [O15].
-- **Hook order is a per-host fact.** LSM hooks run in list order and stop at the first refusal. Where `landlock` precedes `bpf`, an observer hook that fires for an out-of-policy object already implies Landlock allowed it; where `bpf` comes first it does not. Derive divergence from the completion probe, not from hook order.
+- **Hook order is a per-host fact.** Record `/sys/kernel/security/lsm` order at admission and bind per-hook ordering into `coverage.json`. Classify an inline refusal as `enforcement_divergence` only for hooks where the primary boundary is guaranteed to have run first; otherwise classify it as `observer_inline_denial` and verify primary-boundary parity via observe-only qualification runs.
 - **Some paths have no pre-operation hook.** By source reading of the 7.2-era kernels: stores through an existing shared mapping reach no security hook after `mmap`/`mprotect`; namespace joins and cgroup moves have no LSM hook; placement by `clone3(CLONE_INTO_CGROUP)` appears not to pass the cgroup-attach tracepoint and must be read at fork. These stay detect-only, or the primary boundary denies the operation. S06 and S07 confirm each one.
 - **The observer cannot protect itself from host root or a compromised kernel**, and published sensor threat models say so [O1]. That limit is why `hostile` exists; it is not a reason to blur `observed-native`'s stated scope.
 - **Loading needs `CAP_BPF` and `CAP_PERFMON` in the initial user namespace.** Keep that authority in the small loader of §5.2. [O7]
````

---

#### [High Impact, Low Effort] Change #3: Use fail-closed `lsm/task_alloc` for origin propagation and fix `CLONE_INTO_CGROUP` initial cgroup reading

**Current State:**
§8.2 and §8.3 rely on `tp_btf/sched_process_fork` for explicit BPF task-storage propagation (and Review 1's fixture `observer.bpf.c` calls `bpf_get_current_cgroup_id()` inside `sched_process_fork`). §8.8 notes as unverified source reading that `CLONE_INTO_CGROUP` appears not to hit `cgroup_attach_task`.

**Proposed Change:**
Make `lsm/task_alloc` the primary origin-propagation hook whenever BPF LSM is active (returning `-ENOMEM` if `BPF_MAP_TYPE_TASK_STORAGE` allocation fails so no unattributed child can ever run), retain `sched_process_fork` for audit telemetry, cover `PF_USER_WORKER` (`io_uring` `io-wq`) threads, and read the child's actual initial cgroup ID from `child->cgroups->dfl_cgrp->kn->id` via CO-RE instead of `bpf_get_current_cgroup_id()`.

**Rationale:**
- **measured [`spike_c` EXP 5a]**: Returning `-ENOMEM` from `lsm/task_alloc` caused `fork()` to fail atomically (`pid=-1, errno=12`). By contrast, `tp_btf/sched_process_fork` cannot return an error—so under memory/map pressure, the child still starts with *no* `origin_map` entry, causing every inline BPF LSM guard (`if (!o) return 0;`) to **fail open** until userspace polls the drop counter.
- **measured [`spike_c` EXP 5b]**: An `io_uring` `IOSQE_ASYNC` write spawned a `PF_USER_WORKER` (`io-wq`) thread that **fired `lsm/task_alloc=1` and completely bypassed `tp_btf/sched_process_fork=0`**. Any observer depending on `sched_process_fork` loses origin on every `io-wq` worker.
- **measured [`spike_c` EXP 2c]**: `clone3(CLONE_INTO_CGROUP)` fired `lsm/task_alloc=1`, `sched_process_fork=1`, and **`cgroup_attach_task=0`** (empirically confirming what `disposition.md` §1.3 listed as unverified source reading). Because `bpf_get_current_cgroup_id()` returns the *parent's* cgroup during fork, reading it in fork hooks records the wrong initial cgroup for every `CLONE_INTO_CGROUP` child.

**Benefits:**
- Closes the fail-open attribution race on fork under memory pressure.
- Automatically propagates sticky origin to kernel-assisted `PF_USER_WORKER` threads.
- Fixes a silent bug in initial cgroup recording for `CLONE_INTO_CGROUP` workloads.

**Trade-offs:**
- Requires `bpf` in `/sys/kernel/security/lsm` (already required for `observed-native`'s inline enforcement in §8.8); pure tracepoint fallback remains detect-only with gap latching.
- Reading `child->cgroups->dfl_cgrp->kn->id` uses CO-RE on kernel internal fields and must be covered by S06 per qualified kernel.

**Implementation Notes:**
In `lsm/task_alloc`, the child task is not yet hashed or scheduled, so `bpf_task_storage_get(&origin_map, task, po, BPF_LOCAL_STORAGE_GET_F_CREATE)` is race-free with respect to child execution. Still emit an allocation-failure counter outside the ring before returning `-ENOMEM` so userspace sees why the workload's fork was refused.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -483,7 +483,7 @@
 
 Bind these to identifiers the kernel already guarantees instead of constructing them: the pidfs inode number of a held pidfd (not reused within a boot on 64-bit kernels); the cgroup ID, credentials, exit status, and coredump status returned by `PIDFD_GET_INFO`; the cgroup's kernfs ID; and `NS_GET_ID` for namespaces, since nsfs inode numbers can be recycled. All are within the product's kernel floor, and the pidfd calls were exercised without privilege on Linux 7.2 (§14.4). PID, TID, and start time remain display context. [L13]
 
-Use explicit fork propagation in BPF task storage or an equivalent map. Do not assume automatic inheritance. Do not silently evict live origin records through an LRU map. Capacity exhaustion, insertion failure, impossible parent relations, and missing mandatory subjects create attribution gaps and trigger the required response.
+Propagate BPF task-local storage (`BPF_MAP_TYPE_TASK_STORAGE`) synchronously in `lsm/task_alloc` whenever BPF LSM is active, rather than relying only on `tp_btf/sched_process_fork`. As measured on Linux 7.2 (§14.5), `lsm/task_alloc` runs inside `copy_process()` before the child is runnable, can return `-ENOMEM` to fail-closed refuse spawning an unattributed child if origin storage allocation fails (preventing an inline LSM guard from failing open on a missing label), and also covers kernel-spawned `PF_USER_WORKER` threads such as `io_uring` `io-wq` workers—which completely bypass `sched_process_fork` (§14.5). Because `clone3(CLONE_INTO_CGROUP)` does not fire `cgroup_attach_task` (measured in §14.5) and `bpf_get_current_cgroup_id()` in fork hooks returns the *parent's* cgroup, read the child's actual initial cgroup ID directly from `child->cgroups->dfl_cgrp->kn->id` via CO-RE. Do not assume automatic inheritance, and do not silently evict live origin records through an LRU map. Where `lsm/task_alloc` is unavailable, capacity exhaustion, insertion failure, impossible parent relations, and missing mandatory subjects create attribution gaps and trigger the required response. [O2] [O16]
 
 Handle nonleader exec, thread-group changes, PID namespace remapping, PID reuse, short-lived tasks, and enrollment races. Capture current credentials/capabilities when relevant; exec-time identity is not permanent. Tetragon's published threat model illustrates the importance of validating these semantics. [O1]
 
@@ -495,7 +495,7 @@
 
 | Effect family | Candidate evidence | Critical qualification cases |
 |---|---|---|
-| Task lifetime | `sched_process_fork`, `sched_process_exec`, `sched_process_exit`; task storage; trusted launch pidfd | Fast fork-exit, threads, reparent, nonleader exec, PID reuse, missed creation. |
+| Task lifetime | `lsm/task_alloc` (fail-closed propagation + `PF_USER_WORKER`), `sched_process_fork` (audit/child cgroup), `sched_process_exec`, `sched_process_exit`; task storage; trusted launch pidfd | Fast fork-exit, threads, `PF_USER_WORKER` (`io-wq`), `CLONE_INTO_CGROUP` initial cgroup, allocation failure fail-closed, reparent, nonleader exec, PID reuse, missed creation. |
 | Cgroup departure | Cgroup attachment events, stable task state, protected management records | Move out/back, migration during fork, delegation, task outside at kill. |
 | Namespace departure | Qualified function/LSM/syscall-return observations plus resulting namespace object | `setns`, `unshare`, clone variants, namespace FD acquisition, allowed nesting versus host join. |
 | Authority changes | Credential commit/exec observations and per-event context | Per-thread changes, file capabilities, namespace root versus host authority, key/helper side effects. |
@@ -1027,7 +1027,7 @@
 
 **Question:** Is provenance stable under concurrency and object reuse?
 
-Exercise fork/exec storms within safe limits, threads, nonleader exec, double-fork/reparent, credential changes, nested PID namespaces, cgroup move-out/reentry, namespace transitions, short-lived processes, PID reuse, and cgroup/namespace identity reuse. Include unrelated control workloads with similar names and numeric IDs at different lifetimes.
+Exercise fork/exec storms within safe limits, threads, `PF_USER_WORKER` (`io-wq`) workers, `CLONE_INTO_CGROUP` initial cgroup recording, injected `lsm/task_alloc` storage failure, nonleader exec, double-fork/reparent, credential changes, nested PID namespaces, cgroup move-out/reentry, namespace transitions, short-lived processes, PID reuse, and cgroup/namespace identity reuse. Include unrelated control workloads with similar names and numeric IDs at different lifetimes.
 
 **Exit:** zero false attribution and no missing required origin in the corpus. A capacity/identity failure must become a coverage incident, never an unrelated clean task. Quantify maximum supported live lineage and evidence budgets.
 
````

---

#### [High Impact, Low Effort] Change #4: Use `SO_PEERPIDFD` and `SCM_PIDFD` + `SCM_CREDENTIALS` for race-free broker and daemon authentication

**Current State:**
§4.1 warns that peer UID alone cannot distinguish an operator client from a workload and asks to reject enrolled workload lineage without naming the kernel mechanism. §8.6 and S10 leave "stable per-message sender handles" over Unix sockets as an open qualification question.

**Proposed Change:**
Mandate `SO_PEERPIDFD` on connection setup and `SO_PASSPIDFD` + `SO_PASSCRED` (`SCM_PIDFD` + `SCM_CREDENTIALS`) per message on broker and privileged-service Unix sockets, combined with direct `BPF_MAP_TYPE_TASK_STORAGE` lookup on the received pidfd to reject operator-level requests from enrolled workload lineage. Document the post-reap kernel nuance explicitly.

**Rationale:**
- **measured [`spike_a`]**: On Linux 7.2.8 (available since Linux 6.5, well below every proposed floor), when a client sent a message over `AF_UNIX`, exited, and was fully reaped by `waitpid()` *before* the server called `recvmsg()`, both `SO_PEERPIDFD` and `SCM_PIDFD` still succeeded and returned a valid pidfd with its boot-unique `pidfs` inode number (`fstat(pidfd).st_ino`), `PIDFD_INFO_CGROUPID`, and `PIDFD_INFO_EXIT`—eliminating PID-reuse races in S10 / DEL-02.
- **measured [`spike_a`] (critical nuance)**: Once the sender was reaped, `PIDFD_GET_INFO` returned `mask=0xc` (`PIDFD_INFO_CGROUPID | PIDFD_INFO_EXIT`) and **omitted `PIDFD_INFO_CREDS`** (`ruid`/`euid` read as `0`). Therefore, a broker must capture **both** `SCM_PIDFD` (race-free birth identity and BPF `origin_map` lookup) and `SCM_CREDENTIALS` (send-time UID/GID) on every message, never relying on `PIDFD_INFO_CREDS` alone after sender exit.
- Because `BPF_MAP_TYPE_TASK_STORAGE` maps accept a **pidfd** as the userspace `bpf_map_lookup_elem` key (**source** / `observer.bpf.c` loader), the privileged admission service can check `SO_PEERPIDFD` directly against `origin_map` to deterministically block ADM-07 (an enrolled workload asking the daemon for a fresh clean run).

**Benefits:**
- Turns ADM-07 and DEL-02 from open research problems into concrete, race-free Linux 6.5+ syscalls.
- Prevents a subtle security bug where checking `info.ruid` on a reaped sender's `SCM_PIDFD` without checking `info.mask & PIDFD_INFO_CREDS` would read `0` (root!).

**Trade-offs:**
- Receiving `SCM_PIDFD` allocates an FD per message; the broker must close it promptly and bound concurrency/in-flight FDs to prevent FD exhaustion.

**Implementation Notes:**
Always check `(info.mask & PIDFD_INFO_CREDS) != 0` before reading credential fields from `struct pidfd_info`, and pair `SO_PASSPIDFD` with `SO_PASSCRED` on every broker listener.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -184,7 +184,7 @@
 
 Distinguish the operator, requesting client, workload, helper, network gateway, credential broker, observer, response controller, witness, host administrator, and remote service. The workload may fully control its code, environment-derived data, filenames, output, timing, child processes, and protocol messages. Neither the agent nor repository content can authorize a weaker policy.
 
-Peer UID alone cannot authorize operator-level requests: a caller-mapped workload shares that UID. Hide management sockets, require protected host-established client capabilities, and reject or attenuate requests from enrolled workload lineage. Dedicated supervised workload identities make this separation tractable. No service may erase existing provenance by issuing a fresh run ID.
+Peer UID alone cannot authorize operator-level requests: a caller-mapped workload shares that UID. Hide management sockets, require protected host-established client capabilities, and reject or attenuate requests from enrolled workload lineage. On Linux 6.5+, the admission service and brokers must retrieve the peer's pidfd via `SO_PEERPIDFD` (and per-message `SO_PASSPIDFD`/`SCM_PIDFD` alongside `SCM_CREDENTIALS`, since `PIDFD_INFO_CREDS` is cleared once a sender is reaped while `pidfs` inode identity and `PIDFD_INFO_CGROUPID` survive; measured in §14.5) and look up that pidfd directly in the observer's `BPF_MAP_TYPE_TASK_STORAGE` origin map to deterministically reject operator-level requests from any enrolled workload lineage. Dedicated supervised or subordinate workload identities further enforce this separation. No service may erase existing provenance by issuing a fresh run ID. [L13] [L18] [O16]
 
 The operator's policy and actual user authorization form the authority root. A prompt saying “the user approved this” is data unless the control plane authenticates that approval. A compromised management client can request only the operator-granted maximum, not arbitrary root actions.
 
@@ -545,7 +545,7 @@
 
 A broker transaction records authenticated channel/task, run/capability, canonical request hash, replay/idempotency rules, budget reservation, expiry, host/remote actor, start/completion, cancellation result, and output/effect references. Caller correlation labels remain untrusted.
 
-A connected Unix socket's initial credentials may not identify the current sender after FD transfer. Specify per-message identity and permitted delegation; qualify stable sender handles where available. Test sender exit and PID reuse before request handling, transferred connected sockets, thread semantics, and queued messages. Bind authority to a protected channel and operation, not just a bearer string or a reused numeric PID.
+A connected Unix socket's initial credentials (`SO_PEERCRED`/`SO_PEERPIDFD`) may not identify the current sender after FD transfer. Enable `SO_PASSPIDFD` and `SO_PASSCRED` on broker sockets to capture both `SCM_PIDFD` (for race-free `pidfs` inode identity, `PIDFD_INFO_CGROUPID`, and BPF `origin_map` lookup) and `SCM_CREDENTIALS` (for sender UID/GID at `sendmsg` time, since `PIDFD_GET_INFO` omits `PIDFD_INFO_CREDS` once the sender is reaped, as measured in §14.5) per message. Test sender exit and PID reuse before request handling, transferred connected sockets, thread semantics, and queued messages. Bind authority to a protected channel and operation, not just a bearer string or a reused numeric PID. [L13] [L18]
 
 Unregistered service exposure creates an attribution limitation. Temporal proximity alone is not causal proof. Strong profiles reject raw host Docker/systemd/browser/session-bus sockets and unmediated host-watched output.
 
@@ -1061,7 +1061,7 @@
 
 Use two concurrent clients and a deterministic fake remote service with an independent effect log. Exercise forged run IDs, transferred connected sockets, sender exit/PID reuse, expired caps, nested delegation, replay, delayed queues, lost replies, cancellation races, and crashes around reservation/send/commit/ack/persistence. Include work that completes after the requester exits.
 
-**Exit:** per-operation identity, monotonic attenuation, at-most-authorized spending, retained reservations for unknown outcomes, and accurate cancellation/closure. Select stable per-message sender primitives only after qualifying their exact kernel behavior.
+**Exit:** per-operation identity using `SCM_PIDFD` + `SCM_CREDENTIALS` (and `SO_PEERPIDFD` on connection setup, verified after sender exit and reaping), monotonic attenuation, at-most-authorized spending, retained reservations for unknown outcomes, and accurate cancellation/closure. [L18]
 
 ### S11 — Network and non-IP channels
 
````

---

#### [High Impact, Low Effort] Change #5: Compose `CLONE_PIDFD_AUTOKILL` with `CLONE_NEWPID` for atomic descendant teardown, and evaluate `CLONE_EMPTY_MNTNS`

**Current State:**
§7.5 states of `CLONE_PIDFD_AUTOKILL`: *"Only the directly created task is covered; descendants still need `cgroup.kill`."* Meanwhile, §7.3 cites Linux 7.1's `CLONE_EMPTY_MNTNS` only as a seccomp caveat, and §6.1 / S03 never consider using `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` to construct the sandbox mount namespace.

**Proposed Change:**
1. Specify creating the workload's PID-1 init process with `CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP` so supervisor death (`SIGKILL`) kills PID 1 and triggers kernel PID-namespace teardown (`zap_pid_ns_processes`), killing *all* descendants in the PID namespace atomically even without delegated cgroups.
2. Add Linux 7.1's `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` + `fsopen`/`fsmount`/`move_mount` to §6.1 step 7 and S03 as a cleaner alternative to cloning the host mount tree and calling `pivot_root`.

**Rationale:**
- **measured [`spike_c` EXP 2a]**: Spawning PID 1 with `CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP` succeeded on Linux 7.2.8. When the intermediate supervisor holding the pidfd was killed with `SIGKILL`, the kernel killed PID 1 and immediately zapped a sleeping grandchild holding an open pipe (`POLLHUP` received), proving full-subtree teardown without any cgroup.
- **measured [`spike_c` EXP 2b]**: `unshare(CLONE_NEWUSER | UNSHARE_EMPTY_MNTNS)` succeeded unprivileged as UID 1000, started with `0` entries in `/` (immutable empty `nullfs`), and `fsopen("tmpfs")` + `fsmount` + `move_mount` onto `/` succeeded (`errno=0`). Starting from an empty mount namespace eliminates the entire `runc` `[H2]` class of leaked/raced host mounts during `pivot_root` + `umount2(..., MNT_DETACH)`.

**Benefits:**
- Gives rootless `native` atomic all-descendant death on supervisor crash even on hosts without delegated cgroups, directly bridging Playpen's existing PID-1 init (`I` in `src/sandbox.rs`) with `CLONE_PIDFD_AUTOKILL`.
- Shrinks mount-construction attack surface and startup work (no copying of dozens of host mounts only to unmount them).

**Trade-offs:**
- `CLONE_PIDFD_AUTOKILL` on PID 1 does not replace `cgroup.kill` when descendants have escaped the PID namespace (impossible in unprivileged `native`, relevant only for `observed-native` escape response).
- Constructing a rootfs on `nullfs` with `move_mount` needs careful `uid_map`/`chdir`/`chroot` sequencing (noted in `spike_c4`, where unmapped `fsuid` returned `EOVERFLOW` on `openat` before `setresuid(0)`), which is why S03 should compare it head-to-head against Ward's `pivot_root` path.

**Implementation Notes:**
Do not attach `CLONE_PIDFD_AUTOKILL` only to Playpen's outer network child `C` while leaving `I` as a grandchild: hold the autokill pidfd directly on PID 1 (`I`) in the supervisor `P`, or have `C` exit immediately only after `I` is reaped.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -319,7 +319,7 @@
 4. Create private workspace/HOME/tmp/devices, run identities, cgroup/resource limits, network controls, and journal. No untrusted workload code is released yet.
 5. Register the run with observer and response controller. Allocate mandatory lineage state; execute a trusted end-to-end sensor readiness fixture. Establish a mandatory witness lease if requested.
 6. Create a parked trusted child **atomically in its cgroup** using `clone3(CLONE_INTO_CGROUP)` when qualified, and obtain stable task handles. A fallback is allowed only if a trusted parked stub is provably the only code that can run before placement; general `spawn()` then attach is inadequate.
-7. Construct namespaces, private mount propagation, root view, procfs, credentials, capability drop, `no_new_privs`, LSM restrictions, seccomp, stdio, and FD closure. Use the restricted child path rather than arbitrary allocator/runtime calls after clone in a multithreaded process.
+7. Construct namespaces, private mount propagation, root view (evaluating Linux 7.1's `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` with `fsopen`/`fsmount`/`move_mount` alongside `pivot_root` so the workload never inherits a cloned host mount tree and mount-race exposure `[H2]` is structurally eliminated), procfs, credentials, capability drop, `no_new_privs`, LSM restrictions, seccomp, stdio, and FD closure. Use the restricted child path rather than arbitrary allocator/runtime calls after clone in a multithreaded process. [L14] [H2]
 8. Independently verify effective setup using held handles and acknowledgements. Bind observer epoch, backend hashes, kernel capabilities, object identities, and policy digest into a launch record.
 9. Release the workload. Observe exec success through a qualified kernel event or equivalent trusted execution handshake. An application-authored “ready” string is not proof that enforcement was installed.
 10. If acknowledgement is lost, report startup uncertainty; initiate cleanup. Never convert missing evidence into “nothing ran.”
@@ -437,7 +437,7 @@
 
 Background descendants belong to the command until closure. If the foreground command exits, close its registered delegated work and terminate remaining workload tasks according to policy; do not redefine them as unrelated because their PPID changed.
 
-Tie the workload's lifetime to the supervisor in the kernel. `PR_SET_PDEATHSIG`, which Playpen uses today [P1], is cleared by credential changes and follows the creating thread, not the process. `clone3` with `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, and `CLONE_AUTOREAP` kills the child when the pidfd is closed, including when the supervisor itself is killed; measured on Linux 7.2 (§14.4). The combination is strict: the kernel rejected it without `CLONE_AUTOREAP`, with a non-zero exit signal, and, unprivileged, without `CLONE_NNP`. Because the child is auto-reaped, `waitpid` returns `ECHILD`; take the exit status from `PIDFD_GET_INFO`. Only the directly created task is covered; descendants still need `cgroup.kill`. [L13] [L14]
+Tie the workload's lifetime to the supervisor in the kernel. `PR_SET_PDEATHSIG`, which Playpen uses today [P1], is cleared by credential changes and follows the creating thread, not the process. `clone3` with `CLONE_NEWPID`, `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, and `CLONE_AUTOREAP` kills the child when the pidfd is closed, including when the supervisor itself is killed; measured on Linux 7.2 (§14.4, §14.5). The combination is strict: the kernel rejected it without `CLONE_AUTOREAP`, with a non-zero exit signal, and, unprivileged, without `CLONE_NNP`. Because the child is auto-reaped, `waitpid` returns `ECHILD`; wait via `poll()` on the pidfd and take the exit status from `PIDFD_GET_INFO`. Crucially, when the directly created task is PID 1 of a new PID namespace (`CLONE_NEWPID`), killing it on pidfd close triggers kernel PID-namespace teardown (`zap_pid_ns_processes`) and terminates **all descendants inside the PID namespace atomically** (measured in §14.5), even when delegated cgroups are absent; `cgroup.kill` remains required for cgroup-level accounting and any process outside that PID namespace. [L13] [L14]
 
 ### 7.6 Environment and terminal
 
@@ -1003,7 +1003,7 @@
 
 **Question:** Can any untrusted instruction run before placement, restrictions, and observation?
 
-Inject failure/death at every launch transition. Test creator-thread death while the process survives, occupied/replaced FDs, stalled handshakes, lost acknowledgements, exec failure, `clone3` denial, and namespace/mount setup failures. Use a first-instruction sentinel with an external observer to detect premature release. Run Ward's raw-child source/object/consumer/cross-build checks before and after extraction.
+Inject failure/death at every launch transition. Test creator-thread death while the process survives, `SIGKILL` of the supervisor with `CLONE_NEWPID | CLONE_PIDFD_AUTOKILL` holding PID 1 plus live grandchildren, `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` rootfs assembly versus `pivot_root`, occupied/replaced FDs, stalled handshakes, lost acknowledgements, exec failure, `clone3` denial, and namespace/mount setup failures. Use a first-instruction sentinel with an external observer to detect premature release. Run Ward's raw-child source/object/consumer/cross-build checks before and after extraction.
 
 **Exit:** no premature untrusted execution, correct startup uncertainty, and verified resource cleanup. Choose the Ward-derived launcher, a mature runtime adapter, or a smaller trusted helper based on this evidence.
 
````

---

#### [High Impact, Low Effort] Change #6: Close the ID-mapped `overlay` SUID-operator escalation hole, resolve the hard-link contradiction, and bound the §8.1 superblock predicate

**Current State:**
§7.1 describes the ID-mapped `overlay` arrangement without requiring `MS_NOSUID | MS_NODEV` on `upperdir` or the overlay mount, and without reconciling its read semantics with §7.2's hard-link claim. §8.1 proposes a superblock-scoped write predicate (`s_dev`) as an unproven candidate. §10.4 mentions "explicit executable bits" without requiring unconditional SUID/SGID stripping.

**Proposed Change:**
1. Mandate `MS_NOSUID | MS_NODEV` on **both** `upperdir`'s backing mount and the overlay mount, keep unmapped `upperdir` hidden and `0700`, and unconditionally strip `S_ISUID`/`S_ISGID` (`06000`) and `security.capability` xattrs during artifact promotion (§10.4).
2. Explicitly reconcile the hard-link read contract: ID-mapped `overlay` translates operator UID to workload UID across the tree, so a pre-existing hard link inside the repo pointing to an external `0600` operator file *is readable* through the ID-mapped overlay (unlike `copy`/`snapshot` under a subordinate ID).
3. Record the measured overlayfs copy-up constraint on §8.1's superblock predicate: a merged-only `s_dev` guard breaks copy-up with `EACCES`, so the predicate is sound **only** when `upperdir` lives on a dedicated per-run superblock (per-run `tmpfs` with `size=` cap or per-run loopback filesystem—never host ext4/xfs/btrfs) and both `MERGED` and `UPPER` are in the run's allowed write-superblock set.

**Rationale:**
- **measured [`spike_c2` TEST 2]**: An unprivileged UID 1000 inside an overlay called `fchmod(fd, 04755)` on a file it created; `fchmod` succeeded (`rc=0`), and host `lstat("/ou/upper/suid_bin")` showed `owner=1000:1000 mode=4755 S_ISUID=1`. Combined with Review 1's 7.3 ID-mapped overlay—where newly created files in `upperdir` are owned by the **host operator** (`13-idmapped-overlay-7.3/output.txt` line 208)—an untrusted subordinate-ID workload can mint an **operator-owned SUID executable** on the host unless `MS_NOSUID` and promotion stripping block it.
- **measured [`spike_c` EXP 4a & 4b]**: A single copy-up `open("/ovl_mrg/ex1.txt", O_WRONLY | O_APPEND)` fired `lsm/file_open` **four times** under the workload's task origin: `MERGED` (`0x4018002`), `UPPER` (`0x24018002`, `FMODE_BACKING`), `LOWER` read (`0x4008001`), and `UPPER` (`0x25018002`, `FMODE_BACKING`). When BPF LSM allowed writes only on `MERGED`, copy-up failed with `EACCES` (EXP 4b). If `upperdir` is placed on host ext4/btrfs/xfs (e.g., to avoid OOMing RAM `tmpfs` on a multi-GB Rust `target/` build), whitelisting `UPPER`'s superblock would permit writes to the *entire host filesystem*!

**Benefits:**
- Closes a concrete local privilege-escalation vector (subordinate UID -> host operator via SUID binary in `upperdir` or promoted output).
- Prevents an implementer from building a broken merged-only superblock LSM guard or an unsafe host-ext4 `upperdir` superblock allowlist.
- Removes a quiet contradiction between §7.1 and §7.2 on hard-link confidentiality.

**Trade-offs:**
- Supporting multi-gigabyte builds under `observed-native`'s superblock predicate requires a per-run loopback/disk-backed superblock (or falling back to inode/mount-scoped rules) rather than a plain directory on host ext4.

**Implementation Notes:**
Note from EXP 4a that `fexit/vfs_write` fired only once on `MERGED` (because `ovl_write_iter` calls `vfs_iocb_iter_write`), whereas `lsm/file_open` fired on `MERGED`, `UPPER`, and `LOWER`. Also ensure `upperdir` tmpfs always carries an explicit `size=` mount option to prevent RAM exhaustion.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -359,7 +359,7 @@
 | Subordinate-ID, rootless | Linux 7.3 and later: works through an ID-mapped view of the overlay. Measured in a guest on 7.3.5: the workload read `0600` files, entered `0700` directories, and modified, created, and deleted through the view; copied-up and new files were owned by the operator on the host; the operator's files outside the tree and the operator's processes were refused. Linux 7.2: not usable; the workload saw only "other" permission bits, could write nothing, and the ID-mapping was refused. | Works. Measured on 7.2: the supervisor stage copied the tree and handed it to the workload's ID. |
 | Dedicated principal via installed service | The same mechanism. Untested. | Works. |
 
-The ID-mapped arrangement has its own obligations. The supervisor stage mounts the overlay and creates the mapped view while it still holds namespace capabilities over the operator's ID, so that stage is trusted and must finish and drop to the workload ID before release. The upper directory must be given to the operator's ID before mounting, or the workspace root is not writable. Whiteouts and the overlay work directory stay owned by the supervisor's subordinate ID and are reaped through the mapping. And the workload reads everything in the tree regardless of mode bits, so operator-private files inside the tree are excluded by policy (mount masking or Landlock), not by permissions. [L17]
+The ID-mapped arrangement has its own obligations. The supervisor stage mounts the overlay and creates the mapped view while it still holds namespace capabilities over the operator's ID, so that stage is trusted and must finish and drop to the workload ID before release. The upper directory must be given to the operator's ID before mounting, or the workspace root is not writable. Whiteouts and the overlay work directory stay owned by the supervisor's subordinate ID and are reaped through the mapping. Three security and storage constraints are mandatory: (1) **Prevent SUID-operator creation:** as measured on Linux 7.2 (§14.5), an unprivileged workload inside an overlay can `chmod 04755` a newly created file and persist `S_ISUID` into `upperdir`; in an ID-mapped overlay that file is owned by the host operator, so BOTH the `upperdir` backing mount and the overlay mount MUST carry `MS_NOSUID | MS_NODEV`, the unmapped `upperdir` must be hidden before release and kept `0700` to the operator/supervisor, and promotion (§10.4) must strip `S_ISUID`/`S_ISGID` (`06000`) and capability xattrs; (2) **Hard-link read scope:** because the ID-mapping translates operator UID to workload UID across the whole tree, operator-private files inside the tree—*including pre-existing hard links inside the tree pointing to `0600` operator files outside it*—remain readable through the ID-mapped view, unlike `copy`/`snapshot` under a subordinate ID, so exclude private files by mount masking or Landlock and require `copy`/`snapshot` when hard-link confidentiality is mandatory; (3) **Upper-layer backing store:** a RAM-backed `tmpfs` upper layer must carry an explicit `size=` cap and is unsuitable for multi-gigabyte builds (e.g., Rust `target/`), whereas a disk-backed `upperdir` requires dedicated per-run filesystem isolation (e.g., loopback image or quota-bounded private store) if the observer relies on superblock-scoped write predicates (§8.1). [L17]
 
 Do not make a read-only bind of the entire host filesystem the high-assurance default. Read-only secrets are still readable, and host-writable runtimes can change during execution. Explicit toolchain profiles may choose broader host reads, but must state the resulting confidentiality and reproducibility scope.
 
@@ -473,7 +473,7 @@
 
 Distinguish pathname permissions from object/content identity requirements. A hard link within a pathname-allowed live directory may be allowed by that weak policy while violating intended confidentiality. Prevent this ambiguity through private materialization or explicit object policy; do not invent a stronger policy after the event.
 
-A candidate simplification, unproven: when every writable location a run is given lives on a filesystem created for that run (the overlay or copy workspace, private `/tmp`, private HOME), "outside the writable domain" becomes a comparison of the written file's superblock against a small per-run set, evaluated in the kernel without reconstructing a path. The three overlay layers had distinct device IDs in §14.4, and that fixture's sensor already keyed its target by device and inode. This would take path reconstruction out of the write-side predicate and make hard-link and rename aliases irrelevant to it. It does not help reads or `live` grants; hooks on a stacked filesystem can fire for both the overlay and its backing file; and device numbers are reused across mounts. Treat it as an S07 experiment before relying on it.
+A candidate simplification, now partially tested on Linux 7.2 (§14.5): when every writable location a run is given lives on a dedicated filesystem created for that run (the overlay merged mount plus a dedicated per-run `upperdir` superblock, private `/tmp`, private HOME), "outside the writable domain" becomes a comparison of the written file's superblock (`s_dev` paired with superblock pointer/mount generation) against a small per-run set, evaluated in the kernel without reconstructing a path. Spike §14.5 exposed a decisive constraint for overlayfs: a single copy-up `open(O_WRONLY)` fires `lsm/file_open` four times under the workload's task origin (`MERGED`, `UPPER` with `FMODE_BACKING`, `LOWER` read, and `UPPER` with `FMODE_BACKING`), and allowing writes on `MERGED` alone breaks copy-up with `EACCES`. Therefore the superblock predicate is **sound only if `upperdir` itself resides on a dedicated per-run superblock** (such as a per-run `tmpfs` or loopback filesystem, never a directory on host ext4/xfs/btrfs) and the allowed write superblock set includes both `MERGED` and that dedicated `UPPER` superblock. It does not solve read-side confidentiality or `live` grants; complete S07 before relying on it.
 
 ### 8.2 Sticky origin, separate from current membership
 
@@ -727,7 +727,7 @@
 - Quiesced/sealed producers and bytes copied into protected staging before hashing, scanning, or promotion. A held FD or old manifest hash does not freeze file contents.
 - Held authorized destination objects; no guest-selected arbitrary host path.
 - Traversal/symlink/hardlink/special-file rejection according to a documented policy.
-- Explicit executable bits, ownership, xattrs, timestamps, sparse extents, duplicate names, case-folding, and non-UTF8 handling.
+- Explicit executable bits (unconditionally stripping `S_ISUID`/`S_ISGID` mode bits `06000` and `security.capability` xattrs), ownership, xattrs, timestamps, sparse extents, duplicate names, case-folding, and non-UTF8 handling.
 - Bounded copies, conflict detection against concurrent user edits, and atomic replacement where applicable.
 - Recorded provenance and deliberate handling of hooks, IDE tasks, shell startup files, package scripts, and shared caches.
 
````

---

### High Impact, High Effort

#### [High Impact, High Effort] Change #7: Specify the unified rootless namespace topology so `pasta`, `--pass-broker`, and subordinate-ID actually compose

**Current State:**
§3.2 omits Playpen's shipped `--pass-broker` (`src/broker.rs`), §7.4 says to requalify the network gate under new launch/identity arrangements without specifying the namespace topology, and §19.1's First Shippable Slice combines subordinate-ID, `overlay`, the existing `pasta` network gate, and "the existing pass broker" as if they compose without redesign.

**Proposed Change:**
1. Document `--pass-broker` (`src/broker.rs`) in §3.2 and note its current `SO_PEERCRED == getuid()` and `0700`/`0600` assumptions.
2. Specify a **split two-user-namespace rootless topology** in §7.4: the network supervisor (`C`) owns a caller-mapped `userns_net` (`0 -> caller`) + `netns_C`, loads `nftables`, runs `dns_stub`, and attaches `pasta` unchanged; the filesystem/workload supervisor (`I`/`X`) runs in a **sibling** `userns_wl` mapped via `newuidmap` (`subuid` + operator ID where needed for ID-mapped overlay) and joins `netns_C` via `setns(netns_fd, CLONE_NEWNET)`.
3. Update `--pass-broker` (and `--expose`/`--display` documentation) to authenticate the run's allocated subordinate UID (via per-run bind-mounted socket + run-UID peer check + `SO_PEERPIDFD`, or a pre-connected `socketpair` FD passed across launch), and reflect both in §19.1's First Shippable Slice.

**Rationale:**
- **measured [`spike_c4`]**: Running `pasta` as operator UID 1000 against a user+net namespace mapped as in Review 1's `idov.c` (`0 -> 100000; 65536 -> 1000`) or `0 -> 100000` alone **exited `1` and refused to attach** (both when the target process called `setresuid(0)` and when it stayed at UID 1000). Mapping `0 -> 1000; 1 -> 100000` exited `0` (succeeded). Putting `pasta`'s `netns_C` in a caller-mapped `userns_net` and having the sibling `userns_wl` join `netns_C` solves this cleanly *and* guarantees that even the privileged mount-setup stage inside `userns_wl` has **zero `CAP_NET_ADMIN`** over `netns_C`!
- **source (`src/broker.rs:244,807-820,1979-1995`)**: Today's `--pass-broker` creates a `0700` directory and `0600` socket owned by `getuid()` and explicitly refuses any connection where `PeerCredentials.uid() != getuid().as_raw()` with `"peer-refused"`. Without updating `src/broker.rs`, the First Shippable Slice's subordinate-ID default immediately breaks `--pass-broker`.

**Benefits:**
- Eliminates a guaranteed Day-1 integration blocker when building WP3 / First Shippable Slice.
- Strictly strengthens security: `userns_wl`'s mount-setup stage cannot tamper with `nftables` or routes in `netns_C`.
- Preserves Playpen's existing `pasta`, `nft_readback`, `dns_stub`, and `--pass-broker` machinery without rewriting `pasta`.

**Trade-offs:**
- Requires passing `netns_C`'s FD from `C` to the `userns_wl` child (or unsharing `userns_wl` from `P` while `C` sends `netns_C` FD over an `SCM_RIGHTS` control socket) and closing it before workload release.
- `--display` (X11/Wayland) and `--expose "$SSH_AUTH_SOCK"` host sockets owned `0600` by the operator also fail for a subordinate-ID workload unless bridged by a host proxy/relay or run under explicit caller-mapped identity; document that boundary clearly.

**Implementation Notes:**
In `src/sandbox.rs`, `P` forks `C` (creates `userns_net` `0 -> caller` + `netns_C`, loads `nftables`, starts `D`, sends `netns_C` FD to `P`, `P` attaches `pasta` to `C`), and `P` separately spawns `I` (PID 1) via `clone3(CLONE_NEWUSER | CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP | CLONE_INTO_CGROUP)`, maps `I` via `newuidmap`, has `I` `setns(netns_fd)` and build mounts, then drops to `wl_uid`. Note `CLONE_NNP` does not block `newuidmap` because `P` (not `I`) invokes `newuidmap`.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -156,6 +156,7 @@
 - The network supervisor separates firewall authority from the workload and completes setup/readback before release.
 - Existing controls include namespace isolation, explicit IP/port/protocol grants, no forwarding DNS, protected pass/report paths, pass revocation, kernel expiry/first-drop behavior, watchdogs, and careful terminal/signal handling. [P1] [P7]
 - Workload Landlock currently handles host Unix socket access and related rename/link behavior. It **deliberately leaves ordinary files, directories, and devices unrestricted**. There is no general workload seccomp installation or cgroup resource-control subsystem in the inspected path. [P2] [P1]
+- `--pass-broker` (`src/broker.rs`) already provides a real host-side Hallpass spend broker over a private Unix socket (`0700` dir, `0600` socket), currently authenticating peers by matching `SO_PEERCRED` UID against the caller's UID. Switching workloads to a subordinate UID breaks this check unless updated to authenticate the run's allocated subordinate UID (and/or `SO_PEERPIDFD` / pre-connected descriptors). [P11]
 - Reports already distinguish refusal, startup uncertainty, child exit, and unknown drop assertions. Preserve these distinctions. [P3]
 - `--events-fd` is a nonblocking, best-effort UI stream that closes on a failed write or an oversized record. It must not become the authoritative escape journal without a new delivery contract. [P4]
 - `playpen.plan.v1` binds specified launch/network fields, not the full environment or executable contents. The current environment is inherited. Richer sandbox identity needs a new version, not a silent reinterpretation of old digests. [P5] [P7]
@@ -406,6 +407,8 @@
 ### 7.4 Network
 
 Preserve the existing literal IP/port/protocol firewall, IPv4/IPv6 parity, offline routing for denial counting, DNS stub semantics, deadlines, revocation, and first-drop tripwire. Requalify them under new launch/identity arrangements. [P1] [P6] [P7]
+
+**Rootless namespace topology for `pasta`, `--pass-broker`, and subordinate-ID.** As measured on Linux 7.2 (§14.5), `pasta` exits with an error whenever it tries to attach as the caller UID to a user namespace whose UID `0` is mapped to a subordinate UID (as in §14.4's ID-mapped overlay probe), and succeeds only when the caller UID maps to UID `0` of the network user namespace. Rather than conflating network ownership and workload identity in one user namespace, split them explicitly: the network supervisor (`C`) owns a caller-mapped `userns_net` (`0 -> caller`) + `netns_C`, loads `nftables`, runs `dns_stub`, and accepts `pasta` without change; the filesystem/workload supervisor (`I`/`X`) runs in a **sibling** `userns_wl` mapped via `newuidmap` (`subuid` + operator ID where ID-mapped overlay is needed) and joins `netns_C` via `setns(netns_fd, CLONE_NEWNET)`. Because `userns_wl` does not own `netns_C`, even the privileged mount-setup stage inside `userns_wl` holds zero `CAP_NET_ADMIN` over the firewall. Likewise, update `--pass-broker` (`src/broker.rs`), `--expose`, and `--display` contracts for subordinate-ID workloads: host sockets created `0700`/`0600` by the caller UID and checked against `getuid()` reject subordinate-ID peers unless explicitly provisioned for the run's allocated subordinate UID (e.g., per-run private bind mount + run-UID peer check + `SO_PEERPIDFD`, or a pre-connected `socketpair` FD passed across launch). [P1] [P11]
 
 Required additions:
 
@@ -1400,7 +1403,7 @@
 
 **First shippable slice.** The table is a dependency order, not a release plan, and nothing in it is usable before WP5. Define the first releases as the smallest profiles whose claims can be fully qualified:
 
-1. Rootless `native`: private mount view, a subordinate-ID workload identity, Landlock file rights at the floor ABI, a seccomp baseline, delegated cgroup limits, kill-on-supervisor-death, crash-handler control, `overlay` and `copy` workspaces, and the existing network gate. No installed service, no observer, and no broker beyond the existing pass broker. Its report says `observation: self diagnostics` and claims prevention only.
+1. Rootless `native`: split network/workload user namespaces so `pasta` and `--pass-broker` compose cleanly with a disjoint per-run subordinate-ID workload identity (§7.2, §7.4), private mount view with minimal read-only toolchain closure (§7.1), Landlock file rights, a seccomp baseline (including `socket()` family allowlisting), delegated cgroup limits, `CLONE_NEWPID | CLONE_PIDFD_AUTOKILL` kill-on-supervisor-death, crash-handler control, `overlay` (with `MS_NOSUID|MS_NODEV`) and `copy` workspaces, and the existing network gate. No installed service, no observer, and no broker beyond the subordinate-ID-updated pass broker. Its report says `observation: self diagnostics` and claims prevention only.
 2. Rootless `hostile` preview: the reduced S16 slice of §11.1, labelled experimental, with outer-boundary network evidence only.
 3. `observed-native`: the installed loader and the minimal sensor of §8.7–§8.8, admitted effect class by effect class as `coverage.json` rows pass their positive controls.
 
````

---

#### [High Impact, High Effort] Change #8: Add a disjoint per-run subordinate-ID allocator and lock registry to prevent cross-run and Podman/Docker UID collisions

**Current State:**
§7.2 makes subordinate-ID via `/etc/subuid` the default for `native` and for the hostile VMM, but specifies no UID allocation, concurrency isolation, or collision-avoidance design (Review 1's spikes mapped the entire `100000:65536` block and ran workloads at `100000` or `101000`). §9.6 requires waiting for cleanup before UID reuse without explaining how rootless runs enforce that.

**Proposed Change:**
Require allocating a disjoint **2-UID / 2-GID slice** (`sup_uid`, `wl_uid`) per active run via an `flock`-backed slot directory under `$XDG_RUNTIME_DIR/playpen/subuid-slots/`, allocating downward from the top of the user's `/etc/subuid` range (or an explicitly configured Playpen-dedicated `/etc/subuid` block) to stay away from low container-runtime UIDs (`100000+`), holding the slot lock until verified task exit and workspace reaping, and quarantining any slot whose run ends with unverified closure. Also note that `newgidmap` unlocks `setgroups(0, NULL)` to drop host supplementary groups (like `docker`), closing the single-ID limitation documented in `docs/DESIGN.md`.

**Rationale:**
- **Security (cross-run & host-container interference)**: On ordinary developer workstations, `/etc/subuid` assigns `bob:100000:65536`, which rootless Podman, rootless Docker, and Buildah *also* use—mapping container root (`0`) to host UID `100000` and container user `1000` to `101000`. Running a Playpen workload or VMM at UID `100000` gives an untrusted workload **same-UID authority over running rootless Podman/Docker containers** (and over any concurrent Playpen run—e.g., parallel agent subcommands or Ward reproducers!).
- Mapping only 2 UIDs per run (instead of all 65,536) allows up to 32,768 concurrently isolated runs with disjoint host UIDs inside a single standard `/etc/subuid` entry and makes §9.6's no-reuse-until-cleanup invariant enforceable rootlessly via `flock`.

**Benefits:**
- Isolates concurrent Playpen runs (agents, parallel tests, Ward pipelines) from one another at the host-UID level.
- Minimizes collision risk with rootless Podman/Docker containers sharing `/etc/subuid`.
- Turns §9.6's UID-reuse prohibition into a concrete, crash-safe rootless mechanism (`flock` + persistent quarantine marker for unverified closures).

**Trade-offs:**
- Still cannot *guarantee* zero overlap with a container engine that maps all 65,536 IDs if a container inside Podman happens to run as UID 65534; documenting an optional dedicated Playpen `/etc/subuid` block solves that completely for hardened workstations.
- Workloads that require multiple internal UIDs (e.g., `apt`/`dpkg` dropping to `_apt`) need a larger opt-in slice (e.g., 64 or 1024 IDs), not the 2-ID default.

**Implementation Notes:**
Parse `/etc/subuid` and `/etc/subgid` using the exact rules `newuidmap`/`newgidmap` enforce (matching username or numeric UID); require identical slot offsets in both files or explicit separate slot tracking. Ensure the supervisor drops supplementary groups with `setgroups(0, NULL)` before `setresuid(wl_uid, ...)`.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -381,7 +381,9 @@
 
 Create separate PID, mount, network, IPC, UTS, and appropriate user/cgroup namespaces; qualify exactly which matter to each profile. A cgroup namespace changes the view of resource hierarchy; it is not itself a security identity.
 
-Give the workload an identity distinct from the operator's wherever the threat includes same-user interference, and do not wait for the installed service to get one. Three arrangements exist. **Caller-mapped** (today's Playpen: namespace root is the caller's own UID) keeps every discretionary permission the caller has; in the measured control the workload read an operator-only file, wrote to it through a hard link, and signalled the supervisor. **Subordinate-ID** maps the workload onto the caller's `/etc/subuid` range through `newuidmap`; the same probe was refused each of those operations and appeared to the host and to `SO_PEERCRED` as a different UID, with nothing installed beyond the distribution's own mapping helper (§14.4). **Dedicated host principal** is allocated by the installed service, and is required when the observer must be protected from a UID the operator's session can also become. Make subordinate-ID the default for `native` and for the VMM of the hostile backend. With an `overlay` workspace it needs Linux 7.3; below that, pair it with `copy` or `snapshot` (§7.1). Keep caller-mapped as an explicit, reported choice. Qualify the costs: the supervisor stage must have the caller's own ID mapped as well in order to reach the caller's files, so it is trusted and must drop to the workload ID before release; what the workload creates is owned by an ID the operator cannot manage directly, so workspaces are created and reaped through the same mapping; hosts without a subordinate range, or with unprivileged user namespaces restricted, must refuse and not fall back; group-restricted devices such as `/dev/kvm` on some distributions are unreachable from the range. A caller-mapped user namespace alone does not protect a trusted observer from all authority of the same host user. Protect helpers, sockets, keys, and configuration with separate credentials and a qualified LSM domain where required. [W8]
+Give the workload an identity distinct from the operator's wherever the threat includes same-user interference, and do not wait for the installed service to get one. Three arrangements exist. **Caller-mapped** (today's Playpen: namespace root is the caller's own UID) keeps every discretionary permission the caller has; in the measured control the workload read an operator-only file, wrote to it through a hard link, and signalled the supervisor. **Subordinate-ID** maps the workload onto the caller's `/etc/subuid` range through `newuidmap`/`newgidmap` (which also unlocks `setgroups(0, NULL)` to drop host supplementary groups such as `docker`, closing a gap in caller-mapped single-ID namespaces [P7]); the same probe was refused each of those operations and appeared to the host and to `SO_PEERCRED` as a different UID, with nothing installed beyond the distribution's own mapping helper (§14.4). **Dedicated host principal** is allocated by the installed service, and is required when the observer must be protected from a UID the operator's session can also become. Make subordinate-ID the default for `native`, and for the VMM of `hostile` where `/dev/kvm` access permits it (§11.1). With an `overlay` workspace it needs Linux 7.3; below that, pair it with `copy` or `snapshot` (§7.1). Keep caller-mapped as an explicit, reported choice.
+
+**Per-run subordinate-ID isolation and container-runtime collision avoidance.** Never map the caller's entire 65,536-ID `/etc/subuid` block into a run or reuse the base offset (`100000`) across concurrent runs: doing so lets parallel Playpen runs interfere with each other and gives an untrusted workload the exact host UID (`100000`) of root inside any running rootless Podman or Docker container owned by the operator. Instead, allocate a disjoint **2-ID slice** (`sup_uid`, `wl_uid`, plus `sup_gid`/`wl_gid`) per active run using an `flock`-backed slot directory under `$XDG_RUNTIME_DIR/playpen/subuid-slots/` (allocating downward from the top of the user's subuid range, or from an explicitly configured Playpen-dedicated `/etc/subuid` block, to avoid low container-runtime UIDs), hold the slot lock until verified task termination and workspace reaping (§9.6), and refuse launch if no free slot exists. Qualify the remaining costs: the supervisor stage must have the caller's own ID mapped in order to build an ID-mapped overlay, so it is trusted and must drop to `wl_uid` with an empty bounding set before release; non-ID-mapped workload files are owned by `wl_uid` and must be reaped through the mapping before releasing the slot; hosts without a subordinate range, or with unprivileged user namespaces restricted, must refuse and not fall back; group-restricted devices such as `/dev/kvm` on some distributions are unreachable from a subordinate ID (§11.1). A caller-mapped user namespace alone does not protect a trusted observer from all authority of the same host user. Protect helpers, sockets, keys, and configuration with separate credentials and a qualified LSM domain where required. [W8]
 
 Drop supplementary groups and all unnecessary permitted/effective/inheritable/ambient/bounding capabilities; set `no_new_privs`; prevent privilege acquisition through executable metadata. Scope ptrace, `process_vm_*`, `pidfd_getfd`, `/proc/*/mem`, signals, keys, IPC, and host process discovery. Keep observer/control-plane FDs out of the workload.
 
@@ -690,7 +692,7 @@
 
 ### 9.6 Recovery and reuse
 
-On service restart, reconcile unfinished runs and resources. Preserve unknown intervals. UID, cgroup, namespace, workspace, socket, and VM reuse must wait for revocation and cleanup; stale identifiers must not acquire authority over a new run. A reboot creates a new boot identity. A previous run lacking the durable closure evidence required by its profile remains incomplete; reboot does not invent an ending for it. Locally durable closure remains sufficient for profiles that did not require an external witness.
+On service restart, reconcile unfinished runs and resources. Preserve unknown intervals. UID (including rootless subordinate-ID slot locks from §7.2), cgroup, namespace, workspace, socket, and VM reuse must wait for verified revocation, task termination, and workspace reaping; stale identifiers must not acquire authority over a new run, and an unverified-closure run must quarantine its UID slot until reconciled or rebooted. A reboot creates a new boot identity. A previous run lacking the durable closure evidence required by its profile remains incomplete; reboot does not invent an ending for it. Locally durable closure remains sufficient for profiles that did not require an external witness.
 
 Observer restart must not reset surviving tasks to a clean origin. Recover maps only with trusted boot/run/epoch continuity. Enumerating current cgroup members cannot rediscover every escaped task. If lineage is lost, retain uncertainty and isolate an independently encompassing boundary. Confirming all tasks dead after such a loss requires an encompassing VM/worker shutdown or equivalent evidence, not just an empty original cgroup.
 
````

---

#### [High Impact, High Effort] Change #9: Expand the BPF observer's file-effect hook inventory, read-side confidentiality plan, and two-tier policy compilation

**Current State:**
§8.7 emphasizes that the §14.4 fixture took four programs and ~100 lines of BPF (`vfs_write`), §8.3 lists `File effects` generically without naming the missing hooks or read-side confidentiality, and §8.8 says *"evaluate `P_authorized` for enrolled origins in the hook and refuse"* without specifying how rich semantic policies fit within BPF verifier and path-resolution limits or addressing host-wide `fexit/vfs_write` overhead.

**Proposed Change:**
1. Expand §8.3 and §8.7 with the concrete VFS write-completion hook family needed beyond `vfs_write` (`vfs_writev`, `vfs_copy_file_range`, `do_splice`, `do_truncate`, metadata mutations `vfs_unlink`/`vfs_rename`/`vfs_link`/`chmod`/`setxattr`, `lsm/file_permission` for `io_uring`/pre-write, and `lsm/mmap_file` for `PROT_WRITE|MAP_SHARED`), plus explicit read-side confidentiality checks (`lsm/file_open` + `lsm/file_permission` against allowed/sensitive-inode policy).
2. Specify a **two-tier policy architecture** for the observer: the *independent reference interpreter* (§8.1) compiles a compact, bounded in-kernel BPF map predicate (superblock/mount/inode/sensitive-inode sets, CIDR/port/socket-family maps, cgroup IDs, `PF_DUMPCORE`) for inline refusal and fast filtering, while the userspace evaluator performs full semantic evaluation and preserves unknowns.
3. Require S07/S20 to measure system-wide overhead of global `fexit/vfs_*` trampolines on unrelated host processes and attach/detach high-frequency completion probes only while at least one observed run is active.

**Rationale:**
- **measured [`spike_c` EXP 3 & EXP 5b, `spike_c2` T5a, `spike_c3` T4a]**: On a shared sentinel file (ground-truth contents verified on disk as `'W2W3CFRDSPLCMMAP'`), **six of seven** standard write paths (`writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, `mmap` store) plus `io_uring` `IORING_OP_WRITE` **completely bypassed `fexit/vfs_write`** (`0` hits!). Rust, Go, Node/libuv, Python, and glibc stdio all routinely use `writev`/`pwritev2`/`copy_file_range`/`ftruncate`. Conversely, `fexit/vfs_writev`, `fexit/vfs_copy_file_range`, `fexit/do_splice`, `fexit/do_truncate`, `lsm/mmap_file`, and `lsm/file_permission` (which caught `io_uring` on `PF_USER_WORKER`) all attached cleanly on Linux 7.2.8.
- **Security (read-side exfiltration)**: An agent exfiltrating `~/.ssh/id_rsa` or `~/.aws/credentials` via stdout or an approved endpoint only needs an unauthorized *read*, not a write. Neither `vfs_write` nor Change #16's superblock write predicate addresses reads.
- **Feasibility & performance**: Full `P_authorized` (arbitrary path prefixes, overlay mounts, capabilities) cannot be evaluated directly in eBPF because `bpf_d_path` has fixed buffer limits, resolves relative to `init_mnt_ns`, and fails on unlinked/stacked files. And attaching `fexit/vfs_write` globally intercepts every `write()` on the entire host machine, including unrelated IDE/browser/database I/O.

**Benefits:**
- Sets an honest, complete engineering scope for S07 and WP5 instead of underestimating sensor complexity from a 100-line `vfs_write` prototype.
- Closes trivial `writev`/`splice`/`ftruncate` observer bypasses before architecture freeze.
- Prevents the privileged service from degrading unrelated host workloads when no observed run is active.

**Trade-offs:**
- More kernel internal hooks (`vfs_writev`, `do_splice`, `do_truncate`, `vfs_copy_file_range`) means larger BTF/CO-RE qualification surface across kernel upgrades.
- Two-tier compilation requires differential tests confirming that the in-kernel BPF predicate never silently permits what `P_authorized` denies on inline-refused classes and never false-positive breaks legitimate workloads.

**Implementation Notes:**
In `S07`, also test `sendfile(2)` (which routes through `do_splice_direct` / `splice_file_to_pipe` depending on kernel version) and `fallocate(2)` (`vfs_fallocate`) alongside `do_splice` and `do_truncate`. Keep high-frequency completion probes unloaded or detached when `active_observed_runs == 0`.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -500,7 +500,7 @@
 | Namespace departure | Qualified function/LSM/syscall-return observations plus resulting namespace object | `setns`, `unshare`, clone variants, namespace FD acquisition, allowed nesting versus host join. |
 | Authority changes | Credential commit/exec observations and per-event context | Per-thread changes, file capabilities, namespace root versus host authority, key/helper side effects. |
 | File authority | LSM file/path/inode/mapping hooks; object and FD create/dup/transfer records | Existing FDs, SCM_RIGHTS, pidfd_getfd, aliases, rename/unlink, hard links, shared file tables. |
-| File effects | Qualified VFS/syscall completion, mapped-write coverage or a declared restricted contract | write/truncate, splice/sendfile/copy_file_range, mmap, async I/O, ENOSPC/EIO. |
+| File effects (write and read) | Write completion across `fexit/vfs_write`, `fexit/vfs_writev`, `fexit/vfs_copy_file_range`, `fexit/do_splice`, `fexit/do_truncate`, plus metadata mutations (`vfs_unlink`, `vfs_rename`, `vfs_link`, `chmod`, `setxattr`), `lsm/file_permission` (pre-write/read including `io_uring`), and `lsm/mmap_file` (`PROT_WRITE` + `MAP_SHARED`). Read confidentiality via `lsm/file_open` + `lsm/file_permission` + declared read-allowlist/deny-sensitive policy. | `write`, `writev`/`pwritev2`, `copy_file_range`, `splice`/`sendfile`, `ftruncate`, `mmap` stores, `io_uring` async ops (all 6 non-`write` paths bypassed `fexit/vfs_write` in §14.5), unauthorized reads of host secrets, ENOSPC/EIO, and host-wide tracing overhead. |
 | Network/IPC | Socket hooks/results, perimeter records, broker records | UDP without connect, inherited sockets, proxies, family bypass, revocation, post-departure traffic. |
 | Broker effects | Authenticated request/result records plus independent effect observations | Delayed work, retries, cancellation, multiple clients, forged IDs, reused connections. |
 | Existing host-task influence | Qualified memory/FD-transfer effects and instrumented cooperative target | Successful prohibited memory write without a new child; recipient work requires additional causal evidence. |
@@ -551,7 +551,7 @@
 
 ### 8.7 Reuse sensors, own the evidence contract
 
-Build the minimal Playpen-owned sensor first and use Tetragon as the differential reference, not the other way round. The fixture in §14.4 needed four programs, about a hundred lines of BPF, libbpf, and no generated kernel headers to attribute a completed write across cgroup departure and reparenting. The contract in §8.2–§8.4 (sticky task-storage origin, explicit fork propagation, completion stage, non-evicting maps, loss counters outside the ring) is exactly where the general-purpose tools made other choices: as documented upstream on 2026-11-28, Tetragon keys process state by thread-group ID in a bounded hash map and records credentials at exec time for the main thread only, Falco is syscall-centric and detection-only, and Tracee's last release was in November 2025. Evaluate identity, semantic stage, losses, throttling, and host support against them; local command protection must not require Kubernetes.
+Build the minimal Playpen-owned sensor first and use Tetragon as the differential reference, not the other way round. The fixture in §14.4 needed four programs and about a hundred lines of BPF to attribute one `write(2)` path, but real coverage is substantially broader: §14.5 measured that `writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, `mmap` stores, and `io_uring` `IORING_OP_WRITE` all bypass `fexit/vfs_write`, requiring the full VFS completion hook set in §8.3 plus read-side checks for unauthorized secret reads (`~/.ssh`, `~/.aws`, host credentials). Design a **two-tier policy evaluation** to respect BPF verifier and path-resolution limits (e.g., `bpf_d_path` depth/namespace/deleted-file limits): the *independent reference interpreter* (§8.1, never the enforcement compiler) compiles a compact, exact in-kernel BPF map predicate (per-run superblock/mount/inode/sensitive-inode sets, network CIDR/port/socket-family rules, cgroup IDs, and `PF_DUMPCORE` rules) for inline refusal and fast filtering, while the userspace evaluator performs full semantic policy adjudication and records unknown paths without dropping them. Measure the system-wide overhead of global `fexit/vfs_*` trampolines on unrelated host processes in S07/S20, and attach/detach high-frequency completion probes only while at least one observed run is active. The contract in §8.2–§8.4 (sticky task-storage origin via `lsm/task_alloc`, completion stage across all VFS write paths, non-evicting maps, loss counters outside the ring) is exactly where the general-purpose tools made other choices: as documented upstream on 2026-11-28, Tetragon keys process state by thread-group ID in a bounded hash map and records credentials at exec time for the main thread only, Falco is syscall-centric and detection-only, and Tracee's last release was in November 2025. Evaluate identity, semantic stage, losses, throttling, and host support against them; local command protection must not require Kubernetes.
 
 The likely endpoint is a small Playpen-owned origin/health/event contract with reviewed kernel objects and optional external-tool adapters. Consume every relevant loss stage, including context/cache/export failures. An external security product emitting an alert does not establish Playpen's assurance. [O1] [O5] [O5b] [O5c] [O5d] [O6]
 
@@ -1035,7 +1035,7 @@
 
 **Question:** Which successful effects can the chosen hooks actually establish?
 
-Compare raw syscalls, libc paths, compat ABIs, partial/failed writes, truncate, splice/sendfile/copy_file_range, mapped writes, exec, sockets, and qualified async paths against external fixtures. Separate open authority from reads, submission from completion, and send from delivery. Test a harmless prohibited write into a cooperative existing host process through each relevant memory/FD channel; later target behavior needs its own causal evidence.
+Compare raw syscalls, libc paths, compat ABIs, partial/failed writes, `writev`/`pwritev2`, `truncate`/`ftruncate`, `splice`/`sendfile`/`copy_file_range`, mapped writes, unauthorized secret reads, metadata mutations (`unlink`/`rename`/`chmod`/`setxattr`), exec, sockets, and qualified async (`io_uring`) paths against external fixtures, plus measure system-wide overhead of global `fexit/vfs_*` hooks on unrelated host processes and overlayfs stacked-hook firing (§8.1, §14.5). Separate open authority from reads, submission from completion, and send from delivery. Test a harmless prohibited write into a cooperative existing host process through each relevant memory/FD channel; later target behavior needs its own causal evidence.
 
 **Exit:** a reviewed `coverage.json` with positive and negative controls for every allowed effect path. If mmap, kernel workers, or another path cannot support the promised claim, narrow the claim/surface or use a stronger boundary. Do not postpone this feasibility question until after writing the product UI.
 
````

---

#### [High Impact, High Effort] Change #10: Resolve the Firecracker subordinate-ID `/dev/kvm` & `TUNSETPERSIST` impasse, and decouple profile kernel floors

**Current State:**
§11.1 and §7.2 mandate running Firecracker under a subordinate-ID identity rootlessly while noting `/dev/kvm` is group-restricted on some distributions, and §14.4 claims the VMM could not delete the TAP device. Meanwhile, §15 S02 and §21 set a single provisional floor of Linux 7.3 across all new profiles, putting Firecracker on host kernels upstream does not validate (`5.10`, `6.1`, `6.18` LTS only).

**Proposed Change:**
1. Document three concrete VMM constraints in §11.1 and Reduced S16: (a) Firecracker opens `/dev/kvm` by path and takes no `--kvm-fd`, so a subordinate-ID VMM dropping supplementary groups cannot open `0660 root:kvm` on Debian/Ubuntu/Fedora/RHEL—specify the concrete alternatives (caller-mapped empty-mntns VMM, FD-passing VMM such as Cloud Hypervisor, or service-mediated `/dev/kvm`); (b) block `ioctl(TUNSETPERSIST)` in the VMM's seccomp filter or use Cloud Hypervisor's `--net fd=` because a `CapEff=0` VMM attaching via `TUNSETIFF` can delete `tap0`; (c) align `hostile`'s host-kernel floor to **Linux 6.18 LTS** (upstream-validated by Firecracker!).
2. Decouple the kernel floor **per profile** in S02 and §21: **Linux 7.3** (the leading 2026 LTS candidate, while 6.18 remains the newest published LTS on `kernel.org` on 2026-11-28) for full `native` (ID-mapped `overlay`, `TSYNC`, `CLONE_PIDFD_AUTOKILL`) and `observed-native`; **Linux 6.18 LTS** for `hostile` and an optional `copy`-only `native` profile where private mountns + seccomp `socket()` allowlisting replace `network-only`'s need for Landlock ABI 9 (`RESOLVE_UNIX`) and VSOCK `local`.

**Rationale:**
- **research / source**: Firecracker calls `Kvm::new()` (`/dev/kvm`) and attaches TAP by string `host_dev_name` (`TUNSETIFF`), without pre-opened `--kvm-fd` or `--net fd=`. On Debian, Ubuntu, Fedora, and RHEL, `/dev/kvm` is `0660 root:kvm` (only Arch ships `0666`), so a subordinate-ID VMM dropping the `kvm` group gets `EACCES`. Cloud Hypervisor accepts `--net fd=`.
- **measured [`spike_c4` `TAP_UNOWNED`]**: A `CapEff=0, CapBnd=0` subordinate-ID process attached to an unowned persistent `tap0` (`TUNSETIFF=0`), called `ioctl(TUNSETPERSIST, 0)` (`errno=0`), and deleted `tap0` on close (`tap0_still_exists=0`). Review 1's probe tested `ip link del` (netlink, needing `CAP_NET_ADMIN`), not `TUNSETPERSIST` (which `drivers/net/tun.c` permits to any process allowed to attach). While deleting `tap0` only self-DoSes the guest and does not bypass `nftables`, it corrects an overclaimed boundary and shows why `TUNSETPERSIST` must be denied in VMM seccomp or eliminated via `--net fd=`.
- **source (`src/landlock.rs`, `docs/DESIGN.md`) + research**: Playpen's `network-only` mode needed Landlock ABI 9 (7.1) *only* because it leaves the host filesystem mounted and must block host pathname Unix sockets everywhere. Confined profiles with a private mount namespace and seccomp `socket()` allowlisting do not expose host Unix sockets or `AF_VSOCK` at all, and Landlock ABI 6 (6.12 LTS), `SO_PEERPIDFD` (6.5), `PIDFD_INFO_EXIT` (6.15), and `NS_GET_ID` are all in **Linux 6.18 LTS**. Locking `hostile` to 7.3 gratuitously disqualifies every LTS cloud/CI worker and every Firecracker-validated host kernel.

**Benefits:**
- Keeps `hostile` on Firecracker's upstream-validated 6.18 LTS kernels and unblocks real cloud/CI qualification workers immediately.
- Surfaces the `0660 root:kvm` subordinate-ID conflict *before* implementing WP8, giving Reduced S16 a concrete decision test between Firecracker and Cloud Hypervisor.
- Tightens VMM TAP confinement (`TUNSETPERSIST` denial) and ensures Reduced S16 tests `cut`/expiry ordering ahead of `ct state established,related` (omitted in Review 1's `in_netns.sh`).

**Trade-offs:**
- Per-profile floors require feature-probe matrices for both 6.18 LTS and 7.3 (though 6.18 LTS is specifically scoped to `hostile` and optionally `copy`-only `native`, avoiding carrying 7.3 overlay fallbacks everywhere).

**Implementation Notes:**
Even if Greg Kroah-Hartman formally designates Linux 7.3 as the 2026 LTS kernel, enterprise/cloud workers and Firecracker's CI matrix will run 6.18 LTS well into 2027–2028; decoupling `hostile`'s floor avoids being blocked on external kernel adoption.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -760,7 +760,7 @@
 
 Build this slice early, and build it rootless first. Measured without host privilege (§14.4): Firecracker 1.18.0 started with an empty capability set inside the kind of user and network namespace Playpen's supervisor already creates; the TAP device and an nftables forward chain with a drop policy sat outside the guest and outside the VMM's authority; an approved destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted; and the guest reached its init process about 0.6 to 0.7 seconds after launch. The existing firewall, pass, and report machinery can therefore serve as the hostile backend's network gate, with forwarding rules added, and no second network subsystem is needed.
 
-What that measurement does not cover, the slice must. The upstream jailer runs as root (it creates device nodes and host cgroups), so a rootless launcher supplies its own confinement for the VMM process: private mount view, PID namespace, delegated cgroup, Landlock, and the VMM's built-in seccomp filters. `/dev/kvm` is group-restricted on some distributions. Firecracker offers TAP networking only and no shared filesystem, so toolchains enter as read-only block images. Upstream validates host kernels 5.10, 6.1, and 6.18 only, which excludes every kernel at Playpen's floor (§21); record that as an accepted, tested deviation or change the floor for this backend. Run the VMM under a subordinate-ID identity (§7.2): it needs none of the operator's files. [B6] [B11]
+What that measurement does not cover, the slice must. The upstream jailer runs as root (it creates device nodes and host cgroups), so a rootless launcher supplies its own confinement for the VMM process: private mount view, PID namespace, delegated cgroup, Landlock, and the VMM's built-in seccomp filters. Three concrete VMM integration constraints must be resolved in Reduced S16: (1) **`/dev/kvm` vs subordinate-ID:** Firecracker opens `/dev/kvm` by path and accepts no pre-opened `--kvm-fd`; on Debian, Ubuntu, Fedora, and RHEL `/dev/kvm` is `0660 root:kvm`, so a subordinate-ID VMM that drops supplementary groups cannot open `/dev/kvm` rootlessly. On those hosts, either run the rootless VMM under a caller-mapped user namespace (confining it via empty mount view, Landlock, and seccomp), pass a pre-opened `/dev/kvm` FD via a VMM that supports FD intake, or provision `/dev/kvm` through the installed service; (2) **TAP destruction via `TUNSETPERSIST`:** Firecracker attaches to TAP by `host_dev_name` (`TUNSETIFF`) rather than an inherited FD, and as measured on Linux 7.2 (§14.5) a `CapEff=0` VMM that can attach to a persistent TAP can still unpersist and delete it via `ioctl(TUNSETPERSIST, 0)` (which self-DoSes the guest without bypassing `nftables`). Block `TUNSETPERSIST` in the VMM's seccomp filter, or evaluate Cloud Hypervisor (`--net fd=`) where the supervisor retains TAP creation authority outside the VMM's mount/device view; (3) **Host kernel validation:** Firecracker validates host kernels 5.10, 6.1, and 6.18 LTS only, and offers TAP networking only with no shared filesystem (toolchains enter as read-only block images). Decoupling `hostile`'s host-kernel floor to 6.18 LTS (§21) keeps Firecracker on an upstream-validated kernel and unlocks standard LTS CI/cloud workers. [B6] [B11] [L19]
 
 Keep the VMM replaceable. Define the backend as a kernel and read-only block images in, a vsock control channel, a TAP device in a supervisor-owned network namespace, and nothing else shared. Cloud Hypervisor and libkrun fit that shape; qualify a second VMM only if S16 shows that Firecracker's limits bind. [C10] [B12]
 
@@ -995,7 +995,7 @@
 
 Probe user/PID/mount/network/IPC namespaces, seccomp and synchronization, Landlock rights/scopes, `openat2`, pidfds, atomic cgroup placement, cgroup controllers, BPF attachments/helpers/BTF, LSM stacking, lockdown policy, KVM, network configuration, and supported filesystem semantics. Fix the kernel floor in §21 first; it decides which hosts are worth probing. Then include x86_64 and aarch64, two distribution families whose shipped kernels meet the floor, enabled/disabled user namespaces (including distributions that restrict unprivileged user namespaces through AppArmor), and rootless delegated versus installed-service cases.
 
-The floor is not a free choice. Playpen's default mode already requires Landlock ABI 9, first shipped in Linux 7.1, and VSOCK `local` mode requires 7.0 [P7]. On 2026-11-28 the newest longterm kernel was 6.18, 7.2 was end-of-life upstream, and 7.3 was the only maintained release at or above 7.1. The product therefore already runs only on distributions that track current stable kernels, and those are on 7.3. Set the floor there and use what it provides: all-thread Landlock enforcement, pidfd identity and exit information, namespace IDs, per-task io_uring restrictions, kill-on-supervisor-death clone flags, Landlock UDP rights and trace events, and ID-mapped overlay mounts, which are what let a separate workload identity use a live workspace without privilege (§7.1). The alternative is a lower floor for named profiles, with the fallbacks carried as separately qualified code. Do not leave it implicit: the two choices lead to different launchers. [L11] [L14] [L17]
+The floor is a **per-profile** decision, not one global version number. Playpen's `network-only` mode requires Landlock ABI 9 (Linux 7.1) *only* because it leaves the host filesystem mounted and needs `RESOLVE_UNIX` to stop host Unix-socket connections [P2] [P7], and VSOCK `local` mode (7.0) is needed only when seccomp does not block `AF_VSOCK`. In confined profiles with a private mount namespace and seccomp `socket()` allowlisting (§7.3), host Unix sockets are absent from the mount view, Landlock ABI 6 (`SCOPE_ABSTRACT_UNIX_SOCKET` + `SCOPE_SIGNAL`) is present from Linux 6.12 LTS, and `PIDFD_INFO_EXIT` / `NS_GET_ID` / `SO_PEERPIDFD` are all in Linux 6.18 LTS. Meanwhile, Linux 7.3 (released October 2026 and the leading candidate for the 2026 LTS branch, though 6.18 remains the newest published LTS on kernel.org on 2026-11-28) uniquely unlocks rootless ID-mapped `overlay` workspaces (`FS_ALLOW_IDMAP`), Landlock `TSYNC` (7.0+) and trace events (7.3), `CLONE_PIDFD_AUTOKILL`/`CLONE_EMPTY_MNTNS` (7.1+), and per-task `io_uring` BPF filters (7.0+). Decouple the provisional floors by capability: **Linux 7.3** for full-featured `native` (ID-mapped `overlay`, `TSYNC`, `CLONE_PIDFD_AUTOKILL`) and `observed-native`; **Linux 6.18 LTS** for `hostile` (matching Firecracker's upstream-validated host kernels and existing LTS cloud/CI workers) and optionally a `copy`-workspace `native` fallback where feature probes verify private mountns + Landlock ABI 6 + seccomp + `PR_SET_PDEATHSIG`/PID-1 pipe supervision. [L11] [L14] [L17]
 
 **Exit:** machine-readable feature requirements and qualification IDs per profile. A kernel version or successful syscall probe is insufficient; run behavior tests. Reject unsupported combinations with a concrete explanation.
 
@@ -1109,7 +1109,7 @@
 
 Pin Firecracker, kernel, base image, and host config; decide between the jailer and launcher-built confinement, starting from the rootless arrangement in §11.1. Run ordinary Rust/Python/Node/shell workloads with private inputs, TAP filtering, bounded stdio/control/export, and no host-shared writable mount. Exercise guest-root behavior, malicious guest-controlled messages/images, VMM/broker crashes, output flood, identity reuse, revocation, and full cleanup. Use harmless fixture faults to validate host-visible successful-effect detection.
 
-**Reduced S16 (deciding).** Boot; run one real toolchain command from a read-only image; enforce and count one approved and one refused destination outside the guest; export one artifact over the control channel; tear down with verified cleanup. Do it under a subordinate-ID VMM identity, on one host where `/dev/kvm` is group-restricted and one where it is not. Record cold start and workload readiness separately.
+**Reduced S16 (deciding).** Boot; run one real toolchain command from a read-only image; enforce and count one approved and one refused destination outside the guest (confirming `cut`/expiry precedes `ct state established,related` and testing `TUNSETPERSIST` denial); export one artifact over the control channel; tear down with verified cleanup. Test both a host where `/dev/kvm` is world-accessible (subordinate-ID VMM) and one where `/dev/kvm` is `0660 root:kvm` (evaluating caller-mapped empty-mntns VMM vs Cloud Hypervisor FD-passing vs service-mediated `/dev/kvm`), and compare Firecracker against Cloud Hypervisor on FD intake if `/dev/kvm` or TAP ownership binds. Record cold start and workload readiness separately.
 
 **Exit:** guest/host trust states remain separate, no host-kernel mount of hostile output, qualified boundary controls and evidence, measured startup/I/O costs. A guest-root test is not proof against VMM or KVM exploitation.
 
@@ -1480,12 +1480,12 @@
 |---|---|---|
 | Native constructor | Generalize Ward's strict launch primitives while comparing mature adapters. | S03/S04, build/maintenance review. |
 | Host sensor implementation | Minimal Playpen-owned sensor with inline refusal where hooks allow; Tetragon as the differential reference. | S05–S09; coverage, identity, overhead, loss, privilege; BPF LSM availability on each supported distribution. |
-| Supported Linux floor | Linux 7.3 for the new profiles: it is the only maintained kernel that meets the 7.1 requirement the shipped firewall already has, and the first on which the rootless design is complete (§7.1). Feature probes decide admission; the version is the documented expectation. A lower floor is a separate, explicit compatibility decision with its own qualified fallbacks. | S02 on the floor kernel and on the newest stable kernel; the list of distributions that currently meet it; the hostile backend's validated host kernels (§11.1). |
+| Supported Linux floor | Per-profile floors decided by feature probes: **Linux 7.3** (leading 2026 LTS candidate) for full `native` (ID-mapped `overlay`, `TSYNC`, `CLONE_PIDFD_AUTOKILL`) and `observed-native`; **Linux 6.18 LTS** for `hostile` (matching Firecracker's validated host kernels and LTS cloud/CI workers) and optional `copy`-only `native` where private mountns + seccomp replace ABI 9 `RESOLVE_UNIX` and VSOCK `local`. | S02 on 6.18 LTS and 7.3; distribution support matrix; Firecracker's upstream LTS adoption. |
 | Filesystem default | Overlay under a subordinate-ID workload identity on Linux 7.3 or later; private copy where the tree cannot be kept quiescent or the kernel is older; immutable snapshot for hostile/reproducible work; explicit live mode. | S04/S14/S20, lower-tree mutation behavior, the ID-mapped overlay on a host and not only in a guest, and developer workflow costs. |
 | Privileged service | Optional installation; mandatory only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. Workload identity separation and resource limits do not wait for it. | S09/S10; no claim that rootless is equally observable. |
 | Required LSM integration | Separate identity plus qualified host protection; exact SELinux/AppArmor/domain arrangement undecided. | Target distributions and S02/S09. |
 | gVisor | Time-bounded evaluation, no automatic third production backend. | S17. |
-| Hostile backend | Minimal Firecracker candidate behind a VMM-neutral backend interface, rootless first; isolated worker for the strongest threat. | Reduced S16 early and full S16 later; the host-kernel validation gap; operational/compatibility evidence. |
+| Hostile backend | Minimal Firecracker candidate behind a VMM-neutral backend interface, rootless first (with Cloud Hypervisor evaluated in S16 if `/dev/kvm` or TAP FD-passing binds on `0660 root:kvm` hosts); isolated worker on a validated 6.18 LTS+ host for the strongest threat. | Reduced S16 early and full S16 later; `0660 root:kvm` host behavior; `TUNSETPERSIST` confinement; operational/compatibility evidence. |
 | Event retention and witness | Local protected journal required for observed runs; independent witness required only by its named profile. | S08/S21, privacy and deployment requirements. |
 | Default CLI behavior | Preserve explicit network-only compatibility during rollout; deliberate stronger-default transition later. | Compatibility corpus and versioned release decision. |
 | GPU, desktop, shared FS, checkpointing | Outside initial strong profiles. | Separate capability-specific threat model and qualification. |
````

---

### Medium Impact, Low Effort

#### [Medium Impact, Low Effort] Change #11: Define the `native` read-only runtime/toolchain layout and mandate a seccomp `socket()` family allowlist blocking 48 auto-loaded kernel modules

**Current State:**
§7.1 forbids a read-only bind of `/` as the high-assurance default (rightly), but never specifies what minimal read-only filesystem and toolchain closure `native` mounts so ordinary commands (`cargo test`, `python3`, `node`, `gcc`) actually run without leaking `$HOME`. §7.2 and §7.3 say to "deny VSOCK and other unneeded socket families" without specifying a strict seccomp `socket()`/`socketpair()` `domain` allowlist or referencing Playpen's own kernel module auto-loading measurements.

**Proposed Change:**
1. Specify a concrete minimal baseline read-only rootfs layout in §7.1 (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, minimal synthetic/selected `/etc` files including `ld.so.cache` and `ssl/certs`, plus explicit opt-in read-only toolchain-closure presets such as `~/.rustup`, `~/.cargo/registry`, `~/.local/share/mise`, `/nix/store`, never mounting `$HOME`, `~/.ssh`, `~/.aws`, `~/.gnupg`, or `~/.config`).
2. Mandate an explicit seccomp allowlist on `socket()` and `socketpair()` `domain` (arg 0)—allowing only `AF_UNIX`, `AF_INET`, `AF_INET6`, and an opt-in read-only `AF_NETLINK` (`NETLINK_ROUTE`) exception—to stop unprivileged kernel module auto-loading (`request_module()`) and block `AF_VSOCK`/`AF_QIPCRTR` independently of kernel version.

**Rationale:**
- **source (`docs/DESIGN.md:244-274`)**: Playpen's own socket-family sweep measured that an unprivileged sandboxed process calling `socket()` with arbitrary families auto-loads **48 kernel modules** on Linux 7.2.8 (`rds`, `pppox`, `l2tp`, `can`, `rxrpc`, `af_alg`, `vsock`, `kcm`, `smc`, `qrtr`, `bluetooth`, `nfc`, etc.) even when `socket()` returns `EPERM` or `EAFNOSUPPORT`! A seccomp filter on `socket()` arg 0 executes before `sock_create()` calls `request_module()`, eliminating that entire attack surface in ~10 BPF instructions.
- **Usability & adoption**: Every developer sandbox fails in practice if `native` refuses a read-only `/` bind without offering a concrete read-only runtime/toolchain view—users immediately fall back to `live` or disable the sandbox. Defining typed read-only toolchain presets keeps `$HOME` secrets out of the mount namespace while making `cargo test --offline` work on day one.

**Benefits:**
- Eliminates 48 auto-loaded kernel protocol modules from the reachable host-kernel attack surface in `native` and `observed-native`.
- Closes `AF_VSOCK` and `AF_QIPCRTR` via seccomp even on 6.18 LTS kernels.
- Makes the First Shippable Slice usable for real Rust/Python/Node/C toolchains without exposing `$HOME` credentials.

**Trade-offs:**
- Toolchain layouts vary across distributions and package managers (`mise`, `rustup`, `pyenv`, `nvm`, `nix`, `uv`); presets must remain explicit, inspectable in `playpen plan`, and read-only.

**Implementation Notes:**
Check both `SYS_socket` (domain = arg 0) and `SYS_socketpair` (domain = arg 0), and for `AF_NETLINK` restrict `protocol` (arg 2) to `NETLINK_ROUTE` (0) only when requested (remembering Playpen's `DESIGN.md` sweep showed `AF_NETLINK` protocols like `NETLINK_CRYPTO` and `NETLINK_ISCSI` also auto-load modules).

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -338,7 +338,7 @@
 
 ### 7.1 Filesystem and workspace
 
-Use a small explicit filesystem view with read-only runtime/toolchain inputs, private writable working data, private HOME, private `/tmp` and `/var/tmp`, and a minimal device tree. Treat `/proc`, `/sys`, cgroupfs, runtime sockets, key stores, agent configuration, and host control files as separate objects with explicit policy.
+Use a small explicit filesystem view with read-only runtime/toolchain inputs, private writable working data, private HOME, private `/tmp` and `/var/tmp`, and a minimal device tree. Define a concrete baseline rootfs layout for `native` so ordinary developer tools (`cargo`, `python`, `node`, `gcc`) work without falling back to a read-only bind of `/` or `$HOME`: bind read-only `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` (where distinct), minimal `/etc` files (`ld.so.cache`, `ld.so.conf`, `passwd`/`group` synthetic entries, `nsswitch.conf`, `resolv.conf`, `hosts`, `ssl/certs`, `localtime`), and explicit opt-in read-only **toolchain closures** (e.g., `~/.rustup`, `~/.cargo/registry`, `~/.local/share/mise`, `/nix/store`, language virtualenvs) declared by typed profile presets—never mounting `$HOME` itself, `~/.ssh`, `~/.aws`, `~/.gnupg`, or `~/.config` ambiently. Treat `/proc`, `/sys`, cgroupfs, runtime sockets, key stores, agent configuration, and host control files as separate objects with explicit policy.
 
 Offer four workspace semantics:
 
@@ -387,13 +387,13 @@
 
 Use a minimal `/dev`: explicitly needed null/zero/random/urandom/PTY facilities, with per-profile device restrictions. No block devices, `/dev/mem`, `/dev/kmsg`, host `/dev/kvm`, host TUN, USB, GPU, or vhost devices by default. A device FD is an ioctl-capable authority, not merely a filename.
 
-Keep `AF_UNIX` confined to the run and explicit brokers. Deny VSOCK and other unneeded socket families in workload filters even when namespace support exists; the microVM adapter's own host/guest broker channel is a different, explicit capability. Read-only network discovery requiring netlink needs a narrowly qualified exception; do not expose arbitrary socket families for compatibility.
+Keep `AF_UNIX` confined to the run and explicit brokers. Enforce an explicit seccomp allowlist on `socket()` and `socketpair()` `domain` (argument 0)—permitting only `AF_UNIX`, `AF_INET`, `AF_INET6`, and a narrowly qualified `AF_NETLINK` (`NETLINK_ROUTE` read-only) exception when required—and deny all other address families before the kernel runs `request_module()`. Playpen's own socket-family sweep (`docs/DESIGN.md`) measured that unprivileged `socket()` calls auto-load 48 kernel modules on Linux 7.2.8 even when the call fails with `EPERM` or `EAFNOSUPPORT`; allowlisting `domain` in seccomp closes that entire kernel attack surface and blocks `AF_VSOCK` and `AF_QIPCRTR` independently of kernel version. The microVM adapter's own host/guest VSOCK channel is a separate, explicit capability. [P7]
 
 ### 7.3 Seccomp and modern asynchronous APIs
 
 Build versioned syscall policies from measured workload classes. Default-deny unknown syscall/ABI combinations in strict profiles. Check audit architecture, x32/compat paths, argument width/sign handling, and applicable clone flags. Use explicit fallback errors only where required for safe library fallback, and test that fallback.
 
-Baseline restrictions include unneeded mount/namespace operations, arbitrary BPF/perf, module loading, kernel key/helper pathways, process-memory authority, dangerous device interfaces, and unsupported address families. `clone3` has pointer-based arguments that classic seccomp cannot inspect; do not pretend its flags can be filtered like scalar `clone` arguments. The gap widened in Linux 7.1, which added clone flags that exist only in `clone_args`: auto-reap, no-new-privileges at creation, kill-on-pidfd-close, and an empty mount namespace. Decide per profile whether to deny with a tested fallback, use qualified newer controls, or require a VM. A profile that denies `clone3` must return the error its libc treats as "fall back to `clone`" and test that fallback. [L14]
+Baseline restrictions include unneeded mount/namespace operations, arbitrary BPF/perf, module loading, kernel key/helper pathways, process-memory authority, dangerous device interfaces, and a strict `socket()`/`socketpair()` address-family allowlist (§7.2) to prevent unprivileged kernel module auto-loading. `clone3` has pointer-based arguments that classic seccomp cannot inspect; do not pretend its flags can be filtered like scalar `clone` arguments. The gap widened in Linux 7.1, which added clone flags that exist only in `clone_args`: auto-reap, no-new-privileges at creation, kill-on-pidfd-close, and an empty mount namespace. Decide per profile whether to deny with a tested fallback, use qualified newer controls, or require a VM. A profile that denies `clone3` must return the error its libc treats as "fall back to `clone`" and test that fallback. [L14]
 
 Initially deny `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, and prevent inherited ring FDs, in profiles whose policy/observation has not qualified these paths. This is an implementation decision, **not a claim that io_uring can never be filtered**. Per-task restrictions and classic-BPF opcode filters are present from Linux 7.0, inside the product's kernel floor, with an exec-inheritance fix upstream. As read from upstream on 2026-11-28 they require `no_new_privs`, are inherited at fork, and do not cover rings created earlier or received as descriptors. Supported opcodes, shared rings, worker identity, completion, and observation must still be tested on pinned kernels before admission. [L5] [L16]
 
````

---

#### [Medium Impact, Low Effort] Change #12: Record the Review 2 composition/observer spikes (§14.5), tighten §14.4's TAP claim, and extend Appendix A

**Current State:**
§14 ends at §14.4 (Review 1's primitive probes), §14.4 states unconditionally that the microVM VMM *"could neither delete the TAP device nor change the filter"*, and Appendix A lacks references for `src/broker.rs`, `SO_PEERPIDFD`/`SCM_PIDFD`, `drivers/net/tun.c`, and `BPF_MAP_TYPE_TASK_STORAGE`.

**Proposed Change:**
Update the Status line, qualify §14.4's microVM TAP statement (`ip link del` vs `TUNSETPERSIST`), add §14.5 recording the twelve measured results from Review 2's six probe suites, and add `[P11]`, `[L18]`, `[L19]`, and `[O16]` to Appendix A.

**Rationale:**
- **measured [`spike_a`, `spike_a2`, `spike_c`, `spike_c2`, `spike_c3`, `spike_c4`]**: Every new claim introduced in Changes #1–#11 is backed by archived source and captured output in `docs/sandbox-plan.review.2.spikes.zip`, keeping the plan's strict separation between measured behavior, source reading, and open qualification work.
- Corrects an inaccurate overstatement in §14.4 (`TUNSETPERSIST` *does* delete the TAP device with `CapEff=0`).

**Benefits:**
- Ensures every cross-reference (`§14.5`, `[P11]`, `[L18]`, `[L19]`, `[O16]`) introduced by Changes #1–#11 resolves cleanly.
- Closes two of the unverified items listed in `docs/sandbox-plan.disposition.md` §1.3 (`CLONE_INTO_CGROUP` bypassing `cgroup_attach_task`, and observer coverage beyond `write(2)`).

**Trade-offs:**
- Still measured on one host kernel (`7.2.8-arch1-2`, x86_64) inside disposable KVM guests; multi-distribution, 7.3-host, SELinux/AppArmor, and aarch64 qualification remain S02–S09 work.

**Implementation Notes:**
Keep `docs/sandbox-plan.review.2.spikes.zip` beside `docs/sandbox-plan.review.2.md`, matching the existing bundle convention in `docs/`.

**Git-Diff:**
````diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -1,7 +1,7 @@
 # Playpen: sandboxing, escape detection, and trustworthy execution evidence
 
 **Implementation plan and research synthesis — 2026-11-28**  
-**Status:** proposed architecture; source inspection completed; limited spikes completed in a restricted environment and repeated, with twelve further probes, on Linux 7.2 and 7.3 (§14.4); native sandbox and observer qualification outstanding.  
+**Status:** proposed architecture; source inspection completed; limited spikes completed in a restricted environment (§14.2), repeated with twelve probes on Linux 7.2/7.3 (§14.4), and extended with composition and observer-boundary probes on Linux 7.2 (§14.5); native sandbox and observer qualification outstanding.  
 **Primary target:** Linux, individual commands. macOS follows a qualified Linux product; WSL2 follows macOS; native Windows remains optional.
 
 ## Navigation
@@ -959,10 +959,29 @@
 | Supervisor death | `clone3` with `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, `CLONE_AUTOREAP` and `exit_signal=0`: the child was gone after the supervisor was killed with `SIGKILL`, and its exit status was readable through the pidfd. Every other combination tried returned `EINVAL` or `EPERM`. | A kernel-enforced kill-on-supervisor-death exists (§7.5). |
 | Host crash handler | Under today's `playpen run`, a crashing workload caused the host's root core handler to store its memory image, attributed to the caller's terminal session. `RLIMIT_CORE=0` did not stop the handler from running. A hard limit of exactly 1 did, and the workload could not raise it. | §7.7 has a launcher control instead of "qualify or reject". |
 | Overlay workspace | An unprivileged overlay over a live 3.1 GB, 20,214-file tree mounted in 2 ms. Modify, create, delete, rename, and write-through-hard-link all landed only in the private upper layer; the host tree was unchanged; the three layers had distinct device IDs. | A fourth workspace mode (§7.1). |
-| Rootless microVM | Firecracker 1.18.0 with an empty capability set inside a user and network namespace: the guest reached init about 0.6 to 0.7 s after launch; an approved TCP destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted outside the guest; the VMM could neither delete the TAP device nor change the filter. | The hostile backend's network gate composes with the existing firewall without an installed service (§11.1). |
+| Rootless microVM | Firecracker 1.18.0 with an empty capability set inside a user and network namespace: the guest reached init about 0.6 to 0.7 s after launch; an approved TCP destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted outside the guest; the VMM could not delete the TAP via netlink (`ip link del`) or change the filter (see §14.5 for `TUNSETPERSIST`). | The hostile backend's network gate composes with the existing firewall without an installed service (§11.1). |
 | Observer positive control | In a KVM guest booted from the host's kernel image: an enrolled task's descendant left its cgroup, was reparented, completed a write to an out-of-policy file, and returned. The observer attributed the completed write to the run, with the writer's cgroup at the time of the effect; an unenrolled writer was not attributed; loss counters stayed zero. With the same policy enforced from a BPF LSM hook, the open was refused inline. | S05's central question has a first positive answer for one write path. Mapped writes, io_uring, splice, loss injection, and tamper resistance remain untested. |
 | Launch baseline | `playpen run --no-network -- /usr/bin/true`: median 23.7 ms, p95 28.4 ms over 30 runs, against 0.3 ms bare. | §19.3 has a baseline. |
 | Source register | 79 of 79 third-party URLs in Appendix A returned HTTP 200. All 33 cited Ward paths exist at the pinned revision, which equals the local tree's head. | S01's revision comparison is done for Ward; the call-site manifest is not. |
+
+### 14.5 Third run: composition and observer-boundary probes (Linux 7.2.8)
+
+Six additional probe programs (`spike_a`, `spike_a2`, `spike_c`, `spike_c2`, `spike_c3`, `spike_c4`) were run on 2026-11-28 against the same `7.2.8-arch1-2` kernel—the socket-credential and `PIDFD_INFO_COREDUMP` checks in userspace, and the BPF/namespace/coredump/overlay/TAP/`pasta` probes inside disposable KVM guests with no NIC and no host filesystem share. Sources and captured outputs are archived in **`sandbox-plan.review.2.spikes.zip`**.
+
+| Probe | Observed result | Consequence |
+|---|---|---|
+| Coredump modes & `PIDFD_INFO_COREDUMP` | Across file, pipe, `@`, and `@@` socket patterns: `PIDFD_INFO_COREDUMP` was populated *only* when a socket-mode dump actually ran (`has_cd_info=1, cd_mask=0x5`) and was unset (`0`) in pipe mode, file mode, and whenever `RLIMIT_CORE=1` aborted the dump. Under `@` and `@@`, the socket listener received connections even with `RLIMIT_CORE=0` and `RLIMIT_CORE=1` (`sock_conn=1`); only `PR_SET_DUMPABLE=0` stopped them. | §7.7 must read crashes from `PIDFD_INFO_EXIT`, not `PIDFD_INFO_COREDUMP`, and must handle `systemd 258+` `@@` socket hosts explicitly. |
+| BPF LSM inline block of `@@` coredumps | An enrolled task crashing under `core_pattern=@@/run/cd.sock` triggered `lsm/unix_stream_connect` with `PF_DUMPCORE` (`0x200`) set; returning `-EACCES` blocked the connection (`sock_conn=0, lsm_denied=1`). | `observed-native` can suppress `@@` coredumps in the kernel without a host coredump receiver daemon (§7.7). |
+| `CLONE_NEWPID` + `CLONE_PIDFD_AUTOKILL` | Spawning PID 1 with `CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP` succeeded; `SIGKILL` of the supervisor killed PID 1 and atomically zapped a sleeping grandchild (grandchild-held pipe saw `POLLHUP`). | Holding PID 1's autokill pidfd tears down the entire PID namespace on supervisor death, even without delegated cgroups (§7.5). |
+| `UNSHARE_EMPTY_MNTNS` | `unshare(CLONE_NEWUSER | UNSHARE_EMPTY_MNTNS)` succeeded unprivileged (UID 1000) with 0 entries in `/` (`nullfs`), and `fsopen`/`fsmount`/`move_mount` attached a fresh tmpfs without copying the host mount tree. | Viable Linux 7.1+ alternative to host-mount cloning + `pivot_root` for S03 (§6.1). |
+| `CLONE_INTO_CGROUP` tracepoint | `clone3(CLONE_INTO_CGROUP)` fired `lsm/task_alloc=1` and `sched_process_fork=1`, and **`cgroup_attach_task=0`**. | Confirms the previously unverified source-reading note; observer must read `child`'s cgroup struct at fork/alloc, not `bpf_get_current_cgroup_id()` (§8.2). |
+| `lsm/task_alloc` fail-closed & `io_uring` `PF_USER_WORKER` | Returning `-ENOMEM` in `lsm/task_alloc` caused `fork()` to fail atomically (`errno=12`). An `io_uring` `IOSQE_ASYNC` write spawned a `PF_USER_WORKER` (`io-wq`) thread that fired `lsm/task_alloc=1`, **bypassed `sched_process_fork=0`**, **bypassed `fexit/vfs_write=0`**, and hit `lsm/file_permission=1`. | Use `lsm/task_alloc` for fail-closed origin propagation and `PF_USER_WORKER` coverage (§8.2–§8.3). |
+| Non-`write(2)` file-write paths | On a shared sentinel file (verified on disk as `'W2W3CFRDSPLCMMAP'`), `writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, and `mmap(MAP_SHARED, PROT_WRITE)` **all bypassed `fexit/vfs_write`** (`0` hits). `fexit/vfs_writev`, `fexit/vfs_copy_file_range`, `fexit/do_splice`, `fexit/do_truncate`, and `lsm/mmap_file` each attached and caught their respective paths. | Single-hook `vfs_write` observation misses 6 of 7 standard write paths; full VFS completion matrix required (§8.3, §8.7). |
+| OverlayFS + BPF LSM copy-up & SUID | A copy-up `open(O_WRONLY)` on overlayfs fired `lsm/file_open` 4 times under the workload's origin (`MERGED`, `UPPER` with `FMODE_BACKING`, `LOWER` read, `UPPER` with `FMODE_BACKING`). A merged-only `s_dev` LSM guard broke copy-up (`EACCES`). Unprivileged `fchmod(04755)` persisted `S_ISUID=1` in `upperdir`. | §8.1 superblock predicate requires a dedicated per-run `upperdir` superblock; §7.1 requires `MS_NOSUID|MS_NODEV` on both `upperdir` and overlay mounts. |
+| Landlock + BPF LSM hook order | On Arch (`landlock,...,bpf`), a Landlock-denied `open()` returned `EACCES` and fired BPF `lsm/file_open` `0` times (short-circuited before BPF). | Confirms LSM short-circuiting; on `bpf,...,landlock` hosts (Fedora) and for `nftables`, inline BPF refusal shadows the primary boundary (§8.8). |
+| `pasta` + subordinate-ID userns | Running `pasta` as operator UID 1000 against a user+netns mapped `0 -> 100000; 65536 -> 1000` (or `0 -> 100000` alone) exited `1`; mapping `0 -> 1000; 1 -> 100000` exited `0`. | Network userns must stay caller-mapped (`0 -> caller`) and decoupled from the sibling subordinate-ID workload userns (§7.4). |
+| Subordinate-ID VMM TAP `TUNSETPERSIST` | A `CapEff=0, CapBnd=0` subordinate-ID process attached to an unowned persistent `tap0` (`TUNSETIFF=0`), called `ioctl(TUNSETPERSIST, 0)` (`errno=0`), and deleted `tap0` on close (`tap0_still_exists=0`). | Tightens §14.4: `ip link del` failed via netlink, but `TUNSETPERSIST` still deletes the TAP unless blocked by seccomp or FD-passed (§11.1). |
+| `SO_PEERPIDFD` / `SCM_PIDFD` after reap | After the sender exited and was reaped before `recvmsg()`, `SO_PEERPIDFD` and `SCM_PIDFD` both succeeded and returned a valid pidfd (`pidfs_ino`, `cgroupid`, `exit_code`), while `PIDFD_INFO_CREDS` was omitted (`mask=0xc`). | Brokers should pair `SCM_PIDFD` (race-free birth identity / `origin_map` lookup) with `SCM_CREDENTIALS` (send-time UID/GID) (§4.1, §8.6). |
 
 ## 15. Required on-machine research before committing the architecture
 
@@ -1540,6 +1559,7 @@
 | P8 | [Playpen protected report file](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/report_file.rs) | Pinned commit in §3 |
 | P9 | [Playpen active doctor checks and vsock side effect](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/doctor.rs) | Pinned commit in §3 |
 | P10 | [Playpen second-Linux qualification in a disposable guest](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/docs/qualification-second-linux.md) | Pinned commit in §3 |
+| P11 | [Playpen pass broker](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/broker.rs) | Pinned commit in §3 |
 
 ### Ward source and migration
 
@@ -1601,6 +1621,8 @@
 | L15 | [Linux coredump implementation: pipe and socket modes](https://github.com/torvalds/linux/blob/v7.2/fs/coredump.c) | Linux 7.2; retrieved 2026-11-28 |
 | L16 | [Linux io_uring BPF filter UAPI](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/io_uring/bpf_filter.h) | Linux 7.2; retrieved 2026-11-28 |
 | L17 | [Linux overlayfs documentation, 7.3: lower-layer changes, directory rename, ID-mapped mounts](https://www.kernel.org/doc/html/v7.3/filesystems/overlayfs.html) | Linux 7.3; retrieved 2026-11-28 |
+| L18 | [Linux AF_UNIX pidfd credentials (`SO_PEERPIDFD`, `SO_PASSPIDFD`, `SCM_PIDFD`)](https://github.com/torvalds/linux/blob/v7.2/net/unix/af_unix.c) | Linux 7.2; retrieved 2026-11-28 |
+| L19 | [Linux TUN/TAP driver ownership and `TUNSETPERSIST`](https://github.com/torvalds/linux/blob/v7.2/drivers/net/tun.c) | Linux 7.2; retrieved 2026-11-28 |
 
 ### Observation, provenance, and evidence
 
@@ -1625,6 +1647,7 @@
 | O13 | [Linux BPF ring buffer design](https://docs.kernel.org/bpf/ringbuf.html) | Upstream; retrieved 2026-11-28 |
 | O14 | [Tetragon enforcement: override, signal, and their limits](https://tetragon.io/docs/concepts/enforcement/) | Upstream; retrieved 2026-11-28 |
 | O15 | [Ubuntu kernel bug 2054810: adding bpf to CONFIG_LSM](https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2054810) | Upstream; retrieved 2026-11-28 |
+| O16 | [Linux BPF task-local storage (`BPF_MAP_TYPE_TASK_STORAGE`)](https://docs.kernel.org/bpf/map_task_storage.html) | Upstream; retrieved 2026-11-28 |
 
 ### Execution backends
 
@@ -1826,3 +1849,7 @@
 [O15]: https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2054810
 [B11]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/kernel-policy.md
 [B12]: https://github.com/containers/libkrun
+[P11]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/broker.rs
+[L18]: https://github.com/torvalds/linux/blob/v7.2/net/unix/af_unix.c
+[L19]: https://github.com/torvalds/linux/blob/v7.2/drivers/net/tun.c
+[O16]: https://docs.kernel.org/bpf/map_task_storage.html
````

---

## Observations outside the plan text

These came directly from inspecting Playpen's committed source during this review and affect WP3/WP7 implementation:

- **`src/broker.rs:809` hardcodes `c.uid() == getuid().as_raw()` and `0700`/`0600` socket permissions.** When subordinate-ID becomes the default for `native`, `--pass-broker` will refuse all workload connections until updated to accept the run's allocated subordinate UID (plus `SO_PEERPIDFD` verification).
- **`src/sandbox.rs` currently chains `P -> C -> S -> I -> X` with `PR_SET_PDEATHSIG`.** Moving to `CLONE_NEWPID | CLONE_PIDFD_AUTOKILL` on `I` and splitting `userns_net` (`C`) from sibling `userns_wl` (`I`/`X`) is a structural refactor of `src/sandbox.rs`, not a localized flag change; plan WP3 accordingly.
- **Unused Appendix A labels `[W3a]` and `[O5a]`** (previously noted in Review 1) remain defined without citations in the body; clean up whenever Appendix A is next edited.

## What this review did not verify

- **Linux 7.3 host execution with real setuid `newuidmap`/`newgidmap`:** All Review 2 guest probes ran on the host's `7.2.8-arch1-2` kernel image; `idov` ID-mapped overlay on a real 7.3 host through `newuidmap` combined with `pivot_root`/`UNSHARE_EMPTY_MNTNS`, Landlock, and seccomp remains outstanding (as tracked in `disposition.md` §1.3).
- **Second distribution, `aarch64`, SELinux, AppArmor, and `CONFIG_LSM` without `bpf`:** Still untested here; the measured kernel ran Arch's `capability,landlock,lockdown,yama,bpf` stack. Live `fmod_ret` fallback behavior where `bpf` is absent from `CONFIG_LSM` remains unverified.
- **Firecracker vs Cloud Hypervisor on a real `0660 root:kvm` host:** Confirmed from upstream source/documentation (`Kvm::new()`, `host_dev_name`, `--net fd=`), not executed live on Debian/Ubuntu/Fedora.
- **Observer behavior under sustained load, injected ring/map loss, collector restart, and adversarial tampering (S06/S08/S09):** Only single-run functional and fault-injection probes (`lsm/task_alloc` `-ENOMEM`, overlay copy-up deny, write-path bypasses) were executed.
- **System-wide performance overhead of global `fexit/vfs_writev`/`do_splice`/`do_truncate` trampolines:** Not benchmarked; added to S07/S20.

## Side effects of the spikes on this machine

- **Zero host side effects.** `spike_a` and `spike_a2` ran inside the standard unprivileged sandbox (`RLIMIT_CORE=1` and `PR_SET_DUMPABLE=0` only; no host coredump entries created). `spike_c` through `spike_c4` ran strictly inside disposable QEMU/KVM guests booted from `/usr/lib/modules/7.2.8-arch1-2/vmlinuz` with no network interface and no host filesystem share.
- No packages were installed, no host configuration was modified, and no committed files in the repository were altered. Only the untracked review document (`docs/sandbox-plan.review.2.md`) and its evidence archive (`docs/sandbox-plan.review.2.spikes.zip`) were written.
