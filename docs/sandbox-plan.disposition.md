# Playpen sandbox plan: disposition of reviews

**Companion to** [`sandbox-plan.md`](sandbox-plan.md). This file records what happened to each change a review proposed and where it landed. A section reference such as §7.1, a spike such as S02, and a work package such as WP8 all point into `sandbox-plan.md` as it stands after the review was applied.

**A** adopted, **M** adopted modified, **D** deferred, **R** rejected.

## 1. Review 1

[`sandbox-plan.review.1.md`](sandbox-plan.review.1.md) was written on 2026-11-28 against the plan as committed in `ec78342`. Its evidence is in `sandbox-plan.review.1.spikes.zip`: a rerun of the plan's own spike bundle, twelve further probes with their sources and captured output, and the patches.

All sixteen changes were adopted the same day by applying the bundle's combined patch, `patches/sandbox-plan.review.1.patch`, without modification. The plan went from 1,711 to 1,828 lines. Nothing was modified, deferred, or rejected, so every row in 1.1 reads **A**.

Adoption means the text is in the plan. It does not settle the positions that text marks provisional (1.2), and it does not verify the claims the text rests on (1.3).

SHA-256 of the applied patch: `a4e1364e91264c4e3e3dbc0b87aaa55ffff7a25fc8e328f000574d303067b07c`.

### 1.1 Changes

| # | Change | Disp. | Where |
|---|---|---|---|
| 1 | Measurements from a current kernel in place of "unavailable" spike results | A | Status line; §14.3; new §14.4; Appendix A introduction. |
| 2 | State the kernel floor and its consequences | A | S02; §21 "Supported Linux floor". |
| 3 | A concrete launcher control for host crash handlers | A | §7.7; S13. |
| 4 | Name the kernel mechanism for staged restriction | A | §7.3; S12. |
| 5 | Kernel-provided identities; kernel-enforced kill on supervisor death | A | §7.5; §8.2. |
| 6 | Deciding spikes separated from conformance tests; privileged work in a disposable guest | A | §15 introduction; §19.1 (WP1, WP2, closing paragraph). |
| 7 | The observer as a second enforcement layer, with its known blind spots | A | §5.2; §8.3; §8.7; new §8.8; §9.5; §21 "Host sensor implementation". |
| 8 | Rootless separate identity and rootless resource limits; a narrower role for the service | A | §5.1; §5.2; §7.2; §7.5; §21 "Privileged service". |
| 9 | `overlay` workspace mode; workspace mode bound to identity | A | §5.1; §7.1 (mode table and mode-by-identity table); §21 "Filesystem default". |
| 10 | MicroVM slice early and rootless, behind a VMM-neutral interface | A | §11.1; S16, including the reduced S16; §19.1 (WP8); §21 "Hostile backend". |
| 11 | A first shippable slice | A | Implementation priorities; §19.1 "First shippable slice". |
| 12 | Measured baselines in the performance table | A | §19.3. |
| 13 | io_uring and `clone3` statements brought up to the floor kernel | A | §7.3. |
| 14 | Landlock's limits as an evidence source and as a network layer | A | §7.4; §8.4. |
| 15 | Source register corrected and extended | A | Appendix A: O4 pinned to the 7.3 documentation; P10, L11 to L17, O14, O15, B11, and B12 added. |
| 16 | Superblock-scoped writable domain as the write-side predicate | A | §8.1, as a labelled candidate. Nothing else in the plan relies on it. |

### 1.2 Positions the adopted text leaves provisional, for the owner

The review changed direction in these places. Six of them are written into the plan as provisional, with the evidence that would settle each. The release order is stated in the plan without a gate.

| Position | Change | Plan | Settled by |
|---|---|---|---|
| Linux 7.3 is the floor for the new profiles. | 2 | §21 "Supported Linux floor" | S02 on the floor kernel and on the newest stable kernel; the list of distributions that meet it; the hostile backend's validated host kernels. |
| The sensor is a minimal Playpen-owned one that also refuses inline, with Tetragon as the differential reference. | 7 | §8.7; §8.8; §21 "Host sensor implementation" | S05 to S09; BPF LSM availability on each supported distribution. |
| The installed service is optional. It is needed only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. | 8 | §5.2; §21 "Privileged service" | S09 and S10. |
| The filesystem default is an overlay under a subordinate-ID workload identity on Linux 7.3 or later, and a private copy otherwise. | 9 | §7.1; §21 "Filesystem default" | S04, S14, S20; behavior when the lower tree changes; the ID-mapped overlay on a host; workflow cost. |
| The hostile backend is Firecracker behind a VMM-neutral interface, rootless first. | 10 | §11.1; §21 "Hostile backend" | The reduced S16 early and the full S16 later; the host-kernel validation gap. |
| Releases come in this order: rootless `native`, a rootless `hostile` preview, then `observed-native`. | 11 | §19.1 "First shippable slice" | No evidence gate in the plan. This is a sequencing choice. |
| The write-side predicate could be a superblock comparison. | 16 | §8.1 | An S07 experiment. |

### 1.3 Adopted statements that rest on narrow or unreproduced evidence

Everything the review measured came from one workstation (Arch Linux, kernel 7.2.8, x86_64) and cooperative fixtures. One probe ran in a guest on 7.3.5. Nothing ran on a second distribution, on aarch64, or under SELinux or AppArmor. The rows below are the adopted statements most likely to be read as stronger than their basis.

| Statement in the plan | Where | Basis | Still owed |
|---|---|---|---|
| From Linux 7.3 a separate-UID workload can use a live overlay workspace without privilege. | §7.1; §14.4; §21 | Measured in a guest on 7.3.5, where real root wrote the ID maps that `newuidmap` writes on a host. | The same on a 7.3 host through `newuidmap`, and together with `pivot_root`, Landlock, and seccomp. |
| An observer can attribute a completed write after cgroup departure and reparenting, and can refuse it inline. | §8.7; §8.8; §14.4 | Measured in a guest for one `write(2)` path, with a root test program as the subject. | Load, injected loss, restart, and tampering; other effect paths; a real sandbox as the subject. |
| Some paths have no pre-operation hook: stores through an existing shared mapping, namespace joins, cgroup moves, and placement by `clone3(CLONE_INTO_CGROUP)`. | §8.8 | Source reading reported by a research pass. Not executed. | S06 and S07 confirm each one, as the plan says. |
| BPF LSM programs attach and never run where `bpf` is not an active LSM, and at least one major distribution has shipped that way. | §8.8 | Research, with sources. Active on the measured host. | A check on each supported distribution. |
| Tetragon, Falco, and Tracee each differ from the plan's origin and evidence contract. | §8.7 | Upstream documentation and source as read on 2026-11-28. Not run. | S05 to S09 evaluate them against the contract. |
| A microVM can be gated from outside without root. | §11.1; §14.4 | Measured on the one host, with Firecracker started inside pasta's namespaces. | A jail the launcher builds, a subordinate-ID VMM, Playpen's own supervisor creating the TAP device, real toolchain images, and teardown under failure. |
| No host kernel that Firecracker validates meets Playpen's floor. | §11.1; §21 | Upstream kernel policy as read on 2026-11-28. | A recorded, tested deviation, or a different floor for this backend. |
| Launch costs a median of 23.7 ms and 28.4 ms at p95. | §14.4; §19.3 | Measured on an idle workstation with a release binary that reports 0.1.0 while `Cargo.toml` says 0.2.0. | The same measurement after a rebuild. |

The review's own list is in its section "What this review did not verify".

### 1.4 Observations outside the plan text

These came from the review's spikes and are not edits to the plan. None is tracked in bones.

| Observation | State |
|---|---|
| Under today's `playpen run`, a crashing workload makes the host's root core handler store its memory image. `RLIMIT_CORE=0` does not prevent it; a hard limit of 1 does. The plan now has the control (§7.7). The shipped tool does not. | Open. |
| `target/release/playpen` reports 0.1.0 and `Cargo.toml` says 0.2.0. | Open. Rebuild, then repeat the launch baseline. |
| The local Ward head equals the pinned `9c6bd71c` with no unpushed commits, so §3.1's "Resolve unpushed Ward work" and S01's question about unpushed changes had nothing to resolve on 2026-11-28. | No action. |

### 1.5 What reviews 2 and 3 changed in the above

Sections 1.1 to 1.4 are kept as written when review 1 was adopted. These rows have since moved.

| Row | Now |
|---|---|
| 1.2, Linux 7.3 floor | Still provisional. The plan now also records review 2's alternative, a floor per profile (S02; §21). See 5. |
| 1.2, filesystem default | Reversed by review 3, change 4: private import is the default, and an overlay needs a stable lower. See 3.1 and 5. |
| 1.2, release order | Unchanged in order. Review 3, change 1, gives each release its own claim manifest and gate (§19.1; §19.2). |
| 1.2, superblock predicate | Partly tested by review 2. It holds only when the upper layer has a superblock of its own (§8.1). |
| 1.3, paths with no pre-operation hook | The `clone3(CLONE_INTO_CGROUP)` item is now measured by review 2 (§14.5). The others are still source reading. |
| 1.3, microVM gated from outside | §14.4 said the VMM could not delete its TAP device. Review 2 showed it can, through `TUNSETPERSIST`. Corrected in §14.4, §14.5, and §11.1. |
| 1.3, launch time | Repeated by review 3 with a clean build of 0.2.0: median 22.7 ms, p95 28.6 ms (§14.6; §19.3). |
| 1.4, stale release binary | `target/release/playpen` still reports 0.1.0. A clean offline build into a scratch directory reports 0.2.0 and has the SHA-256 review 3 recorded. |

## 2. Review 2

[`sandbox-plan.review.2.md`](sandbox-plan.review.2.md) was written on 2026-11-28 by another agent against the plan as committed in `e1b4fee`. Its evidence is in `sandbox-plan.review.2.spikes.zip`: six probe programs, run as an ordinary process or in disposable guests on kernel 7.2.8, and the patches.

Its twelve changes were folded in on 2026-11-28 together with review 3. The bundle's combined patch was applied first, unmodified (SHA-256 `a68e26a8e8136e75742531410340b5869a117267dd5db627dc3092a680ec01a5`). The passages marked **M** below were then replaced, because the checks in section 4 contradicted or narrowed them. Two changes are adopted with wording edits only, ten are adopted modified, and none is deferred or rejected.

### 2.1 Changes

| # | Change | Disp. | Where | What was modified |
|---|---|---|---|---|
| 1 | Record crashes from pidfd exit information; handle coredump-socket hosts | M | §7.7; S13 | systemd's receiver arrived in 262, not 258, and was inactive on the reference host. The launcher keeps one core limit of 1 on every host, not a separate 0 on socket hosts. The pipe-mode `%F` case and Landlock's exemption are stated. |
| 2 | Inline refusal is not proof of enforcement divergence | A | §8.8 | Wording only: the Fedora example is marked unchecked, and the `CLONE_INTO_CGROUP` bullet now says measured. |
| 3 | Propagate origin in `lsm/task_alloc` | M | §8.2; §8.3 "Task lifetime"; S06 | The child's cgroup is read at a fork tracepoint, not in `task_alloc`, where it is still the root set. `task_newtask` is preferred for that stage. |
| 4 | Identify peers by pidfd | M | §4.1; §8.6; S10 | The behavior for a reaped peer dates from 6.16, not 6.5. A failed origin lookup is a refusal. Rootless runs, which have no origin map, use a descriptor connected before release. |
| 5 | PID namespace held by an autokill pidfd; empty mount namespace | A | §6.1 step 7; §7.5; S03 | Wording only: "structurally eliminated" and "atomically" removed. |
| 6 | Set-user-ID files, hard-link read scope, and the superblock predicate | M | §7.1; §8.1; §10.4 | Rewritten from a measurement on 7.3.5. Stripping at promotion is the control that matters; `nosuid` mounts are a second layer. A loop-image upper layer needs the installed service. |
| 7 | One namespace arrangement for `pasta`, the pass broker, and a subordinate ID | M | §3.2; §7.4; §19.1 item 1 | The proposed split into sibling user namespaces cannot be built. Replaced by one operator-rooted user namespace, with the broker reached over a descriptor connected before release. |
| 8 | Per-run subordinate IDs | M | §7.2; §9.6 | The statement about rootless container engines is corrected. A host that also runs containers needs a reserved range. One ID pair per run by default. |
| 9 | File-effect hook inventory, read side, and two-tier policy | M | §8.3 "File effects"; §8.7; S07 | LSM hooks are preferred and the internal symbols are listed as candidates. `fallocate` and AIO added. |
| 10 | Firecracker device and TAP constraints; a floor per profile | M | §11.1; S02; reduced S16; §21 "Supported Linux floor" and "Hostile backend" | The list of distributions with a group-restricted `/dev/kvm` is corrected. The claim that 7.3 is the likely longterm kernel is removed. The per-profile floor is recorded as the alternative and not adopted (see 5). |
| 11 | Read-only root layout; socket-family allowlist | M | §7.1; §7.2; §7.3 | The netlink exception is stated precisely. Socket type and the 32-bit `socketcall` entry added. |
| 12 | Record of the third run; references | M | Status line; §14.4 "Rootless microVM"; new §14.5; Appendix A (P11, L18, L19, O16) | §14.5 is rewritten to carry both the review's probes and the rechecks. |

## 3. Review 3

[`sandbox-plan.review.3.md`](sandbox-plan.review.3.md) was written on 2026-11-28 by another agent against `e1b4fee`, with review 2 in view, and committed in `05b4270`. Its evidence is inline in its "Evidence notes": fixtures, raw timing samples, and methods.

Its eleven diffs were applied in order after review 2's patch, with the alternate context it supplies for the last hunk of change 4. The mechanical result had the SHA-256 the review states for that order (`48876e7b3397c967dc10532654ece140676e7fcb4fad8c021a7cba3e30681ea4`). Eight changes are adopted as proposed and three are adopted modified.

### 3.1 Changes

| # | Change | Disp. | Where | What was modified |
|---|---|---|---|---|
| 1 | Each release has its own required claims and tests | A | Implementation priorities; §6 introduction; §6.1 step 5; §15 introduction; §19.1 (WP1 to WP3, first slice); §19.2; §22 | |
| 2 | Qualify the binary users execute; evidence custody | M | §14.2 "Evidence custody"; §16.3; §19.3 | The custody paragraph no longer cites a revision of its own file and points to the manifest in section 7 here. The baseline row keeps the 100 ms budget. |
| 3 | Who installs the second-stage policy, and when untrusted input may run | A | §7.3; S12 | |
| 4 | Which version of a workspace the command receives | M | §7.1 (mode table, measured paragraph); S04; §21 "Filesystem default" | Adopted in substance: private import is the default and an overlay needs a stable lower. Added: an explicit `unpinned` overlay over a live checkout, reported as having no established source version and offered only if S04 shows bounded behavior. |
| 5 | A lost launch reply is safe to reconcile | A | §6.1; ADM-09 | |
| 6 | A receipt is bound to the invocation its consumer is evaluating | A | §13.2; INT-04 | |
| 7 | When the last event and the closure record are durable | A | §9.2; §9.3; EVD-07 | |
| 8 | Publish output without losing another writer's edits | A | §10.4; §19.1 | |
| 9 | Bound captured streams where the trusted process reads them | A | §7.6; S19; §18.2 | |
| 10 | Conserve shared budgets across sibling runs | A | §7.5; S20; §17.1 | |
| 11 | Qualify the microVM packet paths and the VMM jail separately | M | §11.1; VM-06 | Merged with review 2's change 10 in the same paragraphs. Review 1's sentence that the existing firewall serves "with forwarding rules added" is corrected: the grant model is reused, the installed ruleset is not. The inline link became [B13]. |

Review 3's measurements are recorded in the plan as a new §14.6.

## 4. Checks made on reviews 2 and 3

Made on 2026-11-28 on the reference host without sudo. Scripts, outputs, and the exact source lines are in `sandbox-plan.disposition.checks.zip`. "Guest" means a disposable KVM guest with no network interface and no host share.

| Claim checked | How | Result |
|---|---|---|
| Review 2, 7: a workload in a sibling user namespace can join the network supervisor's network namespace | Host, `unshare` and `nsenter`; `netns_install` in Linux 7.2 | Refused with `EPERM` in every sibling case. Allowed only after joining the owning user namespace. The proposal fails. |
| Review 2, 7: `pasta` cannot attach when namespace root is a subordinate ID | Host, Playpen's option list, four ID maps | Narrower than stated. `pasta` fails only when the process it is pointed at runs as a subordinate ID, and `--no-netns-quit` lifts even that. The review's guest runs all printed the same no-route message. |
| A subordinate-ID workload works inside an operator-rooted namespace | Host, `setpriv` inside the namespace | Host UID 100999, no capabilities, link change and ruleset listing refused, operator-only file refused, supplementary groups cleared. |
| Review 2, 7: the pass broker refuses a subordinate-ID peer | `src/broker.rs` | Confirmed. The peer's UID must equal the caller's. |
| Review 2, 6: a workload can leave an operator-owned set-user-ID file | Guest on 7.3.5 through the ID-mapped view | Confirmed: owner 1000, mode 4755 in the upper layer. Not honored when executed through the run's mounts; honored after an owner-preserving copy to a host filesystem. The review had inferred this from a 7.2 overlay without ID mapping. |
| Review 2, 6: an in-tree hard link to an outside file is readable | Same guest | Confirmed. |
| Review 2, 3: read the child's cgroup in `task_alloc` | `kernel/fork.c`, `kernel/cgroup/cgroup.c` in 7.2 | Wrong hook. The child holds the root cgroup set until `cgroup_post_fork`. Not measured. |
| Review 2, 3: `io_uring` workers bypass `sched_process_fork` | `kernel/fork.c` | Confirmed. The tracepoint is raised only in `kernel_clone`; `task_newtask` is raised in `copy_process`. |
| Review 2, 1: pidfd coredump information appears only for socket-mode dumps | `fs/coredump.c`, `fs/pidfs.c` | Incomplete. It is also recorded in pipe mode when the pattern has `%F` and the helper starts. The conclusion stands, because a limit of 1 aborts first. |
| Review 2, 1: systemd 258 and later enable the coredump socket by default on Arch and Fedora | systemd 262 release notes and units on the host | Version is 262. Enabled by preset upstream; inactive on this Arch host, whose pattern is a pipe. Fedora not checked. |
| Review 2, 1: set the core limit to 0 on socket hosts | systemd 262 `coredump-context.c`, `coredump-submit.c` | Unnecessary. The receiver stores nothing below one page, so the limit of 1 serves on every host. Not run against a live receiver. |
| Review 2, 4: peer pidfds for reaped peers since 6.5 | `net/core/sock.c` at 6.15 and 6.16; `bpf_task_storage.c` | Since 6.16. A task-storage lookup by pidfd returns no entry for an exited task. |
| Review 2, 8: rootless Podman maps container root to host UID 100000 | Podman documentation | Wrong. Container root is the operator's own UID; host 100000 is container UID 1. |
| Review 2, 10: `/dev/kvm` is `0660` on Debian, Ubuntu, Fedora, and RHEL | systemd 262 build options; Ubuntu and CentOS Stream 10 packaging | `0666` by systemd's default and in CentOS Stream 10; `0660` in Ubuntu. Debian and Fedora could not be fetched. |
| Review 2, 10: a capability-less VMM can remove its TAP device | `drivers/net/tun.c` | Confirmed. `TUNSETPERSIST` has no capability check of its own. |
| Review 2, 10: 7.3 is the leading candidate for the 2026 longterm kernel | kernel.org release list | Unsupported. 7.4-rc4 was mainline on 2026-11-22, so 7.4 is the year's last release. |
| Review 2, 11: 48 modules loaded by the socket-family sweep | `docs/DESIGN.md` | Confirmed: 48 modules for 18 families on 7.2.8. |
| Review 2's patch and review 3's diffs apply as each states | `git apply` on the plan at `e1b4fee` | Clean. The stage hashes equal the ones review 3 gives. |
| Review 3, 2: binary identities and harness rows | Clean offline build; `src/qualification.rs` | Confirmed. The rebuilt binary has the SHA-256 the review records. |
| Review 3, 2: launch baseline | 50 warm launches of the rebuilt binary | Median 22.9 ms, p95 30.1 ms, against the review's 22.7 and 28.6. |
| Review 3, 3, 4, 7, 8: seccomp status, input capture, closure model, and publication fixtures | Review's fixtures run again, the file fixture on tmpfs only | Same results. |
| Review 3, 7, 9, 11: report writer, Ward stderr reader, firewall topology | `src/report_file.rs`; Ward `crates/ward-adapter/src/lib.rs` at the pinned revision; `src/ruleset.rs`, `src/nft_readback.rs` | Confirmed as described. |

Not checked: the hook counts and write-path results of review 2's BPF probes, which were read from its captured output and not run again; Firecracker's handling of `/dev/kvm` and TAP descriptors; Cloud Hypervisor's descriptor intake; review 3's ext4 runs of the file fixture.

## 5. Positions left for the owner after reviews 2 and 3

| Position in the plan | From | Alternative | Settled by |
|---|---|---|---|
| The floor stays provisionally at Linux 7.3 for every new profile. | Review 1, kept | Review 2's floor per profile: 6.18 for `hostile` and for a `copy`-only `native`. It needs a second launcher path with qualified fallbacks. | S02. |
| The default workspace is a private import. On a filesystem without reflinks that is a full copy before the first instruction (3.1 GB for the measured tree). | Review 3, change 4 | Review 1's overlay over the live checkout, which the kernel leaves undefined when the checkout changes. | S04 and S20: time to usable work, and what a workload sees when the lower changes. |
| An `unpinned` overlay over a live checkout stays available as an explicit, reported option. | Added during integration | Drop it, and offer overlay only over a stable lower. | S04. |
| One operator-rooted user namespace; the supervisor stage runs as the operator and drops to a subordinate ID. | Integration, replacing review 2, change 7 | Keep namespace root at a subordinate ID and start `pasta` with `--no-netns-quit`, or point it at a process that still runs as the operator. | S03, including the ID-mapped overlay under this map. |
| The pass broker is reached over a descriptor connected before release. | Integration | Teach the broker to accept the run's allocated UID. | WP3 design; S10. |
| `native` ships without observer registration, with independent effect coverage reported as `not_assessed`. | Review 3, change 1 | Hold every release until the observer exists. | A scope decision. |
| One subordinate ID pair per run; a reserved range on hosts that also run rootless containers. | Review 2, change 8, modified | Review 2's two pairs per run, allocated from the top of the shared range. | S03. |
| The first output handoff is create-only. Editing the operator's tree in place waits for WP6. | Review 3, change 8 | In-place promotion in the first release. | S14. |

## 6. Adopted statements that rest on narrow evidence

Additions to 1.3. The host and its limits are the same: one workstation, Arch Linux, kernel 7.2.8, with one guest kernel at 7.3.5.

| Statement in the plan | Where | Basis | Still owed |
|---|---|---|---|
| At `task_alloc` the child still holds the root cgroup set. | §8.2; §14.5 | Source reading of Linux 7.2. | A BPF read at both hooks for a `CLONE_INTO_CGROUP` child (S06). |
| A limit of 1 stops storage on a coredump-socket host. | §7.7; §14.5 | Source reading of systemd 262. | A crash under a live `systemd-coredumpd` (S13). |
| The operator-rooted namespace carries a subordinate-ID workload. | §7.4; §14.5 | Measured on the host with `setpriv`, not with Playpen's launcher. | The same under the launcher, with the nested user namespace, and with the ID-mapped overlay under this map (S03). |
| A set-user-ID file left through the ID-mapped view is honored only after a preserving copy. | §7.1; §14.5 | One guest run on 7.3.5 with a tmpfs upper layer. | An upper layer on a disk filesystem; a 7.3 host. |
| Six of seven write paths miss the `vfs_write` probe; copy-up raises `file_open` four times. | §8.1; §8.3; §8.7; §14.5 | Review 2's guest output, read and not run again. | S07. |
| A peer pidfd survives the peer's reaping, from 6.16. | §4.1; §8.6 | Review 2's measurement on 7.2.8; the version from source. | A run on 6.18 if the per-profile floor is chosen. |
| `/dev/kvm` modes by distribution. | §11.1 | Build files for systemd, Ubuntu, and CentOS Stream 10. | Debian and Fedora; a real host of each kind (reduced S16). |
| Firecracker opens `/dev/kvm` by path and takes its TAP by name. | §11.1 | Review 2's reading of upstream. Not checked. | Reduced S16. |
| Overlay behavior when the lower changes is "undefined". | §7.1 | Kernel documentation. Never observed here. | S04. |
| Launch baseline of 22.7 ms. | §14.6; §19.3 | Two runs of 50 on an idle workstation. | Sample counts and a second host (S20). |

## 7. Evidence custody

None of the archives is in the Git tree, and neither are the first two review documents. The SHA-256 values identify the files present in the working copy on 2026-11-28.

| File | SHA-256 | Produced by | In Git |
|---|---|---|---|
| `docs/sandbox-spikes.zip` | `bd107221a565e9d398280b6fc13a4b996c0d30d774b4774a4651b890a885bfe7` | The plan's own spike bundle (§14.2) | No |
| `docs/sandbox-plan.review.1.md` | `fef1afbbae53a1a2f1fc056aa9a57740458e8dba1f8ae4e73d337c70ca546148` | Review 1 | No |
| `docs/sandbox-plan.review.1.spikes.zip` | `37460a8ea2e27ebcd59fd7328a8b0c89fa65d66954a78d10711917e1a0fb3357` | Review 1 (§14.4) | No |
| `docs/sandbox-plan.review.2.md` | `06e256847b796c33d8c26481594df697e06f28404230f1de27bc7c6cf2b3da3a` | Review 2 | No |
| `docs/sandbox-plan.review.2.spikes.zip` | `97d4b3a16cec284561bf03a4257afdaae5de07350ca4f0566181f0c893c80e7d` | Review 2 (§14.5) | No |
| `docs/sandbox-plan.review.3.md` | `fe5492ccd048dc06629cf36d9fc90195a2e001da4bc2cc1d1dad99a1b9e11e4c` | Review 3 (§14.6) | Yes, `05b4270` |
| `docs/sandbox-plan.disposition.checks.zip` | `0b9ca0f1c48c4ed39eb8b732eb2eb88f595abb0fe8509dfe826d4446745e8ea3` | The checks of section 4 (§14.5) | No |

The plan after reviews 2 and 3 has SHA-256 `a3d6885ba3c896999df5b190a371673140b9115e0be7213c65d4db44540ebe7a` and 1,973 lines. `06-fold/rebuild.sh` in the checks archive reproduces it from the plan at `e1b4fee`, review 2's combined patch, and review 3's diffs.

## 8. Observations outside the plan text, after reviews 2 and 3

Additions to 1.4. None is tracked in bones.

| Observation | State |
|---|---|
| The crash-image leak under today's `playpen run` (1.4) is unchanged. | Open. |
| `src/broker.rs` accepts only a peer with the caller's UID, so `--pass-broker` will refuse any workload under a separate identity. | Open. Part of WP3. |
| The qualification runner treats an unsupported optional row as acceptable, and six of its rows test a source tree, not the installed binary (review 3, changes 1 and 2). | Open. |
| Ward's adapter reads standard error without a bound (review 3, change 9). | Open, in Ward. |
| The evidence archives and the first two reviews are not in Git (section 7). | Open. Commit them or record where they are kept. |
