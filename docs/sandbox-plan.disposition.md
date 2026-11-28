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
