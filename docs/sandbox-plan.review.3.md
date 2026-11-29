# Review 3 of the Playpen sandbox plan

Reviewed `docs/sandbox-plan.md` at `e1b4fee` on 2026-11-28 (US/Eastern). Review 1 is incorporated. Review 2 proposes changes against the same 1,828-line plan. The disposition records adoption through Review 1. The edits below are proposals. [Plan](sandbox-plan.md) · [Disposition](sandbox-plan.disposition.md)

## Executive summary

**Proceed with a rootless prevention-only prototype. Freeze its release contract separately from protected observation, Ward proof consumption and the microVM.** The plan already has three decisions worth preserving. The detector judges effects against the operator’s original policy. A confirmed finding survives a coverage gap while its source remains trusted. Ward keeps ownership of its historical evidence. The largest remaining risk is that a consumer can read a stronger promise into a result than the producer actually demonstrated.

Start with one offline build or test on a declared toolchain and private inputs. Include an ordinary editor save during input capture, child exit with a background writer, retrieval or declared disposal of output, and refusal when a required primitive is absent. A successful run should produce useful output and a prevention receipt with independent observation marked `not_assessed`. Keep Review 2’s namespace/subordinate-ID and pass-broker composition work on this path for configurations that advertise those features. Its proposed observer, coredump and TAP changes still need their own decisions.

| Decision | Evidence that changes it |
|---|---|
| Ship the rootless command | The packaged executable passes a fixed manifest for its claimed host and workspace combination. The command’s status, captured bytes and cleanup agree with external fixtures. |
| Accept a staged Ward execution | A trusted bootstrap completes both policy transitions before receiving untrusted input. Ward verifies a receipt for its own invocation, inputs and required outputs. |
| Ship an observed effect family | Its independent control and loss tests pass. Each source can close an interval and the journal can survive interruption without converting a missing tail into complete coverage. |
| Promote the VM preview | The guest packet paths, VMM jail and remaining host-side resource charges have independently qualified scopes. A guest boot time alone settles none of these. |

On this host a clean 0.2.0 build ran the existing offline wrapper in **22.7 ms median and 28.6 ms p95** over 50 measured invocations. Separate fixtures showed a private two-file import can contain a source combination that never existed, a plain rename can overwrite an intervening save, and two different seccomp policies can produce identical status fields. These are measurements of specific mechanisms. The proposed profiles still need the integration evidence above. [Methods and results](#evidence-notes)

## Proposed changes

P0 items settle the meaning of a release, a workspace, a policy transition, or a receipt before a consumer relies on it. P1 items gate the named feature when it is enabled. The effort estimates describe the indicated change in scope. Each numbered diff applies to the plan at `e1b4fee`. [Patch verification and Review 2 integration](#patch-verification)

### 1. Give each release its own required claims and tests

**P0 · high impact, low planning effort**

**Current state.** Rootless `native` promises prevention with self diagnostics. Yet §6.1 requires a protected observer handshake at every launch, §15 freezes the contract on sensor and VM results, §19.1 says nothing is usable before WP5, and §19.2 requires successful-effect detection and Ward workloads for every profile. Making those requirements optional at run time would also make it too easy to omit them from `observed-native`.

**Proposed change.** Give each named profile a versioned list of guarantees, prerequisites and mandatory scenario IDs before the first release candidate. Separate the WP3 release decision from the decisions to ship the sensor, VM, witness and Ward integration. Preserve the project-wide research agenda.

**Rationale.** The existing qualification runner treats an unsupported optional row as acceptable. A list of required cases supplied by the person running CI cannot define a distributable profile. The same machine should be able to qualify a prevention-only run and correctly refuse an observed run. [Qualification result calculation and per-case selection](../src/qualification.rs)

**Benefit.** A maintainer can decide whether to ship the first useful command and say exactly why a stronger command is unavailable.

**Trade-off.** The maintainers must version the list alongside each claim and review additions, exclusions and retirements. That work is small compared with maintaining two interpretations of a green result.

**Implementation and acceptance.** Gate one offline build/test command with explicit inputs, exit/stream results and verified task cleanup. Run CI once without an observer and once with a required observed row missing. Expect `native` eligibility in the first case if its own requirements pass, and an ineligible `observed-native` in the second. `network-only` keeps its existing CLI and evidence meaning.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -44,4 +44,4 @@
 |---|---|
-| First | Run the deciding spikes on real kernels (§15), then freeze the contract against their results. |
-| Next | Ship one narrow profile end to end without the installed service: rootless `native` with filesystem, process, syscall, and resource confinement, accurate failure reporting, and reliable cleanup (§19.1). Then add protected observation. |
+| First | Complete the deciding spikes for the profile being built (§15). Freeze its contract and mandatory qualification cases before measuring a release candidate. |
+| Next | Ship one narrow rootless `native` profile with filesystem, process, syscall and resource confinement, accurate failure reporting and reliable cleanup. The VM preview and protected observation each have an independent release decision (§19.1). |
 | Migration | Move generic mechanisms out of Ward; retain Ward's semantic policy and historical evidence verification. |
@@ -289,2 +289,4 @@
 ## 6. Security invariants and admission contract
+
+Scope each invariant to the property it governs. Every profile requires admission, declared authority, failure reporting and ownership of cleanup. A profile advertising protected origin/effect evidence must satisfy every invariant for that evidence. Record applicability and the reason for each exclusion in the fixed release manifest.

@@ -319,3 +321,3 @@
 4. Create private workspace/HOME/tmp/devices, run identities, cgroup/resource limits, network controls, and journal. No untrusted workload code is released yet.
-5. Register the run with observer and response controller. Allocate mandatory lineage state; execute a trusted end-to-end sensor readiness fixture. Establish a mandatory witness lease if requested.
+5. Arm each observer, response component and witness required by the admitted profile, and verify readiness within its trust domain. Allocate required lineage and lease state. For prevention-only execution, record independent effect coverage as `not_assessed`.
 6. Create a parked trusted child **atomically in its cgroup** using `clone3(CLONE_INTO_CGROUP)` when qualified, and obtain stable task handles. A fallback is allowed only if a trusted parked stub is provably the only code that can run before placement; general `spawn()` then attach is inadequate.
@@ -968,3 +970,3 @@

-The spikes fall into three groups, and only the first gates the architecture. **Deciding spikes** answer whether the design is possible and at what privilege: S02, S03, S05–S09, and the reduced S16. Run them before the contract is frozen, because their results change it. **Conformance spikes** can only run against something that exists: S10, S14, S19, S21, and S22 are the acceptance tests of WP6, WP7, WP9, and WP10 and are scheduled with those packages. The rest (S01, S04, S11–S13, S15, S17, S18, S20) are bounded investigations that proceed in parallel.
+Schedule feasibility by the claim it decides. WP0 and the common request/refusal contract come first. For `native`, resolve S02/S03 and the workspace, network, host-helper and cleanup paths in S04/S11/S13/S15 for the shipped configuration. S05–S09 decide protected observation. Reduced S16 decides the microVM preview. S12 gates a staged-runtime consumer, S10/S14 gate the corresponding broker/export features, S19 gates Ward migration and S21 gates witnessing. S18/S20/S22 contribute the model, performance and update cases needed by each released slice. S17 is a bounded comparison. Record a decision for each applicable spike before freezing that claim.

@@ -1385,5 +1387,5 @@
 | WP0 — Baseline | Current source/call-site/requirement inventory | None | S01; every execution path classified. |
-| WP1 — Contract | Normative semantics, profiles, report v2, trust/coverage model, reference interpreter | WP0; frozen only after WP2's deciding spikes | Small model and adversarial schema/policy fixtures. |
-| WP2 — Feasibility | Real-machine primitive, sensor, privilege, and effect prototypes, including a reduced microVM slice | WP0 | Deciding spikes S02, S03, S05–S09, and reduced S16 each have a recorded outcome and design decision. |
-| WP3 — Native boundary | Preserved network plus files/processes/devices/env/syscalls/resources, atomic launch | WP1, WP2 | Required prevention/launch/lifecycle corpus passes. |
+| WP1 — Contract | Versioned common semantics and the claim manifest for each profile | WP0, then relevant WP2 results per profile | Freeze each claim with its success, refusal and uncertainty fixtures. |
+| WP2 — Feasibility | Independent native, observation and microVM investigations | WP0 | Publish decisions per §15. WP3 consumes the native results, WP4 the observation results and WP8 the reduced S16 result. |
+| WP3 — Native boundary | Rootless prevention, diagnostics and cleanup | WP1 native contract and WP2 native results | Native release manifest passes, including the real workload and all required refusal/cleanup cases. |
 | WP4 — Protected service | Identity-separated admission/loader/observer/response, bounded protocol | WP1, WP2 | Same-UID/IPC/tamper and loss tests pass. |
@@ -1400,3 +1402,3 @@

-**First shippable slice.** The table is a dependency order, not a release plan, and nothing in it is usable before WP5. Define the first releases as the smallest profiles whose claims can be fully qualified:
+**First shippable slice.** WP3 plus the applicable packaging and qualification work in WP10 can ship rootless prevention. WP4 and WP5 gate protected observation. A preview has its own explicit claim manifest. After the prevention release, promote the VM preview and observed profile as their respective gates pass.

@@ -1412,11 +1414,21 @@

+Build the mandatory case list from `(scenario, claim, phase)`. Several §16 rows combine prevention and observed effects. Split their assertions so an unsupported observation phase cannot skip a mandatory prevention check or be counted as covered. Examples follow.
+
+| Configuration | Selected mandatory assertions illustrating the manifest |
+|---|---|
+| Offline `native` command | ADM-01–04 for refusal/release, OBJ-01–03 for object prevention, NET-03 for channel prevention, LIFE-01–03 for bound tasks, limits and cleanup, plus the real offline workload. Independent effect coverage is `not_assessed`. |
+| `observed-native` with a completed file-write claim | The applicable `native` assertions plus a successful-write oracle, OBS-01/02 for origin after departure, OBS-04/07/08 for loss, OBS-12 for unrelated subjects, and EVD-04/05 for final classification. Every advertised write path needs its own control. |
+| VM preview with outer transport evidence | Reduced S16 on the declared host, NET-01/05 for advertised transports and cuts, VM-03/04 for bounded output and teardown, and external receiver observations. Guest process attribution is outside this preview. |
+
+Freeze the full applicable list for each advertised configuration. These rows illustrate selection and phase splitting.
+
 A profile ships with its stated claims only when:

-- Required conformance cases pass on every advertised host/configuration, with unavailable/inconclusive cases visible and blocking.
-- Positive-effect detection, false-attribution controls, and observation-failure tests pass independently of prevention tests.
+- A versioned profile manifest fixes the claim IDs, required scenarios, supported combinations and explicit exclusions before testing. Missing, duplicate, stale, failed, unavailable or inconclusive required results block release. Record an unclaimed property as `not_assessed`.
+- Every protected observation claim has successful-effect, false-attribution and loss controls in addition to prevention tests. `native` requires launch, prevention, resource, compatibility, failure reporting and cleanup evidence. A preview publishes only the specific effects and configurations it has qualified.
 - No unresolved critical source, identity, startup, authority, closure, or evidence defect contradicts the contract.
 - Installation, upgrade, refusal, crash recovery, uninstall cleanup, and privileged-service boundaries are reviewed and exercised.
-- Real Ward and non-Ward command workloads pass with bounded documented compatibility exceptions.
+- Run a real non-Ward command for each shipping profile. Require a real Ward workload and compatible evidence verification for each Ward workflow advertised as migrated.
 - Exact artifacts, coverage, performance results, residual assumptions, and update/requalification rules are published.
-- A reviewer independent of the implementing change has examined the privileged IPC, launch path, observer identity model, and evidence conclusions.
+- A reviewer independent of the implementing change has examined the launch path and each privileged interface, identity model and evidence conclusion used by the shipped profile.

@@ -1496,3 +1508,3 @@

-The work is complete for the first Linux product when Playpen can admit a command under a precise, demonstrated boundary; preserve its descendants' origin; detect qualified successful unauthorized effects even after a containment departure; distinguish trusted findings from missing/untrusted observation; revoke and account for authority; and produce an accurate verifiable report.
+The first Linux prevention release is complete when a real command runs under the published `native` manifest and all its mandatory cases pass. The Linux product with protected observation is complete when Playpen also preserves descendant origin, detects qualified effects after departure, distinguishes gaps and trust loss, revokes and accounts for authority, and produces a verifiable receipt.

```

</details>

### 2. Qualify the binary users execute and make the evidence retrievable

**P0 · high impact, low effort to establish the baseline**

**Current state.** §16.3 binds many component identities, but the current harness uses two binary-selection mechanisms. Six integration rows invoke `cargo test` against `--source`. Their tests use `CARGO_BIN_EXE_playpen`. The routed-peer row uses the trusted source fixture with an explicit path to the running binary. The checked-in plan also refers to spike archives absent from its Git tree. [Qualification harness](../src/qualification.rs) · [Example integration test](../tests/run.rs) · [Recorded routed-peer qualification](qualification-second-linux.md)

**Proposed change.** Record the harness identity and the exercised binary identity separately for each row. Run release cases against the installed package in a fresh environment with prebuilt trusted fixtures. Add an artifact manifest for the earlier measurements. Record the rebuilt 0.2.0 baseline alongside the historical one.

**Rationale.** The pre-existing `target/release/playpen` here reports 0.1.0. A clean offline release build reports 0.2.0 and `pass-broker-v1`. Both version outputs and binary digests are in the evidence notes below. A rerun of a source test from the same directory could exercise a third binary. This distinction also applies when an instrumented qualification build and the distributed build differ.

**Benefit.** A user with the released package can reproduce the applicable checks. Reviewers can tell which observed numbers or component properties transfer to the release.

**Trade-off.** A small separately versioned fixture bundle and a digest per subject add packaging work. Development checks remain useful for source regressions.

**Implementation and acceptance.** Try qualifying package A using a harness built from revision B. Accept a package row only when its expected executable, helpers and fixture identities match the actual subjects. Accept a fault-fixture result only for the unchanged components it exercised, with an explicit link to the production configuration and separate production-path controls. Run one clean-checkout evidence retrieval before citing prior spikes as release inputs. Restrict a privileged service to authenticated packaged tests. Keep arbitrary `--source` builds in the explicitly trusted developer workflow.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -939,4 +939,6 @@
 Run from the unpacked spike directory after reading its README. Exit 77 is an unavailable-prerequisite result; it must not be treated as success by CI. The driver does not implement Playpen's proposed architecture.

+**Evidence custody.** The plan revision `e1b4fee` references local ZIP files for §14.2 and §14.4. Neither archive is in that Git tree. Maintain an access-controlled or distributable manifest with archive SHA-256, producing revision, run ID and retrieval location. Test retrieval and the recorded checksums from a clean checkout. Track availability separately from reported results. [Review 3 baseline and archive fingerprints](sandbox-plan.review.3.md#evidence-notes)
+
 ### 14.3 Design changes already justified

@@ -1276,4 +1278,6 @@

 Cache qualification only for a defined validity domain. A changed kernel, sensor, image, policy compiler, or security-relevant setting invalidates affected results. Runtime readiness checks complement, rather than replace, full qualification. Treat temporary test instrumentation as a different build identity from a production release.
+
+Record the driver, actual subject executable and helper/observer identities for each scenario. Installed-package qualification launches the exact package artifact using a separately authenticated fixture. Preserve source-tree tests as development evidence. For an instrumented run, name the components that differ, the identical components its result supports, and the complementary checks run on the distributed configuration. A caller's selection of optional tests cannot replace a profile's release manifest.

 ## 17. Verification, fuzzing, and operational security
@@ -1429,5 +1433,5 @@
 | Metric | Initial target / reporting rule |
 |---|---|
-| Warm native control-path launch overhead | Baseline: today's network-only launch of a trivial command measures median 24 ms, p95 28 ms on the reference host (§14.4). Budget the added confinement against that baseline, with a p95 ceiling of 100 ms, excluding explicitly reported input materialization and command runtime. |
+| Warm native control-path launch overhead | Existing network-only reference on Arch x86_64, Linux 7.2.8: the §14.4 run measured 23.7 ms median and 28.4 ms p95. Review 3 rebuilt 0.2.0 from `e1b4fee` offline and measured 22.7 ms median and 28.6 ms p95 over 50 warm launches, compared with 0.39 ms and 0.61 ms for bare `true`. These are end-to-end process times. Time the new native setup, input capture, command and cleanup separately when judging the proposed 100 ms control-path p95. |
 | Ordinary CPU-heavy build/test runtime | Investigate median overhead below 5%; report p95 and workload distribution. |
 | Syscall/metadata-heavy workload | Publish measured overhead separately; investigate sustained regressions above 20%. |
```

</details>

### 3. Identify who installs the second-stage policy and when the first untrusted byte can run

**P0 · high impact, bounded implementation for one runtime**

**Current state.** §7.3 and S12 name the correct synchronization mechanisms, but leave a critical handoff implicit. Seccomp and Landlock apply to the caller and eligible threads. An external Playpen supervisor cannot point these calls at an arbitrary running analyzer. The two calls also have separate success results. A per-thread status read shows a filter mode and count. [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html) · [Landlock kernel design](https://docs.kernel.org/security/landlock.html) · [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)

**Proposed change.** Keep an attested or otherwise authenticated, immutable bootstrap inside the process that needs the transition. Hold untrusted source, startup hooks, plugins and delegated work behind a supervisor gate until that bootstrap completes both restrictions. Admit a fresh, already restricted worker when the runtime cannot make that ordering trustworthy.

**Rationale.** Two fresh processes in the review each added one TSYNC seccomp filter. Both reported `NoNewPrivs=1`, `Seccomp=2`, `Seccomp_filters=2`. One could call `getppid` and the other received `EACCES`. Those status fields cannot identify which policy was installed. Ward already has a pinned strict bootstrap with a challenge-bound readiness exchange. Its legacy stub follows a different path. [Ward strict executor](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/support/ward-sros-executor/README.md) · [Ward legacy stub](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-stub-analyzer/src/main.rs)

**Benefit.** S12 can identify an eligible runtime and give a precise refusal for an analyzer with only a self-reported readiness string.

**Trade-off.** Each supported staged runtime needs a trusted bootstrap and an audited initialization path. Launch-time restrictions suffice for commands with no staged requirement.

**Implementation and acceptance.** Give the fixture a valid first phase, a failed second phase, and an untrusted-input sentinel. Require no input handoff, no ready receipt and confirmed teardown on partial success. Test the legal transition with threads already present and account separately for any pre-existing processes. The local probe only established the limits of `/proc` readback.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -402,5 +402,7 @@
 Do not use seccomp user notification to inspect mutable pathname memory and then `CONTINUE` a syscall as the authoritative filesystem policy. The interface documents the race. A narrow broker may copy/validate inputs, perform a permitted operation itself, and return a bounded result/FD under independent kernel restrictions; this still adds trusted code and must handle cancellation/replay. [L6]

-For staged restriction after startup, use the kernel's all-thread synchronization, not a cooperative runtime hook: install the seccomp filter with `SECCOMP_FILTER_FLAG_TSYNC` (and `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`, so that failure is an error and not a thread ID) and enforce the Landlock ruleset with `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI 8). Each either applies to every thread of the process or fails. On Linux 7.2 a thread created before a Landlock restriction kept its access without the flag and lost it with the flag (§14.4). A workload-authored acknowledgement alone still cannot prove the transition happened. Seccomp state is readable from outside per thread (`Seccomp`, `Seccomp_filters`, and `NoNewPrivs` in each thread's status for a pidfd-identified process); Landlock has no such field, so rely on the call's all-or-nothing result and probe it in qualification. Neither flag reaches other processes of the workload: restrict those at their creation, or use a process arrangement that makes the transition enforceable. Model the pre-transition authority explicitly. [L11] [L12]
+Staged restriction runs inside a measured, trusted bootstrap of the process being restricted. Use `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_TSYNC_ESRCH` and `LANDLOCK_RESTRICT_SELF_TSYNC` on a qualified ABI. Each syscall synchronizes its own mechanism across eligible threads or fails. Record the two results separately. Other processes need their own restrictions. The 7.2 measurement in §14.4 demonstrates Landlock thread synchronization. [L11] [L12]
+
+Keep untrusted inputs, dynamic startup code and permission to start independent workers behind a supervisor-controlled release gate until both steps succeed. Bind ready to this launch challenge, the verified bootstrap/runtime and the authorized phase policy. On partial application or lost acknowledgement, withhold inputs and tear down. `/proc` mode and filter counts are diagnostics. Qualify the actual restrictions independently. Where a runtime has already executed untrusted code before this handoff, start a fresh restricted worker or refuse the staged guarantee.

 ### 7.4 Network
@@ -1078,5 +1080,5 @@
 Inspect the actual legacy `seccompiler::apply_filter` call and any newer strict bootstraps separately: at the pinned revision the legacy helper installs its filter on the calling thread only, while the strict bootstrap already requests thread synchronization. Create threads before transition; test exec from each, fork/clone after transition, synchronization failure, late threads, and inherited filters. The existing one-path `/bin/true` refusal is insufficient to prove all-thread restriction.

-**Exit:** a generic staged authority transition with externally verifiable semantics and fail-closed synchronization, built on the kernel's thread-synchronizing flags (§7.3) and not on a cooperative hook. If a process cannot support it, use a different process topology or mark the Ward path unsupported. Do not preserve an accidentally weaker behavior under a reassuring API name. [W10]
+**Exit:** demonstrate a trusted in-process transition or qualified fresh-worker handoff. Bind it to the installed runtime and launch challenge. Test failure between installs, early input release, replayed readiness, and an equal-count filter with different semantics. Require evidence that every supported thread/process is covered before handing over input. A strict runtime with no qualified handoff is unavailable. [W10]

 ### S13 — Crash helpers, interpreters, and host-service side effects
```

</details>

### 4. Specify which version of a workspace the command receives

**P0 · high impact, high effort**

**Current state.** §7.1 recommends an overlay of the live host tree for interactive development, requires that tree to stay quiescent, and suggests reporting if it changes. A normal editor, indexer or build can write it. A read-only view held by the launcher cannot freeze the other writers. The selectable `copy` mode also lacks a tree-wide consistency contract.

**Proposed change.** Describe two independent properties in admission and receipts: the source version captured, and how the workload writes its private view. Use an immutable lower for a qualified overlay. Offer a private copy of the current working tree with a manifest of the bytes actually staged. Require a verified source manifest or a qualified point-in-time snapshot when the caller asks for a coherent revision.

**Rationale.** OverlayFS documents undefined behavior for changes to its underlying trees while mounted. File cloning gives an atomic copy for the cloned file, and Btrfs snapshots have a boundary at nested subvolumes. A two-file fixture here copied `A1,B2`; the source held `A1,B1`, then `A2,B1`, then `A2,B2`. The staged tree was private and its hashes could all be correct. Its contents never existed together in the source. [OverlayFS backing changes](https://docs.kernel.org/filesystems/overlayfs.html#changes-to-underlying-filesystems) · [FICLONE](https://man7.org/linux/man-pages/man2/ioctl_ficlone.2.html) · [Btrfs nested subvolumes](https://btrfs.readthedocs.io/en/latest/btrfs-subvolume.html#nested-subvolumes)

**Benefit.** A developer can edit the real checkout during a build. Ward can request one exact source revision, while an ordinary user can include uncommitted files with an accurate description of how it was captured.

**Trade-off.** Acquiring an immutable lower has its own time and storage cost. A commit-only import omits uncommitted files, and an immutable tree still needs authorized intake and path rules.

**Implementation and acceptance.** Constrain the snapshot's tree and mount boundaries to the caller's approved inputs. Surface dirty, ignored, untracked and nested sources in the intake contract. Verify intake authority before copying each object, including any hard-link aliases. Stage and verify required bytes before release. In S04 use the two-file schedule, and in S20 measure acquisition separately from the overlay mount and first copy-up. A watcher or a second pass over mtimes cannot establish historical quiescence.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -346,9 +346,9 @@
 |---|---|
 | `snapshot` | Immutable source/runtime inputs plus private writable output. Default for hostile work and reproducible analysis. |
-| `copy` | A private editable working copy. Export requires a separate transaction. Recommended where the tree cannot be kept quiescent during the run, or below Linux 7.3 when a separate workload identity is required. |
-| `overlay` | The host tree is a never-written lower layer under a private upper layer. Starts in constant time, shows the live tree, and leaves the host tree untouched; the upper layer is the complete change set for review and export. Recommended default for interactive development. Everything in the tree remains readable, and the tree must not change underneath during the run. |
+| `copy` | A private editable import of the selected working files. Hash the protected staged bytes. A sequential import from a changing tree supplies a captured set of bytes. Require a verified manifest or qualified snapshot when the caller needs one coherent source version. |
+| `overlay` | Use an immutable, authorized lower tree and a private writable upper layer. Record the lower identity and derive export entries from the qualified merged view and its base. Charge acquisition of the lower separately from mounting the overlay. |
 | `live` | Explicit host directory grants for editor-like workflows. Reports host watcher/deferred execution risk and inode-sharing assumptions. Cannot claim isolated artifact promotion. |

-Measured on Linux 7.2 without privilege (§14.4): an overlay over a 3.1 GB, 20,214-file tree mounted in 2 ms; modification, creation, deletion, rename, and a write through an in-tree hard link all landed only in the upper layer, as files and whiteouts; the host tree was unchanged afterwards; merged, lower, and upper had three different device IDs. A full copy of the same tree on a filesystem without reflinks is 3.1 GB of I/O before the first instruction. The mode's limits belong in its contract. Changes to the lower tree while it is mounted are undefined behavior for overlayfs, so the host tree must be quiescent or the run reports that it was not. Unprivileged overlays cannot use metadata-only copy-up or directory redirects, so the first write to a large file copies it, and `rename(2)` of a directory that exists in the lower layer fails with `EXDEV`; most tools fall back to copying, and the compatibility corpus must include one that does not. The hard-link result of §14.2 still applies to reads. [L17]
+Measured on Linux 7.2 without privilege (§14.4): an overlay over a 3.1 GB, 20,214-file tree mounted in 2 ms; modification, creation, deletion, rename, and a write through an in-tree hard link all landed only in the upper layer, as files and whiteouts; the host tree was unchanged afterwards; merged, lower, and upper had three different device IDs. A full copy of the same tree on a filesystem without reflinks is 3.1 GB of I/O before the first instruction. The mode's limits belong in its contract. Changes to the lower tree while it is mounted are undefined behavior for overlayfs, so admission must establish a stable lower for its whole mounted lifetime. Capture an operator-selected revision or use a separately qualified read-only snapshot with explicit handling of nested mounts. An ordinary editable checkout qualifies for private import with its stated consistency semantics. Unprivileged overlays cannot use metadata-only copy-up or directory redirects, so the first write to a large file copies it, and `rename(2)` of a directory that exists in the lower layer fails with `EXDEV`; most tools fall back to copying, and the compatibility corpus must include one that does not. The hard-link result of §14.2 still applies to reads. [L17]

 Workspace mode and workload identity (§7.2) are not independent:
@@ -1016,4 +1016,6 @@
 **Exit:** a precise matrix of authority admitted, denied, retained, and observable. Private materialization must prevent unintended aliasing. Do not characterize deliberate inherited capabilities as a kernel vulnerability.

+Record which files a working-tree import includes, how nested mount/subvolume boundaries are handled and whether a single source version was established. A coherent-revision request must reject mixed-generation input. A private working copy may report the exact staged manifest under its weaker capture contract.
+
 ### S05 — Successful-effect observer positive controls

@@ -1482,5 +1484,5 @@
 | Host sensor implementation | Minimal Playpen-owned sensor with inline refusal where hooks allow; Tetragon as the differential reference. | S05–S09; coverage, identity, overhead, loss, privilege; BPF LSM availability on each supported distribution. |
 | Supported Linux floor | Linux 7.3 for the new profiles: it is the only maintained kernel that meets the 7.1 requirement the shipped firewall already has, and the first on which the rootless design is complete (§7.1). Feature probes decide admission; the version is the documented expectation. A lower floor is a separate, explicit compatibility decision with its own qualified fallbacks. | S02 on the floor kernel and on the newest stable kernel; the list of distributions that currently meet it; the hostile backend's validated host kernels (§11.1). |
-| Filesystem default | Overlay under a subordinate-ID workload identity on Linux 7.3 or later; private copy where the tree cannot be kept quiescent or the kernel is older; immutable snapshot for hostile/reproducible work; explicit live mode. | S04/S14/S20, lower-tree mutation behavior, the ID-mapped overlay on a host and not only in a guest, and developer workflow costs. |
+| Filesystem default | Private import for an editable working tree. Offer overlay over a stable lower on a qualified identity/filesystem combination. Require an authorized immutable version for a reproducible or hostile snapshot. Keep live grants explicit. | S04/S14/S20, including concurrent ordinary edits, scoped snapshot acquisition, ID-mapped overlay on a real host and total time to usable work. |
 | Privileged service | Optional installation; mandatory only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. Workload identity separation and resource limits do not wait for it. | S09/S10; no claim that rootless is equally observable. |
 | Required LSM integration | Separate identity plus qualified host protection; exact SELinux/AppArmor/domain arrangement undecided. | Target distributions and S02/S09. |
```

</details>

### 5. Make a lost launch reply safe to reconcile

**P0 · high impact for the service and SDK, moderate effort**

**Current state.** §6.1 handles an uncertain exec acknowledgement and §10.1 handles uncertain broker commits. Neither gives the requesting client a way to identify its run if the service accepts the launch but the reply containing the new run ID is lost. Two intentionally identical invocations also have the same policy digest.

**Proposed change.** Add a client-generated operation ID to service-backed launch. Persist its binding to the authenticated principal, normalized request and one server run ID before permitting release. Repeated start, status and cancel requests reconcile that operation. Indeterminate release remains indeterminate.

**Rationale.** The client can lose its reply after the command has already produced output. Blind retry can execute the command twice. Deduplicating solely by command or policy digest would suppress intentional repetitions. The same identity-versus-intent distinction appears in deployed instance-launch APIs. [AWS engineering account of idempotent launch](https://aws.amazon.com/builders-library/making-retries-safe-with-idempotent-APIs/) · [Playpen startup evidence](../src/report.rs)

**Benefit.** A reconnecting Ward client can recover the original result or cancel the right run. Independent jobs can still execute the same command.

**Trade-off.** Service-backed admission needs a bounded durable operation index and a defined retry horizon. Local one-shot CLI use can retain its existing uncertain-start outcome.

**Implementation and acceptance.** Use a unique claim on the operation key and single ownership of the release gate. Persist an irreversible release-intent state before signalling it. On recovery, reconcile the original resources or report uncertainty. Never issue another release for that intent based on a missing acknowledgement. Test concurrent identical requests, changed parameters, cancellation before and after release, restart and a delayed request after the retry window.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -324,4 +324,8 @@
 9. Release the workload. Observe exec success through a qualified kernel event or equivalent trusted execution handshake. An application-authored “ready” string is not proof that enforcement was installed.
 10. If acknowledgement is lost, report startup uncertainty; initiate cleanup. Never convert missing evidence into “nothing ran.”
+
+For a reconnectable launcher, accept a client operation ID within an authenticated principal and a bounded validity window. Durably bind it to the normalized request digest and one server run ID before release. Serialize cancellation and release intent against that record. Repeating the identical request returns the existing run and its status. Conflicting parameters are refused. Bind status and cancellation to the same principal. A fresh operation ID permits an intentional repeated invocation.
+
+Persist release intent before signalling the parked child. After a lost reply or restart, reconcile that run or return `startup_unknown`. Never launch a second child for an ambiguous release. Retain deduplication state through the promised retry horizon and reject expired request envelopes after eviction. A disconnected one-shot client without a recovery service reports the limits of reconciliation.

 A single-threaded helper or audited `no_std` child boundary is preferable to extensive `pre_exec` logic. Preserve Ward's raw-child object/source checks during extraction. [W5] [W7]
@@ -1188,4 +1192,5 @@
 | ADM-07 | Workload asks daemon for a new operator-level run | Refused/attenuated; old provenance retained. |
 | ADM-08 | Malformed/oversized/version-confused protocol | Bounded refusal; no helper action or parser crash affecting other runs. |
+| ADM-09 | Two concurrent starts for one client operation, lost reply, restart and cancel | At most one workload release. Matching retries resolve to the same run, conflicts and expired retries are refused, and ambiguous release remains visible. |

 #### Files, memory, and process authority
```

</details>

### 6. Bind a portable receipt to the invocation its consumer is evaluating

**P0 · high impact, high effort for evidence consumers**

**Current state.** §13.2 calls the receipt verifiable, and §18.3 has Ward sign or store its digest. The expected inputs to verification are underspecified. A genuine receipt for a different successful invocation can have the same authorized policy, command and exit code. A hash supplied by the same party as the receipt establishes byte consistency alone.

**Proposed change.** Define a verifier that takes independently supplied expectations: authorized issuer, purpose, invocation challenge, admitted policy and artifact subjects, required coverage and closure. Authenticate a protected producer's exact report bytes and payload type. Preserve local self diagnostics as a distinct evidence class.

**Rationale.** Ward already checks an externally pinned key and a domain-separated signature before binding artifact digests. DSSE supplies reviewed type-and-byte signing semantics. Neither an embedded public key nor a valid signature on an unrelated receipt associates it with the consumer's pending job. [Ward pinned verification](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/fix_repository/verification.rs#L1010) · [DSSE protocol](https://github.com/dsse-lf/dsse/blob/master/protocol.md)

**Benefit.** A valid report can travel over a file, SDK or artifact store without gaining authority from its transport. Ward retains ownership of promotion and historical verification.

**Trade-off.** Portable assurance requires key provisioning, scoped verifier configuration and a retention policy for historical trust material. Rootless use can remain keyless when the consumer accepts authenticated live delivery or local diagnostics.

**Implementation and acceptance.** Given two valid runs of the same command under the same policy, exchange their receipts and require both live promotions to fail. Also exercise a known key for the wrong purpose, a redacted projection, a missing referenced attachment, incomplete required streams, and later source-trust reclassification. Keep historical authenticity and present eligibility as independent outputs.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -873,4 +873,8 @@
 The protocol must negotiate major versions and required features before launch. Reject unknown critical fields, duplicate keys, integer overflow, invalid byte encoding, and inconsistent digests. Unknown optional report fields can be retained/ignored according to version rules. Bound frames, count, nesting, decompression, FD attachment count, and total run metadata.

+Specify `verify_receipt(envelope, expected_invocation, trust_policy)`. The consumer retains the expected invocation challenge and approved input/policy identities before dispatch. The issuer binds those values, its server run ID, report type/version, producer class, achieved guarantees, qualification identity, evidence root, closure, and required output subjects with their roles, lengths, completeness and digests. Private commitments stay in the authorized evidence domain.
+
+Protect portable receipts with an authenticated envelope over the exact payload bytes and type, using a trust root and issuer permissions supplied outside the envelope. An authenticated live channel may suffice for its declared local use. `self_diagnostics` has its own issuer/trust class. The verifier checks the expected bindings and required claim rows, missing evidence, trust reclassifications and unresolved closure. Report historical signature validity separately from current eligibility. A redacted display carries a reference to its source and the scope of its own verification.
+
 ### 13.3 Policy semantics

@@ -1270,4 +1274,5 @@
 | INT-02 | Ward protected operation sees incomplete/unavailable result | Refuses promotion; no bare-spawn fallback. |
 | INT-03 | Historical Ward witness fixture | Original verification remains valid without rewriting bytes. |
+| INT-04 | Two authentic receipts with identical policy and command but different invocation challenges or output subjects | Only the receipt and complete required attachments bound to the consumer's pending invocation satisfy it. Archived original bytes remain independently verifiable. |

 ### 16.3 Qualification identity
```

</details>

### 7. Define when the last event and the closure record are durable

**P0 · high impact, high effort for observed profiles**

**Current state.** §9.2 requires source watermarks and an unfinished marker. It does not specify who seals a producer interval, what a watermark acknowledges, or the persistence ordering for clearing that marker. The current v1 report path uses `flush()` for its ordinary write. Its repair path syncs the replacement file before rename. Those operations serve the existing report contract. [Current report writer](../src/report_file.rs)

**Proposed change.** Specify an end-of-run protocol for every mandatory producer epoch, including brokers and the evidence writer. Reconcile a contiguous durable prefix or explicit gaps through a final counter. Commit closure before retiring the unfinished marker. A source that cannot establish a final boundary yields incomplete coverage.

**Rationale.** A BPF ring can have a committed record held behind an earlier reservation. A reader can also dequeue the final record before the journal sync completes. In a four-event model here, the producer was sealed and its queue empty before persistence in two of three legal schedules. On Linux, a synced file and a durable directory entry also have distinct completion points. [Kernel ring-buffer semantics](https://docs.kernel.org/bpf/ringbuf.html) · [fsync(2)](https://man7.org/linux/man-pages/man2/fsync.2.html)

**Benefit.** A crash with a visible report, a blocked source, a late broker completion or an empty ring has a deterministic recovery outcome. A busy unrelated run need not prevent closure forever.

**Trade-off.** A protected closing record, source fencing and durable storage acknowledgements add latency. Shared sources may require conservatively scoped epochs and a group-commit interval.

**Implementation and acceptance.** Use a transactional store or sync files and affected directories on the supported filesystem. When a journal or sink times out, preserve the best-known state. Test a delayed final record, a sequence hole below a higher persisted number, disk failure and a crash after writing closure but before marker removal. A stale marker and a valid durable closure reconcile idempotently. Keep the original run's result distinct from any subsequent trust update.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -648,5 +648,7 @@
 Scope loss to the narrowest set justified by independent evidence. If a missing fork, origin-map failure, shared-ring overflow, or restart prevents assigning the loss to a run, mark every potentially affected overlapping run incomplete. Missing origin information cannot retrospectively prove that a run was unaffected. Recovery starts a new qualified interval; it does not repair the old one.

-Create a persistent unfinished marker before release; clear it only through verified closure. End-of-run drain must reconcile source watermarks, task exits, and broker work. Restarts create new epochs. Aggregation/sampling must be declared per family and must not conceal missing mandatory evidence.
+Durably register an unfinished run before release. At stop, close admission to new work, account for outstanding tasks and transactions, then establish a final fence for each required producer and epoch. A fence identifies the last obligation and out-of-band loss generation through that cut, including work already in flight. For a shared source, qualify a per-run or epoch barrier that can account for overlapping runs. An unprovable cut or timed-out source leaves coverage incomplete.
+
+Advance the durable watermark only through a contiguous sequence of stored records or explicit gaps. Record every required fence and reconciled loss state in a durable closure transaction, and persist or independently reconcile any mandatory witness acknowledgement before confirming verified closure. Retire the unfinished marker afterwards. Recovery accepts an already durable closure idempotently and preserves unresolved intervals across epochs.

 Required observation loss prevents new privileged/broker operations and initiates configured isolation. A qualified kernel/perimeter health lease can bound selected effects after userspace failure; it does not make every kernel or scheduling failure observable.
@@ -657,4 +659,6 @@

 Protect descriptors, parents, ownership, and continuity. Handle replacement, disk full, truncation, fsync errors, partial writes, supervisor death, and journal rotation. Preserve existing Playpen report protections. [P8]
+
+Document the crash model per store. For file-backed storage, sync the new data and affected directory entries at publication, rotation and marker transitions, or use a store with equivalent transactional durability. A sink error after namespace publication is a durability-unknown outcome until reconciled. Keep this journal separate from the best-effort v1 delivery path.

 Collect necessary metadata by default. Argv, environment, paths, payloads, and contents may contain secrets. Separate private evidence from redacted reports and define access/retention/quotas. Public hashes of low-entropy secrets can leak them. An optional UI stream may fail independently; its delivery is not journal durability.
@@ -1254,4 +1258,5 @@
 | EVD-05 | Real violation plus unrelated telemetry gap | Finding retained while its source is trusted; coverage separately incomplete. |
 | EVD-06 | Event/report includes hostile bytes or secrets | Bounded encoding/redaction/display; authoritative private evidence preserved as specified. |
+| EVD-07 | Final record dequeued but uncommitted, a hole below the highest sequence, or death between closure and marker removal | Verified closure requires a durable contiguous accounting through each required fence. Reopening cannot turn a missing interval into complete coverage. |

 #### Virtualization, artifacts, and consumers
```

</details>

### 8. Publish output without losing another writer’s edits

**P1 · high impact, low effort for a create-only first version**

**Current state.** §10.4 requires an edit immediately before replacement to be preserved. Its suggested atomic file or directory rename gives atomic namespace publication, but does not check that the destination still matches an expected version. §19 also puts general promotion after the first private-workspace release without telling a user whether a build artifact will survive.

**Proposed change.** Make the initial handoff a sealed run artifact or a create-only bundle in an approved destination. State the retention/discard behavior before launch. Support in-place multiwriter edits only on a backend with a genuine conditional commit or coordination that covers every writer.

**Rationale.** In private directories on ext4 and tmpfs, an editor saved new content after the exporter's comparison. An ordinary replacement succeeded and the named destination then contained the export. `RENAME_NOREPLACE` returned `EEXIST` for the occupied name and preserved both files. Publication to a fresh name succeeded. This is a filesystem contract test using disposable files. [rename(2)](https://man7.org/linux/man-pages/man2/rename.2.html)

**Benefit.** An operator can retrieve declared results, inspect a patch and resolve a conflict without losing work. A source-only command can still use discard-on-close.

**Trade-off.** The first version does not edit arbitrary existing files in place. Retaining reviewable outputs consumes quota and requires an expiry and an owner.

**Implementation and acceptance.** Use a protected, same-filesystem staging directory for publication. Keep staged and conflicting bytes on a collision, record destination identity and the transaction ID, and recover by that ID after uncertain durability. Apply the same rule to deletion markers. A held directory FD identifies the destination directory, while the final name still needs a conditional operation. A repository integration could later use a versioned ref transaction with precisely stated scope.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -732,5 +732,7 @@
 - Recorded provenance and deliberate handling of hooks, IDE tasks, shell startup files, package scripts, and shared caches.

-Test concurrent overwrite, writable mmap, rename, and scan/copy/hash races, plus a destination edit immediately before replacement. Define whether a multi-file promotion is one atomic directory swap or a journaled set of per-file commits; do not claim transaction-wide atomicity for independent renames. Report partial promotion and preserve a recovery manifest.
+For the first handoff, retain an immutable bounded artifact outside the workload or publish a complete staged bundle at a fresh name in an approved directory. Qualify same-filesystem `renameat2(RENAME_NOREPLACE)` or an equivalent conditional create. An occupied name is a conflict and both versions survive. An unsupported operation or cross-filesystem staging requires safe destination-local restaging or explicit refusal. Record the transaction identity and publication/durability state for retry.
+
+In-place edits and deletions require a destination-native compare-and-swap on the expected version or coordination with every writer. A prior hash or stat followed by plain rename cannot supply that promise. Where such coordination is unavailable, return the staged result and a proposed change for the operator. Test an intervening editor save, concurrent creates, a changed destination directory, and crash on each publication boundary.

 Exporting source code may intentionally enable later host execution. No generic scanner can certify arbitrary exported code harmless. `noexec` does not stop a host interpreter reading it. Promise controlled promotion and provenance, not semantic safety.
@@ -1404,4 +1406,6 @@
 2. Rootless `hostile` preview: the reduced S16 slice of §11.1, labelled experimental, with outer-boundary network evidence only.
 3. `observed-native`: the installed loader and the minimal sensor of §8.7–§8.8, admitted effect class by effect class as `coverage.json` rows pass their positive controls.
+
+The first `native` release states the output disposition before launch. For a check-only command, private writes can expire at closure while bounded stdout, stderr and status are returned. A request to keep a build product requires a qualified, bounded immutable result with an owner, retrieval reference and retention period. Refuse that request until the handoff exists. Updating the user's existing tree remains a separate WP6 operation.

 Everything else follows a slice that someone can run: credential and service brokers, artifact-promotion transactions, the witness, sessions, other platforms, and formal modelling beyond the launch and closure state machines. Scale is the reason. The two Ward crates the plan draws from are about 57,000 lines, 47,500 of them Rust outside the test directory, against about 25,500 lines of Rust in Playpen today, and the plan adds a privileged service, a kernel sensor, a journal, brokers, and a VMM integration on top. Sequence the work so that each addition lands on a released, qualified base.
```

</details>

### 9. Bound captured streams where the trusted process reads them

**P1 · high impact, low implementation effort for pipes**

**Current state.** §18.2 asks Playpen to preserve Ward’s bounded streams. Ward bounds stdout frames and the stdout queue, but its `spawn_stderr_drain` reads the entire stream into a `Vec` and trims to 64 KiB after EOF. It converts bytes to lossy UTF-8 and returns an empty string on read error. This is a concrete migration mismatch for S19’s byte-exact requirement. [Ward stdout and stderr readers](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-adapter/src/lib.rs#L889)

**Proposed change.** Make captured pipes, direct passthrough, and an interactive terminal explicit stream modes. For capture, drain both pipes concurrently with bounded buffers in the host reader, separate raw-byte counts and display tails, and record EOF, truncation and I/O errors independently.

**Rationale.** A memory ceiling on the child does not cap storage allocated by the host adapter. Pipes have finite capacity and EOF depends on closure of all write ends. A PTY can combine output streams and transform bytes. Playpen already treats its private-terminal relay as an exclusive-input facility. [Linux pipe semantics](https://man7.org/linux/man-pages/man7/pipe.7.html) · [Playpen terminal relay](../src/terminal_relay.rs)

**Benefit.** A large error log stays within the host budget and a disconnected reader cannot silently turn a partial transcript into evidence of empty output. CLI output and Ward protocol bytes keep their intended meanings.

**Trade-off.** Some consumers need full bounded spooling and must choose what happens at their byte ceiling. A terminal transcript cannot supply two independent pipe digests.

**Implementation and acceptance.** Feed a fixed 1 MiB synthetic byte stream and a small exact stdout result with a 64 KiB stderr retention cap. Assert bounded host-buffer occupancy, count all consumed bytes, preserve the expected tail and report whether a full digest reached EOF. Add a descendant holding a write end, a closed consumer, non-UTF-8 bytes and a PTY case. Treat lossy rendering as a presentation step.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -447,4 +447,6 @@

 Use private PTYs for interactive strong profiles. Preserve tested signal/job-control behavior, prevent input injection into the caller's terminal, and treat terminal output as hostile. Logs escape control bytes. Interactive passthrough is an explicitly trusted display channel; do not claim it is inert text.
+
+Declare stdio transport and capture requirements. Preserve independent byte streams for pipe-based machine protocols. In captured mode, drain stdout and stderr concurrently to bounded buffers or quota-controlled spools. Report observed byte count, retained range, digest scope, EOF, I/O error and truncation separately. Fix a drain deadline and an overflow action per consumer. An incomplete required transcript makes that consumer's evidence ineligible. For a shared PTY, record terminal mode and merged transcript semantics. Direct passthrough has no exact capture claim.

 ### 7.7 Kernel-mediated host helpers
@@ -1136,4 +1138,6 @@
 Run analyzer, harness/controller, reproduction, Rust patch verification, Python strict runtime, and source-only staged execution through the new client. Include byte-exact streams, timeouts, refusals, source identity, interrupted launches, and incomplete observation. Compare old/new paths in separate runs, not accidental double wrapping. Verify historical witness readers against unchanged fixtures.

+Use an independent byte generator and terminal fixture for S19. Exercise separate stdout and stderr, non-UTF-8 data, a fixed large stderr stream, consumer disconnect and a background writer. Record the host reader's maximum buffer occupancy and verify the claimed digest/retention interval and timeout behavior.
+
 **Exit:** Ward rejects inadequate receipts for protected operations, no silent bare-spawn fallback, no reverse Playpen dependency, and historical evidence remains verifiable. Test fake executors are clearly ineligible for production proof promotion.

@@ -1338,5 +1342,5 @@
 | Area / path | Required migration behavior |
 |---|---|
-| `crates/ward-adapter/src/lib.rs` | Replace launcher/lifetime integration; preserve bounded streams, timeouts, cancellation, identity, and report interpretation. |
+| `crates/ward-adapter/src/lib.rs` | Migrate the stdout framing/queue bounds and replace the post-EOF stderr trim with a bounded byte reader. Preserve cancellation and identity, and distinguish a complete empty stream from truncation, error or drain timeout. |
 | `crates/ward-pov/src/harness/runner.rs` | Enroll harness and controller communication. Replace default Tier0/HarnessLoopback assumptions with actual network isolation. |
 | `crates/ward-pov/src/run_repro.rs` | Bind reproduction execution and bounded outputs to the generic receipt. |
```

</details>

### 10. Conserve shared budgets across sibling runs and delegated operations

**P1 · high impact, moderate to high implementation effort**

**Current state.** §7.5 groups CPU budget and weight together, lists storage and I/O, and asks for capacity reserved for the supervisor. §17.1 checks monotonic parent/child intersection. Two children can each receive a correctly narrowed allowance of six units from a parent with ten and still spend twelve in aggregate.

**Proposed change.** Give every limit a unit, enforcement point, scope and lifetime. Put concurrent workloads under an admitted aggregate ceiling where that guarantee is promised. Treat a consumable budget as shared remaining credit or disjoint reservations. Include materialization, queued work and retained artifacts in the appropriate pools.

**Rationale.** `cpu.weight` gives relative scheduling share. `cpu.max` meters bandwidth per period. `io.max` limits IOPS or bytes per second on a specified device. None of those interfaces enforces an aggregate scratch-space quota. Systemd also requires managers to respect delegation and single-writer ownership. [Kernel cgroup v2 controllers](https://docs.kernel.org/admin-guide/cgroup-v2.html) · [systemd delegation rules](https://systemd.io/CGROUP_DELEGATION/)

**Benefit.** Two individually compliant jobs cannot exhaust the Playpen pool under an advertised aggregate guarantee. The CLI can state what headroom it actually controls and what remains a best-effort target.

**Trade-off.** Shared enforcement or an admission coordinator adds state. Rootless one-shot launches on hosts without a shared delegated pool can still advertise verified per-run caps. Hard node-wide reserve remains a different deployment requirement.

**Implementation and acceptance.** Exercise concurrent launches under a small fixture pool, with one blocked or uncertain spend. Reject or queue the excess reservation. After restart, count retained reservations exactly once and reclaim only on proven release. Reuse the existing pass broker’s receipt/uncertain outcomes for its supported operations. Keep each grant's accounting authority in the trusted domain. [Playpen broker accounting](../src/broker.rs)

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -432,5 +432,9 @@
 The pids controller counts tasks/threads. Host kernel work, delayed filesystem I/O, shared-device contention, and backing-store capacity may not map cleanly into one cgroup; qualify actual accounting on the chosen backing filesystem/devices.

+Specify each resource as a quantity and a scope. `cpu.weight` expresses relative share and `cpu.max` a rate per period for covered scheduling classes. A total CPU-time promise requires its own accounting and stopping semantics. Device I/O rate, allocated storage bytes, inode count and retained output lifetime need separate limits. Charge staging, copy-up, helper queues and retained results to the appropriate pool. Record effective ceilings and the supported backing store.
+
 Use a supervisor outside the workload's resource budget with reserved capacity for evidence and response. Resource exhaustion must not starve the very observer needed to report it. Keep cgroup management inaccessible to the workload except explicitly delegated nested limits within an immutable parent ceiling.
+
+If concurrent runs share a promised capacity pool, enforce a common parent ceiling or synchronized reservations before admission. Size the separate supervisor/evidence reserve against the maximum admitted concurrency. Demonstrate this topology with two runs on the supported user-manager delegation. Where only per-run ceilings can be enforced, report that scope and refuse a required aggregate guarantee.

 `cgroup.freeze` is asynchronous; confirm its state. `cgroup.kill` handles the selected subtree, not all historically related tasks already outside it. Use stable handles for positively identified outside descendants, and verify completion. Uninterruptible kernel waits and a compromised kernel preclude a universal kill deadline. [L7]
@@ -1144,4 +1148,6 @@
 Measure launch, materialization, runtime, I/O, evidence volume, cleanup, and detection/response separately on small commands, compiler/package builds, test suites, language servers, browsers, scanners, network tools, and multi-process services. Use cold/warm caches and fixed datasets; compare each qualified mode to a documented baseline. Test filesystem and kernel combinations intended for support.

+Benchmark one run and the maximum supported number of concurrent runs under the same input corpus. Report end-to-end time to usable output including capture, copy-up, drain and required sync, alongside component timings, peak host-side buffer/storage use and any refused, timed-out or incomplete runs. Publish sample counts for every percentile. The short offline launch baseline sets no tail or capacity target for observed runs.
+
 **Exit:** a compatibility ledger with narrow capability solutions, refusal reasons, measured percentiles, and explicit unsupported workloads. Performance fixes must preserve required coverage; sampling away lifecycle events is not an optimization.

@@ -1288,4 +1294,5 @@
 - Grant intersection is associative/monotonic under the normative policy semantics; failure never widens it.
 - Every completed broker operation consumes an authorized reservation; ambiguous completion retains a conservative reservation.
+- At each consumable parent budget, committed use plus outstanding and uncertain reservations across its children never exceeds the authorized total. Delegation partitions or shares that credit. Model two siblings that each request six of ten units, then crash, retry and reconcile after one has committed.
 - A historical gap is monotonic, while source-trust reclassification can invalidate a derived conclusion without deleting its original record.
 - Verified closure implies no unresolved authority in the declared encompassing boundary and reconciled evidence watermarks.
```

</details>

### 11. Qualify the microVM packet paths and the VMM jail separately

**P1 · high impact for WP8, high implementation effort**

**Current state.** §11.1 infers from the TAP fixture that the existing firewall and report machinery can serve the VM by adding forwarding rules. Today’s compiler places the workload grants and refusal accounting on `output`, and emits an empty default-drop `forward` chain. Its independent readback expects that topology. A routed guest packet, a packet addressed to the local gateway, and a host socket opened by a helper have different paths. [Ruleset construction](../src/ruleset.rs) · [Expected installed chains](../src/nft_readback.rs) · [Netfilter hook paths](https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks)

**Proposed change.** Keep one semantic network policy with backend-specific installation, readback and evidence. Gate a production custom VMM jail on an explicit comparison with the pinned jailer’s protections. Record the Firecracker metadata service as a separate, initially disabled channel.

**Rationale.** The Firecracker 1.18 production guide allows equivalent or stricter process constraints as an alternative to its jailer. It also calls out kernel work on x86 that can be charged outside the VMM cgroup. MMDS is an opt-in, VMM-provided metadata endpoint. A successful TCP/UDP fixture says little about those commitments. [Firecracker production host requirements](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md) · [Firecracker metadata service](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/mmds/mmds-user-guide.md)

**Benefit.** The VM preview can earn scoped egress evidence without inheriting unsupported native packet counters, jail guarantees or host-wide resource claims.

**Trade-off.** WP8 needs a second expected firewall topology and receiver fixtures, plus a maintained jail comparison. It can still share grant normalization, lifetime semantics and report types.

**Implementation and acceptance.** Have S16 exercise local gateway service traffic, routed IPv4/IPv6, return traffic, concurrent guests and helpers, and an already open connection across cut/expiry. Identify each counter’s direction and origin and compare to private endpoint logs. Check the recorded MMDS configuration and compare actual VMM authority and helper accounting against the chosen production baseline. Carry Review 2’s TAP/identity questions into the same decision.

<details>
<summary>Proposed plan diff</summary>

```diff
--- a/docs/sandbox-plan.md
+++ b/docs/sandbox-plan.md
@@ -783,5 +783,5 @@
 - Minimal devices; no GPU/passthrough/nested virtualization/hotplug by default.
 - Dedicated VMM identity (subordinate-ID when rootless), a jail the launcher builds itself where the upstream jailer's root requirement cannot be met, cgroup, seccomp, restricted mounts/FDs, protected API socket.
-- Host-filtered TAP, including inbound, metadata/management networks, time and volume limits.
+- Host-filtered TAP with backend-specific compilation and independent readback for guest ingress to the gateway, forwarded egress/replies, and local helper output. Bind counters to direction, interface and run. Preserve cut, expiry and first-drop semantics on the paths for which they are claimed. Treat inbound, host metadata and management destinations explicitly. Keep Firecracker MMDS disabled on every guest interface unless separately admitted.
 - Dedicated bounded control/stdio/artifact broker. VSOCK is an explicit non-IP channel.
 - Bounded hostile serial/log streams and separate guest/host evidence trust states.
@@ -789,4 +789,6 @@

 The host never directly parses a guest filesystem with its kernel merely for export. Disable checkpoint/restore initially; snapshots introduce stale identities, secrets, leases, entropy, device state, and replay obligations. Any later restore must issue fresh run identities, nonces, capabilities, deadlines, and observer/witness epochs; an old lease must never be resurrected.
+
+Before promoting the rootless preview to a production hostile profile, compare the effective VMM identity, filesystem/device/FD set, process and resource controls, management socket, per-thread seccomp and helper lifetime with the pinned upstream jailer deployment. Record the disposition and owner for each difference. Qualify any host kernel work outside the VMM cgroup within the claimed resource scope. If an essential constraint is unavailable, keep the result experimental or qualify the installed-worker configuration. [Firecracker 1.18 production guidance](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md)

 ### 11.2 Observation domains
@@ -1264,4 +1266,5 @@
 | VM-04 | VMM/broker death and output flood | Host cleanup and coverage/closure correctly reported. |
 | VM-05 | Snapshot/restore attempted in initial release | Refused. Later qualification must prevent stale lease/identity resurrection. |
+| VM-06 | Routed peer, gateway-local service, helper traffic and two concurrent guest identities | Installed/read-back topology matches the approved paths. Oracles and direction-specific counters distinguish runs and cut/expiry. MMDS is disabled or declared independently. |
 | ART-01 | Concurrent mmap/rename during scan/copy/hash | Promotion consumes protected staged bytes. |
 | ART-02 | Destination edited; crash partway through batch | Conflict/partial commit preserved with recoverable manifest. |
```

</details>

## Evidence notes

**Source baseline.** The plan’s SHA-256 is `6afbb79005a200d86ff607d059afcaf487554e2de91dae09ba321ff3d2a5e529`. The tracked Playpen source and Cargo manifests used here match the plan’s source pin `4ab7426`. Ward’s checked-out HEAD is the cited `9c6bd71c331769582e7ea16fa58a9904992b785f`. I inspected the relevant Ward source in place. S01’s exhaustive consumer inventory and Ward runtime qualification remain open.

| Check executed for this review | Result | Scope |
|---|---|---|
| Clean release build with `cargo build --locked --offline --release -j 4` and a fresh target directory | Cargo and rustc 1.100.0, x86_64. Rebuilt SHA-256 `50690c2a44ac209a7124b5a402688a91be373a3d6f3e86f889f73c9d17d67b92`. Its version JSON reports 0.2.0, capability `pass-broker-v1` and Hallpass revision `7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff`. | Build and identity only. The pre-existing release executable reports 0.1.0, SHA-256 `5773c02c528c08edca203bd645e40af2d38f13b39c6e41d709bc419a7c11ccc7`. |
| `qualify --list --format json` on the rebuilt binary, then source inspection | 13 rows. Six are tagged `installed_binary`; seven are tagged `source_tree`. Of the seven, six call Cargo integration tests, one passes the running binary to the routed-peer driver. | Passive inventory. An installed 0.2.0 package and the full qualification matrix were outside this check. |
| `run --no-network --report FILE -- /usr/bin/true` on Linux 7.2.8-arch1-2 | In the outer development sandbox, setting up loopback returned `EPERM`. A separate rootless host run returned `outcome=ran`, `startup_evidence=exec_and_exit`, workload and wrapper exit 0, `dropped.packets=0`, `socket_guard=landlock`, `vsock=local`. | Existing offline network mode. The only workload executed by the host timing harness was `/usr/bin/true`. |
| Interleaved bare and wrapped timing | Five discarded warm-ups per command, then 50 samples per command. Bare median/p95 0.385/0.607 ms. Network-only median/p95 22.728/28.586 ms. | Wall time from before creating the process through completion. No new confined profile, external network, cold cache, VM or protected journal was timed. |
| Input capture and output publication | On both ext4 and tmpfs, staged bytes were `12` from source states `11,21,22`. Plain replacement published `export` over `editor`. No-replace returned `EEXIST` and preserved both versions. The same operation published successfully at a fresh name. | Controlled ordering in private temporary directories. Mount, overlay, filesystem crash and power-loss behavior were outside the fixture. |
| Seccomp status comparison | libseccomp 2.6.0. Both one-thread processes reported mode 2, two filters and NNP 1. With a filter denying `getppid`, that lookup returned `EACCES`. With a filter denying `getpgid`, the `getppid` lookup succeeded. | Existing outer filter plus a new restrictive filter on each fixture process. No Ward runtime, multithread synchronization or Landlock handoff was exercised. |
| Closure ordering model | Of the three schedules obeying emit-before-seal and emit-before-dequeue-before-persist, two allow a sealed producer and an empty queue while persistence is pending. | Exhaustive for four model events and one record. This illustrates the need for a durable fence. It supplies no BPF or storage-crash qualification. |

**Earlier evidence.** A Git tree listing at the reviewed revision contains neither the prior review files nor these archives. They were present in the user’s checkout. The hashes below identify the files read locally. Earlier kernel and VM results retain their authors’ evidence classifications. This review did not rerun those suites or modify their archives.

| Local archive | SHA-256 |
|---|---|
| `docs/sandbox-spikes.zip` | `bd107221a565e9d398280b6fc13a4b996c0d30d774b4774a4651b890a885bfe7` |
| `docs/sandbox-plan.review.1.spikes.zip` | `37460a8ea2e27ebcd59fd7328a8b0c89fa65d66954a78d10711917e1a0fb3357` |
| `docs/sandbox-plan.review.2.spikes.zip` | `97d4b3a16cec284561bf03a4257afdaae5de07350ca4f0566181f0c893c80e7d` |

<details>
<summary>Reproducible fixtures and timing samples</summary>

The timing script was run on the host as the operator. Its working directory was the clean review workspace. The release binary was built into the script directory’s `target` with an explicit `--target-dir`. Each measured process had a 10-second timeout. The p95 is the nearest-rank sample. No throughput or hard-latency guarantee follows from these samples.

```python
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import time

here = Path(__file__).resolve().parent
binary = here / "target/release/playpen"
commands = {
    "bare": ["/usr/bin/true"],
    "network_only": [str(binary), "run", "--no-network", "--", "/usr/bin/true"],
}
times = {key: [] for key in commands}
for run in range(55):
    for key in (list(commands) if run % 2 == 0 else list(reversed(commands))):
        start = time.monotonic_ns()
        result = subprocess.run(commands[key], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=10)
        ms = (time.monotonic_ns() - start) / 1e6
        result.check_returncode()
        if key == "network_only":
            assert b"command exited with status 0" in result.stderr
            assert b"no packets to unapproved destinations were dropped" in result.stderr
        if run >= 5:
            times[key].append(ms)
(here / "launch-ms.json").write_text(json.dumps(times))
for key, samples in times.items():
    print(key, "n =", len(samples), "p50 ms =", round(statistics.median(samples),3),
          "p95 ms =", round(sorted(samples)[math.ceil(len(samples)*0.95)-1],3))
```

Raw times in milliseconds, in sampling order per command.

```json
{"bare": [0.425781, 0.276787, 0.548856, 0.379171, 0.52468, 0.266481, 0.588176, 0.449677, 0.465441, 0.277228, 0.407193, 0.618601, 0.485571, 0.277317, 0.4455, 0.316566, 0.448115, 0.393122, 0.368705, 0.334214, 0.370278, 0.309556, 0.38539, 0.250427, 0.496367, 0.359941, 0.477059, 0.380122, 0.537369, 0.316567, 0.607094, 0.366902, 0.422797, 0.401664, 0.333572, 0.254133, 0.293361, 0.287082, 0.59098, 0.33837, 0.493813, 0.25929, 0.433673, 0.337828, 0.655947, 0.415675, 0.384008, 0.237878, 0.419802, 0.36526], "network_only": [27.770674, 21.937182, 29.634189, 23.369137, 28.941125, 27.051671, 25.491443, 16.018052, 20.70035, 20.479217, 23.318332, 22.442643, 24.726261, 19.340604, 26.509855, 22.858689, 21.211931, 21.344299, 22.084123, 20.134679, 24.242372, 17.227883, 20.003571, 24.592349, 20.997919, 26.961846, 18.801872, 24.11507, 21.072461, 25.336038, 21.250018, 20.349102, 22.597867, 23.606935, 24.449794, 18.688061, 23.912295, 24.476564, 19.625172, 17.306551, 25.168366, 28.586161, 26.401572, 27.82825, 21.015725, 18.778237, 21.965515, 23.895561, 26.39981, 21.843401]}
```

The file fixture ran once with the ext4 review workspace as its argument and once with tmpfs `/tmp`. All read/replace operations refer to names it created.

```python
import ctypes
import errno
import os
from pathlib import Path
import sys
import tempfile

with tempfile.TemporaryDirectory(dir=sys.argv[1]) as directory:
    root = Path(directory)
    a, b, dest, staged = (root / n for n in ("a", "b", "dest", "staged"))
    a.write_bytes(b"1")
    b.write_bytes(b"1")
    first = a.read_bytes()
    a.write_bytes(b"2")
    b.write_bytes(b"2")
    copied = first + b.read_bytes()
    assert copied == b"12"   # Source states were 11, 21 and 22.
    dest.write_bytes(b"v1")
    staged.write_bytes(b"export")
    expected = dest.read_bytes()
    assert expected == b"v1"
    dest.write_bytes(b"editor")
    os.replace(staged, dest)
    assert dest.read_bytes() == b"export"
    dest.write_bytes(b"editor")
    staged.write_bytes(b"export")
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rc = rename(-100, os.fsencode(staged), -100, os.fsencode(dest), 1)
    assert rc == -1 and ctypes.get_errno() == errno.EEXIST
    assert staged.read_bytes() == b"export" and dest.read_bytes() == b"editor"
    fresh = root / "fresh"
    assert rename(-100, os.fsencode(staged), -100, os.fsencode(fresh), 1) == 0
    assert fresh.read_bytes() == b"export"
    print("copy=12 replace=export noreplace=EEXIST editor=preserved fresh=published")
```

The seccomp fixture was compiled with `cc -std=c11 -Wall -Wextra -Werror filter-facts.c -lseccomp -o filter-facts` and run separately with arguments `getppid` and `getpgid`.

```c
#define _GNU_SOURCE
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int block = seccomp_syscall_resolve_name(argv[1]);
    if (block != SCMP_SYS(getppid) && block != SCMP_SYS(getpgid)) return 2;
    scmp_filter_ctx f = seccomp_init(SCMP_ACT_ALLOW);
    if (!f || seccomp_attr_set(f, SCMP_FLTATR_CTL_TSYNC, 1) ||
        seccomp_rule_add(f, SCMP_ACT_ERRNO(EACCES), block, 0) || seccomp_load(f)) return 1;
    seccomp_release(f);
    FILE *status = fopen("/proc/self/status", "r");
    if (!status) return 1;
    char line[256];
    while (fgets(line, sizeof(line), status))
        if (strncmp(line, "Seccomp:", 8) == 0 || strncmp(line, "Seccomp_filters:", 16) == 0 ||
            strncmp(line, "NoNewPrivs:", 11) == 0) fputs(line, stdout);
    fclose(status);
    int denied = syscall(SYS_getppid) == -1 && errno == EACCES;
    printf("deny=%s getppid_denied=%d\n", argv[1], denied);
    return denied != (block == SCMP_SYS(getppid));
}
```

The closure fixture enumerates event schedules subject to the two ordering constraints.

```python
from itertools import permutations

for events in permutations(("emit", "seal", "dequeue", "persist")):
    e, s, d, p = map(events.index, ("emit", "seal", "dequeue", "persist"))
    if e < s and e < d < p:
        empty_at = max(s, d)
        durable_at = max(s, p)
        assert durable_at >= p
        print(" ".join(events), "empty_before_durable=" + str(empty_at < p))
```

</details>

## Patch verification

I checked each of the eleven numbered patches independently against the committed plan, then applied the extracted patches in numbered order in a scratch tree. The final SHA-256 is `d9493972f646c02fdf275e163889d19f462ecbd5b431b5d573db4b64d0830b2d`. The checked-in plan remains the review input.

I also applied Review 2’s bundled combined patch to the same base in a second scratch tree. That projected input hashes to `788ef6cb9c6b8aace3c63cd51bb2d4c2ad4c597ce858c0e2d3730a94a1bcdc43`. Ten patches apply unchanged. Change 4 edits the filesystem-default row next to the kernel-floor row that Review 2 rewrites. Replacing **only the last hunk of Change 4** with the context below lets the full numbered series apply with ordinary Git context checking. The combined result hashes to `48876e7b3397c967dc10532654ece140676e7fcb4fad8c021a7cba3e30681ea4`. This checks mechanical compatibility. Review 2’s proposals still require their own disposition.

<details>
<summary>Alternate context for Change 4 if Review 2 is adopted first</summary>

```patch
@@ -1527,5 +1529,5 @@
 | Host sensor implementation | Minimal Playpen-owned sensor with inline refusal where hooks allow; Tetragon as the differential reference. | S05–S09; coverage, identity, overhead, loss, privilege; BPF LSM availability on each supported distribution. |
 | Supported Linux floor | Per-profile floors decided by feature probes: **Linux 7.3** (leading 2026 LTS candidate) for full `native` (ID-mapped `overlay`, `TSYNC`, `CLONE_PIDFD_AUTOKILL`) and `observed-native`; **Linux 6.18 LTS** for `hostile` (matching Firecracker's validated host kernels and LTS cloud/CI workers) and optional `copy`-only `native` where private mountns + seccomp replace ABI 9 `RESOLVE_UNIX` and VSOCK `local`. | S02 on 6.18 LTS and 7.3; distribution support matrix; Firecracker's upstream LTS adoption. |
-| Filesystem default | Overlay under a subordinate-ID workload identity on Linux 7.3 or later; private copy where the tree cannot be kept quiescent or the kernel is older; immutable snapshot for hostile/reproducible work; explicit live mode. | S04/S14/S20, lower-tree mutation behavior, the ID-mapped overlay on a host and not only in a guest, and developer workflow costs. |
+| Filesystem default | Private import for an editable working tree. Offer overlay over a stable lower on a qualified identity/filesystem combination. Require an authorized immutable version for a reproducible or hostile snapshot. Keep live grants explicit. | S04/S14/S20, including concurrent ordinary edits, scoped snapshot acquisition, ID-mapped overlay on a real host and total time to usable work. |
 | Privileged service | Optional installation; mandatory only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. Workload identity separation and resource limits do not wait for it. | S09/S10; no claim that rootless is equally observable. |
 | Required LSM integration | Separate identity plus qualified host protection; exact SELinux/AppArmor/domain arrangement undecided. | Target distributions and S02/S09. |
```

</details>

<details>
<summary>Repeat the base-plan patch check in a temporary directory</summary>

Run from the Playpen repository root with the numbered review available.

```python
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile

name = "docs/sandbox-plan.md"
base = subprocess.check_output(["git", "show", "e1b4fee703fdb264ad3ecced3d8622ceeb582f5d:" + name])
review = Path("docs/sandbox-plan.review.3.md").read_text()
patches = re.findall(r"(?ms)^```diff\n(.*?)^```$", review)
assert len(patches) == 11
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run(["git", "init", "-q", tmp], check=True)
    dest = Path(tmp, name)
    dest.parent.mkdir()
    for patch in patches:
        dest.write_bytes(base)
        subprocess.run(["git", "apply", "--check"], cwd=tmp, input=patch.encode(), check=True)
    dest.write_bytes(base)
    for patch in patches:
        subprocess.run(["git", "apply"], cwd=tmp, input=patch.encode(), check=True)
    assert hashlib.sha256(dest.read_bytes()).hexdigest() == "d9493972f646c02fdf275e163889d19f462ecbd5b431b5d573db4b64d0830b2d"
```

</details>
