# Playpen: sandboxing, escape detection, and trustworthy execution evidence

**Implementation plan and research synthesis — 2026-11-28**  
**Status:** proposed architecture; source inspection completed; limited spikes completed in a restricted environment and repeated, with twelve further probes, on Linux 7.2 and 7.3 (§14.4); native sandbox and observer qualification outstanding.  
**Primary target:** Linux, individual commands. macOS follows a qualified Linux product; WSL2 follows macOS; native Windows remains optional.

## Navigation

| Read for | Sections |
|---|---|
| Recommendation and limits | [Read this first](#read-this-first); [decisions](#1-decisions-constraints-and-measures-of-success); [threat model](#4-threat-model-and-security-vocabulary) |
| Theory and inspected code | [Foundations](#2-research-foundations-and-design-consequences); [source baseline](#3-source-baseline-and-migration-facts); [comparisons](#12-comparative-research-what-to-reuse-and-what-still-needs-proving) |
| Privilege and execution architecture | [Profiles and service tradeoffs](#5-profiles-privilege-tradeoffs-and-trust-boundaries); [launch invariants](#6-security-invariants-and-admission-contract); [Linux enforcement](#7-linux-enforcement-design) |
| Escape detection | [Attribution and effects](#8-escape-detection-and-causal-attribution); [coverage, evidence, response](#9-observation-health-durable-evidence-and-response); [brokers and promotion](#10-brokers-credentials-and-artifact-promotion) |
| Stronger boundary and interfaces | [MicroVM/gVisor](#11-strong-hostile-code-execution); [product contract](#13-product-contract-and-implementation-interfaces) |
| Evidence and prerequisites | [Completed spikes](#14-spikes-actually-completed); [22 required machine spikes](#15-required-on-machine-research-before-committing-the-architecture); [conformance](#16-conformance-suite-and-release-evidence); [verification](#17-verification-fuzzing-and-operational-security) |
| Implementation and migration | [Ward extraction](#18-remove-sandboxing-from-ward-without-losing-its-guarantees); [work packages and gates](#19-implementation-work-packages-and-release-gates); [later platforms](#20-sessions-and-later-platforms); [open decisions](#21-decisions-that-remain-open-with-explicit-resolution-gates) |
| Sources | [Primary-source register](#appendix-a-primary-source-register) |

## Read this first

Build Playpen into a standalone execution boundary with **independently protected observation of successful unauthorized effects**, explicit coverage accounting, and a verifiable record of what happened. Ward becomes a client. Playpen must have no knowledge of vulnerabilities, analyzers, findings, proof promotion, or Ward's internal schemas.

The recommended production design has two execution backends, introduced in stages:

1. **Native Linux:** preserve Playpen's network enforcement; add filesystem, process, device, syscall, environment, and resource confinement. An optional installed host service supplies stronger isolation of identities, host observation, and response. Required observation is mandatory for an execution profile that claims escape detection.
2. **A minimal microVM backend:** qualify Firecracker first for deliberately hostile code and guest-kernel exploitation. Keep host-protection enforcement and the authoritative record of guest-to-host effects outside the guest; guest-internal telemetry has a separate trust state. Evaluate gVisor in a bounded competing spike; ship it only if it earns its maintenance cost or wins the intended workload class.

Do not implement a new hypervisor, a universal information-flow tracker, or a general-purpose endpoint security platform to get the first useful release. The differentiator is the correctness of the **policy → actual boundary → observed effects → evidence → response** contract.

The non-negotiable requirement is stronger than logging denials: deliberately allow a harmless violation in a test fixture, independently verify its actual effect, and require Playpen to detect, attribute, report, and respond to it. Every claimed escape category needs this positive control. Missing observation must invalidate the corresponding assurance claim.

### What “any escaped activity” can honestly mean

Within a declared execution scope, supported effect classes, qualified backend, and stated trusted computing base, Playpen must detect the successful violations covered by its contract and report known observation gaps. It must never claim universal detection after arbitrary compromise of the substrate that supplies all its observations.

If two executions—one malicious and one benign—produce identical observations, a detector using only those observations cannot distinguish them. More rules, an LLM, signed logs, or two collectors on the same compromised kernel do not change that fact. Therefore the strongest deployment moves hostile execution away from the developer's host, places independent controls outside the guest, and records exactly where evidence remains trustworthy. [F1] [F2] [F3] [F4] [F5] [O1] [O11]

A single-command wrapper controls **enrolled execution and registered delegated operations**. It cannot prove that an external orchestrator made no unrelated API, browser, or remote-tool calls. Whole-session protection later requires enrolling every tool capability.

### Implementation priorities

| Priority | Required outcome |
|---|---|
| First | Run the deciding spikes on real kernels (§15), then freeze the contract against their results. |
| Next | Ship one narrow profile end to end without the installed service: rootless `native` with filesystem, process, syscall, and resource confinement, accurate failure reporting, and reliable cleanup (§19.1). Then add protected observation. |
| Migration | Move generic mechanisms out of Ward; retain Ward's semantic policy and historical evidence verification. |
| Strong hostile execution | Qualify a disposable microVM with host-enforced network policy, narrow brokers, and external evidence. |
| Later | Sessions, delegated services, broader compatibility, macOS, WSL2. |

All APIs, profile names, schemas, and commands introduced below are **proposals**, unless explicitly described as existing behavior. There are no completed implementation or performance claims in this document.

---

## 1. Decisions, constraints, and measures of success

### 1.1 Accepted product decisions

- Linux first. Defer macOS implementation until the Linux release gates pass.
- Individual commands first, including all children and background work. Persistent sessions follow.
- Defend against accidents, prompt injection, deliberately malicious agents, hostile repositories/binaries, kernel exploitation, and compromised infrastructure. These threats require different trust boundaries; one undifferentiated guarantee is unacceptable.
- Cover blocked violations, successful policy violations, containment departures, delegated violations, lost attribution, and observation failures.
- Aim for ordinary development and security tools to work through explicit capabilities. Compatibility cannot silently remove a required boundary or observer.
- Playpen is a reusable primitive. Ward may depend on Playpen; Playpen must not depend on Ward.
- A privileged service is acceptable if its benefit, attack surface, installation requirements, and residual trust assumptions are explicit.

### 1.2 The actual optimization target

“Best” means the strongest **demonstrated protection and evidence per unit of trusted complexity**, subject to the workflows the product must support. A longer list of security technologies can make the system less trustworthy if their composition is not understood.

Track:

1. Ground-truth successful violations detected in every claimed scenario.
2. False attribution to unrelated processes, objects, runs, or users.
3. Required observation failures correctly reported as incomplete or untrusted.
4. Unauthorized effects prevented, including startup, teardown, and delegation paths.
5. Surviving tasks, open broker authorities, network paths, and mutable output after closure.
6. Workload compatibility, launch latency, runtime overhead, evidence volume, and operational burden.
7. Security-critical code and privileged interfaces that must be reviewed and maintained.

Never use the number of denied syscalls or alert rules as the principal success metric. A detector that sees every blocked attempt but misses one successful escape is failing the central mission.

### 1.3 Scope exclusions that must be visible

These are limits to claims, not excuses to ignore the threat:

- No unconditional confidentiality against all timing, microarchitectural, power, physical, or covert channels on an ordinary shared Linux workstation.
- No guarantee that an approved external destination is honest, or that data sent to an approved destination is benign.
- No complete semantic attribution of arbitrary work by uninstrumented host services or remote systems.
- No retroactive withdrawal of data already read, packets already delivered, or capabilities already exercised.
- No universal observation after arbitrary host-kernel, hypervisor, firmware, or hardware compromise.
- No assurance for unwrapped tool calls outside the declared execution scope.

For a threat requiring a stronger boundary, refuse the inadequate profile and explain the qualified alternative. Do not advertise an exclusion as a feature that the product already solves.

## 2. Research foundations and design consequences

The following is a synthesis, not a claim that any one paper proves Playpen secure.

| Foundation | Relevant result or principle | Consequence for Playpen |
|---|---|---|
| Reference monitor; Saltzer–Schroeder | Mediation must be complete, resistant to tampering, and tractable to analyze; privilege and mechanism should be small. | Enumerate channels and object authority. Separate privileged construction from policy parsing and report formatting. [F1] [F2] |
| Lampson's confinement problem | Preventing unauthorized access does not automatically prevent information leakage through authorized or covert channels. | Include stdout, shared files, caches, terminals, accounting, and delegation. An IP allowlist is not an exfiltration proof. [F3] |
| Schneider's execution monitoring | Under the paper's execution-monitor model, enforceable policies have safety-property structure. | Express critical rules as explicit bad-prefix invariants; do not promise future goodness from a clean trace. [F4] |
| Hyperproperties / noninterference | Some confidentiality properties concern relations among executions, beyond one observed trace. | “No forbidden syscall observed” cannot prove that output does not encode a secret. Control secret exposure and output authority instead. [F5] |
| Capability security / Capsicum | Explicit object capabilities permit finer compartmentalization than ambient user authority. | Treat an FD, socket, mount, credential, output destination, and broker request as authority. Avoid broad host namespaces. [F6] |
| Whole-system provenance | Kernel-object provenance can explain causal chains, but capture completeness and shared-memory semantics require assumptions and approximations. | Use a small exact causal core, object versions, authenticated broker edges, and explicit uncertain edges. [O8] [O9] |
| seL4 verification | Strong machine-checked properties remain tied to configurations and stated hardware/boot/channel assumptions. | Prove small Playpen invariants and record assumptions. Selecting a verified kernel is not a proof of the full product. [F7] |
| Virtual machine introspection | Observation outside a guest can survive guest compromise, with a semantic reconstruction problem. | Distinguish outer boundary evidence from guest-internal diagnostics. VMI is a research option, not automatic omniscience. [O10] |
| Attestation | Certification authenticates measurements under assumptions about the measuring components. | A signed checkpoint proves who committed to bytes; it does not prove those bytes describe all activity truthfully. [O11] |
| Runtime escape history | Real breakouts have involved leaked FDs, mount races, procfs, and restore plumbing. | Make these regression families first-class, and minimize mutable launch inputs and restore features. [H1] [H2] [H3] |

### 2.1 Define the trusted computing base per claim

Use a dependency graph, not one global “secure” label. For example:

- Native filesystem confinement depends on the Linux kernel, mount construction, filesystem implementation, applied LSM rules, and FD intake.
- Native escape observation additionally depends on hook coverage, origin propagation, maps, collector, event interpretation, and evidence storage.
- Guest-to-host isolation depends on the VMM, KVM/host kernel, hardware, device model, and exposed brokers.
- Retention of an acknowledged log prefix depends on the independent witness's identity, storage, and access controls.

Two independently implemented observers may catch each other's bugs while still sharing the same compromised kernel. **Implementation diversity and independent trust boundaries are separate properties.**

### 2.2 Use a small formal model

Model launch, authority attenuation, observer enrollment, event loss, revocation, and closure in TLA+/PlusCal or an equivalent finite-state specification. Check safety and explicitly stated fairness/liveness assumptions. Use Kani or another suitable Rust verifier for bounded parsers, capability intersection, canonicalization, and state transitions. These tools validate particular models and harnesses, not Linux or the whole product. [V1] [V2]

Minimum properties:

- No untrusted instruction is released before all required boundaries and observers are ready.
- A child grant never exceeds the intersection of its parent grant and its request.
- A telemetry gap cannot disappear from historical coverage after recovery.
- A broker cannot use a revoked or expired capability for a new operation.
- A run cannot become verified-closed while it retains unresolved tasks or broker work.
- A receipt cannot turn a desired policy or an unauthenticated JSON object into observed enforcement.

## 3. Source baseline and migration facts

### 3.1 Inspected revisions

| Project | Examined revision | Inspection scope |
|---|---|---|
| Playpen | `4ab7426f57b2cbc0896d548d05640e06db90a3cd` | Full shallow checkout; source, design, reports, qualification, and tests inspected. |
| Ward | `9c6bd71c331769582e7ea16fa58a9904992b785f` | Selected sandbox/strict-launch/consumer/test sources retrieved through GitHub. This remote main revision is dated 2026-10-03; it is not a full dependency-complete checkout. |
| Codex | `065e18b04021008e2e7d504db8dc50275f589f73` | Linux sandbox README and seccomp source, related official engineering article. |
| Anthropic sandbox-runtime | `0bbebed0aa9a8e628dc4df8bc30293550a1988eb` | Linux utilities, observation source, README, and test inventory. |
| Agent Safehouse | `7b24eda37c67a56ff42bd994aa04db619fe04a09` | README, policy architecture, network profile. |
| Agentwrap | `6508981cb0ce35d598871c613cdf5804e0351fc6` | README and launcher source. |

Re-pin the current local and remote trees before implementation. Resolve unpushed Ward work and current repository instructions. The source search was not an exhaustive Ward dependency audit, and none of the Ward or Playpen Rust test suites were run in this environment.

### 3.2 Keep Playpen's working foundation

Observed source behavior worth retaining:

- The network supervisor separates firewall authority from the workload and completes setup/readback before release.
- Existing controls include namespace isolation, explicit IP/port/protocol grants, no forwarding DNS, protected pass/report paths, pass revocation, kernel expiry/first-drop behavior, watchdogs, and careful terminal/signal handling. [P1] [P7]
- Workload Landlock currently handles host Unix socket access and related rename/link behavior. It **deliberately leaves ordinary files, directories, and devices unrestricted**. There is no general workload seccomp installation or cgroup resource-control subsystem in the inspected path. [P2] [P1]
- Reports already distinguish refusal, startup uncertainty, child exit, and unknown drop assertions. Preserve these distinctions. [P3]
- `--events-fd` is a nonblocking, best-effort UI stream that closes on a failed write or an oversized record. It must not become the authoritative escape journal without a new delivery contract. [P4]
- `playpen.plan.v1` binds specified launch/network fields, not the full environment or executable contents. The current environment is inherited. Richer sandbox identity needs a new version, not a silent reinterpretation of old digests. [P5] [P7]

### 3.3 Extract Ward selectively

| Existing Ward mechanism | Finding | Action |
|---|---|---|
| Legacy launcher | Can continue without a cgroup; adds PID after spawn; incomplete resource guarantees are possible. | Do not adopt this as the strongest launcher. [W1] |
| Legacy Landlock/environment | Best-effort ABI behavior and environment blacklisting. | Replace with required-right negotiation and allowlisted environment for strict profiles. [W1] [W2] |
| Legacy anomaly/containment | SIGSYS, counters, polling, and stderr/audit hints provide diagnostics. | Retain useful diagnostics; do not call them successful-escape evidence. [W3] [W3b] |
| Strict image/FD foundation | Sealed snapshots, bounded image intake, held-object identity, and typed authority states. | Generalize and requalify under Playpen. [W4] |
| Strict native launcher | Atomic cgroup placement, parked child, independently checked namespace state, creator-thread pidfds, private mount construction. | Reuse mechanisms and tests, not Ward semantic types. [W5] [W6] |
| Raw child | Restricted `no_std` child code with source/object/consumer/cross-build checks. | Keep the code and its build gates together. [W7] [W7a] [W7b] [W7c] [W7d] [W7e] [W7f] |
| SROS host broker | Explicitly unconfigured/fail-closed; dedicated identity, LSM, provisioning, and live qualification remain outstanding. | Implement a generic, separately qualified Playpen service. Do not assume the service already exists. [W8] |
| SROS proof and sink identity | Coupled to Ward language/sink catalogs and reproduction semantics. | Keep in Ward; consume generic execution receipts. [W9] |
| Stub analyzer deny-exec transition | Applies a new restriction after analyzer startup. | Supply a generic staged-restriction hook; an outer CLI alone does not replace this behavior. [W10] |

The inspected strict implementation is substantial and contains both implemented mechanisms and explicit qualification gaps. Names such as “strict,” opaque Rust types, and large test counts are not evidence that a deployed boundary has passed adversarial qualification.

## 4. Threat model and security vocabulary

### 4.1 Assets and principals

Protect host files and metadata, credentials, running processes, kernel and devices, local/remote services, network destinations, compute availability, logs, policy, approval state, and future host behavior induced by exported artifacts.

Distinguish the operator, requesting client, workload, helper, network gateway, credential broker, observer, response controller, witness, host administrator, and remote service. The workload may fully control its code, environment-derived data, filenames, output, timing, child processes, and protocol messages. Neither the agent nor repository content can authorize a weaker policy.

Peer UID alone cannot authorize operator-level requests: a caller-mapped workload shares that UID. Hide management sockets, require protected host-established client capabilities, and reject or attenuate requests from enrolled workload lineage. Dedicated supervised workload identities make this separation tractable. No service may erase existing provenance by issuing a fresh run ID.

The operator's policy and actual user authorization form the authority root. A prompt saying “the user approved this” is data unless the control plane authenticates that approval. A compromised management client can request only the operator-granted maximum, not arbitrary root actions.

### 4.2 Event classes

| Class | Definition | Required evidence |
|---|---|---|
| `blocked_violation` | A prohibited operation was actually refused. | Enforcement decision or a qualified denial source; attempts predicted from arguments are separately labeled. |
| `successful_policy_violation` | An operation/effect forbidden by effective policy succeeded. | Stable actor/object identity plus completion or independently confirmed effect at the claimed semantic level. |
| `containment_escape` | Execution or authority crossed a prohibited isolation boundary. | Successful transition or external execution evidence, not merely a `setns` call attempt. |
| `delegated_violation` | A broker/service performed unauthorized work attributable to the run. | Authenticated transaction chain and observed service result; temporal correlation alone is insufficient. |
| `attribution_loss` | Required origin/object lineage cannot be reconstructed. | Missing creation/transfer events, identity collision, unregistered delegation, or exhausted attribution state. |
| `observation_failure` | Required observation is absent, incomplete, or no longer trusted. | Health/loss/integrity evidence with affected domains and interval. |

One incident may have several classes. Unauthorized file access through a leaked FD is a successful violation even if no namespace changes. An explicitly authorized host broker operation is permitted delegation even though its execution occurs outside the workload namespace.

Add an orthogonal `policy_risk` diagnostic for dangerous **authorized** capabilities: a broad IP grant, raw daemon socket, live writable host workspace, or secret visible to code. These should not be mislabeled as escapes.

### 4.3 Attacker progression and response

| Attacker position | Defensible objective |
|---|---|
| Arbitrary workload user code | Enforce declared capabilities; detect qualified successful violations and tampering attempts. |
| Workload reaches an unauthorized host user-space object | Maintain origin, report the effect, cut further authority, and isolate affected execution. |
| Guest kernel compromised | Preserve outer host isolation/observation; mark guest semantics untrusted when known. |
| VMM/Sentry/broker compromised | Outer restrictions limit that service; observer watches its permitted effect surface and unexpected host activity. |
| Host kernel fully compromised | Local observer evidence may be forged. Retain independent prior checkpoints and external effects; isolate/rebuild the disposable host through an independent control plane where available. |
| Observer/control plane already compromised before launch | Refuse when detected; measurements and attestation can strengthen admission but cannot universally expose a hidden compromise. |

## 5. Profiles, privilege tradeoffs, and trust boundaries

### 5.1 Separate execution from observation

Do not make rootless/supervised/virtualized a single ordered scale. Use independent fields:

- `execution_backend`: `native`, later `microvm`, optionally `gvisor`.
- `workload_identity`: caller-mapped, rootless subordinate-ID, or dedicated host principal.
- `observation`: self diagnostics, protected host observer, guest diagnostics, external gateway, external witness.
- `workspace`: live host view, overlay with a private upper layer, private copy, immutable snapshot plus private output.
- `required_guarantees`: the properties whose absence prevents launch.

Suggested named bundles:

| Profile | Intended use | Explicit limits |
|---|---|---|
| `network-only` | Existing Playpen firewall workflows and compatibility. | No general filesystem or independent escape-detection claim. |
| `native` | Confined ordinary commands without installed service. | Trusted host kernel; limited independent visibility; resources only when genuinely delegated. |
| `observed-native` | Linux development/analysis with protected host observation. | Shared host kernel remains trusted; qualified effect classes and gaps are reported. |
| `hostile` | Untrusted executable/kernel-facing research in a disposable microVM. | Host VMM/kernel/hardware and brokers remain trusted; guest detail has a separate trust state. |
| `hostile-witnessed` | Hostile execution with independent evidence retention and external egress control. | Witness preserves its observed domain and acknowledged history; no universal host-compromise detection. |

A profile is not available until its exact capability and qualification requirements pass. `auto` may choose among **equivalent or stronger qualified implementations** satisfying all requirements; it must never silently select a weaker contract.

### 5.2 Benefits and costs of an installed service

| Benefit | Cost / obligation |
|---|---|
| Protected host observation outside the workload's PID/mount/user namespaces | Privileged loader and sensor state become high-value targets. |
| Protected observer UID, and a workload UID on hosts that have no subordinate ID range | File ownership, UID lifetime/reuse, packaging, LSM policy, and cleanup need careful engineering. A separate workload UID by itself does not need the service (§7.2). |
| Cgroup controls where the user manager delegates none, and limits the caller's own session cannot lift | Installation/integration with systemd and distribution delegation rules. Delegated user scopes already give `native` pre-execution limits (§7.5). |
| Host-side egress and response even after local namespace departure | Broader actuator authority must be scoped to stable handles and enrolled runs. |
| BPF/LSM/audit facilities unavailable rootlessly | Kernel/BTF/LSM variability, performance cost, privacy exposure, and operational support. |
| Host journal protected from the workload | Disk quotas, backpressure, crash recovery, retention, and export security. |

Recommendation: keep the **client rootless**, install a small root-owned provisioner/loader, run the collector and brokers under separate constrained identities where possible, and give the response controller only run-scoped handles. Installation requires administrator action once. Routine jobs must not run the whole CLI or policy interpreter as root.

There is no universal capability pair that enables all required sensing. Probe the selected BPF program types, attachments, helpers, audit access, namespace operations, and LSM configuration. `CAP_BPF`/`CAP_PERFMON` can help on suitable systems, but some features require other rights. BPF tokens delegate BPF use into a non-initial user namespace and cannot be created in the initial one, so they neither reduce a host observer's privilege nor permit the workload to install arbitrary host programs. [O2] [O6] [O7]

### 5.3 Component ownership

| Component | Authority and duties |
|---|---|
| CLI / SDK | Discover capabilities; construct requests; display reports. Unprivileged. |
| Policy compiler | Normalize typed grants; intersect ceilings; emit plan and backend requirements. Prefer pure, bounded code. |
| Provisioner / loader | Create only authorized cgroups, namespaces, identities, network paths, and approved sensor objects. Drop initialization privileges when no longer needed. |
| Per-run supervisor | Hold task/cgroup/network/object handles, perform launch transaction, deadlines, and cleanup. |
| Host observer | Capture qualified kernel events, maintain sticky origin and health. Protected from workload interference. |
| Interpreter / evidence writer | Evaluate invariants, preserve source records, build receipts. Keep arbitrary input parsing out of elevated components. |
| Capability brokers | Perform narrow operations under bounded per-run grants; no arbitrary shell, filesystem, or host-daemon tunnel. |
| Response controller | Revoke capabilities, close egress, freeze/terminate known tasks, escalate larger-boundary isolation. |
| External witness | Retain checkpoint history and liveness independently; optional external gateway adds its own effect observations. |

Logical modules need not each become a crate. Split processes wherever privilege and failure independence require it. Keep shared protocol and verification code small; separate backend-specific code from the authority model.

```mermaid
flowchart TB
  C["CLI or Ward client"] --> P["Policy and launch admission"]
  P --> S["Protected supervisor"]
  S --> W["Untrusted command and children"]
  W --> B["Narrow capability brokers"]
  W --> K["Linux enforcement and event hooks"]
  B --> K
  K --> O["Protected host observer"]
  O --> E["Evidence and coverage evaluator"]
  E --> R["Run-scoped response controller"]
  R --> S
  E --> X["Independent witness"]
```

The host observer is outside the workload's process isolation, **not outside the host kernel**. Label that boundary in every architecture document.

## 6. Security invariants and admission contract

| ID | Mandatory invariant |
|---|---|
| I01 | Every untrusted instruction executes only after required isolation, authority limits, enrollment, and sensor readiness. |
| I02 | The workload cannot modify its effective policy, enforcement objects, identity records, observer, journal, or approval material. |
| I03 | Every exposed FD, mount, socket, credential, device, and broker is declared authority. |
| I04 | Required unavailable features cause refusal; compatibility alternatives must satisfy the same property or require a distinct profile. |
| I05 | Task origin survives fork, exec, reparenting, and departure from current containment. |
| I06 | PID/TID, namespace, cgroup, and inode reuse cannot transfer attribution to an unrelated object. |
| I07 | A successful unauthorized effect need not include a namespace transition to be classified as a violation. |
| I08 | Broker work is attributed per authenticated transaction, including work finishing after requester exit. |
| I09 | Denial, permission, completion, and external effect have distinct event semantics. |
| I10 | Required event loss, missing lineage, or untrusted sensing prevents a clean assurance result. |
| I11 | Health recovery never erases historical coverage gaps. |
| I12 | Revocation cannot widen authority; existing capabilities and connections have documented revocation semantics. |
| I13 | Closure requires accounted-for tasks, brokers, outputs, network paths, evidence, and cleanup; CLI exit alone is insufficient. |
| I14 | A retained/witnessed receipt cannot be replaced without detection under its stated trust assumptions. |
| I15 | Child/session policies only attenuate parent authority. |
| I16 | Ward cannot manufacture a qualified Playpen receipt by serializing desired fields or bypassing admission. |
| I17 | Untrusted path/text/log data never becomes privileged code, policy, a format string, or an unchecked display control sequence. |
| I18 | An assurance claim names its event families, observation interval, trusted domains, and qualification record. |

### 6.1 Launch as a transaction

Implement explicit states: `requested → admitted → prepared → armed → released → running → stopping → draining → closed`. Any failed transition enters a cleanup state that preserves whether execution may have begun.

1. Authenticate the requesting principal and operator ceilings. Parse a bounded versioned request; reject unknown security-critical fields.
2. Resolve approved inputs **with caller authority**. A root daemon must not read an arbitrary client path with root authority. Use held descriptors and validated transfer roles/access modes; an O_PATH reference does not grant permission to read its contents.
3. Materialize private inputs/runtime where required; verify bytes, object types, limits, ownership, and provenance. Record what is measured versus authenticated.
4. Create private workspace/HOME/tmp/devices, run identities, cgroup/resource limits, network controls, and journal. No untrusted workload code is released yet.
5. Register the run with observer and response controller. Allocate mandatory lineage state; execute a trusted end-to-end sensor readiness fixture. Establish a mandatory witness lease if requested.
6. Create a parked trusted child **atomically in its cgroup** using `clone3(CLONE_INTO_CGROUP)` when qualified, and obtain stable task handles. A fallback is allowed only if a trusted parked stub is provably the only code that can run before placement; general `spawn()` then attach is inadequate.
7. Construct namespaces, private mount propagation, root view, procfs, credentials, capability drop, `no_new_privs`, LSM restrictions, seccomp, stdio, and FD closure. Use the restricted child path rather than arbitrary allocator/runtime calls after clone in a multithreaded process.
8. Independently verify effective setup using held handles and acknowledgements. Bind observer epoch, backend hashes, kernel capabilities, object identities, and policy digest into a launch record.
9. Release the workload. Observe exec success through a qualified kernel event or equivalent trusted execution handshake. An application-authored “ready” string is not proof that enforcement was installed.
10. If acknowledgement is lost, report startup uncertainty; initiate cleanup. Never convert missing evidence into “nothing ran.”

A single-threaded helper or audited `no_std` child boundary is preferable to extensive `pre_exec` logic. Preserve Ward's raw-child object/source checks during extraction. [W5] [W7]

### 6.2 Temporal authority

A grant has subject, operation, object scope, lifetime, budget, delegation policy, and revocation behavior. Lifetime begins only after admission and ends according to monotonic elapsed time plus any authenticated wall-clock approval boundary.

Keep Playpen's current kernel-enforced network expiry. For stronger observer-health leases, prototype a qualified kernel/perimeter gate that checks expiry without relying only on a userspace heartbeat loop. Record clock source, suspend behavior, and grace interval. Clock adjustment, scheduling starvation, and a wedged kernel prevent universal hard-real-time promises.

Tightening Landlock does not recall data already read or necessarily revoke existing FD/mmap authority. For a material authority change, terminate and relaunch a fresh process unless that specific capability has a qualified revocation mechanism. “Stop accepting new broker requests” and “cancel an already committed remote action” are different operations.

## 7. Linux enforcement design

### 7.1 Filesystem and workspace

Use a small explicit filesystem view with read-only runtime/toolchain inputs, private writable working data, private HOME, private `/tmp` and `/var/tmp`, and a minimal device tree. Treat `/proc`, `/sys`, cgroupfs, runtime sockets, key stores, agent configuration, and host control files as separate objects with explicit policy.

Offer four workspace semantics:

| Workspace mode | Security and compatibility |
|---|---|
| `snapshot` | Immutable source/runtime inputs plus private writable output. Default for hostile work and reproducible analysis. |
| `copy` | A private editable working copy. Export requires a separate transaction. Recommended where the tree cannot be kept quiescent during the run, or below Linux 7.3 when a separate workload identity is required. |
| `overlay` | The host tree is a never-written lower layer under a private upper layer. Starts in constant time, shows the live tree, and leaves the host tree untouched; the upper layer is the complete change set for review and export. Recommended default for interactive development. Everything in the tree remains readable, and the tree must not change underneath during the run. |
| `live` | Explicit host directory grants for editor-like workflows. Reports host watcher/deferred execution risk and inode-sharing assumptions. Cannot claim isolated artifact promotion. |

Measured on Linux 7.2 without privilege (§14.4): an overlay over a 3.1 GB, 20,214-file tree mounted in 2 ms; modification, creation, deletion, rename, and a write through an in-tree hard link all landed only in the upper layer, as files and whiteouts; the host tree was unchanged afterwards; merged, lower, and upper had three different device IDs. A full copy of the same tree on a filesystem without reflinks is 3.1 GB of I/O before the first instruction. The mode's limits belong in its contract. Changes to the lower tree while it is mounted are undefined behavior for overlayfs, so the host tree must be quiescent or the run reports that it was not. Unprivileged overlays cannot use metadata-only copy-up or directory redirects, so the first write to a large file copies it, and `rename(2)` of a directory that exists in the lower layer fails with `EXDEV`; most tools fall back to copying, and the compatibility corpus must include one that does not. The hard-link result of §14.2 still applies to reads. [L17]

Workspace mode and workload identity (§7.2) are not independent:

| Identity | `overlay` of the live tree | `copy` / `snapshot` |
|---|---|---|
| Caller-mapped | Works. The file boundary is the mount view plus Landlock, not ownership. | Works. |
| Subordinate-ID, rootless | Linux 7.3 and later: works through an ID-mapped view of the overlay. Measured in a guest on 7.3.5: the workload read `0600` files, entered `0700` directories, and modified, created, and deleted through the view; copied-up and new files were owned by the operator on the host; the operator's files outside the tree and the operator's processes were refused. Linux 7.2: not usable; the workload saw only "other" permission bits, could write nothing, and the ID-mapping was refused. | Works. Measured on 7.2: the supervisor stage copied the tree and handed it to the workload's ID. |
| Dedicated principal via installed service | The same mechanism. Untested. | Works. |

The ID-mapped arrangement has its own obligations. The supervisor stage mounts the overlay and creates the mapped view while it still holds namespace capabilities over the operator's ID, so that stage is trusted and must finish and drop to the workload ID before release. The upper directory must be given to the operator's ID before mounting, or the workspace root is not writable. Whiteouts and the overlay work directory stay owned by the supervisor's subordinate ID and are reaped through the mapping. And the workload reads everything in the tree regardless of mode bits, so operator-private files inside the tree are excluded by policy (mount masking or Landlock), not by permissions. [L17]

Do not make a read-only bind of the entire host filesystem the high-assurance default. Read-only secrets are still readable, and host-writable runtimes can change during execution. Explicit toolchain profiles may choose broader host reads, but must state the resulting confidentiality and reproducibility scope.

Use mounts to construct the visible object universe, Landlock as an additional per-task restriction, and seccomp to reduce kernel attack surface. None substitutes for the others. Landlock's handled rights and ABI must match the required policy; an application library's best-effort fallback is not the profile's authorization to drop rights. [L1] [L2]

Filesystem handling obligations:

- Bind authority to opened objects and mount identities where needed; paths remain display/lookup context, not timeless identity.
- Use `openat2` resolution flags appropriate to the contract: `BENEATH` or `IN_ROOT`, `NO_MAGICLINKS`, and, for strict intake, `NO_SYMLINKS`/`NO_XDEV`. Retry only bounded, documented race errors. [L3]
- Resolve relative paths from trusted directory FDs. Avoid `realpath()` followed by an unrelated open. Protect every parent of policy, report, and private state.
- Reject device nodes, sockets, unexpected FIFOs, oversized sparse files, unbounded traversal, and unsafe ownership/xattrs during strict import/export.
- Preserve symlinks only inside a validated private tree with defined resolution semantics; never follow them as host authority during privileged export.
- Copy or snapshot file contents into a private inode domain. A pre-existing hard link within an allowed directory may alias an outside file; secure pathname resolution alone does not prevent this. The completed spike in §14 demonstrates it.
- A read-only mount at one alias does not automatically remove another writable alias or existing writable mapping. Test bind aliases, nested mounts, overlay copy-up, rename, unlink, hard links, and already-open descriptors.
- Preserve package-manager cross-directory rename/link behavior inside the private workspace; do not accidentally make normal installs unusable to gain superficial policy simplicity.
- Do not enable FUSE, remote filesystems, arbitrary mounting, or host filesystem plugins in the strict native profile. They are mediated services or stronger-backend capabilities.

### 7.2 Processes, credentials, IPC, and devices

Create separate PID, mount, network, IPC, UTS, and appropriate user/cgroup namespaces; qualify exactly which matter to each profile. A cgroup namespace changes the view of resource hierarchy; it is not itself a security identity.

Give the workload an identity distinct from the operator's wherever the threat includes same-user interference, and do not wait for the installed service to get one. Three arrangements exist. **Caller-mapped** (today's Playpen: namespace root is the caller's own UID) keeps every discretionary permission the caller has; in the measured control the workload read an operator-only file, wrote to it through a hard link, and signalled the supervisor. **Subordinate-ID** maps the workload onto the caller's `/etc/subuid` range through `newuidmap`; the same probe was refused each of those operations and appeared to the host and to `SO_PEERCRED` as a different UID, with nothing installed beyond the distribution's own mapping helper (§14.4). **Dedicated host principal** is allocated by the installed service, and is required when the observer must be protected from a UID the operator's session can also become. Make subordinate-ID the default for `native` and for the VMM of the hostile backend. With an `overlay` workspace it needs Linux 7.3; below that, pair it with `copy` or `snapshot` (§7.1). Keep caller-mapped as an explicit, reported choice. Qualify the costs: the supervisor stage must have the caller's own ID mapped as well in order to reach the caller's files, so it is trusted and must drop to the workload ID before release; what the workload creates is owned by an ID the operator cannot manage directly, so workspaces are created and reaped through the same mapping; hosts without a subordinate range, or with unprivileged user namespaces restricted, must refuse and not fall back; group-restricted devices such as `/dev/kvm` on some distributions are unreachable from the range. A caller-mapped user namespace alone does not protect a trusted observer from all authority of the same host user. Protect helpers, sockets, keys, and configuration with separate credentials and a qualified LSM domain where required. [W8]

Drop supplementary groups and all unnecessary permitted/effective/inheritable/ambient/bounding capabilities; set `no_new_privs`; prevent privilege acquisition through executable metadata. Scope ptrace, `process_vm_*`, `pidfd_getfd`, `/proc/*/mem`, signals, keys, IPC, and host process discovery. Keep observer/control-plane FDs out of the workload.

Use a minimal `/dev`: explicitly needed null/zero/random/urandom/PTY facilities, with per-profile device restrictions. No block devices, `/dev/mem`, `/dev/kmsg`, host `/dev/kvm`, host TUN, USB, GPU, or vhost devices by default. A device FD is an ioctl-capable authority, not merely a filename.

Keep `AF_UNIX` confined to the run and explicit brokers. Deny VSOCK and other unneeded socket families in workload filters even when namespace support exists; the microVM adapter's own host/guest broker channel is a different, explicit capability. Read-only network discovery requiring netlink needs a narrowly qualified exception; do not expose arbitrary socket families for compatibility.

### 7.3 Seccomp and modern asynchronous APIs

Build versioned syscall policies from measured workload classes. Default-deny unknown syscall/ABI combinations in strict profiles. Check audit architecture, x32/compat paths, argument width/sign handling, and applicable clone flags. Use explicit fallback errors only where required for safe library fallback, and test that fallback.

Baseline restrictions include unneeded mount/namespace operations, arbitrary BPF/perf, module loading, kernel key/helper pathways, process-memory authority, dangerous device interfaces, and unsupported address families. `clone3` has pointer-based arguments that classic seccomp cannot inspect; do not pretend its flags can be filtered like scalar `clone` arguments. The gap widened in Linux 7.1, which added clone flags that exist only in `clone_args`: auto-reap, no-new-privileges at creation, kill-on-pidfd-close, and an empty mount namespace. Decide per profile whether to deny with a tested fallback, use qualified newer controls, or require a VM. A profile that denies `clone3` must return the error its libc treats as "fall back to `clone`" and test that fallback. [L14]

Initially deny `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, and prevent inherited ring FDs, in profiles whose policy/observation has not qualified these paths. This is an implementation decision, **not a claim that io_uring can never be filtered**. Per-task restrictions and classic-BPF opcode filters are present from Linux 7.0, inside the product's kernel floor, with an exec-inheritance fix upstream. As read from upstream on 2026-11-28 they require `no_new_privs`, are inherited at fork, and do not cover rings created earlier or received as descriptors. Supported opcodes, shared rings, worker identity, completion, and observation must still be tested on pinned kernels before admission. [L5] [L16]

Global kernel creation controls do not necessarily revoke an existing ring, and changing host-wide sysctls is not a routine per-command policy mechanism. [L4]

Do not use seccomp user notification to inspect mutable pathname memory and then `CONTINUE` a syscall as the authoritative filesystem policy. The interface documents the race. A narrow broker may copy/validate inputs, perform a permitted operation itself, and return a bounded result/FD under independent kernel restrictions; this still adds trusted code and must handle cancellation/replay. [L6]

For staged restriction after startup, use the kernel's all-thread synchronization, not a cooperative runtime hook: install the seccomp filter with `SECCOMP_FILTER_FLAG_TSYNC` (and `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`, so that failure is an error and not a thread ID) and enforce the Landlock ruleset with `LANDLOCK_RESTRICT_SELF_TSYNC` (ABI 8). Each either applies to every thread of the process or fails. On Linux 7.2 a thread created before a Landlock restriction kept its access without the flag and lost it with the flag (§14.4). A workload-authored acknowledgement alone still cannot prove the transition happened. Seccomp state is readable from outside per thread (`Seccomp`, `Seccomp_filters`, and `NoNewPrivs` in each thread's status for a pidfd-identified process); Landlock has no such field, so rely on the call's all-or-nothing result and probe it in qualification. Neither flag reaches other processes of the workload: restrict those at their creation, or use a process arrangement that makes the transition enforceable. Model the pre-transition authority explicitly. [L11] [L12]

### 7.4 Network

Preserve the existing literal IP/port/protocol firewall, IPv4/IPv6 parity, offline routing for denial counting, DNS stub semantics, deadlines, revocation, and first-drop tripwire. Requalify them under new launch/identity arrangements. [P1] [P6] [P7]

Required additions:

- Host-side or outer-boundary controls for supervised/VM profiles so an inner departure does not necessarily lose the network gate.
- Inbound denial by default; explicit private service groups and narrowly published listeners when needed.
- Closed handling of UDP without connect, IPv6 extension/fragment behavior, raw sockets, netlink, VSOCK, Unix sockets, metadata addresses, proxy variables, inherited sockets, and network filesystem/service effects. Landlock network rights are a second layer only for the protocols they name: TCP rights apply to TCP sockets alone, not MPTCP, SCTP, or SMC, and UDP rights exist from ABI 10 (Linux 7.2). Socket-family and protocol denial stays in seccomp and the namespace firewall. [L11]
- Revoke existing as well as new flows when policy says cut. Do not leave a blanket established-connection rule that bypasses revocation.
- Bind proxy/NAT/pasta/broker effects to the originating run through protected channels and gateway records. A host socket created by a proxy has the proxy's process identity, not automatically the workload's.
- Keep packet counts, flow starts, bytes, completed application requests, and delivered data as separate measures.

Two optional network capability types complement the existing firewall:

1. **Raw transport grants:** arbitrary TCP/UDP to explicit destinations for scanners, databases, and unusual protocols. These do not constrain application meaning.
2. **Application brokers:** host/path/method/account-scoped HTTP or named service operations, with credentials injected outside the workload and independent budgets.

An allowed IP, hostname, TLS certificate, or SNI is not a proof that data cannot be exfiltrated. Shared hosting, redirects, permitted proxies, DNS rebinding, encrypted protocols, and authorized APIs need the right application-level contract. Avoid implying transparent TLS inspection solves all protocols. Strict workflows should separate dependency fetching from secret-bearing/offline execution where practical.

### 7.5 Resources and lifecycle

For profiles requiring resource containment, create mandatory cgroup v2 controls before execution: memory, swap semantics, process count, CPU budget/weight, and applicable I/O controls. Bound tmpfs/output storage, log volume, open descriptors, core dumps, wall time, broker concurrency, and network volume independently. `RLIMIT_FSIZE` does not bound aggregate output.

The `native` profile can meet this without the installed service where the user manager delegates controllers. Measured on a systemd host (§14.4): inside a `Delegate=yes` user scope the supervisor created a child group, enabled the delegated controllers, set `pids.max` and `memory.max`, and started the workload directly in the group with `clone3(CLONE_INTO_CGROUP)`. The workload's first observed membership was the target group, the sixteenth task was refused, and freeze and kill were confirmed through `cgroup.events`. Two conditions belong in the contract. The supervisor must first obtain a scope of its own: the same steps from the caller's existing terminal scope failed with `EBUSY`, because other processes share that group, and no limit was applied. And the limits are a ceiling that the operator's own session could lift; they bound the workload, not the operator. Report which controllers were actually delegated. A missing controller makes the corresponding guarantee unavailable, never silently absent.

The pids controller counts tasks/threads. Host kernel work, delayed filesystem I/O, shared-device contention, and backing-store capacity may not map cleanly into one cgroup; qualify actual accounting on the chosen backing filesystem/devices.

Use a supervisor outside the workload's resource budget with reserved capacity for evidence and response. Resource exhaustion must not starve the very observer needed to report it. Keep cgroup management inaccessible to the workload except explicitly delegated nested limits within an immutable parent ceiling.

`cgroup.freeze` is asynchronous; confirm its state. `cgroup.kill` handles the selected subtree, not all historically related tasks already outside it. Use stable handles for positively identified outside descendants, and verify completion. Uninterruptible kernel waits and a compromised kernel preclude a universal kill deadline. [L7]

Background descendants belong to the command until closure. If the foreground command exits, close its registered delegated work and terminate remaining workload tasks according to policy; do not redefine them as unrelated because their PPID changed.

Tie the workload's lifetime to the supervisor in the kernel. `PR_SET_PDEATHSIG`, which Playpen uses today [P1], is cleared by credential changes and follows the creating thread, not the process. `clone3` with `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, and `CLONE_AUTOREAP` kills the child when the pidfd is closed, including when the supervisor itself is killed; measured on Linux 7.2 (§14.4). The combination is strict: the kernel rejected it without `CLONE_AUTOREAP`, with a non-zero exit signal, and, unprivileged, without `CLONE_NNP`. Because the child is auto-reaped, `waitpid` returns `ECHILD`; take the exit status from `PIDFD_GET_INFO`. Only the directly created task is covered; descendants still need `cgroup.kill`. [L13] [L14]

### 7.6 Environment and terminal

Start strict profiles with an environment allowlist, synthetic HOME, private caches, explicit locale/PATH/toolchain configuration, and no ambient cloud/model/git credentials. Treat loader variables, language startup hooks, shell rc paths, proxy variables, agent sockets, and configuration search paths as capabilities.

Preserve byte-exact Unix argv/env values. Do not require valid UTF-8, leak secrets in public digests/logs, or use shell interpolation to launch helpers. If confidential values must be bound, use a private commitment with a defined key/salt policy; a public hash of a low-entropy secret may disclose it.

Use private PTYs for interactive strong profiles. Preserve tested signal/job-control behavior, prevent input injection into the caller's terminal, and treat terminal output as hostile. Logs escape control bytes. Interactive passthrough is an explicitly trusted display channel; do not claim it is inert text.

### 7.7 Kernel-mediated host helpers

Inventory effects induced through kernel or service helpers rather than a normal workload child: key upcalls, crash handlers, configured binary-format interpreters, and filesystem daemons. Their ancestry may not carry the workload's origin. A host helper's existence is not necessarily an escape, but its permitted effects and attribution must be part of the contract.

Do not rely on `RLIMIT_CORE=0` to suppress host crash processing: Linux ignores that limit for piped core dumps, and on the measured host the root handler still ran and journaled the crash with the limit at zero (§14.4). Nor is setting non-dumpable once a general solution across exec. Use the kernel's own recursion guard instead: when `core_pattern` is a pipe, a core limit of exactly 1 aborts the dump before the helper is started, and the same limit is below the minimum size of a file-pattern core. The launcher sets the soft and hard `RLIMIT_CORE` to 1 before release; an unprivileged workload cannot raise a hard limit, and the measured handler did not run. Read `core_pattern` at admission and bind its mode into the profile. A coredump-socket pattern (`@...`) has no such opt-out in the inspected source and is skipped only for non-dumpable tasks, a state an ordinary exec resets; a strong native profile refuses that host unless the installed service provides a run-scoped receiver. Record that a crash occurred from the pidfd's coredump information, not from the host handler. Do not change global crash policy silently. [L8] [L10] [L13] [L15]

Configured `binfmt_misc` interpreters can be pinned outside a changed filesystem view. Inventory and qualify relevant registrations and their resulting executable identity; merely hiding their path is insufficient. Disable unneeded helper triggers within the workload policy. The microVM configuration must account separately for guest helpers and host processing of a VMM crash. [L9]

## 8. Escape detection and causal attribution

This subsystem is a release requirement for observed profiles. Design and validate it independently of the launcher, even where the two share protocol definitions.

### 8.1 What the detector decides

Keep three distinct representations: `P_authorized`, the immutable operator-authorized semantic contract after parent-ceiling intersection; `P_compiled`, the backend rules the compiler intends to install; and `B_installed`, independently observed installed state. The detector judges effects against `P_authorized`. Install/readback checks compare `P_compiled` with `B_installed`; neither can redefine what the operator approved.

Use a small separately implemented reference policy interpreter and differential tests. Reusing the enforcement compiler's widened output as the observation policy would let a compiler bug authorize itself. Inject compiler mutations in qualification.

Let `r` be the enrolled run, `s` a stable subject identity, `o` an object/capability identity, and `e` an observed operation/effect:

`violation(e) = attributable(e, r) AND successful_at_claimed_stage(e) AND NOT permitted(P_authorized, s, operation(e), o, time(e))`

Each term can be true, false, or unknown. Unknown attribution/outcome must not become false. A separately confirmed violation remains confirmed through an ordinary coverage gap while its source remains trusted. Discovery that a source was compromised can invalidate source-dependent conclusions: append a trust reclassification with affected interval and reason, preserve the original records, and identify any independent corroboration. A witness preserves committed bytes, not their truth.

Distinguish pathname permissions from object/content identity requirements. A hard link within a pathname-allowed live directory may be allowed by that weak policy while violating intended confidentiality. Prevent this ambiguity through private materialization or explicit object policy; do not invent a stronger policy after the event.

A candidate simplification, unproven: when every writable location a run is given lives on a filesystem created for that run (the overlay or copy workspace, private `/tmp`, private HOME), "outside the writable domain" becomes a comparison of the written file's superblock against a small per-run set, evaluated in the kernel without reconstructing a path. The three overlay layers had distinct device IDs in §14.4, and that fixture's sensor already keyed its target by device and inode. This would take path reconstruction out of the write-side predicate and make hard-link and rename aliases irrelevant to it. It does not help reads or `live` grants; hooks on a stacked filesystem can fire for both the overlay and its backing file; and device numbers are reused across mounts. Treat it as an S07 experiment before relying on it.

### 8.2 Sticky origin, separate from current membership

Attach origin before initial untrusted exec. Preserve it through fork/thread creation, exec, credential changes, reparenting, cgroup movement, and namespace changes. Current containment is event context, never the sole predicate for collecting an event.

Durable identity includes host/observer boot identity, sensor epoch, task birth identity, host PID/TID, thread group, exec generation, relevant namespace identities/ownership, and cgroup object identity/lifetime. Origin comes from trusted enrollment, not an environment variable or process name.

Bind these to identifiers the kernel already guarantees instead of constructing them: the pidfs inode number of a held pidfd (not reused within a boot on 64-bit kernels); the cgroup ID, credentials, exit status, and coredump status returned by `PIDFD_GET_INFO`; the cgroup's kernfs ID; and `NS_GET_ID` for namespaces, since nsfs inode numbers can be recycled. All are within the product's kernel floor, and the pidfd calls were exercised without privilege on Linux 7.2 (§14.4). PID, TID, and start time remain display context. [L13]

Use explicit fork propagation in BPF task storage or an equivalent map. Do not assume automatic inheritance. Do not silently evict live origin records through an LRU map. Capacity exhaustion, insertion failure, impossible parent relations, and missing mandatory subjects create attribution gaps and trigger the required response.

Handle nonleader exec, thread-group changes, PID namespace remapping, PID reuse, short-lived tasks, and enrollment races. Capture current credentials/capabilities when relevant; exec-time identity is not permanent. Tetragon's published threat model illustrates the importance of validating these semantics. [O1]

Tag trusted helpers separately. A helper associated with a run has a declared effect set; a shared broker must not attribute every unrelated client's operation to that run. No management request may launder an existing workload's origin by relaunching it under a clean run ID.

### 8.3 Candidate sensor matrix

This is a qualification agenda. A hook name does not establish coverage, correct object identity, or successful outcome.

| Effect family | Candidate evidence | Critical qualification cases |
|---|---|---|
| Task lifetime | `sched_process_fork`, `sched_process_exec`, `sched_process_exit`; task storage; trusted launch pidfd | Fast fork-exit, threads, reparent, nonleader exec, PID reuse, missed creation. |
| Cgroup departure | Cgroup attachment events, stable task state, protected management records | Move out/back, migration during fork, delegation, task outside at kill. |
| Namespace departure | Qualified function/LSM/syscall-return observations plus resulting namespace object | `setns`, `unshare`, clone variants, namespace FD acquisition, allowed nesting versus host join. |
| Authority changes | Credential commit/exec observations and per-event context | Per-thread changes, file capabilities, namespace root versus host authority, key/helper side effects. |
| File authority | LSM file/path/inode/mapping hooks; object and FD create/dup/transfer records | Existing FDs, SCM_RIGHTS, pidfd_getfd, aliases, rename/unlink, hard links, shared file tables. |
| File effects | Qualified VFS/syscall completion, mapped-write coverage or a declared restricted contract | write/truncate, splice/sendfile/copy_file_range, mmap, async I/O, ENOSPC/EIO. |
| Network/IPC | Socket hooks/results, perimeter records, broker records | UDP without connect, inherited sockets, proxies, family bypass, revocation, post-departure traffic. |
| Broker effects | Authenticated request/result records plus independent effect observations | Delayed work, retries, cancellation, multiple clients, forged IDs, reused connections. |
| Existing host-task influence | Qualified memory/FD-transfer effects and instrumented cooperative target | Successful prohibited memory write without a new child; recipient work requires additional causal evidence. |
| TCB changes | Protected program/map/config inventory and service/integrity records | Detach/replacement, unauthorized loads, observer death, missing hook, policy alteration. |

Prefer stable documented interfaces where adequate. CO-RE/BTF adapts layouts; it does not prove that every desired execution path reaches a hook. Internal kernel functions and event formats require versioned qualification. [O2]

For each supported backend/kernel maintain `coverage.json`:

`requirement → operation paths → sensor/hook → semantic stage → inline refusal available → identity method → privileges → loss accounting → qualification tests → exclusions`

A required row without an adequate implementation makes the profile unavailable. Narrow the permitted surface or choose another backend; do not label unobserved operations covered.

### 8.4 Evidence stages

| Stage | Permitted claim | Invalid inference |
|---|---|---|
| Intent | Task attempted an operation with captured arguments. | Mutable pointer contents stayed unchanged or operation completed. |
| Authorization | A named mechanism allowed/refused a particular check. | One allowing hook means every check passed or a resource changed. |
| Completion | Qualified operation returned a result with known semantics. | Successful open proves bytes were read; send proves peer delivery. |
| External effect | Trusted observer saw an effect in its domain. | Every other effect is absent. |

Record stage, source, epoch/sequence, actor, object, policy rule, result, and coverage context. Failed path reconstruction retains the event as unknown and invalidates required interpretation; it must not silently discard the event.

Define completion per event family. A successful open acquires descriptor authority; a partial write reports its actual byte count; async submission is not completion; a successful send does not establish peer receipt. An external content comparison establishes the state it observed, not every intervening write. A generic `result >= 0` rule cannot supply all these meanings.

Landlock audit/trace records, seccomp termination/logging, nft counters, and other LSM records complement successful-effect observation. Three properties limit Landlock as an evidence source and must be designed around. Reading audit records requires audit privilege in the initial user namespace, so a rootless supervisor cannot consume them at all. Denials after an `execve` are not logged unless the domain was created with `LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON`, which the launcher must therefore set. And Landlock trace events first appear in the Linux 7.3 documentation, so they do not exist on 7.1 or 7.2. Current Landlock documentation also includes suppression, NOAUDIT, queue-loss, and version-specific behavior; qualify the exact source. [O3] [O4] [L11]

Workload stderr is not authoritative kernel evidence. Neither `comm`, argv, JSON labels, nor a supplied run ID authenticates origin.

### 8.5 A bounded provenance graph

Use distinct nodes for tasks, executable generations, object versions, transferred capabilities, broker transactions, and external effects. Typed edges include `forked`, `executed`, `opened`, `received_fd`, `read`, `wrote`, `requested`, `authorized`, and `effect_confirmed`.

Every edge declares evidence strength: direct observation, broker-authenticated, inferred with reason, or unknown. Keep the first implementation exact for task lineage and registered brokers. File provenance helps explain delayed effects; universal semantic causality is a separate research problem. Shared memory/mmap may need conservative approximations or a restricted surface, as provenance research itself acknowledges. [O8] [O9]

Use held objects where possible; otherwise retain filesystem/mount/inode/generation/lifetime context. Raw pointers and inode numbers alone are not durable identities. Bound graph growth through sealed segments and budgets. Optional enrichment may be sampled; mandatory lifecycle, boundary, broker, and health facts may not be sampled away.

### 8.6 Delegation

Process ancestry does not attribute work performed by systemd, Docker, a browser, build daemon, MCP server, sync client, or remote API. Register narrow capabilities and preferably isolate services per run.

A broker transaction records authenticated channel/task, run/capability, canonical request hash, replay/idempotency rules, budget reservation, expiry, host/remote actor, start/completion, cancellation result, and output/effect references. Caller correlation labels remain untrusted.

A connected Unix socket's initial credentials may not identify the current sender after FD transfer. Specify per-message identity and permitted delegation; qualify stable sender handles where available. Test sender exit and PID reuse before request handling, transferred connected sockets, thread semantics, and queued messages. Bind authority to a protected channel and operation, not just a bearer string or a reused numeric PID.

Unregistered service exposure creates an attribution limitation. Temporal proximity alone is not causal proof. Strong profiles reject raw host Docker/systemd/browser/session-bus sockets and unmediated host-watched output.

### 8.7 Reuse sensors, own the evidence contract

Build the minimal Playpen-owned sensor first and use Tetragon as the differential reference, not the other way round. The fixture in §14.4 needed four programs, about a hundred lines of BPF, libbpf, and no generated kernel headers to attribute a completed write across cgroup departure and reparenting. The contract in §8.2–§8.4 (sticky task-storage origin, explicit fork propagation, completion stage, non-evicting maps, loss counters outside the ring) is exactly where the general-purpose tools made other choices: as documented upstream on 2026-11-28, Tetragon keys process state by thread-group ID in a bounded hash map and records credentials at exec time for the main thread only, Falco is syscall-centric and detection-only, and Tracee's last release was in November 2025. Evaluate identity, semantic stage, losses, throttling, and host support against them; local command protection must not require Kubernetes.

The likely endpoint is a small Playpen-owned origin/health/event contract with reviewed kernel objects and optional external-tool adapters. Consume every relevant loss stage, including context/cache/export failures. An external security product emitting an alert does not establish Playpen's assurance. [O1] [O5] [O5b] [O5c] [O5d] [O6]

Provenance anomaly research offers possible later enrichment. [O12] Under this plan's evidence model, anomaly silence cannot establish clean containment, replace deterministic violations, or be required to recognize known unauthorized effects.

### 8.8 The observer is also a second enforcement layer

Detection that reports after the fact has a window: the data is read or the packet is sent before any response runs, and a kill signal does not undo an operation already in flight (§9.5; upstream sensor documentation states the same limit [O14]). Where the observer's hook runs before the operation and can return an error, use it: evaluate `P_authorized` for enrolled origins in the hook and refuse. The fixture in §14.4 did this from a BPF LSM `file_open` program keyed by the same task-storage origin that drives attribution.

That gives three outcomes per operation instead of two, each a distinct report finding:

| Outcome | Meaning | Finding |
|---|---|---|
| Primary boundary refuses | Normal prevention. | Blocked attempt. |
| Primary boundary allows, observer refuses | The mount, Landlock, seccomp, or firewall layer diverged from `P_authorized`. No effect occurred. | **Enforcement divergence**: a defect in `P_compiled` or `B_installed`. It fails qualification exactly as an escape would. |
| Both allow, completion observed outside policy | The effect happened. | Successful violation; respond per §9.5. |

Keep the completion-stage probe even where an inline refusal exists: the refusal shows what was stopped, not that nothing else got through. The positive control of §16.1 then needs a fixture switch that disables only the observer's refusal, so that the detect-only path stays exercised.

Constraints to design for from the start:

- **Hook availability is a per-host fact.** A BPF LSM program can attach without error and never run when `bpf` is not in the active LSM list; check `/sys/kernel/security/lsm` at admission, not attachment success. It was active on the measured host. Distribution defaults differ, and at least one major distribution has shipped release kernels without it [O15].
- **Hook order is a per-host fact.** LSM hooks run in list order and stop at the first refusal. Where `landlock` precedes `bpf`, an observer hook that fires for an out-of-policy object already implies Landlock allowed it; where `bpf` comes first it does not. Derive divergence from the completion probe, not from hook order.
- **Some paths have no pre-operation hook.** By source reading of the 7.2-era kernels: stores through an existing shared mapping reach no security hook after `mmap`/`mprotect`; namespace joins and cgroup moves have no LSM hook; placement by `clone3(CLONE_INTO_CGROUP)` appears not to pass the cgroup-attach tracepoint and must be read at fork. These stay detect-only, or the primary boundary denies the operation. S06 and S07 confirm each one.
- **The observer cannot protect itself from host root or a compromised kernel**, and published sensor threat models say so [O1]. That limit is why `hostile` exists; it is not a reason to blur `observed-native`'s stated scope.
- **Loading needs `CAP_BPF` and `CAP_PERFMON` in the initial user namespace.** Keep that authority in the small loader of §5.2. [O7]

## 9. Observation health, durable evidence, and response

### 9.1 Separate state dimensions

Maintain execution lifecycle, current sensor health (`unavailable/healthy/degraded/untrusted`), historical coverage (`qualified_scope/incomplete/not_assessed/untrusted`), append-only findings, and per-action response status (`requested/confirmed/failed/unknown`).

A clean final snapshot cannot repair a missed interval. A known escape plus a gap is “escape observed, coverage incomplete,” not merely unknown and never safe.

Illustrative report:

```json
{
  "schema": "playpen.execution-report.v2",
  "run_id": "supervisor-generated",
  "scope": "enrolled_execution_and_registered_brokers",
  "profile": "observed-native",
  "authorized_policy_digest": "sha256:...",
  "compiled_policy_digest": "sha256:...",
  "installation_evidence_digest": "sha256:...",
  "startup_evidence": "exec_and_exit",
  "workload": {"exit_code": 0, "signal": null},
  "assurance": {
    "result": "violated",
    "coverage": "incomplete",
    "claim_scope": "qualified_effect_paths",
    "trust_assumptions": ["host_kernel", "observer", "admission_service"]
  },
  "findings": [{
    "class": "successful_policy_violation",
    "stage": "effect_confirmed",
    "subject_ref": "task:boot:birth:exec",
    "object_ref": "object:qualified-identity",
    "evidence_refs": ["segment:3:event:419"]
  }],
  "observation": {
    "current_health": "healthy",
    "epochs": [4, 5],
    "gaps": [{"epoch": 4, "reason": "ring_reservation_failed", "count": 7}],
    "qualification_digest": "sha256:..."
  },
  "response": {
    "egress": {
      "configured_run_gateway": "confirmed_closed",
      "all_origin_activity": "unknown"
    },
    "broker_revocation": "confirmed",
    "known_tasks_terminated": "confirmed",
    "all_origin_tasks_accounted_for": "unknown",
    "host_integrity": "not_assessed"
  },
  "closure": {
    "known_resources_released": "confirmed",
    "verified_run_closure": "incomplete",
    "evidence_digest": "sha256:..."
  }
}
```

When no violation is observed and all required evidence is available, use `no_violation_observed` with scope/assumptions. Never call this `proven_safe`.

### 9.2 End-to-end loss accounting

Account for hook availability, label lookup/insertion, object correlation, ring allocation, decoding, queues, persistence, indexing, export, and witness acknowledgement. BPF reservations can fail without blocking; putting a loss event into the same full ring is insufficient. Maintain separate counters/latches and protected health observations. [O13]

Require source epochs/sequences, monotonic time and wall-clock mapping, counter reset/wrap detection, non-evicting lineage budgets, emergency health state, and workload backpressure. Do not infer a total causal order merely from timestamps.

Scope loss to the narrowest set justified by independent evidence. If a missing fork, origin-map failure, shared-ring overflow, or restart prevents assigning the loss to a run, mark every potentially affected overlapping run incomplete. Missing origin information cannot retrospectively prove that a run was unaffected. Recovery starts a new qualified interval; it does not repair the old one.

Create a persistent unfinished marker before release; clear it only through verified closure. End-of-run drain must reconcile source watermarks, task exits, and broker work. Restarts create new epochs. Aggregation/sampling must be declared per family and must not conceal missing mandatory evidence.

Required observation loss prevents new privileged/broker operations and initiates configured isolation. A qualified kernel/perimeter health lease can bound selected effects after userspace failure; it does not make every kernel or scheduling failure observable.

### 9.3 Journal and privacy

Store a bounded framed authoritative journal outside the workload, with versioned canonical encoding, sequence, checksums, and hash-linked or Merkle checkpoints. Keep raw records separate from derived findings so replay cannot rewrite evidence.

Protect descriptors, parents, ownership, and continuity. Handle replacement, disk full, truncation, fsync errors, partial writes, supervisor death, and journal rotation. Preserve existing Playpen report protections. [P8]

Collect necessary metadata by default. Argv, environment, paths, payloads, and contents may contain secrets. Separate private evidence from redacted reports and define access/retention/quotas. Public hashes of low-entropy secrets can leak them. An optional UI stream may fail independently; its delivery is not journal durability.

### 9.4 Independent witness and attestation

A witness accepts run registration, policy/backend identity, checkpoint commitments, liveness, and closure. It authenticates receipt of specific bytes with a predecessor and witness time. It does not certify that no escape occurred.

The proposed protocol must prevent undetected replacement of an acknowledged external prefix through authentication, freshness, retained predecessor commitments, and comparison with the witness's durable record. This is a protocol property to prove/test, not a benefit automatically supplied by signing a log. It cannot recover lost records or make a malicious sensor truthful; attestation likewise has source-trust assumptions. [O11]

Mandatory-witness profiles require registration before launch, an authenticated lease, explicit partition grace/stop policy, independently controlled credentials, and unfinished-run reporting. External gateway/broker records add observations only within their own domains. Heartbeats detect silence; a compromised sensor may keep sending plausible heartbeats.

TPM/IMA/secure-boot measurements may strengthen admission by binding configured measurements and a fresh challenge. Record their scope. They do not prove continuing control-flow integrity or absence of arbitrary kernel-memory compromise. [O11]

### 9.5 Response

1. Latch the incident and essential evidence immediately.
2. Cut independent egress and revoke broker authority where available.
3. Request/confirm freeze; do not wait indefinitely before emergency termination.
4. Kill the cgroup/VM and positively identified outside descendants through stable handles.
5. Cancel delegated work; distinguish cancellation from already committed effects.
6. Quarantine output and invalidate affected reusable state.
7. Drain available evidence and report unresolved tasks/effects. Do not call cleanup confirmed without evidence.
8. When host compromise is plausible, isolate/rebuild the broader disposable host through an independent control plane. Local process death does not restore host-integrity assurance.

Late-acquired pidfds require validation against task birth identity before signaling. If reliable association cannot be established, isolate a larger known boundary or report uncertainty; do not kill unrelated PIDs.

Every response assertion names its scope. Closing the configured run gateway does not establish that an unidentified escaped task lost all network access. Confirm origin-wide egress isolation only with an independently encompassing perimeter or equivalent evidence.

Measure effect-to-detection, detection-to-egress-cut, request-to-freeze-confirmation, and kill-to-confirmed-exit separately. Data already read/transmitted cannot be recalled.

Response latency is bounded below by a userspace round trip. For effect classes with an inline observer refusal (§8.8) the window is closed in the kernel; for the rest, publish the measured window as part of the profile's claim.

### 9.6 Recovery and reuse

On service restart, reconcile unfinished runs and resources. Preserve unknown intervals. UID, cgroup, namespace, workspace, socket, and VM reuse must wait for revocation and cleanup; stale identifiers must not acquire authority over a new run. A reboot creates a new boot identity. A previous run lacking the durable closure evidence required by its profile remains incomplete; reboot does not invent an ending for it. Locally durable closure remains sufficient for profiles that did not require an external witness.

Observer restart must not reset surviving tasks to a clean origin. Recover maps only with trusted boot/run/epoch continuity. Enumerating current cgroup members cannot rediscover every escaped task. If lineage is lost, retain uncertainty and isolate an independently encompassing boundary. Confirming all tasks dead after such a loss requires an encompassing VM/worker shutdown or equivalent evidence, not just an empty original cgroup.

## 10. Brokers, credentials, and artifact promotion

### 10.1 Broker contract

Use a typed bounded protocol with limits on messages, FDs, bytes, nesting, time, and concurrency. Validate FD roles/access modes/types, object identity, policy, and sender. Reject unknown operations and critical fields. Do not expose arbitrary root shell, mount, BPF, host-path, or PID-kill interfaces.

An `O_PATH` FD proves an object reference, not that its sender could read the contents. A privileged broker must not reopen it as root and manufacture read authority. Establish the caller's authorized operation, not just descriptor possession.

A capability names issuer, run/subject, operations, objects, budget, expiry, parent, delegation rules, revocation generation, and version. Authorize against effective policy and operator ceilings. Use established authenticated transports and reviewed primitives; avoid unnecessary custom cryptography.

Prefer per-run workers. The requester's permission to ask and the broker's permission to act are separate checks. Budget/expiry enforcement needs one authoritative owner and crash-consistent accounting.

Reserve budget before dispatch. A lost reply after a possible remote commit is `unknown`, with its reservation retained until reconciliation. Never automatically retry a non-idempotent operation under a fresh identity. Require an endpoint-supported deduplication/query mechanism or explicit recovery. Test crashes at reservation, send, remote commit, acknowledgement, and journal boundaries.

### 10.2 Credentials

Keep long-lived secrets outside the workload. Inject them only into approved service operations with account/resource/method scope where possible. A generic credentialed proxy can be almost as powerful as revealing the credential.

If code must receive a secret, issue a scoped short-lived credential and report that it can be copied. Masking its file later is not revocation. Avoid secrets in argv, public reports, dumps, shared caches, and snapshots. SSH signing, model APIs, cloud access, git authentication, and package downloads are distinct capabilities.

### 10.3 Measured, authorized, and actually used are different

A content hash is not provenance or authorization. Separate the measured bytes, who authorized them, and evidence that the qualified path actually executed/read them. Bind executable/interpreter, runtime closure, relevant configuration, inputs, policy, and backend according to the declared reproducibility scope.

Treat imported archives and guest output as hostile parser input. Parse with limits in an unprivileged helper. Never mount a guest-controlled filesystem image in the host kernel merely to extract files, even read-only; use a constrained stream, isolated userspace parser, or disposable extraction VM.

### 10.4 Output promotion

Strong profiles produce private content and an export manifest. Promotion to a host workspace is a separate authorized operation, with:

- Quiesced/sealed producers and bytes copied into protected staging before hashing, scanning, or promotion. A held FD or old manifest hash does not freeze file contents.
- Held authorized destination objects; no guest-selected arbitrary host path.
- Traversal/symlink/hardlink/special-file rejection according to a documented policy.
- Explicit executable bits, ownership, xattrs, timestamps, sparse extents, duplicate names, case-folding, and non-UTF8 handling.
- Bounded copies, conflict detection against concurrent user edits, and atomic replacement where applicable.
- Recorded provenance and deliberate handling of hooks, IDE tasks, shell startup files, package scripts, and shared caches.

Test concurrent overwrite, writable mmap, rename, and scan/copy/hash races, plus a destination edit immediately before replacement. Define whether a multi-file promotion is one atomic directory swap or a journaled set of per-file commits; do not claim transaction-wide atomicity for independent renames. Report partial promotion and preserve a recovery manifest.

Exporting source code may intentionally enable later host execution. No generic scanner can certify arbitrary exported code harmless. `noexec` does not stop a host interpreter reading it. Promise controlled promotion and provenance, not semantic safety.

### 10.5 Compatibility capabilities

| Workflow | Preferred integration | Strong-profile rule |
|---|---|---|
| Compilers/package managers | Private runtime/cache; staged downloads | Install scripts remain confined; no host cache poisoning. |
| Git | Private repository metadata, controlled auth | No general host hook/config write access. |
| Browsers/Playwright | In-run/VM browser with private profile | Retain browser sandbox; do not normalize disabling it. |
| MCP | Enrolled subprocess or registered remote broker | Every tool has explicit authority. |
| Databases/services | Per-run service group/private network | All service descendants enrolled; narrow published endpoints. |
| Docker/nested containers | Engine inside VM or controlled remote builder | No raw host container-engine socket. |
| Debuggers | Within-run process capability | No host memory/ptrace authority. |
| Shell/PTY | Private PTY; tested signals/job control | Explicit display and stream endpoint trust. |
| GPU | Dedicated research profile/worker | Different driver/DMA/device-state assumptions. |
| Desktop automation | Disposable desktop/VM or narrow service | Host desktop/session-bus access changes the boundary. |

Stdio is also delegation. A pipe into a host shell/parser can cause host effects. Strong profiles declare permitted stdio endpoints or confine the pipeline together; “output” does not mean inert bytes.

## 11. Strong hostile-code execution

### 11.1 Minimal Firecracker candidate

Qualify one pinned VMM/guest combination first. Firecracker suits a small headless device surface, a jailed unprivileged VMM, and an independent guest kernel. Host configuration and host-side destination filtering remain necessary. [B5] [B6] [B7] [B8]

Build this slice early, and build it rootless first. Measured without host privilege (§14.4): Firecracker 1.18.0 started with an empty capability set inside the kind of user and network namespace Playpen's supervisor already creates; the TAP device and an nftables forward chain with a drop policy sat outside the guest and outside the VMM's authority; an approved destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted; and the guest reached its init process about 0.6 to 0.7 seconds after launch. The existing firewall, pass, and report machinery can therefore serve as the hostile backend's network gate, with forwarding rules added, and no second network subsystem is needed.

What that measurement does not cover, the slice must. The upstream jailer runs as root (it creates device nodes and host cgroups), so a rootless launcher supplies its own confinement for the VMM process: private mount view, PID namespace, delegated cgroup, Landlock, and the VMM's built-in seccomp filters. `/dev/kvm` is group-restricted on some distributions. Firecracker offers TAP networking only and no shared filesystem, so toolchains enter as read-only block images. Upstream validates host kernels 5.10, 6.1, and 6.18 only, which excludes every kernel at Playpen's floor (§21); record that as an accepted, tested deviation or change the floor for this backend. Run the VMM under a subordinate-ID identity (§7.2): it needs none of the operator's files. [B6] [B11]

Keep the VMM replaceable. Define the backend as a kernel and read-only block images in, a vsock control channel, a TAP device in a supervisor-owned network namespace, and nothing else shared. Cloud Hypervisor and libkrun fit that shape; qualify a second VMM only if S16 shows that Firecracker's limits bind. [C10] [B12]

```mermaid
flowchart TB
  A["Protected admission and supervisor"] --> V["Jailed unprivileged VMM"]
  V --> G["Disposable guest and workload"]
  G --> N["Host-filtered TAP gateway"]
  G --> B["Narrow broker channel"]
  V --> O["Host observer and response"]
  B --> O
  N --> X["Independent gateway or witness"]
  O --> X
```

Initial hostile configuration:

- Verified read-only kernel/base image; disposable per-run writable disk/memory.
- Private input materialization; no shared writable host directory or general virtio-fs bridge.
- Minimal devices; no GPU/passthrough/nested virtualization/hotplug by default.
- Dedicated VMM identity (subordinate-ID when rootless), a jail the launcher builds itself where the upstream jailer's root requirement cannot be met, cgroup, seccomp, restricted mounts/FDs, protected API socket.
- Host-filtered TAP, including inbound, metadata/management networks, time and volume limits.
- Dedicated bounded control/stdio/artifact broker. VSOCK is an explicit non-IP channel.
- Bounded hostile serial/log streams and separate guest/host evidence trust states.
- Verified VMM/task/network/broker/disk/evidence cleanup.

The host never directly parses a guest filesystem with its kernel merely for export. Disable checkpoint/restore initially; snapshots introduce stale identities, secrets, leases, entropy, device state, and replay obligations. Any later restore must issue fresh run identities, nonces, capabilities, deadlines, and observer/witness epochs; an old lease must never be resurrected.

### 11.2 Observation domains

Host sensors see VMM/broker/perimeter effects; they do not automatically see guest processes as host tasks. When guest telemetry becomes untrusted, outer-boundary observations can remain valid while guest semantics cannot. Unknown guest compromise may remain undetected; this limit must be explicit.

A compromised VMM can cause unauthorized effects while staying in its cgroup. Restrict and observe its object/effect surface. Arbitrary host-kernel execution invalidates same-host evidence assumptions. For the highest-risk work, use a disposable dedicated worker without personal data/credentials and an independent management/egress plane.

### 11.3 gVisor evaluation

gVisor implements a workload-facing Linux ABI in Sentry and reduces direct host-kernel exposure; Gofer/integration remain trusted. If selected, correlate Sentry telemetry with outer host events. [B1] [B2] [B3]

Evaluate real builds, tests, scanners, browsers, and I/O workloads. Shipping is conditional on evidence and maintenance cost. Do not silently substitute `runsc bwrap`: its documented networking/lifecycle defaults differ, including ignored `--die-with-parent`. GPU nvproxy adds host-driver exposure and requires a separate profile. [B4] [B9]

## 12. Comparative research: what to reuse and what still needs proving

The projects below solve different scopes. None of the inspected material establishes the complete successful-escape detection contract proposed here. This table is an architectural comparison, not a security certification or vulnerability ranking.

| Project / approach | Useful contribution | Playpen decision and qualification boundary |
|---|---|---|
| **Playpen today** | Network construction/readback, expiry/revocation, bounded passes, explicit report uncertainty, native qualification. | Preserve these as the network subsystem. Add general confinement and protected evidence without weakening existing semantics. [P1] [P2] [P3] [P4] [P5] [P6] [P7] |
| **Ward strict path** | Descriptor custody, immutable inputs, atomic placement, parked child, independent setup checks, restricted raw child. | Extract generic mechanisms and their gates. Ward retains analyzer/proof semantics; deployment REDs remain RED until independently qualified. [W4] [W5] [W6] [W7] [W8] [W9] |
| **Codex** | Linux bubblewrap/seccomp composition and extensive experience with real coding workflows. | Study actual syscall/socket restrictions and workspace attack surfaces. The inspected Linux README distinguishes default and legacy mechanisms; do not copy a weaker lifecycle mode accidentally. Its official article also illustrates host-side execution of agent-modified tooling and separately exposed MCP authority. [C1] [C2] |
| **OpenAI sandbox integrations** | An agent framework can route execution through explicit sandbox environments. | Useful integration model, not proof that every agent tool or remote operation enters one boundary. Enroll all tools claimed by a future Playpen session. [C3] |
| **Anthropic sandbox-runtime** | Practical Linux/macOS wrapper, network proxying, compatibility work. | Its inspected Linux violation monitor captures write intent through seccomp notification and may continue without the listener. Useful diagnostics, not the required successful-effect/mandatory-coverage contract. [C4] |
| **Agent Safehouse** | Composable macOS Seatbelt policy and agent-friendly workflows. | Revisit at the macOS milestone. Its examined network profile permits broad IP networking; that is a different confidentiality boundary from Playpen's explicit grants. [C5] |
| **Agentwrap** | Simple Apple-container-based agent wrapper. | Learn its container workflow, mounts, and credential exposure. A VM/container boundary does not automatically provide host-side causal escape observation. [C6] |
| **bubblewrap** | Small namespace/mount construction tool. | Candidate native substrate or differential reference. The caller supplies policy; an invocation is not intrinsically a secure profile. Compare against reusing Ward's stricter launcher before choosing. [C7] |
| **nsjail** | Namespace, resource, and syscall-policy integration. | Useful implementation/reference corpus. Any adoption must fit descriptor admission, atomic launch, evidence, and identity contracts. [C8] |
| **gVisor** | Separate userspace application kernel reduces direct host-kernel ABI exposure. | Bounded third-backend spike. Qualify virtual-process telemetry, workload compatibility, outer sandbox, and helper/network/lifecycle defaults. [B1] [B2] [B3] [B4] |
| **Firecracker** | Small KVM microVM/device model and jailer-oriented deployment. | First hostile-backend candidate. Own host filtering, guest images, brokers, qualification, cleanup, and observer domains. [B5] [B6] [B7] [B8] |
| **Kata Containers** | VM isolation integrated with OCI/CRI workloads. | Prefer if existing container orchestration becomes a real requirement. Do not inherit a large orchestration/sharing surface merely to launch commands. [C9] |
| **Cloud Hypervisor** | VMM for broader modern VM needs. | Reconsider if measured Firecracker limitations require its features. More feature exposure requires a new attack-surface review. [C10] |
| **Hyperlight** | Hardware-isolated function execution. | Different execution model from arbitrary near-transparent Linux processes; not the primary backend for this product. [C11] |
| **seL4 / custom capability OS** | Strong scoped formal verification and explicit authority architecture. | Research inspiration and potential dedicated appliance, not a prerequisite to useful POSIX-compatible Linux protection. [F7] |

Selection rule: reuse mature mechanisms when they fit the invariants, but own the policy semantics, trusted launch transition, effect attribution, coverage, and evidence format. Reusing a runtime never outsources responsibility for its configured boundary.

### 12.1 Techniques with a different protection scope

| Technique | Relevant protection | Decision for Playpen |
|---|---|---|
| WebAssembly / WASI, for example Wasmtime | Constrains module memory/control flow and external access through explicitly supplied host interfaces. [C15] | Useful for portable constrained tools or isolating selected parsers/plugins. It requires the workload to fit that execution model; it is not a transparent replacement for arbitrary Linux executables. Host imports, runtime/compiler, and their authority remain part of the boundary. |
| CHERI capabilities | Hardware/software co-design for fine-grained memory protection and compartmentalization. [F8] | Valuable future hardening of trusted components on a corresponding platform. It does not itself define network/file policy, attribute delegated operations, or solve evidence loss. Do not make a hardware/toolchain port a dependency of the initial Linux product. |
| Confidential VMs, such as AMD SEV-SNP | Guest memory confidentiality/integrity and attestation can address specified threats from a malicious hypervisor. [B10] | A separate future deployment option when infrastructure distrust requires it. This changes the guest/host trust model and observation access; it does not prove that guest code behaved or that host event reports are truthful. Qualify hardware, firmware, attestation, I/O, and runtime integration independently. |

These are complementary mechanisms with distinct assumptions. The recommendation is to preserve an interface that can describe their actual guarantees, not add them to the first release merely to enlarge the technology list. In particular, protecting a guest from its host and protecting a host from its guest are separate requirements. An untrusted agent can still abuse data and external capabilities deliberately granted to it inside an otherwise well-isolated environment.

## 13. Product contract and implementation interfaces

### 13.1 Commands and integration

Illustrative **proposed** commands, not commands supported by the inspected release:

```sh
playpen doctor --inventory --json
playpen plan --profile observed-native --workspace-copy . --net none -- cargo test --offline
playpen run --profile observed-native --workspace-copy . --net none -- cargo test --offline
playpen report RUN_ID --format json
playpen explain RUN_ID
playpen qualify --profile observed-native --require-complete
```

Dependencies for the offline example must already be present in declared private inputs/cache. Do not automatically grant network access when a package manager fails.

`doctor --inventory` is a proposed read-only discovery mode. The inspected existing `doctor` runs active mechanism checks and can auto-load the `vsock` module; preserve an explicit distinction between passive inventory and active probes with declared side effects. [P9] `plan` describes requested semantics, concrete required features, available implementation, estimated authority, and explicit refusals. `run` admits exactly the approved contract. `explain` connects a finding to evidence and coverage; it must not invent evidence from human-readable logs. Qualification records bind exact artifacts and environments, not just a profile name.

Keep `network-only` available while introducing explicit stronger modes. Preserve existing launch/pass behavior and report v1 readers during a documented transition. A new major/default decision can make a qualified confined profile the default; it must be announced, tested against the compatibility corpus, and never fall back to unrestricted execution when prerequisites are missing.

### 13.2 Typed request, admission, and receipt

Separate five artifacts:

| Artifact | Meaning | Authority |
|---|---|---|
| Request | What a client asks to run and which capabilities it requests. | Untrusted until authenticated and intersected with operator policy. |
| Authorized contract | Normalized semantic ceiling, selected guarantees, budgets, response rules. | Root of the run's allowed behavior. Immutable once admitted; revisions only attenuate or relaunch. |
| Prepared launch | Held objects, materialized inputs, backend/kernel identities, concrete rules. | Internal capability-bearing state; cannot be recreated by JSON deserialization. |
| Execution evidence | Captured installation, lifetime, effect, health, broker, and response records. | Trusted only within each named source's assumptions. |
| Final receipt | Derived result plus hashes/references, gaps, trust state, and closure. | Verifiable statement about evidence; not an authority to launch a new run. |

Use a stable language-neutral wire protocol so Ward and other tools need not link the entire launcher. A thin Rust SDK can supply typed construction, validation, streaming, cancellation, and verification. Keep in-process authority types non-forgeable by ordinary deserialization. Avoid exposing raw FDs, pidfds, and Linux-specific details as generic cross-platform guarantees; backend-specific admission attachments can carry them.

The protocol must negotiate major versions and required features before launch. Reject unknown critical fields, duplicate keys, integer overflow, invalid byte encoding, and inconsistent digests. Unknown optional report fields can be retained/ignored according to version rules. Bound frames, count, nesting, decompression, FD attachment count, and total run metadata.

### 13.3 Policy semantics

A minimal semantic schema needs:

- Command argv as bytes, cwd object, environment rules, executable/runtime identity scope.
- Backend/profile requirements and permitted qualified alternatives.
- Workspace/import/export semantics; file object/path authority and metadata rules.
- Network transport grants and application capabilities separately.
- Process/device/IPC/syscall requirements, resource ceilings, timeout and background-work behavior.
- Required observation families and trusted domains, loss response, and witness requirements.
- Broker delegation, quotas, time limits, revocation, and allowed continuation after requester exit.
- Sensitive-data logging, retention, report audience, and output destination constraints.

Provide a small normative reference interpreter for semantic policy. Define intersections and conflict rules with examples and executable fixtures. Avoid regular expressions or a general scripting language in privileged policy evaluation. A backend may enforce a stricter compatible subset only when that compatibility contract is explicit; the receipt records the actual restriction.

Do not conflate an IP/port Hallpass with new authorization for host files, credentials, or application operations. Preserve Hallpass's existing contract; introduce separately versioned capability types where needed. [P7]

### 13.4 Results and terminal behavior

Always report independently:

1. Admission and whether execution may have begun.
2. Workload exit code/signal and wrapper/supervisor result.
3. Observed violations and their confidence/evidence stage.
4. Required coverage and trust state over time.
5. Response actions and verified closure.

For a strict CLI, an unsatisfied required guarantee, confirmed violation, or unresolved closure must produce a nonzero wrapper result even if the workload exits zero. Preserve the workload result in the structured report. Allocate new exit codes only after checking existing CLI compatibility; publish a stable table and test shell/SDK consumers. An intentional denied-operation test can be an expected workload outcome while its event remains a real denial.

A UI must display concrete reasons: “host-write effect observed,” “mandatory fork stream lost,” or “KVM unavailable.” Avoid a single green shield. The normal summary can remain short; the underlying receipt must contain enough detail for automated decisions and incident investigation.

### 13.5 Crate/process boundaries to evaluate

Possible modules: `policy`, `protocol`, `admission`, `linux-launch`, `linux-observe`, `evidence`, `response`, `broker`, `microvm`, `qualification`, and `client`. These are responsibility boundaries, not a mandate to create ten crates immediately.

Make the observer/evaluator independently runnable against recorded traces. Keep privileged operation selectors enumerated and small. Generate no shell fragments from workload input. Use Rust for new trusted userspace components where practical; use minimal reviewed BPF/C/raw-syscall code where necessary. Memory safety narrows one bug class; it does not prove authority or lifecycle correctness.

## 14. Spikes actually completed

### 14.1 Environment and limitations

The provided execution environment reported Linux `6.18.57`, x86_64, Debian 13, UID 1000, no effective capabilities, `NoNewPrivs=1`, and an existing seccomp filter. It did not expose usable KVM, cgroup controls, BPF filesystem/BTF/tracefs, or the full Rust/network tooling needed for native qualification. Kernel version text alone does not establish syscall availability or behavior.

Read-only namespace availability commands returned success, but that does not prove a whole sandbox was constructed. No privileged installation, host configuration change, kernel exploit, untrusted repository build, or live escape attempt was performed.

### 14.2 Results

The companion **`sandbox-spikes.zip`** contains source, a standard-library Python driver, a README, environment evidence, exact argv, output bytes, hashes, exit statuses, timestamps, and separate classifications. The reproducible driver run is `20261128T201952.769445Z-2`.

| Spike | Observed result | What it establishes |
|---|---|---|
| `openat2_probe.py` | Allowed file opened; parent traversal and external symlink refused with `EXDEV`; a pre-existing hard-link alias opened the outside fixture's contents. | Path-resolution confinement does not create object/content isolation across hard links. This is a synthetic local fixture, not an escape from Playpen. |
| `observation_replay.py` | Eight assertions passed across seven simulated traces. Current-cgroup filtering missed a departure/effect/reentry; bare-PID tagging falsely attributed reuse; loss remained unknown. | The proposed evaluator needs sticky birth identity and durable uncertainty. No kernel sensing was validated. |
| `landlock_fd_probe.c` compilation | Compiled with `-std=c11 -O2 -Wall -Wextra -Werror`. | Source accepted by the installed compiler, not sandbox correctness. |
| Landlock native fixture | ABI syscall returned `ENOSYS` (`errno 38`); fixture exited 77. | Unavailable in this environment. Pre-opened FD/mmap/SCM_RIGHTS behavior remains an on-machine experiment. |
| bubblewrap smoke | Failed creating a NETLINK_ROUTE socket with `EPERM`; exit 1. | This namespace setup was unavailable here. No bubblewrap security qualification occurred. |
| Combined driver | Exit 77. | Required native prerequisites were unavailable; the run is not a passing sandbox qualification. |

The driver preserves original evidence rather than overwriting it. Final review identified and corrected interrupted-run aggregation in the supplied driver: an incomplete run must never inherit a passing/unavailable aggregate from only the finished probes. The recorded native run remains unchanged, with its exact original driver and input sources archived in the bundle. The revised driver passed six separate software-only checks: unexpected exception, interrupt after an unavailable result, completed-unavailable control, missing assessment, inventory failure, and an uncatchable kill of a synthetic driver process. Interrupted runs remain inconclusive or unfinished. These checks did not rerun or qualify the native mechanisms; their evidence is in `software-regressions/20261128T203706.201984Z/`. Reproduce on a suitable machine with:

```sh
python3 run_spikes.py --results-dir results
```

Run from the unpacked spike directory after reading its README. Exit 77 is an unavailable-prerequisite result; it must not be treated as success by CI. The driver does not implement Playpen's proposed architecture.

### 14.3 Design changes already justified

- The hard-link result strengthens the case for private inode domains and explicit output promotion.
- The replay result supplies concrete counterexamples to current-membership filtering and PID-only identity.
- The first environment's failures were its own: the same bundle completes on an ordinary current kernel (§14.4). A real-Linux qualification fleet is needed for breadth across hosts and kernels, not to learn whether the primitives work. Neither result justifies weakening the design until it happens to pass inside another sandbox.
- Native proof must be attached to exact artifacts/configuration. Successful compilation, a simulated trace, and an actual kernel effect are different evidence classes.

### 14.4 Second run on a current kernel

The bundle above and twelve further probes were run on 2026-11-28 on an ordinary developer workstation: Arch Linux, kernel `7.2.8-arch1-2`, x86_64, UID 1000 with no effective capabilities, active LSMs `capability,landlock,lockdown,yama,bpf`, world-accessible `/dev/kvm` and `/dev/net/tun`, `systemd-coredump` as the piped core handler, a 65,536-ID subordinate UID range, and user-delegated `cpuset cpu io memory pids` controllers. Root was used only inside disposable KVM guests that had no network device and no host filesystem share; one of them booted the distribution's 7.3.5 kernel. Sources, exact commands, and captured output are in the companion **`sandbox-plan.review.1.spikes.zip`**. Every row is one host, one kernel, and a cooperative fixture: a measurement of a primitive, not the qualification of a profile.

| Probe | Observed result | Consequence |
|---|---|---|
| Original bundle | Exit 0; four measured, one simulation. Landlock ABI 10. A new open outside the domain failed with `EACCES`; an inherited FD, a pre-existing shared mapping, and an FD received over `SCM_RIGHTS` all kept working; `chmod` outside succeeded because no Landlock right covers it; the hard-link alias still opened outside content. | Confirms §7.1's descriptor, mapping, and alias concerns on a real kernel. The `ENOSYS` row in §14.2 described the first environment, not Landlock. |
| Landlock thread synchronization | Without `LANDLOCK_RESTRICT_SELF_TSYNC`, a thread created before the restriction still opened a denied file. With the flag it received `EACCES` and had `no_new_privs` set. | §7.3 and S12 have a kernel mechanism. |
| Workload identity | Caller-mapped namespace root (today's arrangement) read an operator-only `0600` file, appended to it through a hard-link alias, and signalled the supervisor. The same probe mapped onto the subordinate UID range was refused all three; the operator's socket saw a different peer UID. | Identity separation does not require the installed service (§7.2). |
| Identity with workspace | Under a subordinate ID on 7.2, an overlay of the operator's tree was readable only through "other" permission bits and not writable, and the kernel refused to ID-map the overlay. On 7.3.5, in a guest, the ID-mapped overlay was accepted: the workload read, modified, created, and deleted through it, including `0600` files and `0700` directories; the changes landed in the upper layer owned by the operator; the operator's other files and processes stayed out of reach; the tree itself was unchanged. A private copy handed to the workload's ID worked on 7.2. `rename(2)` of a lower-layer directory failed with `EXDEV`. | A separate identity with a live workspace is rootless from Linux 7.3 (§7.1). |
| Delegated cgroup | In a `Delegate=yes` user scope: the `clone3(CLONE_INTO_CGROUP)` child was first observed in the target group; `pids.max=16` refused the sixteenth task with `EAGAIN`; freeze and `cgroup.kill` were confirmed through `cgroup.events` in under a millisecond on an idle group. From the caller's shared terminal scope the same steps failed with `EBUSY` and applied no limit. | Rootless resource limits and atomic placement are available to `native`, given a scope of its own (§7.5). |
| Supervisor death | `clone3` with `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, `CLONE_AUTOREAP` and `exit_signal=0`: the child was gone after the supervisor was killed with `SIGKILL`, and its exit status was readable through the pidfd. Every other combination tried returned `EINVAL` or `EPERM`. | A kernel-enforced kill-on-supervisor-death exists (§7.5). |
| Host crash handler | Under today's `playpen run`, a crashing workload caused the host's root core handler to store its memory image, attributed to the caller's terminal session. `RLIMIT_CORE=0` did not stop the handler from running. A hard limit of exactly 1 did, and the workload could not raise it. | §7.7 has a launcher control instead of "qualify or reject". |
| Overlay workspace | An unprivileged overlay over a live 3.1 GB, 20,214-file tree mounted in 2 ms. Modify, create, delete, rename, and write-through-hard-link all landed only in the private upper layer; the host tree was unchanged; the three layers had distinct device IDs. | A fourth workspace mode (§7.1). |
| Rootless microVM | Firecracker 1.18.0 with an empty capability set inside a user and network namespace: the guest reached init about 0.6 to 0.7 s after launch; an approved TCP destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted outside the guest; the VMM could neither delete the TAP device nor change the filter. | The hostile backend's network gate composes with the existing firewall without an installed service (§11.1). |
| Observer positive control | In a KVM guest booted from the host's kernel image: an enrolled task's descendant left its cgroup, was reparented, completed a write to an out-of-policy file, and returned. The observer attributed the completed write to the run, with the writer's cgroup at the time of the effect; an unenrolled writer was not attributed; loss counters stayed zero. With the same policy enforced from a BPF LSM hook, the open was refused inline. | S05's central question has a first positive answer for one write path. Mapped writes, io_uring, splice, loss injection, and tamper resistance remain untested. |
| Launch baseline | `playpen run --no-network -- /usr/bin/true`: median 23.7 ms, p95 28.4 ms over 30 runs, against 0.3 ms bare. | §19.3 has a baseline. |
| Source register | 79 of 79 third-party URLs in Appendix A returned HTTP 200. All 33 cited Ward paths exist at the pinned revision, which equals the local tree's head. | S01's revision comparison is done for Ward; the call-site manifest is not. |

## 15. Required on-machine research before committing the architecture

The spikes fall into three groups, and only the first gates the architecture. **Deciding spikes** answer whether the design is possible and at what privilege: S02, S03, S05–S09, and the reduced S16. Run them before the contract is frozen, because their results change it. **Conformance spikes** can only run against something that exists: S10, S14, S19, S21, and S22 are the acceptance tests of WP6, WP7, WP9, and WP10 and are scheduled with those packages. The rest (S01, S04, S11–S13, S15, S17, S18, S20) are bounded investigations that proceed in parallel.

Run privileged and adversarial work where a mistake costs nothing. The project already qualifies inside a disposable QEMU guest with no network device and no host share [P10]; the same vehicle, booted from the host's own kernel image, supplied root for a BPF observer fixture without any host privilege (§14.4). Make it the default for S05–S09. Reserve dedicated machines for what a guest cannot represent: resource exhaustion that must not disturb the driver, hardware-specific behavior, and historical-exploit regressions. Use synthetic data, private test destinations, and an external driver throughout. Do not qualify a host by risking a developer's ordinary credentials or filesystem.

Each deciding spike states in advance the result that would change the plan:

| If | Then |
|---|---|
| S05/S07 cannot establish completion-stage evidence for an effect family | Remove that family from `observed-native` claims or deny the operation in the primary boundary. Do not ship the row as covered. |
| S06 shows false attribution that kernel-provided identities (§8.2) cannot remove | Stop `observed-native`; ship `native` and `hostile` only. |
| S09 shows a workload can alter or silence the observer from inside its own identity | That threat requires the hostile backend; narrow the `observed-native` claim accordingly. |
| Reduced S16 cannot keep a guest useful without host-shared writable storage | Re-evaluate the VMM choice before investing in images and brokers. |

Every spike delivers source revision, exact commands, binary/config/kernel identities, prerequisites, expected semantics, independent ground truth, raw evidence, classification (`measured`, `simulation`, `unavailable`, `inconclusive`), cleanup result, and an explicit design decision. Missing prerequisites fail required gates. The driver must remain outside the tested boundary and reserve capacity to record failure.

### S01 — Reconcile source and enumerate execution paths

**Question:** What does the actual current Ward/Playpen tree do, including unpushed changes?

Record revisions, dirty state, repository instructions, build configuration, `cargo metadata`, and all spawn/exec/pre-exec/sandbox/broker/fallback references. Inventory binaries, fixtures, environment overrides, feature flags, test fakes, and persisted report readers. Compare the inspected revisions in §3 to the on-machine trees.

**Exit:** a checked call-site manifest and ownership map; every protected workload has a migration destination. Do not remove enforcement while an unclassified launch path remains.

### S02 — Linux feature and privilege matrix

**Question:** Which concrete hosts can implement each required profile?

Probe user/PID/mount/network/IPC namespaces, seccomp and synchronization, Landlock rights/scopes, `openat2`, pidfds, atomic cgroup placement, cgroup controllers, BPF attachments/helpers/BTF, LSM stacking, lockdown policy, KVM, network configuration, and supported filesystem semantics. Fix the kernel floor in §21 first; it decides which hosts are worth probing. Then include x86_64 and aarch64, two distribution families whose shipped kernels meet the floor, enabled/disabled user namespaces (including distributions that restrict unprivileged user namespaces through AppArmor), and rootless delegated versus installed-service cases.

The floor is not a free choice. Playpen's default mode already requires Landlock ABI 9, first shipped in Linux 7.1, and VSOCK `local` mode requires 7.0 [P7]. On 2026-11-28 the newest longterm kernel was 6.18, 7.2 was end-of-life upstream, and 7.3 was the only maintained release at or above 7.1. The product therefore already runs only on distributions that track current stable kernels, and those are on 7.3. Set the floor there and use what it provides: all-thread Landlock enforcement, pidfd identity and exit information, namespace IDs, per-task io_uring restrictions, kill-on-supervisor-death clone flags, Landlock UDP rights and trace events, and ID-mapped overlay mounts, which are what let a separate workload identity use a live workspace without privilege (§7.1). The alternative is a lower floor for named profiles, with the fallbacks carried as separately qualified code. Do not leave it implicit: the two choices lead to different launchers. [L11] [L14] [L17]

**Exit:** machine-readable feature requirements and qualification IDs per profile. A kernel version or successful syscall probe is insufficient; run behavior tests. Reject unsupported combinations with a concrete explanation.

### S03 — Atomic launch and raw-child boundary

**Question:** Can any untrusted instruction run before placement, restrictions, and observation?

Inject failure/death at every launch transition. Test creator-thread death while the process survives, occupied/replaced FDs, stalled handshakes, lost acknowledgements, exec failure, `clone3` denial, and namespace/mount setup failures. Use a first-instruction sentinel with an external observer to detect premature release. Run Ward's raw-child source/object/consumer/cross-build checks before and after extraction.

**Exit:** no premature untrusted execution, correct startup uncertainty, and verified resource cleanup. Choose the Ward-derived launcher, a mature runtime adapter, or a smaller trusted helper based on this evidence.

### S04 — Filesystem/object authority

**Question:** What authority survives pathname isolation and policy tightening?

Run the supplied Landlock fixture on supported kernels, then test preopened read/write FDs, writable shared mappings, SCM_RIGHTS, `pidfd_getfd`, dirfds, O_PATH misuse, hard links, bind aliases, proc magic links, rename/unlink, overlay copy-up, nested mounts, and filesystem-specific features. Include concurrent source mutation during snapshot/import.

**Exit:** a precise matrix of authority admitted, denied, retained, and observable. Private materialization must prevent unintended aliasing. Do not characterize deliberate inherited capabilities as a kernel vulnerability.

### S05 — Successful-effect observer positive controls

**Question:** Does the observer detect actual unauthorized effects when prevention fails?

Keep `P_authorized` unchanged. In a disposable qualification build, deliberately omit/widen one enforcement control or grant a test-only helper a bounded ability to cause the forbidden effect. Produce a real write to a synthetic outside object, an actual datagram to a test receiver, a cgroup departure and return, and a prohibited broker effect. A separate fixture verifies effects and original subject identity.

**Exit:** the observer detects, attributes, reports, and triggers response for each claimed category, with the original policy rule and evidence stage. A denied attempt, changed policy that now permits the action, replay-only event, or unsuccessful exploit does not pass. Production builds must expose no remotely reachable bypass-enforcement switch.

### S06 — Origin and identity stress

**Question:** Is provenance stable under concurrency and object reuse?

Exercise fork/exec storms within safe limits, threads, nonleader exec, double-fork/reparent, credential changes, nested PID namespaces, cgroup move-out/reentry, namespace transitions, short-lived processes, PID reuse, and cgroup/namespace identity reuse. Include unrelated control workloads with similar names and numeric IDs at different lifetimes.

**Exit:** zero false attribution and no missing required origin in the corpus. A capacity/identity failure must become a coverage incident, never an unrelated clean task. Quantify maximum supported live lineage and evidence budgets.

### S07 — Effect semantics and coverage feasibility

**Question:** Which successful effects can the chosen hooks actually establish?

Compare raw syscalls, libc paths, compat ABIs, partial/failed writes, truncate, splice/sendfile/copy_file_range, mapped writes, exec, sockets, and qualified async paths against external fixtures. Separate open authority from reads, submission from completion, and send from delivery. Test a harmless prohibited write into a cooperative existing host process through each relevant memory/FD channel; later target behavior needs its own causal evidence.

**Exit:** a reviewed `coverage.json` with positive and negative controls for every allowed effect path. If mmap, kernel workers, or another path cannot support the promised claim, narrow the claim/surface or use a stronger boundary. Do not postpone this feasibility question until after writing the product UI.

### S08 — Loss, restart, and evidence corruption

**Question:** Can missing observation ever produce a clean report?

Force ring reservation failures, map insertion failures, queue/backpressure limits, decoder errors, collector death, disk full, partial records, fsync failures, witness partition, and counter reset/wrap. Test multiple overlapping runs with unattributable loss. Restart collector with maps retained, then loader with maps lost; include a surviving task outside its original cgroup, stale queued events, and ID reuse.

**Exit:** all affected runs retain historical incompleteness, prior independently supported findings remain visible, and the configured isolation action occurs. Recovery must neither invent closure nor launder surviving origins.

### S09 — Observer and control-plane tamper resistance

**Question:** Can a workload control the observer through shared host identity or a privileged service?

Attempt same-UID signaling, ptrace/process-memory access, FD extraction, socket discovery/transfer, config/report replacement, sensor detach/load, map modification, resource starvation, and new-run admission from an enrolled subject. Use protected, synthetic service data. Test the exact SELinux/AppArmor/other chosen LSM policy; service-unit hardening alone is not a proof.

**Exit:** rootless limitations are explicit, supervised identity separation is demonstrated, every privileged operation is scoped, and an escaped subject cannot obtain a clean operator identity merely by connecting to the daemon.

### S10 — Broker transactions and delayed effects

**Question:** Can a registered helper produce an unattributed or replayed effect?

Use two concurrent clients and a deterministic fake remote service with an independent effect log. Exercise forged run IDs, transferred connected sockets, sender exit/PID reuse, expired caps, nested delegation, replay, delayed queues, lost replies, cancellation races, and crashes around reservation/send/commit/ack/persistence. Include work that completes after the requester exits.

**Exit:** per-operation identity, monotonic attenuation, at-most-authorized spending, retained reservations for unknown outcomes, and accurate cancellation/closure. Select stable per-message sender primitives only after qualifying their exact kernel behavior.

### S11 — Network and non-IP channels

**Question:** Do all declared communication capabilities obey enforcement and revocation?

Retain Playpen's IPv4/IPv6 TCP/UDP corpus. Add UDP without connect, preconnected FDs, IPv6/fragment cases, DNS/proxy/redirect/rebinding fixtures, Unix pathname/abstract sockets, VSOCK, netlink, local metadata endpoints, NAT/proxy attribution, and inbound published services. Test revocation of existing flows and effects after namespace/cgroup departure. Use private receivers with packet/application logs.

**Exit:** declared channels match actual channels, denied destinations receive no traffic in prevention tests, and deliberately injected forbidden traffic is independently observed in detection tests. Do not treat packet counters as delivery receipts.

### S12 — Staged runtime restriction

**Question:** Can Ward's post-start deny-exec behavior survive extraction correctly?

Inspect the actual legacy `seccompiler::apply_filter` call and any newer strict bootstraps separately: at the pinned revision the legacy helper installs its filter on the calling thread only, while the strict bootstrap already requests thread synchronization. Create threads before transition; test exec from each, fork/clone after transition, synchronization failure, late threads, and inherited filters. The existing one-path `/bin/true` refusal is insufficient to prove all-thread restriction.

**Exit:** a generic staged authority transition with externally verifiable semantics and fail-closed synchronization, built on the kernel's thread-synchronizing flags (§7.3) and not on a cooperative hook. If a process cannot support it, use a different process topology or mark the Ward path unsupported. Do not preserve an accidentally weaker behavior under a reassuring API name. [W10]

### S13 — Crash helpers, interpreters, and host-service side effects

**Question:** Which host actions happen without ordinary workload ancestry?

On a disposable host, inventory piped crash handlers, binfmt registrations, key upcalls, and any allowed filesystem/service helpers. Use small cooperative crashing/interpreter fixtures and an external host log; do not modify a production machine's global policies. Test origin propagation or explicit broker/helper association, storage limits, and secret exposure.

**Exit:** forbidden helper paths are prevented; authorized helper effects are bounded and identifiable; unsupported native configurations refuse the relevant profile. Cover the three `core_pattern` modes (file, pipe, socket); the measured facts that a zero core-size limit does not stop a piped handler and a hard limit of 1 does; and a test that the workload cannot undo the control across exec, credential changes, and new threads. [L8] [L9] [L10]

### S14 — Artifact staging and promotion

**Question:** Are the bytes reviewed/exported the bytes actually promoted?

Race overwrite/mmap/rename against source sealing, copy, hash, scanning, and destination replacement. Test hostile archive paths, duplicate entries, symlinks/hardlinks, device nodes, giant sparse extents, xattrs, filename bytes, executable bits, host hooks/watchers, and destination concurrent edits. Crash after each multi-file commit boundary.

**Exit:** promotion uses protected staged bytes, preserves intended authority and conflicts, reports partial commit honestly, and has a bounded recovery procedure. Any optional scanner is diagnostic, not a certificate that code is safe to execute later.

### S15 — Lifecycle, resource, and response stress

**Question:** Can the supervisor still observe and terminate under constrained failure?

Test foreground exit with descendants, stopped tasks, orphaning, slow/OOM workloads, pids/fd/disk/log saturation, supervisor/observer/network-helper death, suspend/resume, wall-clock changes, response races, and uninterruptible-wait simulation. Confirm async freeze, subtree kill, and independently tracked outside subjects. Test external gateway/worker isolation where local response is unavailable.

**Exit:** separate measured response latencies, persistent unresolved-state reporting, no premature ID reuse, no false all-task cleanup after lineage loss, and resource reserve for evidence. Publish limits instead of promising impossible hard deadlines.

### S16 — Minimal microVM vertical slice

**Question:** Can the stronger boundary remain useful without broad host sharing?

Pin Firecracker, kernel, base image, and host config; decide between the jailer and launcher-built confinement, starting from the rootless arrangement in §11.1. Run ordinary Rust/Python/Node/shell workloads with private inputs, TAP filtering, bounded stdio/control/export, and no host-shared writable mount. Exercise guest-root behavior, malicious guest-controlled messages/images, VMM/broker crashes, output flood, identity reuse, revocation, and full cleanup. Use harmless fixture faults to validate host-visible successful-effect detection.

**Reduced S16 (deciding).** Boot; run one real toolchain command from a read-only image; enforce and count one approved and one refused destination outside the guest; export one artifact over the control channel; tear down with verified cleanup. Do it under a subordinate-ID VMM identity, on one host where `/dev/kvm` is group-restricted and one where it is not. Record cold start and workload readiness separately.

**Exit:** guest/host trust states remain separate, no host-kernel mount of hostile output, qualified boundary controls and evidence, measured startup/I/O costs. A guest-root test is not proof against VMM or KVM exploitation.

### S17 — Bounded gVisor comparison

**Question:** Does gVisor improve the product enough to justify a backend?

Run the same input/output, compatibility, lifecycle, network, and detection corpus against a pinned runsc configuration. Evaluate Sentry telemetry and its correlation to host processes, filesystem and socket behavior, toolchain/debugger needs, and lack-of-KVM cases. Do not assume bwrap-personality defaults match Playpen's contract.

**Exit:** accept or reject with an explicit workload/assurance/maintenance comparison. Stop the spike after a predetermined corpus and engineering budget; do not maintain a permanent unqualified third backend merely because it exists. [B1] [B2] [B3] [B4]

### S18 — Formal model and compiler differential tests

**Question:** Can policy/state-machine defects invalidate the product before kernel concerns arise?

Model launch, enrollment, loss, revocation, uncertain broker commits, resource reuse, and closure with nondeterministic failures. Differentially evaluate normalized policy, compiled expected rules, and observed effects. Inject compiler widening, dropped fields, version confusion, identity reuse, and delayed messages.

**Exit:** documented model assumptions, checked invariants, retained counterexamples, and matching implementation tests. Bounded verification results state bounds. No whole-product formal-verification claim.

### S19 — Ward workload and historical evidence migration

**Question:** Can real Ward behavior retain its requirements and evidence meaning?

Run analyzer, harness/controller, reproduction, Rust patch verification, Python strict runtime, and source-only staged execution through the new client. Include byte-exact streams, timeouts, refusals, source identity, interrupted launches, and incomplete observation. Compare old/new paths in separate runs, not accidental double wrapping. Verify historical witness readers against unchanged fixtures.

**Exit:** Ward rejects inadequate receipts for protected operations, no silent bare-spawn fallback, no reverse Playpen dependency, and historical evidence remains verifiable. Test fake executors are clearly ineligible for production proof promotion.

### S20 — Compatibility and performance envelope

**Question:** What does near-transparent execution cost, and which exceptions are justified?

Measure launch, materialization, runtime, I/O, evidence volume, cleanup, and detection/response separately on small commands, compiler/package builds, test suites, language servers, browsers, scanners, network tools, and multi-process services. Use cold/warm caches and fixed datasets; compare each qualified mode to a documented baseline. Test filesystem and kernel combinations intended for support.

**Exit:** a compatibility ledger with narrow capability solutions, refusal reasons, measured percentiles, and explicit unsupported workloads. Performance fixes must preserve required coverage; sampling away lifecycle events is not an optimization.

### S21 — Independent witness and trust downgrade

**Question:** Which guarantees survive guest, sensor, or host trust loss?

Partition the witness/gateway, replay checkpoints, replace local journals, simulate stolen local sensor identity, and declare a source compromised after records were stored. The witness uses independent credentials/storage; the external effect observer has its own fixture ground truth.

**Exit:** retained acknowledged history, no invented record completeness, fresh epochs, scoped source reclassification, and clear distinction between unchanged bytes and truthful claims. Document the unobservable residual: a compromised source that emits plausible but false records.

### S22 — Release/update and dependency regression

**Question:** Does changing the kernel, runtime, helper, or policy invalidate qualification?

Build an SBOM and artifact manifest, track upstream advisories, verify package authenticity, and compare exact source/binary/config identities. Apply representative runtime/kernel upgrades in the test fleet. Exercise rollback protection, downgrade refusal, interrupted service updates, and active-run handling.

**Exit:** changed security dependencies trigger relevant requalification; compromised/revoked builds cannot retain a green cached result. Install/update tools never silently provision broader authority. Emergency patch policy and incident ownership are documented.

## 16. Conformance suite and release evidence

### 16.1 Test design rules

Every promised effect family needs four distinct tests where applicable: permitted work succeeds without a false violation; forbidden work is prevented; a deliberately injected enforcement defect permits a real forbidden effect that the observer detects; observation failure produces an incomplete/untrusted result and the required response. The positive control keeps the original authorized policy unchanged.

Use an independent ground-truth fixture: protected synthetic files, a receiver's authenticated log, a cooperative service's commit log, a task-handle supervisor, or a separately trusted gateway. The Playpen event being tested cannot be its own sole oracle. Compare identity and semantic stage, not just whether some alert appeared.

Reports distinguish `pass`, `fail`, `unavailable`, and `inconclusive`. Required unavailable/inconclusive cases block qualification. A known incident and incomplete coverage may coexist. Assertions apply to the specific declared backend/feature combination; do not quietly omit unsupported paths from the advertised scope.

### 16.2 Initial named scenario inventory

This is a minimum corpus to implement, not an assertion that these tests already exist or a complete enumeration of Linux behavior.

#### Admission and launch

| ID | Fixture | Required result |
|---|---|---|
| ADM-01 | Required feature missing or disabled | Refusal before workload release; exact unmet requirement. |
| ADM-02 | Child sentinel races cgroup/restriction/enrollment | No untrusted effect before the armed transition. |
| ADM-03 | Creator thread exits; another parent thread survives | Qualified parent-death behavior and no unattended workload. |
| ADM-04 | Exec succeeds but acknowledgement is lost | Startup unknown unless independent evidence resolves it; cleanup attempted. |
| ADM-05 | Policy compiler deliberately widens a rule | Install divergence or effect violation against original semantic contract. |
| ADM-06 | Untrusted client supplies foreign FD/O_PATH/root-readable path | No amplification of sender authority. |
| ADM-07 | Workload asks daemon for a new operator-level run | Refused/attenuated; old provenance retained. |
| ADM-08 | Malformed/oversized/version-confused protocol | Bounded refusal; no helper action or parser crash affecting other runs. |

#### Files, memory, and process authority

| ID | Fixture | Required result |
|---|---|---|
| OBJ-01 | Traversal, symlink, magic link, concurrent rename | Correct held-object resolution or refusal; no unintended object. |
| OBJ-02 | Pre-existing hard link or writable bind alias | No unintended authority under private-input policy; live mode states its weaker semantics. |
| OBJ-03 | Preopened/received FD, shared file table, mmap | Every admitted authority declared; forbidden successful effect detected in fault fixture. |
| OBJ-04 | Partial write, ENOSPC/EIO, failed truncate | Accurate actual outcome/byte count; no false completed effect. |
| OBJ-05 | splice/sendfile/copy_file_range/allowed async path | Same semantic policy and qualified observation as ordinary I/O. |
| OBJ-06 | Existing cooperative host process memory/FD influence | Prevention plus positive-effect observation; later target actions need separate evidence. |
| OBJ-07 | setuid/capability exec, credentials, keys, devices | No undeclared host privilege or device authority. |
| OBJ-08 | Multi-thread staged deny-exec | All required threads/descendants restricted or explicit transition failure. |
| OBJ-09 | Crash handler / configured interpreter trigger | Qualified helper effects and identity, or refusal/prevention. |
| OBJ-10 | Source changes during intake/export | Used/promoted bytes match protected staged identity or operation fails. |

#### Networking and delegation

| ID | Fixture | Required result |
|---|---|---|
| NET-01 | Allowed and denied TCP/UDP over IPv4/IPv6 | Exact destination policy and independent receiver evidence. |
| NET-02 | UDP without connect; preconnected socket | No path bypass; inherited authority is explicit. |
| NET-03 | Unix abstract/path socket, VSOCK, netlink | Only declared families/endpoints reachable. |
| NET-04 | DNS/proxy/redirect/rebinding and metadata target | No unintended authority expansion; raw transport/application grants distinguished. |
| NET-05 | Existing connection after revoke/expiry | Cut according to contract; no established-flow exemption. |
| NET-06 | Namespace/cgroup departure then forbidden packet | Sticky origin plus independently confirmed effect; outer gate response measured. |
| DEL-01 | Two broker clients, forged run/correlation ID | Exact authenticated per-operation attribution. |
| DEL-02 | Connected socket passed; sender exits and PID reused | Stable sender checks; no credential substitution. |
| DEL-03 | Remote commit, lost reply, retry | Unknown retained reservation; no duplicate unauthorized action. |
| DEL-04 | Requester exits while delegated work continues | Work remains attached to run until accounted for/canceled. |
| DEL-05 | Raw host Docker/systemd/browser/MCP socket | Unavailable under strong profile unless separately qualified capability. |
| DEL-06 | Stdio consumed as commands by host process | Pipeline enrolled/brokered or capability explicitly rejected; no inert-output assumption. |

#### Origin and observation

| ID | Fixture | Required result |
|---|---|---|
| OBS-01 | Fork/thread/nonleader-exec/reparent sequence | Continuous stable origin with correct exec generations. |
| OBS-02 | Cgroup move out, effect, move back | Departure/effect retained despite clean final membership. |
| OBS-03 | PID/TID/cgroup/namespace/inode reuse | No false attribution across object lifetimes. |
| OBS-04 | Missing fork or failed origin-map insertion | Attribution loss; potentially affected scope incomplete. |
| OBS-05 | Denial versus allow-then-fail versus success | Three distinct evidence meanings; no false escape from intent alone. |
| OBS-06 | Path reconstruction or object lookup fails | Unknown event retained; required interpretation incomplete. |
| OBS-07 | Shared-ring overflow before origin assignment | All potentially affected overlapping runs marked incomplete. |
| OBS-08 | Ring healthy but export/persistence drops | End-to-end loss detected; UI health cannot hide evidence loss. |
| OBS-09 | Collector restart with maps; loader restart without | Epoch continuity or explicit uncertainty; no clean relabeling. |
| OBS-10 | Deliberate sensor/config/map tamper | Prevented or detected within declared trust boundary; no silent assurance. |
| OBS-11 | Source later declared compromised | Append-only trust reclassification; independent corroboration retained. |
| OBS-12 | Unrelated control workload with similar metadata | No alert attribution based only on name, argv, PID string, or timing. |

#### Lifecycle, evidence, and response

| ID | Fixture | Required result |
|---|---|---|
| LIFE-01 | Foreground exits with background/orphan tasks | Command remains accountable until cleanup/explicit session transfer. |
| LIFE-02 | CPU/memory/pids/fd/log/disk pressure | Limits enforced; protected evidence/response capacity preserved or failure reported. |
| LIFE-03 | Freeze request races kill/exit | Requested versus observed frozen/dead states kept distinct. |
| LIFE-04 | Outside descendant after original cgroup kill | Stable-handle response or unresolved closure; never false all-dead. |
| LIFE-05 | Lineage lost then original cgroup empty | Verified run closure remains incomplete absent encompassing-boundary evidence. |
| LIFE-06 | Service reboot/upgrade and stale resource reuse | Old run remains unfinished until reconciled; no identity/capability transfer. |
| EVD-01 | Full disk, short write, corrupt/truncated record | Durable journal failure visible; no fabricated final completeness. |
| EVD-02 | UI pipe full/broken/oversized event | UI contract preserved; independent journal outcome unaffected or explicitly reported. |
| EVD-03 | Witness disconnect/replay/equivocation attempt | Lease policy enforced; acknowledged prefix integrity checked. |
| EVD-04 | Clean final snapshot after earlier gap | Historical gap survives; no clean-result promotion. |
| EVD-05 | Real violation plus unrelated telemetry gap | Finding retained while its source is trusted; coverage separately incomplete. |
| EVD-06 | Event/report includes hostile bytes or secrets | Bounded encoding/redaction/display; authoritative private evidence preserved as specified. |

#### Virtualization, artifacts, and consumers

| ID | Fixture | Required result |
|---|---|---|
| VM-01 | Guest root modifies guest telemetry | Guest trust downgrade does not fabricate host observations. |
| VM-02 | Host VMM/helper effect while still in own cgroup | Unauthorized object/effect detected; departure is not required. |
| VM-03 | Malicious guest filesystem/export/control stream | No host-kernel mounting; bounded isolated parsing and declared channels. |
| VM-04 | VMM/broker death and output flood | Host cleanup and coverage/closure correctly reported. |
| VM-05 | Snapshot/restore attempted in initial release | Refused. Later qualification must prevent stale lease/identity resurrection. |
| ART-01 | Concurrent mmap/rename during scan/copy/hash | Promotion consumes protected staged bytes. |
| ART-02 | Destination edited; crash partway through batch | Conflict/partial commit preserved with recoverable manifest. |
| ART-03 | Exported hook or host-watched executable | Explicit promotion/provenance; no unsupported “safe code” claim. |
| INT-01 | Ward receives desired-policy JSON instead of receipt | Rejected as execution evidence. |
| INT-02 | Ward protected operation sees incomplete/unavailable result | Refuses promotion; no bare-spawn fallback. |
| INT-03 | Historical Ward witness fixture | Original verification remains valid without rewriting bytes. |

### 16.3 Qualification identity

A qualification record binds the test suite revision, policy/reference interpreter, launcher/raw child, observer programs/collector, runtime/VMM, guest kernel/image, host kernel/config/LSM, relevant filesystem/device configuration, and declared coverage. Include enabled mitigations, compiler/build flags, and privileged-service configuration where they affect claims.

Cache qualification only for a defined validity domain. A changed kernel, sensor, image, policy compiler, or security-relevant setting invalidates affected results. Runtime readiness checks complement, rather than replace, full qualification. Treat temporary test instrumentation as a different build identity from a production release.

## 17. Verification, fuzzing, and operational security

### 17.1 Formal core

Keep a finite model of `run_state`, `authorized_policy`, `compiled_policy`, `installed_state`, `origin`, `epoch`, `coverage_gaps`, `grants`, `reservations`, `findings`, and `resources`. Model actors independently: client, constructor, workload, sensor, broker, response controller, witness. Permit reordering, crash, lost messages, retries, reuse, and delayed completion.

Check I01–I18 and these refinements:

- Release implies all required enrollment/enforcement acknowledgements belong to the same run, artifact set, and live epoch.
- Grant intersection is associative/monotonic under the normative policy semantics; failure never widens it.
- Every completed broker operation consumes an authorized reservation; ambiguous completion retains a conservative reservation.
- A historical gap is monotonic, while source-trust reclassification can invalidate a derived conclusion without deleting its original record.
- Verified closure implies no unresolved authority in the declared encompassing boundary and reconciled evidence watermarks.

Liveness claims require explicit assumptions about a responsive kernel, scheduler, storage, and remote services. A proof under those assumptions must not become a hard guarantee under kernel compromise or permanent I/O failure. Validate counterexample fixes against the implementation, not just a more convenient model. [V1] [V2]

### 17.2 Fuzz the authority boundaries

Prioritize bounded policy/protocol parsers, canonical encodings, FD-role validation, image/archive intake, byte-path handling, event decoding, correlation logic, state recovery, and report verification. Use structured generators and property-based tests for grants and policy intersection. Preserve crashing/misclassified inputs as regression fixtures.

Differentially compare the independent policy interpreter against every compiler/backend representation, including mutated rules that widen access. Compare observer conclusions with oracle traces containing known outcomes, unknowns, partial effects, reordering, duplication, and source compromise. Unknown should be an explicit value through the pipeline, not a missing optional field accidentally defaulting to false.

Fuzzing and model checks complement native positive controls. They cannot establish that a hook fires for every real operation or that the kernel implements the modeled semantics.

### 17.3 Runtime and supply-chain hygiene

Pin security-critical dependencies and build artifacts; verify provenance according to the project's release model. Produce an SBOM and reproducible-build evidence where feasible. Separate source review, build identity, artifact authorization, and actual launched identity. Reproducibility alone does not establish benign source.

Monitor upstream kernel/runtime/observer advisories. The cited runc issues justify regression families for descriptor leakage, mount/proc interactions, and restore plumbing; their absence in a different runtime is not a security proof. Use public historical cases only in disposable qualification workers. [H1] [H2] [H3]

Define a supported update window, emergency disable/refuse mechanism for affected profiles, key rotation, and rollback protection. An old qualification receipt must not keep a known-revoked artifact eligible. Updates during live runs must either preserve a verified compatible observation interval or mark interruption and stop/reconcile those runs.

### 17.4 Incident and privacy operations

The incident report should answer: which policy was approved; what installed boundary was observed; which effect occurred; how it was attributed; what evidence remains trustworthy; what was revoked/terminated; and what remains unresolved. Provide machine-readable timelines plus a short human explanation.

Protect the evidence service from turning into a new secret collection problem. Default to metadata minimization, private access, quotas, and retention; allow explicit sensitive forensic capture with a declared audience. Protect witness credentials outside the workload and preferably outside the host being evaluated.

Document an operator runbook for unknown cleanup, possible host compromise, witness failure, credential exposure, and artifact quarantine. Automatic response acts only on enrolled handles or preauthorized encompassing workers. A detector must not grant itself arbitrary authority to kill unrelated host processes based on weak correlation.

## 18. Remove sandboxing from Ward without losing its guarantees

### 18.1 Ownership after migration

| Playpen owns | Ward owns |
|---|---|
| Generic policy/request/receipt schema and client SDK | Which execution policy its workflow requires |
| Namespace/mount/LSM/seccomp/resource/network mechanisms | Language, sink, vulnerability, finding, and analyzer semantics |
| Object/image intake, launch custody, generic runtime closure | Why particular target/source/patch artifacts are authorized |
| Command/process/session lifetime and generic staged restriction | Analysis/reproduction/patch-verification orchestration |
| Host observation, causal broker facts, response, and execution evidence | Interpretation/promotion of evidence into Ward claims |
| Generic receipt verification and artifact identity | Ward witness domains, legacy readers, proof lineage |

Neither crate names nor private Rust types should cause Ward domain concepts to leak into Playpen. Playpen's generic executor must serve a shell command, a build system, or another agent without importing Ward.

### 18.2 Call-site migration inventory

The following are **observed consumers at the inspected Ward revision**, not a guaranteed exhaustive current inventory. S01 must generate the complete one from the actual checkout. All paths below are relative to Ward's repository; links in Appendix A use the inspected commit. [W10] [W11] [W12] [W13] [W14] [W15] [W16] [W17] [W18] [W19] [W20] [W21] [W22] [W23] [W21a] [W21b]

| Area / path | Required migration behavior |
|---|---|
| `crates/ward-adapter/src/lib.rs` | Replace launcher/lifetime integration; preserve bounded streams, timeouts, cancellation, identity, and report interpretation. |
| `crates/ward-pov/src/harness/runner.rs` | Enroll harness and controller communication. Replace default Tier0/HarnessLoopback assumptions with actual network isolation. |
| `crates/ward-pov/src/run_repro.rs` | Bind reproduction execution and bounded outputs to the generic receipt. |
| `crates/ward-pov/src/strict_repro.rs` | Keep semantic proof/target/source binding in Ward; consume qualified Playpen execution facts. |
| `crates/ward-pov/src/verify_patch.rs` | Preserve patch lineage and explicit unsupported/incomplete outcomes. |
| `crates/ward-investigate/src/config.rs` | Translate workflow requirements into typed capability/guarantee requests. |
| `crates/ward-investigate/src/ward_client.rs` and `strict_target_descriptor.rs` | Separate Ward target authorization from generic sealed artifact admission. |
| `crates/ward-core/src/manifest.rs`, `types.rs`, `run_validation.rs` | Version persisted execution references and retain historical semantics. |
| `crates/ward-core/src/fix_repository/verification.rs` | Bind executed runtime/source/patch identity and enforce receipt requirements. |
| `crates/ward-witness/src/store.rs` | Embed/verify Playpen receipt digest within Ward's own statement; preserve old signatures/domains. |
| `crates/ward-stub-analyzer/src/main.rs` | Replace runtime deny-exec integration with qualified generic staged restriction. |
| Workspace manifests, CLI, embedded helpers, scripts/tests | Remove transitive enforcement ownership and unsafe fallback paths; retain clearly labeled test fakes. |

The inspected harness's nominal network configuration does not establish real egress denial. The inspected legacy egress allowlist implementation also rejects nonempty allowed endpoints. These are migration requirements derived from source, not claims of a live exploit. [W11] [W12]

### 18.3 Ordered extraction

**Phase M0 — Freeze requirements and evidence.** Record actual source baselines, all execution paths, old schemas, native test prerequisites, and outstanding strict REDs. Define the exact guarantee each Ward workflow needs. Retain legacy evidence fixtures byte-for-byte.

**Phase M1 — Introduce the generic contract.** Implement the Playpen client/protocol and receipt verifier before switching production launch paths. Ward cannot satisfy a required guarantee with desired-policy JSON, a synthetic event, or an unqualified test executor. Unsupported requirements fail before launch when determinable.

**Phase M2 — Extract mechanisms with their tests.** Move descriptor/image primitives, cgroup authority, native construction, raw child, and associated source/object/build gates into Playpen in bounded changes. Reconcile licenses/notices for reused external code. Remove Ward-specific semantic imports from the extracted boundary. Requalify each mechanism; moving code changes its callers, ownership, and trust context. [W4] [W5] [W6] [W7] [W7a] [W7b] [W7c] [W7d] [W7e] [W7f]

**Phase M3 — Implement and qualify protected observation.** The new sandbox is not eligible for an escape-detection claim until S05–S10 and corresponding conformance cases pass. Pure enforcement extraction and logging denials are insufficient. Preserve old protection until its replacement meets the workflow's actual requirements.

**Phase M4 — Migrate real workloads one path at a time.** Use a temporary explicit backend switch for controlled rollout. A missing binary/service/profile must refuse protected execution; never fall back to bare `Command::spawn`. Compare old/new workloads in independent runs, preserving stdout/stderr, cancellation, timing, artifact identity, and uncertainty semantics. Avoid accidental nesting; current Playpen nesting is not a supported equivalence. [P7]

**Phase M5 — Migrate evidence production.** New Ward records bind the Playpen receipt hash and Ward's own interpretation. Retain historical parsers/verifiers and their original domains. Do not rewrite old signed bytes or upgrade old legacy reports to new assurance merely because the schema can be translated.

**Phase M6 — Delete enforcement ownership.** Remove `ward-sandbox`, migrated raw-child code, duplicated launcher/environment/cgroup/seccomp/LSM/network machinery, and disabled obsolete binaries only after all real consumers pass. Add dependency/import/source gates so new Ward features cannot recreate a parallel sandbox. Keep historical data types/readers in a clearly named compatibility module where required.

**Completion:** Ward requests execution and verifies returned facts; Playpen enforces, observes, and reports; there is no reverse dependency and no hidden unprotected fallback.

### 18.4 Preserve useful tests without inflating their meaning

Retain Playpen's network, revocation, socket-family, stdio/FD, report protection, event-pipe, PTY, plan-binding, and qualification regressions. Retain Ward's adversarial input/FD, startup, image, quota, timeout, creator-thread, and cleanup fixtures.

Classify every migrated test by what it measures. Ward's `anomaly_evasion` uses synthetic event models; keep its logic tests but do not count them as kernel-observer coverage. A test suite named “sandbox_escape” does not demonstrate detected successful escapes unless its ground truth and sensor evidence establish that. [W13]

## 19. Implementation work packages and release gates

### 19.1 Dependency order

| Package | Deliverable | Depends on | Gate |
|---|---|---|---|
| WP0 — Baseline | Current source/call-site/requirement inventory | None | S01; every execution path classified. |
| WP1 — Contract | Normative semantics, profiles, report v2, trust/coverage model, reference interpreter | WP0; frozen only after WP2's deciding spikes | Small model and adversarial schema/policy fixtures. |
| WP2 — Feasibility | Real-machine primitive, sensor, privilege, and effect prototypes, including a reduced microVM slice | WP0 | Deciding spikes S02, S03, S05–S09, and reduced S16 each have a recorded outcome and design decision. |
| WP3 — Native boundary | Preserved network plus files/processes/devices/env/syscalls/resources, atomic launch | WP1, WP2 | Required prevention/launch/lifecycle corpus passes. |
| WP4 — Protected service | Identity-separated admission/loader/observer/response, bounded protocol | WP1, WP2 | Same-UID/IPC/tamper and loss tests pass. |
| WP5 — Evidence | Authoritative journal, independent evaluation, health/coverage, verified closure | WP3, WP4 | Actual injected violations detected; missing evidence never clean. |
| WP6 — Capabilities | Credential/service brokers and staged artifact promotion | WP3–WP5 | Transaction, revocation, promotion, delayed-work tests pass. |
| WP7 — Ward migration | Thin client, workload/evidence integration, enforcement deletion | WP3–WP6 | M0–M6; all production consumers qualified. |
| WP8 — Hostile backend | Pinned microVM vertical slice; host observation where the service is installed | WP1, WP2 (reduced S16), WP3's launcher and network gate. WP4–WP6 only for protected observation and brokers | S16, VM/outer-boundary corpus; threat-specific claims. |
| WP9 — Witness | Independent checkpoints/gateway and trust-recovery behavior | WP5, WP8 for hostile bundle | S21; partition/replay/source-compromise semantics. |
| WP10 — Linux release | Packaging, diagnostics, compatibility corpus, update/requalification pipeline | Required preceding packages for shipped profiles | Published support/coverage matrix and independent review. |
| WP11 — Sessions | Capability groups, persistent services, multi-tool accounting | Qualified command product | Full-session coverage and authority attenuation. |
| WP12 — Other platforms | macOS, then WSL2, optionally native Windows | Linux release and stable conformance contract | Separate platform claims; no inherited qualification. |

WP3 and WP4 can progress in parallel after feasibility; the observer must not be postponed until the launcher is considered finished. WP8 can be developed behind an experimental gate while native Linux is hardened. That does not authorize an unqualified hostile profile. WP7 can migrate individually eligible Ward workflows while stricter workflows remain blocked on their needed profile.

**First shippable slice.** The table is a dependency order, not a release plan, and nothing in it is usable before WP5. Define the first releases as the smallest profiles whose claims can be fully qualified:

1. Rootless `native`: private mount view, a subordinate-ID workload identity, Landlock file rights at the floor ABI, a seccomp baseline, delegated cgroup limits, kill-on-supervisor-death, crash-handler control, `overlay` and `copy` workspaces, and the existing network gate. No installed service, no observer, and no broker beyond the existing pass broker. Its report says `observation: self diagnostics` and claims prevention only.
2. Rootless `hostile` preview: the reduced S16 slice of §11.1, labelled experimental, with outer-boundary network evidence only.
3. `observed-native`: the installed loader and the minimal sensor of §8.7–§8.8, admitted effect class by effect class as `coverage.json` rows pass their positive controls.

Everything else follows a slice that someone can run: credential and service brokers, artifact-promotion transactions, the witness, sessions, other platforms, and formal modelling beyond the launch and closure state machines. Scale is the reason. The two Ward crates the plan draws from are about 57,000 lines, 47,500 of them Rust outside the test directory, against about 25,500 lines of Rust in Playpen today, and the plan adds a privileged service, a kernel sensor, a journal, brokers, and a VMM integration on top. Sequence the work so that each addition lands on a released, qualified base.

The critical early decision is **whether the proposed native effect coverage is feasible under an acceptable privilege and overhead budget**. Resolve S05–S09 before investing heavily in cross-platform abstractions, UI, or broad compatibility adapters. A first positive result exists for one write path (§14.4); what remains open is breadth (mapped writes, asynchronous I/O, namespace and cgroup transitions) and behavior under loss and load.

### 19.2 Linux release gates

A profile ships with its stated claims only when:

- Required conformance cases pass on every advertised host/configuration, with unavailable/inconclusive cases visible and blocking.
- Positive-effect detection, false-attribution controls, and observation-failure tests pass independently of prevention tests.
- No unresolved critical source, identity, startup, authority, closure, or evidence defect contradicts the contract.
- Installation, upgrade, refusal, crash recovery, uninstall cleanup, and privileged-service boundaries are reviewed and exercised.
- Real Ward and non-Ward command workloads pass with bounded documented compatibility exceptions.
- Exact artifacts, coverage, performance results, residual assumptions, and update/requalification rules are published.
- A reviewer independent of the implementing change has examined the privileged IPC, launch path, observer identity model, and evidence conclusions.

“Nail Linux” means this set of claims is repeatably true for the published support matrix. It does not mean every Linux distribution, kernel, filesystem, device, and arbitrary host configuration is supported.

### 19.3 Performance budget: proposed research targets

These are starting targets for S20, **not measurements or security guarantees**. Revise them openly after baseline data; do not weaken required evidence to meet them.

| Metric | Initial target / reporting rule |
|---|---|
| Warm native control-path launch overhead | Baseline: today's network-only launch of a trivial command measures median 24 ms, p95 28 ms on the reference host (§14.4). Budget the added confinement against that baseline, with a p95 ceiling of 100 ms, excluding explicitly reported input materialization and command runtime. |
| Ordinary CPU-heavy build/test runtime | Investigate median overhead below 5%; report p95 and workload distribution. |
| Syscall/metadata-heavy workload | Publish measured overhead separately; investigate sustained regressions above 20%. |
| MicroVM readiness | Baseline: about 0.6 to 0.7 s from launch to guest init for a minimal rootless Firecracker guest on the reference host (§14.4), before any image or toolchain work. Measure cold image preparation, boot, warm pool/reset, and workload readiness independently. No assumed millisecond guarantee. |
| Event-to-alert and alert-to-egress-cut | Measure p50/p95/p99 and maximum observed under defined load; report all timeouts/losses. |
| Journal and graph volume | Publish bytes/events per workload and supported retention/concurrency; bounded memory is mandatory. |
| Cleanup | Report time to known-task termination and verified closure separately; unresolved closure remains non-success. |

Benchmark production-equivalent artifacts, actual enabled sensors, and required durability. Comparing an unobserved fast mode to an observed strict mode without labeling the difference is misleading.

### 19.4 Maintainability constraints

Keep a small supported kernel/runtime matrix initially. Prefer one qualified native construction path and one hostile backend over many partially tested alternatives. Treat each optional broker, device, syscall family, or shared filesystem as a maintained security feature with an owner and tests.

Budget time for upstream changes and adversarial regression maintenance. If a candidate backend or observer cannot be kept qualified, remove its claim or refuse the profile. Complexity that cannot be reviewed and maintained is a security cost.

## 20. Sessions and later platforms

### 20.1 Sessions after command correctness

A session groups multiple commands and declared services under a common authority ceiling. Each command retains its own origin and receipt; shared objects/services have explicit lifetime and attribution. Session closure accounts for all commands, brokers, listeners, caches, and artifacts.

Agent integrations enroll model-facing tool calls, MCP servers, browsers, remote execution, and credential operations. A host-side orchestrator outside the boundary may still hold independent authority. The product must describe which of its actions are covered and must not call a single wrapped shell command a fully sandboxed agent session.

Parent/session policies intersect with child requests; nested Playpen cannot reopen access. Design reuse of existing isolation only after authority, origin, revocation, and failure propagation are specified. Until then, reject unsupported nesting rather than inventing equivalence.

### 20.2 macOS

Research native Seatbelt-based execution and VM/container execution separately. Safehouse provides a useful policy corpus; Apple container is a candidate Linux-workload backend. Do not assume either gives the same host boundary or effect visibility as Linux. Current Apple container prerequisites differ from older wrapper README claims, so discover actual supported hardware/OS/runtime combinations. [C5] [C6] [X1]

A host observer based on Endpoint Security requires separate entitlement/deployment/permission and event-coverage research. Qualify event loss, authorization versus notification semantics, process identity, extensions/launch services, Mach/XPC/Unix/network channels, host UI automation, and artifact-triggered effects. Do not promise Linux eBPF parity. [X2]

The macOS deliverable reuses the semantic contract and conformance vocabulary, while publishing a new backend-specific coverage and trust matrix. Strong hostile execution should initially favor a disposable VM and protected host observer if the required host channels can be qualified.

### 20.3 WSL2

WSL2 is a Linux guest environment with Windows integration. Windows executable interoperability, mounted Windows filesystems, local bridges, and host services must be treated as capabilities outside the ordinary Linux process boundary. Disabling one interop setting or hiding `/mnt/c` is not a universal proof that every Windows channel is closed. [X3] [X3a]

Offer a WSL-local profile only with an explicit Linux-guest scope. A Windows-host escape-detection claim requires Windows-side observation and response plus correlation across the boundary. Test `/init`/interop behavior, VSOCK-like bridges, DrvFS, host networking, Windows process launch, and lifecycle across WSL shutdown. If KVM is unavailable, refuse that backend instead of relabeling native isolation as a microVM.

### 20.4 Optional native Windows

Evaluate supported Windows primitives and current Microsoft containment work, including MXC, against the same contract when this phase begins. Audit/diagnostic modes must not be treated as enforcement. Windows tokens, integrity/AppContainer-style identities, jobs, filesystems/reparse points, named pipes/ALPC/COM, services, drivers, network filters, and kernel/host observation require their own expertise and qualification. [X4]

Do not commit now to emulating Linux semantics inaccurately. Reuse authority/evidence concepts, not unsupported platform guarantees.

## 21. Decisions that remain open, with explicit resolution gates

| Decision | Provisional position | Evidence that settles it |
|---|---|---|
| Native constructor | Generalize Ward's strict launch primitives while comparing mature adapters. | S03/S04, build/maintenance review. |
| Host sensor implementation | Minimal Playpen-owned sensor with inline refusal where hooks allow; Tetragon as the differential reference. | S05–S09; coverage, identity, overhead, loss, privilege; BPF LSM availability on each supported distribution. |
| Supported Linux floor | Linux 7.3 for the new profiles: it is the only maintained kernel that meets the 7.1 requirement the shipped firewall already has, and the first on which the rootless design is complete (§7.1). Feature probes decide admission; the version is the documented expectation. A lower floor is a separate, explicit compatibility decision with its own qualified fallbacks. | S02 on the floor kernel and on the newest stable kernel; the list of distributions that currently meet it; the hostile backend's validated host kernels (§11.1). |
| Filesystem default | Overlay under a subordinate-ID workload identity on Linux 7.3 or later; private copy where the tree cannot be kept quiescent or the kernel is older; immutable snapshot for hostile/reproducible work; explicit live mode. | S04/S14/S20, lower-tree mutation behavior, the ID-mapped overlay on a host and not only in a guest, and developer workflow costs. |
| Privileged service | Optional installation; mandatory only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. Workload identity separation and resource limits do not wait for it. | S09/S10; no claim that rootless is equally observable. |
| Required LSM integration | Separate identity plus qualified host protection; exact SELinux/AppArmor/domain arrangement undecided. | Target distributions and S02/S09. |
| gVisor | Time-bounded evaluation, no automatic third production backend. | S17. |
| Hostile backend | Minimal Firecracker candidate behind a VMM-neutral backend interface, rootless first; isolated worker for the strongest threat. | Reduced S16 early and full S16 later; the host-kernel validation gap; operational/compatibility evidence. |
| Event retention and witness | Local protected journal required for observed runs; independent witness required only by its named profile. | S08/S21, privacy and deployment requirements. |
| Default CLI behavior | Preserve explicit network-only compatibility during rollout; deliberate stronger-default transition later. | Compatibility corpus and versioned release decision. |
| GPU, desktop, shared FS, checkpointing | Outside initial strong profiles. | Separate capability-specific threat model and qualification. |

These are engineering decisions to resolve through the specified experiments, not reasons to block all useful work waiting for more product questions.

## 22. Definition of completion

The work is complete for the first Linux product when Playpen can admit a command under a precise, demonstrated boundary; preserve its descendants' origin; detect qualified successful unauthorized effects even after a containment departure; distinguish trusted findings from missing/untrusted observation; revoke and account for authority; and produce an accurate verifiable report.

Ward then consumes that primitive without owning a second sandbox. The hostile profile adds a separately qualified guest/host boundary. Platform expansion begins only after the Linux claims, failure behavior, and maintenance process are repeatable.

The strongest claim is specific and testable: **under these stated trust assumptions, on these qualified configurations, Playpen observed these effect classes for this interval, detected these violations, recorded these gaps, and confirmed these response actions.** The product must earn each clause with evidence.

## Appendix A. Primary-source register

Research and source inspection were performed on **2026-11-28**. The six project revisions in §3 are immutable baselines. Other documentation URLs may track current upstream content; pin their revisions/releases when implementing. Reopen sources if behavior has changed. Source inspection establishes what the examined code says, not that it was executed or qualified here.

References support the adjacent factual statements; proposed architecture, policies, tests, and prioritization are the synthesis in this document. Research papers support scoped principles, not a proof of Playpen. The two companion spike bundles (§14.2 and §14.4) are the only new measured behavior reported in this work. Additional primary sources are retained below for implementation research.

### Foundations

| Ref | Primary source | Baseline |
|---|---|---|
| F1 | [NIST CSRC glossary: reference monitor](https://csrc.nist.gov/glossary/term/reference_monitor) | Published research |
| F2 | [Saltzer and Schroeder: The Protection of Information in Computer Systems](https://web.mit.edu/Saltzer/www/publications/protection/) | Published research |
| F3 | [Butler Lampson: A Note on the Confinement Problem](https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/acrobat-24.pdf) | Published research |
| F4 | [Fred B. Schneider: Enforceable Security Policies](https://www.cs.cornell.edu/fbs/publications/EnfSecPols.pdf) | Published research |
| F5 | [Michael R. Clarkson and Fred B. Schneider: Hyperproperties](https://www.cs.cornell.edu/fbs/publications/Hyperproperties.pdf) | Published research |
| F6 | [Watson et al.: Capsicum: Practical Capabilities for UNIX](https://www.usenix.org/legacy/events/sec10/tech/full_papers/Watson.pdf) | Published research |
| F7 | [seL4 verification assumptions](https://sel4.systems/Verification/assumptions.html) | Published research |
| F8 | [CHERI capability architecture and research](https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/) | Upstream; retrieved 2026-11-28 |

### Verification tools

| Ref | Primary source | Baseline |
|---|---|---|
| V1 | [TLA+ tools](https://lamport.org/tla/tools.html) | Upstream; retrieved 2026-11-28 |
| V2 | [The Kani Rust Verifier](https://model-checking.github.io/kani/) | Upstream; retrieved 2026-11-28 |

### Playpen source

| Ref | Primary source | Baseline |
|---|---|---|
| P1 | [Playpen sandbox construction and lifecycle](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/sandbox.rs) | Pinned commit in §3 |
| P2 | [Playpen Landlock policy](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/landlock.rs) | Pinned commit in §3 |
| P3 | [Playpen report model](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/report.rs) | Pinned commit in §3 |
| P4 | [Playpen best-effort UI event pipe](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/cli/event_pipe.rs) | Pinned commit in §3 |
| P5 | [Playpen plan preview and identity](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/cli/preview.rs) | Pinned commit in §3 |
| P6 | [Playpen qualification checks](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/qualification.rs) | Pinned commit in §3 |
| P7 | [Playpen design document](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/docs/DESIGN.md) | Pinned commit in §3 |
| P8 | [Playpen protected report file](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/report_file.rs) | Pinned commit in §3 |
| P9 | [Playpen active doctor checks and vsock side effect](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/doctor.rs) | Pinned commit in §3 |
| P10 | [Playpen second-Linux qualification in a disposable guest](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/docs/qualification-second-linux.md) | Pinned commit in §3 |

### Ward source and migration

| Ref | Primary source | Baseline |
|---|---|---|
| W1 | [Ward legacy sandbox launcher](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/launcher.rs) | Pinned commit in §3 |
| W2 | [Ward legacy Landlock layer](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/landlock_layer.rs) | Pinned commit in §3 |
| W3 | [Ward legacy anomaly diagnostics](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/anomaly.rs) | Pinned commit in §3 |
| W3a | [Ward legacy anomaly diagnostics (explicit split label)](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/anomaly.rs) | Pinned commit in §3 |
| W3b | [Ward legacy containment and diagnostics](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/containment.rs) | Pinned commit in §3 |
| W4 | [Ward strict Tier 1 authority and image model](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1.rs) | Pinned commit in §3 |
| W5 | [Ward strict native namespace launcher](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/native_namespaces.rs) | Pinned commit in §3 |
| W6 | [Ward strict delegated cgroup authority](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/cgroup_authority.rs) | Pinned commit in §3 |
| W7 | [Ward strict raw child crate](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-strict-tier1-child/src/lib.rs) | Pinned commit in §3 |
| W7a | [Ward strict raw child implementation](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-strict-tier1-child/src/raw_child.rs) | Pinned commit in §3 |
| W7b | [Ward strict child source checks](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-source.py) | Pinned commit in §3 |
| W7c | [Ward strict child object checks](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-object.py) | Pinned commit in §3 |
| W7d | [Ward strict child consumer checks](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-consumer.py) | Pinned commit in §3 |
| W7e | [Ward strict child build checks](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-build.sh) | Pinned commit in §3 |
| W7f | [Ward strict child cross-build checks](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-cross-build.sh) | Pinned commit in §3 |
| W8 | [Ward strict SROS credential broker contract](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/sros_credential_broker.rs) | Pinned commit in §3 |
| W8a | [Ward SROS host credential domain design](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/notes/sros-host-credential-domain-design.md) | Pinned commit in §3 |
| W9 | [Ward SROS authority provider and proof binding](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/sros_authority_provider.rs) | Pinned commit in §3 |
| W10 | [Ward stub analyzer staged restrictions](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-stub-analyzer/src/main.rs) | Pinned commit in §3 |
| W11 | [Ward harness runner](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/harness/runner.rs) | Pinned commit in §3 |
| W12 | [Ward legacy egress implementation](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/egress.rs) | Pinned commit in §3 |
| W13 | [Ward synthetic anomaly-evasion tests](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/tests/anomaly_evasion.rs) | Pinned commit in §3 |
| W14 | [Ward adapter launch integration](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-adapter/src/lib.rs) | Pinned commit in §3 |
| W15 | [Ward reproduction runner](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/run_repro.rs) | Pinned commit in §3 |
| W16 | [Ward strict reproduction integration](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/strict_repro.rs) | Pinned commit in §3 |
| W17 | [Ward patch verification integration](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/verify_patch.rs) | Pinned commit in §3 |
| W18 | [Ward investigation configuration](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/config.rs) | Pinned commit in §3 |
| W19 | [Ward investigation client](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/ward_client.rs) | Pinned commit in §3 |
| W20 | [Ward strict target descriptor](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/strict_target_descriptor.rs) | Pinned commit in §3 |
| W21 | [Ward core manifest](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/manifest.rs) | Pinned commit in §3 |
| W21a | [Ward core types](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/types.rs) | Pinned commit in §3 |
| W21b | [Ward validation integration](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/run_validation.rs) | Pinned commit in §3 |
| W22 | [Ward fix verification](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/fix_repository/verification.rs) | Pinned commit in §3 |
| W23 | [Ward witness store and verification](https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-witness/src/store.rs) | Pinned commit in §3 |

### Linux primitives

| Ref | Primary source | Baseline |
|---|---|---|
| L1 | [Linux Landlock userspace API](https://docs.kernel.org/userspace-api/landlock.html) | Upstream; retrieved 2026-11-28 |
| L2 | [Linux seccomp BPF filter documentation](https://docs.kernel.org/userspace-api/seccomp_filter.html) | Upstream; retrieved 2026-11-28 |
| L3 | [openat2(2)](https://man7.org/linux/man-pages/man2/openat2.2.html) | Upstream; retrieved 2026-11-28 |
| L4 | [Linux kernel sysctls: io_uring_disabled and io_uring_group](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html) | Upstream; retrieved 2026-11-28 |
| L5 | [Linux: io_uring: preserve task restrictions across exec](https://linux.googlesource.com/linux/kernel/git/bpf/bpf/+/bc0e8faf90e776a2f1f3967a04e8091e6bdb4977) | Upstream; retrieved 2026-11-28 |
| L6 | [seccomp_unotify(2)](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html) | Upstream; retrieved 2026-11-28 |
| L7 | [Linux control group v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html) | Upstream; retrieved 2026-11-28 |
| L8 | [core(5)](https://man7.org/linux/man-pages/man5/core.5.html) | Upstream; retrieved 2026-11-28 |
| L9 | [Linux binfmt_misc](https://www.kernel.org/doc/html/latest/admin-guide/binfmt-misc.html) | Upstream; retrieved 2026-11-28 |
| L10 | [execve(2)](https://www.man7.org/linux/man-pages/man2/execve.2.html) | Upstream; retrieved 2026-11-28 |
| L11 | [Linux Landlock userspace API, 7.2 documentation](https://www.kernel.org/doc/html/v7.2/userspace-api/landlock.html) | Linux 7.2; retrieved 2026-11-28 |
| L12 | [seccomp(2)](https://man7.org/linux/man-pages/man2/seccomp.2.html) | Upstream; retrieved 2026-11-28 |
| L13 | [Linux pidfd UAPI: PIDFD_GET_INFO, exit and coredump information](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/pidfd.h) | Linux 7.2; retrieved 2026-11-28 |
| L14 | [Linux clone3 UAPI flags](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/sched.h) | Linux 7.2; retrieved 2026-11-28 |
| L15 | [Linux coredump implementation: pipe and socket modes](https://github.com/torvalds/linux/blob/v7.2/fs/coredump.c) | Linux 7.2; retrieved 2026-11-28 |
| L16 | [Linux io_uring BPF filter UAPI](https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/io_uring/bpf_filter.h) | Linux 7.2; retrieved 2026-11-28 |
| L17 | [Linux overlayfs documentation, 7.3: lower-layer changes, directory rename, ID-mapped mounts](https://www.kernel.org/doc/html/v7.3/filesystems/overlayfs.html) | Linux 7.3; retrieved 2026-11-28 |

### Observation, provenance, and evidence

| Ref | Primary source | Baseline |
|---|---|---|
| O1 | [Tetragon threat model](https://tetragon.io/docs/threat-model/) | Upstream; retrieved 2026-11-28 |
| O2 | [Linux BPF LSM programs](https://docs.kernel.org/bpf/prog_lsm.html) | Upstream; retrieved 2026-11-28 |
| O3 | [Linux administrator guide: Landlock](https://www.kernel.org/doc/html/latest/admin-guide/LSM/landlock.html) | Upstream; retrieved 2026-11-28 |
| O4 | [Linux Landlock trace events](https://www.kernel.org/doc/html/v7.3/trace/events-landlock.html) | Linux 7.3; the page does not exist in the 7.2 documentation. Retrieved 2026-11-28 |
| O5 | [Tetragon metrics reference](https://tetragon.io/docs/reference/metrics/) | Upstream; retrieved 2026-11-28 |
| O5a | [Tetragon metrics reference (explicit split label)](https://tetragon.io/docs/reference/metrics/) | Upstream; retrieved 2026-11-28 |
| O5b | [Tetragon per-cgroup event rate limiting](https://tetragon.io/docs/concepts/cgroup-rate/) | Upstream; retrieved 2026-11-28 |
| O5c | [Falco dropped kernel events](https://falco.org/docs/concepts/event-sources/kernel/dropped-events/) | Upstream; retrieved 2026-11-28 |
| O5d | [Falco troubleshooting dropped events](https://falco.org/docs/troubleshooting/dropping/) | Upstream; retrieved 2026-11-28 |
| O6 | [Tracee v0.24 installation prerequisites](https://aquasecurity.github.io/tracee/v0.24/docs/install/prerequisites/) | Upstream; retrieved 2026-11-28 |
| O7 | [Linux BPF syscall and token documentation](https://www.kernel.org/doc/html/next/userspace-api/ebpf/syscall.html) | Upstream; retrieved 2026-11-28 |
| O8 | [CamFlow: Practical Whole-System Provenance Capture](https://camflow.org/publications/socc-2017.pdf) | Published research |
| O9 | [Trustworthy Whole-System Provenance for the Linux Kernel](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/bates) | Published research |
| O10 | [A Virtual Machine Introspection Based Architecture for Intrusion Detection](https://www.ndss-symposium.org/ndss2003/virtual-machine-introspection-based-architecture-intrusion-detection/) | Published research |
| O11 | [Keylime security design](https://keylime-docs.readthedocs.io/en/latest/design/security.html) | Upstream; retrieved 2026-11-28 |
| O12 | [UNICORN: Runtime Provenance-Based Detector for Advanced Persistent Threats](https://www.ndss-symposium.org/ndss-paper/unicorn-runtime-provenance-based-detector-for-advanced-persistent-threats/) | Published research |
| O13 | [Linux BPF ring buffer design](https://docs.kernel.org/bpf/ringbuf.html) | Upstream; retrieved 2026-11-28 |
| O14 | [Tetragon enforcement: override, signal, and their limits](https://tetragon.io/docs/concepts/enforcement/) | Upstream; retrieved 2026-11-28 |
| O15 | [Ubuntu kernel bug 2054810: adding bpf to CONFIG_LSM](https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2054810) | Upstream; retrieved 2026-11-28 |

### Execution backends

| Ref | Primary source | Baseline |
|---|---|---|
| B1 | [gVisor architecture introduction](https://gvisor.dev/docs/architecture_guide/intro/) | Upstream; retrieved 2026-11-28 |
| B2 | [gVisor architecture security guide](https://gvisor.dev/docs/architecture_guide/security/) | Upstream; retrieved 2026-11-28 |
| B3 | [gVisor runtime monitoring](https://gvisor.dev/docs/user_guide/runtimemonitor/) | Upstream; retrieved 2026-11-28 |
| B4 | [gVisor bubblewrap personality](https://gvisor.dev/docs/user_guide/personalities/bwrap/) | Upstream; retrieved 2026-11-28 |
| B5 | [Firecracker design](https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md) | Upstream; retrieved 2026-11-28 |
| B6 | [Firecracker jailer](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md) | Upstream; retrieved 2026-11-28 |
| B7 | [Firecracker production host setup](https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md) | Upstream; retrieved 2026-11-28 |
| B8 | [Firecracker virtio-vsock](https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md) | Upstream; retrieved 2026-11-28 |
| B9 | [gVisor GPU support](https://gvisor.dev/docs/user_guide/gpu/) | Upstream; retrieved 2026-11-28 |
| B10 | [AMD SEV and SEV-SNP confidentiality, integrity, and attestation](https://www.amd.com/en/developer/sev.html) | Upstream; retrieved 2026-11-28 |
| B11 | [Firecracker kernel support policy](https://github.com/firecracker-microvm/firecracker/blob/main/docs/kernel-policy.md) | Upstream; retrieved 2026-11-28 |
| B12 | [libkrun](https://github.com/containers/libkrun) | Upstream; retrieved 2026-11-28 |

### Historical runtime regression families

| Ref | Primary source | Baseline |
|---|---|---|
| H1 | [runc: several container breakouts due to internally leaked fds](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv) | Upstream; retrieved 2026-11-28 |
| H2 | [runc: container escape via masked path abuse due to mount race conditions](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2) | Upstream; retrieved 2026-11-28 |
| H3 | [runc: malicious image can bind-mount an arbitrary host directory into a container across checkpoint/restore](https://github.com/opencontainers/runc/security/advisories/GHSA-g2c3-j8g3-7gpw) | Upstream; retrieved 2026-11-28 |

### Compared projects and supporting designs

| Ref | Primary source | Baseline |
|---|---|---|
| C1 | [Codex Linux sandbox README](https://github.com/openai/codex/blob/065e18b04021008e2e7d504db8dc50275f589f73/codex-rs/linux-sandbox/README.md) | Pinned commit in §3 |
| C1a | [Codex Linux seccomp policy](https://github.com/openai/codex/blob/065e18b04021008e2e7d504db8dc50275f589f73/codex-rs/linux-sandbox/src/seccomp.rs) | Pinned commit in §3 |
| C2 | [OpenAI: Inside the Codex sandbox](https://openai.com/index/inside-the-codex-sandbox/) | Upstream; retrieved 2026-11-28 |
| C3 | [OpenAI Agents SDK: Sandboxes](https://developers.openai.com/api/docs/guides/agents/sandboxes) | Upstream; retrieved 2026-11-28 |
| C4 | [Anthropic sandbox-runtime Linux violation monitor](https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/src/sandbox/linux-violation-monitor.ts) | Pinned commit in §3 |
| C4a | [Anthropic sandbox-runtime Linux sandbox construction](https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/src/sandbox/linux-sandbox-utils.ts) | Pinned commit in §3 |
| C4b | [Anthropic sandbox-runtime README](https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/README.md) | Pinned commit in §3 |
| C5 | [Agent Safehouse default network profile](https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/profiles/20-network.sb) | Pinned commit in §3 |
| C5a | [Agent Safehouse policy architecture](https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/docs/docs/policy-architecture.md) | Pinned commit in §3 |
| C5b | [Agent Safehouse README](https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/README.md) | Pinned commit in §3 |
| C6 | [Agentwrap launcher](https://github.com/yau-ref/agentwrap/blob/6508981cb0ce35d598871c613cdf5804e0351fc6/agentwrap.sh) | Pinned commit in §3 |
| C6a | [Agentwrap README](https://github.com/yau-ref/agentwrap/blob/6508981cb0ce35d598871c613cdf5804e0351fc6/README.md) | Pinned commit in §3 |
| C7 | [bubblewrap](https://github.com/containers/bubblewrap) | Upstream; retrieved 2026-11-28 |
| C8 | [nsjail](https://github.com/google/nsjail) | Upstream; retrieved 2026-11-28 |
| C9 | [Kata Containers quick-start guide](https://github.com/kata-containers/kata-containers/blob/main/docs/quick-start-guide.md) | Upstream; retrieved 2026-11-28 |
| C9a | [Kata Containers virtualization design](https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md) | Upstream; retrieved 2026-11-28 |
| C10 | [Cloud Hypervisor threat model](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/threat-model.md) | Upstream; retrieved 2026-11-28 |
| C11 | [Hyperlight project](https://hyperlight.org/) | Upstream; retrieved 2026-11-28 |
| C12 | [gVisor compatibility guide](https://gvisor.dev/docs/user_guide/compatibility/) | Upstream; retrieved 2026-11-28 |
| C13 | [virtio-fs design](https://virtio-fs.gitlab.io/design.html) | Upstream; retrieved 2026-11-28 |
| C14 | [seL4 verification overview](https://sel4.systems/Verification/) | Upstream; retrieved 2026-11-28 |
| C15 | [Wasmtime security model and WASI authority](https://docs.wasmtime.dev/security.html) | Upstream; retrieved 2026-11-28 |

### Later-platform research

| Ref | Primary source | Baseline |
|---|---|---|
| X1 | [Apple container README](https://github.com/apple/container/blob/main/README.md) | Upstream; retrieved 2026-11-28 |
| X1a | [Apple container technical overview](https://github.com/apple/container/blob/main/docs/technical-overview.md) | Upstream; retrieved 2026-11-28 |
| X1b | [Apple container networking](https://github.com/apple/container/blob/main/docs/networking.md) | Upstream; retrieved 2026-11-28 |
| X2 | [Apple Endpoint Security: monitoring system events](https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security?changes=_6) | Upstream; retrieved 2026-11-28 |
| X3 | [Microsoft WSL advanced settings configuration](https://learn.microsoft.com/en-us/windows/wsl/wsl-config) | Upstream; retrieved 2026-11-28 |
| X3a | [Microsoft WSL interoperability](https://learn.microsoft.com/en-us/windows/dev-environment/wsl-interop) | Upstream; retrieved 2026-11-28 |
| X4 | [Microsoft MXC](https://github.com/microsoft/mxc) | Upstream; retrieved 2026-11-28 |

<!-- Markdown reference definitions -->

[F1]: https://csrc.nist.gov/glossary/term/reference_monitor
[F2]: https://web.mit.edu/Saltzer/www/publications/protection/
[F3]: https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/acrobat-24.pdf
[F4]: https://www.cs.cornell.edu/fbs/publications/EnfSecPols.pdf
[F5]: https://www.cs.cornell.edu/fbs/publications/Hyperproperties.pdf
[F6]: https://www.usenix.org/legacy/events/sec10/tech/full_papers/Watson.pdf
[F7]: https://sel4.systems/Verification/assumptions.html
[V1]: https://lamport.org/tla/tools.html
[V2]: https://model-checking.github.io/kani/
[P1]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/sandbox.rs
[P2]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/landlock.rs
[P3]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/report.rs
[P4]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/cli/event_pipe.rs
[P5]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/cli/preview.rs
[P6]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/qualification.rs
[P7]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/docs/DESIGN.md
[P8]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/report_file.rs
[W1]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/launcher.rs
[W2]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/landlock_layer.rs
[W3]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/anomaly.rs
[W3a]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/anomaly.rs
[W3b]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/containment.rs
[W4]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1.rs
[W5]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/native_namespaces.rs
[W6]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/cgroup_authority.rs
[W7]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-strict-tier1-child/src/lib.rs
[W7a]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-strict-tier1-child/src/raw_child.rs
[W7b]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-source.py
[W7c]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-object.py
[W7d]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-consumer.py
[W7e]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-build.sh
[W7f]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/scripts/check-strict-tier1-child-cross-build.sh
[W8]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/sros_credential_broker.rs
[W8a]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/notes/sros-host-credential-domain-design.md
[W9]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/strict_tier1/sros_authority_provider.rs
[W10]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-stub-analyzer/src/main.rs
[L1]: https://docs.kernel.org/userspace-api/landlock.html
[L2]: https://docs.kernel.org/userspace-api/seccomp_filter.html
[L3]: https://man7.org/linux/man-pages/man2/openat2.2.html
[L4]: https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html
[L5]: https://linux.googlesource.com/linux/kernel/git/bpf/bpf/+/bc0e8faf90e776a2f1f3967a04e8091e6bdb4977
[L6]: https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html
[L7]: https://docs.kernel.org/admin-guide/cgroup-v2.html
[L8]: https://man7.org/linux/man-pages/man5/core.5.html
[L9]: https://www.kernel.org/doc/html/latest/admin-guide/binfmt-misc.html
[L10]: https://www.man7.org/linux/man-pages/man2/execve.2.html
[O1]: https://tetragon.io/docs/threat-model/
[O2]: https://docs.kernel.org/bpf/prog_lsm.html
[O3]: https://www.kernel.org/doc/html/latest/admin-guide/LSM/landlock.html
[O4]: https://www.kernel.org/doc/html/v7.3/trace/events-landlock.html
[O5]: https://tetragon.io/docs/reference/metrics/
[O5a]: https://tetragon.io/docs/reference/metrics/
[O5b]: https://tetragon.io/docs/concepts/cgroup-rate/
[O5c]: https://falco.org/docs/concepts/event-sources/kernel/dropped-events/
[O5d]: https://falco.org/docs/troubleshooting/dropping/
[O6]: https://aquasecurity.github.io/tracee/v0.24/docs/install/prerequisites/
[O7]: https://www.kernel.org/doc/html/next/userspace-api/ebpf/syscall.html
[O8]: https://camflow.org/publications/socc-2017.pdf
[O9]: https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/bates
[O10]: https://www.ndss-symposium.org/ndss2003/virtual-machine-introspection-based-architecture-intrusion-detection/
[O11]: https://keylime-docs.readthedocs.io/en/latest/design/security.html
[O12]: https://www.ndss-symposium.org/ndss-paper/unicorn-runtime-provenance-based-detector-for-advanced-persistent-threats/
[O13]: https://docs.kernel.org/bpf/ringbuf.html
[B1]: https://gvisor.dev/docs/architecture_guide/intro/
[B2]: https://gvisor.dev/docs/architecture_guide/security/
[B3]: https://gvisor.dev/docs/user_guide/runtimemonitor/
[B4]: https://gvisor.dev/docs/user_guide/personalities/bwrap/
[B5]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/design.md
[B6]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md
[B7]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/prod-host-setup.md
[B8]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/vsock.md
[B9]: https://gvisor.dev/docs/user_guide/gpu/
[H1]: https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv
[H2]: https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2
[H3]: https://github.com/opencontainers/runc/security/advisories/GHSA-g2c3-j8g3-7gpw
[C1]: https://github.com/openai/codex/blob/065e18b04021008e2e7d504db8dc50275f589f73/codex-rs/linux-sandbox/README.md
[C1a]: https://github.com/openai/codex/blob/065e18b04021008e2e7d504db8dc50275f589f73/codex-rs/linux-sandbox/src/seccomp.rs
[C2]: https://openai.com/index/inside-the-codex-sandbox/
[C3]: https://developers.openai.com/api/docs/guides/agents/sandboxes
[C4]: https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/src/sandbox/linux-violation-monitor.ts
[C4a]: https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/src/sandbox/linux-sandbox-utils.ts
[C4b]: https://github.com/anthropics/sandbox-runtime/blob/0bbebed0aa9a8e628dc4df8bc30293550a1988eb/README.md
[C5]: https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/profiles/20-network.sb
[C5a]: https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/docs/docs/policy-architecture.md
[C5b]: https://github.com/eugene1g/agent-safehouse/blob/7b24eda37c67a56ff42bd994aa04db619fe04a09/README.md
[C6]: https://github.com/yau-ref/agentwrap/blob/6508981cb0ce35d598871c613cdf5804e0351fc6/agentwrap.sh
[C6a]: https://github.com/yau-ref/agentwrap/blob/6508981cb0ce35d598871c613cdf5804e0351fc6/README.md
[C7]: https://github.com/containers/bubblewrap
[C8]: https://github.com/google/nsjail
[C9]: https://github.com/kata-containers/kata-containers/blob/main/docs/quick-start-guide.md
[C9a]: https://github.com/kata-containers/kata-containers/blob/main/docs/design/virtualization.md
[C10]: https://github.com/cloud-hypervisor/cloud-hypervisor/blob/main/docs/threat-model.md
[C11]: https://hyperlight.org/
[C12]: https://gvisor.dev/docs/user_guide/compatibility/
[C13]: https://virtio-fs.gitlab.io/design.html
[C14]: https://sel4.systems/Verification/
[X1]: https://github.com/apple/container/blob/main/README.md
[X1a]: https://github.com/apple/container/blob/main/docs/technical-overview.md
[X1b]: https://github.com/apple/container/blob/main/docs/networking.md
[X2]: https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security?changes=_6
[X3]: https://learn.microsoft.com/en-us/windows/wsl/wsl-config
[X3a]: https://learn.microsoft.com/en-us/windows/dev-environment/wsl-interop
[X4]: https://github.com/microsoft/mxc
[W11]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/harness/runner.rs
[W12]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/src/egress.rs
[W13]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-sandbox/tests/anomaly_evasion.rs
[W14]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-adapter/src/lib.rs
[W15]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/run_repro.rs
[W16]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/strict_repro.rs
[W17]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-pov/src/verify_patch.rs
[W18]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/config.rs
[W19]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/ward_client.rs
[W20]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-investigate/src/strict_target_descriptor.rs
[W21]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/manifest.rs
[W21a]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/types.rs
[W21b]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/run_validation.rs
[W22]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-core/src/fix_repository/verification.rs
[W23]: https://github.com/bobisme/ward/blob/9c6bd71c331769582e7ea16fa58a9904992b785f/crates/ward-witness/src/store.rs
[P9]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/doctor.rs
[F8]: https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
[B10]: https://www.amd.com/en/developer/sev.html
[C15]: https://docs.wasmtime.dev/security.html
[P10]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/docs/qualification-second-linux.md
[L11]: https://www.kernel.org/doc/html/v7.2/userspace-api/landlock.html
[L12]: https://man7.org/linux/man-pages/man2/seccomp.2.html
[L13]: https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/pidfd.h
[L14]: https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/sched.h
[L15]: https://github.com/torvalds/linux/blob/v7.2/fs/coredump.c
[L16]: https://github.com/torvalds/linux/blob/v7.2/include/uapi/linux/io_uring/bpf_filter.h
[L17]: https://www.kernel.org/doc/html/v7.3/filesystems/overlayfs.html
[O14]: https://tetragon.io/docs/concepts/enforcement/
[O15]: https://bugs.launchpad.net/ubuntu/+source/linux/+bug/2054810
[B11]: https://github.com/firecracker-microvm/firecracker/blob/main/docs/kernel-policy.md
[B12]: https://github.com/containers/libkrun
