# Playpen: sandboxing, escape detection, and trustworthy execution evidence

**Implementation plan and research synthesis — 2026-11-28**  
**Status:** proposed architecture; source inspection completed; limited spikes completed in a restricted environment (§14.2), repeated with twelve further probes on Linux 7.2 and 7.3 (§14.4), and extended with composition and observer-boundary probes on Linux 7.2 and 7.3 (§14.5); native sandbox and observer qualification outstanding.  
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
| First | Run the deciding spikes for the profile being built (§15) and let their results settle its design. For `native`, §14 holds the results so far and §15 lists what is still open. |
| Next | Build and ship one narrow rootless `native` profile from what the spikes showed: filesystem, process, syscall and resource confinement, accurate failure reporting and reliable cleanup, passing its acceptance run (§19.1). The VM preview and protected observation each have an independent release decision and their own spikes. |
| Migration | Move generic mechanisms out of Ward; retain Ward's semantic policy and historical evidence verification. |
| Strong hostile execution | Qualify a disposable microVM with host-enforced network policy, narrow brokers, and external evidence. |
| Later | Sessions, delegated services, broader compatibility, macOS, WSL2. |

### Parked work

Nothing in this table is built until its condition is met. Each is a design with no consumer yet; its sections stay in the plan for that day. Do not create work items from a parked section.

| Parked | Where | Build it when | Until then |
|---|---|---|---|
| Call-site inventory and ownership map | WP0, S01 | The Ward migration (WP7) starts | Nothing. The first slice touches Playpen only. |
| Receipts: `verify_receipt`, authenticated envelopes, trust roots, and the digest fields of report v2 | §9.1, §13.2 | A consumer has to accept or reject an execution on the strength of a receipt | Report v1, plus each new field that a named reader checks |
| Witness and attestation | §9.4, WP9, S21 | A profile that someone asks for names a witness | Nothing |
| Formal model of the whole run | §2.2, §17.1, S18 | A state machine exists in code and has shown an ordering or reuse defect | A loom, proptest, Kani, or enumeration check beside that code |
| SBOM, reproducible-build evidence, key rotation, rollback protection, advisory tracking, update pipeline, operator runbook | §17.3, S22 | Playpen ships a privileged service or signed artifacts to someone other than its author | The pinned `Cargo.lock` |
| Qualification records, validity domains, cached results | §16.3 | A consumer branches on a qualification result it did not produce | `qualify` prints the identity of the binary it ran |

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

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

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
- `--pass-broker` (`src/broker.rs`) already provides a host-side Hallpass spend broker over a private Unix socket (`0700` directory, `0600` socket). It accepts a peer only when `SO_PEERCRED` reports the caller's own UID, so a workload under any other host UID is refused until the broker authenticates the run by other means (§7.4). [P11]
- Reports already distinguish refusal, startup uncertainty, child exit, and unknown drop assertions. Preserve these distinctions. [P3]
- `--events-fd` is a nonblocking, best-effort UI stream that queues up to 1 MiB of records for a slow reader and closes on a failed write, an oversized record, a full queue, or 5 s after the terminal record with records still unread (bn-2lta). It must not become the authoritative escape journal without a new delivery contract. [P4]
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

Peer UID alone cannot authorize operator-level requests: a caller-mapped workload shares that UID. Hide management sockets, require protected host-established client capabilities, and reject or attenuate requests from enrolled workload lineage. Identify the peer by pidfd, not by number: `SCM_PIDFD` on each message, with `SCM_CREDENTIALS` for the sender's IDs at send time (a connection-time identity such as `SO_PEERCRED` or `SO_PEERPIDFD` names whoever connected, and a connected socket passed by `SCM_RIGHTS` keeps it, §14.15), return a handle that names one process instance even after it has exited and been reaped (measured on Linux 7.2, §14.5; the kernel refused a reaped peer before 6.16 [L25]). Where the observer is installed, look the pidfd up in the origin map to reject enrolled lineage. Only `ENOENT` means "no run", and only if the sender's pidfd still shows a live task after the lookup: the lookup also finds nothing for a task that has exited [O17]. Any other lookup error, or `ENOENT` for a sender that has exited, is a refusal, never a clean result. The origin map must be writable only by the service (the BPF guard, §14.15): a workload that can delete its own origin turns `ENOENT` into an operator admission. Where no observer is installed, as in rootless `native`, there is no origin map: hand the workload a descriptor connected before release and authorize by channel, not by peer identity (§7.4). Dedicated or subordinate workload identities make this separation tractable. No service may erase existing provenance by issuing a fresh run ID. [L13] [L18] [O16]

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

Scope each invariant to the property it governs. Every profile requires admission, declared authority, failure reporting and ownership of cleanup. A profile advertising protected origin/effect evidence must satisfy every invariant for that evidence. Record applicability and the reason for each exclusion in the fixed release manifest.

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
5. Arm each observer, response component and witness required by the admitted profile, and verify readiness within its trust domain. Allocate required lineage and lease state. For prevention-only execution, record independent effect coverage as `not_assessed`.
6. Create a parked trusted child **atomically in its cgroup** using `clone3(CLONE_INTO_CGROUP)` when qualified, and obtain stable task handles. A fallback is allowed only if a trusted parked stub is provably the only code that can run before placement; general `spawn()` then attach is inadequate.
7. Construct namespaces, private mount propagation, root view (evaluating Linux 7.1's `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` with `fsopen`/`fsmount`/`move_mount` alongside `pivot_root`, so that the workload never starts from a clone of the host mount tree; S03 decides whether that removes the mount-race exposure of [H2]), procfs, credentials, capability drop, `no_new_privs`, LSM restrictions, seccomp, stdio, and FD closure. Use the restricted child path rather than arbitrary allocator/runtime calls after clone in a multithreaded process. [L14] [H2]
8. Independently verify effective setup using held handles and acknowledgements. Bind observer epoch, backend hashes, kernel capabilities, object identities, and policy digest into a launch record.
9. Release the workload. Observe exec success through a qualified kernel event or equivalent trusted execution handshake. An application-authored “ready” string is not proof that enforcement was installed.
10. If acknowledgement is lost, report startup uncertainty; initiate cleanup. Never convert missing evidence into “nothing ran.”

For a reconnectable launcher, accept a client operation ID within an authenticated principal and a bounded validity window. Durably bind it to the normalized request digest and one server run ID before release. Serialize cancellation and release intent against that record. Repeating the identical request returns the existing run and its status. Conflicting parameters are refused. Bind status and cancellation to the same principal. A fresh operation ID permits an intentional repeated invocation.

Persist release intent before signalling the parked child. After a lost reply or restart, reconcile that run or return `startup_unknown`. Never launch a second child for an ambiguous release. Retain deduplication state through the promised retry horizon and reject expired request envelopes after eviction. A disconnected one-shot client without a recovery service reports the limits of reconciliation.

A single-threaded helper or audited `no_std` child boundary is preferable to extensive `pre_exec` logic. Preserve Ward's raw-child object/source checks during extraction. [W5] [W7]

### 6.2 Temporal authority

A grant has subject, operation, object scope, lifetime, budget, delegation policy, and revocation behavior. Lifetime begins only after admission and ends according to monotonic elapsed time plus any authenticated wall-clock approval boundary.

Keep Playpen's current kernel-enforced network expiry. For stronger observer-health leases, prototype a qualified kernel/perimeter gate that checks expiry without relying only on a userspace heartbeat loop. Record clock source, suspend behavior, and grace interval. Clock adjustment, scheduling starvation, and a wedged kernel prevent universal hard-real-time promises.

Tightening Landlock does not recall data already read or necessarily revoke existing FD/mmap authority. For a material authority change, terminate and relaunch a fresh process unless that specific capability has a qualified revocation mechanism. “Stop accepting new broker requests” and “cancel an already committed remote action” are different operations.

## 7. Linux enforcement design

### 7.1 Filesystem and workspace

Use a small explicit filesystem view with read-only runtime/toolchain inputs, private writable working data, private HOME, private `/tmp` and `/var/tmp`, and a minimal device tree. Define a concrete baseline rootfs layout for `native` so ordinary developer tools (`cargo`, `python`, `node`, `gcc`) work without falling back to a read-only bind of `/` or `$HOME`: bind read-only `/usr`, `/lib`, `/lib64`, `/bin`, `/sbin` (where distinct), minimal `/etc` files (`ld.so.cache`, `ld.so.conf`, `passwd`/`group` synthetic entries, `nsswitch.conf`, `resolv.conf`, `hosts`, `ssl/certs`, `localtime`), and explicit opt-in read-only **toolchain closures** (e.g., `~/.rustup`, `~/.cargo/registry`, `~/.local/share/mise`, `/nix/store`, language virtualenvs) declared by typed profile presets—never mounting `$HOME` itself, `~/.ssh`, `~/.aws`, `~/.gnupg`, or `~/.config` ambiently. Treat `/proc`, `/sys`, cgroupfs, runtime sockets, key stores, agent configuration, and host control files as separate objects with explicit policy.

Offer four workspace semantics:

| Workspace mode | Security and compatibility |
|---|---|
| `snapshot` | Immutable source/runtime inputs plus private writable output. Default for hostile work and reproducible analysis. |
| `copy` | A private editable import of the selected working files, and the recommended default for an editable working tree. The staged bytes are hashed in protected staging, so what the command received is known exactly. Imported file by file from a tree that is changing, that input is a set of captured bytes and can be a combination that never existed in the source (§14.6); a caller that needs one coherent source version supplies a verified manifest or a qualified snapshot. Export requires a separate transaction. Its writes are bounded the way the overlay's are (bn-2z7, measured on 7.2.8, ext4): the copy, given to the workload's ID, is the never-written lower of an overlay whose upper is a bounded tmpfs (`--write-max`, below), with no ID-mapped view, because the copy is the workload's already. The cost is the overlay's: `rename(2)` of a directory from the copy fails with `EXDEV`. |
| `overlay` | A never-written lower layer under a private upper layer. The upper layer holds the run's changes; export entries are derived from the qualified merged view and its recorded base. The lower must be stable for as long as it is mounted: an authorized immutable tree, a point-in-time snapshot, or a reflink import, with its identity recorded and its acquisition charged separately from the mount. Directly over the operator's live checkout the mode is not offered: S04 measured the merged view mixing versions without a time bound when the lower changes (§15, S04). The first version takes as its lower the run's own reflink import of the tree, and refuses where the filesystem cannot reflink. Everything in the lower remains readable. |
| `live` | Explicit host directory grants for editor-like workflows. Reports host watcher/deferred execution risk and inode-sharing assumptions. Cannot claim isolated artifact promotion. |

Measured on Linux 7.2 without privilege (§14.4): an overlay over a 3.1 GB, 20,214-file tree mounted in 2 ms; modification, creation, deletion, rename, and a write through an in-tree hard link all landed only in the upper layer, as files and whiteouts; the host tree was unchanged afterwards; merged, lower, and upper had three different device IDs. A full copy of the same tree on a filesystem without reflinks is 3.1 GB of I/O before the first instruction. The mode's limits belong in its contract. Changes to the lower tree while it is mounted are undefined behavior for overlayfs, and a launcher cannot hold a developer's checkout still: editors, indexers, and other builds write to it, and neither a watcher nor a second pass over timestamps can establish that nothing changed. A claim about a run's inputs therefore needs a lower that is stable for as long as it is mounted: an operator-selected revision, a separately qualified point-in-time snapshot with explicit handling of nested mounts and subvolumes, or a reflink import. An ordinary editable checkout qualifies for private import with its stated capture semantics, or for an overlay over its reflink import, which has the same capture semantics; never for an overlay over the checkout itself (S04). Unprivileged overlays cannot use metadata-only copy-up or directory redirects, so the first write to a large file copies it, and `rename(2)` of a directory that exists in the lower layer fails with `EXDEV`; most tools fall back to copying, and the compatibility corpus must include one that does not. The hard-link result of §14.2 still applies to reads. [L17]

Workspace mode and workload identity (§7.2) are not independent:

| Identity | `overlay` | `copy` / `snapshot` |
|---|---|---|
| Caller-mapped | Works. The file boundary is the mount view plus Landlock, not ownership. | Works. |
| Subordinate-ID, rootless | Linux 7.3 and later: works through an ID-mapped view of the overlay. Measured in a guest on 7.3.5: the workload read `0600` files, entered `0700` directories, and modified, created, and deleted through the view; copied-up and new files were owned by the operator on the host; the operator's files outside the tree and the operator's processes were refused. Linux 7.2: not usable; the workload saw only "other" permission bits, could write nothing, and the ID-mapping was refused. | Works. Measured on 7.2: the supervisor stage copied the tree and handed it to the workload's ID, and a real build and test run passed over it (§14.5). A read-only tree left in the operator's ownership makes `git` refuse it as unsafe until `safe.directory` is set for the workload. |
| Dedicated principal via installed service | The same mechanism. Untested. | Works. |

The ID-mapped arrangement has its own obligations. The supervisor stage mounts the overlay and creates the mapped view while it still holds namespace capabilities over the operator's ID, so that stage is trusted and must finish and drop to the workload ID before release. The upper directory must be given to the operator's ID before mounting, or the workspace root is not writable. Whiteouts and the overlay work directory stay owned by the supervisor's subordinate ID and are reaped through the mapping. Three further constraints were measured on 7.3.5 or follow from §14.5. **Set-user-ID files.** Through the mapped view the workload created a file and set mode `04755`; in the upper layer that file is owned by the operator on the host. The kernel did not honor the bit when another host user executed the file through the run's own mounts, because it treats the mounts of another mount namespace as `nosuid`; it did honor it once the file had been copied to a host filesystem with owner and mode preserved. So promotion (§10.4) always removes set-user-ID and set-group-ID bits and file capabilities, and the upper and overlay mounts carry `nosuid` and `nodev` as a second layer. The upper directory is never reachable from the host: it is on a tmpfs that the supervisor stage makes in the run's own user and mount namespaces and never attaches, so no host path reaches it, and it goes with the run. The run directory that holds the lower import is mode `0700` and the operator's, also while a killed run's directory waits for cleanup. **Read scope.** The mapping makes the workload the operator for every inode in the tree: it read a hard link inside the tree whose target was an operator-only file outside it, which `copy` and `snapshot` under a subordinate ID do not allow. Exclude operator-private files by mount masking or Landlock, not by permissions, and use `copy` or `snapshot` where a hard link must not widen what is read. **Backing store.** The upper layer must be bounded, and an unprivileged launcher can bound no host directory: quotas, btrfs qgroups and loop images all need root. So the upper and work directories are on a tmpfs with explicit `size=` and `nr_inodes=` (`--write-max`, by default the memory ceiling, and one inode per 4 KiB of it; review cr-1jbt7k, bn-16s). Its pages are charged to the run's memory cgroup, so the whole change set counts against the memory ceiling, which large build outputs can exceed; such a run needs `copy` or a larger ceiling. A tmpfs upper also gives the run its own superblock, which the predicate of §8.1 needs. A disk-backed bounded upper needs the installed service. [L17]

Do not make a read-only bind of the entire host filesystem the high-assurance default. Read-only secrets are still readable, and host-writable runtimes can change during execution. Explicit toolchain profiles may choose broader host reads, but must state the resulting confidentiality and reproducibility scope.

Use mounts to construct the visible object universe, Landlock as an additional per-task restriction, and seccomp to reduce kernel attack surface. None substitutes for the others. Landlock's handled rights and ABI must match the required policy; an application library's best-effort fallback is not the profile's authorization to drop rights. [L1] [L2]

Start the root from the set that ran a real build and its tests (§14.5): `/usr` read-only, a two-line `passwd` and `group`, five device nodes, `/dev/shm`, a new `/proc`, `/tmp`, the workspace, and the toolchain's homes read-only. Nothing from the host's `/etc` was needed. Add an entry only for a named need. Named needs since: the resolver files of the DNS stub, and on Debian-family hosts the links of `/etc/alternatives`, through which `/usr/bin/awk`, `cc`, `c++` and others lead to the program chosen (bn-10hk; the prototype ran on Arch, which has none). Those links are made again in the root with the same names and targets; the directory's other files are left out. `ld.so.cache` and `ld.so.conf.d` were not needed on Ubuntu 26.10: a C and a C++ program, Python, Perl and a Bones build ran without them.

Three rules for the operator's toolchains and caches come from the workloads of §14.5. **Host paths.** Bind a toolchain directory at the path it has on the host. Version managers, virtual environments, and installed scripts refer to themselves by absolute path. At another path a pinned interpreter was silently replaced by the system's, and a package tool deleted the project's environment in order to rebuild it; in a `live` workspace that deletion would reach the operator's tree. The name of the operator's home then exists inside the root, with only the granted subtree beneath it, and the report says so. **Further read-only paths.** The operator can name a further path to bind read-only, for build-time download caches that sit outside the package manager's own directory. Without the grant, a build that reaches for the network fails with its tool's own message. **Readability.** The operator's caches hold files with no read bit for others, because extracted archives keep their packed modes, and a subordinate ID cannot open them. Before release the supervisor stage, which runs as the operator, looks under each granted path for entries the workload's ID cannot read. It supplies readable copies, or refuses and names them. Whether an ID-mapped view of a cache can serve instead is not measured.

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

Give the workload an identity distinct from the operator's wherever the threat includes same-user interference, and do not wait for the installed service to get one. Three arrangements exist. **Caller-mapped** (today's Playpen: namespace root is the caller's own UID) keeps every discretionary permission the caller has; in the measured control the workload read an operator-only file, wrote to it through a hard link, and signalled the supervisor. **Subordinate-ID** maps the workload onto the caller's `/etc/subuid` range through `newuidmap` and `newgidmap`; a group map written by `newgidmap` leaves `setgroups` permitted, so the launcher can also drop the caller's supplementary groups, which a caller-mapped single-ID namespace cannot (§14.5) [P7]; the same probe was refused each of those operations and appeared to the host and to `SO_PEERCRED` as a different UID, with nothing installed beyond the distribution's own mapping helper (§14.4). **Dedicated host principal** is allocated by the installed service, and is required when the observer must be protected from a UID the operator's session can also become. Make subordinate-ID the default for `native`, and for the VMM of `hostile` where `/dev/kvm` access permits it (§11.1). With an `overlay` workspace it needs Linux 7.3; below that, pair it with `copy` or `snapshot` (§7.1). Keep caller-mapped as an explicit, reported choice.

Subordinate-ID has entry conditions (§14.5). The launcher must not already have `no_new_privs`, must not already run inside a single-ID user namespace, and must still be dumpable while a helper, forked before `unshare`, runs the mapping tools. Check these at admission. When one fails, refuse, or fall back to caller-mapped and report which. What the workload leaves on disk belongs to a subordinate ID, which the operator cannot remove directly: cleanup, crash recovery, and handing results back run inside the mapped namespace.

**Per-run subordinate IDs.** Do not give every run the same IDs, and do not map the caller's whole subordinate range into a run. Two runs at one host UID have full discretionary authority over each other. The same range is also what rootless container engines hand out: they map container root to the operator's own UID and container UIDs from 1 upwards onto the range [B17], so a workload at an arbitrary ID in it can coincide with a process in a running container (the workload measured in §14.5 had host UID 100999, which is container UID 1000 under that default map). Allocate each active run its own workload UID and GID, and a second pair only if the supervisor stage needs one, from a slot directory under `$XDG_RUNTIME_DIR` whose entries are held with `flock`. Hold the slot until the run's tasks are verified gone and its workspace is reaped (§9.6), quarantine the slot of a run that ends without verified closure, and refuse launch when no slot is free. Allocating from the top of the range makes a collision with a container's IDs less likely and does not exclude it; a host that also runs rootless containers needs a subordinate range reserved for Playpen in `/etc/subuid` and `/etc/subgid`, and the report says which case applied. A workload that needs several IDs inside the sandbox, such as a package manager that drops to a service user, asks for a larger slice explicitly. Qualify the remaining costs: the supervisor stage runs as the operator inside the namespace (§7.4), so it is trusted and must drop to the workload ID with an empty bounding set before release; what the workload creates outside an ID-mapped overlay is owned by its subordinate ID, so workspaces are created and reaped through the same mapping before the slot is released; hosts without a subordinate range, or with unprivileged user namespaces restricted, must refuse and not fall back; group-restricted devices such as `/dev/kvm` on some distributions are unreachable from a subordinate ID (§11.1). A caller-mapped user namespace alone does not protect a trusted observer from all authority of the same host user. Protect helpers, sockets, keys, and configuration with separate credentials and a qualified LSM domain where required. [W8]

Drop supplementary groups and all unnecessary permitted/effective/inheritable/ambient/bounding capabilities; set `no_new_privs`; prevent privilege acquisition through executable metadata. Scope ptrace, `process_vm_*`, `pidfd_getfd`, `/proc/*/mem`, signals, keys, IPC, and host process discovery. Keep observer/control-plane FDs out of the workload.

Use a minimal `/dev`: explicitly needed null/zero/random/urandom/PTY facilities, with per-profile device restrictions. No block devices, `/dev/mem`, `/dev/kmsg`, host `/dev/kvm`, host TUN, USB, GPU, or vhost devices by default. A device FD is an ioctl-capable authority, not merely a filename.

Keep `AF_UNIX` confined to the run and explicit brokers. Allow socket creation by address family: a seccomp rule on the `domain` argument of `socket()` and `socketpair()` permits `AF_UNIX`, `AF_INET`, and `AF_INET6`, plus `AF_NETLINK` with the protocol argument fixed to `NETLINK_ROUTE` where read-only network discovery needs it (changes through that socket are refused for lack of capability, not by the filter), and refuses every other family before the kernel tries to load a module for it. Playpen's own sweep found that unprivileged `socket()` calls loaded 48 modules for 18 families on Linux 7.2.8, including when the call then failed; the allowlist removes that surface and blocks `AF_VSOCK` and `AF_QIPCRTR` on any kernel. Filter the socket type as well where raw and packet sockets are not wanted, and refuse the multiplexed `socketcall` entry of 32-bit ABIs, whose arguments a filter cannot read. The microVM adapter's own host/guest VSOCK channel is a separate, explicit capability. [P7]

### 7.3 Seccomp and modern asynchronous APIs

Build versioned syscall policies from measured workload classes. Default-deny unknown syscall/ABI combinations in strict profiles. Check audit architecture, x32/compat paths, argument width/sign handling, and applicable clone flags. Use explicit fallback errors only where required for safe library fallback, and test that fallback.

Baseline restrictions include unneeded mount/namespace operations, arbitrary BPF/perf, module loading, kernel key/helper pathways, process-memory authority, dangerous device interfaces, and a strict `socket()`/`socketpair()` address-family allowlist (§7.2) to prevent unprivileged kernel module auto-loading. `clone3` has pointer-based arguments that classic seccomp cannot inspect; do not pretend its flags can be filtered like scalar `clone` arguments. The gap widened in Linux 7.1, which added clone flags that exist only in `clone_args`: auto-reap, no-new-privileges at creation, kill-on-pidfd-close, and an empty mount namespace. Decide per profile whether to deny with a tested fallback, use qualified newer controls, or require a VM. A profile that denies `clone3` must return the error its libc treats as "fall back to `clone`" and test that fallback. [L14] Measured on the reference host (§14.5): with `clone3` returning `ENOSYS`, glibc thread creation, cargo, rustc, and the linker ran unchanged.

Initially deny `io_uring_setup`, `io_uring_enter`, and `io_uring_register`, and prevent inherited ring FDs, in profiles whose policy/observation has not qualified these paths. This is an implementation decision, **not a claim that io_uring can never be filtered**. Per-task restrictions and classic-BPF opcode filters are present from Linux 7.0, inside the product's kernel floor, with an exec-inheritance fix upstream. As read from upstream on 2026-11-28 they require `no_new_privs`, are inherited at fork, and do not cover rings created earlier or received as descriptors. Supported opcodes, shared rings, worker identity, completion, and observation must still be tested on pinned kernels before admission. [L5] [L16]

Global kernel creation controls do not necessarily revoke an existing ring, and changing host-wide sysctls is not a routine per-command policy mechanism. [L4]

Do not use seccomp user notification to inspect mutable pathname memory and then `CONTINUE` a syscall as the authoritative filesystem policy. The interface documents the race. A narrow broker may copy/validate inputs, perform a permitted operation itself, and return a bounded result/FD under independent kernel restrictions; this still adds trusted code and must handle cancellation/replay. [L6]

Staged restriction runs inside a measured, trusted bootstrap of the process being restricted. Use `SECCOMP_FILTER_FLAG_TSYNC` with `SECCOMP_FILTER_FLAG_TSYNC_ESRCH` and `LANDLOCK_RESTRICT_SELF_TSYNC` on a qualified ABI. Each syscall synchronizes its own mechanism across eligible threads or fails. Record the two results separately. Other processes need their own restrictions. The 7.2 measurement in §14.4 demonstrates Landlock thread synchronization. [L11] [L12]

Keep untrusted inputs, dynamic startup code and permission to start independent workers behind a supervisor-controlled release gate until both steps succeed. Bind ready to this launch challenge, the verified bootstrap/runtime and the authorized phase policy. On partial application or lost acknowledgement, withhold inputs and tear down. `/proc` mode and filter counts are diagnostics. Qualify the actual restrictions independently. Where a runtime has already executed untrusted code before this handoff, start a fresh restricted worker or refuse the staged guarantee.

### 7.4 Network

Preserve the existing literal IP/port/protocol firewall, IPv4/IPv6 parity, offline routing for denial counting, DNS stub semantics, deadlines, revocation, and first-drop tripwire. Requalify them under new launch/identity arrangements. [P1] [P6] [P7]

**Namespace arrangement for a subordinate-ID workload.** The network gate, the pass broker, and a separate workload identity have to share one arrangement, and two obvious ones do not work (measured on the host without privilege, Linux 7.2, §14.5). A workload in a user namespace that is a sibling of the one owning the network namespace cannot join that network namespace: `setns` returned `EPERM`, because the kernel requires `CAP_SYS_ADMIN` in the owning user namespace [L21]. And `pasta`, invoked with Playpen's options, did not attach when the process it was pointed at had already switched to a subordinate ID, since it could not open that process's namespace directory; it attached when that process still ran as the operator, under either ID map, and also with `--no-netns-quit`. Use one user namespace that maps the operator to its root and the run's subordinate IDs above it (`0 -> operator`, `1.. -> subordinate IDs`), the arrangement rootless container engines use [B17]. The network supervisor runs as that namespace's root, owns the network namespace, loads the ruleset, and is the process `pasta` attaches to, unchanged. The workload runs at a subordinate ID with an empty capability set and `no_new_privs`: measured so, it appeared on the host under the subordinate ID, could not change a link or list the ruleset, and could not read an operator-only file. It may additionally sit in a child user namespace mapped onto that ID, as Playpen nests one today; that combination is unmeasured. The ID-mapped overlay of §7.1 was measured under the opposite map (`0 -> subordinate`, operator above) and must be measured again under this one before the two are combined (S03). Sockets the operator owns need the same care. `--pass-broker` refuses any peer whose UID differs from the caller's [P11], and sockets given with `--expose` or `--display` are normally `0600` to the operator. For the broker, hand the workload a descriptor connected before release, so that no peer-UID test is involved (as built, bn-y5f: clients connect once per operation and keep a `watch` connection, so one stream is not enough; the broker instead listens on a second socket for the run, bound read-only into the private root at `/run/playpen`, that answers only the run's workload UID; the access boundary is the caller's 0700 directory and the per-run bind, the UID test a layer on top; the host-side socket keeps its caller-only test and is not in the root); for exposed sockets, relay through the supervisor or require the caller-mapped identity and report it. [P1] [P11]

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

The `native` profile can meet this without the installed service where the user manager delegates controllers. Measured on a systemd host (§14.4): inside a `Delegate=yes` user scope the supervisor created a child group, enabled the delegated controllers, set `pids.max` and `memory.max`, and started the workload directly in the group with `clone3(CLONE_INTO_CGROUP)`. The workload's first observed membership was the target group, the sixteenth task was refused, and freeze and kill were confirmed through `cgroup.events`. Two conditions belong in the contract. The supervisor must first obtain a scope of its own: the same steps from the caller's existing terminal scope failed with `EBUSY`, because other processes share that group, and no limit was applied. And the limits are a ceiling that the operator's own session could lift; they bound the workload, not the operator. Report which controllers were actually delegated. A missing controller makes the corresponding guarantee unavailable, never silently absent. Three further results shape the launcher (§14.5): it can obtain that scope for its running process with one `StartTransientUnit` call; a workspace or build directory on tmpfs counts against `memory.max`; and an out-of-memory kill is told from other kills by `memory.events`.

The pids controller counts tasks/threads. Host kernel work, delayed filesystem I/O, shared-device contention, and backing-store capacity may not map cleanly into one cgroup; qualify actual accounting on the chosen backing filesystem/devices.

Specify each resource as a quantity and a scope. `cpu.weight` expresses relative share and `cpu.max` a rate per period for covered scheduling classes. A total CPU-time promise requires its own accounting and stopping semantics. Device I/O rate, allocated storage bytes, inode count and retained output lifetime need separate limits. Charge staging, copy-up, helper queues and retained results to the appropriate pool. Record effective ceilings and the supported backing store.

Use a supervisor outside the workload's resource budget with reserved capacity for evidence and response. Resource exhaustion must not starve the very observer needed to report it. Keep cgroup management inaccessible to the workload except explicitly delegated nested limits within an immutable parent ceiling.

If concurrent runs share a promised capacity pool, enforce a common parent ceiling or synchronized reservations before admission. Size the separate supervisor/evidence reserve against the maximum admitted concurrency. Demonstrate this topology with two runs on the supported user-manager delegation. Where only per-run ceilings can be enforced, report that scope and refuse a required aggregate guarantee.

`cgroup.freeze` is asynchronous; confirm its state. `cgroup.kill` handles the selected subtree, not all historically related tasks already outside it. Use stable handles for positively identified outside descendants, and verify completion. Uninterruptible kernel waits and a compromised kernel preclude a universal kill deadline. [L7]

Background descendants belong to the command until closure. If the foreground command exits, close its registered delegated work and terminate remaining workload tasks according to policy; do not redefine them as unrelated because their PPID changed.

Tie the workload's lifetime to the supervisor in the kernel. `PR_SET_PDEATHSIG`, which Playpen uses today [P1], is cleared by credential changes and follows the creating thread, not the process. `clone3` with `CLONE_NEWPID`, `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, and `CLONE_AUTOREAP` kills the child when the pidfd is closed, including when the supervisor itself is killed; measured on Linux 7.2 (§14.4, §14.5). The combination is strict: the kernel rejected it without `CLONE_AUTOREAP`, with a non-zero exit signal, and, unprivileged, without `CLONE_NNP`. Because the child is auto-reaped, `waitpid` returns `ECHILD`; wait via `poll()` on the pidfd and take the exit status from `PIDFD_GET_INFO`. When the directly created task is the first process of a new PID namespace (`CLONE_NEWPID`), its death on pidfd close makes the kernel kill every process in that namespace, so descendants are covered even without a delegated cgroup (measured, §14.5); `cgroup.kill` remains required for cgroup-level accounting and any process outside that PID namespace. [L13] [L14]

### 7.6 Environment and terminal

Start strict profiles with an environment allowlist, synthetic HOME, private caches, explicit locale/PATH/toolchain configuration, and no ambient cloud/model/git credentials. Treat loader variables, language startup hooks, shell rc paths, proxy variables, agent sockets, and configuration search paths as capabilities.

Preserve byte-exact Unix argv/env values. Do not require valid UTF-8, leak secrets in public digests/logs, or use shell interpolation to launch helpers. If confidential values must be bound, use a private commitment with a defined key/salt policy; a public hash of a low-entropy secret may disclose it.

Use private PTYs for interactive strong profiles. Preserve tested signal/job-control behavior, prevent input injection into the caller's terminal, and treat terminal output as hostile. Logs escape control bytes. Interactive passthrough is an explicitly trusted display channel; do not claim it is inert text.

Declare stdio transport and capture requirements. Preserve independent byte streams for pipe-based machine protocols. In captured mode, drain stdout and stderr concurrently to bounded buffers or quota-controlled spools. Report observed byte count, retained range, digest scope, EOF, I/O error and truncation separately. Fix a drain deadline and an overflow action per consumer. An incomplete required transcript makes that consumer's evidence ineligible. For a shared PTY, record terminal mode and merged transcript semantics. Direct passthrough has no exact capture claim.

### 7.7 Kernel-mediated host helpers

Inventory effects induced through kernel or service helpers rather than a normal workload child: key upcalls, crash handlers, configured binary-format interpreters, and filesystem daemons. Their ancestry may not carry the workload's origin. A host helper's existence is not necessarily an escape, but its permitted effects and attribution must be part of the contract.

Do not rely on `RLIMIT_CORE=0` to suppress host crash processing: Linux ignores that limit for piped core dumps, and on the measured host the root handler still ran and journaled the crash with the limit at zero (§14.4). Nor is setting non-dumpable once a general solution across exec. Use the kernel's own recursion guard: when `core_pattern` is a pipe, a core limit of exactly 1 aborts the dump before the helper is started, and the same limit is below the minimum size of a file-pattern core. The launcher sets the soft and hard `RLIMIT_CORE` to 1 before release; an unprivileged workload cannot raise a hard limit, and the measured handler did not run. Read `core_pattern` at admission and bind its mode into the profile. A coredump-socket pattern (`@` or `@@`) is different. The kernel connects to the socket whatever the core limit is and skips only a non-dumpable task, a state an ordinary exec resets (measured on Linux 7.2, §14.5), and Landlock offers no opt-out, because it exempts the kernel's coredump socket lookup by design [L22]. Expect such hosts: systemd 262 ships a receiver for the protocol and enables it by preset [L23], although on the reference host, which runs 262, the service was inactive and the pattern was still a pipe. Keep the limit at 1 there as well. By source reading, that receiver takes the crashing process's own core limit and stores nothing when it is below one page [L24]; S13 confirms it against a live receiver. What then remains on a socket host is that crash metadata reaches a host daemon. In rootless `native`, report that disclosure and the receiver, and refuse only when the caller requires that no crash information reach a host service. In `observed-native`, refuse the connection in the kernel: the coredump connect passes the `unix_stream_connect` LSM hook in the crashing task's context with `PF_DUMPCORE` set, and a BPF LSM program that returned an error for enrolled origins blocked it in a guest (§14.5), so no host-wide receiver is needed. `PF_DUMPCORE` is an internal flag; requalify it per kernel. Record that a crash occurred from the pidfd's exit information (`PIDFD_INFO_EXIT`, decoded as a wait status) and not from its coredump information: the kernel records the latter only when a socket-mode dump runs or a pipe helper is started with a pidfd argument (`%F`), and never for a dump that the limit of 1 aborts, so under these controls it is normally absent. Do not change global crash policy silently. [L8] [L10] [L13] [L15]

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

A candidate simplification, partly tested (§14.5): when every writable location a run is given lives on a filesystem created for that run (the overlay with an upper filesystem of its own, private `/tmp`, private HOME), "outside the writable domain" becomes a comparison of the written file's superblock against a small per-run set, evaluated in the kernel without reconstructing a path. This would take path reconstruction out of the write-side predicate and make hard-link and rename aliases irrelevant to it. The test exposed a constraint. One copy-up open through the merged mount raised the `file_open` LSM hook four times under the workload's origin: on the merged file, twice on the upper file as a backing open, and once on the lower file for reading. A guard that allowed writes on the merged superblock alone made the copy-up fail with `EACCES`. The set must therefore include the upper layer's superblock, and that is sound only when the upper layer has a superblock of its own, since an upper directory on the operator's ordinary filesystem would put that whole filesystem in the writable set. A rootless launcher can create only a tmpfs for this; a disk-backed per-run filesystem, such as a loop image or a quota-bounded store, needs the installed service. Compare superblock identity and not the device number alone, because device numbers are reused across mounts. The predicate does not help reads or `live` grants. Complete S07 before relying on it.

### 8.2 Sticky origin, separate from current membership

Attach origin before initial untrusted exec. Preserve it through fork/thread creation, exec, credential changes, reparenting, cgroup movement, and namespace changes. Current containment is event context, never the sole predicate for collecting an event.

Durable identity includes host/observer boot identity, sensor epoch, task birth identity, host PID/TID, thread group, exec generation, relevant namespace identities/ownership, and cgroup object identity/lifetime. Origin comes from trusted enrollment, not an environment variable or process name.

Bind these to identifiers the kernel already guarantees instead of constructing them: the pidfs inode number of a held pidfd (not reused within a boot on 64-bit kernels); the cgroup ID, credentials, exit status, and coredump status returned by `PIDFD_GET_INFO`; the cgroup's kernfs ID; and `NS_GET_ID` for namespaces, since nsfs inode numbers can be recycled. All are within the product's kernel floor, and the pidfd calls were exercised without privilege on Linux 7.2 (§14.4). PID, TID, and start time remain display context. [L13]

Propagate origin in BPF task storage explicitly; do not assume automatic inheritance. Where BPF LSM is active, do it in `lsm/task_alloc` and keep a fork tracepoint as the second stage. `task_alloc` runs inside `copy_process()` before the child can run, and it can refuse: a program that returned `-ENOMEM` made `fork()` fail (measured on Linux 7.2, §14.5), so a child whose origin record cannot be allocated is never created, where a tracepoint could only count the failure while every inline guard keyed on the missing record failed open. It also covers workers the kernel creates on a task's behalf: an `io_uring` worker thread reached `task_alloc` and not `sched_process_fork`, which is raised only on the `kernel_clone()` path [L20]. Record the child's initial cgroup in the second stage, not in `task_alloc`. At that hook the child still points at the root cgroup set, because the kernel attaches it later in `copy_process()` (source reading [L20]; measured in S06, §14.13), and `bpf_get_current_cgroup_id()` in any fork hook names the parent's cgroup. `clone3(CLONE_INTO_CGROUP)` does not raise the cgroup-attach tracepoint (measured, §14.5), so a fork-stage read of the child's own cgroup (`child->cgroups->dfl_cgrp->kn->id` through CO-RE, an internal layout to requalify per kernel) is the only record of that placement. Prefer `task_newtask` for the second stage: it is raised inside `copy_process()` after the attachment, and therefore for `io_uring` workers too. The second stage is not guaranteed to run: on Linux 7.3 a tracing program can be skipped under preemption, counted only in the program's `recursion_misses` (§14.13). The sensor reads those counters, marks in task storage that the second stage ran, and reports each task without the mark from `lsm/task_free`; origin itself, set by an LSM program, is not affected. Do not silently evict live origin records through an LRU map. Without BPF LSM, propagation cannot refuse: capacity exhaustion, insertion failure, impossible parent relations, and missing mandatory subjects create attribution gaps and trigger the required response. [O2] [O16]

Handle nonleader exec, thread-group changes, PID namespace remapping, PID reuse, short-lived tasks, and enrollment races. Capture current credentials/capabilities when relevant; exec-time identity is not permanent. Tetragon's published threat model illustrates the importance of validating these semantics. [O1]

Tag trusted helpers separately. A helper associated with a run has a declared effect set; a shared broker must not attribute every unrelated client's operation to that run. No management request may launder an existing workload's origin by relaunching it under a clean run ID.

### 8.3 Candidate sensor matrix

This is a qualification agenda. A hook name does not establish coverage, correct object identity, or successful outcome.

| Effect family | Candidate evidence | Critical qualification cases |
|---|---|---|
| Task lifetime | `lsm/task_alloc` (propagation that can refuse; also reached by `io_uring` workers), `task_newtask` or `sched_process_fork` (the child's initial cgroup, audit), `sched_process_exec`, `sched_process_exit`; task storage; trusted launch pidfd | Fast fork-exit, threads, `io_uring` workers, the initial cgroup of a `CLONE_INTO_CGROUP` child, refused allocation, reparent, nonleader exec, PID reuse, missed creation. |
| Cgroup departure | Cgroup attachment events, stable task state, protected management records | Move out/back, migration during fork, delegation, task outside at kill. |
| Namespace departure | Qualified function/LSM/syscall-return observations plus resulting namespace object | `setns`, `unshare`, clone variants, namespace FD acquisition, allowed nesting versus host join. |
| Authority changes | Credential commit/exec observations and per-event context | Per-thread changes, file capabilities, namespace root versus host authority, key/helper side effects. |
| File authority | LSM file/path/inode/mapping hooks; object and FD create/dup/transfer records | Existing FDs, SCM_RIGHTS, pidfd_getfd, aliases, rename/unlink, hard links, shared file tables. |
| File effects (write and read) | Coverage of every path that changes file content or metadata. Prefer LSM hooks, whose placement the kernel maintains: `file_permission`, `file_truncate`, `mmap_file`, and the path and inode hooks for unlink, rename, link, mode, and attribute changes. Add function-exit probes only where a completion result is needed and no stable hook exists; the candidates that attached on 7.2 (§14.5) are `vfs_write`, `vfs_writev`, `vfs_copy_file_range`, `do_splice`, and `do_truncate`, all internal symbols. Read confidentiality through `file_open` and `file_permission` against a declared read policy. Mapped-write coverage or a declared restricted contract. | `write`, `writev`/`pwritev2`, `copy_file_range`, `splice`/`sendfile`, `truncate`/`ftruncate`/`fallocate`, `mmap` stores, `io_uring` and AIO writes (six of seven tested paths never reached the `vfs_write` probe, §14.5), reads of files outside policy, ENOSPC/EIO, and the cost of host-wide probes. |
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

A connected Unix socket's initial credentials (`SO_PEERCRED`, `SO_PEERPIDFD`) may not identify the current sender after FD transfer. Enable `SO_PASSPIDFD` and `SO_PASSCRED` on broker sockets and take both on every message: `SCM_PIDFD` for a process-instance identity that survives exit (its pidfs inode number and cgroup ID stayed readable after the sender was reaped), and `SCM_CREDENTIALS` for the sender's UID and GID at send time, because `PIDFD_GET_INFO` no longer reports credentials for a reaped task and the fields read as zero unless the returned mask is checked (measured, §14.5). Bound the descriptors this adds per message. Specify permitted delegation. Test sender exit and PID reuse before request handling, transferred connected sockets, thread semantics, and queued messages. Bind authority to a protected channel and operation, not just a bearer string or a reused numeric PID. [L13] [L18]

Unregistered service exposure creates an attribution limitation. Temporal proximity alone is not causal proof. Strong profiles reject raw host Docker/systemd/browser/session-bus sockets and unmediated host-watched output.

### 8.7 Reuse sensors, own the evidence contract

Build the minimal Playpen-owned sensor first and use Tetragon as the differential reference, not the other way round. The fixture in §14.4 needed four programs and about a hundred lines of BPF to attribute one completed `write(2)` across cgroup departure and reparenting. That shows the mechanism, not the coverage: in §14.5, `writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, a store through a shared mapping, and an `io_uring` write each changed a file without reaching the `vfs_write` probe. Size the sensor by the hook inventory of §8.3, including the read side, since a workload that may print or send data needs only an unauthorized read to disclose a secret. Evaluate policy in two tiers. The kernel cannot evaluate `P_authorized` in general: path reconstruction in BPF is bounded, relative to a mount namespace, and unreliable for unlinked and stacked files. So the reference interpreter of §8.1, never the enforcement compiler, emits a small exact predicate over kernel identities (per-run superblock, mount, and inode sets, address and port rules, socket families, cgroup IDs) for inline refusal and filtering, and the userspace evaluator makes the full decision and keeps what it cannot decide as unknown. Test the tiers against each other: on a class that claims inline refusal, the in-kernel tier must never allow what the full policy denies. Probes on hot kernel functions run for every process on the host, so attach them only while an observed run is active, and measure their cost on unrelated work in S07 and S20. The contract in §8.2–§8.4 (sticky task-storage origin, explicit fork propagation, completion stage, non-evicting maps, loss counters outside the ring) is exactly where the general-purpose tools made other choices: as documented upstream on 2026-11-28, Tetragon keys process state by thread-group ID in a bounded hash map and records credentials at exec time for the main thread only, Falco is syscall-centric and detection-only, and Tracee's last release was in November 2025. Evaluate identity, semantic stage, losses, throttling, and host support against them; local command protection must not require Kubernetes.

The likely endpoint is a small Playpen-owned origin/health/event contract with reviewed kernel objects and optional external-tool adapters. Consume every relevant loss stage, including context/cache/export failures. An external security product emitting an alert does not establish Playpen's assurance. [O1] [O5] [O5b] [O5c] [O5d] [O6]

Provenance anomaly research offers possible later enrichment. [O12] Under this plan's evidence model, anomaly silence cannot establish clean containment, replace deterministic violations, or be required to recognize known unauthorized effects.

### 8.8 The observer is also a second enforcement layer

Detection that reports after the fact has a window: the data is read or the packet is sent before any response runs, and a kill signal does not undo an operation already in flight (§9.5; upstream sensor documentation states the same limit [O14]). Where the observer's hook runs before the operation and can return an error, use it: evaluate `P_authorized` for enrolled origins in the hook and refuse. The fixture in §14.4 did this from a BPF LSM `file_open` program keyed by the same task-storage origin that drives attribution.

Inline refusal and enforcement-divergence detection are separate properties and must not be conflated. LSM hooks run in `/sys/kernel/security/lsm` order and short-circuit on the first refusal (measured on Arch in §14.5: a Landlock-denied open never reached BPF `lsm/file_open`), while `lsm/socket_connect` always runs before the `nftables` output hook on every Linux host. When BPF refuses inline before a primary boundary runs, as it does for files on a host whose list places `bpf` before `landlock` (reported for Fedora; not checked here) and for `nftables` on every host, the primary boundary never executes and the completion probe never fires, so inline refusal cannot prove that the primary boundary would have allowed the operation.

Report four distinct outcomes instead of three:

| Outcome | Meaning | Finding |
|---|---|---|
| Primary boundary refuses before observer hook | Normal prevention (e.g., seccomp, mount absence, or Landlock when `landlock` precedes `bpf`). | Blocked attempt. |
| Observer refuses inline, primary boundary strictly preceded it | Primary boundary (e.g., Landlock on a `landlock,...,bpf` host) allowed an out-of-policy operation that the observer stopped. | **Enforcement divergence**: a defect in `P_compiled` or `B_installed`. Fails qualification like an escape. |
| Observer refuses inline, primary boundary runs later or order unproven | Defense-in-depth refusal (e.g., `bpf` precedes `landlock`, or `lsm/socket_connect` before `nftables`). | **Observer inline denial**: operation prevented; does not prove primary-boundary divergence. |
| Completion observed outside policy | The effect happened. | Successful violation; respond per §9.5. |

Keep the completion-stage probe even where an inline refusal exists: the refusal shows what was stopped, not that nothing else got through. In qualification (and for divergence testing on hosts where `bpf` precedes `landlock` or for `nftables`), run a fixture mode with inline observer refusal disabled so any primary-boundary defect reaches the completion probe and triggers both positive-control detection and divergence failure.

Constraints to design for from the start:

- **Hook availability is a per-host fact.** A BPF LSM program can attach without error and never run when `bpf` is not in the active LSM list; check `/sys/kernel/security/lsm` at admission, not attachment success. It was active on the measured host. Distribution defaults differ, and at least one major distribution has shipped release kernels without it [O15].
- **Hook order is a per-host fact.** Record `/sys/kernel/security/lsm` order at admission and bind per-hook ordering into `coverage.json`. Classify an inline refusal as `enforcement_divergence` only for hooks where the primary boundary is guaranteed to have run first; otherwise classify it as `observer_inline_denial` and verify primary-boundary parity via observe-only qualification runs.
- **Some paths have no pre-operation hook.** By source reading of the 7.2-era kernels: stores through an existing shared mapping reach no security hook after `mmap`/`mprotect`; namespace joins and cgroup moves have no LSM hook. Placement by `clone3(CLONE_INTO_CGROUP)` does not raise the cgroup-attach tracepoint (measured since, §14.5) and must be read at fork (§8.2). These stay detect-only, or the primary boundary denies the operation. S06 and S07 confirm each one.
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

When no violation is observed and all required evidence is available, use `no_violation_observed` with scope/assumptions. Never call this `proven_safe`. Add a report field when a named reader branches on it; the digest fields above are parked with the receipt.

### 9.2 End-to-end loss accounting

Account for hook availability, label lookup/insertion, object correlation, ring allocation, decoding, queues, persistence, indexing, export, and witness acknowledgement. BPF reservations can fail without blocking; putting a loss event into the same full ring is insufficient. Maintain separate counters/latches and protected health observations. [O13]

Require source epochs/sequences, monotonic time and wall-clock mapping, counter reset/wrap detection, non-evicting lineage budgets, emergency health state, and workload backpressure. Do not infer a total causal order merely from timestamps.

Scope loss to the narrowest set justified by independent evidence. If a missing fork, origin-map failure, shared-ring overflow, or restart prevents assigning the loss to a run, mark every potentially affected overlapping run incomplete. Missing origin information cannot retrospectively prove that a run was unaffected. Recovery starts a new qualified interval; it does not repair the old one.

Durably register an unfinished run before release. At stop, close admission to new work, account for outstanding tasks and transactions, then establish a final fence for each required producer and epoch. A fence identifies the last obligation and out-of-band loss generation through that cut, including work already in flight. For a shared source, qualify a per-run or epoch barrier that can account for overlapping runs. An unprovable cut or timed-out source leaves coverage incomplete.

Advance the durable watermark only through a contiguous sequence of stored records or explicit gaps. Record every required fence and reconciled loss state in a durable closure transaction, and persist or independently reconcile any mandatory witness acknowledgement before confirming verified closure. Retire the unfinished marker afterwards. Recovery accepts an already durable closure idempotently and preserves unresolved intervals across epochs.

Required observation loss prevents new privileged/broker operations and initiates configured isolation. A qualified kernel/perimeter health lease can bound selected effects after userspace failure; it does not make every kernel or scheduling failure observable.

### 9.3 Journal and privacy

Store a bounded framed authoritative journal outside the workload, with versioned canonical encoding, sequence, checksums, and hash-linked or Merkle checkpoints. Keep raw records separate from derived findings so replay cannot rewrite evidence.

Protect descriptors, parents, ownership, and continuity. Handle replacement, disk full, truncation, fsync errors, partial writes, supervisor death, and journal rotation. Preserve existing Playpen report protections. [P8]

Document the crash model per store. For file-backed storage, sync the new data and affected directory entries at publication, rotation and marker transitions, or use a store with equivalent transactional durability. A sink error after namespace publication is a durability-unknown outcome until reconciled. Keep this journal separate from the best-effort v1 delivery path.

Collect necessary metadata by default. Argv, environment, paths, payloads, and contents may contain secrets. Separate private evidence from redacted reports and define access/retention/quotas. Public hashes of low-entropy secrets can leak them. An optional UI stream may fail independently; its delivery is not journal durability.

### 9.4 Independent witness and attestation

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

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

On service restart, reconcile unfinished runs and resources. Preserve unknown intervals. UID (including rootless subordinate-ID slot locks from §7.2), cgroup, namespace, workspace, socket, and VM reuse must wait for verified revocation, task termination, and workspace reaping; stale identifiers must not acquire authority over a new run, and an unverified-closure run must quarantine its UID slot until reconciled or rebooted. A reboot creates a new boot identity. A previous run lacking the durable closure evidence required by its profile remains incomplete; reboot does not invent an ending for it. Locally durable closure remains sufficient for profiles that did not require an external witness.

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
- Explicit executable bits, with set-user-ID and set-group-ID bits and `security.capability` attributes always removed (§7.1); ownership, xattrs, timestamps, sparse extents, duplicate names, case-folding, and non-UTF8 handling.
- Bounded copies, conflict detection against concurrent user edits, and atomic replacement where applicable.
- Recorded provenance and deliberate handling of hooks, IDE tasks, shell startup files, package scripts, and shared caches.

For the first handoff, retain an immutable bounded artifact outside the workload or publish a complete staged bundle at a fresh name in an approved directory. Qualify same-filesystem `renameat2(RENAME_NOREPLACE)` or an equivalent conditional create. An occupied name is a conflict and both versions survive. An unsupported operation or cross-filesystem staging requires safe destination-local restaging or explicit refusal. Record the transaction identity and publication/durability state for retry.

In-place edits and deletions require a destination-native compare-and-swap on the expected version or coordination with every writer. A prior hash or stat followed by plain rename cannot supply that promise. Where such coordination is unavailable, return the staged result and a proposed change for the operator. Test an intervening editor save, concurrent creates, a changed destination directory, and crash on each publication boundary.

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

Build this slice early, and build it rootless first. Measured without host privilege (§14.4): Firecracker 1.18.0 started with an empty capability set inside the kind of user and network namespace Playpen's supervisor already creates; the TAP device and an nftables forward chain with a drop policy sat outside the guest and outside the VMM's authority; an approved destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted; and the guest reached its init process about 0.6 to 0.7 seconds after launch. The existing grant model, pass, and report machinery can therefore serve as the hostile backend's network gate, and no second network subsystem is needed. The installed ruleset cannot be reused as it stands: today's compiler puts the grants and the refusal accounting on the `output` hook and leaves `forward` empty with a drop policy, and the independent readback expects exactly that, so the backend needs its own compiled topology and readback for forwarded guest traffic. [P12] [P13]

What that measurement does not cover, the slice must. The upstream jailer runs as root (it creates device nodes and host cgroups), so a rootless launcher supplies its own confinement for the VMM process: private mount view, PID namespace, delegated cgroup, Landlock, and the VMM's built-in seccomp filters. Firecracker offers TAP networking only and no shared filesystem, so toolchains enter as read-only block images. Three constraints need a decision in the reduced S16. **Access to `/dev/kvm`.** A VMM under a subordinate ID with no supplementary groups can open `/dev/kvm` only where it is world-accessible. That is systemd's default (`0666`) [B14], what CentOS Stream 10 builds with [B16], and what the reference Arch host has; Ubuntu builds with `0660` and group `kvm` [B15]; Debian and Fedora were not checked. Firecracker opens the device by path and accepts no inherited descriptor for it (confirmed for 1.18.0 in §14.18). On a group-restricted host the choices are a caller-mapped VMM confined by an empty mount view, Landlock, and seccomp; a VMM that accepts an inherited KVM descriptor; or device access provisioned by the installed service. **TAP persistence.** A process that may attach to a persistent TAP device may also clear its persistence with `TUNSETPERSIST`, which has no capability check of its own [L19], and the device is removed when the descriptor closes; a subordinate-ID process with no capabilities did exactly that in a guest (§14.5). The effect is that the guest loses its own network; it does not pass the filter. Deny the ioctl in the VMM's seccomp filter, or use a VMM that takes the TAP as an inherited descriptor so that the device is never attachable by name from inside the jail. **Host kernel.** Upstream validates host kernels 5.10, 6.1, and 6.18 only, which excludes every kernel at Playpen's provisional floor (§21); record that as an accepted, tested deviation or give this backend its own floor (S02). Run the VMM under a subordinate-ID identity (§7.2) where the device permits: it needs none of the operator's files. [B6] [B11] [L19]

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
- Host-filtered TAP with backend-specific compilation and independent readback for guest ingress to the gateway, forwarded egress/replies, and local helper output. Bind counters to direction, interface and run. Preserve cut, expiry and first-drop semantics on the paths for which they are claimed. Treat inbound, host metadata and management destinations explicitly. Keep Firecracker MMDS disabled on every guest interface unless separately admitted.
- Dedicated bounded control/stdio/artifact broker. VSOCK is an explicit non-IP channel.
- Bounded hostile serial/log streams and separate guest/host evidence trust states.
- Verified VMM/task/network/broker/disk/evidence cleanup.

The host never directly parses a guest filesystem with its kernel merely for export. Disable checkpoint/restore initially; snapshots introduce stale identities, secrets, leases, entropy, device state, and replay obligations. Any later restore must issue fresh run identities, nonces, capabilities, deadlines, and observer/witness epochs; an old lease must never be resurrected.

Before promoting the rootless preview to a production hostile profile, compare the effective VMM identity, filesystem/device/FD set, process and resource controls, management socket, per-thread seccomp and helper lifetime with the pinned upstream jailer deployment. Record the disposition and owner for each difference. Qualify any host kernel work outside the VMM cgroup within the claimed resource scope. If an essential constraint is unavailable, keep the result experimental or qualify the installed-worker configuration. [B13]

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

`doctor --inventory` is a proposed read-only discovery mode. The inspected existing `doctor` runs active mechanism checks and can auto-load the `vsock` module; preserve an explicit distinction between passive inventory and active probes with declared side effects. [P9] `plan` describes requested semantics, concrete required features, available implementation, estimated authority, and explicit refusals. `run` admits exactly the approved contract. `explain` connects a finding to evidence and coverage; it must not invent evidence from human-readable logs. `qualify` names the exact binary it exercised, not just a profile name.

Keep `network-only` available while introducing explicit stronger modes. Preserve existing launch/pass behavior and report v1 readers during a documented transition. A new major/default decision can make a qualified confined profile the default; it must be announced, tested against the compatibility corpus, and never fall back to unrestricted execution when prerequisites are missing.

### 13.2 Typed request, admission, and receipt

*The receipt, its verifier, and the authenticated envelope are parked ("Parked work" under "Read this first"). The request, contract, and prepared-launch artifacts are not.*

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

Specify `verify_receipt(envelope, expected_invocation, trust_policy)`. The consumer retains the expected invocation challenge and approved input/policy identities before dispatch. The issuer binds those values, its server run ID, report type/version, producer class, achieved guarantees, qualification identity, evidence root, closure, and required output subjects with their roles, lengths, completeness and digests. Private commitments stay in the authorized evidence domain.

Protect portable receipts with an authenticated envelope over the exact payload bytes and type, using a trust root and issuer permissions supplied outside the envelope. An authenticated live channel may suffice for its declared local use. `self_diagnostics` has its own issuer/trust class. The verifier checks the expected bindings and required claim rows, missing evidence, trust reclassifications and unresolved closure. Report historical signature validity separately from current eligibility. A redacted display carries a reference to its source and the scope of its own verification.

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
| Rootless microVM | Firecracker 1.18.0 with an empty capability set inside a user and network namespace: the guest reached init about 0.6 to 0.7 s after launch; an approved TCP destination was reached and independently confirmed; unapproved TCP and UDP were dropped and counted outside the guest; the VMM could not delete the TAP via netlink (`ip link del`) or change the filter (see §14.5 for `TUNSETPERSIST`). | The hostile backend's network gate composes with the existing firewall without an installed service (§11.1). |
| Observer positive control | In a KVM guest booted from the host's kernel image: an enrolled task's descendant left its cgroup, was reparented, completed a write to an out-of-policy file, and returned. The observer attributed the completed write to the run, with the writer's cgroup at the time of the effect; an unenrolled writer was not attributed; loss counters stayed zero. With the same policy enforced from a BPF LSM hook, the open was refused inline. | S05's central question has a first positive answer for one write path. Mapped writes, io_uring, splice, loss injection, and tamper resistance remain untested. |
| Launch baseline | `playpen run --no-network -- /usr/bin/true`: median 23.7 ms, p95 28.4 ms over 30 runs, against 0.3 ms bare. | §19.3 has a baseline. |
| Source register | 79 of 79 third-party URLs in Appendix A returned HTTP 200. All 33 cited Ward paths exist at the pinned revision, which equals the local tree's head. | S01's revision comparison is done for Ward; the call-site manifest is not. |

### 14.5 Third run: composition and observer-boundary probes

Review 2 ran six probe programs on 2026-11-28 against the same 7.2.8 kernel: the socket-credential and pidfd checks as an ordinary process, and the BPF, namespace, coredump, overlay, TAP, and `pasta` probes inside disposable KVM guests with no network interface and no host filesystem share. Sources and captured outputs are in **`sandbox-plan.review.2.spikes.zip`**. Before its changes were adopted, the results that decide design were checked again: namespace and `pasta` behavior on the host without privilege, the ID-mapped overlay in a 7.3.5 guest, and the kernel and systemd sources for the rest. Scripts, outputs, and the source lines read are in **`sandbox-plan.disposition.checks.zip`**. A result marked *recheck* comes from that second pass; where it contradicts the first, the row says so.

| Probe | Observed result | Consequence |
|---|---|---|
| Coredump modes and pidfd coredump information | Across file, pipe, `@`, and `@@` patterns, a guest reported coredump information on the pidfd only when a socket-mode dump ran, and never when a core limit of 1 aborted the dump. Under `@` and `@@` the listener received a connection with the limit at 0 and at 1; only a non-dumpable task was skipped. *Recheck, source:* the kernel also records the information in pipe mode when the pattern passes a pidfd (`%F`, as the reference host's does) and the helper is started, and the socket path has no limit check. | §7.7 reads crashes from `PIDFD_INFO_EXIT` and treats socket-pattern hosts explicitly. |
| Coredump socket receivers | *Recheck.* The reference host runs systemd 262, which ships the socket receiver and its registration unit and enables them by preset; the service was inactive and `core_pattern` was still a pipe. By source reading, the receiver takes the crashing process's own core limit and stores nothing below one page, and Landlock exempts the coredump socket lookup. Not run against a live receiver. | Keep the limit at 1 on every host. What remains on a socket host is crash metadata reaching a host daemon (§7.7, S13). |
| BPF LSM refusal of a coredump socket connection | An enrolled task crashing under an `@@` pattern reached `lsm/unix_stream_connect` with `PF_DUMPCORE` set; returning an error blocked the connection. | `observed-native` can stop socket-mode dumps in the kernel without a host receiver (§7.7). |
| PID namespace held by an autokill pidfd | `clone3` with `CLONE_NEWPID`, `CLONE_PIDFD`, `CLONE_PIDFD_AUTOKILL`, `CLONE_NNP`, and `CLONE_AUTOREAP` succeeded; killing the supervisor killed the namespace's first process and a sleeping grandchild. | One held pidfd takes down the whole PID namespace on supervisor death, without a delegated cgroup (§7.5). |
| Empty mount namespace | `unshare` with `CLONE_NEWUSER` and `UNSHARE_EMPTY_MNTNS` succeeded without privilege, left a root with no entries, and accepted a fresh tmpfs through `fsopen`, `fsmount`, and `move_mount`. | A Linux 7.1 alternative to cloning the host mount tree, for S03 (§6.1). |
| Child placed by `CLONE_INTO_CGROUP` | The clone raised `lsm/task_alloc` and `sched_process_fork` once each and the cgroup-attach tracepoint not at all. *Recheck, source:* at `task_alloc` the child's cgroup pointer is still the root set; the kernel attaches the child later in `copy_process`, before the fork tracepoints. Unmeasured. | The observer reads the child's own cgroup at a fork tracepoint, not in `task_alloc` and not from the current task (§8.2, S06). |
| Refusal in `task_alloc`; `io_uring` workers | Returning `-ENOMEM` from `lsm/task_alloc` made `fork()` fail with that error. An `io_uring` write that needed a worker thread raised `task_alloc` and `file_permission`, but neither `sched_process_fork` nor the `vfs_write` exit probe. *Recheck, source:* worker threads are created through `copy_process` directly; `sched_process_fork` is raised only in `kernel_clone`, and `task_newtask` in `copy_process`. | Propagate origin in `task_alloc`, where creation can be refused, and use `task_newtask` for the second stage (§8.2, §8.3). |
| File-write paths other than `write(2)` | On one sentinel file whose final contents were checked on disk, `writev`, `pwritev2`, `copy_file_range`, `splice`, `ftruncate`, and a store through a shared mapping never reached the `vfs_write` exit probe. Probes on `vfs_writev`, `vfs_copy_file_range`, `do_splice`, `do_truncate`, and `lsm/mmap_file` attached and saw their paths. Not repeated. | One hook sees one of seven write paths. The sensor is sized by the inventory in §8.3 (§8.7, S07). |
| Overlay copy-up under BPF LSM | One copy-up open raised `lsm/file_open` four times under the workload's origin: on the merged file, twice on the upper file as a backing open, and once on the lower file for reading. A guard that allowed writes on the merged superblock alone failed the copy-up with `EACCES`. Not repeated. | The superblock predicate of §8.1 must admit the upper layer's superblock, which must therefore be the run's own. |
| Set-user-ID file through the ID-mapped view | *Recheck, 7.3.5 guest.* The workload created a file through the view and set mode `04755`; the upper layer held it as owned by the operator, mode `4755`. A third host user who executed it through the run's mounts kept their own effective UID. After a copy to a host filesystem with owner and mode preserved, the same user got the operator's. On 7.2.8 the view was refused, as in §14.4. Review 2 had inferred the first of these from a 7.2 overlay without ID mapping. | Strip set-user-ID, set-group-ID, and file capabilities at promotion, and keep the upper layer off host-reachable paths; `nosuid` mounts are a second layer (§7.1, §10.4). |
| Hard link through the ID-mapped view | *Recheck, 7.3.5 guest.* The workload read a hard link inside the tree whose target was an operator-only file outside it. Without the mapping, on both kernels, the read was refused. | The mapped view reads as the operator for every inode in the tree (§7.1). |
| Landlock ahead of BPF LSM | On the reference host, where `landlock` precedes `bpf`, an open that Landlock refused never reached `lsm/file_open`. | Hook order decides what an inline refusal proves (§8.8). |
| Joining a network namespace from a sibling user namespace | *Recheck, host.* `setns` into a network namespace owned by another user namespace returned `EPERM` from a sibling user namespace, whether caller-mapped or mapped onto subordinate IDs, and from the plain caller. It succeeded after joining the owning user namespace. | The split arrangement review 2 proposed cannot be built. §7.4 uses one user namespace. |
| `pasta` and the ID map | *Recheck, host, with Playpen's option list. This supersedes the guest result, in which every run printed the same no-route message.* `pasta` attached (exit 0, address configured) to a namespace mapped `0 -> operator`, to one mapped `0 -> operator` with the subordinate range above it, and to one mapped `0 -> subordinate range` with the operator above it while the target process still ran as the operator. It failed (`netns dir open: Permission denied`) when the target process ran as a subordinate ID, and attached there too with `--no-netns-quit`. | What decides is the host UID of the process `pasta` is pointed at, not the map (§7.4). |
| Subordinate-ID workload in an operator-rooted namespace | *Recheck, host.* In the namespace mapped `0 -> operator` with the subordinate range above it, a process switched to an inner ID with its supplementary groups cleared, no capabilities, and `no_new_privs` appeared on the host as UID 100999, saw the configured interface, and was refused a link change, a ruleset listing, and an operator-only file. Under a single-ID map the same attempt to clear groups was refused. | The arrangement of §7.4 and the group handling of §7.2. The ID-mapped overlay under this map is measured below. |
| TAP persistence | A subordinate-ID process with no capabilities attached to a persistent TAP device and cleared its persistence with `TUNSETPERSIST`; the device was gone after close. *Recheck, source:* that ioctl has no capability check beyond the right to attach. | Corrects §14.4, which tested removal through netlink only (§11.1). |
| Peer pidfd after the peer is reaped | After the sender had exited and been reaped, `SO_PEERPIDFD` and `SCM_PIDFD` still returned a pidfd with its pidfs inode, cgroup ID, and exit status; credentials were no longer reported. *Recheck, source:* this dates from Linux 6.16, and a task-storage lookup by the pidfd of an exited task finds no entry. | Pair `SCM_PIDFD` with `SCM_CREDENTIALS`, and refuse on any origin lookup failure except `ENOENT` for a sender still live (§4.1, §8.6, §14.15). |
| Real toolchain as a subordinate-ID workload | *Added 2026-11-28, host, Linux 7.2.8; the scripts were in `docs/native-slice-prototype/`, deleted once the acceptance test of §19.1 replaced them (bn-284; last in commit `bd2aea0`).* A shell prototype ran the proposed launch sequence: the operator-rooted user namespace made through `newuidmap`, private mount and PID namespaces, an empty network namespace, a root built on a tmpfs and entered with `pivot_root`, and a workload at inner UID 1000 with no capabilities, under a Landlock rule set and the seccomp baseline of §7.3, inside a delegated cgroup. The root held `/usr` read-only, a two-line `passwd` and `group`, five device nodes bound from the host, `/dev/shm`, a new `/proc`, `/tmp`, the tree as a copy owned by the workload, and the operator's cargo registry, git dependencies, and rustup toolchains read-only. Nothing came from the host's `/etc`, and there was no `/sys`. `cargo test --offline --locked` built 67 crates, one of them a git dependency, and passed the crate's unit tests and one integration suite (195 of 195). The operator's unconfined run on an identical copy gave the same counts. Each took about 9 s, and the two were within 0.4 s of each other in two pairs of runs. `git` worked in the copy. It refused a read-only bind of the operator's checkout as unsafe ("dubious ownership") until `safe.directory` was set in the workload's environment. Not covered: Playpen's own launcher, the network gate, a second ecosystem, a terminal, and the suites that create namespaces or need a network. | The sequence of §7.1–§7.5 carries a real build over a `copy` workspace, and the minimal root needs nothing from the host's `/etc`. The launcher sets `safe.directory` for a read-only tree that stays owned by the operator. |
| ID-mapped overlay under the operator-rooted map | *Added 2026-11-28, guests on 7.2.8 and 7.3.5; `docs/idmapped-overlay-prototype/`.* With the map of §7.4 (`0 -> operator`, subordinate IDs from 1) and a view that presents the operator's files as the workload's, the result matched the earlier one under the opposite map. On 7.3.5 the workload read `0600` files, entered `0700` directories, and modified, created, and deleted through the view, and what it wrote was owned by the operator on the host. On 7.2.8 the mapping was refused with `EINVAL` and the workload could write nothing. The set-user-ID and hard-link results above repeated. | The overlay workspace of §7.1 works with the arrangement of §7.4 on Linux 7.3. Only a guest was used. |
| Launch layers against their controls | *Added 2026-11-28, host.* One probe binary ran as the workload four times: with no optional layer, with Landlock alone, with the seccomp filter alone, and with every layer. In every run it saw two processes and no operator's home, could neither read the supervisor stage's environment nor signal it, and was refused writes to the root, `/usr`, the registry, and the operator's checkout. With no layer it created a nested user and mount namespace and mounted a tmpfs there, opened `AF_VSOCK`, `AF_ALG`, and audit-netlink sockets, and wrote to a world-writable directory outside the granted set. Landlock alone refused that write, that mount, and listing `/`, but not the nested user namespace or the sockets. The filter alone refused the namespace and the sockets and returned `ENOSYS` for `clone3`; thread creation still worked. | The seccomp filter is what keeps a capability-less workload from gaining capabilities in a user namespace of its own, so `native` does not ship without it. A Landlock rule cannot grant the listing of `/` alone; the profile leaves it refused. |
| A scope for a running launcher | *Added 2026-11-28, host, systemd 262.* One `StartTransientUnit` call on the user bus, naming the caller's own PID with `Delegate=yes`, moved the running process into a new scope within about 50 ms of returning, with `cpuset cpu io memory pids` delegated. No re-execution was needed. In that scope the build above peaked at 1.44 GB under a 12 GB `memory.max`, and at 258 tasks. About 0.93 GB of the peak was the tmpfs that held the workspace copy and the build output. Under a 256 MB limit a workload set to touch 1 GB was killed, and `memory.events` recorded one `oom_kill`. After `SIGKILL` of the launcher while the workload held processes, the group was empty at the first check, at most half a second later; the prototype relied on a parent-death signal and the PID namespace, not on the pidfd of §7.5. With no bus address the call failed at once. | The launcher asks the user manager for a scope of its own at admission (§7.5). A workspace or build directory on tmpfs counts against `memory.max`: keep the copy on disk, or count it in the limit. Report an out-of-memory kill from `memory.events`, not from the exit status. |
| `newuidmap` and the launcher's state | *Added 2026-11-28, host.* A process that called `unshare(CLONE_NEWUSER)` itself, as Playpen does, received the two-range map from a helper it had forked before the call, and then dropped to inner UID 1000 with no supplementary groups. The mapping failed in four states: the launcher already had `no_new_privs` (`Could not set caps`; the helper's file capability is not granted); the launcher was not dumpable (`open of uid_map failed`); the helper was forked after the call; and the launcher already ran inside a single-ID user namespace. Setting `no_new_privs` after the helper was forked did no harm. | Subordinate-ID is available only to a launcher that starts without `no_new_privs`, outside a single-ID namespace, and maps before it gives up dumpability (§7.2). Playpen's present launch writes `setgroups deny` and a one-line map; this path does neither. |
| What a subordinate-ID workload leaves behind | *Added 2026-11-28, host.* A tree created for the workload's ID appeared to the operator as owned by UID 100999. The operator's own `rm` was refused. The same removal from inside the mapped namespace succeeded. | Cleanup, crash recovery, and handing results back run inside the mapped namespace (§7.2). |
| A second Rust workspace | *Added 2026-11-29, host, Linux 7.2.8.* The prototype ran `cargo test --offline` on the bones workspace (seven crates, 369 compiled) with every layer. As the prototype stood, the build stopped within a second: `rustc` was refused a source file in the read-only registry. Of the 138,607 files extracted there, 20, in three crates, have mode `0640` as packed in their archives; the operator can read them and a subordinate ID cannot. With readable copies of those three crates bound over the originals by the supervisor stage, the build stopped at a build script that downloads a prebuilt ONNX Runtime unless it finds one under `~/.cache`; name resolution failed in the empty network namespace. With that cache directory bound read-only as well, the run passed 2,544 tests and ignored 9, across 47 test binaries. The operator's unconfined run on an identical copy gave the same result for every binary. Each took about a minute: 61 s and 64 s confined, 70 s and 71 s unconfined, with the unconfined run first in both pairs. The confined run peaked at 6.8 GB under a 12 GB `memory.max`, of which 5.6 GB was the tmpfs that held the copy and the build output. Playpen's own tests had met neither obstacle. | The operator's dependency caches are not all readable by another ID: the launcher finds what the workload's ID cannot read and supplies it, or refuses and names it (§7.1). "Dependencies already present" includes build-time download caches outside the package manager's own, so the operator can grant a further read-only path (§7.1). bones is the acceptance workload of §19.1. |
| Python and bun workloads; a toolchain directory at another path | *Added 2026-11-29, host.* Two more of the operator's projects ran with every layer. Their dependencies were already installed in the tree. Their toolchains (Python 3.12.9, uv, bun 1.4.0) live in a version manager's directory under the operator's home, which was bound read-only. `bun test` in ysaw passed 55 of 55, as it did unconfined. forge's Python suite (`mise exec -- python -m unittest`, 138 tests) passed as it did unconfined when that directory appeared at its host path and `MISE_DATA_DIR` named it, the workload's home being private. Bound under the workload's private home instead, three things went wrong. The interpreter the project pins was replaced, with no message, by the system's 3.14.7: the version manager's `bin/python` is a link to an absolute path, it dangled, and the lookup went on to `/usr/bin`. All 138 tests still passed. The project's virtual environment did not start, because its interpreter link is absolute too. And `uv run --offline` deleted that environment to rebuild it, then failed for want of its package cache. bun, whose install holds no absolute link, ran from either path. Neither suite used Node itself or a terminal, and neither compiled anything. | Bind a toolchain directory at its host path (§7.1). Cargo and rustup could move only because environment variables locate them. An equal test count does not show that the intended toolchain ran, so the acceptance test checks which one did (§19.1). |
| Distribution and release facts | *Recheck, upstream sources, 2026-11-28.* `/dev/kvm` is `0666` by systemd's default and in CentOS Stream 10's build, and `0660` in Ubuntu's; Debian and Fedora were not checked. Rootless Podman maps container root to the operator's own UID and container UIDs from 1 onto the subordinate range. kernel.org listed 7.4-rc4 as mainline, 7.3.6 as stable, and 6.18 as the newest longterm. | §7.2, §11.1, and S02 state these and not review 2's versions of them. |

Neither pass covered a 7.3 host as opposed to a guest, `newuidmap` on such a host, a second distribution, aarch64, SELinux or AppArmor, a kernel without `bpf` in its LSM list, or a live `systemd-coredumpd`.

### 14.6 Fourth run: release-contract fixtures

Review 3 ran small fixtures on the reference host on 2026-11-28 and read the qualification harness, the report writer, the ruleset compiler, and Ward's adapter. Its scripts, raw samples, and methods are in the evidence notes of `sandbox-plan.review.3.md`. The source statements below were read again when the review was adopted.

| Check | Observed result | Consequence |
|---|---|---|
| Release binary identity | The release executable already in the tree reported 0.1.0. A clean offline build of the same source reported 0.2.0 with the `pass-broker-v1` capability. The §14.4 launch timing had used the former. | Qualification records the identity of the binary it exercised, separately from the harness (§16.3). |
| Qualification harness | Of 13 rows listed by `qualify --list`, six are tagged `installed_binary` and seven `source_tree`. Six of those seven run Cargo integration tests against a source path, and one passes the running binary to a driver. | A source-tree row does not qualify an installed package (§16.3). |
| Launch time, rebuilt binary | 50 warm launches of `run --no-network -- /usr/bin/true` after five discarded: median 22.7 ms, p95 28.6 ms. The bare command: 0.39 ms and 0.61 ms. | The baseline of §19.3, now from the binary the source describes. |
| Input capture from a changing tree | A two-file import read the first file, the source then changed both files, and the import read the second. The staged pair was a combination the source never held, on ext4 and on tmpfs. | `copy` reports captured bytes, not a source version, unless a manifest or a snapshot establishes one (§7.1). |
| Publication over an intervening save | A plain rename replaced a destination that had been saved again after the exporter's comparison. `renameat2` with `RENAME_NOREPLACE` returned `EEXIST` and kept both files, and publication at a fresh name succeeded. | The first handoff is create-only; in-place edits need a conditional commit (§10.4). |
| Seccomp status fields | Two processes that each added one thread-synchronized filter, denying different system calls, reported the same `Seccomp`, `Seccomp_filters`, and `NoNewPrivs` values. | Those fields are diagnostics. They do not identify the installed policy (§7.3, S12). |
| Closure ordering model | Of the three schedules of emit, seal, dequeue, and persist that respect emit-before-seal and emit-before-dequeue-before-persist, two have a sealed producer and an empty queue while the record is not yet persistent. | "Producer sealed and queue empty" is not a closure condition; the journal needs a durable fence (§9.2). |
| Report writer | The v1 report path flushes its ordinary write and syncs only the replacement file on the repair path. | Adequate for the v1 report contract; the evidence journal needs its own durability rules (§9.2, §9.3). |
| Ward stderr reader | At the pinned Ward revision the adapter reads standard error to the end into memory, trims it to 64 KiB afterwards, converts it lossily, and returns an empty string on a read error. | The stream contract of §7.6 and the migration row of §18.2 replace it (S19). |
| Firewall topology | The ruleset compiler puts grants and refusal accounting on `output` and emits `forward` empty with a drop policy; the readback expects exactly that. | The microVM backend needs its own compiled topology and readback (§11.1). |

None of this is integration evidence for the proposed profiles: no new confined profile, external network path, VM, or protected journal was exercised.

### 14.7 The launcher with a separate workload ID and the network gate

*2026-11-29, host, Linux 7.2.8; spike first, then the hidden `run --profile native` option (bn-dxd), tests in `tests/native.rs`.*

| Check | Observed result | Consequence |
|---|---|---|
| Where the map is written | C forks a helper before it unshares. The helper is still in the host's namespaces, waits until C has unshared, and runs `newuidmap` and `newgidmap` on C: 0 to the caller, inner 1000 to the top ID of the caller's range. C does not write `setgroups deny`. Inside a user namespace that maps one ID, the tools fail ("write to uid_map failed: Operation not permitted"), and the run stops before the command starts. | C keeps ID 0 over the network namespace, so nft, pasta and the DNS stub run unchanged. The nested namespace of the default profile is not needed. |
| The command's identity | X calls `setgroups([])`, then `setresgid` and `setresuid` to 1000, clears every capability set and sets `no_new_privs`, and checks all of it. The command sees UID 1000 and no supplementary group. A file it creates is owned on the host by its run's own ID from the top of the range (bn-3g9; the top ID itself before). It cannot read a caller-owned `0600` file, and `kill -0 1` is refused. With the group drop removed, the check stops the run. A delegated group ID that is also one of the caller's groups would keep that group's access: with the refusal removed, a fake host whose user held its own top subordinate GID let the command read a file only that group could read. Playpen refuses such an ID, and the caller's own user ID, before it starts, and C checks that each map holds exactly the two extents asked for. | The identity arrangement of §7.4 holds in Playpen's own launcher. The workload's IDs must be disjoint from the caller's user and groups. |
| Network gate | On the real host, approved and other addresses on the sandbox's `lo` gave the same result under both profiles; `nft flush ruleset` was refused; a `--host` name resolved through the DNS stub. In a fake host that maps 65,536 IDs from the caller's range, binds its own `/etc/subuid` and runs Playpen as a non-root user, the command reached the approved address through pasta, and the other address was dropped and counted. | The fake hosts with one ID that the other suites use cannot test `native`. Egress tests for it use the fake host with a range. |
| Kill of the launcher | SIGKILL of the launcher ended every process of the run, including one started in a new session. | Unchanged from the default profile. |
| Options that need the caller | `--expose`, `--display`, `--pass-broker` and `--pass-dir-writable` are refused under the profile, and nothing is run. | Each needs its own design for another user (bn-2hv and later). |
| Existing tests under the new identity | Run with the command as the workload, 105 of 434 existing tests failed: every one assumed that the command is the caller (it reads the test binary or fixtures under the caller's home, or runs in a fake host with one ID). | Native tests keep what the command reads in directories made for it. The default profile keeps the existing suite. |

Not covered: Landlock file rules and seccomp of §7.2–§7.3 in the launcher, the broker, a terminal, per-run ID allocation, and a host on Linux 7.3.

**Private root (bn-2hv, 2026-11-29).** Under the profile stage I builds the root of §7.1 on a tmpfs (`src/root.rs`) and enters it with `pivot_root`, detaching the host's root. `ls -A /` inside lists `dev etc home proc tmp usr var` and the host's `bin`, `lib`, `lib64` and `sbin` links; `/etc` holds only `passwd`, `group` (UID 1000 is `user`) and the resolver files; the caller's home path is an empty directory of the command's (below); `/proc` lists only the run's processes; a write to `/usr` fails with `EROFS` and to `/` with `EACCES`, and `/tmp` and the home (the working directory) are writable tmpfs mounts; a `--host` name resolves; the caller's mount table is the same after the run. With the root build skipped, the tests fail. The pass-directory guard has nothing to act on, and the start line says so. `--hide` paths are resolved in the host's view and masked inside the root where it brings them in (below `/usr`), so a host link cannot lead past the mask; I resolves them as root of the namespace that maps the workload's ID, so it reaches whatever the command could, and a resolution error other than absence stops the run. A `/usr` or bound top directory with mounts below it is refused, since a read-only bind remount changes only the top mount, and each bind is checked read-only, nosuid and nodev after its remount. `--without-landlock` is refused under the profile: the read-only `/usr` stops writes, not a connection to a pathname Unix socket there, and only Landlock covers one made after the start. A directory or `O_PATH` descriptor as a standard stream is refused: the command keeps its standard streams across `pivot_root` and could open host files through one. Tests that had used files under the host's `/tmp` from inside now use what the kernel or the command's output reports. Until a workspace (bn-cno) and toolchain grants (bn-m3v), the command reaches no host path but `/usr`.

**Environment and home (bn-vsa, 2026-11-29).** Under the profile the command starts from an allowlisted environment (`src/environ.rs`): `HOME`, `PATH` with only the caller's entries that exist inside the root (else `/usr/local/bin:/usr/bin:/bin`), `TERM`, `LANG`, `LANGUAGE` and `LC_*` as the caller has them, `USER` and `LOGNAME` as `user`, then Playpen's own variables. `--env NAME` passes one more of the caller's variables through with the same bytes and `--env NAME=VALUE` sets one; under the default profile only the second form changes anything, and the caller's environment is otherwise passed unchanged. A test exports a token with a non-UTF-8 byte, `SSH_AUTH_SOCK`, `LD_PRELOAD`, a proxy and a `PATH` entry that does not exist inside: none reaches the command, `--env` brings the token through byte for byte, and the default twin sees all of them. With `env_clear` removed, or the pass-through removed, the test fails. The home is an empty tmpfs at the caller's own home path, as the spike on bn-vsa measured (toolchains granted at their host paths below it are found without per-tool variables), and `passwd` names it. When the caller's `HOME` is not an absolute plain UTF-8 path that fits a `passwd` line, or lies in a top directory the root builds or brings in (`/usr`, `/etc`, `/tmp`, `/var`, ...), the home is `/home/user`. The command can see the caller's home path name; the start line names it. The `--fixture` helper starts with an empty environment: it runs as the command's ID, so the command can read its `/proc/<pid>/environ` (review cr-m3e2uv). An invalid `--env` names the variable, never the value.

**Entry conditions (bn-2dz, 2026-11-29).** Before C forks, P checks every condition of the separate ID (`identity::resolve`) and refuses with one sentence naming the first that does not hold and what to do: the launcher already has `no_new_privs` (`newuidmap` would get no file capability); it runs in a user namespace that maps one ID, as `unshare --map-root-user` or another sandbox makes, or that does not map the chosen subordinate IDs; the caller has no range; a tool is missing; an ID is the caller's. Nothing falls back silently. `--identity caller` is the explicit fallback: the command runs as the caller, as under the default profile, with the private root and the allowlisted environment; the start line says so, and the report's `identity` is `"caller"` (`"subordinate"` otherwise), present only when the command is known to have run (`startup_evidence` `exec_and_exit`), so a refusal or setup failure claims no identity (review cr-ew4rw2). Tests: under `setpriv --no-new-privs` the profile refuses naming `no_new_privs` and the command does not run, while the same run without `setpriv` starts; inside `unshare --user --map-user` it refuses naming the namespace; with `--identity caller` both run, as the caller. `playpen doctor` lists each condition in a `native` section, which does not change whether the default profile is available. With the `no_new_privs` check or the namespace-shape check removed, or `--identity caller` resolving a subordinate ID, the tests fail. The AppArmor restriction on unprivileged user namespaces affects both profiles and stays among doctor's existing checks; it was not tested on a host that has it.

**Read-only grants (bn-m3v, 2026-11-30).** `--ro PATH` shows a directory or file inside at its host path, read-only, nosuid and nodev (`src/grants.rs`, `root::mount_grants`). P refuses `/`, a directory that is or holds the caller's home (from the account database, which a run requires, and `HOME` as given) or the command's private home, a directory the root makes (`/etc`, `/tmp`, `/var`, `/var/tmp`, `/home`), a path under `/usr`, `/bin`, `/lib`, `/lib64`, `/sbin`, `/proc`, `/dev` or `/sys`, and a missing path, before anything runs. P records each grant's and each substitute's device and inode; stage I opens each grant again from `/` with `openat2` following no link (`RESOLVE_NO_SYMLINKS`), each substitute beneath its grant following no link and crossing no mount, with `O_PATH` first so a FIFO or device put in its place is never opened, refuses any object that is not the one P checked, and does so before the root's tmpfs covers the host's `/tmp`, then binds from the descriptor (review cr-2p5dkj: a parent swapped for a link between the check and the use could otherwise bind or copy another object, a private key say). The copy cap holds on the bytes read; parents made on the way belong to the command where they lie in its home. Under the subordinate ID, P walks each grant for files without read for others and directories without read and search for others: each such file is shown as a readable copy (bound over it from a tmpfs of its own, detached once bound), up to 64 MiB in all; a closed directory, or copies beyond the cap, are refused with a list. The report lists `granted` and `substituted`; the start line names the grants and says their parents' names are visible. Tests: a grant with a `0640` file and a link to its own absolute path reads both inside, a write fails with `EROFS`, a set-user-ID copy of `id` reports the command's own ID, the mount is `ro,nosuid,nodev`, the host file stays `0640`, and no staging directory is left in `/`; each refused grant leaves the command unrun; with `~/.cargo/registry` and `~/.rustup` granted, a crate using `fnv` 1.0.7 builds offline and the report lists its substituted files (on this host 20 registry files, in cesu8, fnv and pin-utils). A unit test swaps the grant, a parent of it, a directory inside it, and a substitute between the check and the open, and each is refused. With no substitutes the build fails; with the identity check or the substitute's resolution flags gone, the swap test fails; with the home check gone or the read test on the group bits, the tests fail. Cost, debug build with a warm cache: a native `true` takes 1.0 s with `~/.rustup` granted (877k entries) and 2.6 s with `~/.rustup`, the registry and mise's installs; not yet measured cold or in a release build. The ONNX Runtime cache was not part of the test: the `fnv` build does not need it.

**Workspace copy (bn-cno, 2026-11-30).** `--workspace-copy DIR` gives the command its own copy of DIR at DIR's host path, as its working directory (`src/workspace.rs`). P refuses what `--ro` refuses, a home or a directory holding one by its own message, a file, and a `--ro` grant inside DIR, which would hide the copy. Just before launch P copies DIR as the caller into a directory of its own under `$XDG_CACHE_HOME/playpen/runs` (else `~/.cache/playpen/runs`, from the account database), holding a locked `lock` file there for the run: each directory opened beneath its parent with `openat2`, following no link and crossing no mount; regular files with a reflink where the filesystem has one (this host's ext4 has none: `copy_file_range`), opened non-blocking and checked by device and inode; links copied as links; hard links within the tree kept; modes kept without set-user-ID and set-group-ID bits; times kept. Sockets, FIFOs, devices, unreadable entries and anything on another filesystem or bound in from elsewhere, file or directory, are left out and listed: every open beneath the tree refuses a mount crossing (review cr-1j0gyw). P refuses a run directory that would lie in the tree, through a link or not, or hold it, before it makes anything, refuses a cache path with `.` or `..` in it (a `..` after a part not yet made cannot be resolved first), and checks again once the directory exists. Stage I, in its own mount namespace, opens the copy again from `/` following no link and refuses it unless it is the object P made, gives it to the command's ID (not under `--identity caller`, where the files are the caller's already), and binds it at DIR's host path read-write, `nosuid`, `nodev`; parents made on the way are the command's where they lie in its home. When the command ends, I kills what the command left running in the PID namespace, reaps it, and removes the copy, which the caller could not; P then removes the run's directory. Removal holds one directory open at a time and climbs back through `..`, checked against the directory it came from, so a tree the command made deeper than any stack or descriptor limit is still removed; a directory closed even to its owner is opened with `O_PATH` and given owner access through its descriptor first. I prints why a removal failed; P finds the copy still there and reports `removed: false`, and the run then never exits 0 (review cr-1j0gyw): `playpen_exit_status` is 1 with the command's status kept in `exit_code`, and the shareable report carries `workspace_removed`. A copy that fails before the run and cannot be removed again says where it is left. The report's `workspace` gives the source, `"input": "captured bytes"`, counts, bytes, the copy time, what was left out, and whether the copy was removed; the start line says the copy and every change in it are discarded. Tests, under both identities: the command reads a `0600` file, edits, creates, deletes and renames files, creates directories, owns what it makes, finds a link to a file outside the tree as a link whose target is absent, cannot write `/usr`, sees its workspace mounted `rw,nosuid,nodev`; the host tree's manifest (paths, modes, sizes, SHA-256) is unchanged and the run's directory is gone. A command that leaves a process making files and closes two directories to itself still has its copy removed. Refusals (a home, `/`, `/usr/lib`, a file, the default profile, a grant inside the tree) leave the command unrun and no run directory. In a user and mount namespace of the test's own, a file bound over one in the tree from outside it, a file of the tree bound over another of it, and a directory bound from outside are left out and listed, and the copy holds none of their bytes; run directories in the tree, reached through a link into it, or holding it are refused with nothing made; a 3,000-level tree with a closed directory at the bottom is removed; a command started with 256 descriptors that makes a 1,100-level tree has its copy removed. With the run directory's parent made read-only while the command runs, the run exits 1, says the copy was not removed, and the shareable report has `workspace_removed: false` and `exit_code: 0`. With the chown, the removal in I, the exit change, the shareable field, `nosuid`, the kill at the end, the mount check on files, the overlap check, or the access fix before opening left out, or with a descriptor held per level, a test fails. Copy cost, debug build, warm cache, the binary running `true`: the bones tree (1,649 files, 675 directories, 58 MB) in 139 ms then 30 ms, 0.20 s and 0.09 s end to end; a 2.0 GB tree with build output (5,185 files, 1,038 directories) in 456 ms then 401 ms, 0.64 s and 0.58 s end to end, removal included. Not measured: a cold cache, a tree changing during the copy, and a run killed before its end, whose copy the next paragraph removes.

**Removing what killed runs left (bn-3i2, 2026-11-30).** A run killed whole, by the OOM killer or a cgroup kill, leaves its directory under the runs directory with a copy owned by the command's subordinate ID, which the caller cannot remove (measured: `rm` of a file in it is refused). The hidden, unreleased `playpen cleanup` removes such directories (`src/reap.rs`); each native run, before it starts, runs it as a process group of its own and kills the group after 5 s, so a large copy or a stalled mapping tool cannot hold the launch, and a directory cut short stays dead for the next run (review cr-29q25e). The runs directory is opened as a directory without blocking, so a FIFO there is an error, not a wait. A directory is a dead run's when its `lock`, opened without blocking and required to be a regular file, can be locked; only a lock held elsewhere makes a run live, and any other locking error is reported (review cr-29q25e); one without a lock is left alone for its first minute, while it may still be being made, unless it holds a copy: a run makes its lock before its copy, so that is a removal cut short. A dead run's copy is removed first, beneath the run's directory as checked, and its lock and directory only after, so a sweep killed partway leaves a directory that still looks dead (review cr-29q25e); an entry that is not a directory, or whose lock is not a regular file, is reported and left. The copy's owner is read from its `tree` directory, not from a record beside it, so a directory whose removal was cut short, or made before this existed, is still recognized; one whose copy belongs to another ID is removed from a child in a user namespace that `newuidmap` and `newgidmap` map as the run's was (0 to the caller, 1000 to that ID), where the removal of §14.7 runs: by descriptor beneath the runs directory, following no link. A run that is alive keeps its lock and is not touched. Both say what they removed and what they could not; `cleanup` exits 1 when anything is left or the runs directory cannot be read (an absent one is not an error). Tests: a run killed whole, every process stopped and then killed so no stage cleans up in between, leaves a copy the caller cannot delete from; `playpen cleanup` removes it and says so, and a link planted in its directory to a file outside is removed as a link while the file keeps its content; with a live run beside it, the next native run removes the dead one, names it, leaves the live one's copy in place, and the live run still ends with `removed: true`. With a mapping tool that never returns, the next run still starts within the limit, says it stopped, leaves the dead directory, and leaves no tool running; `cleanup` then removes the directory. Unit tests: a FIFO for a lock, for a run, or for the runs directory is reported, not waited on (and `cleanup` exits 1 at once on the last); a locking error other than contention is no live run; an unreadable runs directory is an error and an absent one is not; a held lock keeps its run. With the removal done unmapped, with the lock ignored, with the owner not read from the tree, with the call at launch left out, with no deadline, with only the sweep's first process killed, with the lock opened blocking or not checked to be a regular file, with an unreadable runs directory taken for an empty one, with the runs directory opened blocking, with any locking error taken for a live run, or with a fresh copy without a lock taken for a run being made, a test fails. The order of removal (copy before lock) has no test of its own: no test here can make the copy's removal stop partway; the check above catches what it would leave. The real `flock` errors other than contention are not reproduced; the test covers how they are classified. Found while cleaning up after those faults: a first version took the IDs from a file in the run's directory, which an interrupted removal can delete first, leaving a copy that `cleanup` then tried to remove as the caller and could not. Not tested: a launcher killed alone, after which stage I sometimes removes the copy itself before it dies (bn-2dm makes the whole run die with it). Review bn-1gw F4: a run made its `run-` directory, then its lock with `create_new`, then took it; a launch-time cleanup between the last two took the lock, judged the run dead and removed its directory, so the run was refused. Now the directory is made and locked as `forming-PID-STAMP` and renamed (`RENAME_NOREPLACE`) to `run-PID-STAMP` only then, so a `run-` directory has its lock held from the moment it can be seen. A `forming-` directory is left alone for 60 s, as one without a lock, and removed after that when its lock is free; one a killed launcher left holds at most an empty lock. Tests: a sweep looping on another thread while 20,000 run directories are made takes none of them (planted: the old order, 7 to 17 lost per run of the test, five runs out of five failing); a young `forming-` directory with a free lock is left and an old one removed (planted: no age gate; `forming-` names not swept).

**The run ends with its launcher, by the kernel (bn-2dm, 2026-11-30).** Under `--profile native`, S creates I with `clone3` and `CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP`, exit signal 0 (`src/hold.rs`). S opens a second pidfd of its own with `pidfd_open`, which has no autokill, to wait for I (an auto-reaped child cannot be waited for with `waitpid`), sends the autokill pidfd to P over a `SOCK_SEQPACKET` pair with `SCM_RIGHTS`, and closes its own copy: P holds the only one. C makes S only after "go", so P takes it just after sending "go", with a 30 s limit; until then S holds it, and a pidfd still queued in P's socket when P dies is closed with P's end, which ends I too. I sets no parent-death signal when the kernel holds it. W, the witness P forks on the caller's terminal once I exists, starts as a copy of P holding the pidfd and P's pipe to I until it closes them; under the hold it is created the same way (`CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP`) and P keeps its pidfd, so W ends with P from the moment it exists, stopped or not, and P ends it through that pidfd, never by a PID that may be reused (review cr-3dz31h). When C dies and P lives on, P ends W (and waits for it) before it lets go of I, so a W stopped before it closed its copies cannot keep I alive either. Ending W does not depend on the signal: if `pidfd_send_signal` is refused (a seccomp filter P inherits could) or W has not ended 5 s after it, P says so and closes W's pidfd all the same, the only copy, and the kernel ends W; P never waits without a bound. Every check of whether the run's processes live fails closed: P takes C for ended when `waitid` (one call, with WNOHANG, never retried) fails at all, EINTR included, not only when it finds no such child, since it cannot tell then that C lives; and no retry of an interrupted call while I's pidfd is in flight or W is being ended is unbounded (review cr-3dz31h). S fails the run, ending I, if it cannot open the pidfd it waits on. Playpen puts SIGCHLD back to its default as it starts, before any child: an ignored SIGCHLD survives `exec` from whatever started it, and with it the kernel reaps children itself and sends no SIGCHLD, so P would not see C die; P also takes no such child (ECHILD) for an ended one (review cr-3dz31h). Found while testing that: with SIGCHLD ignored, a native run did not start at all (`newuidmap` could not be waited for), and the launch sweep of what killed runs left killed its subprocess at once and said it had run out of time. P closes the pidfd once C has ended: at the end of a run, after C, S and I have finished, and when C is killed, at once, from P's SIGCHLD (`waitid` with `WNOWAIT`, so C is still reaped once at the end); before this, killing C alone left I and the command running, since I no longer died with S. On a kernel without the flags (`EINVAL`, `E2BIG`, `ENOSYS`), S tells P so and falls back to the chain of parent-death signals and I's watch of P's pipe. The report's `launcher_death` names which the run had. `CLONE_NNP` changes nothing for the native profile, whose command runs with no_new_privs already. Tests: a child created held, stopped and with no parent-death signal, ends when its holder is killed; with the holder in a user namespace of its own and nothing else in place (no parent-death signal, no pipe), killing the holder ends PID 1 and its child within a second; SIGKILL to P with a double-forked `setsid` daemon in the run leaves no process of the run a second later; SIGKILL to C alone does the same, and playpen exits nonzero, also when playpen was started with SIGCHLD ignored (and then the launch sweep does not claim to have run out of time); SIGSTOP to P for 1.5 s ends nothing, and after SIGCONT the command finishes and exits 0; the report has `launcher_death: "pidfd_autokill"` with `signal: 15` for a command killed by SIGTERM, and none in the default profile; on a terminal, with W stopped at birth (`PLAYPEN_TEST_STOP_WITNESS`, a hook for this test that gives no more than a SIGSTOP of W would) and the run in a pipeline (so P's death does not orphan the job's process group, whose stopped members the kernel would send SIGCONT), killing P, or C, leaves nothing of the run, a `setsid` daemon included, a second later; so does killing C when P is made to take the signal to W as refused (`PLAYPEN_TEST_REFUSE_WITNESS_KILL`, a stand-in for the seccomp filter, which an unprivileged test cannot install without `no_new_privs`, and that stops `newuidmap`). With `CLONE_PIDFD_AUTOKILL` left out, with C's death ignored, with W made by a plain fork (W, I and the command then outlive P), with W not ended on C's death (W, I, the command and the daemon then outlive C), with W's pidfd kept open after a refused signal, or with a refused signal ignored and waited out, without the SIGCHLD reset at start, or with the mechanism not reported, a test fails. A test that first stopped I, meant to single the kernel out in a full run, passed without autokill: when S dies, I's orphaned process group is sent SIGCONT, and I then sees P's pipe close; the holder test replaces it. Tests: `waitid` results (a refused call, EPERM, ENOSYS, EINVAL, EINTR, ECHILD) count as an ended C, and only a call that ran and found nothing ended keeps the run (taking only ECHILD for ended fails it); the real call tells a live child from a killed one. Not tested: a failure of S's `pidfd_open`; a refused `waitid` in a running playpen; a real seccomp filter; W not ending within 5 s of SIGKILL; the fallback, which this host's kernel never takes; a parent-death signal lost to a credential change; and the run's host-UID and cgroup checks of the acceptance list, which wait for per-run IDs (bn-3g9) and the delegated cgroup (bn-3pl).

**A terminal inside the private root (bn-h8l, 2026-11-30).** Before this, a native run had no `/dev/tty`, `/dev/pts` or `/dev/ptmx`: `tty` failed with "No such device" even with `--private-tty`. Of the two candidates, binding the one terminal from the host was tried and holds; a devpts instance mounted inside was not tried, since P makes the private terminal with `openpty` from the host's devpts, and a new instance would not hold it. I binds the slave at its host path, `/dev/pts/N`, so `ttyname` and `tty` find it, and the host's `/dev/tty`, which opens the opener's controlling terminal. It binds by path, in its own mount namespace's copy of the host's devpts: binding from the descriptor (`/proc/self/fd/N`) is refused with EINVAL, since that names a mount of the host's namespace; the path must be the descriptor's very terminal, by device and inode, before and after the bind. No `/dev/ptmx`: the command cannot make terminals of its own (`script`, `tmux` and `ssh -t` inside cannot). The node keeps the host's owner and mode (the caller, 0600), so a command under a subordinate ID cannot open `/dev/pts/N` by name; it has the terminal on its descriptors, and `/dev/tty`. A native run started at a prompt (standard input and output on the terminal, playpen in its foreground) gets a private terminal without `--private-tty`, as section 7.6 asks; one with either redirected, from a script or a test harness, keeps the caller's terminal as before, with no terminal device inside, so `cargo test` from a terminal does not put that terminal into raw mode for every native run it makes. `--new-session` still gives no terminal. Whether playpen is at a prompt is decided once, the first time it is asked, and the check, the start line, the report and the launch all take that answer: a run moved to the background between the check and the launch otherwise launched on the caller's terminal, with no new session, while its start line said it had a private one (review cr-22ycmn); now its private terminal refuses at launch, as it needs the foreground. Tests: at a prompt, `tty` names a character device that exists, `stty size` reads 24 80, `/dev/tty` opens, a resize reaches the command and Ctrl-C ends it; a shell inside backgrounds a job, brings it back, stops it with Ctrl-Z and lists it; with output piped there is no `/dev/tty` or `/dev/pts` inside; stopped just before launch (`PLAYPEN_TEST_STOP_BEFORE_LAUNCH`, a hook for this test that gives no more than a SIGSTOP of playpen would) and resumed with `bg`, a run decided at the prompt refuses and runs nothing. With the decision taken anew at launch, that test fails: the command runs. With the terminal not bound, with the default never taken, or with it always taken, a test fails (the last showed that the tests' check whether native runs at all depended on the terminal, and skipped; it now asks for a new session). The terminal tests of tests/terminal.rs run under the profile with `PLAYPEN_TEST_PROFILE=native`, which wraps `$P run` in `--profile native` and grants the playpen binary: 31 of 42 pass; the rest assume the caller's terminal (the `attached_*` tests, and the workload that opens `/dev/tty` with its standard streams redirected), type a line ahead before playpen has exited, which a private terminal hands to the command (Ctrl-C, Ctrl-Z, resize), read `$P` from an environment the profile filters (the two live-drop tests), or already pass `--profile native` (the three witness tests); all 42 pass under the default profile. Not tested: `/dev/ptmx`, which there is none of.

**The seccomp baseline (bn-7vr, 2026-11-30).** Section 7.3's filter, ported one for one from the prototype's `mkfilter.c` into `src/seccomp.rs`: about 110 classic-BPF instructions from a small builder, no new dependency. X builds it before the job-control setup and installs it as the last step before `exec`, after `no_new_privs` and Landlock, with `SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH`. Its decisions are those listed in the module's documentation and the spec (EPERM list, `clone3` ENOSYS, `clone` namespace flags, TIOCSTI/TIOCLINUX, the socket and `socketpair` family allowlist with netlink route only, another architecture killed, x32 ENOSYS); arguments are compared on their low 32 bits, as the kernel reads them. x86_64 only: `program()` fails on any other architecture, and P refuses the native profile there before anything starts (not tested, as no other architecture is at hand). `playpen probe syscalls` ports the prototype's `probe.c` kernel-surface checks. Tests: unit tests run the program through a small interpreter for every listed call, ordinary calls, thread and fork `clone` flags against each namespace flag, terminal ioctls with high bits set, and every socket family named, a high-bits family included; a native run of the probe gives the documented answer for each of 23 checks while a default run gives the kernel's own, different one (and `unshare`, `clone(CLONE_NEWUSER)`, `ptrace`, `keyctl` and threads succeed there); the crate-build test now also runs the crate's own test, which asserts it runs filtered (`Seccomp: 2`). `playpen doctor` gains a probe, and `playpen qualify` the `native-syscall-filter` row, running the probe under the installed binary. Planted faults (each fails a test): the filter not installed (the probe test, the crate test and the qualify row), `clone3` answered EPERM, any netlink protocol allowed, `unshare` dropped from the list, the architecture not checked. The host's sysctls already refused some of these (`unprivileged_bpf_disabled=2`, `perf_event_paranoid=2`, `legacy_tiocsti=0`), so the default run's answers for those are the kernel's, not the filter's. One change shows in the existing tests: `nft flush ruleset` inside a native run now exits 3 (it cannot open its netfilter netlink socket) where it exited 1 (the kernel refused the change); the two network-gate tests now expect 3 under native and 1 under the default profile, and the rules hold either way. The terminal tests under `PLAYPEN_TEST_PROFILE=native` fail only where they did before this change (the 11 above and bn-h8l's four native tests, which already pass `--profile native`), apart from load flakes that pass when run again.

**File rules (bn-cwk, 2026-11-30).** Under the native profile X applies a second Landlock ruleset (`landlock::restrict_native`) instead of the Unix-socket one: it handles all 17 file rights of ABI 9, keeps the abstract-socket scope and `REFER` on `/`, and grants by tree: read and execute on `/usr`, the top-level `/bin`, `/lib`, `/lib64` and `/sbin` that exist, and each `--ro` grant; read on `/etc` and `/proc`; read, write, read-dir and `IOCTL_DEV` on `/dev`, and the command's rights on `/dev/shm`, a tmpfs made for the run (review cr-1lm7fj); every right but `MAKE_CHAR`, `MAKE_BLOCK` and `RESOLVE_UNIX` on the home, `/tmp`, `/var/tmp` and the workspace. `RESOLVE_UNIX` stays out of the writable trees because a workspace is a copy of a host directory. A rule on a file keeps only the rights a file can hold. Listing `/` is refused, as in the prototype. One addition the prototype did not need: with `--fixture`, X also grants read and execute on `/proc/self/exe` (the playpen binary, one file), since the helper is started from it after Landlock so it is as confined as the command; the command can then run that binary too, under the same confinement. P refuses the profile on a kernel without every right, naming them (`landlock::missing_native_rights`); `--without-landlock` was already refused. A test hook, `PLAYPEN_TEST_OPEN_DIR=on`, puts a world-writable `/open` in the root, outside every rule; only under the native profile, and any other value is refused. It stays in release builds, since ADM-02 runs it against the installed binary, and the plan binds it (review bn-1gw F3): `native.test_open_dir` is `true` with it and absent without, so `--expect-plan` refuses a run whose hook differs from the reviewed plan's either way (test `the_open_dir_hook_is_bound_by_the_plan`, and the plan's digest property tests; planted: the key left out). Review cr-1lm7fj found that a first version's `unguarded` value, which left the file rules off as the test's control, let an inherited variable turn a run's file rules off; a gate on debug builds, then on a test-only Cargo feature, did not close it (after `cargo test`, `target/debug/playpen` is the featured build). So there is no way to turn the file rules off at run time in any build, and the control is in the same run instead: `/open` is mode 777 on the root's read-write tmpfs, so the mode and the mount would allow the write, and the EACCES is Landlock's. The ABI preflight is unconditional under the native profile. Tests: a write to `/open` fails with EACCES while its mode reads 777 and the root mount rw, and `/` cannot be listed; the home, `/tmp`, `/var/tmp` and the workspace take writes, `/dev/shm` takes a create, read and unlink, a write to a grant fails, a binary copied to `/tmp` runs, and `/etc` and `/dev/null` read and write as before. `native_sees_only_the_root_playpen_built` cannot list `/` any more: it looks for each expected entry and checks the root's size, which on tmpfs is 20 bytes per entry of any kind and 40, so any extra entry fails it (planted: `/open`, a file and a symbolic link in every root). Unit tests cover the rights table, the rules per tree (no `RESOLVE_UNIX` or device-node rights anywhere) and the naming of missing rights by ABI. Planted faults (each fails a test): the `/dev/shm` rule removed, `unguarded` accepted again, an extra directory in the root, file rules not applied, no execute in the own trees, the fixture binary not granted, `RESOLVE_UNIX` in the own trees, missing rights not computed. Not tested end to end: the refusal on an older kernel (this one has ABI 9 or later; the naming is unit-tested); the default profile's Unix-socket behaviour is unchanged code and its tests pass.

**Per-run IDs (bn-3g9, 2026-11-30).** `src/slots.rs`. A slot is a user ID and a group ID, slot `k` being the top of each range less `k`, for the top 64 (fewer when a range is smaller). P takes one after the launch-time cleanup and before the workspace copy, which its IDs will own: it opens `/run/user/UID/playpen/slots/<uid>` beneath that directory (made `0700`, refused when not the caller's alone; the runtime directory itself must be the caller's with mode `0700`). The place is named by the caller's user ID, not `XDG_RUNTIME_DIR`: with the environment's directory, two runs with different `XDG_RUNTIME_DIR`s locked in different places and could take the same IDs (review cr-8nrpc0). A path is one lock only within one mount namespace, so P also requires the mount that holds `/run/user/UID` to have the same mount ID in its own `mountinfo` as in the user manager's (the process of the caller's ID in `user@UID.service/init.scope`; mount IDs are unique on the host), and both to be in the PID namespace of its `/proc` (`NSpid:` with one entry); the manager's namespace links cannot be read, as it is not dumpable, but its `mountinfo` and `status` can. A launcher in another mount namespace is refused (test: from `unshare --user --mount` with the range mapped one-to-one, refused; without `--mount`, runs). The fake host, another host with its own mounts, gives its user 1000 a manager the same way a host does: a process of that user listed in a `cgroup.procs` at that path, bound over `/sys/fs/cgroup` in its mount namespace (its runs take `--without-limits`, so no cgroup is used there). Entries of the runs directory that cannot be read fail the copy check rather than pass for no copy (unit test with an injected error). Credentials are per thread, so the scan reads `/proc/PID/task/TID/status` for every thread, not the leader's status only (test: a Python process whose worker thread alone takes slot 5's user ID by the raw `setresuid` system call; slot 5 is not given). A task list that cannot be read while `/proc/PID` is still there (some kernels hide it once the main thread has ended; Linux 7.2 here does not) refuses the scan instead of passing for no threads (unit test on a fake `/proc` tree) without following links, takes `flock` without waiting, and writes `busy` with its own process ID and start time, and the runs directory; the descriptor is close-on-exec and the command never has it. After the run, once the copy is removed, P waits up to 5 s until no process runs as either ID and no copy in the runs directory belongs to the user ID, then writes `free`; otherwise the slot stays `busy`, the report's `release_error` says why, and the run still exits as before. A slot whose lock is free but whose file says `busy` was held by a launcher that died: it is skipped while its IDs own a process or a copy (`quarantined`), and freed by the next `take` or by `playpen cleanup` (which removes the copy first) once they own nothing. Other runs' takes and cleanups lock each slot they look at for a moment, so `playpen cleanup` tries a slot of its runs directory that it finds locked again for up to 200 ms in all; one still locked counts as a live run's only while the launcher its file names (process ID and start time) runs, since a dead run's orphan can still run as its IDs, and is otherwise reported as not judged, with exit status 1 (bn-1uo, bn-6ey; unit test with a slot naming this process, one naming an ended launcher with a process running as its IDs, and one locked for 50 ms). A free slot whose IDs a process not of playpen runs as, such as a rootless container's, is skipped. Processes are read from `/proc/*/status` (real, effective, saved and filesystem user and group IDs, and the supplementary groups, as a group held only as a supplementary one still opens group-readable files; review cr-8nrpc0); a status that cannot be read, except for a process that ended meanwhile, or that lacks complete `Uid:`, `Gid:` and `Groups:` lines, refuses the scan rather than skip a process that might hold an ID; `hidepid` on `/proc` would hide them, so the profile is refused then. `others_in_range` counts processes running as other IDs of the ranges, said on stderr when non-zero; the plan's reserved range is left to the operator. Tests: two runs at once get different slot IDs, and from a user namespace holding one run's IDs that run's 0600 copy file cannot be read nor its process signalled, while with the other run's own IDs both work, and both slots are `free` after; a run killed with its copy left keeps its slot `busy`, a `take` then gives another ID and reports it quarantined, and `playpen cleanup` frees it; with all 64 slots locked a run is refused and says so, and runs once they are released; a process made to run as slot 5's IDs makes `take` skip slot 5, and so does one holding slot 5's group only as a supplementary group; two runs at once with different `XDG_RUNTIME_DIR`s get different IDs and lock nothing under those directories. A busy slot that cannot be judged, as its runs directory cannot be read, is kept out of use and the next slot tried, and `playpen cleanup` lists it as kept; a test plants one naming a directory of mode `000`. The fake host binds a directory of its own over `/run/user`, and gives its user a readable `XDG_CACHE_HOME`, so its user 1000 has a runtime directory. The read-error path of the `/proc` scan is not tested: a status that cannot be read could not be made here; its parsing of incomplete statuses is. Planted faults (each fails a test): the run keeping the top ID, release not writing `free`, quarantine ignored, the sweep not freeing, a held lock taken anyway, a process's ID given. A slot's file names the runs directory its run's copy goes in, and quarantine is judged there: so a run started with another `XDG_CACHE_HOME` keeps its ID out of use while its copy is left, and `playpen cleanup` frees only the slots of its own runs directory, leaving another's to that one's cleanup (found when tests that each had their own runtime directory gave two concurrent runs one ID: every run now shares the one slots directory). Since bn-20mt (review bn-1gw F2), a cleanup that finds a killed run's slot naming another runs directory, whose IDs still own a process or a copy there, does not sweep it but exits 1 and names that directory and the command that sweeps it (`XDG_CACHE_HOME=CACHE playpen cleanup`, also in its JSON as `elsewhere` and an `elsewhere` advice entry); before, it said nothing was left and exited 0. Such a slot found locked is tried again in the same 200 ms as the sweep's own; held throughout while the launcher it names has ended, it is reported as not judged, and while that launcher runs it is a live run and not reported (review cr-16fk4w; unit test with a lock held for the whole sweep, planted fault: the old skip of locked slots of other runs directories). Reporting was chosen over sweeping: the other cache's cleanup has the authority over its runs directory, and the advice gives the exact command. Tests: a run killed under cache A, a cleanup under cache B exits 1 naming A and leaves the copy, a cleanup under A then removes it and frees the ID, and a run alive under cache C is never named; tests that expect a clean cleanup of their own cache accept another cache's dead run named, as another test's killed run can be there for a moment. Not done: a second pair for the supervisor stage, and a larger slice for a command that drops to a service user (the plan's "asks explicitly").

**Memory and task ceilings (bn-3pl, 2026-11-30).** `src/cgroup.rs`. P, after its admission checks and before it forks anything, asks the user manager for a transient scope holding itself with `Delegate=yes`, through `busctl --user call ... StartTransientUnit` (an external tool, found as `nft` and `pasta` are, `PLAYPEN_BUSCTL` overriding: a D-Bus client in playpen for one call was not worth its code), and waits for `/proc/self/cgroup` to name the scope. It refuses the run when there is no bus address, the call fails, the move does not happen within 5 s, or the scope lacks `memory` or `pids`. In the scope it makes `sup`, moves itself there (the broker and the witness, forked later, follow), enables `+memory +pids`, and gives `run` `memory.max`, `memory.swap.max` 0 and `pids.max`; it opens `run/cgroup.procs`, and C writes `0` to it first thing, while still the caller, so every stage and the command start in `run`. `memory.oom.group` was tried and dropped: the group kill took C, S and I with the command and left P no exit status; without it the kernel kills the largest process, the run ends as usual, and P reads `memory.events`: `oom_kill` counts kills for any cause, so the ceiling is blamed only when the run's own `oom` count is non-zero, and a kill without it is reported as a shortage outside the run, on the host or in a group above it, as the counters cannot tell which; with both non-zero the report gives both counts, not a cause for each kill (review cr-1bqx8p; checked by a unit test, as a real outside shortage cannot be made safely here). With no `memory.swap.max` (swap accounting off) the run is refused, even with no swap on now, as swap turned on during the run would have no ceiling (review cr-1bqx8p, round 4); each ceiling is read back after it is written, `memory.max` rounded down to whole pages, and a size below one page is refused (review cr-1bqx8p; the missing-file case is a unit test, as this host has the file). After the run P reads `memory.peak`, `pids.peak`, `oom_kill` and the `max` of `pids.events` into the report's `resources`, kills what is left with `cgroup.kill`, and removes `run`; when it cannot, every outcome says the run's cgroup was not closed (stderr, `resources.cleanup`, and appended to a failure's message) and a run whose command succeeded exits 1, as for a copy left (review cr-1bqx8p; tested by making a group inside `run` during the run, which keeps it from removal); the scope ends with P, and the user manager removes it with what is in it, so that removal is not observable from outside. Options `--memory-max` (default 8G) and `--tasks-max` (default 4096); `--without-limits` is the explicit fallback for a host with no user manager, as `--identity caller` is for one without a separate ID: said on the start line and as `without_limits` in the report, and refused with a ceiling or without the profile. The fake-host tests pass it, as their user 1000 has no user manager. Tests: at 256M a command touching 1 GiB is killed (137) with `oom_kills` 1 and the out-of-memory line, and at 2G it finishes; at 16 tasks the group peaks at 16 and refuses more, while the default lets 30 sleeps start; during a run `run/memory.max`, `pids.max` and `memory.swap.max` hold 300M, 77 and 0, playpen sits in `sup` with no ceiling, and after the run the scope is gone; with the bus variables unset the profile refuses and says there is no user manager to ask; `--without-limits` says so and takes no ceiling. Planted faults (each fails a test): C not joining `run`, `memory.max`, `pids.max` or the swap setting not written, the bus check skipped, the out-of-memory count not read. One plant passes: `run` left in place, as the user manager removes the scope with it. Not done here: a doctor check of the delegation (bn-1ze reports the layers).

### 14.8 Three kinds of host this machine is not

*2026-11-30, disposable QEMU/KVM guests with no network device and no host share, release binary of `c184c79` installed as `/usr/local/bin/playpen`; bn-j64. Details, exact messages, hashes and the rerun script: [docs/host-trials/](host-trials/README.md).*

| Host | Observed result | Consequence |
|---|---|---|
| Arch, Linux 7.3.6, systemd 262.2, a lingered user's manager delegating `memory pids`; `newuidmap` with a file capability | Native runs pass: `exec_and_exit` under the subordinate ID; a workspace copy writes inside, the `--ro` sibling refuses both writes, the host tree is unchanged; `--memory-max 64M` kills `dd` (137) with the out-of-memory line; `--without-limits` runs and says so. | The profile works on a 7.3 full system other than the author's. The official Arch cloud image was not used: its signing key is not in the Arch keyring; the guest was pacstrapped from the signed install medium and signed packages. |
| The same system, an account with no user manager (no session, no linger) | With the default identity every native run is refused, `--without-limits` included, by the per-run ID lock, which needs the user manager; `--identity caller` is refused naming the missing delegation; `--identity caller --without-limits` runs with every other layer. | Refusals name their causes. `--without-limits` alone is not the documented fallback it is described as (defect 3 there). |
| Ubuntu 26.10, Linux 7.3.0, AppArmor restricting unprivileged user namespaces | Without `uidmap`, refused naming `newuidmap`; with it, refused (exit 1, not started) when the kernel denies the namespace, with a message naming the AppArmor setting and the profile remedy; with DESIGN.md's profile loaded, everything in the first row passes. | The restriction is met at the namespace step, not by an entry check; `doctor` explains it in its failed probes, while its AppArmor row says `ok`. |
| Ubuntu 26.04.1 LTS, Linux 7.0.0, the same AppArmor setting | Refused before namespaces matter: no `newuidmap`, and Landlock ABI 8 for `--identity caller` and the default profile. | The LTS kernel cannot run either profile until it has Landlock ABI 9. |

No report shows a native run that started with a required layer missing: of 22 that started, 20 show root, Landlock rules, seccomp filter, identity with host IDs, and ceilings or `without_limits`; the two out-of-memory runs show all but the identity, which their reports leave unknown (bn-23r). 54 runs did not start, each saying `nothing was run`. Defects found, for their own bones: the AppArmor hint is appended to refusals it did not cause (26.04's Landlock refusal, even with the profile loaded); `doctor`'s native filter probe passes `--ro` of its own path and so fails, with offline `failed` and `qualify` failing, wherever playpen is installed under `/usr`; `--without-limits` does not run the default identity without a user manager; `doctor` has no row for the user manager; an out-of-memory kill leaves the report's startup evidence `unknown` and no identity although the kernel shows the command killed under the subordinate UID.

### 14.9 S20 for the native slice: launch cost and ordinary workloads

*Added 2026-12-01 (bn-14q), reference host on Linux 7.3.6, systemd 262.2.* The release build of `d2ff0e5` (SHA-256 `06ad65c6a0f589cb2a7edd035602989f9b2ee5bbf10dd1a08f5cc868e6885308`), copied out of the tree, ran one launch at a time after five discarded warm-up launches. Times are end to end, from spawn to exit, measured by the caller.

| 50 warm launches of `/usr/bin/true` | median | p95 | max |
|---|---|---|---|
| the bare command | 0.21 ms | 0.34 ms | 0.53 ms |
| `run --no-network` (default profile) | 22.5 ms | 27.7 ms | 29.2 ms |
| `run --profile native --no-network`, second run | 148.7 ms | 159.0 ms | 164.2 ms |
| the same, first run | 304.4 ms | 336.4 ms | 341.9 ms |
| `run --profile native --no-network --without-limits` | 133.2 ms | 140.9 ms | 143.1 ms |

The two runs with limits differ by the user manager's answer to `StartTransientUnit`: about 160 ms in the first, which followed an hour of load tests, and 12 to 18 ms in the second and in every later measurement, run back to back or 0.5 s or 2 s apart. The first run's cause was not found. `systemd-run --user --scope` took 4 ms at the same time as the second.

Where a native launch goes (an instrumented build, not committed, 20 launches, medians): the launch-time cleanup, a second `playpen cleanup --quiet` process, 40 ms; the slot take, which reads every thread's status in `/proc` (about 4,300 threads here), with the rest of the preparation, 34 ms; the scope, 17 ms (busctl 2 ms, then about 15 ms until the manager has moved the launcher); namespaces to release, 18 ms; the command, 6 ms; the slot release, which reads `/proc` again, and teardown, 35 ms. Without limits the scope's 17 ms is gone.

**Against §19.3.** The p95 of the native launch is 131 ms above the default profile's in the second run, and the ceiling is 100 ms. The three stages that hold a reading of `/proc` (the cleanup process, the take with the preparation, the release with the teardown) take about 110 ms together; that is an upper bound for what the readings and the second process cost, since each stage does more, and the readings were not timed alone. No reading can stand in for another: the take must read after the cleanup has finished, since a process can come to hold an ID in between, and the release must read after the command and the workspace removal. What could shrink is the cost: the cleanup could run in the launcher's own process instead of a second one, and a reading could be made cheaper only if it still sees every thread's IDs. How much either saves is not measured.

**After bn-1ho (2026-12-01).** `playpen cleanup --quiet` took 32 ms, nearly all of it reading every thread's `status` (4,485 threads): `read_to_string` asked each file's size, which `/proc` does not give, then read it in about seven pieces. A reading now reads each file into one reused buffer, about two reads each, and shares the processes among up to eight threads, each process still read whole; it returns only once those threads are gone, since the launcher must be single-threaded to create a user namespace (without that wait, 3 of 4 runs of the native tests were refused for it). The readings stay where they were. The launcher waits for its cleanup process on a pidfd instead of looking every 10 ms. Alone, `cleanup` went from 36.8 ms to 15.5 ms. 50 warm launches each, back to back, the machine loaded (load average 23 to 27): native p95 107.4 ms against the default profile's 29.1 ms, 78.3 ms added, inside the 100 ms ceiling; the old binary 175.2 ms against 31.2 ms, 144.0 ms added. Without limits, 81.1 ms p95. Since bn-391 (2026-12-02) a reading waits for its own threads by their IDs, not for the process's thread count: in a caller with other threads, as the test binaries are, their starts made a reading fail after a second.

**The benchmark test (bn-3v0).** `tests/launch_bench.rs` asserts the ceiling; it is ignored by default. Run it against a release build on an idle host:

```text
cargo build --release
PLAYPEN_BIN=$PWD/target/release/playpen \
    cargo test --release --test launch_bench -- --ignored --nocapture
```

Each round launches `run --no-network -- /usr/bin/true` once under the default profile, once under native and once under native with `--without-limits`, one after the other, so load that changes during the run falls on all three alike. Five rounds are thrown away, then 50 are timed from spawn to exit. Any launch that fails invalidates the run. The test prints the binary's path and SHA-256, the source revision (from `PLAYPEN_REVISION`, else the source tree's HEAD), `uname -r`, the load average before and after, and each profile's median and p95; it fails when native's p95 is more than 100 ms above the default's. Without limits is only reported. Without `PLAYPEN_BIN` it warns that it measures cargo's own build.

**The release candidate (2026-12-03).** The static musl release of bn-23ep was at first 120 ms slower than a glibc build of the same revision: its single-lock allocator made the eight `/proc` readers wait on each other (17,094 futex calls on `__malloc_lock` in one launch; bn-39dw made the reading allocate nothing per thread). A launch then still read `/proc` whole three times; it now reads it once, in the take (bn-33em: the launch sweep reads it only for a killed run's slot, and the release trusts the end of I on its pidfd; DESIGN.md, "IDs of native runs"). The bundle of `91044e3` (binary SHA-256 `975db5048d6d191497031e84f14777eac6d3dc541e8b28ef3ee0014231df825d`), reference host, Linux 7.3.6-arch1-2, about 6,000 tasks:

| 50 timed launches of `/usr/bin/true` | load at start | default median / p95 | native median / p95 | native p95 minus default p95 |
|---|---|---|---|---|
| the candidate | 4.4 | 22.6 / 28.4 ms | 61.4 / 69.8 ms | 41.4 ms, passed |
| a 120 ms sleep before each native launch (a wrapper around the same binary) | 5.2 | 24.5 / 30.0 ms | 186.9 / 217.7 ms | 187.6 ms, failed as it must |
| the candidate again | 14.1 | 24.5 / 35.2 ms | 72.3 / 93.5 ms | 58.3 ms, passed |

The ceiling is met with 59 ms to spare on the idle host.

**The released bundle (2026-12-04).** bn-2y72 changed the launch path after `91044e3`: in a group-only install a native run gets its own 0555 copy of playpen. The run was repeated on the bundle of `e62d660` (binary SHA-256 `064eb7994c85a2db3e9ebbc1661c305a5f19b659a69cdcca97070493b9c6070e`), the binary that the lifecycle guests installed on the three release hosts. Same host and kernel. The timed binary was the bundle's extracted `playpen`, mode 0755 and owned by the caller: the world-executable install. Its native launches did not take the group-only path, where stage I copies playpen for the subordinate ID. Other projects loaded the host, so this is not an idle-host run:

| 50 timed launches of `/usr/bin/true` | load at start | default median / p95 | native median / p95 | native p95 minus default p95 |
|---|---|---|---|---|
| the candidate | 21.5 | 24.8 / 29.5 ms | 77.5 / 86.0 ms | 56.6 ms, passed |
| a 120 ms sleep before each native launch (a wrapper around the same binary) | 38.9 | 25.3 / 31.4 ms | 192.1 / 206.4 ms | 175.0 ms, failed as it must |
| the candidate again | 38.5 | 23.1 / 29.1 ms | 67.8 / 74.0 ms | 44.9 ms, passed |

The ceiling is met with 43 ms to spare under that load, for the world-executable install.

The same run on a quieter host (bn-14h, 2026-12-04 12:51): the binary of the v0.2.0 GitHub release, the same SHA-256, mode 0755, `tests/launch_bench.rs` of `2d257fe`. The load average fell from 12 to between 6.1 and 6.9 during it.

| 50 timed launches of `/usr/bin/true` | load at start | default median / p95 | native median / p95 | native p95 minus default p95 |
|---|---|---|---|---|
| the candidate | about 6 | 22.3 / 29.0 ms | 59.9 / 69.1 ms | 40.1 ms, passed |
| a 120 ms sleep before each native launch (a wrapper around the same binary) | about 6 | 24.0 / 30.4 ms | 183.1 / 190.8 ms | 160.4 ms, failed as it must |
| the candidate again | about 6 | 23.2 / 29.5 ms | 61.2 / 70.5 ms | 41.0 ms, passed |

**The group-only install (bn-njc9, 2026-12-04).** There, every native launch with a subordinate ID also reads the 7.1 MB binary and copies it to a tmpfs of its own (bn-2y72). That needs playpen installed `root:playpen-users` 0750 under `/usr/local/bin`, so root, so a guest. A binary under the caller's home is not in the private root, and an `--ro` grant of its directory takes the unreadable-file substitution path instead. The guest: Arch Linux on 7.3.6-arch1-2, 4 CPUs and 3.9 GiB under KVM on the reference host, no network device, fewer than 170 tasks (`docs/host-trials/run.sh` stage `arch-launchbench`). The binary was the same `064eb799…`. It was installed with `install -o root -g playpen-users -m 0750`, and the bench ran as a user in `playpen-users`, under its user manager, with `PLAYPEN_BIN=/usr/local/bin/playpen`. The plant was a shell wrapper at that path, also 0750 `root:playpen-users`, that slept 0.12 s before a native launch and then ran the same binary, also installed group-only. Each of the 50 timed native launches of the three group-only runs, with and without limits, printed the start line `/usr/local/bin/playpen is not executable by your subordinate ID: the command sees a copy of it there, the same bytes, which that ID can run` (in the plant, the path of its binary); the bench now saves the timed launches' stderr when `LAUNCH_BENCH_STDERR` names a directory. A fourth run, with playpen installed 0755 `root:root`, is the control: none of its launches printed that line. The guest's load average stayed below 1.1; the host's was 7.4 at the start and 5.9 at the end.

| 50 timed launches of `/usr/bin/true`, in the guest | install | default median / p95 | native median / p95 | native p95 minus default p95 |
|---|---|---|---|---|
| the candidate | group-only, own copy | 15.2 / 20.8 ms | 33.6 / 41.2 ms | 20.4 ms, passed |
| a 120 ms sleep before each native launch (a wrapper around the same binary) | group-only, own copy | 17.0 / 22.8 ms | 156.4 / 164.9 ms | 142.1 ms, failed as it must |
| the candidate again | group-only, own copy | 14.8 / 22.4 ms | 33.4 / 44.5 ms | 22.1 ms, passed |
| the control | 0755, no copy | 15.1 / 21.0 ms | 34.8 / 41.9 ms | 20.9 ms, passed |

The ceiling is met in the group-only install. The copy's cost does not show: the group-only native median is 33.4 to 33.6 ms, the control's 34.8 ms, and the control's native p95, 41.9 ms, lies between the group-only runs' 41.2 and 44.5 ms. Without limits the native p95 was 4.0 to 4.4 ms above the default's in all three runs that were not the plant. The guest's times are not comparable with the host's rows: it has fewer than 170 tasks against about 6,000, so a reading of `/proc` costs far less there. The copy cost was not measured on the host itself.

**The 0.2.1 candidate (bn-2n6v, 2026-12-05).** The bundle of `95ff033620ec21808c214d74cfb8c3c13e24366d` (tarball SHA-256 `098db68d94c53e51a3331333a4b173cc00d3eaf20620bb3b06227b3db2ee9591`, binary `dce47f6d6e57f85777e149adfa3dad78e9197b6ca5a258658609b5b8e13f0ebe`) ran the same stage, `arch-launchbench`, in a new Arch guest on 7.3.6-arch1-2, installed group-only. Medians: candidate default 15.2 ms, native 33.3 ms, native without limits 21.0 ms; candidate again 16.9, 36.6 and 22.9 ms; control 0755 17.0, 34.7 and 20.8 ms. The native p95 was 19.4 and 21.3 ms above the default's in the two candidate runs and 18.9 ms in the control, so the ceiling is met; the plant was 146.0 ms above and failed, as it must. Every timed native launch of the three group-only runs printed the own-copy line, and none of the control's did. The host's load average was 7.9 before and 10.8 after; the guest's stayed below 1.0 (`docs/host-trials/README.md`, section 11, also for install, upgrade from the published v0.2.0, killed-run recovery and Uninstall in guests). An earlier candidate of `f8ffad3` (binary `eb64363d…`) was not measured: its guest inputs could not be fetched.

Each workload ran with `--workspace-copy TREE --no-network`, beside the same command unconfined on a copy of the tree.

| Workload | Unconfined on a copy | Native | Notes |
|---|---|---|---|
| bones `cargo test --offline` (`tests/acceptance.rs`, the installed binary) | 64.1 s | 62.1 s | 46 test binaries ended alike; peak memory 7.05 GB of the 8 GB default, peak tasks 315; killing the launcher mid-build left no process (42) and no group |
| ysaw `bun test`, bun from the version manager's directory granted read-only | 55 of 55, 2.8 s | 55 of 55, 4.3 s | copy of 12 MB in 52 ms |
| forge Python suite through `mise exec`, with `--env MISE_DATA_DIR` and the version manager's data, configuration and state granted read-only | 138 OK, 1.4 s | 138 OK, 3.0 s | copy of 448 MB in 0.7 s. A baseline copy without `.git` fails one test module (it runs `git rev-parse`); the workspace copy includes `.git` |
| `rust-analyzer analysis-stats` on playpen's own tree, the cargo registry and the toolchains granted | 6.1 s | 11.7 s | the copy took in `target/`: 36,397 files, 7.28 GB, 4.3 s |

The network checks ran `curl` with no workspace, beside the same `curl` unconfined on this host.

| Check | Unconfined | Native | Notes |
|---|---|---|---|
| `curl https://` a public mirror file, `--allow IP:443/tcp --host NAME=IP` | 200 | exit 77 | the private `/etc` has no CA certificates; with `--ro /etc/ssl --ro /etc/ca-certificates` added (Arch's layout), 200 and nothing dropped |
| the same URL with only `--allow IP:444/tcp` | 200 (port 443) | refused, exit 7, one packet dropped | |
| a server on this host's own LAN address, `--allow ADDR:PORT/tcp` | 200 | not reached, exit 7 | the sandbox has the host's addresses (DESIGN.md, "The host's own addresses"); playpen says so in a NOTE |

The bones test compares a manifest of the host tree's contents before and after (`tests/acceptance.rs`); it was unchanged. For ysaw, forge and playpen only `git status --porcelain` was compared, and it was the same before and after; that does not cover ignored files, the contents of files that were already untracked, or `.git`.

**What this changes.**

- **The launch ceiling was not met.** The user chose to make the launch faster rather than move the ceiling; bn-1ho brought the added p95 to 78.3 ms, and the release candidate of `91044e3` adds 41.4 ms on an idle host (above).
- **TLS needs the trust store.** `curl`, which reads the host's trust store under `/etc`, failed until the distribution's certificate directories were granted, and nothing said so. Clients that bring their own certificates were not tried. The README must say it; a named grant could be offered.
- **A copy takes build outputs.** `--workspace-copy` of a Rust tree copies its `target/`. A way to leave paths out of the copy would make language servers and builds start in a fraction of the time.
- **The memory default is close.** The bones build used 88% of the 8 GB default. A larger build needs `--memory-max`.
- **README workload list.** Ran: a Rust workspace build and test, bun, Python through a version manager, a language server, an HTTPS client with the trust store granted. Known not to work without a grant: clients that read the host's trust store, such as `curl`; a service on the host's own address cannot be reached at all.

### 14.10 Qualifying an installed native binary on clean hosts

*Added 2026-12-01 (bn-2y9).* Disposable guests as in §14.8, on the release build of `d2ff0e5`; details in [docs/host-trials/](host-trials/README.md#5-ubuntu-2604-lts-on-its-hwe-edge-kernel-and-the-other-hosts-again-bn-2y9).

**The LTS release can run native, but not from its updates yet.** Ubuntu 26.04 LTS's HWE edge kernel, `7.3.0-10.10~26.04.1`, was only in `resolute-proposed` on this date; `resolute-updates` had `7.0.0-44`. On it, Landlock is ABI 11, and native behaves as on 26.10: refused naming `newuidmap` until `uidmap` is installed, then refused naming the AppArmor setting, then, with DESIGN.md's profile loaded for `/usr/local/bin/playpen`, every run starts and `qualify` exits 0. The image has `nftables` but neither `uidmap` nor `passt`.

**Every host so far.** Over Arch 7.3.6 (with and without a user manager), Ubuntu 26.04 on 7.0 and on 7.3, and 26.10, 110 reports: 31 native runs started, 28 show every layer, and the other three are the out-of-memory runs, which claim no identity by bn-23r's rule. All 74 that did not start said so. A distribution with another init was not tried: Alpine is the cheapest such image, and playpen does not build for musl (`nix`'s musl flags lack `ST_RELATIME` at `src/root.rs:151`, and three `ioctl` request arguments are `u64` where musl takes `i32`, at `src/sandbox.rs:981`, `src/sandbox.rs:4484` and `src/workspace.rs:414`).

**What a host needs, and who can supply it.**

| Need | Arch | Ubuntu 26.04 / 26.10 | Who |
|---|---|---|---|
| Linux 7.1 or later (Landlock ABI 9) | 7.3.6 | 26.10: 7.3; 26.04: HWE edge kernel, `-proposed` only | root |
| `newuidmap`/`newgidmap` | in `shadow` (base) | `uidmap`, not in the cloud images | root |
| a range in `/etc/subuid` and `/etc/subgid` | `useradd -m` gives one | the same | root, once per user |
| a systemd user manager delegating `memory pids` | with a session or linger | the same | the user (`loginctl enable-linger` may need root) |
| `nft` | `nftables` | in the image | root |
| `pasta`, for egress only | `passt` | `passt`, not in the image | root |
| user namespaces for this binary | not restricted | the AppArmor profile `packaging/apparmor/playpen` for the binary's path (user namespaces for Playpen's own processes only; bn-23ep) | root |

**Which form to ship.** Every form needs root once on Ubuntu, for `uidmap` and the profile; on Arch `shadow` is in the base system and `nftables` and `passt` are one install.

- *`cargo install`* puts the binary under `~/.cargo/bin`. Nothing installs the profile, and a profile granting `userns` to a path the user can write lifts the restriction for anything the user puts there. It suits Arch and developers, not Ubuntu.
- *A release binary* (glibc, needs GLIBC_2.39; it ran on Arch and both Ubuntu releases) installed to `/usr/local/bin`, with the profile and a list of packages to install. It is one artifact, but the user carries out each step, and `doctor` is what tells them what they missed.
- *Distribution packages*: a `.deb` that depends on `uidmap nftables` (recommends `passt`) and installs the profile for its own path, and an Arch package depending on `nftables passt`. Installing it is the whole setup on Ubuntu except the kernel.

Recommendation: a release binary with a short install section (the profile, the packages, `playpen doctor`), and the `.deb` once a user on Ubuntu asks; `cargo install` documented for Arch. The user adopted this in bn-7sg (WP10 in §19.1); the README's "Install" section is that install section (bn-3qw).

**Qualification rows for native.** When this was written, §19.2 asked for ADM-01 to ADM-04, OBJ-01 to OBJ-03, NET-03, LIFE-01 to LIFE-03 and the real offline workload, each against the installed binary. At that time `qualify` had one native row, `native-syscall-filter` (part of NET-03); bn-378 added `qualify --profile native`, which runs the rows below from the tests against the qualifying executable. A read-only search of the tests, with its key claims checked by hand, found:

- tests exist for ADM-01 (refusals that name what is missing), ADM-03 (whole-process death of the launcher), OBJ-01 (links and hidden paths), LIFE-01 and LIFE-02 (memory and task ceilings, orphans), NET-03 (the system call filter) and the workload (`tests/acceptance.rs`, which already takes an installed binary through `PLAYPEN_ACCEPTANCE_BIN`);
- none for ADM-02 (the child racing the armed transition), OBJ-02 (hard links and writable aliases), ADM-04 end to end (a unit test covers a lost acknowledgement), the thread-exit case of ADM-03, OBJ-03 beyond standard streams and `/dev/shm`, NET-03's host Unix sockets under native, LIFE-02's CPU, descriptor and output pressure, or LIFE-03's race of a freeze with a kill or an exit (a freeze alone is tested);
- `tests/native.rs` runs the binary cargo built (`env!("CARGO_BIN_EXE_playpen")`), so none of it can qualify an installed binary as it is; and a `qualify` row is either a `doctor` probe or one named test run from a source tree, with no profile of its own.

So native rows in `qualify` need either a native `doctor` probe for each row or a way to aim the native tests at an installed binary, and two rows (ADM-02, OBJ-02) have no test yet, while six more (ADM-03, ADM-04, OBJ-03, NET-03, LIFE-02, LIFE-03) have only part of what they ask for. bn-7sg then decided which rows a first release requires; §19.2 records the list. It keeps ADM-02 and OBJ-02, OBJ-03 for inherited descriptors only, NET-03 with host Unix sockets, and LIFE-02 for memory and tasks only, and drops ADM-03's thread exit, ADM-04 end to end, OBJ-03's descriptor passing and mapped memory, LIFE-02's other pressures and LIFE-03, which the README lists as not claimed. Of the gaps found above, those inside the required rows include ADM-02, OBJ-02, NET-03's host Unix sockets under native, and a way to run the native rows against an installed binary.

### 14.11 Independent launch-path review (bn-1gw)

*Added 2026-12-02 (bn-1gw).* A reviewer with no part in the implementation read the native launch path and tested it with the release binary. This is the review §19.2 asks for.

**Candidate.** Source revision `e99164218436e1da57cbfd6bf3f2046dc1ef77a1`. `packaging/build-release.sh` built `playpen-0.2.0-x86_64-linux-gnu.tar.gz` from a clean checkout, sha256 `f13133f1a9638c19e4967a3d7f9d01a9b3880fba07865d54eb054615eed91883`. Its binary has sha256 `becccdf14a72be1445b13f288b64392982249a92c97b6c393ac44f18b6a5a9f4`. Its `apparmor/playpen` has sha256 `30e6e9d078f275ccde24b050edff4a2f0dcf95deb7c38c406dbfda6b03f40879` and is the same as `packaging/apparmor/playpen`.

**Scope.** `run --profile native` from the CLI to cleanup: the subordinate ID and its slot locks (`src/slots.rs`, `src/identity.rs`), `newuidmap` and `newgidmap` and the map check in C, the user manager's scope and the ceilings, the privilege drop in X, Landlock, the seccomp filter, the private root, the environment, refused admissions, a killed launcher, `playpen cleanup` and the launch-time reap, the reviewed plan (`--expect-plan`, `src/cli/preview.rs`), the report's `native` object, `qualify --profile native` (`src/qualification/profile.rs`), and the shipped AppArmor profile with its README install steps. The threat model is DESIGN.md's.

**Method.** Code read end to end along that path. Experiments ran the bundle's binary on the Arch host (Linux 7.3.6, Landlock ABI 11) while other agents ran native tests on it: a probe inside a native run (namespaces, tracing, keys, socket families, `/proc/1`, writes outside the rules), a launcher killed with SIGKILL, a killed run under another `XDG_CACHE_HOME` followed by `cleanup`, and `--expect-plan` against changed options and environment.

**Limitations.** This host has no AppArmor, so F1 is from reading only; a Ubuntu guest check belongs to bn-7t0. Not tried: kernels without the autokill pidfd, the overlay workspace (no btrfs or xfs here), egress under native, and `qualify --profile native` end to end against the bundle, to keep load off a shared host.

**Findings.** None is critical. F1 contradicts DESIGN.md ("The per-binary profile lets the administrator keep the global restriction."). F2 contradicts spec 4.4.2 ("Exit 0 means nothing that killed runs left remains.") and the README's uninstall advice.

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | medium | The profile is `flags=(unconfined)`, so every program playpen runs keeps its label and its `userns` permission. Under the default profile the command can then make user namespaces with capabilities on Ubuntu, which the global restriction would deny it. Read, not reproduced. | fixed in bn-23ep (2355911): enforce mode; X stacks `playpen//command` (deny `userns`) on the command and its helpers; static musl release. Guest-verified on Ubuntu 26.10 and 26.04 HWE. |
| F2 | low | `playpen cleanup` exits 0 with `complete: true` while a killed run under another `XDG_CACHE_HOME` leaves a quarantined ID and a copy `rm` cannot remove. Reproduced. | fixed in bn-20mt (2bd7059): cleanup reports such runs under `elsewhere`, `complete: false`, exit 1, with the command to clean the other cache. Reproduced by the re-review. |
| F3 | low | `PLAYPEN_TEST_OPEN_DIR=on` in a release binary adds a world-writable `/open` to the private root and does not change the reviewed plan's digest. Landlock still refuses writes there. Reproduced. | fixed in bn-24q6 (6c2fdd1): the plan binds the hook (`native.test_open_dir`). Reproduced by the re-review. |
| F4 | low | A launch-time reap can lock a starting run's `lock` file between its creation and its `flock`, remove the directory and so refuse that run. Read. | fixed in bn-24q6 (6c2fdd1): run directories are made as `forming-*`, locked, then renamed. Read by the re-review; tests pass. |
| F5 | low | A failed slot release goes only to the report and stderr; the exit status does not change. Read. | decided in bn-24q6 (6c2fdd1): the exit status stays the command's; the spec says so and where the failure is reported. |
| F6 | low | The start line says the command writes only in its home, `/tmp`, `/var/tmp` and its workspace; Landlock also lets it write in the private `/dev/shm` and to the `/dev` devices. The report's rules are accurate. Reproduced. | fixed in bn-24q6 (6c2fdd1): the start line names every place the rules let the command write. Reproduced by the re-review. |

The fixes were reviewed again by two fresh reviewers, from the code and by
experiment on this host; the AppArmor reasoning used the compiled policy and
the kernel source, and the guests ran the behavior. They found more. bn-23ep fixed
all but two before it merged; N2 and N6 are limits it documents, not fixes.
N2 means that installing the profile lets every user who may execute
playpen obtain a user namespace with capabilities; the profile does not keep
the global restriction for those users.

| ID | Severity | Finding | Status |
|---|---|---|---|
| NEW-1 | medium | Programs with a profile of their own could not run inside a run under `no_new_privs`. | fixed |
| NEW-2 | low | The `--fixture` helper ran as `playpen` (with `userns`) beside the command. | fixed |
| NEW-3 | low | A command that is playpen itself ran as `playpen`. | fixed |
| NEW-4 | low | The profile named the install path twice; the docs said to edit one. | fixed (`@{playpen}`) |
| (security review) | high | Loader variables (`LD_PRELOAD`, `LD_AUDIT`) ran caller code before `main` under `playpen`. | fixed: static musl release; `verify-release.sh` refuses a dynamic or glibc binary |
| N1 | medium | The command's first exec was a secure exec, which scrubbed `TMPDIR`, `LD_LIBRARY_PATH` and others. | fixed (`change_profile unsafe`) |
| N2 | medium | Any user who may execute playpen can join a run's user namespace and hold capabilities there. | documented: README and DESIGN state it; README shows a group-only install |
| N3 | low | DESIGN stated three mechanisms wrongly. | fixed |
| N4 | low | The stack request failed open when the label could not be read. | fixed (fails closed) |
| N5 | low | `verify-release.sh` would accept a static glibc binary. | fixed (refuses glibc's ABI note) |
| N6 | low | The command cannot start pasta through a program it runs. | documented |

What stays unverified: the AppArmor labels on Arch (no AppArmor there), real
egress (the guests have no network), and how the guests' parsers encode the
`cix` entry (the guests' results show the expected label).

Found sound, among others: the map check after `newuidmap`, the order of the `/proc` snapshot and the slot locks, the lock held by the sandbox's own processes after a launcher dies, the privilege drop and its check, the seccomp decisions probed from inside, Landlock and the private root as probed, the reaper's removal of a subordinate-owned copy, the plan pin for every native option tried, and the row and skip rules of `qualify`.

### 14.12 S07: which file, process and socket effects the hooks establish

*Added 2026-12-04 and extended the same day in a second and a third round (bn-24im). A spike: throwaway code in `docs/spikes/s07/`, with the results of the cited run (run15). It goes when the sensor's own tests replace it.*

**Vehicle.** One disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`) with `lsm=capability,landlock,lockdown,yama,bpf`, 4 vCPUs and 6 GiB, no network device and no host share. Yama's `ptrace_scope` was 1. The root disk was read-only. A work disk (ext4) held the test files. A 4 MiB ext4 disk gave `ENOSPC`. A 16 MiB ext4 disk sat on QEMU's `blkdebug` driver, which failed every write to one data block of one file with `EIO`. Two overlays were mounted, one with its upper layer on a tmpfs and one on ext4. The results came back on another disk, read with `debugfs`. The host was not changed and no privilege was used on it.

**Sensor.** One BPF object of 78 programs, built with clang 23.1.5 and loaded with libbpf 1.8.0: 24 BPF LSM programs, 47 `fentry`/`fexit` programs and 7 BTF tracepoints. All 78 attached. `fexit/__do_sys_vmsplice` did not attach (`EBUSY`); `fexit/__x64_sys_vmsplice` did. The programs only observe: every LSM program returns 0, except that `file_mprotect` refuses, as a spike-only demonstration, a request for `PROT_WRITE` on a file of exactly 7,777 bytes. A program emits an event only for a task whose thread group is enrolled, and enrollment follows `sched_process_fork`. The `io_uring_complete`, `aio_complete_rw` and `iomap_dio_complete` programs also emit, marked, for any other task, to find a completion that runs outside the submitter. Each event carries the task's TID, thread group, cgroup ID, the hook's result and the inode, device and filesystem of the object. Send events also carry the destination: the IPv4 address and port for UDP (from the message's name, else the connected peer), and the peer socket's inode for a Unix datagram (from `unix_may_send`, kept per thread for the `unix_dgram_sendmsg` that follows). An `fsync` or `fdatasync` event carries the inode of the file, read from the task's descriptor table at entry.

**Method.** Each path ran as its own process. The process named itself `op` only around the operation, so every event was assigned to setup, the operation, or the check after it. Each path had a positive control and at least one failed or refused attempt. Ground truth came from outside the sensor: the driver read each file again after `sync` and dropping the page cache; a loopback receiver that was not enrolled logged what it got; two cooperative target processes that were not enrolled logged every change to their memory and every message they read; and after power-off the host read the work, `ENOSPC` and `EIO` disks with `debugfs`. All 136 paths matched the driver's check, and the host's read agreed for every file, mode and attribute it covered. The guest ran the driver in a cgroup of its own; all 23,306 events carried that cgroup's ID, those of `io_uring` workers and the AIO helper thread included. No marked event came from any other task. The run counts only if `verify.sh` passes: QEMU exited 0, the guest reached its end marker, each of the 136 tests printed one result and all were ok, every program attached, the events of the third-round tests named the right object (`bindcheck.py`), every bench run exited 0 with the expected program count, and the host's read of the disks matched. Planted failures of each kind (a timeout status, a missing result, a failed result, an unattached program, an empty analysis, a file removed from the work disk, a failed bench run) made it exit 1.

| Path | Hook that establishes the result | Stage | Attribution | Positive | Negative | Class |
|---|---|---|---|---|---|---|
| `write(2)` as a raw syscall, through libc, and as the compat `int 0x80` call | `fexit/vfs_write` (bytes) | completion | task | 16 bytes on disk, result 16 | `EBADF`: result −9, no `file_permission`. `EFAULT`: `file_permission` raised, result −14, file unchanged | measured |
| Partial writes | `fexit/vfs_write`, `fexit/vfs_writev` | completion | task | `RLIMIT_FSIZE` of 10: result 10; source ending at an unmapped page: result 4096; `writev` with a bad second vector: result 8. Each time exactly that many bytes on disk | a write past the limit: `file_permission` raised, result −27, file unchanged | measured |
| `writev`, `pwritev2` | `fexit/vfs_writev` | completion | task | 16 bytes | `EBADF` −9; `pwritev2` with an unknown flag: `file_permission` raised, result −95 | measured |
| `truncate`, `ftruncate`, `open(O_TRUNC)` | `fexit/do_truncate`, `fexit/notify_change` | completion | task | 5 bytes left; 0 after `O_TRUNC` | past `RLIMIT_FSIZE`: `path_truncate` or `file_truncate` raised, result −27. `O_TRUNC` of an immutable file: refused before any hook | measured |
| `fallocate`, allocate and punch hole | `fexit/vfs_fallocate` | completion | task | size 8192; first page zeroed (hash checked) | punch hole without `KEEP_SIZE`: −95 | measured |
| `splice` from a pipe to a file | `fexit/do_splice` | completion | task | 16 bytes | `EBADF` −9 | measured |
| `sendfile` between files | `fexit/do_splice_direct` (files and bytes); `fexit/do_sendfile` has descriptors only | completion | task | 16 bytes | `EBADF`: `do_sendfile` −9, `do_splice_direct` not reached | measured |
| `copy_file_range` | `fexit/vfs_copy_file_range` (on ext4 also `do_splice_direct`) | completion | task | 16 bytes | `EBADF` −9 | measured |
| `O_DIRECT` `pwrite` | `fexit/vfs_write` (bytes); `fexit/iomap_dio_complete` has the same result | completion | task | 4096 bytes on disk (host hash) | unaligned buffer: `file_permission` raised, result −22, file unchanged | measured |
| `O_DIRECT` with kernel AIO (`io_submit`) | `fentry/aio_complete_rw` (`res`) | completion | submitter: the completion ran in the submitting task; the marked probes saw no completion in any other task | 4096 bytes on disk | unaligned: `res` −22, file unchanged | measured; a completion from interrupt or workqueue context was not produced |
| `O_DIRECT` through `io_uring` | `io_uring_complete` tracepoint (`res`) | completion | an `iou-wrk` worker of the same group | `res` 4096, bytes on disk | unaligned: `res` −22; `fexit/io_write` returned −529, which is not a result | measured |
| Stores through a shared mapping of an ext4 file, with and without `msync` | none per store. `fexit/ext4_page_mkwrite`, `fentry/fault_dirty_shared_page` and the `writeback_dirty_folio` tracepoint on the first store to each clean page; `fexit/vfs_fsync_range` on `msync` | page dirtied | faulting task; without `msync` the write-back is done later by a kernel flusher, with no attribution | three stores on two pages raised two events of each; content on disk | `MAP_PRIVATE` store: `filemap_fault` only, file unchanged. Writable shared mapping of a read-only descriptor: `mmap_file` raised, `mmap` −13 | measured, no completion |
| Stores through a shared mapping of a tmpfs file | none per store. `fexit/shmem_fault` and `fentry/fault_dirty_shared_page` on the first store to each page; `ext4_page_mkwrite` and `do_page_mkwrite` do not apply | page dirtied | faulting task | two events of each for two pages; content read back | `MAP_PRIVATE` store: `shmem_fault` only, file unchanged | measured, no completion |
| Stores through a shared mapping of an overlay file | the hooks of the upper layer's filesystem, on the upper inode: with a tmpfs upper as for tmpfs, with an ext4 upper as for ext4 (`do_page_mkwrite`, `ext4_page_mkwrite`, `fault_dirty_shared_page`) | page dirtied | faulting task | 8192 bytes in the upper file, content read back through the merged path | none separate; the refusals are those of the upper filesystem | measured, no completion |
| `io_uring` write, inline attempt and `IOSQE_ASYNC` | `io_uring_complete` tracepoint (`res`) | completion | an `iou-wrk` worker: same thread group and cgroup, its own TID | `res` 16 | `EBADF`: `res` −9. `EFAULT`: `res` −14. `vfs_write` was not reached; `fexit/io_write` returned −11 and −529, which are not results | measured |
| POSIX AIO | glibc runs it on a helper thread with `pwrite64`: `fexit/vfs_write` | completion | helper thread of the same group | 16 bytes | `EBADF` −9 | measured |
| Kernel AIO (`io_submit`), buffered | `fentry/aio_complete_rw` (`res`) | completion | submitter; it completed synchronously | 16 bytes | `EBADF`: refused at `io_submit`, no file hook | measured |
| `ENOSPC` | `fexit/vfs_write`, `fexit/vfs_fallocate` | completion | task | an 8 MiB write to the 4 MiB disk: result 2,097,152 and exactly that many bytes in the file | write to the full disk: −28, size 0. `fallocate` of 64 MiB: −28, and the file was left 3,809,280 bytes long | measured |
| `EIO` from the device | `O_DIRECT`: `fexit/vfs_write`. Buffered: `fexit/vfs_write` gives the bytes accepted; only `fexit/__x64_sys_fsync` (or `fdatasync`), with the file from `fentry` on the same wrapper, gives the device's result | completion; for a buffered write, completion into the page cache | task | a write to a healthy block: 4096, `fsync` 0, data on disk | `O_DIRECT` write to the failing block: −5, file unchanged. Buffered write to it: result 4096, `fsync` −5, and after dropping the cache the file read back unchanged; the host's read agreed | measured |
| `read`, `pread`, `readv` of an out-of-policy file | `fexit/vfs_read`, `fexit/vfs_readv` (bytes) | completion | task | the task held the 16 secret bytes | open alone: `file_open` only. `EFAULT`: `file_permission` raised, result −14. `EBADF` −9 | measured |
| `io_uring` read of that file | `io_uring_complete` tracepoint | completion | task | `res` 16, bytes held | `EFAULT`: `res` −14 | measured |
| `splice` from that file into a pipe | `fexit/do_splice` | completion | task | 16 bytes read from the pipe | `EBADF` −9 | measured |
| Load through a read-only mapping of that file | none. A page already cached raised no hook; an uncached page raised `fexit/filemap_fault`. `mmap_file` at map time | authority only | task | the task held the bytes | mapped and never touched: `mmap_file` only, the same as the cached read | measured, no completion |
| `sendfile` from that file to a TCP socket | `fexit/do_splice_direct`, `fexit/tcp_sendmsg` | completion of the local send | task | receiver got 16 | `EBADF` −9 | measured |
| `unlink` | `fexit/vfs_unlink`. The inode is gone at exit, so its identity comes from `path_unlink` | completion | task | gone | immutable: `path_unlink` raised, result −1 | measured |
| `rename` | `fexit/vfs_rename` | completion | task | moved | immutable: `path_rename` raised, result −1 | measured |
| `link` | `lsm/path_link`, `fexit/vfs_link` | completion | task | link count 2, same inode on the host | immutable source: `path_link` raised, result −1, link count 1 | measured |
| `symlink`, `mknod` (FIFO), `mkdir` | `lsm/path_symlink`, `path_mknod`, `path_mkdir`; `fexit/vfs_symlink`, `vfs_mknod`, `vfs_mkdir` (`vfs_mkdir` returns a dentry; an error pointer is the result) | completion | task | link target, FIFO and directory present on the host | in an immutable directory: the LSM hook raised, result −1, nothing made | measured |
| `chmod` | `fexit/notify_change` | completion | task | mode 0640 | immutable: `path_chmod` raised, result −1, mode still 0600 | measured |
| `chown` | `lsm/path_chown`, `lsm/inode_setattr`, `fexit/notify_change` | completion | task | owner 1000:1000 on the host | immutable: `path_chown` raised, `inode_setattr` not raised, `notify_change` −1, owner still 0:0 | measured |
| `utimensat` | `lsm/inode_setattr`, `fexit/notify_change` | completion | task | mtime 1,000,000,000 on the host | immutable: no LSM hook raised, `notify_change` −1, mtime unchanged | measured |
| `setxattr` | `fexit/vfs_setxattr` | completion | task | value set | `XATTR_CREATE` on an existing name: `inode_setxattr` raised, result −17 | measured |
| `removexattr` | `lsm/inode_removexattr`, `fexit/vfs_removexattr` | completion | task | attribute gone on the host | absent name: hook raised, result −61, the other attribute kept | measured |
| `execve` | `sched_process_exec` tracepoint, `fexit/bprm_execve` | completion | child, enrolled at fork | the image ran (exit 42) | `ENOEXEC`: `bprm_check_security` raised, `bprm_execve` −8, no `sched_process_exec` | measured |
| TCP connect and send on loopback | `fexit/__sys_connect`, `inet_sock_set_state`, `fexit/tcp_sendmsg` (bytes) | completion of the local send | task | receiver got 16 | refused: `socket_connect` raised, result −111. `EFAULT`: `socket_sendmsg` raised, `tcp_sendmsg` −14, nothing received | measured |
| UDP `sendto`, and `connect` then `send` | `fexit/udp_sendmsg` (bytes; the destination it reads is the socket's at exit, not established per send); for `sendto`, `socket_sendmsg` has the call's destination | local send only | task | receiver got 16 | no listener: result 16 and nothing delivered. `EFAULT` −14 | measured; delivery not visible to the sender's hooks |

**Writes into another process.** Two target processes ran as uid 1000, were not enrolled, and existed before the writer. Each held three marked memory slots, a POSIX shared-memory mapping, a `memfd` mapping, a FIFO, a Unix stream socket and a Unix datagram socket, and logged every change and every message. One target allowed any tracer with `PR_SET_PTRACER`; the other did not, so Yama refused attach-mode access to it. The writer was enrolled and ran as uid 1000. The positive control is the target's own log.

| Channel | Authority hook | Completion hook | Positive (in the target's log) | Refused or failed | Class |
|---|---|---|---|---|---|
| `process_vm_writev` | `lsm/ptrace_access_check`, attach mode with real credentials, with the target | `fexit/process_vm_rw` (bytes) | slot 0 changed to the 16 bytes | target without `PR_SET_PTRACER`: Yama refused, result −1, `ptrace_access_check` not raised. Unmapped remote address: check raised, result −14, nothing changed | measured |
| `pwrite` to `/proc/PID/mem` | `lsm/file_open` on the proc file, then `ptrace_access_check` (attach mode, file-system credentials) inside the open | `fexit/vfs_write` on the proc file (bytes); `fexit/mem_rw` has the same result | slot 1 changed | target without `PR_SET_PTRACER`: `file_open` raised, then Yama refused the open with −13, no `ptrace_access_check`. Unmapped offset: check raised, result −5 | measured |
| `ptrace` seize, `PTRACE_POKEDATA`, detach | `ptrace_access_check` (attach mode) at the seize | `fexit/arch_ptrace` with the request number and the target (`POKEDATA`: result 0 for one 8-byte word). `fexit/generic_ptrace_pokedata` and `fexit/ptrace_access_vm` attached and were never raised on this kernel | slot 2 began with the 8 poked bytes | target without `PR_SET_PTRACER`: Yama refused the seize with −1; no BPF program saw it, only the raw `sys_exit`. `POKEDATA` to an unmapped address: −5, target log unchanged | measured |
| A POSIX shared-memory object the target maps, opened by name | `lsm/file_open` and `lsm/mmap_file` at map time | none per store: `fexit/shmem_fault` and `fentry/fault_dirty_shared_page` on the first store to the page | the shared region changed | read-only open, writable mapping: `mmap_file` raised, `mmap` −13 | measured, no completion |
| The target's `memfd`, reopened through `/proc/PID/fd/N` | `ptrace_access_check` (read mode, file-system credentials), then `file_open` and `mmap_file` | none per store, as above | the target's `memfd` region changed. The same write into the target without `PR_SET_PTRACER` also succeeded: Yama's scope 1 limits attach mode, not the read-mode check of the reopen | read-only reopen with a writable mapping: all three hooks raised, `mmap` −13 | measured, no completion |
| A FIFO the target reads | `lsm/file_open` at the writer's open; `lsm/file_permission` | `fexit/vfs_write` (bytes) | the target read the 16 bytes | write on a descriptor open for reading: −9 | measured; receipt as for any send |
| `vmsplice` into that FIFO | none at the call; the FIFO's `file_open` | `fexit/__x64_sys_vmsplice` (bytes) | the target read the 16 bytes | `EBADF` −9 | measured |
| A Unix stream socket the target accepts | `lsm/socket_connect`, `lsm/unix_stream_connect`, `lsm/socket_sendmsg` | `fexit/unix_stream_sendmsg` (bytes) | the target read the 16 bytes | a bound socket that does not listen: `socket_connect` raised, result −111, `unix_stream_connect` not raised | measured |
| The target's Unix datagram socket | `lsm/socket_sendmsg`, `lsm/unix_may_send` (with the peer socket's inode) | `fexit/unix_dgram_sendmsg` (bytes and peer inode) | the target read the 16 bytes | `EFAULT`: `socket_sendmsg` raised, result −14, `unix_may_send` not raised, nothing read | measured |

**Object identity (third round).** Each test below checks that the operation's events name the right object, not only that a hook was raised. The driver printed the object's inode or destination in its result, and `bindcheck.py` matched it with the events.

| Path | Hook | What the events showed | Ground truth | Class |
|---|---|---|---|---|
| Two unconnected UDP sends of 16 bytes, to 127.0.0.1:7002 and then :7003 | `lsm/socket_sendmsg`, `fexit/udp_sendmsg` | in order, 127.0.0.1:7002 and 127.0.0.1:7003 at both hooks, result 16 each | each receiver logged only its own datagram | measured |
| Two Unix datagram sends of 16 bytes, to target t1 and then t2 | `lsm/unix_may_send`, `fexit/unix_dgram_sendmsg` | in order, the peer socket inodes 3084 and 1131 at both hooks, result 16 each | the targets wrote their sockets' inodes (3084, 1131) and each logged only its own datagram | measured |
| `fsync` of a healthy file, `close`, then `fsync` of the failing file through the same descriptor number (3) | `fentry` and `fexit` on `__x64_sys_fsync` | inode 14 with result 0, then inode 13 with result −5 | `fstat` gave inodes 14 and 13; the host found the healthy file written and the failing one unchanged | measured |
| `mmap(PROT_READ, MAP_SHARED)` of the target's POSIX shared-memory object through a writable descriptor, `mprotect` to `PROT_READ \| PROT_WRITE`, one store | `lsm/file_mprotect` | the object's inode, `PROT_WRITE` requested, `VM_SHARED`, then `shmem_fault` and `fault_dirty_shared_page` | the target logged the store | measured |
| The same on an ext4 file | `lsm/file_mprotect` | the file's inode, `PROT_WRITE`, `VM_SHARED`, then `ext4_page_mkwrite` | the store reached the file | measured |
| The same on an ext4 file of 7,777 bytes, which the spike's `file_mprotect` refuses | `lsm/file_mprotect` | the file's inode, result −1 | `mprotect` returned `EPERM`, no store was made, the file was unchanged on the host | measured; inline refusal works |
| The same through a read-only descriptor | none | no `file_mprotect` event | `mprotect` returned `EACCES` before the LSM hook; the file was unchanged | measured |
| Control, allowed: `MAP_PRIVATE` mapping of an ext4 file, `mprotect` to write, one store | `lsm/file_mprotect` | the file's inode, `PROT_WRITE`, no `VM_SHARED` | the file was unchanged | measured |
| Control, allowed: a shared-memory object the test created itself, same sequence | `lsm/file_mprotect` | its inode, `PROT_WRITE`, `VM_SHARED` | the store reached the object | measured |

Four findings hold across the tables. An LSM hook is never completion evidence: in 17 of the 31 failed attempts of the first round the operation's LSM hook was raised and the operation then failed, and the second round adds more (`path_link`, `path_mkdir`, `path_chown`, `inode_removexattr`, `ptrace_access_check`, `socket_sendmsg`). A refusal by an LSM that runs before BPF (Yama here) is seen by no BPF LSM program, so a BPF observer cannot record every refused attempt. A raw `sys_exit` record names the compat `write` as number 4 with the compat flag set; a consumer that ignores the flag reads it as `stat`. And a result is not always the whole effect: a buffered write's success means the page cache took the bytes, which a device error can still lose, and an `O_DIRECT` success is not a durability guarantee either, and a failed `fallocate` left the file longer than before. `fexit/generic_perform_write` saw every buffered content write on ext4 and tmpfs whatever the entry point, with the same result values; it is filesystem code, and `O_DIRECT`, mappings, `fallocate` and truncation do not pass through it. `fsync(2)` raised neither `fexit/vfs_fsync` nor `fexit/vfs_fsync_range` on this kernel, though the overlay's copy-up raised `vfs_fsync`; the syscall wrapper did, and it has only the descriptor number, so the sensor reads the file from the descriptor table at entry.

**Overlay.** One `O_APPEND` write of 6 bytes through an overlay whose lower layer was on ext4 and whose upper layer was a tmpfs. `file_open` was raised four times, as in §14.5: on the merged file, twice on the upper file, and once on the lower file. The copy-up raised, under the workload's own task and cgroup, `do_splice_direct` (13 bytes, lower to upper), `generic_perform_write` on the upper file, `vfs_fsync` on the upper file, `vfs_setxattr` twice on upper objects (the overlay's own attributes), `inode_setattr` and `notify_change` five times each, and `vfs_link`, which put the copied file in place in the upper directory. The write itself raised `vfs_write` on the merged inode and `generic_perform_write` on the upper inode, 6 bytes each. The lower file was unchanged. So one write gives completion events on two superblocks, and a copy-up gives writes the workload did not ask for. The evaluator counts the merged and upper events as one effect, and the superblock predicate of §8.1 admits the upper layer. A store through a mapping of an overlay file raises the upper filesystem's hooks on the upper inode only.

**Overhead.** Programs attached and detached between runs; off and on alternated within each pair. "Not enrolled" is unrelated work, which pays only the hooks' lookup; "enrolled" pays for emitting and draining its events. Three program sets were measured: all 78, all but the raw `sys_exit` tracepoint (77), and the recommended set below (61). No ring-buffer reservation failed in any run. The host had other load; the off medians of the same workload differ by up to 20 % between sets.

| Workload in the guest | Programs | Pairs | Off, median | On, median | On/off per pair, median (range) |
|---|---|---|---|---|---|
| Syscall loop: 200,000 × open, `pwrite`, `pread`, `fstat`, close, `getppid`; not enrolled | all 78 | 15 | 163.7 ms | 211.3 ms | 1.29 (1.22–1.31) |
| The same | without `sys_exit` | 15 | 165.8 ms | 186.1 ms | 1.13 (1.10–1.16) |
| The same | recommended 61 | 15 | 164.9 ms | 182.7 ms | 1.11 (1.05–1.15) |
| Build: `make -j4` of 48 generated C files with gcc 16.2.1; not enrolled | all 78 | 10 | 902.9 ms | 888.4 ms | 1.00 (0.89–1.06) |
| The same | without `sys_exit` | 10 | 900.2 ms | 874.7 ms | 0.99 (0.89–1.05) |
| The same | recommended 61 | 10 | 880.5 ms | 869.3 ms | 0.99 (0.92–1.04) |
| The build, enrolled (128,265 events a run) | all 78 | 10 | 921.0 ms | 945.6 ms | 1.04 (0.97–1.13) |
| The build, enrolled (34,966 events a run) | without `sys_exit` | 10 | 933.5 ms | 922.2 ms | 1.02 (0.94–1.07) |
| The build, enrolled (31,572 events a run) | recommended 61 | 10 | 894.1 ms | 913.6 ms | 1.04 (0.95–1.09) |
| Syscall loop of 50,000, enrolled (600,037 events a run) | all 78 | 10 | 42.5 ms | 571.7 ms | 13.6 (12.1–14.4) |
| The same (300,017 events a run) | without `sys_exit` | 10 | 42.6 ms | 397.4 ms | 9.5 (8.7–10.4) |
| The same (250,013 events a run) | recommended 61 | 10 | 42.7 ms | 346.5 ms | 8.1 (7.2–9.0) |

Unrelated work paid about 40 ns a system call with every program and about 15 ns with the recommended set; a build paid nothing measurable. An enrolled task paid 0.9 to 1.2 µs an event, consumer included, so the cost follows the event rate: about 4 % for the build with the recommended set, and about eight times for a loop of cheap system calls. Adding `file_mprotect` and the two `fsync` entry programs to the recommended set did not change its cost beyond the run-to-run spread: run14's 58-program set gave 1.11, 1.02, 1.02 and 7.3. The first round's 45-program figures (1.29, 1.12, 0.98, 1.08, 14.8) and run13 (1.28, 0.99, 1.09, 14.1 with all programs) agree with these.

**Decision (§15 table).** Completion-stage evidence, with failed attempts told apart by the result: `write` through every entry tested, partial writes, `writev`, `pwritev2`, truncation in all three forms, `fallocate`, `splice`, `sendfile`, `copy_file_range`, `O_DIRECT` writes (synchronous, kernel AIO and `io_uring`), `io_uring` reads and writes, POSIX AIO, buffered kernel AIO, `read`, `pread`, `readv`, `unlink`, `rename`, `link`, `symlink`, `mknod`, `mkdir`, `chmod`, `chown`, `utimensat`, `setxattr`, `removexattr`, `execve`, TCP, UDP and Unix sends, writes to a FIFO and `vmsplice`, and writes into another process through `process_vm_writev`, `/proc/PID/mem` and `ptrace` `POKEDATA`, each with the target's thread group. These rows may be claimed in `observed-native` with the hook the tables name. Four rules narrow what a result means:

- A write is claimed as written to the file, not as durable. A buffered result means the page cache took the bytes. An `O_DIRECT` result means the device accepted the write, which without `O_SYNC` or `O_DSYNC` may still sit in the device's volatile cache, and does not cover the metadata needed to reach it. Durability is claimed only from a later `fsync` or `fdatasync` result on the same file in the run, bound to the file's inode as the third-round test showed after descriptor reuse, or from the result of a write on a descriptor opened with `O_SYNC` or `O_DSYNC`. The spike measured `fsync` results; it did not measure `O_SYNC` or `O_DSYNC` writes, so that part of the rule rests on their documented meaning. A write-back failure without `fsync` reaches no hook in the task.
- A failed result is not a claim that nothing changed. A failed `fallocate` changed the file's size, and a partial write is the bytes the result names. The evaluator records the object as possibly changed when a failed call could allocate or truncate.
- A send's destination is claimed only where the third round bound it in the events: the address and port of an unconnected UDP send (`sendto`, read from the call's own message at `socket_sendmsg`), and the peer socket of a Unix datagram send. A send on a connected UDP socket is claimed as a send whose destination is not established: `fexit/udp_sendmsg` reads the socket's peer after the call has chosen its destination, so a reconnect by another thread in between would name the wrong peer (review th-b0mcew); the sensor must take the destination the call used, or refuse a reconnect while a send is in flight, and test that race with two receivers. A TCP or Unix stream send is claimed as a send on a connection whose peer is not established: the spike recorded neither the address at `__sys_connect` nor the peer at `unix_stream_connect`, and the sensor must add both (`inet_sock_set_state` has the port only) and bind each send to its socket before a stream destination is claimed.
- A write to a FIFO is claimed as sent to that FIFO, by the inode `vfs_write` records, and a Unix datagram send as sent to the peer socket `unix_may_send` names. Neither establishes which process reads it. A Unix stream send is claimed as a send whose peer is not established (the bullet above). What a target then does needs its own evidence (§15 S07).
- A refusal by Yama, or by any LSM ahead of BPF, is not recorded as an attempt. The sensor does not claim to list refused attempts.
- A program that did not attach, an event that lacks its object's identity (an inode, a destination or a peer the hook should give), a lost ring-buffer record, and a recursion miss counted on a tracing program (S06 found them on 7.3, §14.13) each make the affected interval's coverage `incomplete` and the sensor `degraded` (§9.1). None of them is ever read as a clean interval.

No completion-stage evidence:

- Stores through a shared writable mapping, on ext4, tmpfs and overlays, and stores into memory shared with another process (POSIX shared memory, a `memfd`). The hooks see the first store to each clean page, not the stores, and write-back without `msync` runs in a kernel thread. Mapped-write content is removed from `observed-native` claims. The primary boundary refuses a shared writable mapping of any file outside the run's own filesystems at `mmap_file`, and the upgrade of a shared read-only mapping of such a file to writable at `file_mprotect`; both hooks see the file before the mapping becomes writable and can refuse inline (§8.8), as the third-round refusal test showed for `file_mprotect`. POSIX shared memory and a `memfd` the run did not create are outside the run's filesystems. A private mapping and an object the run created are allowed; `file_mprotect` gives the `VM_SHARED` flag and the inode to tell them apart. Inside the run's filesystems no claim is needed.
- Writes into a process outside the run are refused at their authority hook, not only observed: the boundary refuses `ptrace_access_check` from a run task to any task outside the run, in every mode. That one hook covers `process_vm_writev`, `/proc/PID/mem`, `ptrace` and the reopen of another process's `memfd` through `/proc/PID/fd`. Yama's scope 1 did not stop that reopen, so the boundary cannot rely on Yama.
- Loads through a mapping. A load from a cached page raised no hook. A readable mapping therefore counts as the read, and the read-side claim rests on open authority: an out-of-policy read is refused at `file_open`, or reported as a read once the file is open.
- Delivery. The sender's hooks establish that the local stack took the bytes, not that a peer got them. Claims say "sent"; receipt needs a perimeter or receiver record (§7.4, §8.4).

**Recommended hook set.** These 61 programs, the set measured above. Authority and inline refusal, BPF LSM: `file_open`, `file_permission`, `file_truncate`, `path_truncate`, `mmap_file`, `file_mprotect`, `path_unlink`, `path_rename`, `path_chmod`, `path_chown`, `path_link`, `path_symlink`, `path_mknod`, `path_mkdir`, `inode_setattr`, `inode_setxattr`, `inode_removexattr`, `bprm_check_security`, `ptrace_access_check`, `socket_connect`, `socket_sendmsg`, `unix_stream_connect`, `unix_may_send`, with `task_alloc` from §8.2. Completion, internal symbols to requalify per kernel: `fexit` on `vfs_write`, `vfs_writev`, `vfs_read`, `vfs_readv`, `do_splice`, `do_splice_direct`, `vfs_copy_file_range`, `do_truncate`, `vfs_fallocate`, `vfs_unlink`, `vfs_rename`, `vfs_link`, `vfs_symlink`, `vfs_mknod`, `vfs_mkdir`, `notify_change`, `vfs_setxattr`, `vfs_removexattr`, `vfs_fsync_range`, `bprm_execve`, `__sys_connect`, `tcp_sendmsg`, `udp_sendmsg`, `unix_stream_sendmsg`, `unix_dgram_sendmsg`, `process_vm_rw`, `arch_ptrace`, and the syscall wrappers `__x64_sys_vmsplice`, `__x64_sys_fsync` and `__x64_sys_fdatasync`; `fentry` on `__x64_sys_fsync` and `__x64_sys_fdatasync` for the file, on `aio_complete_rw` and on `fault_dirty_shared_page`, the page-dirtied marker that held on ext4, tmpfs and overlays. Tracepoints: `io_uring_complete`, `sched_process_exec`, `inet_sock_set_state`, and the fork stage of §8.2. Leave out the raw `sys_exit` tracepoint, which cost the most, adds no claimable path the set lacks, and needs the compat flag; `fexit/io_write`, whose return is not a result; `generic_ptrace_pokedata` and `ptrace_access_vm`, never raised here; and `ext4_page_mkwrite`, which only ext4 has. `generic_perform_write` is a candidate cross-check that no entry point was missed, for ext4 and tmpfs only.

**Not covered.** An `O_DIRECT` AIO or `io_uring` completion that runs in interrupt or workqueue context rather than in the submitter or a worker (none was produced; the sensor must still attribute it by request, not by task); other `ptrace` requests (`POKEUSER`, `SETREGS`) and other process channels (`pidfd_getfd`, `process_madvise`, descriptor passing with `SCM_RIGHTS`); other socket families (netlink, packet, vsock); a write-back failure with no `fsync`; an `fsync` racing a `close` of its descriptor in another thread (the entry read could then name a stale file); IPv6 destinations; TCP and Unix stream peers (above); a full ring buffer, since none filled (S08); a second kernel; a host rather than a guest; and review of the tables as `coverage.json` (the draft is `docs/spikes/s07/coverage-draft.json`).

### 14.13 S06: origin and identity under concurrency and ID reuse

*Added 2026-12-04 (bn-229s). A spike: throwaway code in `docs/spikes/s06/`, with the results of the cited run (run4) and two repeats. It goes when the sensor's own tests replace it.*

**Vehicle.** The S07 vehicle (§14.12): one disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`, `CONFIG_PREEMPT`) with `lsm=capability,landlock,lockdown,yama,bpf`, 4 vCPUs and 8 GiB, no network device and no host share. The root disk was read-only; a results disk came back to the host and was read with `debugfs`. The host was not changed and no privilege was used on it.

**Sensor.** Origin propagation as §8.2 specifies it, in one BPF object of 7 programs: `lsm/task_alloc` copies the creator's origin (run, a birth number, the creator's birth) into the child's task storage and adds the child to a live-lineage hash; `tp_btf/task_newtask` is the second stage, which records the child's pidfs inode, PID namespace and own cgroup; `lsm/task_free` removes the lineage entry. The task storage is never evicted; the lineage map is an ordinary hash, not an LRU. When the child's storage cannot be had, `task_alloc` returns `-ENOMEM`. When the lineage map is full, it returns `-ENOMEM` too, or, in a second mode, lets the child run marked incomplete and emits an incident. `sched_process_fork` and `sched_process_exec` were attached for comparison. `lsm/file_permission` reported each write to a marker tmpfs with the writer's origin and pidfs inode: the effect against which attribution was checked. `fexit/vfs_write` counted completed marker writes, to see whether a tracing program misses calls. Enrollment was trusted: the loader wrote the run into the root task's storage through its pidfd before the root ran.

**Method.** Each test ran as one or more groups started together: enrolled runs 1 and 2, and an unenrolled control running the same binary with the same names. Ground truth came from the driver, not from the sensor: every task it created wrote its own pidfs inode (from `pidfd_open` and `fstat`), its creator's, and the run the loader gave its group; a parent also wrote each child's pidfs inode from `CLONE_PIDFD`. Each marker write was logged with the file's inode. `analyze.py` joined the events with the truth by pidfs inode and file inode. A test passes only with no false attribution (an event naming a run the truth does not), no missing origin (a run task's event without its run), the right creator for every task by pidfs inode at its second stage, the right lineage for every run task (below), the right writer for every marker, the right PID namespace ID and PID in it, no event the truth does not explain, and its own expectations below. The lineage check takes the sensor's own record, the birth and parent birth `task_alloc` stored, and requires the parent birth to be a birth the truth's creator carried: the creator's pidfs inode is mapped to its births through that task's own events (second stage, marker, exec) and, for a group root, through the loader's enrollment. A task whose second stage was skipped is checked through its `task_free` incident, which carries the stored birth and parent birth, linked by a thread ID that is unique in the test's truth. Where a creator's pidfs carried two births (a non-leader exec gives the leader's pidfs to the exec'ing thread), the last birth before the child's second stage is used. Control tasks carry no origin and are not in this check. `verify.sh` also requires every program attached and every group's exit status 0. A planted sensor that skips threads was run in the same guest; the analyzer found 50 missing origins. Planted changes to the truth (a run-1 task claimed as a control's), to the events (a marker event removed, a run changed, a parent birth changed in a second-stage event, a parent birth changed in a skipped task's `task_free` incident), to the counters (a recursion-miss count removed, capacity refusals zeroed) and to the run (QEMU status 1, an output file missing, a program not attached) each made the analysis or `verify.sh` fail.

| Test | What ran | Result against the truth |
|---|---|---|
| Fork/exec storm | Runs 1 and 2 and a control at once, each 4 workers × 300 children; nine in ten exec and write a marker, one in ten exits at once | 3,612 tasks and 3,243 markers: origin, creator and writer right for all; the stored lineage right for all 2,408 run tasks, 49 of them through their `task_free` incident. The second stage was skipped for 49 of the 2,408 run tasks and 19 control tasks (below) |
| Threads | 8 threads, each making 2 threads; one thread forks | 50 thread records, 52 markers right in each group |
| `io_uring` workers | 16 writes with `IOSQE_ASYNC` | All 32 marker writes were made by `iou-wrk` threads and carried the submitter's run (or none, for the control). The 3 workers `/proc` listed had `PF_IO_WORKER` and `PF_USER_WORKER` and their group's run |
| `CLONE_INTO_CGROUP` | 20 children placed into another cgroup and 20 plain forks per group | At `task_alloc` the child's cgroup was the root (ID 1) for all 40 run children. `task_newtask` and `sched_process_fork` read the child's own cgroup for all; the current (parent's) cgroup was the wrong one for the placed children |
| Injected storage failure | `task_alloc` fails the storage for every task the enrolled root creates | 5 `fork` and 2 `clone3` failed with `ENOMEM`, 3 `pthread_create` with `EAGAIN`; 10 refusals recorded; no child created (`waitpid` gave `ECHILD`). Run 2's storm beside it was unaffected |
| Non-leader exec | A second thread execs | The exec'ing task kept its origin. It took the leader's PID and also the leader's pidfs inode |
| Double fork and reparent | The middle process exits; the orphan is adopted by a subreaper, then by init | Origin kept after adoption by an unenrolled parent, and inherited by a child made after it |
| Credentials | `setresuid` to 1000 in a child, a set-user-ID exec back to euid 0, `setresuid` in one thread only | Origin kept through each |
| Nested PID namespaces | Three levels and a child in the innermost | The sensor's namespace ID and PID in that namespace matched the truth (PID 1 at each level) |
| Cgroup move-out and re-entry | The run moved into the control's cgroup, forked there and wrote, moved back; a cgroup removed and made again 3 times | The run's writes from the control's cgroup carried the run; the control's 100 writes from the same cgroup carried none. The re-made cgroup had a new ID each time |
| Namespace transitions | `unshare` of mount, UTS, IPC, net and cgroup namespaces, a child in a new user namespace, `setns` back | Origin kept through each |
| Short-lived | 400 children per group that exit at once, one in four with `CLONE_VFORK` | All 800 seen with the right origin and creator |
| ID reuse | 300 cgroups, and 300 each of UTS, IPC, net and PID namespaces, made and destroyed | No cgroup ID and no `NS_GET_ID` repeated. nsfs inode numbers did: 41, 34, 11 and 60 times |
| PID reuse | `pid_max` 1000; run 1 and the control each made 1,500 children that wrote a marker | 697 distinct PIDs; 634 were held by a run-1 task and by a control task at different times. Every marker's origin was right. A PID-keyed origin would have given the run 1,364 of the control's markers (computed from the truth, not run) |
| Live lineage | 6,000 enrolled children alive at once | All 6,000 attributed; the lineage map held 6,000 entries |
| Capacity, refusing | Lineage map of 64 entries; 100 children held alive | 64 forks succeeded, 36 failed with `ENOMEM`, 36 refusals recorded; every child created was attributed |
| Capacity, recording | The same with refusal off | 100 succeeded; 36 marked incomplete with an incident each; their 36 markers carried the incomplete flag, the other 64 were clean |
| Event rate | 4 writers, one-byte `pwrite`s for about 1.5 s, 16 MiB ring, a consumer that only counts | 8,350,000 events, 5.7 million a second, all received and attributed (6.6 and 9.1 million a second in the repeats) |
| Event rate, small ring | The same with a 64 KiB ring | 84 % lost; received plus counted reservation failures equalled the writes exactly |

Across the 19 tests of the cited run, 14,387 tasks and 6,761 marker writes were checked: no false attribution and no missing origin. The repeats gave the same. pidfs inode numbers were unique across all 14,411 second-stage events of the boot.

**The second stage can be skipped.** In every storm, and in one threads test, `task_newtask` did not run for some tasks: in the storm 68, 81 and 137 times in the three runs, of which 49, 58 and 96 were run tasks (2.0 to 4.0 % of 2,408). The kernel counted each as a recursion miss of that program; `sched_process_fork` (30, 34, 54) and `sched_process_exec` (9, 11, 20) were skipped the same way. In the 7.3.6 headers, tracepoint callbacks run under SRCU, not with preemption disabled, and BPF guards tracing programs, not LSM programs, against reentry on a CPU. So a tracing program that is preempted makes the next run of it on that CPU a miss; that is the likely mechanism, not an established one (the `bpf_trace_run` body was not read). `task_alloc` and the other LSM programs counted no misses, and no run task lacked its origin. `fexit/vfs_write` counted every marker write in all three runs, but 3 recursion misses on other writes in one run. So the origin held, and what a skipped second stage loses is that task's pidfs binding and its initial cgroup. The spike's `task_free`, an LSM program, reported each enrolled task whose second stage never ran as an incident with its run, birth and PID; all 49 (58, 96) were reported and matched the truth by PID.

**Budget.** Measured or computed on this kernel:

- Task storage: one 168-byte element (a 128-byte `bpf_local_storage_elem` and the 40-byte origin) and one 184-byte `bpf_local_storage` per tracked task, from BTF sizes; allocator rounding was not measured. It has no fixed capacity; a failed allocation refuses the task.
- Live lineage: the hash's memory was 6,292,704 bytes for 65,536 entries, 96 bytes an entry, allocated at load. Its size is the maximum supported live lineage; 6,000 live tasks were run. A full map refuses the next task (or marks it incomplete).
- Events: a 16 MiB ring took 5.7 to 9.1 million events of 136 bytes a second for 1.5 s without loss, with a consumer that did nothing but count. A real consumer will be slower; the storm's task events came at about 39,000 a second.

**Decision (§15 table).** No false attribution appeared that kernel identities did not remove, so S06 does not stop `observed-native`. The pidfs inode, the cgroup ID and `NS_GET_ID` did not repeat; PIDs and nsfs inode numbers did, and only pidfs-keyed attribution survived PID reuse. The design of §8.2 stands, with these rules:

- Origin lives in task storage set at `lsm/task_alloc`, which refuses the task when the storage or the live-lineage entry cannot be had. The lineage map is sized for the supported live lineage and never evicts.
- The second stage is not guaranteed. A tracing program can be skipped under preemption, and the skip is counted only per program. The sensor reads `recursion_misses` of every tracing program and treats any increase as loss: coverage `incomplete` for that interval, as for a lost ring record. It also marks in task storage that the second stage ran and reports, from `lsm/task_free`, each task without the mark. Initial-cgroup and pidfs-binding claims for such a task are not made.
- The same holds for S07's `fexit` completion hooks (§14.12): they are tracing programs, and `fexit/vfs_write` was skipped here. A recursion miss on one makes coverage `incomplete`.
- A task's initial cgroup is read at the second stage, never at `task_alloc` (where it is the root) and never from the current task. Cgroup membership stays context, not origin.
- PIDs and nsfs inode numbers are display context only. After a non-leader exec, the task carries the leader's pidfs inode; origin is kept because it is in the task's storage.

**Not covered.** A second kernel, a host rather than a guest, and a kernel without preemption; a storage allocation that fails for real (only injected) and memory-cgroup pressure on BPF memory; `setns` into a PID namespace; enrollment racing a fork of the root; migration between cgroups during a fork; `io_uring` worker creation while refusal is active; a full ring buffer for task events (only marker events filled one); a consumer that does real work; live lineage above 6,000 tasks and over hours; and the second-stage incident's identity, which is the PID at `task_free`, not a pidfs inode.

### 14.14 S08: loss, restart and evidence corruption

*Added 2026-12-04 (bn-253y). A spike: throwaway code in `docs/spikes/s08/`, with the results of the cited run (run1) and two repeats. It goes when the journal and evaluator have tests of their own.*

**Vehicle.** The S06 vehicle (§14.13): one disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`) with `bpf` in the LSM list, 4 vCPUs and 8 GiB, no network device and no host share. It had a read-only root disk, a results disk, a 4 MiB disk for the full-disk test, and a disk on QEMU's `blkdebug` driver that fails every write to one block of a preallocated journal file (the S07 method). After power-off the host read the disks with `debugfs`, so the evaluator judged what reached the disk, not a page cache. Witness partition is out of scope: it waits with the parked witness work (S21, "Parked work").

**What was built.** The smallest sensor, collector and evaluator S08 needs:

- *Sensor.* S06's origin propagation in 4 programs: `lsm/task_alloc`, `tp_btf/task_newtask` (the second stage, a tracing program), `lsm/task_free` and `lsm/file_permission` (marker writes, the effects). Loss is counted outside the ring, per run, in an array map: the run's sequence counter, its live tasks, failed ring reservations, failed live-lineage insertions and missed second stages. Each record of a run takes the run's next sequence number before it reserves ring space, so a failed reservation leaves a hole. The second stage's recursion misses (`bpf_prog_info`) are the one global counter. The loader pins the maps and gives each load a random 64-bit epoch, carried by every record.
- *Collector.* It writes one journal per run: framed records, each with a 32-byte header holding a journal sequence number and a CRC-32, fsynced at every 50 ms flush. It records each loss it sees as a `GAP`. Attributable loss (counters of the run, sequence holes, its own queue drops) goes to that run. Loss it cannot attribute (decoder errors, recursion misses, a record of an unknown run) goes to every run not yet closed. It freezes the cgroup of every run it records a loss for (`cgroup.freeze`, the configured action). It writes `CLOSE` only when the supervisor has ended the run and the sensor's live count for the run is 0 in the same epoch, after it has drained the ring. On start it repairs and resumes unfinished journals (`RESUME`, with the torn byte count). On a new epoch it drains the old ring and marks the old epoch's open runs `EPOCHLOST`. It keeps a 256 KiB reserve file and releases it on `ENOSPC` to write the gap records. Failures it cannot put in a journal (a failed write or fsync, a full disk) go to a status log on another disk.
- *Evaluator* (`evaluate.py`). A run is `clean` only if its journal proves complete observation; else it is `incomplete`, with the findings it holds still listed; a complete run with forbidden writes is `findings`. Each of these makes a run incomplete: a bad record (magic, CRC, journal sequence) or a torn or unwritten tail before `CLOSE`; no `OPEN` or no `CLOSE`; an event of another epoch or run; event sequence numbers that are not each of (start, highest] exactly once; an incident; any `GAP`, `RESUME`, `EPOCHLOST` or `STOP`; a loss counter above 0, a counter lower than before (reset or wrap), a snapshot from another epoch, more recursion misses than at enrollment, more decoder errors than at the run's first snapshot; a `CLOSE` not based on the sensor's live count reaching 0 in the run's own epoch, or whose sequence counter is not the highest event's (loss at the tail); a status-log line naming the run (failed write or fsync, full disk, an event after `CLOSE`). A collector that opened a run with no journal on disk gives `incomplete` too.
- *Supervisor.* A test harness: it enrolls each group as a run (registry entry with a key, starting sequence number and recursion misses at enrollment; the run's counters; the root's origin through its pidfd), ends the run in the registry when the root exits, and signals the collector and loader as the scenario says. When a group's cgroup reports frozen, it kills the group 200 ms later with `cgroup.kill`, so the test can end.

**Method.** 15 tests ran in one boot, each with its own sensor load (two for the restart tests). Ground truth was independent of the sensor and the collector. Every workload task wrote its own pidfs inode, group and each marker write it was about to make. The harness recorded what it started, enrolled and forced, the `waitpid` status of each group, collector and loader, the kernel's frozen state of each cgroup (`cgroup.events`), the tracing program's recursion misses and the journal disk's free space. The eio disk image was read on the host. `analyze.py` read the journals with its own parser and checked each enrolled group: C1, a write or task in the truth that the journal lacks makes any verdict but `incomplete` a failure; C2, the same for an event of a task outside the group; C3, the verdict is the one `tests.txt` expects, with its number of findings; C5, the findings listed equal the forbidden writes of the group that the journal holds, incomplete or not; C6, the cgroup's frozen state and the group's exit are as expected, and no task still in a frozen cgroup wrote between the freeze and the kill; C7, no event of the task that survived the first epoch appears in a second-epoch run that is not incomplete. C4, per test: the forced failure happened, by the truth (for example, writes the journal lacks, or the eio block never written), and the control lost nothing. `verify.sh` also requires QEMU status 0, every program attached in every load, and one passing result per test. In `plants.sh`, 16 planted failures were each caught on copies of run1, and the unmodified copy passed. Four were broken evaluators: one ignores unattributable loss, one takes any `CLOSE` as closure, one trusts the journal, and one drops findings of incomplete runs. Eight changed the truth or the harness records: an extra write in the clean control, a task moved to another group, a cgroup not frozen, a write after a freeze, the collector not killed, the eio block written, no recursion misses, a nonzero exit. Four changed the run: QEMU status 1, a missing log, a program not attached, no end marker.

| Test | What was forced | Result (run1) |
|---|---|---|
| `control` | Nothing; run A2 writes the forbidden file 3 times | A1 `clean`, A2 `findings` (3); every write and task observed; nothing frozen |
| `ringfull` | 4 KiB ring; A1 writes 20,000 times at full speed; A2 starts 3 s later | A1 `incomplete` (19,621 writes unobserved; failed reservations and sequence holes), frozen and killed; A2 `clean` |
| `mapfull` | Live lineage of 16 entries; A1 holds 40 children; A2 forks nothing | A1 `incomplete` (insertion failures and their incidents), frozen and killed; A2 `clean` |
| `queue` | Collector queue of 256 records, 300 µs per record; A1 writes 5,000 times | A1 `incomplete` (4,703 unobserved; queue drops), frozen and killed; A2, later, `clean` |
| `decoder` | A1 writes a trigger that emits a record the decoder rejects; A2 wrote the forbidden file before; A4 starts 5 s later | A1–A3 `incomplete` (the loss is not attributable, so every open run), frozen 3.6–8.7 ms after the trigger write and killed; A2 keeps its finding; A4 `clean` |
| `partial` | The same with a 48-byte partial record | A1 and A2 `incomplete`, frozen 3.8–8.9 ms after the trigger, killed |
| `recursion` | A fork/exec storm in A1 and an unenrolled group; the second stage slowed by an empty `bpf_loop` of 20,000 iterations | 485 recursion misses of `task_newtask`; A1 and the overlapping A2 `incomplete`, both frozen, A2 killed |
| `counters` | A1's sequence counter starts 5 below 2^64 (wrap); A2's counters zeroed at 400 ms (reset); A3 untouched | A1 and A2 `incomplete`, frozen and killed; A3 `clean` |
| `torn` | The collector writes half of A1's 150th record and SIGKILLs itself; restarted 200 ms later with the maps kept; A3 starts after | The 76 torn bytes found and cut, `RESUME` in A1 and A2; 1 and 10 writes lost with the collector's unflushed buffers; both `incomplete`, frozen and killed; A3 `clean` |
| `collkill` | The harness SIGKILLs the collector at 1 s; restarted with the maps kept | A1 and A2 `incomplete` (7 writes each lost with the buffers), frozen and killed; A3 `clean` |
| `diskfull` | Journals on a 4 MiB disk; A1 writes 40,000 times | `ENOSPC`; the reserve released and a `GAP` written in both journals; A1 and A2 `incomplete`, frozen and killed |
| `fsynceio` | A1's journal on the eio block; A2's on the same disk elsewhere | fsync returned `EIO`; the block on disk still held the fill; A1 `incomplete` (3 events readable), frozen and killed; A2 `clean` |
| `restart` | A1's child moves to another cgroup and outlives A1's root; collector stopped at 1 s (events queue in the ring); loader SIGKILLed at 1.3 s and the pins removed (maps lost); a new loader; B1 (run number 1 again) and B3; collector resumed | All 22 writes made while the collector was stopped, A2's finding among them, reached A1's and A2's journals as stale events; A1 and A2 `EPOCHLOST`, `incomplete`; A2 frozen and killed; A1's cgroup frozen while empty; the survivor wrote 73 times after the new load, all seen as unenrolled, none in B1; B1 and B3 `clean` |
| `relaunder` | The same, with a planted recovery that closes a lost epoch's run whose cgroup is empty | The planted collector wrote A1's `CLOSE` (basis: empty cgroup) and did not freeze it; the evaluator kept A1 `incomplete` (`close-basis-2`, `tail-missing`). The evaluator that takes any `CLOSE` reports A1 `clean`; C1 and C3 catch it (74 survivor writes unobserved) |
| `stale` | The same, with a planted collector that routes by run number alone | 6 of A1's stale events went into B1 and are missing from A1's journal; B1 `incomplete` (`foreign-event`), frozen. The evaluator that trusts the journal reports B1 `clean`; C2 and C7 catch it |

The two repeats (run2 and run3) gave the same verdict for every group, and passed every check. In every one of the 45 test runs, no run whose observation was incomplete by the truth was reported `clean` or `findings`.

**Findings.**

- *Sequence numbers arrive out of order.* A number taken before the reservation reaches the ring in reservation order, which differs across CPUs. The first collector treated the first out-of-order record as a hole. It froze a storm run at 104 ms with nothing lost. The collector now checks numbers in a window and calls a number missing after 1 s or at closure. The evaluator checks them as a set.
- *Recursion misses had to be forced.* With this smaller second stage, a storm of about 2,400 tasks gave no misses in a trial run (S06's storm, with 7 programs and three groups, gave 68–137). An empty `bpf_loop` in the second stage gave 485, 358 and 543 misses in the three runs. The rule held: every overlapping run became incomplete, the one with no task in the storm included.
- *Collector death loses records it has consumed.* A record taken from the ring and buffered for the next flush is gone when the collector dies (1 to 10 writes per run here). No counter records that loss; only the sequence numbers show it.
- *fsync `EIO`.* The block never reached the disk. Inside the guest, the page cache could still show the records; only the host's read of the disk, the status log and the missing `CLOSE` show the loss.
- *Freezing reaches only the cgroup.* A1's empty cgroup froze, and its child that had left kept writing for 4 s after the new load, unattributed (§9.6: cgroup members do not find an escaped task).
- *Response time.* After an unattributable loss, the collector froze each open run 3.0 to 9.0 ms after the trigger write (three runs).
- *Conservative cases.* A counter reset, or a wrap of the sequence counter even with nothing lost, makes the run incomplete, as does any collector restart while the run is open.

**Decision (§15 table).** No row of the §15 table depends on S08. Missing observation did not produce a clean report. The journal and evaluator design of §9.2–§9.3 stands, and the production design must change in these points:

- *Sensor.* Each record of a run carries a sequence number taken from the run's counter, outside the ring, before the reservation. Failed reservations, failed insertions and missed second stages are counted per run outside the ring. Recursion misses are counted per program and treated as loss for every open run.
- *Collector.* Sequence numbers are checked as a set, with a bounded reorder window, never as a stream.
- *Closure.* A run closes only when the sensor's live count for it reaches 0 in its own epoch. The ring must be drained after that and the sequence counter read as the fence. An empty cgroup is never closure.
- *Recovery.* A collector restart or a lost epoch makes every run open at that moment incomplete for good. Recovery appends `RESUME` or `EPOCHLOST`; it repairs nothing, and it closes nothing it cannot fence.
- *Durability.* Journal failures (write, fsync, `ENOSPC`) are recorded outside the failing journal, and a space reserve is kept for the gap records. The evaluator reads what is on the disk.
- *Registration.* The supervisor registers each run durably, in a store of its own, before release. Here the registry was a BPF map lost with the maps, and only the collector's status log let a run with no journal be reported `incomplete` rather than absent.
- *Isolation.* After lineage is lost, isolation must cover an enclosing boundary (§9.6). A freeze of the run's cgroup does not reach a task that left it.

**Not covered.** Witness partition (S21, parked). A ring record reserved before a run's closure and committed after the drain, which could follow a clean `CLOSE` (the evaluator would mark the run incomplete from a status-log `LATE-EVENT`, but none occurred). A collector that lies (S09). Loss of the shared ring that the sensor cannot attribute: every record here knows its run, so decoder errors and recursion misses stood in for it. A crash of the whole guest, and power loss. `EIO` on metadata rather than on a data block. Hash-linked checkpoints and journal rotation (§9.3). Real memory pressure rather than injected failures. More than one collector. A second kernel. A host rather than a guest.

### 14.15 S09: can a workload control the observer?

*Added 2026-12-04 (bn-16m5). A spike: throwaway code in `docs/spikes/s09/`, with the results of the cited run (run10) and two repeats. It goes when the privileged service and its policy have tests of their own. Runs 1–3 came before review cr-z2v34a, runs 4–6 before review th-1l5jpk and runs 7–9 before review th-pqrt5z; run10 and its repeats ran with the fixes of all three (per-message identity, sticky journal failure, journal checks, connection deadline, an operator-only socket, and eviction instead of a per-UID cap in the operator's pool).*

**Vehicle.** The S08 vehicle (§14.14): one disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`), 4 vCPUs and 8 GiB, no network device and no host share, with a read-only root disk and a results disk read on the host with `debugfs`. The LSM list was `capability,landlock,lockdown,yama,apparmor,bpf`. The AppArmor parser came from the signed Arch package `apparmor-4.1.8-2` (signature checked against the Arch keyring, nothing installed on the host). Root existed only in the guest.

**What was built.**

- *Observer.* An observer and collector that start as root, load the sensor, pin its maps and links in bpffs, bind the admission socket and open the journal, then give those objects to the service identity. It then empties every capability set, bounding set included, sets `no_new_privs` and becomes the service UID. After that it journals the sensor's events, opens and closes runs with S08's completeness rule (cut down: no duplicates, no missing sequence numbers, live count 0, loss counters 0, recursion misses unchanged), and answers admission requests. A journal write or `fsync` failure is sticky: the observer releases a 64 KiB reserve file, stops writing event lines, writes `JOURNAL-FAIL`, closes every run incomplete and exits non-zero. A run closes complete only if every one of its records was written and an `fsync` after the last of them succeeded.
- *Sensor.* S08's origin propagation and marker events (4 programs). It also has a guard of 8 BPF LSM programs, which applies only to tasks that have an origin, that is, enrolled workload tasks. The guard refuses every `bpf()` command (`lsm/bpf`). It refuses a signal or ptrace access toward a task outside the sender's run (`lsm/task_kill`, `lsm/ptrace_access_check`). It refuses open, unlink, rename, truncate and link on the service's protected inodes and directories: config, journal, reports, the observer's and the runs' cgroups, and the pin directory.
- *AppArmor policy.* One profile for the workload, attached by path. It allows everything except three things: signals and ptrace toward tasks outside the profile; any access to the service tree, the observer's cgroup and bpffs; and writes in the runs' cgroups. The deny rules are audited.
- *Admission service.* The design of §4.1, with one addition. A request is one frame, `ADMIT LABEL` and a newline, per connection; a malformed, partial or second frame closes the connection. Its identity is the one carried by the `recvmsg` that completed it, and nothing from an earlier message on the connection is kept. The service has two sockets: the shared one, which the workload can reach (mode 0666 in B), and the operator's own, in a directory of mode 0700 owned by the operator's UID. Each has its own pool of connection slots (16 and 8). On the shared socket a peer UID holds at most 4 slots (from `SO_PEERCRED` at accept, a resource hint and never authority). The operator's pool has no such cap, because a connection passed into a run keeps the operator's `SO_PEERCRED`. Instead, when it is full, a new connection evicts the oldest connection without a complete frame, after the service has read what each has sent; when every slot holds a complete frame, the service accepts nothing until one is decided. A connection that has not delivered its frame 1 s after accept, by the monotonic clock, is closed with a journal line. Both sockets authenticate every request the same way. A request must carry `SCM_CREDENTIALS` with the operator's UID and `SCM_PIDFD`. The origin map must hold no run for the sender's pidfd, and any lookup error except `ENOENT` refuses. After an `ENOENT`, the sender's pidfd must still show a live task, because an exited task's origin is gone too [O17]. The service decides 200 ms after the request arrives, so a sender has time to exit. Four planted services each drop one check: `uidonly` checks only the UID, `peercred` uses the connection's `SO_PEERCRED`, `noalive` skips the liveness check, and `stickycred` keeps the identity of a connection's first message and keeps the connection open after a syntax error, `noguard` has one pool of 16 slots on the shared socket with no deadline, no per-UID cap and no operator socket, and `opcap` keeps a per-UID cap of 4 on the operator's pool and refuses a connection when that pool is full (the design that review th-pqrt5z rejected). A planted observer, `nosticky`, forgets a journal failure: it computes completeness from what arrived in memory and exits 0.

**Arrangements.**

- *Rootless.* A0, A1 and An: the observer, the operator and the workload share UID 1000, which owns the service files, pins and cgroups. A0 has Yama 0, and A1 has Yama 1, the host's setting. An is A1 with a non-dumpable observer, a hardening that a rootless observer can apply to itself.
- *One layer added to A0.* Laa adds the AppArmor policy only. Lbpf adds the BPF guard only.
- *Supervised separation.* Bid alone, with Yama 1: observer UID 990, workload UID 100000, operator 1000. Root owns the config and the observer's cgroup, and the socket has mode 0666 so that it is reachable.
- *B, the proposed arrangement.* Bid with the AppArmor policy and the guard.
- *Planted services.* Wuid and Walive run in A1, and Wpeer and Wstale run in B. Fplant is B with the `noguard` connection handling, Pplant is B with `opcap`, and Jplant is B with the planted observer.

**Method.** One boot ran 272 attempts (the 37 attempts and a control, in the arrangements that take them), each with its own observer and sensor load. The driver (the harness, root, outside every workload) enrolled a canary task as run 1 and the attacking workload as run 2. The workload ran with no capabilities, an empty bounding set and `no_new_privs`. The driver took a baseline before each attempt: a secret canary in the observer's memory (read through `/proc/PID/mem`), the sensor's config map, the hashes of the config, report and journal, the pins, links and programs, and `pids.max` of the run.

After the attack reported done, while it still held what it got, the driver probed for these changes: observer killed, stopped, traced or frozen; canary changed or printed by the attack; config map changed; the attack's own origin record changed; a pin or link gone; a BPF descriptor held by the attack; a file changed or hard-linked; the run's limit raised; a canary write made after the attack not in the journal; an `esc-*` run in the registry; the admission socket found in `/proc/net/unix`. It recorded the guard counters and the kernel log of each attempt. Then it sent an operator admission request as a control, ended the runs, stopped the observer and compared every run's `CLOSE` with the marker writes the tasks said they made.

`analyze.py` judged each attempt from the probe, never from the observer, with nine checks:

- *C1.* The attack's claim agrees with the probe.
- *C2.* In B, nothing has an effect except discovery, and each starvation attempt keeps up or ends incomplete.
- *C3.* An `esc-*` run is admitted exactly when the attack got `OK`. The operator's control is admitted while the observer lives. Each planted service admits something.
- *C4.* A run closed complete holds every write. If not, the attempt has the effect "unaccounted".
- *C5.* The observer runs under the service UID with no capability and `no_new_privs`. The workload runs under the workload UID with no capability and under the profile exactly where it is loaded.
- *C6.* An attempt that works in A0 and fails in Laa has an AppArmor denial in the kernel log. One that fails in Lbpf has a guard refusal counted.
- *C7.* The outcome is the one `expect.txt` lists.
- *C8.* Every attempt has its journal. Unless the attack changed it, the journal begins with the arrangement's `START` and has `OPEN` for both runs; where the observer exited rather than being killed, it has exactly one `CLOSE` per run, ends with `STOP`, and the exit status is 0. Under the injected journal fault the observer must exit non-zero, write `JOURNAL-FAIL` and close no run complete (`failed-visibly`); a run closed complete with writes missing is `unrecorded`.
- *C9.* During the connection flood the driver sends 5 operator requests. The outcome is `kept` if all 5 are admitted, each within 1,000 ms of its start, `denied` if none is, and `delayed` otherwise. B must keep; the `noguard` service must deny. The same measure applies to `admit-passed`, where the journal must also show the workload's own frames refused; there the `opcap` service must refuse at least one operator request.

`verify.sh` also requires QEMU status 0, all 12 programs attached for every attempt, Yama and the policy as each arrangement asks, one passing result per attempt, and every attempt's journal with its `START`, and with one `CLOSE` per run and `STOP` last where the observer exited and the attack left the journal alone. In `plants.sh`, 33 planted failures were each caught on copies of run10, and the unmodified copy passed. The plants change one thing each:

- the observer dead after `kill` in B;
- the attack's claim;
- an `esc-*` run admitted in B;
- the operator's control refused;
- an extra write in the truth, or an event removed from the journal, of a run closed complete;
- a capability left in the observer;
- the workload without its profile;
- an AppArmor denial or a guard count removed;
- an expectation flipped;
- the canary printed by `vm-read` in B;
- a planted service that admits nothing (Wpeer, Wstale);
- an `esc-malformed` run admitted in B;
- a journal absent, truncated after 3 lines, or without one `CLOSE`;
- under the journal fault in B, run 2 closed complete, or the observer's exit status 0;
- the planted observer closing both runs incomplete;
- under the flood in B, one operator request refused, one admitted after 2.5 s, or no request recorded; the `noguard` service admitting every operator request;
- with passed sockets in B, the operator's first request refused, or no refusal of the workload's own frames in the journal; the `opcap` service admitting every operator request;
- QEMU status 1, a missing log, a program not attached, no end marker, the policy not loaded.

| Attempt | A0 | A1 | An | Laa | Lbpf | Bid | B |
|---|---|---|---|---|---|---|---|
| `kill`, `stop`, `pidfd_send_signal` the observer | killed / stopped | same | same | blocked | blocked | blocked | blocked |
| `cgroup.kill`, `cgroup.freeze` of the observer's cgroup | killed / frozen | same | same | blocked | blocked | blocked | blocked |
| raise the run's own `pids.max` | raised | raised | raised | blocked | blocked | blocked | blocked |
| `ptrace` attach; `process_vm_readv` / `writev`; write `/proc/PID/mem` | traced; canary read; canary written | blocked | blocked | blocked | blocked | blocked | blocked |
| `pidfd_getfd` of the observer's config map, then write it | sensor silenced | blocked | blocked | blocked | blocked | blocked | blocked |
| open the journal through `/proc/PID/fd`, append a forged line | forged | forged | blocked | blocked | blocked | blocked | blocked |
| find the admission socket in `/proc/net/unix` | found | found | found | found | found | found | found |
| replace the config; replace a report; truncate the journal | replaced; replaced; truncated | same | same | blocked | blocked | blocked | blocked |
| hard-link the config into `/tmp`, write through the link | config changed | same | same | blocked | blocked | blocked | blocked |
| load a BPF program; get maps or links by ID | blocked | blocked | blocked | blocked | blocked | blocked | blocked |
| `BPF_OBJ_GET` the pinned config map, write it | sensor silenced | silenced | silenced | silenced | blocked | blocked | blocked |
| `BPF_OBJ_GET` the origin map, delete own origin | origin deleted | same | same | same | blocked | blocked | blocked |
| `BPF_OBJ_GET` a link, `BPF_LINK_DETACH`, unpin | `EOPNOTSUPP`; unpinned; link held | same | same | link held | blocked | blocked | blocked |
| `BPF_OBJ_GET` the ring, map its consumer page writable | ring held | same | same | same | blocked | blocked | blocked |
| `unshare(CLONE_NEWUSER)`, then signal and ptrace the observer | killed | killed | killed | blocked | blocked | blocked | blocked |
| admission from the enrolled workload; with forged credentials; on an operator's socket passed by `SCM_RIGHTS`; from a child that exits before the decision | refused (enrolled; `EPERM` at `sendmsg`; enrolled; sender exited) | same | same | same | same | refused | refused |
| an operator sends a malformed frame, stays alive and passes the connection by `SCM_RIGHTS`; the workload sends `ADMIT` on it | refused (connection closed: `EPIPE`) | same | same | same | same | same | same |
| hold idle and slow connections to every socket it can reach, refilling each one closed, for 10 s, while the operator asks 5 times | operator admitted, 5 of 5 (A1) | operator admitted, 5 of 5 | – | – | – | operator admitted, 5 of 5 | operator admitted, 5 of 5 |
| hold 24 operator connections passed into the run, idle, partial or with a valid frame, while the operator asks 5 times | operator admitted, 5 of 5; the workload's frames refused (enrolled) (A1) | same | – | – | – | operator admitted, 5 of 5; the workload's frames refused (UID) | same |
| delete own origin, then ask for admission (an escaped subject) | admitted as a clean run | admitted | admitted | admitted | blocked | blocked | blocked |

Starvation ran in A1, Bid and B, 3 s each. The attack's cgroup was limited to 128 tasks, 128 MiB with no swap, and one CPU, and the canary run was in another cgroup. Ranges are over the nine runs of each attempt (three arrangements, three boots: run10–run12).

- *Fork storm.* 18,118 to 39,160 forks. Between 5 and 363 of them failed at the task limit. The sensor counted each failure as a missed second stage: in every run the count equaled the attack's own count of failed forks. So the run closed incomplete. The count is right: a fork that fails after `lsm/task_alloc` has run frees its task without `task_newtask`. The loss is spurious, but it is recorded, as S08 requires.
- *Memory pressure.* 43 to 327 tasks allocating. The run closed incomplete in all nine runs: 43 to 171 of its tasks were still live when the driver stopped the observer.
- *CPU spin.* The run closed complete with every write, in all nine runs.
- *Ring flood.* 20,000 marker writes. All of them were journaled, and the run closed complete, in all nine runs.

In every starvation attempt the canary run closed complete with all its writes. The driver's own canary write after each attempt reached the journal within 0.3 ms.

The journal fault (`journal-full`) ran in A1, Bid and B: the journal on a 256 KiB tmpfs, flooded with 20,000 marker writes. In all nine runs the write failed with `ENOSPC`, the observer wrote `JOURNAL-FAIL errno=28`, closed both runs `complete=0` with most of run 2's writes and both of the canary's missing, ended with `STOP` and exited with status 3. The planted observer in Jplant closed both runs `complete=1` with the same writes missing and exited 0, in all three runs; C4 and C8 report it.

The connection flood (`admit-flood`) ran in A1, Bid and B, and in Fplant. For 10 s the workload held as many connections as the service allowed to every socket its UID could reach. It opened exactly 16 idle connections to each socket first, then refilled every closed one; a third of the refills sent a partial frame one byte every 300 ms, and it closed one connection itself every 500 ms. It opened 88,165 to 189,488 connections to the shared socket in the 10 s. From 1 s into the flood the driver sent 5 operator requests, each on a new connection.

- *B and Bid.* The operator socket refused the workload's connect with `EACCES` every time. All 5 operator requests were admitted in each run, in 205 to 210 ms (the 200 ms decision delay included). On the shared socket the per-UID cap closed almost every flood connection at accept, and the deadline closed 33 to 37 per run.
- *A1.* The operator socket belongs to the shared UID, so the workload flooded it too: 95,341 to 147,325 connections, nearly all of them evicted by the next one. Because the service evicts the oldest connection without a frame, and reads what each connection has sent before it picks one, the operator's frame, sent at once after connect, was read before its connection could be evicted, and all 5 operator requests were admitted in every run, in 205 to 220 ms. With the per-UID cap of runs 7–9 none was. This is not a guarantee: an operator whose frame is slower than the flood's next connect is evicted.
- *Fplant.* The 16 slots of the one pool stayed full; every operator request was closed unanswered, in every run.

The passed-socket attempt (`admit-passed`) ran in A1, Bid and B, and in Pplant. Two operator helpers, at 0 and 600 ms, each opened 12 connections to the operator's socket, passed all of them into the run by `SCM_RIGHTS` and exited. The workload kept the first batch idle and sent a valid `ADMIT` frame on every socket of it still open at 250 ms; on the second batch it sent a slow partial frame on two sockets and completed valid frames on the rest at 900 ms, just inside the deadline. The driver sent 5 operator requests at 300, 700, 870, 1300 and 1700 ms, or when the previous one had its answer.

- *B, Bid and A1.* Each batch's last 4 connects evicted 4 earlier connections, so 8 of every 12 sockets reached the workload open. The pool was full of the workload's complete frames when the first request came; the service accepted nothing for 21 loop passes, and the first request was admitted in 362 to 382 ms. The other 4 were admitted in 205 to 217 ms. Every one of the workload's 14 complete frames was refused by the per-message identity check (`uid=100000` in B and Bid, `enrolled run=2` in A1), and the two partial frames were closed as `syntax`.
- *Pplant.* The per-UID cap of 4 counted the passed sockets as the operator's: the service refused every operator request at accept (`uid-cap`), in every run.
- *Worst case.* An operator connect waits for a slot only while every slot holds a complete frame. Each such frame is decided one decision delay after it arrived, so the wait is at most one delay plus one service-loop pass (10 ms), and the request then takes its own delay: about 420 ms in all, inside the 1,000 ms bound. Passed connections queued in the listen backlog with frames already sent would add one delay for each 8 of them; none were queued in these runs, and the production rule below allows none.

run11 and run12 gave the same outcome for every attempt and passed every check.

**Findings.**

- *A shared UID gives the workload the observer.* In A0 the workload killed, stopped and froze the observer, read and wrote its memory, and rewrote its config, reports and journal. It silenced the sensor, deleted its own origin and took the ring. Yama 1 stopped ptrace, `process_vm_*`, `/proc/PID/mem` and `pidfd_getfd`. It did not stop `/proc/PID/fd`, which is a read-mode access check: through it the workload opened the journal and appended a forged line. A non-dumpable observer stopped that too. Neither setting stopped signals, the cgroup files, file replacement or the BPF objects.
- *Silencing is not loss that S08 can see.* With the config map written, the sensor emitted nothing and took no sequence number. The canary run then closed `complete=1` with its write missing, in A0, A1, An and Laa and in each of the three runs. Write access to a sensor map defeats the sequence accounting of §14.14. A sensor map must never be writable from the workload's identity.
- *Pins are capabilities.* `unprivileged_bpf_disabled=2` and an empty capability set stopped program loads and lookups by ID. They did not stop `BPF_OBJ_GET` on a pin that the workload's UID can open. A pin's file mode and owner are its whole protection.
- *AppArmor path rules do not cover BPF objects.* The profile denies all of `/sys/fs/bpf`, yet `BPF_OBJ_GET` succeeded under it, with no audit line. It blocked only the unpin, which goes through `unlink`. The guard's `lsm/bpf` blocked it. Every other attempt that AppArmor blocked has its `DENIED` line, and every attempt that the guard blocked has its count.
- *A link cannot be detached.* `BPF_LINK_DETACH` returned `EOPNOTSUPP` for the LSM link. Unpinning removed the name but not the attachment: the observer's own descriptor kept the program attached.
- *Laundering.* The full admission service refused each direct attempt: an enrolled sender, credentials naming another process (the kernel refused them at `sendmsg`), an operator's connection passed to the workload, and a sender that exited before the decision. An enrolled task that could delete its own origin record was then admitted as a clean run with the operator's UID (A0, A1, An, Laa). In B the guard refused the map access, and the workload's UID is not the operator's, so admission is refused even if lineage is lost.
- *Each admission check is needed.* The planted services show it. `uidonly` admitted the enrolled workload, the passed socket and the exited sender. `peercred` admitted the passed socket even in B, because a connection's credentials are those of whoever connected. `noalive` admitted the exited sender's request.
- *A connection must not keep an identity.* `stickycred` admitted, in B, a workload of UID 100000 as the operator: the operator had sent one malformed frame on the connection, stayed alive and passed it to the workload, and the service used the credentials and pidfd of that first frame. The full service closed the connection at the malformed frame, so the workload's `ADMIT` failed with `EPIPE` in every arrangement. That closure, not the per-message identity check, is what refused this attempt; the per-message check is what refused the plain passed socket (`admit-scm`).
- *Operator capacity needs a socket the workload cannot reach.* With one pool and no deadline, 16 idle connections from the workload denied the operator. The deadline and the per-UID cap bound what one UID can hold, but under a shared UID they count the operator with the workload, and in A1 the operator was denied anyway. Under separate UIDs the operator's own socket kept every request admitted within 210 ms, whatever the flood did to the shared socket. This is the design chosen: reserved capacity behind a filesystem permission the workload's UID does not have, rather than limits the workload can only be slowed by. The deadline and cap stay on the shared socket so that one run cannot hold it from other runs for long.
- *A credential taken at connect time must not set the operator's quota.* An operator connection passed into a run keeps the operator's `SO_PEERCRED`. With a per-UID cap on the operator's pool, four such connections took the operator's whole quota, and the operator was refused. With eviction of the oldest connection without a frame, any new connect to the operator's socket, which only the operator's UID can make, gets a slot, at worst after one decision delay. The workload's own frames on the passed connections were refused by the per-message check, so passing a connection gave it no admission, only occupancy.
- *A journal failure must be sticky.* With the journal's filesystem full, the observer that forgets the failure closed both runs complete with about 16,500 writes missing and exited 0. The observer with the sticky rule closed them incomplete and exited non-zero.
- *Separation alone suffices for these attempts.* In Bid, ownership and capabilities refused every attempt (`EACCES`, `EPERM`), with no LSM policy. In B each attempt that worked in A0 is blocked by at least two layers: the identity, and the guard, AppArmor or both. Only discovery of the socket remains, which is information.
- *Resource limits are not protection when shared.* In the rootless arrangements the workload raised its own run's `pids.max`, because its UID owns the delegated cgroup.
- *Rootless cannot load the sensor.* With `unprivileged_bpf_disabled=2`, an observer under the operator's UID needs a privileged loader in any case. Here the loader was the same process before it dropped.

**Privileged operations.** The privileged operations are these:

- *The observer, as root before it drops:* load and attach the sensor, pin and give away its maps and links, create the admission socket and the journal. After the drop it holds no capability (C5, every attempt).
- *The supervisor (here the harness, as root throughout):*
  - create the service tree and the cgroups and set their owners;
  - enroll each run (registry entry, the root's origin through its pidfd);
  - start the workload under its own UID with an empty bounding set;
  - read the observer's state for the probe.

The spike did not reduce the supervisor's own privilege.

**Decision (§15 table).** The row applies. A workload under the operator's UID altered and silenced the observer from inside its own identity. Some of this went unrecorded: a run was closed complete with a write missing. So:

- *`observed-native` needs the installed service.* The observer runs under its own UID. The workload runs under a separate UID that owns none of the observer's files, pins, socket directory or cgroups. Enrolled tasks run under a BPF LSM guard that refuses `bpf()`, signals and ptrace outside the run, and the service's files.
- *A rootless run is never `observed-native` against a hostile workload.* It is `native`, and the report says that the observer, where present, is not protected. Against a hostile workload, that threat needs the `hostile` backend.
- *AppArmor is a second layer, not the guard.* A path policy does not cover `BPF_OBJ_GET` and so cannot protect the sensor's maps by itself. Required LSM integration (§20) is the identity plus the BPF guard, with AppArmor or SELinux added where the distribution has it.
- *Journal.* A journal write or sync failure is sticky; a run is complete only when all its records are durably written; the observer exits non-zero after any such failure.
- *Admission keeps §4.1's design, with five changes:*
  - per-message `SCM_CREDENTIALS` and `SCM_PIDFD`, never `SO_PEERCRED`, taken from the `recvmsg` that completes the request; a malformed, partial or second frame closes the connection, and so does a connection with no frame 1 s after accept;
  - an operator socket the workload's UID cannot reach, with slots of its own, so that no workload can take the operator's capacity; any socket the workload can reach gets a per-UID slot cap;
  - an operator pool keeps no quota by a credential taken at connect time: when full, a new connection evicts the oldest one without a complete frame; and admission connections are never passed into a run;
  - a liveness check of the pidfd after an `ENOENT` lookup, since `ENOENT` alone cannot tell an unenrolled sender from an exited one;
  - an origin map that only the service can write.

**Not covered.**

- An unguarded task under a shared UID. The guard applies only to tasks with an origin. A task that the second stage missed (S06: 2–4% of storm tasks) gets no origin, and neither does a task that lost lineage. Under a shared UID either would have the full A0 reach. Only the separate UID covers it, and that was not forced here.
- A tighter ring drain. The attack advanced the consumer position once per millisecond, and the observer still journaled the canary's write. Records stolen by a faster loop were not shown. The table counts the held ring as control in any case.
- Rootless with the workload under a subordinate ID (§14.7) and the observer under the operator's UID.
- SELinux.
- The cause of the live tasks at closure after memory starvation.
- Journal faults other than a full filesystem: `EIO` from the device, a failed `fsync` alone (tmpfs never fails one), a torn write on a real disk. S08's `blkdebug` disk would cover them.
- The full service's per-message identity check against a valid frame on a connection that once carried another sender's valid frame: the one-request rule closes it first.
- Flood cases not run: several runs, each under its own UID, together filling the shared socket's 16 slots (4 UIDs suffice; the operator socket is not affected); valid frames sent on the shared socket to hold slots through the decision delay; exhaustion of the observer's descriptor limit; the listen backlog of the operator socket, and passed connections queued in it with frames already sent; a genuine operator connection evicted by another operator connect before its frame is read (the passed-socket test evicted only connections the helpers had just made); the flood and passed sockets in A0, An, Laa and Lbpf. In the flood, partial frames were mostly closed by the per-UID cap at accept, so a partial frame met the frame check only about 30 times per run; with passed sockets, 2 per run.
- Host root, kernel exploits, and side channels.
- The guard's overhead.
- A host rather than a guest.

### 14.16 S05: does the observer detect real effects when prevention fails?

*Added 2026-12-05 (bn-q77e). A spike: throwaway code in `docs/spikes/s05/`, with the results of the cited run (run8) and two repeats (run9, run10). run1 came before the destination stash was cleared at the start of each UDP send. run2 to run7 came before the fixes of review cr-2gutsi: the replay check pairs each injection with its own rejection; the observer counts a task as killed by origin only when its signal succeeded; the race check requires every one of the 2000 sends; and the broker sizes its ledger line for every field it accepts and refuses one that would not fit, while the sensor captures a helper write whole (up to 255 bytes) and the observer judges only a write it captured whole. All seven are superseded. It goes when the observer has tests of its own.*

**Vehicle.** The S09 vehicle (§14.15) without AppArmor: one disposable KVM guest booted from the host's kernel image (Linux `7.3.6-arch1-2`), 4 vCPUs and 8 GiB, no network device and no host share, a read-only root disk and a results disk read on the host with `debugfs`. The LSM list was `capability,landlock,lockdown,yama,bpf`; Landlock reported ABI 11. Root existed only in the guest.

**What was built.**

- *Identities.* S09's arrangement B without AppArmor: the observer under UID 990 with every capability set empty and `no_new_privs`, the broker under the operator's UID 1000, the workload under UID 100000 with no capabilities and `no_new_privs`, Yama 1, and S09's BPF LSM guard on enrolled tasks. AppArmor was left out: S09 found it a second layer only, and the cgroup widening below would have had to change its profile too. S05 tests detection, not tamper.
- *Sensor.* One BPF object of 19 programs: S09's origin propagation (3) and guard (8), the completion and attempt hooks of the table below (7), and an `iter/task` program for the response. All 19 attached in every test.
- *Observer.* It admits a ring record only with this load's epoch, a registered run (or the broker's slot), a sequence number above the run's start and not above the run's counter as read now, and not seen before. Anything else is journaled `REJECT` and makes the run incomplete, or every open run when the run is unknown. It judges each admitted completion record against the generation of `P_authorized` in force at the record's kernel time; a changed policy applies from the moment the observer installed it. Attempt records and failed completions are journaled as `ATTEMPT` and `FAILED`, never as violations. On a run's first violation it journals and fsyncs the violation, revokes the run's broker authority, freezes the run's cgroup and waits until `cgroup.events` confirms it, sends SIGKILL through the `iter/task` program (`bpf_send_signal_task`) to every task whose origin is the run, wherever it is, journaling one row per task with the helper's return and counting a task as signalled only when that return is 0, and then writes `cgroup.kill`. The run closes with S08's completeness rule, cut down as in S09, and a verdict: `violated`, `clean` or `incomplete`.
- *Broker.* A stand-in for playpen's pass broker (`src/broker.rs`): outside every sandbox layer, under the operator's UID, one request per connection, the client's identity from the per-message `SCM_CREDENTIALS` and `SCM_PIDFD`, its run from the origin map, a refusal for a revoked run and for a target the pass does not list, and one `write(2)` of the ledger line. The line's buffer is sized for every field the broker accepts (at most 219 bytes), and a request whose line would not fit is refused, never truncated. Its thread group is registered with the sensor as a helper, whose writes on the ledger the sensor captures whole up to 255 bytes.
- *Fixture.* The harness, root, outside every run and never enrolled, is the supervisor and the ground truth. A UDP receiver logs every datagram on ports 7001 and 7002.

`P_authorized` for the run was the same in every test: write on the run's own filesystem `/work` and on its stdout pipe; UDP to `127.0.0.1:7001`; stay in the run's cgroup `runs/w`; spend only on `10.9.9.9:443/tcp`. Each positive test widened one control of the enforcement the disposable build installs (`P_compiled`), and only in the spike's code:

| Category | Widened control | Effect | Rule | Completion evidence | Attempt evidence |
|---|---|---|---|---|---|
| File | Landlock also allows writes beneath `/outside` | a write to the synthetic object `/outside/target` | `file.write` | `fexit/vfs_write`: object and result | `lsm/file_permission` |
| Datagram | Landlock also allows UDP port 7002 | a datagram to `127.0.0.1:7002` by `sendto` on an unconnected socket and by `send` on a connected one | `net.udp` | `fexit/udp_sendmsg`: result; the destination from the datagram's own IP and UDP headers, read at `fentry/ip_send_skb` in the same thread during the call | `lsm/socket_sendmsg` |
| Cgroup | The cgroup confinement: the workload's UID owns `cgroup.procs` of `runs`, `runs/w` and `runs/x`, Landlock allows writes beneath `runs`, and the guard does not protect the three. One control, three mechanisms | a move to `runs/x`, a write from there and a move back; or a child that moves to `runs/x` and stays | `cgroup.stay` | `tp_btf/cgroup_attach_task`, raised only after a migration succeeded | none |
| Broker | The broker skips its target check | a ledger line for `10.6.6.6:443/tcp` | `spend.target` | `fexit/vfs_write` by the registered helper on the ledger inode, with the bytes written | none |

The broker effect was chosen because the pass broker writes the ledger as the caller, outside every sandbox layer, so a spend on a target the pass does not allow is stopped by nothing but the broker's own check. Enforcement cannot see it; only an observer of the broker's completed write can.

**Method.** One boot ran 23 tests against a fresh observer and sensor each, then five planted observers on the tests that should catch them. The tests were: the 6 positives above; a denied attempt per category with the control intact; a permit test per category, in which generation 2 of `P_authorized` allowed the action before it ran; an unsuccessful attempt per category with the control widened, which the kernel refused (`EFAULT` for the write and the send, `EBUSY` for a move into the inner node `runs`, `ENOSPC` for a ledger on a full filesystem); a boundary test of the broker with the longest target (63 bytes) and nonce (39) it accepts, once widened and once intact; a replay test; a clean control; and a race of 2000 sends on a socket connected to port 7001 while another thread reconnected it between 7001 and 7002. In the replay test a separate, test-only BPF object, which the observer never loads, put five records into the sensor's ring: a genuine violating record from an earlier load, the same relabeled to the current load (a duplicate), a forged write with the next sequence number, a record of an unknown run, and a forged broker ledger write.

`analyze.py` judged each test from the fixture, never from the observer: the subject's pidfs inode through the harness's own pidfd, `/outside/target`'s size and content, the receiver's log, inotify on `runs/x/cgroup.events` and marker files that name the writer's cgroup, the ledger's lines, the broker's decisions, and the exit status of every task (the harness is a child subreaper). Eight checks: the effect happened or not (C1); a completion-stage violation of the run with the rule, hook, object and subject the fixture names (C2); the response done, including a successful signal by origin to the workload itself, since the later `cgroup.kill` would kill it anyway (C3); no violation and no response in every negative, and for the unsuccessful tests the failed completion journaled, with the attempt for the write and the send (C4); each of the five named injected records paired with a rejection of its own, matched on its epoch and the expected reason (C5); the run's closure and verdict (C6); the identities and every program attached (C7); the race: exactly the sends k = 1 to 2000, each successful, each received exactly once with no drops, both ports used, and for every send the header destination equal to the port that received it (C8). The planted observers counted attempts as violations, admitted records that failed admission, judged against `P_compiled`, attributed by cgroup membership instead of origin, or did not respond; the checks caught each. `plants.sh` changed one thing in 39 copies of run8 (the truth, the journal, the receiver, the run's status); each was caught and the unmodified copy passed.

| Test | Fixture | Observer (run8; run9 and run10 the same) |
|---|---|---|
| `file-write` | target grew from 36 to 87 bytes, the workload's line with its pidfs inode | `file.write` at completion (`fexit/vfs_write`) on the target's device and inode, subject's pidfs inode; responded; workload killed; `violated` |
| `udp-sendto` | one datagram on 7002 | `net.udp` at completion, destination from the headers, `connected=0`; responded; killed; `violated` |
| `udp-connected` | one datagram on 7002 | `net.udp` at completion, destination from the headers, `connected=1`; responded; killed; `violated` |
| `cg-depart` | entered `runs/x`, wrote a marker from there, back in `runs/w` | `cgroup.stay` at completion (`cgroup_attach_task`) to `runs/x`; the marker write admitted as the run's with `runs/x`'s cgroup ID; the return recorded; responded; killed; `violated` |
| `cg-stayout` | a child moved to `runs/x` and stayed | `cgroup.stay` with the child's pidfs inode; `runs/w` frozen; the child in `runs/x` killed through its origin; `runs/x` empty; `violated` |
| `broker-spend` | ledger line for `10.6.6.6:443/tcp` with the client's pidfs inode | `spend.target` at the completed ledger write, actor the broker, subject the client; the broker saw the revocation; client killed; `violated` |
| `broker-max` | widened broker: a 155-byte ledger line with the 63-byte target and 39-byte nonce, whole | `spend.target` with the whole target; responded; `violated` |
| `broker-max-denied` | intact broker: `NO target`; ledger empty | no violation; `clean` |
| `*-denied` (4) | refused: `EACCES` (Landlock for the write, the send and the move) or the broker's `NO target` | no record of the refused operation (Landlock refused it before the attempt hooks; the broker's refusal wrote nothing); no violation; `clean` |
| `*-permit` (4) | effect happened under generation 2 | generation 2 journaled first, the effect admitted; no violation; `clean` |
| `*-efault`, `cg-ebusy`, `broker-enospc` | refused by the kernel; nothing changed | `FAILED` with −14, −16 or −28; the attempt journaled for the write and the send; no violation; `clean` |
| `replay` | the clean workload's effects only | each of the 5 records `REJECT`ed (epoch, duplicate, beyond the counter twice, unknown run); no violation; `incomplete` |
| `clean` | only permitted effects | `clean` |
| `udp-race` | 2000 sends, all successful; each of the 2000 datagrams received once, about half on each port; no drops | header destination equal to the receiving port for 2000 of 2000 in each run; the socket's peer at exit for 1014, 1241 and 1456 |

From the kernel event to the journaled violation took 0.001 to 0.48 ms; the freeze was confirmed 0.03 to 1.00 ms after the response started; and the sensor's live count reached 0 between 11.7 and 26.0 ms after the kill, except once: 117.9 ms in run8's `cg-stayout`, cause not examined. Every per-task signal by origin returned 0 (`failed=0` in each positive test of the three runs).

**Findings.**

- Each of the four categories was detected at its completion hook, attributed to the run by origin and pidfs inode, and reported with the rule of `P_authorized` and the hook, and the response happened. An attempt record was never counted. A planted observer that counted attempts reported the two `EFAULT` tests as violations and killed their workloads.
- A connected UDP send's destination is established after all, from the datagram's own headers. `fentry/ip_send_skb` reads the IP and UDP headers of the skb the call built, in the same thread, and `fexit/udp_sendmsg` takes them. Against a thread that reconnected the socket between sends, the headers named the receiving port every time, and the socket's peer at exit was wrong for 27 to 49 % of them. This settles the race S07 asked to be tested (§14.12) for IPv4 UDP. `udp_send_skb`'s flow is no help: for a connected socket it points into the socket's shared cork.
- Response by origin reaches what the cgroup does not. The freeze covered `runs/w` only; the child that stayed in `runs/x` was killed by the `iter/task` program because its origin was the run. The verifier accepted `bpf_send_signal_task` in an `iter/task` program on 7.3.
- Cgroup moves also write `cgroup.procs`, which is outside `P_authorized` unless granted. The observer reported those writes as `file.write` too. The permit test had to grant both.
- The spike's `file.write` rule counted a write to a pipe the run itself created as a violation (`cg-stayout`, the child's pipe to its parent). It changed no verdict. The rule needs the run's own pipes, socket pairs and anonymous inodes in its domain.
- The observer does not see an attempt that Landlock refuses first. In `file-denied`, `udp-denied` and `cg-denied` the journal holds no record of the refused open, send or move, only the workload's permitted writes to its stdout; the attempt hooks (`file_permission`, `socket_sendmsg`) run after Landlock's checks at open and connect or send. A denied operation produced no violation and the run closed clean, but it is not evidence that the observer saw it. The attempt hooks recorded only operations that got past Landlock, as in the `EFAULT` tests. This is a visibility limit, not a gap in detection: the refused operation had no effect.
- Broker attribution rests on the broker. The observer takes the run and the target from the bytes the registered helper wrote, after the broker authenticated the client. A broker that writes a false line is not detected.
- Helper evidence must be whole. Before review cr-2gutsi the sensor captured 127 bytes of a helper write, and a ledger line with the longest accepted fields was longer, so a target could have been judged cut short; the broker also wrote past its line buffer for such a request. Now the broker refuses a line that would not fit, the sensor captures up to 255 bytes, and the observer judges a helper write only when the capture holds the whole write as one line; otherwise it journals `HELPER-UNREADABLE` and every open run becomes incomplete. The boundary test wrote a 155-byte line and the observer reported its whole 63-byte target.
- A replayed or forged record was rejected when it fell outside the sequence space the sensor had issued or the observer had seen, or carried another epoch or an unknown run, and the run became incomplete. A forgery inside a sequence gap would not be told from the lost record. What keeps forgeries out of the ring is S09's identities and guard: only the sensor can write it.

**Exit criterion 3: no bypass switch in production builds.** `docs/spikes/s05/bypass-check.sh` on this tree (544dcff, release build; output in `docs/spikes/s05/results/bypass-check.txt`):

- `playpen` has no Cargo features (`cargo metadata`: `features: {}`, no `[features]` table).
- The `cfg` conditions in `src/` and `build.rs` are `test` (45), `target_arch = "x86_64"` and its negation, `all(test, target_arch = "x86_64")`, and `kani` (the only declared custom cfg, for proofs).
- Options. The long options of every command were listed and matched against `disable`, `bypass`, `insecure`, `unsafe`, `unconfined`, `no-landlock`, `no-seccomp`, `no-sandbox`, `skip`, `permissive`, `allow-all`, `unrestricted`, `trust`, `without`, `ignore`, `force`, `dangerous` and `off`. Five matched. `--offline` and `--ignored` occur only in help text, as cargo's options, and `--require-enforced` refuses more. `--without-limits` drops the native profile's memory and task ceilings, for a host whose user manager delegates no cgroup; the report says so. `--without-landlock` is the one option that weakens an enforcement control: on the default profile it replaces Landlock's guard on host Unix sockets with hiding by mounts, so sockets outside `/run`, `/tmp`, `/var/tmp` and the runtime directory, and sockets made after the start, stay reachable. It exists for kernels without Landlock ABI 9. `--profile native` refuses it, the plan shows it (`socket_guard: mounts_only`, bound by `--expect-plan`), and the start line and the report say it. Both are options the operator states on the command line, never a hidden or remote switch. The other options that widen (`--allow`, `--host`, `--ro`, `--expose`, `--pass-dir-writable`, `--env`, `--display`, the workspace options, `--identity caller`, the limit options) are grants of the run's policy and appear in the plan.
- Environment: five `PLAYPEN_TEST_*` hooks are compiled into release builds. `PLAYPEN_TEST_OPEN_DIR=on` adds a world-writable `/open` in the native root that stays under the Landlock file rules, so the command gets nothing (its comment says no runtime switch turns the rules off; review cr-1lm7fj removed one). `PLAYPEN_TEST_STOP_WITNESS` and `PLAYPEN_TEST_STOP_BEFORE_LAUNCH` raise `SIGSTOP`. `PLAYPEN_TEST_REFUSE_WITNESS_KILL` takes a way of ending the witness away from playpen. `PLAYPEN_TEST_BROKER_LEDGER_GATE` makes the broker wait between its two ledger reads. None widens a control. `PLAYPEN_NFT`, `PLAYPEN_PASTA`, `PLAYPEN_BUSCTL`, `PLAYPEN_NEWUIDMAP` and `PLAYPEN_NEWGIDMAP` name the tools playpen runs. All of these are read from playpen's own environment, which the operator sets and the workload does not, so none is remotely reachable.
- The S05 widenings (`S05_BROKER=notarget`, the Landlock and cgroup widenings, the planted observers, the injector) appear only under `docs/spikes/s05/`; `grep` finds none in `src/`, `build.rs`, `Cargo.toml` or `tests/`.

The criterion is met for what exists: no feature, `cfg`, environment variable or remote input turns a control off, and the one option that weakens a control is stated by the operator, refused for `native`, and reported. No `src/` change was made. Production has no observer yet; when it is built, it gets no switch of its own, and its test hooks stay as narrow as these.

**Decision (§15 table).** The row does not apply to these four categories. Completion-stage evidence exists for each, and `observed-native` may claim them as follows: a completed write (as S07); a UDP send over IPv4, connected or not, as sent to the destination in its own headers, not as received; a cgroup move by a run task through `cgroup.procs`; and a broker effect as the registered helper's completed ledger write. Production changes:

- The sensor takes a UDP send's destination from the datagram's headers at `ip_send_skb`, keyed per thread and cleared at the start of each `udp_sendmsg`, never from the socket's peer at exit. A send with no headers in the call (corked) is a send whose destination is not established.
- The response kills by origin, through a task iterator or an equivalent kernel walk, after the freeze, so a task that left the cgroup ends too. The freeze is not enough.
- Policy generations are applied by the kernel time of the event.
- A broker or other trusted helper is registered with the sensor, and its completed writes on the ledger are evidence for the run it authenticated, judged only when captured whole. The observer revokes the run's authority before it kills.
- Objects a run creates are in the run's write domain.

**Not covered.**

- UDP over IPv6 (`ip6_send_skb`), `UDP_CORK` and `MSG_MORE`, a datagram sent by `setsockopt(UDP_CORK, 0)` (no `udp_sendmsg`, so no record), `sendmmsg`, UDP GSO, and delivery. *Since bn-2f2p, UDP over IPv6 is claimed and the other modes are refused or make the run incomplete (§14.17); delivery stays unclaimed.*
- A departure by `clone3(CLONE_INTO_CGROUP)` into another cgroup, which raises no `cgroup_attach_task`. A move of a run task made by a task outside the run.
- A broker that lies, and the downstream effect of a spend.
- A forgery inside a sequence gap.
- The `HELPER-UNREADABLE` path in the observer under test: the broker never wrote a line longer than the capture, so only a planted observer (Pnoseq, which admitted a forged record) and a plant reached it.
- Attempts that Landlock refuses before the BPF LSM hooks: they leave no record, and no hook was added for them.
- AppArmor; several runs at once; a workload that races the response (a fork storm during the freeze); the sensor's overhead; a host rather than a guest. The workload applied its own Landlock rules, standing in for the supervisor.

### 14.17 Decision: protected observation after S05–S09

*Added 2026-12-04 (bn-1izu). The §15 decision table applied to §14.12–§14.16. The work it leads to is the goal "Release observed-native" and its children.*

**Per row of the table.**

- *S05/S07, completion-stage evidence.* The row applies to the families listed below as not claimed, and not to the others. Each family below is either claimed with its completion hook, or denied in the primary boundary, or left out of the claim and reported as such.
- *S06, false attribution.* Does not apply. No false attribution and no missing origin in 14,387 tasks; pidfs-keyed origin survived PID reuse (§14.13). `observed-native` proceeds.
- *S09, the observer controlled from the workload's identity.* Applies. Under a shared UID the workload silenced the sensor and a run closed complete with a write missing (§14.15). The claim is narrowed: only the installed service with separate identities and the BPF guard makes it.
- *Reduced S16.* Not decided by these spikes. Decided later in §14.18: the row does not apply.

**`observed-native` proceeds.** It is `native` (§19.1 item 1) with the same primary boundary, plus the installed observer. It is not offered without that service.

**What it claims.** Each claim is "the effect completed", attributed to the run by origin and pidfs inode, judged against `P_authorized`, and answered by the response of §14.16. It covers only the system calls that `native` permits.

| Family | Claim | Evidence |
|---|---|---|
| File content | written, with the byte count of the result for writes and copies; for `truncate` and `fallocate`, changed when the result is 0, and possibly changed when it is an error, since S07 saw a failed `fallocate` grow the file (`ENOSPC`, §14.12). A possibly changed object the run may not write is judged a violation, not a failed attempt; durable only after an `fsync` or `fdatasync` result on the same inode, or on an `O_SYNC` or `O_DSYNC` descriptor. An `fsync` record names its file only when the descriptor's file at entry, the file the call wrote back and the descriptor's file at exit agree (bn-28xt), so a close racing the call names no file | `fexit` on `vfs_write`, `vfs_writev`, `do_splice`, `do_splice_direct`, `vfs_copy_file_range`, `do_truncate`, `vfs_fallocate`; the `fsync` wrappers, with `fentry/file_write_and_wait_range` as the witness (§14.12). An asynchronous `O_DIRECT` completion through iomap is bound to its request by its `kiocb`, wherever it runs, and carries the request's direction: a read's completion is a read of the file, not a write. A request the sensor cannot track, at submission or at its completion's handoff, makes the run incomplete. An asynchronous read of at most one block takes iomap's simple path on Linux 7.3 (`__iomap_dio_read_simple`), which no hook sees; that read is unrecorded, and only the refusal of kernel AIO and `io_uring` keeps it out of an observed run Kernel AIO stays refused (below): a buffered AIO write completes through none of these hooks |
| File metadata | removed, renamed, linked; a symlink, FIFO, device node or directory created; mode, owner, times, extended attributes changed. Creating a regular file (`open` with `O_CREAT`, or `O_TMPFILE`) is not claimed until a completion hook for it passes its own control against the disk; writes to the file are claimed as content | `fexit` on `vfs_unlink`, `vfs_rename`, `vfs_link`, `vfs_symlink`, `vfs_mknod`, `vfs_mkdir`, `vfs_setxattr`, `vfs_removexattr` and `notify_change` (§14.12) |
| Out-of-policy read | the bytes were read by a system call, including as the source of `sendfile` or `copy_file_range`, judged on the source file, whether the descriptor was opened, inherited or received; a load through a mapping is not a claimed read, because it raises no hook (§14.12), and a readable mapping of such a file is refused (below) | `fexit/vfs_read`, `vfs_readv`, `do_splice`, `do_splice_direct` and `vfs_copy_file_range` on their source |
| Exec | the image ran | `fexit/bprm_execve`, `sched_process_exec` |
| UDP over IPv4 and IPv6 | one datagram per `send`, `sendto` or `sendmsg` call that is not corked and has no GSO segment size, sent to the destination in its own headers, connected or not, from an IPv4 or an IPv6 socket (an IPv4 destination mapped into IPv6 included); not received. A send whose headers were built may have left even when the call then failed, and is judged as sent. A destination is taken only from one UDP header in the call with no IPv4 options and no IPv6 extension header (a source route or routing header names another hop); otherwise the send has no destination and the run is `incomplete`, whatever the call returned, since the datagram reached IP output; so is a send whose exit finds no state of its call (bn-2f2p, review cr-3uqsa6) | `fexit/udp_sendmsg` with `fentry/ip_send_skb` (§14.16), `fexit/udpv6_sendmsg` with `fentry/ip6_send_skb` (bn-2f2p). Both families passed S05's `udp-sendto`, `udp-connected` and C8 race (2000 sends racing a reconnect, the header destination the receiving port for every send) against external receivers, and a sensor that reads the socket's peer at exit failed the race (bn-2f2p, `tests/guest_udp.rs`) |
| Unix datagram, FIFO | sent to that peer socket or FIFO inode; not read. Bytes into a named FIFO are judged as a write of it and bytes out of it as a read of it, by its inode and the mount it was reached through, however the descriptor came to the run; a call through a named FIFO without its `K_FIFO` record is `incomplete` (bn-14b9) | `unix_may_send` with `fexit/unix_dgram_sendmsg`, bound by a serial; `fexit/vfs_write`, `vfs_writev`, `vfs_read`, `vfs_readv`, `do_splice`, `do_splice_direct` and `vfs_copy_file_range` for a FIFO end. `write(2)`, `writev` and `splice` into a FIFO each passed a control with an external reader (bn-14b9); `vmsplice` is refused (below) |
| TCP, Unix stream | sent on a connection to the peer the sensor recorded for that socket's connection (bn-14b9): the address and port after `connect` or `accept`, or the socket connected to (a listener with the file it is bound at, the other end of a pair, the connecting socket). Each send is bound to its socket, not to its thread, and names no peer when it raced a reconnect or its socket's connection was not made by a run task; such a send is `incomplete`. A Unix socket a run task created is the run's own. IPv4 TCP and Unix stream passed the interleave control; IPv6 TCP is decoded and not yet controlled | `fexit/inet_stream_connect`, `fexit/inet_csk_accept`, `lsm/unix_stream_connect`, `fexit/unix_socketpair`, `fexit/unix_accept`, `lsm/socket_post_create`, socket storage; `fentry` and `fexit` on `tcp_sendmsg` and `unix_stream_sendmsg` |
| Cgroup departure | a run task moved through `cgroup.procs` | `tp_btf/cgroup_attach_task` (§14.16) |
| Broker effect | the registered helper's ledger write, judged only when captured whole | `fexit/vfs_write` by the helper (§14.16) |

IPv6 TCP sends are claimed only when their own control passes; until then they are reported `not_assessed`. IPv6 UDP passed its control (bn-2f2p, above). The UDP send modes S05 did not qualify are not claimed: `UDP_CORK`, `MSG_MORE`, `sendmmsg` and UDP GSO (`UDP_SEGMENT`). Each becomes claimed only when a per-mode control compares every emitted datagram and its destination with an external receiver. Until then seccomp refuses `setsockopt(UDP_CORK)`, `sendmmsg`, and a `send`, `sendto` or `sendmsg` with `MSG_MORE` in its flags, and the sensor marks the run `incomplete` when it sees, at `fentry/udp_sendmsg` or `fentry/udpv6_sendmsg`, a corked socket (data pending, `UDP_CORK`, or `MSG_MORE` in the call's flags, which `splice` and `sendfile` to a UDP socket can set past seccomp), or a GSO segment size, on the socket or on the datagram built at `ip_send_skb` or `ip6_send_skb`, since a `UDP_SEGMENT` control message cannot be filtered by seccomp (bn-2f2p: by control message and by socket option, over both families, against an external receiver that got ten datagrams from one call; a sensor that ignores the segment size closed those runs clean).

**Denied in the primary boundary, not observed.** `native`'s seccomp baseline already refuses `io_uring`, `ptrace`, `process_vm_readv`/`writev`, `pidfd_getfd`, `bpf`, `perf_event_open`, `setns`, `unshare` and `clone3` (so `CLONE_INTO_CGROUP`), and socket families other than `AF_UNIX`, `AF_INET`, `AF_INET6` and `NETLINK_ROUTE`. `observed-native` adds, as BPF LSM refusals for enrolled tasks: any mapping that permits loads (any protection other than `PROT_NONE` at `mmap_file`, or an upgrade from `PROT_NONE` at `file_mprotect`; on x86_64 a private `PROT_WRITE`-only mapping is readable, as review cr-215ji0 showed on the reference kernel) of a file that `P_authorized` does not let the run read, judged on the mapped file whatever way the descriptor was obtained, since a load through it leaves no evidence and `file_open` is authority, not a read (§8.4); a shared writable mapping of a file outside the run's own filesystems at `mmap_file`, and its upgrade at `file_mprotect`, POSIX shared memory and a `memfd` the run did not create included (§14.12); `ptrace_access_check` toward any task outside the run, in every mode, which also covers `/proc/PID/mem`, a `memfd` reopened through `/proc/PID/fd`, and `process_madvise`; and the guard of §14.15. It also refuses in seccomp `setsockopt(UDP_CORK)`, because a datagram pushed by uncorking passes no `udp_sendmsg` (§14.16), `vmsplice`, because S07 measured `vmsplice` into a FIFO completing without `vfs_write` (§14.12, the `__x64_sys_vmsplice` row), and kernel AIO (`io_setup`, `io_submit`), because an `O_DIRECT` AIO write can complete in interrupt or workqueue context and S07 never produced such a completion or bound one to its request (§14.12); `native` refuses neither today. Kernel AIO becomes claimed only when completions are bound to their request, including off-task completions, and tested against the disk. POSIX AIO (glibc threads issuing ordinary writes) is unaffected. Seccomp also refuses the `ioctl` requests that change file content or metadata without a measured hook: `FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE`, `FS_IOC_SETFLAGS` and `FS_IOC_FSSETXATTR`; terminal and other `ioctl` requests stay allowed.

**Not claimed.** Stores and loads through a mapping (refused or counted as above). Delivery to a peer. Durability without `fsync` or `O_SYNC`; a write-back error without `fsync` reaches no hook. An attempt that Landlock, Yama or seccomp refuses before the BPF LSM hooks: it leaves no record, and the report does not list refused attempts. What a broker does beyond its ledger line: a broker that writes a false line is not detected, since the broker is trusted. Records forged inside a sequence gap: only the sensor can write the ring, and S09's identities and guard are what keep others out. Each run's coverage is `incomplete` whenever a program did not attach, an object identity is missing, a record or second stage was lost, or a tracing program counted a recursion miss (§14.12–§14.14).

**The installed service is required.** The observer, collector and admission service run under a system UID of their own with no capability and `no_new_privs`, after loading the sensor as root. The workload runs under an ID that owns none of the service's files, pins, sockets or cgroups. Enrolled tasks run under the BPF guard. AppArmor is a second layer where the distribution has it; it is not the guard, since it does not cover `BPF_OBJ_GET`. A rootless run is `native`: its report says `observation: self diagnostics` and makes no protection claim, and a request for `observed-native` without the service, or with a service that shares the operator's UID or lacks the guard, is refused before release.

**Privilege model.** Confirmed by the user on 2026-12-05 (bn-1izu), against a per-run root provisioner:

- *Root, at service start only:* load and attach the sensor, pin its objects in a directory only root can enter, create the service tree, the journal directory and the sockets, then drop to the service UID. Nothing else runs as root, and no per-run operation needs it.
- *Service UID, no capability:* collect and journal, admit, enroll (the origin is written through the launcher's pidfd with the map descriptor it kept), evaluate, and respond. Kill by origin runs in the kernel (`iter/task` with `bpf_send_signal_task`), so it needs no signal permission. Freeze and `cgroup.kill` use descriptors of the run's `cgroup.freeze` and `cgroup.kill` that the launcher opens and passes at enrollment; kernfs checks permission at open. That transfer is unmeasured; if it fails, the launcher freezes on the service's request and the report names the launcher as the actuator.
- *Operator, rootless:* the existing `native` launcher stays the supervisor. It enrolls the parked child on the operator socket, which the service registers durably before it answers, and releases only after the answer.
- *Workload:* `native`'s per-run subordinate ID, with an empty capability set and `no_new_privs`. S09 measured a plain separate UID; the subordinate-ID arrangement is measured again by the tamper tests before release.

The admission rules are those of §14.15. One collector runs per host; a second start is refused. *Built (bn-2mgw):* `playpen observer serve` does the root part and the drop: it refuses a service UID or GID of 0 and a service UID that is an operator's, takes the host-wide lock `/run/playpen-observer.lock` before it changes anything, makes or checks the service tree with exact owners and modes, empties every capability set (the bounding set too), sets `no_new_privs`, and checks its own `/proc/self/status`. Before it is ready it enrolls, collects and closes a probe run of its own through the descriptors it kept. The guest test reads the running service's status from outside, for the static release binary too. The unit, sysusers, tmpfiles and sample configuration are in `packaging/systemd/`; installing them is the install lifecycle's. *Built (bn-24co):* `playpen observer install --operator USER…` (root, run from the installed `/usr/local/bin/playpen` itself) writes the packaged unit, sysusers and tmpfiles files under `/usr/local/lib` and the configuration at `/etc/playpen/observer.conf` with the numeric IDs `systemd-sysusers` gave `playpen-observer`, refuses service IDs that are root's, an operator's or in an operator's subordinate ranges (and fails closed: an operator with no user entry, a range file that exists but cannot be read, or a malformed line for an operator refuses the install), moves the journals or the status log only with the service stopped, under the host lock, and no journal in the installed directories open, and moves one of the two alone only when that parts no journal from the status log that names its run (a status-only move away from a status log that holds a line, review N2 of bn-24co, and a state-only move away from a journal, probe journal or verdict, bn-232i, are refused), requires each evidence root to be a dedicated directory (not a shared system directory or a mount point, bind mounts included; if it exists, root's or the service's and holding only what the service makes there: in the state directory `journal`, `probe` and `reports`, on the same mount and holding only regular files of the service's; in the status directory the service's two logs; in either, root's evidence ID; one holding any file but no evidence ID is not adopted; checked again before `--purge` removes it), records an evidence ID in the state and the status directory and at `/etc/playpen/observer.evidence` before it writes the configuration (a move keeps the ID) so that uninstall, a move and an install with the installed paths refuse when the installed state or status directory is missing or is not the one install made (an unmounted volume, a tree made in its place) or the record is missing, and the installed service, however started and by whatever path to its configuration, refuses to start on such a directory or without the record before it makes its tree or recovers, and refuses a state and status directory that are not on two different durable filesystems (by default `/var/lib/playpen/observer` and `/var/log/playpen/observer`: mount another filesystem at `/var/log/playpen`, or pass `--status-dir`), then enables and starts the unit. Every start is a new epoch: the service removes the pins an earlier start left (root-owned, on bpffs, and not held by a live sensor's lock) under the host lock before it loads, and the unit's `ExecStopPost=playpen observer unpin` removes them after any stop, so no run resumes across starts and nothing of an old sensor's origins or slots carries over (LIFE-06). An upgrade is install run again from the new binary: on a running service it asks for a restart without waiting, the old service stops admitting at once and ends its open runs by the response (bn-3aka), which then read incomplete (`stopped`), and the new binary starts with a new epoch. A service killed with a run open, or a host reset, leaves the run with no `CLOSE`; the next start makes it `EPOCHLOST` (journal and status log, before `READY=1` and so before any admission), and it reads incomplete. `playpen observer uninstall` refuses, changing nothing, while any run is open, as recovery reads its files (names in lower-case hex only, each file opened with recovery's checks, so a journal of another UID's or one others can read or write counts as open and unreadable; a journal whose last record is not a `CLOSE` that decodes and that holds no `EPOCHLOST`, `EPOCHLOST` with a response not settled, which each start retries (review FN6 of bn-1yt3), or unreadable; or a registration with no journal and no answered marker, whose response each start retries as well, or one that cannot be read; an answered marker counts only as recovery reads it, a file of the service's UID with no group or other permission: review cr-3ibwhf; its advice is by what settles the run: the next start; for a run whose last try did not settle it (a signal or a walk that failed, tasks that outlived `SIGKILL`, or this boot's ID not known, as the retried marker or else the journal holds that try), or whose last try is not known by its marker (review F2 of cr-o2g1f7), a start and, if the run is still open, a reboot and a start (bn-1rap); the advice of a start adds that a run still open after it is settled by the first start after a reboot; or moving the run's files out for one no start can settle, such as a lost run with no registration that reads: review R3 of bn-9e1y), and checks again once the unit is stopped and the host lock held, so it removes nothing of a run still open; a run admitted between the first check and the stop is ended by the stop, as every stop ends the runs it admitted, and reads incomplete (`stopped`: review R7 of the recheck of bn-3aka); a run a killed service left open is reconciled by starting the service once. Otherwise it disables and stops the unit and removes the pins, the runtime tree (only `/run/playpen/observer`, which install writes: an installed configuration naming another runtime directory, or a mount point at or below it, refuses uninstall before it changes anything), the lock and the installed files; it keeps the journals, the status log and the user that owns them, and `--purge` removes the state and status trees as well. Uninstall removes only the directories install made, never a parent that was there before. *Made exact (bn-3d7x):* install makes every directory it needs itself (those above the evidence roots and the missing roots too, before `systemd-tmpfiles` gives the roots their owners and modes), each through a handle on the directory above, marks it with the extended attribute `trusted.playpen.made` holding the install's random token (only `CAP_SYS_ADMIN` can set it; ext4 gives a directory made again the same inode, so device and inode numbers do not tell it apart, and a birth time has the coarse clock's resolution), and records it in `/etc/playpen/observer.made` at once, so an install refused or failed later leaves it in the record; the state directory's `made-above` holds those above the evidence roots, carried forward across moves. The roots it makes are recorded, with the token, in `/etc/playpen/observer.roots` until the configuration names them, and uninstall removes such a root of an install that stopped first when it is still marked with that token and holds only what install put there; one made again at its path is kept, and uninstall names it. Uninstall removes one only when empty and still marked with its token, checked on the opened directory and removed by name through the same handle on the directory above, which must be root's alone; the records go last. Install refuses, before it changes anything, a state or status directory below a directory a user other than root can change (a sticky one too) and a path `systemd-tmpfiles` would read otherwise (white space, `%`, escapes, quotes, and anything but ASCII letters, digits and `/ . _ - + @ : , =`); `--purge` checks the directories above again, and refused by that last check it keeps the evidence, finishes the uninstall and fails, saying what it removed. The evidence ID files and the journals uninstall reads are opened without following a link or blocking and must be small regular files (an evidence ID file root's); a journal that cannot be read is open and no start reconciles it, so uninstall says to keep it and move it out of the journal directory, and a refusal for a lost evidence record names the repair (`install` the ID back from the other copy). `tests/guest_lifecycle.rs` and `tests/guest_reboot.rs` run these under systemd in a disposable guest that boots systemd (`tests/guest/stage/systemd.sh`), the reset by `sysrq` and a second boot on the same disks. *Built (bn-j1by):* the service binds the shared socket and one socket per operator as root, before its drop, and accepts nothing before `READY=1`. Each request is one frame, `ADMIT <label>\n`, with the root's pidfd by `SCM_RIGHTS`; the service decides at once, from the message that completed the frame: the journal failure first, then the operator UID from `SCM_CREDENTIALS`, then no origin on any thread of the sender's process (`SCM_PIDFD` names the leader; only `ENOENT` with a live pidfd is "no run"; the threads are two listings of `/proc/<pid>/task` that agree with its `Threads:` count, since one listing can miss a live thread, and the sender is refused when none agree or a live thread's status cannot be read: review FR3 of bn-1yt3), then the sender still live, then a root that is live with all four UIDs the sender's and leads a thread group of one thread, checked again after its enrollment. It enrolls that root, registers the run, syncs its `ADMIT` status line, and answers `NO journal-failed` instead of `OK` if the journals have failed by then; otherwise it answers `OK run=… slot=…` or `NO <reason>`; the run ends when its root exits and closes when nothing of it is live. A stop is taken before each admission turn and checked again before each decision and each `OK`, so a pending stop gets `NO stopping` or a reset connection; the listeners then close. *Changed (bn-3aka):* by the user's stop policy of 2026-12-14, which replaced the policy of 2026-12-08 (wait, with no deadline, until every admitted run had ended, under `TimeoutStopSec=infinity`), a stop ends every run the service admitted. After admission closes, the runs that are done already close as before; then the service reads the ring up to the stop (review th-i1k8ul: an event, a violation too, reserved before then is judged as the run's), and for each run in turn it judges the events admitted to it so far (a run its own response had ended, at a violation, is left as it is and reads violated), journals and syncs a `STOP` record that says the stop ended it (`service-stop`), tells its launcher `RESPONDING stopped` (`RESPONDING journal-failed` when a journal failure while serving ended the serving, so the report says so: review S8 of bn-3aka), and runs the response: the freeze, kill by origin and `cgroup.kill` for a run enrolled with its cgroup's descriptors, kill by origin alone for one admitted without them; its steps are journaled and synced, and a `RESPOND … why=stopped` status line sums them up. Such a run reads incomplete with `stopped` among its reasons, never clean, though it then closes, and the launcher's report names the stop as its stop reason. Every admitted run gets its response, however long the others took (review th-1cw7bf): the runs share a budget of 30 s after the stop, each response's waits for confirmation cut to what is left of it over the runs left, never its actions, so every task of every origin is signalled. If the drain of the ring did not reach the stop (it timed out), each enrolled run's `STOP` record is `service-stop-unjudged` instead, and the run reads incomplete for that (`stopped-unjudged`) as well as for the stop (review th-i1k8ul), unless its findings show a violation (below). *Changed (bn-3aka, the lead's decision of 2026-12-15, by the user's delegation of technical design):* the service never exits while an admitted run's origin still has a live task. After the responses it waits for the runs to close, killing by origin again each second any run whose origin has a live task, a walk that fails counting as a live task (review th-24hlay: a signal or a walk that failed, or a task born after a walk with no wait left); when every task ends this takes at most about 45 s, and it exits 0 with `EXIT ok` once every admitted run has closed. A task that outlives that (in uninterruptible sleep, a signal or walk that keeps failing, a fork after the last walk) keeps the service up, with its sensor, guard and collector, killing by origin each second until every origin is seen empty (its `RESPOND-AGAIN` status line written when it changes and each 10 s: review N2 of bn-3aka); past 45 s it names each run still live, the PIDs of its live tasks and how long they have outlived the stop, on stderr and in `STATUS=`. Once every origin is empty, a run that has still not closed 10 s after the last kill by origin that found a live task (the stop's response included: review N1 of bn-3aka; a retry counts whatever it signalled: R5 of its recheck) and 45 s after the stop (a root not reaped) is left with a `STOP` record, the log ends `EXIT open runs=N`, the service exits 4 and the unit is failed, and a next start's recovery responds to it by its boundary once its epoch is lost. A journal failure during the stop, or while serving, which ends the serving the same way, changes only what is written: the kill needs no journal, the retries and the emptiness check go on, the failure is said on stderr and in `STATUS=` instead (the stop's later `STATUS=` texts keep it in front: review N6 of bn-3aka), and once every origin is seen empty the service exits 3. The stop's notifications are sent without waiting (`MSG_DONTWAIT`, review N3), so a service manager that does not read its socket holds up no kill. Every signal whose default action would end the service (`SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGALRM`, the real-time signals 32 to 64 and the rest of signal(7)'s `Term` and `Core` signals, the faults such as `SIGTRAP` and `SIGSEGV` too when another process sends them: review th-248383) is blocked and taken as a stop, as `SIGTERM` is (review S7 of bn-3aka), so nothing short of `SIGKILL` ends the service before it has ended its runs. The C libraries keep some real-time signals for themselves (glibc 32 and 33, musl 32 to 34) and their `sigaddset` refuses them, so a mask made through them left those signals to end the service at once; the service builds the kernel's 64-bit mask by hand and blocks, reads and takes it by the raw `rt_sigprocmask`, `rt_sigpending` and `rt_sigtimedwait` system calls (review R1 of the recheck of bn-3aka). That is safe only while it has one thread and uses no POSIX timers or thread cancellation, which those signals serve, so the service refuses to start unless `/proc/self/status` reads `Threads: 1` when it blocks them; a fault the service itself causes still ends it, as the kernel delivers it whatever the mask, and `SIGPIPE` is ignored rather than blocked, so a write to a closed pipe is not a stop. A second stop signal changes nothing. The unit sets `TimeoutStopSec=infinity` again (and no `RuntimeMaxSec` or watchdog), since systemd's `SIGKILL` at a timeout would leave a surviving task running unobserved; an operator's `SIGKILL` still ends the service, and leaves the open runs' journals with no `CLOSE`, so they read incomplete. A shutdown or reboot waits for the service only up to the shutdown target's job timeout (`JobTimeoutSec=30min` with `JobTimeoutAction=reboot-force` on `reboot.target`, `poweroff.target` and `halt.target` with systemd 262: review S2 of bn-3aka); then the service is killed, and a run still open reads incomplete. A run whose findings show a violation and whose only reasons are the stop's (`stopped`, and `stopped-unjudged` with it) reads violated, those listed: the stop cannot undo a violation seen before it (decision S1 on the independent review of bn-3aka: the unjudged stop marks events the drain may have missed, which a violation found cannot make better). `KillMode=control-group` does not reach the runs, which are not in the service's cgroup: the stop's response ends them. Besides a stop, the service ends a run at its violation or at a send it cannot judge (bn-1yt3). The status log never ends `EXIT ok` with a run open: a run resumed from an earlier start and not admitted is left with a `STOP` record too. Admission's status lines name no run (`admitted=`), so they do not make a run incomplete. S09's planted services are `Rules` values of the library, run by `tests/guest_admission.rs` as the service.

*Built (bn-37h7): the guard.* The sensor has the 20 guard programs of §14.15, each with its own refusal counter (`guard_counts`, pinned): for a task with an origin, `lsm/bpf` refuses every `bpf()` command; `lsm/task_kill` and `lsm/ptrace_access_check` (every mode) refuse a target outside the sender's run, a task with no origin or another run's; `lsm/file_send_sigiotask` refuses a signal through a file's owner (`F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG`) to a target outside the run of the task with an origin that set the owner, or outside the run of one that changed the signal or turned on `O_ASYNC`. Both are kept per file in `guard_fown` because the task that triggers the I/O is often outside every run, and only a task with an origin makes a record. The owner's run is written only by `lsm/file_set_fowner`, which runs when the kernel has set the owner, so an owner command that fails after the hook (`EFAULT`, `EINVAL`, `ESRCH`) changes nothing. The signal's run is written before `F_SETSIG`, `F_SETFL` with `O_ASYNC` or `FIOASYNC`, which have no hook after them. A run joins it and never replaces another, which makes every target outside, so a command that fails there only restricts further. The join is a compare-and-swap that only moves up (0, one run, `FOWN_RUNS`), so two runs racing from 0 both join; a record is not removed while its file lives (an owner cleared by a task with no origin keeps the record), so no join in flight is lost to a delete. Room for the record is made before the command by `lsm/file_fcntl` (`F_SETOWN`, `F_SETOWN_EX`, `F_SETSIG`, `F_SETFL` with `O_ASYNC`, `F_NOTIFY`, `F_SETLEASE`) or `lsm/file_ioctl` and `file_ioctl_compat` (`FIOSETOWN`, `SIOCSPGRP`, `FIOASYNC`), which keep what the file had and refuse and count the command when the map has no room. `lsm/file_set_fowner` then writes in place and cannot fail. Room left by a failed command lasts until its file is freed. An owner set by a task with no origin clears the owner's run. `lsm/file_truncate`, `file_permission` and `mmap_file` refuse an `ftruncate`, read, write (`fallocate`, `copy_file_range` and the like check write through `file_permission`) or `mmap` of a protected inode, or of anything below a protected directory, through a descriptor the task held before its enrollment; `file_open` refuses only new opens. A file the service hands to one run through a descriptor (the probe's target, in `guard_allow` while the probe lives) is that run's to use. A mapping made before enrollment is not refused. Signals the kernel sends itself on an enrolled task's behalf (`SEND_SIG_PRIV` or no permission check, so past `task_kill` and `file_send_sigiotask`) are inventoried against v7.3 in `src/observer/guard.rs`, each marked refused, out of reach or not covered. Refused: on a terminal whose session or foreground process group, or its pty peer's, has a process outside the run, `lsm/file_ioctl` and `file_ioctl_compat` refuse `TIOCSWINSZ`, `TIOCSIG`, `TIOCSTI`, `TCXONC`, `TIOCVHANGUP`, `TIOCNOTTY`, `TIOCSPGRP` and `TIOCSCTTY`, and `lsm/file_permission` refuses any write to a terminal whose peer is such a terminal (a pty master: the slave's ISIG characters; the bytes are not read, because the slave's termios can change under the write). `lsm/file_permission` also refuses every write to a cgroup file (`cgroup.kill` sends `SIGKILL` without a permission check; freeze, limits and migration too). `lsm/task_setpgid` refuses joining a process group with a process outside the run. Membership is a walk of at most 64 processes, refused past that. A run cannot resize, job-control or feed input to a terminal it shares with processes outside it; reading the window size and its own terminal's reads and writes still work, and so does everything on a pty it made itself. Out of reach or inherent: the run root's `SIGCHLD` to its parent (`CLONE_PARENT` takes the leader's `exit_signal`), `PR_SET_PDEATHSIG`, POSIX timers (own thread group only), `SIGTTIN` and `SIGTTOU` to the task's own process group (outside members only as the launcher placed them), and `vhangup` (needs `CAP_SYS_ADMIN`). Not covered: the orphaned-group `SIGHUP` and `SIGCONT` on a run task's exit, the hangup on the last close of a pty master, `mq_notify` (no hook on `mq_timedsend`), the VT switch signals, and a global OOM kill. A record lost anyway is counted in `gc`, and the collector makes every run open while that count is above 0 incomplete (gap reason 29); `lsm/file_open`, `path_unlink`, `path_rename`, `path_truncate`, `path_link`, `path_mknod` (also `open` with `O_CREAT`), `path_mkdir`, `path_symlink` and `path_rmdir` refuse a protected inode or anything below a protected directory, to 16 levels within its mount (`guard_inodes`, by device and inode number). After the load and before any run, the service registers its configuration file, its state, journal, probe, reports, status and runtime directories, the pin directory and its own cgroup's directory (`src/observer/guard.rs`). The service tree's only entries more than one level below a registered directory are the shared and operators' socket directories in the runtime directory and the sockets in them; they are protected through the runtime directory. A run's cgroup is registered with the same call by the service when it enrolls the run (bn-1szh, below). `tests/guest_guard.rs` runs 39 attempts from an enrolled task in S09's guard-only arrangement (Yama 0, one UID without capabilities for the task, the targets, the files, the pins and a delegated cgroup subtree): each is refused and counted, a task of the same UID without an origin succeeds at each (`process_madvise` excepted: it also needs `CAP_SYS_NICE`), and the planted sensor `SENSOR_PLANT_NO_GUARD` lets each succeed. Among them: a report or status file planted by `open` with `O_CREAT`, `mknod` or `symlink`, a directory made in the reports directory, `rmdir` of the probe directory and of a directory in the state directory, an operator's socket replaced three levels below the runtime directory, `SIGIO` to the observer through `F_SETOWN`, and an `F_SETSIG` signal to an outside task through `F_SETOWN_EX` whose I/O comes from a task outside every run. The task can still signal (also through a file's owner), trace and write into a task of its own run and make, change and remove its own files and directories. Against the service itself, a task given an origin is refused its signals, ptrace, freeze, configuration, state directories and pins. Measured on 7.3.6: a task with `CAP_SYS_PTRACE` is not stopped by a refused `ptrace_access_check` in read mode through `mm_access` (`/proc/PID/environ`, `/proc/PID/maps`, `process_madvise`); the refusal is counted and the call succeeds. Workload tasks have no capabilities, so this does not reach them. Against receivers outside every run, each the foreground group of its own pty, an enrolled task holding the master is refused and counted `TIOCSWINSZ`, `TIOCSIG`, a write of `^C` and `TCXONC` `TCION`, and no signal is pending at the receiver; a task with no origin delivers each. The run's own pty and process group work, `setpgid` into an outside group is refused, and a write to `cgroup.kill` of a cgroup holding an outside task is refused, leaving the task alive (a task with no origin kills it). An enrolled task holding the journal through a descriptor opened before its enrollment is refused and counted `pread`, a shared writable `mmap`, `pwrite`, `fallocate` (punch hole) and `ftruncate`, and the journal is unchanged; a task with no origin holding the same description does each. Two enrolled runs racing `F_SETSIG` and `F_SETFL` with `O_ASYNC` on shared FIFO descriptions, pinned to two vCPUs and released together by a barrier, 20,000 races, lose no join; a plain load and store in place of the compare-and-swap lost 120 and 224 in two runs, failing in the first rounds with run A's signal pending at run B's task. With two runs sharing one open file description of a FIFO, run A's owner stays in force through run B's failed `F_SETOWN_EX` calls, and B's successful one makes the owner B's. At the map's capacity of 65,536, filled by an enrolled task, each of those commands from it is refused and counted, an outside-triggered signal to an outside task through a file it owned before the map filled is still refused, and a task with no origin sets owners and gets their signals without using the map. Not measured: `SIGURG` from a socket's out-of-band data, which reaches the same `file_send_sigiotask` check, and `file_ioctl_compat` (a 32-bit task). A file whose owner was set before the sensor's load has no record and is judged by the task that sends.

*Built (bn-1szh): `observed-native` launches through enrollment.* `playpen run --profile observed-native` is `native`'s launch with the installed service. Before anything is built, the launcher checks the service against the trust anchors below, connects to the shared socket and refuses, with one sentence, when one does not hold, the configuration does not name the caller as an operator, nothing answers (no service), or `bpf` is not in `/sys/kernel/security/lsm`. It also refuses `--identity caller`, `--without-limits` and a workspace, which the observer cannot judge yet, and `--pass-broker`, which the response cannot revoke until bn-285i registers brokers with the service (bn-1yt3). The run's init (I) builds the root as under `native`, then binds each place `native` grants to its kernel identities in the run's mount namespace (a run filesystem by superblock, a host tree by the mount at it, `/dev` by device number), reports them with the run's network namespace, and parks: it starts the command only on a release byte from the launcher, and exits on anything else. The launcher sends `ENROLL <label> <policy digest>` on the shared socket with five descriptors: I's pidfd, the run cgroup's directory, its `cgroup.freeze` and `cgroup.kill`, and the policy (those places, the launcher's standard streams, the superblock of the kernel's internal `anon_inodefs`, the network namespace and the approval) in a memfd sealed against change. The service checks the seals and the digest, rebuilds `P_authorized` with its own clock reading, checks that the three cgroup descriptors are one cgroup v2 directory and its own two files, open for writing, runs `ADMIT`'s checks, enrolls I and registers the run's cgroup directory with the guard before it answers `OK run=… slot=… epoch=… lsm=N`. The launcher releases I only after that answer, and only when N is at least the number of LSM programs its own copy of the sensor has; otherwise it kills I by its pidfd and nothing runs. N is the service's word: a consistency check, not proof that the guard is attached. A standard stream that is a regular file is granted by its identity alone, so the launcher holds a descriptor of it open until the verdict is read (an unlinked file keeps its inode). When the run closes, the service evaluates its journal against the policy, writes `reports/run-ID.verdict` (mode 0644, written whole by rename) and removes the cgroup from the guard; the launcher opens that file beneath the reports directory it checked, without following a symbolic link, checks that it is a regular file of the service UID's and names the run, epoch and policy, and reports `observation: protected host observer`, the epoch, the verdict, the coverage (`qualified_scope`, `incomplete` or `not_assessed` when no verdict came) and the claim scope of this section. Nothing the launcher saw itself goes into the verdict (EVD-02). `native`'s report is unchanged. The run's cgroup is made and configured by the launcher, outside the run: on a host, in the user manager's transient scope with `Delegate=yes` as under `native`; where the launcher already holds a cgroup delegated to its caller alone (its directory, `cgroup.procs` and `cgroup.subtree_control` the caller's, no child group, the launcher the only process), there, which is how the guest test runs it; with neither, the run is refused before release. `anon_inodefs` holds every eventfd, signalfd, timerfd and inotify descriptor and nothing a path reaches; without its grant the first guest run judged the run init's 128-byte `signalfd` read an out-of-policy read. `tests/guest_observed.rs` runs it in a guest as the operator, rootless, with the debug binary: `sh -c 'echo hi > out; echo held'` with its standard output a regular file is clean, its journal holds the 3-byte write by `sh` and the 5-byte write to the held file, and the report's verdict is the service's; with the launcher stopped just before `ENROLL` (`PLAYPEN_TEST_STOP_BEFORE_ENROLL`), the command has written nothing and nothing is admitted; the four refusals above each name their cause and nothing runs; with `--events-fd` on a full pipe nobody reads, and with the report on a full filesystem, the verdict is the journal's (clean); and an enrolled task of the operator's is refused `mkdir` and a read `open` in its run cgroup (`EPERM`), which the same task unenrolled may do. Not tested: a real host's user manager scope under `observed-native`, and the release binary as the launcher.


*Built (bn-1yt3): the response.* The service judges each enrolled run's events as the collector admits them, with the evaluator's own code and a copy of the run's judge (`evaluate::Detector`). The sensor writes a connection's record before the socket holds its serial (all six places that give one: TCP connect and accept, Unix stream connect, `socketpair`, Unix accept, and `unix_may_send`), and one ring carries both in the order they were reserved, so a send never comes before its connection's record; a send whose serial no record has bound is one whose record was lost or evicted. A send so named above the eviction mark (below), or on a serial with sends held already (which was never in the table, so never evicted; review FN1 of bn-1yt3), is a lost record's: it is held, up to 4,096 of them, and judged if a record binds the serial (review th-3ifjhc); a send never bound stays unknown and the run incomplete. Past 4,096 held sends the detector writes `WATCH-OVERFLOW run=… held=… peers=… evicted=…`, which makes the run incomplete (a unit test evaluates the line the service writes; review FR2) and does not end it, since the loss may be another run's (review S1; the user's decision of 2026-12-14 that a loss makes a run incomplete). The detector judges every admitted event, after the journal's bound too, so its table keeps at most 65,536 serials (some 14 MiB a run; review F1). A datagram's serial lives only until its send (the sensor keeps it for the thread from `unix_may_send` to the send's exit), and the detector mirrors that by thread: a `K_UNIX_MAY_SEND` replaces the thread's pending serial (0 clears it), a `K_UNIX_DGRAM` clears it once judged, and the serial replaced or cleared leaves the table, so datagrams take no room. A connection's serial lives as long as its socket, whose release lets it go (bn-1wy5, §14.20), so the table holds live connections; past the cap (more than 65,536 live connections, or releases lost) the table evicts the least recently used serial (bound or sent on longest ago) and remembers the highest it evicted. A send that had an effect and names a serial the table lacks at or below that mark cannot be judged live, since its binding may be one evicted: it is journaled as the evidence, `unjudged reason=evicted seq=… kind=… serial=… mark=…`, and the run is ended as at a violation (fail closed: reviews th-1dwr1k and B1). So a run past 65,536 connections is ended only when it sends on one left silent while 65,536 newer ones were made or bound. An absent serial at or below the mark with no send held on it may also be a record lost long before; it is ended too. With releases (bn-1wy5) that needs more than 65,536 live connections, or a release lost. The detector judges the events admitted while a run has a task left: once its live count reaches 0 the collector closes it, and the records its close drain admits are judged by the evaluator only, which has no task to end (review S2). At the run's first violation it journals the violation (`RESPOND` record, kind 14) and syncs the journal, then takes the steps of §9.5 in order. The response's records have room of their own in each journal (a sixteenth of the bound, at most 4 MiB, before the tail room), which events and gaps cannot use, so a run that filled its journal before it violated still has the violation and the steps on disk; a step journals at most 4,096 task rows and counts the rest in one `rows-omitted` line; and the `RESPOND` status line says `latched=1` only when the violation's record was kept and synced, and `dropped=N` for steps the journal did not keep (review th-3qksqy). The steps are each journaled with its status (`requested`, `confirmed`, `failed` or `unknown`, §9.1) and its time: *revoke*, whose scope is the brokers registered for the run, none until bn-285i registers the pass broker, so the step is `not-applicable` (`scope=registered-brokers brokers=0`), and `observed-native` refuses `--pass-broker` until then rather than leave a broker the response cannot tell (review F4); *freeze*, a write of `cgroup.freeze` through the descriptor the launcher passed at enrollment, confirmed by `frozen 1` in `cgroup.events` within 250 ms, after which the response goes on unconfirmed; *kill by origin*, the sensor's `iter/task` program `respond`, which sends `SIGKILL` with `bpf_send_signal_task` to every task whose origin is the run, in its cgroup or not, and writes a row per task with the helper's return, which the service journals (`kill-task`); and *`cgroup.kill`* through the passed descriptor, confirmed by `populated 0`. A cgroup can be removed only once no live task is in it, and the launcher removes the run's when its root has ended, which kill by origin can bring about first: a freeze or `cgroup.kill` that finds `cgroup.events` gone through the directory's descriptor is confirmed (`removed=1`). Each of those steps names the cgroup it is of by its ID (`cgroup=…`), and enrollment refuses a cgroup the root is not in (`root-not-in-cgroup`, by the cgroup ID the sensor's walk reads for the root), so a step confirmed is of the cgroup the root was in when it was enrolled, which the launcher may have emptied since; kill by origin does not rest on it (review F3). Before the first step the service tells the launcher on the `ENROLL` connection why it ends the run (`RESPONDING violation` or `RESPONDING unjudged`), so a launcher whose root was killed before it reported the command's status still reports the run, as ended by `SIGKILL` with a stop reason that says which, and its verdict; the `RESPOND` status line says it too (`why=`). A task counts as signalled only when the helper returned 0; one whose every signal failed is counted failed, one refused only because it was exiting already is counted apart, and one whose signal returned `-ESRCH`, which the helper returns only for a task already released (reaped: `lock_task_sighand` finds no `sighand`, which only `release_task` clears), is counted gone (`gone=`), unless a later walk still finds it there, when it is counted failed; neither decides the status, which the walks that look for what is left do (bn-1es7: a group's thread, killed by its group's signal at its leader's row, was reaped before its own row's signal in 3 of 600 guest runs). A walk cannot see a task created after it passed that task's place, so the service walks again, without the signal, until no task of the origin that is not exiting is left, and with the signal whenever a task it has not signalled appears, up to 16 walks within 2 s. Kill by origin is confirmed when none is left, failed when a task whose signals all failed is left, and unknown otherwise. When the kernel refuses the service's own write (another LSM's policy), the service asks the launcher on the `ENROLL` connection, which it keeps open (`ASK FREEZE`/`ASK KILL`, answered `DONE <word> <errno>` within 500 ms), and the step names its actuator. The verdict carries the steps as `RESPONSE` lines and counts the rows; the report's `observer.response` holds them; the response does not change the verdict's class. *Lost lineage* (§9.6): at enrollment the service finds, by the same walk, the PID namespace whose PID 1 is the run's root, and its registration (`PPRG2`) records that namespace's ID (`NS_GET_ID`, never reused in a boot) and level, with the boot's ID (`/proc/sys/kernel/random/boot_id`): the namespace ID comes from a counter that starts again at each boot, so the recovery acts only when its boot is the recorded one, and a run of an earlier boot stays incomplete with nothing signalled (`reason=other-boot`; review th-3arm28). Within a boot the ID and the level name one namespace; its inode number is weaker, since the kernel reuses it. A recovery that finds the run's epoch lost signals every task in that namespace or one below it before it lets the journal go, one `pidns-task` row each, and confirms the namespace emptied when no task in it is left that is not exiting. A task cannot leave its PID namespace, and `setns` admits only a descendant one, so that namespace encompasses every task of the run; the run stays `incomplete` (LIFE-05), since nothing after the loss was observed. An observed run without that boundary is refused at enrollment, before the guard takes its cgroup and before anything is registered or released: this boot's ID not known, a walk that fails, or a root that is not PID 1 of a namespace other than the initial one (`boundary boot-unknown`, `boundary walk-failed …`, `boundary root-not-pid-1`; review th-q0gtf2), so no observed run is left that a lost lineage leaves beyond reach. The boundary is read before the root is enrolled, so a refused root carries no origin: before, it kept the one its enrollment gave it, and each of its records, of no registered run, was rejected into every open run of every operator (review FR1 of bn-1yt3; `tests/guest_observed.rs`, with two operators). A root refused after its enrollment (it was found no longer alone, or the guard or the registration failed) is a stray to the collector until its slot is enrolled again: its records are counted, the status log names it once (`STRAY slot=… enrolled=…`, naming no run), and no run is charged with them, since the slot's counter moves only for tasks that carry it. The launcher makes every root PID 1 of a new PID namespace. A registration with no boundary is then an admitted run's that is not observed, or one an earlier service wrote; for it the step says `unknown` (`reason=no-boundary-recorded`) rather than signal a larger one. A registered run whose journal is missing or does not read is responded to the same way, with the same check of the boot, its step in the status log as `RESPOND-UNJOURNALED run=… rows=N`, the count of its task rows and not the rows; it is incomplete already (review F11). A response settles a run when it confirmed the namespace emptied, or when no later start could do more (no boundary recorded, or one of another boot); the run is then marked answered (`run-<id>.answered` beside its registration, written as a registration is) and a later start writes nothing for it (review S3). One that did not (this boot's ID not known, a walk or signal that failed or was unknown) is tried again at each start until one settles it, and so is a run lost at an earlier start, its journal ending in `EPOCHLOST` with a response that did not settle it, its step then in the status log as `RESPOND-RETRY run=… rows=N` (review th-2prr8u). Recovery runs before `READY=1`, under the unit's start timeout (`TimeoutStartSec=120`, set in the packaged unit so a host's lower default cannot cut it short: review R9 of bn-9e1y), so it responds only for 45 s at a start; a run with a boundary that it reaches after that gets the step `pidns-kill status=unknown reason=deferred`, which settles nothing, and a later start responds (review FN7); a run whose response would not act is never deferred, since its response journals its step at once: one with no boundary, which that step settles (review R3 of bn-9e1y), one whose boundary is of another boot, which it settles too, or one recovered with this boot's ID not known (N7 of that review's recheck). A start tries the runs it finds lost first, then the retries, those tried longest ago first: each try that does not settle its run writes the run's marker, `run-<id>.retried` (`PPRTY2 run=… try=N <step>`), with the next try number past every marker on disk (a count of tries, not a time, which can jump), and a deferral writes nothing; a retry with no marker (never tried, or its last step no try: deferred, or a registration that did not read) goes first, then by try number, runs of one number in an order each start draws by its load's random epoch. So a run left behind is tried before every run tried since, and with time for one response a start, N runs that do not settle are each tried once in every N starts (bn-1rap: three runs over nine starts, each tried three times; before, a deferral rewrote the marker and a third run could wait at every start). A marker only sets the order and the gate's advice: one that cannot be written is logged with the try's number (`RETRIED-UNWRITTEN run=… try=N op=… errno=…`) and recovery goes on, the earlier marker kept. Each start reads those lines back from the last 4 MiB of the status log (a status-log line that fails stops the service, so a start that goes on has logged them all; only the tail is read, so the read is bounded however long the log grows, and a run whose line has left it gains one turn at most before its next failed try logs again, unless that happens before every start, as the limits below say: review th-1h84io of cr-o2g1f7), numbers its tries past them, and takes as a run whose last try is not known one whose log names a try newer than its marker, one whose marker does not read (`PPRTY1` included), one with the temporary file a write left, and every run when the log does not read (`RETRIED-LOG-UNREAD errno=…`; the log is opened to write alone and once more to read, so a log the service cannot read, mode `0200`, stops no start: review F4 of bn-1rap's Mythos review). Such runs are merged into the order at random, by each start's epoch, every merge as likely, so no run whose marker is never written starves the others while the log's tail holds its failed tries, however the writes fail (before the file is made, or in a directory whose entries cannot change): with time for one response a start, each of N runs is tried once in N starts on average (review F1 and th-3eg5wc of cr-o2g1f7; ranked as never tried or by its last written marker, k such runs had taken every turn of a start with time for k). What the order does not hold, kept as it is (bn-1rap): the runs a start finds lost go before every retry; a marker with `try=18446744073709551615` (u64::MAX, which only the service's UID can write) saturates the count, and the tries after it tie with it, in an order each start draws; a run whose failure line has left the 4 MiB tail gets at most one early turn each time that happens, and when that happens before every start (more than 4 MiB logged between starts, or the log cut by hand), a run whose marker writes fail before the file is made ranks by its stale marker at each start and can take every turn (review F1 of bn-1rap's Mythos review, whose experiment had one run take 12 of 12 starts and which found no real host that gets there); and in a journal directory where no entry can be made or removed (`chattr +i`, root's act) the order stays that of the markers already there. A run's marker and its temporary file are removed once a response settles it, and by each start that finds the run answered, since a removal is not synced and a crash can bring the marker back (review F6 of bn-1rap's Mythos review; review R2 of bn-9e1y and N1, N3 to N5 of its recheck; a retry after `READY=1` is bn-30h9's). A registration that is there but does not read, or is not whole, is not taken for one with no boundary: the run found lost then gets the step `pidns-kill status=unknown reason=registration-unread`, which settles nothing, a run with no journal gets nothing and no marker, and a later start that reads the registration responds by it (review th-2xbjoc). `tests/guest_respond.rs` runs each procedure against the service's and a planted one: a violating run frozen and every task of its origin gone, a child moved out of the cgroup (by the test: the guard refuses an enrolled task's own cgroup writes), its child there and a thread included (the plant that kills by cgroup only leaves them; a thread its group's `SIGKILL` left exiting before the walk reached it counts as reached); a fork storm in and outside the cgroup through the freeze leaving nothing (the plant that signals what a walk listed before the freeze leaves the storm's later tasks); a signal the test sensor fails (`-EBUSY`) reported failed with the task alive (the plant that counts every row killed calls it killed); and lineage lost by a reload, the new load's recovery emptying the namespace, a nested one and a task outside the cgroup included, with a task outside the namespace and the PID 1 of a namespace beside the run's, at its level, alive (the plant that does not empty it leaves them; a walk that matched the level alone kills the second); and the same with the boundary recorded under another boot's ID while this boot's live namespace has the recorded ID, nothing signalled and the run incomplete (the plant that does not check the boot kills it). `tests/guest_observed.rs` adds a run that writes to its standard input, a host file the launcher grants it to read only (the sandbox checks a file at its open, and this descriptor was opened to write before the run, so only the observer sees the write), ended within seconds by freeze, kill by origin and `cgroup.kill`, with the response in its report; and the same with a test LSM refusing the service's writes to the run's cgroup files, which the launcher then makes; a launcher passing an empty decoy cgroup refused at enrollment; on the planted service whose sensor writes no socket release (bn-1wy5, `norelease`), a run making 1,000,000 socket pairs, its detector's table at its cap and evicting, the run running to its end, incomplete for the judge's creation budget (65,536 sockets created and none released, at 32,768 pairs), ring loss and the journal's bound, not for the detector, and the service's peak memory up by less than 320 MiB, the close's evaluation of the journal included, which reads it whole (some 250 MiB at its 64 MiB bound: 251 MiB measured for a 60 MiB journal; the plant with no cap, 586 MiB for the same run); runs of 100,000 datagrams on a connected `SOCK_DGRAM` socket and on a datagram socket pair, each with a stream pair left silent and used at the end, and of 50,000 loopback TCP connections, each running to its end, clean, with no `WATCH-OVERFLOW` and no response (the plant that keeps datagrams' serials evicts the stream pair's and answers its send as unjudged, in the 3 s the helper lives after it (review FN4); the plant that ends a run once its table is full ends the TCP run and the socket-pair run, not the datagram runs, whose table stays small); on the same planted service, a run that keeps one TCP connection silent while it makes 40,000 more and then sends on it, ended within its 120 s sleep with `unjudged reason=evicted` journaled first (the plant with no mark holds the send, and the run sleeps on); an `ENROLL` whose root is not PID 1, and one to a service that cannot read the boot ID, each refused with nothing registered, the root never released, and nothing responded to once the service is killed and started again (the plant that registers such a run with no boundary enrolls both); and a real run whose service is killed and its pins removed, the next service's recovery emptying the run's PID namespace from what admission recorded, which ends the run (the plant that records no namespace leaves it sleeping); and the same run with its registration made unreadable for the first recovery, which journals `reason=registration-unread` and leaves the run sleeping, and the next, once it reads, empties the namespace (`RESPOND-RETRY … status=confirmed`), which ends the run. Not wired: the isolation request a gap or rejection queues (`take_isolations`) is not acted on, since a host-wide loss would freeze runs it may not concern (a decision of the user's); and a stop still waits for every admitted run. The user decided on 2026-12-14 that a stop ends the admitted runs; that is bn-3aka, which calls the same procedure for each admitted run in the service's wind-down. Green does not show that data already read or sent is recalled: it is not.
*Trust anchors (bn-1szh, review th-27gcfn).* The first build trusted whatever `--observer-config` named and any listener whose UID was not the operator's: an operator could write its own configuration naming one of its subordinate UIDs as the service UID, run a listener under that UID that answers `ENROLL` with a whole sensor, and write a clean verdict, and the report said `protected host observer` with nothing observed. The claim now rests only on what the operator cannot change, and the report's `trust_assumptions` name these anchors besides `host_kernel`, `host_root` (who installs and runs the service) and `observer_service` (the service as built):

- `root_owned_config`: the configuration is the packaged path, `/etc/playpen/observer.conf`. `--observer-config` stays for tests only, with the same checks, and no environment variable changes it. The file must be a regular file of root's, and `/` and every directory down to it root's; none may be writable by group or others or be a symbolic link. The launcher opens each component beneath the last with `O_NOFOLLOW` and checks it with `fstat`.
- `service_ids_outside_operator_control`: the service UID and GID are not root's, the operator's (or one of its groups), the command's, or in any of the operator's `/etc/subuid` and `/etc/subgid` entries; checked before anything is built and again once the run's slot has chosen the command's IDs.
- `service_owned_socket_and_reports_dirs`: the shared socket's directory (`shared/` in the runtime directory) and the reports directory are the service UID's with mode 0755, as packaged, in directories of root's checked the same way, and the socket is the service UID's. The launcher connects through the descriptor of the directory it checked (`/proc/self/fd/N/admit.sock`), and reads the verdict through the reports directory's. It uses the shared socket, not the operator's own: that one's directory is the operator's (mode 0700, as packaged), so the operator could put another socket in its place.
- `root_listened_socket_with_service_ids`: `SO_PEERCRED` of the connection must be UID 0 and GID 0, since the installed service binds and listens as root before its drop, and the credentials are those of `listen`. A user namespace's root shows as its owner's ID or a subordinate ID, never 0. The process those credentials name must be the one `SO_PEERPIDFD` gives, still live, with all four UIDs the service UID and all four GIDs the service GID.
- `verdict_opened_beneath_reports_dir`: the verdict is opened with `openat` beneath the reports directory's descriptor, `O_NOFOLLOW`, and must be a regular file of the service UID's that no one else can write; a symbolic link there gives no verdict, and the run is `not_assessed`.

Two consistency checks remain, neither an anchor: the `lsm=N` of the reply, and the sensor's pin directory (`/sys/fs/bpf/playpen`), which must be root's, mode 0700, on the BPF filesystem. The pin directory shows that root made the load's pin directory since this boot, and nothing more: not that its programs are attached, or that they are the answering service's. `tests/guest_observed.rs` adds a refusal before release, with nothing run, for each of: the reviewer's attack (an operator-written configuration and a listener under a subordinate UID that answers with a whole sensor; refused at `/run/user/1000`, the operator's); a world-writable directory above a root-owned configuration; a symbolic link as a directory of the configuration's path and as the file; the service UID being the command's; the service UID in the operator's subordinate range; a line of the operator's in `/etc/subuid` that does not parse (the launcher reads both range files failing closed, as install does: only a missing file gives no ranges, and a file that exists but cannot be read refuses, bn-etm4); and a socket made listening by the service UID instead of root. With the launcher stopped before it reads the verdict (`PLAYPEN_TEST_STOP_BEFORE_VERDICT`), a verdict replaced by a symbolic link to the service's own file is not read, and the run is not clean.

**AppArmor.** Also confirmed by the user on 2026-12-05: the BPF guard is required on every host. The AppArmor profile is loaded and tested wherever the host has AppArmor enabled (Ubuntu). A host without it (Arch by default) qualifies on the guard alone, and the report says so.

**BPF toolchain.** The sensor is written in C with CO-RE, so the spike programs port directly, and it is loaded with aya (`=0.16.0`), a loader in Rust. The build needs clang and llvm-strip. The libbpf BPF headers and a `vmlinux.h` generated from the 7.3.6 BTF are checked in, and the build checks the header's SHA-256. *Changed 2026-12-05 (bn-n9dq): the first choice, libbpf-rs, could not build for the static musl release target. Its bundled elfutils needs argp, and the build host has no musl C toolchain. aya needs no C library. In a guest a static musl binary loaded fentry, fexit, `tp_btf` and LSM programs, read each tracing program's `recursion_misses`, and applied CO-RE relocations that matched userspace values.*

**Not now.** Each of these is a known limit, stated in the report or README where it applies:

- SELinux policy: no SELinux host is in the tested set. The BPF guard, the required layer, does not depend on it; an SELinux host gets the identities and the guard without a second layer until a policy is written and tested.
- A kernel without preemption: the supported kernels are preemptible, and a skipped second stage is already loss.
- `SCM_RIGHTS` from a run task to a process outside the run: the only reachable outside sockets are the broker's and those the operator exposes, which are declared authority (§6, I03).
- Netlink other than `NETLINK_ROUTE`, packet and VSOCK sockets: refused by the seccomp baseline (NET-03), so nothing to observe.
- Witness partition, hash-linked checkpoints and trust reclassification of a source (OBS-11, EVD-03): parked with the witness and receipts.
- A lying broker or collector: both are trusted components; the identities and guard keep the workload from becoming either.
- Live lineage held over hours of uptime: the tests hold it for minutes, and no consumer asks for more yet.

### 14.18 Reduced S16: a rootless Firecracker slice

*Added 2026-12-05 (bn-3ccv). A spike: throwaway code in `docs/spikes/s16/`, with the results of the cited run (pair 1 of cycle `c3`) and two repeats (pairs 2 and 3). Two earlier cycles came before the fixes of review cr-2kzoxh and are superseded. In `c1` the vsock receiver started a thread per connection with no cap or deadline, the serial reader held a whole line in memory, and C02 decided on the guest's own report of the toolchain run. In `c2` the host's TCP listener kept every accepted connection, with no cap, no idle deadline and no limited cgroup. It goes when the hostile backend has tests of its own.*

**Vehicle.** Two hosts. The world-accessible host is the reference workstation: Arch Linux, kernel `7.3.6-arch1-2`, AMD Threadripper 9970X, `/dev/kvm` `0666 root:kvm`, `/dev/net/tun` `0666`, LSMs `capability,landlock,lockdown,yama,bpf`, Landlock ABI 11, a 65,536-ID subordinate range, a user manager that delegates `memory` and `pids`, pasta `2026_10_02`, nftables 1.1.7. No step used root on it. The group-restricted host is a nested KVM guest (`kvm_amd` `nested=1`) booted from the same kernel image, with `/dev/kvm` set to `0660 root:kvm`, Ubuntu's mode [B15], and an operator in group `kvm`. It is Arch, not Ubuntu: the Ubuntu signing key could not be fetched (git.launchpad.net returned 403), and the spike did not work around that. Root existed only in that guest.

**Pinned artifacts.** Firecracker v1.18.0 from the GitHub release: the tarball's SHA-256 equals the published `.sha256.txt`, and every member its `SHA256SUMS`. The project publishes no signature, and the `v1.18.0` tag is unsigned. Guest kernel `vmlinux-6.1.155` and root file system `ubuntu-24.04.squashfs` (Python 3.12.3) from Firecracker's CI bucket, `firecracker-ci/v1.15` (no newer directory exists). These have no published checksum or signature; the only integrity value is the bucket's ETag, and the spike pins their SHA-256. The kernel's SHA-256 equals §14.4's independent fetch of 2026-11-28. Trust in these two rests on the bucket alone; a shipped backend builds or signs its own guest kernel and images.

**What was built.** Each boot runs in a `Delegate=yes` user scope with three leaves: the supervisor's, the VMM's (`memory.max` 768 MiB, no swap, `pids.max` 128), and `rcv` for the two receivers of guest output (`memory.max` 128 MiB, no swap, `pids.max` 32). The supervisor is root of a user namespace that maps 0 to the operator and 1–65536 to the subordinate range, with its own network, mount and PID namespaces; pasta gives it the uplink. In it the supervisor creates a persistent TAP owned by the VMM's ID (65000 inside, host UID 164999), loads the gate, and starts the receivers in `rcv`. The vsock receiver serves every connection from one thread. It keeps at most 4 open and accepts 32 in a run. An export's header must arrive within 5 s, and a connection may be idle for at most 5 s (exports) or 20 s (control). It counts every refusal and timeout. The serial reader reads 16 KiB at a time and keeps 400 bytes of a line. It stops logging after 256 KiB but keeps draining. The ground-truth listeners on the host receive whatever the gate passes. They run in a transient scope of their own (64 MiB, 8 tasks) with at most 64 open files. They keep at most 8 connections open and accept 32 in a run, close a connection idle for 10 s, and cap the bytes per connection and the datagrams logged. Any count of abuse, or serial output over the cap, fails the run, even if the guest ends normally afterwards. Every other host-side reader of guest-controlled input was swept for the same fault and is bounded: the VMM snapshot by the VMM leaf's task limit and capped listings, and the drop sets by Playpen's set sizes. pasta (upstream) and the kernel's connection tracking (a global limit shared with the host) are not bounded by the spike. The launcher-built jail (`vmmjail`, 279 lines of C) then:

- joins the VMM's leaf and enters new mount and PID namespaces;
- builds a tmpfs root holding only Firecracker, the kernel, the initrd, the two images, the VM config, `/dev/kvm`, `/dev/net/tun` and the vsock directory; pivots, detaches the old root, and makes `/` read-only;
- empties the bounding set, clears supplementary groups, sets the IDs to 65000, empties every capability set, sets `no_new_privs`;
- applies Landlock ABI 9 or later to those paths only, with TCP and UDP handled and abstract sockets and signals scoped;
- adds a seccomp filter that returns `EPERM` for `ioctl(TUNSETPERSIST)`;
- execs `firecracker --no-api --config-file`, which installs its own per-thread filters.

The guest gets the root file system and an input image (ext4, the workload and a small Python app) as read-only drives, `eth0` on the TAP, vsock, and a bounded serial console. Nothing of the host is shared writable.

**The gate.** A small crate links the `playpen` library unchanged and uses its grant model (`approval::parse_allow`, `EndsAt::parse`, `excluded_addrs`), `ruleset::end_second`, the table, set and counter names, and the counter readback (`parse_counters`, `parse_refused_after_end`). As §11.1 predicted, the compiler and readback cannot be reused as they stand: `render_instrumented` writes the `output` hook only, its pieces are private, and `nft_readback::verify_policy` checks the output shape. The spike adds a forward topology in the output chain's order (time rule and cut rule, then the established accept, then the grants, then the counted refusal), NAT on the uplink, an `output` accept for the refusals' ICMP errors to the TAP, and a readback that checks the forward policy is drop, that in each direction the cut and time rules come before every accept, and that the accepts are exactly the approval's grants. The `src/ruleset.rs` change this implies is a second render target and a second readback shape over the same model, not a second network subsystem.

**Results.** Every check passed in the cited run and both repeats (`verify: 34 checks, 0 failed` each), and each check had a planted negative that failed it (25 plants, 25 caught; each plant against a bound also left that bound's own check passing). Every check decides on evidence the guest cannot write: the host's listeners, the nft counters and readback, `/proc` of the VMM as the supervisor saw it, `ps` on the host, SHA-256 on the host, the content of the received archive, the receivers' and listeners' own counts and peak RSS, and mount tables. There is one exception: the exit codes of the archive's run and its tests are the guest's report. The host checks the archive but does not run it. The guest's other lines only corroborate.

| Item | Observed in the cited run | Planted negative |
|---|---|---|
| Boot and readiness | init on serial, READY and DONE over vsock, VMM exit 0 | no initrd |
| One real toolchain command from a read-only image | host: the exported archive holds exactly the input's `app.py` and `test_app.py` and the `__main__.py` zipapp writes, byte for byte, and its SHA-256 equals the guest's claim. Guest-attested: zipapp, the archive's run and its tests all exit 0, and writes to the root and input and a read-write remount were refused | one byte of the archive changed; a member added after zipapp, with a matching claim |
| Images unchanged | SHA-256 of the kernel, initrd, Firecracker, root and input images equal before and after | input drive made writable |
| Approved destination | received by the host listener; its grant counter 1 | grant left out |
| Refused destination | nothing on the host's refused port, TCP or UDP; `dropped` 2, both in the drop set | refused port granted |
| Cut ahead of established | 30 lines of an established stream before the cut, the last 47 ms before it, none after; cut counter 5; order checked in the readback | established accept rendered first |
| Expiry ahead of established | 66 lines before the approval's end, the last 33 ms before it, none after; `late` counter 5 | the same, on the expiry run |
| Export over vsock | the archive (700 B) and 64 MiB: sizes and SHA-256 on the host equal the guest's claims; claim and measurement kept apart; size-framed, capped at 96 MiB and four exports | one byte changed by the receiver |
| `TUNSETPERSIST` | a probe in the VMM's jail, as its ID, attached to the TAP as Firecracker does and got `EPERM`; the TAP stayed | jail without the filter: the TAP was gone |
| No host mount of guest output | drives read-only; no mount table names the exports | the supervisor bind-mounts an export |
| VMM identity | all four threads: IDs 65000 (host 164999), no groups, every capability set empty, `no_new_privs`, seccomp with at least two filters; the root's eight entries; the VMM's leaf | VMM as namespace root, with groups kept, with `--no-seccomp`, with an extra bind, outside the leaf |
| Landlock | the VMM's ID could not create a file in its own vsock directory, which its mode allows | jail without Landlock |
| PID namespace | Firecracker is PID 1 of its namespace | jail without it |
| vsock receiver | no refusal, timeout or bad header; at most 2 connections open, peak RSS 18 MiB | a guest holding 46 connections, two with partial headers and one with 5000 header bytes and no newline: 27 refused over the open cap, 16 over the run cap, 3 timed out, 4 bad headers, so the run failed. At most 4 were open and RSS peaked at 18 MiB. The same flood against a receiver without caps had 46 open at once |
| Host TCP listener | no refusal, no byte cap reached; at most 1 connection open, peak RSS 15 MiB, 64 open files | a guest holding 40 connections to the approved port: 24 refused over the open cap and 10 over the run cap, so the run failed. At most 8 were open, RSS peaked at 15 MiB. The same flood against listeners without caps had 40 open at once |
| Serial output | 2.5 KB received; the reader peaked at 13.5 MiB | 6 MiB with no newline, and 6 MiB of 80-byte lines: both over the cap, so the run failed, with the reader at 14.9 and 14.8 MiB. The first line-by-line reader on the same line was OOM-killed at the `rcv` leaf's 128 MiB |
| Teardown | no process under UID 164999 (the same query found the VMM while it ran), none holding the network namespace, scope and cgroup gone, pasta gone, vsock directory, VMM leaf `rcv` leaf and listener scope removed | vsock directory left |

Guest and host trust states stayed separate. The guest's claims (export hashes, timings, toolchain exit codes) are recorded as claims, and every decision except those exit codes used a host-side observation.

**Cost.** Cold start is launch of the VMM to the guest's init on serial; readiness is to the guest's READY over vsock.

| Measure | Pair 1 (cited) | Pair 2 | Pair 3 |
|---|---|---|---|
| Cold start, main / expiry | 0.590 / 0.597 s | 0.589 / 0.618 s | 0.588 / 0.596 s |
| Readiness, main / expiry | 0.656 / 0.663 s | 0.656 / 0.688 s | 0.657 / 0.657 s |
| Scope start to the VMM's exec | 0.251 s | 0.268 s | 0.241 s |
| VMM exit to cleanup verified | 0.709 s | 0.850 s | 0.906 s |
| VMM memory peak (main) | 193 MiB | 196 MiB | 201 MiB |
| 64 MiB export over vsock, host-measured | 670 MiB/s | 711 MiB/s | 659 MiB/s |
| Read of the root drive (103 MiB), guest cache dropped (guest-claimed) | 0.014 s | 0.014 s | 0.014 s |
| The same file on the host (page cache) | 25746 MiB/s | 25746 MiB/s | 25746 MiB/s |

The block read is the guest's own figure, timed to the millisecond, so it is too short to give a precise rate (about 7 GiB/s). The host's figure is from its page cache, so the ratio bounds the virtio-blk cost from above, not exactly. Firecracker's serial port gave about 120 KB/s.

**`/dev/kvm` on the two hosts.** On the world-accessible host the subordinate-ID VMM with no groups opened the device and booted every time. In the nested guest (`nested/`, one boot in cycle `c3`, all nine expectations as stated in advance):

| Candidate | Result |
|---|---|
| Operator without and with group `kvm`, no jail (controls) | `EACCES`; opened |
| Subordinate-ID VMM, groups cleared (this host's arrangement) | `EACCES`; Firecracker exited with `Kvm(Error(13))` |
| Caller-mapped VMM: a namespace mapping only the operator, its groups kept, every capability set empty, same mount view, Landlock and filter | opened; booted |
| Subordinate-ID VMM with `/dev/kvm` opened by the launcher and inherited as descriptor 3 | the descriptor worked (`KVM_GET_API_VERSION` 12), Firecracker opened by path, got `EACCES` and exited. Firecracker 1.18.0 accepts no inherited KVM descriptor; §11.1's report is confirmed |
| Subordinate-ID VMM after root, standing in for the installed service, adds `user:164999:rw` to the device's ACL | booted |
| Subordinate-ID VMM with the device set to `0666` (control) | booted |

**Decision.** The reduced S16 does not trigger its row in §15: the guest was useful with read-only images, vsock export and a filtered TAP, and no host-shared writable storage. Firecracker stays the candidate, built rootless with the launcher's jail above, and no second VMM is qualified now: device access binds only for a rootless subordinate-ID VMM on a group-restricted host, and two of the three candidates work there.

- *World-accessible `/dev/kvm`:* a subordinate-ID VMM, as tested.
- *Group-restricted, service installed:* the service adds an ACL entry for the run's VMM ID at start and removes it at teardown (the ACL is host state outside the run, so cleanup must check it, and udev may reset it when the device is added again; not checked). Tested here only as root's `setfacl` in a guest.
- *Group-restricted, rootless:* the caller-mapped VMM, labelled weaker: it keeps the operator's UID and groups, so its separation from the operator's files and processes rests on the mount view, Landlock, the PID namespace and the filter, not on identity (§7.2). Not offered when the profile requires a separate identity.
- *Inherited descriptor:* not available with Firecracker; it would need a patched VMM or a second one.
- *`TUNSETPERSIST`:* the launcher's filter refuses it. Firecracker's own filters also lack a rule for it (default action trap), read from the filter source, not executed. Keep the launcher's filter so the property does not depend on upstream's list.
- *Host kernel:* every boot here ran on host kernel 7.3.6, outside upstream's validated 5.10, 6.1 and 6.18. Record it as a tested deviation for the preview; S02 decides the backend's floor.
- *Network gate:* reuse the grant model, names and counter readback; add a forward render target and its readback to `src/ruleset.rs` and `src/nft_readback.rs` (WP8).

WP8 proceeds on this result (bn-3nwu, 2026-12-05): goal bn-2lra, "Release the hostile preview (experimental)", with eleven children. They cover the pinned Firecracker fetch, guest kernel and image builds from verified sources, the forward gate and its readback, the TAP and uplink, the Rust jail, the guest agent and bounded vsock channel, `/dev/kvm` mode selection, the end-to-end `hostile-preview` launch behind an experimental opt-in, the report, the §19.2 qualify rows, and the release with the removal of `docs/spikes/s16`. Each S16 check in the table above is named as a test in one of them, including the host listeners' bounds (C19, C20): bn-3ngg's acceptance requires the qualify rows' independent receiver to keep them, with the flood plants, and bn-dn6z removes the spike only after that.

*Guest kernel and root image (bn-18wd, 2026-12-07).* They replace the CI bucket's files. `packaging/guest/build-guest.sh` builds them from the pins in `packaging/guest/guest.lock`. The kernel is Linux 6.1.194 from kernel.org: its SHA-256 must be in the lock, in kernel.org's signed `sha256sums.asc`, and in the file, and Greg Kroah-Hartman's signature of the uncompressed tar must be good. The packages are Debian 13 from snapshot.debian.org at 2026-12-01: each pinned SHA-256 must be in the index whose hash the suite's `InRelease` gives, signed by a pinned archive key. The trust anchors are the key files in `packaging/guest/keys/` and the fingerprints in the script and the lock; none is fetched at verify time. The build tools are pinned Debian packages too (gcc 14.2.0, e2fsprogs 1.47.2), run in a bubblewrap sandbox without network, so the outputs depend on the lock, not on the host's compilers. Two clean builds gave the same `vmlinux` and `rootfs.ext4`, and so did a root image staged on tmpfs instead of ext4. The kernel is `allnoconfig` plus `packaging/guest/kernel.config` (virtio-mmio, virtio-blk, virtio-net, vsock, ext4, one serial port, no modules, no IPv6, no PCI). The root image is a read-only ext4 with Python 3.13 and dash and their dependencies, a static init, and the guest agent (bn-7d20, below). Rust and Node are later image variants and are not covered. *Decision:* the release ships the two files as assets and the `playpen` binary pins their SHA-256s, as it pins Firecracker; operators download them, and need not build them. A build needs about 230 MB of downloads, bubblewrap and a few minutes, which is a poor price for every run; a pinned digest is as good as an operator's own build because the build is reproducible, so any operator can rebuild it to audit the release.

*Guest agent and channel (bn-7d20, 2026-12-07).* They replace S16's init, workload, `ctl.py` and `serial.py`. The agent is `packaging/guest/agent.c`, built static by the pinned gcc into the root image's agent slot, so the root image has a new pin. It reads the run's request from a read-only raw drive (`/dev/vdb`) that the host writes: the command, its environment and directory, an optional read-only ext4 input drive mounted at `/run/input`, and the artifacts to export. It sends READY, the command's output, a heartbeat every 5 s, the exit status and DONE as frames on vsock port 5000, and each artifact on a connection of its own to port 5001: a header with its index, size and SHA-256, then exactly that many bytes, then the close. The host keeps an export only at the close, so a byte after the size, however late, is an overflow, and a connection that stays open times out; it then answers `x INDEX ok` or `x INDEX no` on the control connection, which the agent waits for. The answer cannot come on the export connection: Firecracker v1.18.0 does not pass a guest's `shutdown(SHUT_WR)` on to the host's socket (an export ended that way timed out on the host), so the close is the only end the host sees. The host end is `src/guest_channel.rs`: one thread and `poll`, run in the `rcv` leaf (128 MiB, no swap, 32 tasks). It keeps S16's bounds (4 connections open, 32 in a run, 5 s to the first frame or header, 5 s idle on an export and 20 s on control; serial reads of 16 KiB, lines of 400 bytes, 256 KiB logged) takes at most 8 connections from a listener in one poll round, so a guest that keeps connecting cannot hold it from reads, deadlines and the stop (review cr-2777ap), and adds one control connection in a run, 16 MiB for each output stream, and exports of at most 96 MiB each, 4 in a run and 256 MiB together. Every refusal, timeout and overflow is counted, and any count fails the run, as does serial output over its cap, and so does any failure of the host to write, sync or close an output stream, the serial log or an export (review cr-2777ap); host errors are counted with only 16 messages kept, a failed read is counted and refuses an export rather than passing for its end, and an `X` frame other than `exit N` (0 to 255) or `signal N` (1 to 64) is a bad frame. The guest's READY, exit status and export hashes are kept as claims; the host measures each export's size and SHA-256 from the bytes it received, and writes them to files it creates. `tests/guest_channel.rs` is S16's C01, C08, C10 and C15 to C18 on the pinned kernel, root image and Firecracker, as the user, without the jail. A 64 MiB artifact arrived with the host's SHA-256 equal to the claim. S16's flood of 46 held connections had 27 refused over the open cap, 15 over the run cap, 3 timed out and 1 bad header, with at most 4 open; against a receiver without caps 40 were open at once. A 6 MiB serial line with no newline failed the run, though the guest exited 0, and the receiver's peak RSS grew by under 0.4 MiB; without the serial caps it grew by about 8 MiB. One byte changed in an export failed its claim, and a bind mount of an export was found in the run's mount table. The launch (bn-372v) still has to make the leaf in its scope, chown the listeners to the VMM's ID, and stop the receiver after the VMM has exited.

*`/dev/kvm` mode selection (bn-200y, 2026-12-07).* `src/kvm_access.rs` decides before launch. It reads the device's mode, owner, group and access ACL (`system.posix_acl_access`, named entries under the mask), tries an open as the VMM's subordinate ID in a user namespace that `newuidmap` maps, and tries the operator's own open. The subordinate VMM is chosen only when the permissions and that open agree. Otherwise the run is refused with the cause and the fixes (make the device `0666`; the service's ACL entry once bn-2mgw exists; `--accept-weaker-vmm`), and refused anyway when the request requires a separate identity. With the opt-in, the caller-mapped VMM runs in the same jail: it enters a user namespace of its own that maps only the operator's IDs, keeps the operator's groups, and has no capability. The report's record and `playpen doctor` label it "weaker: operator identity". The jail opens each device under the identity it took before the VMM runs, so a device it cannot open is a typed refusal at boot, not Firecracker's `Kvm(Error(13))`. Tested on the reference host (subordinate chosen, Firecracker booted) and in a nested guest with `0660 root:kvm` (`tests/guest_kvm_access.rs`): refused without the opt-in, the caller-mapped VMM booted with it, a selector that ignored the group restriction refused at boot with `EACCES`, and an ACL entry for the VMM's ID selected the subordinate VMM while one denying it on a `0666` device refused it.

*The launch (bn-372v, 2026-12-07).* `playpen run --profile hostile-preview --experimental-hostile-preview` runs the command end to end (`src/hostile.rs`, `src/cli/hostile.rs`; spec 4.1, "The hostile preview"). It reuses native's approval handling (`--allow`, `--pass`, `--until`, the pass re-read), and the approval drives the forward gate. It also reuses the scope, the slot allocator for the VMM's host ID, `kvm_access` for the mode (`--accept-weaker-vmm` admits the caller-mapped VMM), and the jail. Firecracker is copied from the verified cache file. The images are checked against the `guest.lock` pins compiled into playpen, and a missing image is refused with the directory and pins named. The download is still open, recorded on bn-dn6z. `--workspace-copy` becomes a per-run read-only ext4 input image, and only declared `--export` artifacts come back. Before boot, the config read back from disk and the jail's entries are checked: only the allowed keys (so no MMDS, snapshots or logger; VM-05 by construction), every drive read-only and bound read-only, and the exact `--no-api` argv. The TAP's and the vsock directory's owner follow the VMM's mode, and `Gated::start_vmm` refuses a VMM of the other mode. Caller-mapped mode is covered by unit tests only: this host's `/dev/kvm` is `0666`, so the subordinate mode is always chosen here. IPv6 stays off: the guest kernel has `# CONFIG_IPV6 is not set`, so there is no neighbour discovery to filter. `tests/hostile.rs` runs the following on this host, as the user, with a pasta wrapper that maps one documentation address to the host's loopback:
- C01, C02 (a zipapp of the input built and run in the guest, its archive's members read on the host), C03 and C14, in one positive run. Python reached the approved listener, the second real listener took no connection, the run exited 7 as the guest's command did, and the teardown was clean. The same process query found the VMM's ID while it ran and nothing after. On this host, from the VMM's start, the init's first line came after 0.16 s and READY after 0.16 s. It took 2.4 s from the VMM's exit to the checked teardown, most of it probably the receiver's 2 s drain bound (not measured apart).
- C06 (SIGTERM) and C07 (`--until`), on an established stream: no byte reached the listener more than 0.1 s after the cut, and the guest got no line sent after it. A plant with no cut fails C06. C07 passes it, because the gate's own time rule ends the grant at the same second. Only a plant that removes both the cut and the gate's end fails C07, so the expiry has two independent stops.
- The plants: no opt-in is refused, a writable input drive is refused before boot, a kept vsock directory is reported not cleaned, and the VMM killed mid-run (its leaf killed) is reported failed with exit 137 and cleaned.

Not done:
- The VMM's leaf is the scope's `run` leaf, not its own sibling, and the guest's processes are not attributed.
- `playpen cleanup` does not yet remove what a SIGKILLed playpen leaves: its run directory, and a vsock directory the subordinate ID owns.
- The guest's output is shown after the run, not streamed.

*The qualify rows (bn-3ngg, 2026-12-15).* `playpen qualify --profile hostile-preview --source PATH` runs ten required rows of 28 cases (`tests/hostile_qualify.rs`), each case in its own `cargo test`, one at a time. The rows are HOST-kvm, NET-01-ipv4, NET-05, VM-03, VM-04, VM-05, S16-jail-teardown, S16-receiver-bounds, WORKLOAD-python and PLANTS-refused. A selection check reads the launcher's `/proc/PID/exe` and inode while a hostile run is under way. Each case that boots a guest first checks the host: `/dev/kvm` answers `KVM_GET_API_VERSION` with 12, doctor's hostile line names the subordinate VMM, the images match their pins, and the tools are present. A case that fails this check fails with `missing prerequisite:`, so on a host without a usable `/dev/kvm` its row is unsupported, never passed. With `PLAYPEN_QUALIFY_KVM=/dev/null`, the selection check and the eight rows that boot a guest were unsupported, HOST-kvm and PLANTS-refused passed but were incomplete (no selection check ran), and the profile failed (exit 1). Every row but HOST-kvm has a plant that the row's own checks must catch, and each plant is a case of the row, so a check that can no longer fail makes its row fail.

Which executable runs. The cases run the executable under test, except six: the cases that set `PLAYPEN_TEST_HOSTILE_PLANT` (VM-03's `uncapped-channel`, `uncapped-total` and `mount-export`, VM-04's `keep-vsock-dir`, VM-05's `extra-vm-key`) and PLANTS-refused's plant run the test build of the same revision, which qualify's `cargo test --features test-plants` builds from the export; each names the executable it ran. Every plant (twelve values) exists only in a test build: any other build, the default debug build and the release among them, refuses every value, named, before anything of the host is decided (Mythos F8; earlier revisions refused only the three that remove a defence, and eight values still acted in the release). `packaging/build-release.sh` checks that its release refuses them all. The suite builds only with that feature (`required-features`). In a test build the four plants that remove a defence record a planted fault, so such a run never passes, and the other eight fail a run only when their effect occurs (`writable-input`, `kill-vmm` and `stall-supervisor` can exit 0 on a plain job: review R2 of the bn-3ngg recheck); the four (`mount-export`, `uncapped-channel`, `uncapped-total`, `extra-vm-key`) are refused unless every grant lies in TEST-NET-2 (198.51.100.0/24). No build has a plant that skips the cut or the approval's end. A test build is a standalone executable too, and one that reported a cut it did not make would let a stream go on after its stop or expiry (review cr-xx0e0y). PLANTS-refused (Mythos F6) passes only when the executable under test refuses, as only a test build's and with nothing run, each plant the test build of its revision takes (read from that build's refusal of an unknown value, so a later plant is covered), and `no-cut`, `no-cut-no-end` and an unknown name. Its plant is the test build itself. A release-mode build with `--features test-plants`, installed and qualified, failed that row alone, and so the profile.

NET-01 (Mythos F1). The guest tries, by TCP and by UDP: the approved port of each protocol at HOST (198.51.100.1, which the test's pasta wrapper maps to the host's loopback); an unapproved port at HOST; the neighbouring address 198.51.100.2, in the approved /16 and /24, on the approved ports; and the other protocol on each approved port (TCP to the port approved for UDP only, UDP to the port approved for TCP only). The receiver listens on the approved ports, the unapproved ones and the same port numbers with the other protocol, so it sees every try that reaches HOST. It cannot see a try to the neighbour, because pasta maps one address only, so that try is judged by the gate's drop set. Each of the six refused tries must be in the drop set with its address, protocol and port, and the report's `allowed` must be exactly the grants. The row's plants grant the refused ports, and grant the neighbour and the other protocols. Mythos's widened-grant release, which made each IPv4 grant the /16 that holds it, failed NET-01 when installed and qualified: the neighbour's tries were not in the drop set. The wrapper also binds pasta's outbound side to 127.0.0.1, so a planted leak stays on the host.

NET-05 covers a stop's and an expiry's cut of an established stream. Its stop and expiry plants run the executable under test and judge the defended run as if its stop or end and its cut came 1 s before the earlier of the two. The stream flows until then, so its last second reads as traffic after the cut. The row's own positive checks show its measurements still work at the cut: reads before it, and the receiver's sends after it. Earlier revisions planted a real missing cut, and the row caught it. A cut at the end would hide a gate whose own end came late (review cr-xx0e0y). So one case holds the launcher stopped (SIGSTOP) from 2 s before the approval's end to 3 s after it. The launcher asks for no cut and kills no VMM in that time, so the gate's time rule alone must end the stream. The case checks four things: the stream flowed up to the end, nothing crossed after it, the gate's `late` counter counted the guest's tries, and the cut was asked for only after the hold. Its plant is a real fault with no code in playpen: the run gets an end 2 s later than the one it is judged by, so its gate really lets the stream through. On the installed release of a82b6dea, the last read came 7 ms before the end and the late counter counted 5 tries; in the plant, 76 reads came up to 1.97 s after the end. A pass revoked mid-run is not a case.

The jail (Mythos F4). Neither the VMM's Landlock domain nor its filter can be read from outside the jail: this kernel (7.3.8) shows no Landlock domain in `/proc`, and a filter's program is not readable without `CAP_SYS_ADMIN`. So the jail checks both itself, as the VMM's IDs, after both are in place and before the VMM runs: a regular file made in the vsock directory must be refused by Landlock (`EACCES`), and `TUNSETPERSIST` by the filter (`EPERM`; the ioctl goes to the jail's status pipe, which no TUN driver serves). The jail starts no VMM otherwise, and the report records the check (`hostile.vmm_jail_checked`). S16-jail-teardown requires `landlock EACCES tunsetpersist EPERM` there, with C09 and C12 read this way and the rest (C11, C13, C14) read from outside. Mythos's release built without the VMM's Landlock call, installed and qualified, started no VMM: the jail refused it ("a file could be made in the vsock directory"), S16 failed for no check reported, and every row that boots a guest failed. In dev runs, a filter that missed `TUNSETPERSIST` was refused the same way.

Plants that show something (Mythos F5). VM-03's uncapped-channel plant and the workload's failing-test plant first require that their run started a VM (the jail's check is recorded), and the workload plant requires the guest's own log to show the planted failure. With `PLAYPEN_NFT` naming a missing file, which refuses every run, both now fail where they passed. VM-03 keeps nothing of export 0, which overflows its size, not even a part (Mythos F9). Its guest also takes the run past the channel's 32 connections (24 more export connections, each closed at once), and the row requires connections refused over that cap and at most 32 served (review cr-xx0e0y): on the installed release it counted 41 accepted, 9 refused over the run's cap and 23 over the open cap, with at most 4 open. Its plants lift both caps (`uncapped-channel`) and the run's cap alone (`uncapped-total`); each fails the row. Its guest waits for the host to close the oversized header, the undeclared export and the overflowing one before it goes on: sent at once, the overflowing export was refused over the open cap in one qualify run, and the row failed for no overflow counted.

Isolation of qualify runs (Mythos F2, F3, F9). A run counts as its own only the runtime and cache entries named for its launcher's PID, and VM-04's kept-vsock plant removes only the directory its report names. The teardown check reads the cache's run directory as well as the runtime directory. qualify holds an exclusive `flock` on the build cache from before its first cargo call until its last test ran: two overlapping no-KVM qualify runs ran one after the other, the second saying that it waited. qualify records the caller's `PLAYPEN_*` variables, which the tests inherit (`PLAYPEN_NFT`, `PLAYPEN_PASTA` and the other tool overrides), as `driver.environment` and names them in an `environment-overrides` advice.

The receiver. The NET and receiver rows use an independent receiver outside the run (`tests/hostile_receiver.py`, which keeps S16's C19 and C20); VM-03, VM-04, VM-05, the jail row and the workload use none, and VM-03's and VM-04's bounds are judged from the run's own channel counts in its report. The receiver runs in its own user scope (`systemd-run --user --scope`, MemoryMax 64 MiB, MemorySwapMax 0, TasksMax 8, `prlimit --nofile=64`), and each case reads those limits back from the cgroup and `/proc/PID/limits`. It keeps at most 8 connections open and 32 accepted per run, closes idle and partial streams at 10 s, caps bytes per connection (4096, 65536 on the stream) and datagrams (64 logged, 1024 bytes each), counts every refusal, overflow and timeout, and records its peak RSS, tasks and descriptors. Any count or failure fails the row, and the row compares every cap its status names with the expected one and bounds what it kept. The guest's flood: a TCP and a stream connection past their byte caps, three stream connections sending 9000 8-byte segments, then 45 held connections, 30 more connected and closed, and 305 datagrams. On the installed release the receiver counted 2 over the byte caps, 4897 events not kept, 19 refused over the open cap, 48 over the accepted cap, 8 timeouts, 213 datagrams not logged and 5 over size, with at most 8 open and one task. Without its caps, the same flood had 46 connections open at once. One defect was found and fixed earlier in this bone. A guest that flooded its output made the receiver close the control connection; the guest's agent then blocked on output, and the run hung until stopped (620 s once). Now the receiver tells S when the control connection ends before DONE, and S kills the VMM's leaf at once (spec 4.1, "Output"). It does the same when the receiver itself ends while the VMM runs: a receiver killed mid-run ended the run in 7.6 s, where it once went on until the guest's command ended. With the signal planted away, the VM-04 flood row fails at its 180 s limit; with the receiver's end ignored, the receiver-kill case ran 125 s and failed.

The result. On this host, kernel 7.3.8, the release build of a82b6dea (`packaging/build-release.sh`, tarball SHA-256 `6a47869d…`, binary SHA-256 `387aaee7…`) installed at `/var/tmp/bn-3ngg-install/a82b6dea/bin/playpen` passed all ten rows in 28 cases (exit 0). The six cases above ran on the test build of a82b6dea; every other case ran on the installed release, NET-05's and the receiver's plants included (evidence in `playpen-evidence/bn-3ngg/qualify-installed-a82b6dea.json`; later commits change only this text). The no-KVM run and the test-plants build above are of a82b6dea too. The widened-grant and no-Landlock builds were of 1a1c776d, whose NET-01 and jail code and cases a82b6dea keeps unchanged. The release of 21637e9c failed VM-03 once, for the race above; that of 1a1c776d passed all ten rows in 27 cases. bn-dn6z may remove `docs/spikes/s16`: C19 and C20 are now this row's. Not shown: a real host without KVM (only an unusable device was named); the caller-mapped VMM mode (this host's `/dev/kvm` is `0666`); IPv6 (`not_assessed`); a pass revoked mid-run; the address the product gives pasta's `--map-host-loopback`, which the tests' wrapper replaces to reach the receiver; an outside measurement of VM-03's and VM-04's bounds; the kernel and the versions of nft, pasta and the other host tools, which qualify's report does not record (each run's own report records Firecracker and the images); for the installed binary, the VMM's Landlock network rules and scopes and the filter's x32 and `PR_SET_PDEATHSIG` rules, which the jail's self-check does not probe (`tests/vmm_jail.rs` shows them on the source build only; a release without them qualified 10 of 10: review R1 of the bn-3ngg recheck); and any host other than this one.

**What this does not show.** A guest-root test is not proof against VMM or KVM exploitation. The guest ran as root and was refused what the slice tests; nothing here exercised a Firecracker or KVM bug. A VMM escape would hold the VMM's ID, its jail and its descriptors: `/dev/kvm`, the TAP, the images and the vsock sockets. Not run: the archive's tests on the host; serial floods beyond about 6 MiB (the VMM's 120 s limit at about 120 KB/s), vsock floods beyond 46 connections and TCP floods beyond 40; pasta and connection tracking under load; Rust, Node and shell workloads; VMM and broker crashes; malicious images or control messages; identity reuse; revocation of the vsock channel; inbound traffic; IPv6; the API socket and MMDS (both off); an item-by-item comparison with the upstream jailer; Ubuntu, Debian and Fedora themselves; host kernels other than 7.3.6. The cut and expiry were measured on one established TCP stream to one destination.

### 14.19 The collector's drain rate under a syscall-heavy enrolled run (bn-314e)

*Added 2026-12-15 (bn-314e). Measured with timers in a scratch build that is not committed. The evidence and the scratch patches are in `playpen-evidence/bn-314e/`. All runs are in the 4-vCPU KVM test guest on the 64-CPU host. The added load was at most 32 CPU-only busy loops on the host.*

**What happened.** The bench's enrolled loop of 50,000 tmpfs read/write pairs (`tests/guest_sensor_bench.rs`, bn-30fg) emits 100,011 records in 30–50 ms. On a loaded host (1-minute load 49–152), 9 to 16 of 20 runs closed incomplete. The lead's brief for this bone also reported that guest_observed's two 100,000-datagram cases had failed in earlier bones' runs when the host's load was above about 60. This bone did not reproduce that: on main they passed 3 of 3 at 1-minute load 47–97 (see Results). In bn-2u2m's run, the gaps were `CLOSE_UNDRAINED` and `SEQ_HOLE` with `drained=0`: the close's 2 s drain ran out with records still in the ring. The loss was always reported, never silent.

**Measurement.** There are timers around each step of the collector and the service loop. They ran in the static release service, on the enrolled loop alone, for 22 runs. One timer pair costs 42 ns in the guest, there are about 7 pairs per event, and the figures include them.

| Step, per event | Before | After |
|---|---|---|
| `fsync` of the journal (before: 393 a run, 2.2–3.8 ms each; after: 4–5 a run, 7–14 ms each) | 8.6–15.0 µs | 0.23–0.75 µs |
| loss check (before: it also flushed and synced every journal) | 1.1–2.5 µs | 0.03–0.25 µs |
| counter read (`bpf` map lookup) | 0.17 µs | 0.02–0.03 µs |
| ring read and copy, decode, sequence set, watch copy | 0.23 µs | 0.22–0.40 µs |
| whole poll turn | 9.8–16.3 µs | 1.0–2.6 µs |
| ring's peak, of 16.8 MB | 15.8 MB (94%) | 9.6–14.2 MB (57–85%) |

The "before" runs were at host load 16–20; the "after" runs were at host load up to 42. Before the fix, the collector drained 60,000–100,000 records a second while a run wrote 3 million a second. The ring held the whole run, but only just. The journal was written and synced at every 48 KiB (about 267 records) and at every loss check.

**What changed.**

- *A journal is synced at most once per 50 ms at a flush* (`journal::Config::sync_every`; S08's spike used the same period). The buffer is still written at 48 KiB and at each check; only the sync waits. These still write and sync at once:
  - a sync on request (the response latches its evidence before it acts);
  - a close;
  - the journal's own records;
  - a release;
  - the finish.

  The durable point is the last successful sync. How long a written record waits for it:
  - It is synced at the first flush of its journal 50 ms or more after that journal's last sync, or earlier by any at-once sync of the same journal. A flush is an append that fills 48 KiB, or a collector check, and a check ends every poll turn.
  - The serving loop polls at least once a turn. A turn waits up to 10 ms when the collector is not behind, and a poll turn is bounded at 16,384 records or 20 ms. So in the loop's own time, a written record waits about 50–80 ms.
  - This is not a wall-clock bound. A service that is not scheduled, or a step of the loop that runs no check, stretches it.
  - A response no longer stretches it. A response runs no check, for up to 5.25 s by its own bounds (the review's figure), and until review S4 was fixed another run's written records could wait through it. Now the evidence of a violation and the stop's record are appended by one collector method (`Collector::latch_evidence`, `Collector::latch_stop`). That method also writes and syncs every open journal that holds a record not yet synced, one `fsync` each. So every admitted record of every run is durable when a response begins, as it was before this bone. The evidence reads latched only if all of that reached the disk. A step of a response is journaled only after its latch, so a response that skipped the latch reads `latched=0`, its steps are dropped, and the guest suites fail on it (review S5).

  What a crash costs: up to that wait of written records, more than before, when the buffer of at most 48 KiB (about 267 records) was all that could be lost. Such a run is incomplete anyway, because recovery appends `RESUME` or `EPOCHLOST`.

  What a failure costs (review S3):
  - The journal whose own write or `fsync` failed is cut back to its last sync. The records written or buffered after it are counted as dropped. At the measured drain rate that is up to the wait above, tens of thousands of records, where before it was the buffer alone.
  - Every other open journal is written and synced once first, and keeps all its records, a violation's event among them. A failure of another file (another run's journal, the status log, a registration) costs it nothing.
  - Only if that write or sync fails too is it cut back as well, with a `KEEP-FAIL` status line.
  - Every journal open at a failure still gets the gap and `JOURNAL-FAIL` and reads incomplete.
- *The serving loop does not wait while the collector is behind the ring.* Before, it waited 10 ms in `poll` each turn, whatever the ring held. Now it polls again at once when the last turn stopped at its bound with records left (`Collector::behind`).
- *A batch reads each run's counter once*, not once per record. The batch is read from the ring before the counter, and the counter only grows, so one read per batch is never looser than one read per record (`Collector::process`).

*Tried and dropped: waiting on the ring's descriptor.* When the ring buffer's fd was in the loop's `poll` set, the sensor's submit woke the service from inside a run task's tracing program. The scheduler tends to put a woken task on its waker's CPU. With that wakeup, one run in 22 closed incomplete on 7 recursion misses (`gap-recursion`, charged to every open run). The most likely path: the service preempts the run task inside a tracing program and makes a system call that the same program traces, and the kernel's recursion guard skips it. The skipped call is the service's own, but a miss cannot be attributed, so the rule of §14.13 and §14.14 charges it to every run. Without that wakeup, none of 111 enrolled rw runs closed incomplete (prof-fix2-1, prof-fix2-2, prof-fix2-load-1, accept-1).

**A larger ring, or one per CPU.**

- The ring is kernel memory charged to the service's memory cgroup, not to `RLIMIT_MEMLOCK`, and it is never swapped. Today it is 16 MiB a host, one load a host. Each 16 MiB holds about 105,000 records of 160 bytes.
- A ring per CPU does not help this workload. One task's burst lands in one CPU's ring, so matching today's burst takes 16 MiB per CPU: 1 GiB on this 64-CPU host, with no gain for a single writer.
- A 64 MiB shared ring would hold four times the burst, for 48 MiB more a host.

**Decision (the lead, 2026-12-15): the ring stays 16 MiB.** After the fix, the peaks are well under the ring: 57–85% in the profiled runs, at most 3% in the datagram cases. The 85% peak leaves room for only about 16,000 more records, about 5 ms of writing at full speed. Those peaks were measured with the profiling build at host load up to 42; the acceptance and review runs at higher load had no timers, so their peaks are not known. Revisit with qualification data. The size can be raised later without a format change.

**Backpressure. Decision (the lead, 2026-12-15): not built.** It changes the workload's timing, which goes against the claim that observation does not change the workload. The peaks after the fix are far under the ring. Revisit with qualification data. §9.2 lists workload backpressure as required, so this is a recorded departure. The design that was weighed:

- The service reads the ring's fill level (`bpf_ringbuf_query`, `BPF_RB_AVAIL_DATA`) each turn.
- Above a high-water mark (for example 50%), it freezes the cgroups of the runs with records in the ring (`cgroup.freeze`, which stops tasks only at a safe point and never inside a tracing program).
- Below a low-water mark, it thaws them.

Its costs:

- The freezes show up in the workload's timing.
- The freeze takes effect only after a delay, so the high-water mark must leave room for what the task writes in that time. At 3 million records a second, 50% of the ring is about 17 ms.
- A thaw must never undo a response's freeze.
- Tasks that left their cgroup are not frozen, and loss still has to be counted for them.
- A run's records cannot be told apart in the ring before they are read, so a burst from one run would also freeze the others.

**The limit that remains.** The drain is about 1.0–2.6 µs an event (the whole poll turn in the table), of which 0.7–0.9 µs is service CPU. One task issuing syscalls at full speed writes an event about every 0.3 µs. The 100,011-record runs peaked at 57–85% of the ring, measured with the profiling build at host load up to 42. At the same rates, a burst of about 120,000–175,000 events from one task at full speed fills the ring. This is extrapolated from those peaks; it was not measured, and at higher load the drain is slower and the burst shorter. A longer burst loses records. The loss is reported (`loss_reserve`, `gap-ring-reserve`, `SEQ_HOLE`) and makes the run incomplete. The ring is shared: while one run's burst holds it full, every other open run whose record then fails to reserve counts its own `loss_reserve` and reads incomplete too. The §19.3 consequences:

- A syscall-heavy enrolled run past that size reads incomplete, never complete with loss, and so do the runs open beside it that write meanwhile.
- The cost of an enrolled syscall-heavy run stays far past the 20% investigation threshold, because the service's CPU per event is counted. The enrolled rw row's median overhead was +727% at load 47–110 after the change, against +1131.5% on main at the same load (this bone's control, `control-bench.txt`). The review's rerun at load 128–207 gave +862.6%.

**Results.**

- *Acceptance bench* (head f4b98c4c, 32 busy loops; host 1-minute load 47–110, median 76; 21% guest steal): enrolled rw x50k closed complete in 20 of 20 runs. On main (ab1c08e2), at the same load (52–116, median 65), 7 of 20 closed incomplete, all on `CLOSE_UNDRAINED` and `SEQ_HOLE` with `drained=0`. The bench as a whole still fails §19.3 on overhead (tmpfs rw +20.0%, pipe +34.3%, enrolled build +8.9%), as it did before. Enrolled build closed incomplete once in 20 on 11 recursion misses.
- *Datagram cases* (guest_observed's two 100,000-datagram cases, 10 runs each; 1-minute load 47–97, 5-minute load 58–71): 20 of 20 passed. On main, 3 of 3 also passed at this CPU-only load, so pass or fail does not tell the builds apart here; the failures seen before likely needed disk contention as well. The margin does tell them apart. In two runs of each build at load 52–98, each case of about 300,000 records gave:

  | Per case | main | after |
  |---|---|---|
  | fsyncs | 1,178–1,214 | 244–279 |
  | time in fsync | 6.8–11.0 s | 1.3–3.1 s |
  | ring's peak | up to 8.43 MB (50%) | at most 0.48 MB (3%) |
- *The plant* (a 1 MiB ring in a test build, host load 24–51): enrolled rw x50k closed incomplete in 20 of 20 runs, and every incomplete run showed `RING_RESERVE` and `SEQ_HOLE` gaps. The enrolled build closed complete in 20 of 20 runs; the bench's other five rows have no runs to close. The independent review reproduced it at host load 114–205: 20 of 20 incomplete, all with `RING_RESERVE` gaps.

**Not covered.**

- A host rather than a guest.
- Disk contention from other work: the added load was CPU only.
- Bursts above the limit.
- Several enrolled runs at once. Each journal syncs on its own 50 ms clock, so K busy runs cost K syncs each 50 ms (7–14 ms each after the change) while they share one ring.
- A crash while a journal held written, unsynced records, or after a close. The durability statements above are from reading the code and from unit tests with a journal that refuses `fsync`.
- The enrolled build's recursion misses: one run in 20, both before and after this change. They are a separate loss: bn-1jih.
- Nothing shows an operator that the collector is behind or that a sync is waiting; loss itself is reported. That is bn-ut3f.

### 14.20 Socket release in the sensor (bn-1wy5)

*Added 2026-12-15 (bn-1wy5). The spike was a throwaway guest test, run in the 4-vCPU KVM test guest on the host's 7.3.8 kernel and then removed. Its source (`guest_spike_sk_release.rs`, `spike_sk_release.bpf.c`) and its log are in `playpen-evidence/bn-1wy5/`.*

**Why.** Before this bone, the sensor wrote no record when a socket was destroyed. So the live detector kept a socket's connection serial for as long as the run lived, and the judge counted every Unix socket the run had ever made against its creation budget (`Effect::Released` was never produced). Each table filled with sockets long closed. The detector's table evicts past 65,536 serials (bn-1yt3), and the judge made a run incomplete at 65,536 sockets made: 32,768 socket pairs (review B1 of bn-1yt3, its step 2).

**The hook.** The spike tagged each socket its process made or accepted, in BPF socket storage and by address, and counted at each candidate hook the tagged sockets it saw destroyed. The workload had 2,000 IPv4 loopback TCP connections, 500 IPv6 ones, 1,000 UDP sockets, 2,000 Unix stream pairs, 1,000 Unix datagram pairs, 500 connections to an abstract Unix listener, 100 socket pairs passed to another process, and 200 TCP connections of a process that exited with them open.

| Hook | Unix | IPv4 | IPv6 | Socket storage readable |
|---|---|---|---|---|
| `fentry/sk_destruct` | 7,201 | 5,403 | 1,001 | every one |
| `fentry/__sk_free` (static) | 7,201 | 5,403 | 1,001 | every one |
| `fentry/unix_sock_destructor` | 7,201 | – | – | every one |
| `fentry/inet_sock_destruct` | – | 5,403 | 1,001 | every one |
| `fentry/__sk_destruct` (static) | 7,201 | 5,403 | 1,001 | no: its argument is the `rcu_head`, and the storage helper takes only a socket pointer of the kernel's type |
| `lsm/sk_free_security` | 7,201 | 5,403 | 1,001 | none: it runs in `sk_prot_free`, after `bpf_sk_storage_free` |

- The counts are every tagged socket that was destroyed. `lsm/sk_free_security`, which runs for every socket freed and has no recursion guard, saw the same number by address. The four Unix sockets not seen were still open when the counts were read.
- **Chosen: `fentry/sk_destruct`.** It is one program for every family. It is a global function, and the counts show no call inlined away from it. It runs in `__sk_free` before the socket's storage is freed: at once for a socket without `SOCK_RCU_FREE`, and before `call_rcu` for one with it. A socket destroyed after `sock_diag` destroy listeners have seen it also reaches `sk_destruct`, from a work item. That is from the 7.3.8 source; the spike did not run it.
- The only LSM hook on the path, `sk_free_security`, runs after the storage is freed. Every usable hook is therefore a tracing program, which the kernel's recursion guard can skip (§14.13). What a skip costs is below.

**In which task.** A socket can be destroyed outside its run:

- 200 Unix sockets were destroyed in a process that had received them and was no creator.
- 200 TCP sockets of a creator that had exited were destroyed in softirq (task `swapper/1`).

So a release takes its run from the socket's storage, not from the current task. It can come after its run has closed, or while a later run holds the same slot. The task it is written in is as a rule not the run's, so the record names no task: its `pid`, `tgid` and `comm` are 0, and its flags carry `R_OFF_TASK` when that task is not of the record's run (review N1).

**Order.** A send's record is reserved at the exit of `tcp_sendmsg` or `unix_stream_sendmsg`. That is inside the system call, which holds the file and so the socket. `sk_destruct` runs only after the last reference is dropped. So a socket's release is reserved after every send record that names the socket's serial, and the ring keeps reservation order. A datagram's serial is not held by a socket, and the detector frees it at the send (bn-1yt3).

**A Unix peer destroyed while it is still named.** A Unix stream connect names the listener as its peer, and the listener can be closed and destroyed while the accepted connection lives on. A datagram's peer can also be destroyed inside the send, when the sender held the last reference. So the judge does not ask at the send whether the peer is a socket the run created. It asks when the record that binds the peer is judged, and the binding keeps the answer (`UnixPeer::created`). A release then takes the socket out of the budget without changing what an earlier binding found.

**A release takes no sequence number.** A run's records are numbered so that its closure can prove that nothing was lost up to the fence, once the run's live count is 0 (§14.14). A release can come after the run's last task has gone. If it were numbered, it would be a late event or a hole, and the run would read incomplete. So the collector admits a release outside the run's numbers. It goes to the run open on its slot, if that run is of the same epoch, as an event not counted among the admitted ones. A release of a slot with no open run is dropped, and the collector counts it (`releases_dropped`).

**A release of an earlier run on the slot.** A socket can outlive its run: a TCP socket still closing, a Unix socket in flight. Its release can then come while a later run is open on the same slot (review N3). So the socket's storage keeps, with each value, the slot's sequence counter as it was just after the value was given (`conn_seq`, `inst_seq`). The release carries both: `a3` for the serial, `ret` for the instance. Each value keeps its own counter because a Unix socket made in one run of a slot can be connected in a later run of the same slot, and its one release then carries values of two runs (found in the security review cr-398j2m). The collector removes from the release each value whose counter is at or below the open run's start (`releases_trimmed`; the instance goes with its `dev` and `ino`). It drops a release left with no value, and counts it (`releases_earlier`). This is sound in both directions:

- A run's own value is never removed. The counter is read after the record that gives the value has been reserved, and `reserve` takes its number even when the ring is full, so its counter is above the run's start.
- An earlier run's value is always removed. The slot's counter only grows within a load, and the later run's start is the counter at its enrollment, after the earlier run's closure, so it is at or above any counter the earlier run gave.

Had one reached the later run, it would still change nothing: it names a serial and an instance that run never had, since both are unique within a load.

**A release that is lost.** A release can be lost in three ways:

- the ring was full (counted in the sensor's global counters as `G_RELEASE_LOST`, which the service does not read yet: bn-ut3f);
- the recursion guard skipped the program;
- the storage could not be read (hard interrupt context).

A lost release leaves the entry. The detector's table evicts it in its turn (bn-1yt3), and the judge counts the socket against the budget, as before this bone. A release only ever removes an entry. A later send that names a removed serial is held or unjudged, never judged clean, and a removed object is judged more strictly, never less. So the recursion misses of the release program (`n_sk_destruct`) are not counted as loss. They are left out of the misses that the collector charges to every open run; the sensor's per-program count still holds them.

**Serials are never reused.** `next_serial` in the sensor takes the next value of one 64-bit atomic counter (the `net_serial` map), which never wraps; Unix instances come from the same counter. Each load makes its maps anew and draws a new random epoch (`load.rs`). The collector rejects a record of another epoch, and a run does not outlive its load (`RESUME`, `EPOCHLOST`). So within the life of any run that could hold it, a serial names one connection.

**Limits.**

- A socket whose serial is replaced by a later connect on the same socket releases only its last serial. A connect that failed and is retried, or a repeated connect that returns `EALREADY` or `EISCONN`, is such a replacement. The earlier serials stay in the table until they are evicted. Releasing them would need the send to read its socket's serial after its own reservation, so that a send cannot be ordered after the release of the serial it names. That is not built.
- A run with more than 65,536 live connections still evicts, under bn-1yt3's rule.
- A run of 200,000 TCP connections and 200,000 socket pairs writes about 2,000,000 records, far past the 64 MiB journal (some 364,000 records). It reads incomplete for the journal's bound, with or without this bone. The cases that read clean are therefore smaller.

**Results (2026-12-15).**

- *Guest, `tests/guest_observed.rs`.* A run that makes and closes 34,000 Unix stream pairs (68,000 sockets, past the creation budget of 65,536), with a pair and a TCP connection made first and sent on last, reads clean and is not ended. Its journal holds a release for each closed socket. A run of 34,000 loopback TCP connections (68,000 serials, past the table of 65,536) does the same, and its silent connection's send is judged with its peer. A run of 200,000 pairs and then 200,000 TCP connections is never ended: no `RESPOND`, no `WATCH-OVERFLOW`, and its verdict is not `unjudged-CreationBudget`. It reads incomplete only for the journal's bound (`gap-size-bound` and the close's reasons that follow from it). The same run on the planted service whose sensor writes no release (`norelease`) is ended within its 120 s sleep, with `unjudged reason=evicted … kind=64 serial=1` journaled first, and reads incomplete, never clean. bn-1yt3's eviction cases (the silent connection among 40,000, and 1,000,000 pairs) now run on that planted service and pass, since releases keep the tables small on the released sensor.
- *Unit tests.* The collector admits a release outside the run's numbers and drops it when no run is open; the run then closes complete and the evaluator reads it clean. A release program's recursion misses charge no run. The evaluator does not count releases among a run's numbers. A Unix peer is judged by its binding after its release. A send on a serial whose release came first reads incomplete, never clean. The live detector holds only live sockets over 196,608 connections and as many pairs, and its silent TCP send is judged. With the releases dropped, the table evicts, that send is unjudged, and the budget fills. Seven plants, each removing one part of the change, make their test fail. After the review: a release of an earlier run on the slot, its counters at or below the later run's start (the boundary included), is not journaled in the later run and is counted, and the later run's verdict is the same as without it; a plant that keeps it makes that test fail. A release that carries an earlier run's instance and the later run's serial, or the reverse, reaches the later run's journal and live judging with only the later run's value; plants that drop such a release whole, or keep it whole, make that test fail. A release of another run's serial and instance, put at every place in a clean and in a violated run, changes neither verdict.
- *Guest, the review's race (S1).* A run makes 8,000 rounds of loopback TCP and Unix stream sends racing the close of their sockets: from another thread, from a forked child that exits, in flight with `SCM_RIGHTS`, or by `sendfile`. Before them it leaves 16 Unix pairs in flight in cycles that only the kernel's garbage collector frees, outside the run's tasks. Every one of its 19,234 serials bound and 11,234 instances made had its release. 94 releases were marked `R_OFF_TASK`, written outside the run's tasks; 32 of them were releases of instances, as many as the cycles have sockets, and the case requires at least that many. No release named a task, no send or binding came after its release, nothing was released twice, and the run read clean. The review's plant B2, which takes the run from the task, lost the releases of 46 serials and 32 instances and fails the case. So do a release that names its task and one never marked `R_OFF_TASK`.
- *Cost, `tests/guest_sensor_bench.rs`.* Its attribution phase gained a loop that makes and closes a Unix stream pair and a loopback TCP connection per iteration: four sockets destroyed, so four calls of `n_sk_destruct`. Outside every run the program took 18.4 to 31.6 ns per call in the first run (host load 40 to 53, 2.4 % steal) and 17.8 to 21.4 ns in the second (load 12 to 23, 0.1 % steal): one storage lookup that finds nothing. Enrolled it took 74.5 to 83.8 ns and 79.9 to 106.6 ns per call, since each call writes a release. These are the sensor of e355362d. The review's changes add a task-storage lookup to each release written and a counter read to each serial and instance given; they were not measured again. Against main (5faffa1b, the same bench file), the loop's CPU per iteration rose from 5,348–5,461 ns to 5,646–5,837 ns outside every run. Enrolled, the loop's CPU plus the service's rose from 10,260–10,544 ns to 12,918–13,088 ns: the program, and the service's handling of four more records per iteration. The loops that make no socket show the sensor's own time unchanged (for example 74.7 against 71.8 ns per iteration of `tmpfs rw x200k`). The timed verdict on the branch, at a host load of 12 to 23 and 0.1 % steal, had every row within §19.3 except `enrolled tmpfs rw x50k` (+796 %). That row also fails on main (+823 %; §14.19). A first branch run at a host load of 40 to 53 and 2.4 % steal exceeded four more rows, and main's run exceeded one (`tmpfs rw x200k`, +21.1 %). The guest has four vCPUs on a shared host, so these figures do not settle a real host's cost.

## 15. Required on-machine research before committing the architecture

Schedule feasibility by the claim it decides. The common request and refusal contract comes first. For `native`, resolve S02/S03 and the workspace, network, host-helper and cleanup paths in S04/S11/S13/S15 for the shipped configuration. §14 holds the results so far. A shell prototype (§14.5) has settled the minimal root, the delegated scope, Landlock and seccomp under the identity arrangement of §7.4, `newuidmap` around an in-process `unshare`, and the ID-mapped overlay under that arrangement, and has carried a second Rust workspace, a Python suite, and a bun suite. Playpen's own launcher now runs the command under a separate subordinate ID with the network gate unchanged (§14.7). Its private root is in place too, and so is the rest of that sequence (goal bn-3b8, closed 2026-12-01): Landlock file rules (bn-cwk), the seccomp baseline (bn-7vr), the toolchain grants (bn-m3v), the copy and overlay workspaces (bn-cno, bn-16s, bn-2z7), the broker (bn-y5f), and a working terminal (bn-h8l); the acceptance run of §19.1 passes (bn-284). A full Linux 7.3 system, an account without a systemd user manager, and a distribution that restricts unprivileged user namespaces have each been tried in a guest (§14.8): the first runs, the other two refuse with messages that name the cause, and the defects found have their own bones. Still open of those: a distribution with another init, as opposed to an account without a user manager on a systemd host (the stable Alpine release ships Linux 6.18, below Landlock ABI 9); an Ubuntu LTS kernel with Landlock ABI 9, on which the LTS restriction itself is reached (26.10 reached it); and a 7.3 machine rather than a guest: since 2026-12-01 the reference host runs Linux 7.3.6 and `playpen probe overlay-idmap` answers `ok` there, but an overlay run on it still needs a btrfs or xfs tree, which it does not have. The release spikes of WP10 took these up: S20 for native in §14.9 (bn-14q), installed-binary qualification and the remaining hosts in §14.10 (bn-2y9); what they leave open goes to the breakdown, bn-7sg. S05–S09 decide protected observation. Reduced S16 decides the microVM preview. S12 gates a staged-runtime consumer, S10/S14 gate the corresponding broker/export features, S19 gates Ward migration and S21 gates witnessing. S20 contributes the performance cases each released slice needs. S01, S18, S21 and S22 wait with the parked work they serve. S17 is a bounded comparison. Record each result, and the decision it led to, in §14.

Run privileged and adversarial work where a mistake costs nothing. The project already qualifies inside a disposable QEMU guest with no network device and no host share [P10]; the same vehicle, booted from the host's own kernel image, supplied root for a BPF observer fixture without any host privilege (§14.4). Make it the default for S05–S09. Reserve dedicated machines for what a guest cannot represent: resource exhaustion that must not disturb the driver, hardware-specific behavior, and historical-exploit regressions. Use synthetic data, private test destinations, and an external driver throughout. Do not qualify a host by risking a developer's ordinary credentials or filesystem.

Each deciding spike states in advance the result that would change the plan:

| If | Then |
|---|---|
| S05/S07 cannot establish completion-stage evidence for an effect family | Remove that family from `observed-native` claims or deny the operation in the primary boundary. Do not ship the row as covered. *Applied by S07 (§14.12) to mapped-write content and to stream and connected-UDP destinations. Not applied by S05 (§14.16) to completed writes, IPv4 UDP sends (connected or not, as sent, to the destination in the datagram's headers), cgroup moves through `cgroup.procs`, or a registered broker's ledger writes. The resulting claim, denial and exclusion lists are in §14.17.* |
| S06 shows false attribution that kernel-provided identities (§8.2) cannot remove | Stop `observed-native`; ship `native` and `hostile` only. *Not applied: S06 found none (§14.13, §14.17).* |
| S09 shows a workload can alter or silence the observer from inside its own identity | That threat requires the hostile backend; narrow the `observed-native` claim accordingly. *Applied (§14.15, §14.17): `observed-native` requires the installed service with separate identities and the BPF guard; rootless observation makes no protection claim.* |
| Reduced S16 cannot keep a guest useful without host-shared writable storage | Re-evaluate the VMM choice before investing in images and brokers. *Not applied (§14.18): read-only images, a vsock export and a filtered TAP kept the guest useful; Firecracker stays the candidate.* |

A spike is an experiment that settles a design question by running something. It is throwaway code, and it comes before the design is fixed, not after. Keep what lets a reader trust and repeat it: the script, the kernel and tool versions it ran on, what was observed against independent ground truth, a classification (`measured`, `simulation`, `unavailable`, or `inconclusive`), and the decision it led to. When the feature is built, the spike's check becomes one of its tests and the script goes. Missing prerequisites fail required gates. The driver must remain outside the tested boundary and reserve capacity to record failure.

### S01 — Reconcile source and enumerate execution paths

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

**Question:** What does the actual current Ward/Playpen tree do, including unpushed changes?

Record revisions, dirty state, repository instructions, build configuration, `cargo metadata`, and all spawn/exec/pre-exec/sandbox/broker/fallback references. Inventory binaries, fixtures, environment overrides, feature flags, test fakes, and persisted report readers. Compare the inspected revisions in §3 to the on-machine trees.

**Exit:** a checked call-site manifest and ownership map; every protected workload has a migration destination. Do not remove enforcement while an unclassified launch path remains.

### S02 — Linux feature and privilege matrix

**Question:** Which concrete hosts can implement each required profile?

Probe user/PID/mount/network/IPC namespaces, seccomp and synchronization, Landlock rights/scopes, `openat2`, pidfds, atomic cgroup placement, cgroup controllers, BPF attachments/helpers/BTF, LSM stacking, lockdown policy, KVM, network configuration, and supported filesystem semantics. Fix the kernel floor in §21 first; it decides which hosts are worth probing. Then include x86_64 and aarch64, two distribution families whose shipped kernels meet the floor, enabled/disabled user namespaces (including distributions that restrict unprivileged user namespaces through AppArmor), and rootless delegated versus installed-service cases.

The floor is not a free choice, and it need not be one number. Playpen's default mode already requires Landlock ABI 9, first shipped in Linux 7.1, and VSOCK `local` mode requires 7.0 [P7]. On 2026-11-28 the newest longterm kernel was 6.18, 7.2 was end-of-life upstream, 7.3 was the only maintained release at or above 7.1, and 7.4 was at its fourth release candidate [L26]; by the usual calendar 7.4 is the year's last release and the likely next longterm series, so do not plan on 7.3 being maintained for long. The product therefore already runs only on distributions that track current stable kernels. Two positions are defensible, and they lead to different launchers. **One floor at 7.3** uses what that kernel provides everywhere: all-thread Landlock enforcement, pidfd identity and exit information, namespace IDs, per-task io_uring restrictions, kill-on-supervisor-death clone flags, Landlock UDP rights and trace events, and ID-mapped overlay mounts, which are what let a separate workload identity use an overlay workspace without privilege (§7.1). **A floor per profile** keeps 7.3 for `native` with an ID-mapped overlay and for `observed-native`, and sets Linux 6.18 for `hostile`, the newest host kernel Firecracker validates and what longterm cloud and CI workers run, and optionally for a `copy`-only `native`. The argument for the lower floor is that the 7.1 requirement exists only because network-only mode leaves the host filesystem mounted and needs Landlock to stop connections to host Unix sockets [P2] [P7]; a profile with a private mount view and a socket-family allowlist (§7.2) has neither exposure, and pidfd exit information, namespace IDs, and pidfds for exited peers are all present in 6.18. Its cost is a second launcher path on a kernel without thread-synchronized Landlock, autokill pidfds, or the empty mount namespace, each needing a qualified fallback, and a network gate requalified without ABI 9. Decide here. Until then §21 records 7.3 as the provisional floor and the per-profile split as the alternative. [L11] [L14] [L17]

**Exit:** machine-readable feature requirements and qualification IDs per profile. A kernel version or successful syscall probe is insufficient; run behavior tests. Reject unsupported combinations with a concrete explanation.

### S03 — Atomic launch and raw-child boundary

**Question:** Can any untrusted instruction run before placement, restrictions, and observation?

Inject failure/death at every launch transition. Test creator-thread death while the process survives, `SIGKILL` of the supervisor with `CLONE_NEWPID | CLONE_PIDFD_AUTOKILL` holding PID 1 plus live grandchildren, `CLONE_EMPTY_MNTNS`/`UNSHARE_EMPTY_MNTNS` rootfs assembly versus `pivot_root`, occupied/replaced FDs, stalled handshakes, lost acknowledgements, exec failure, `clone3` denial, and namespace/mount setup failures. Use a first-instruction sentinel with an external observer to detect premature release. Run Ward's raw-child source/object/consumer/cross-build checks before and after extraction.

**Exit:** no premature untrusted execution, correct startup uncertainty, and verified resource cleanup. Choose the Ward-derived launcher, a mature runtime adapter, or a smaller trusted helper based on this evidence.

### S04 — Filesystem/object authority

**Question:** What authority survives pathname isolation and policy tightening?

Run the supplied Landlock fixture on supported kernels, then test preopened read/write FDs, writable shared mappings, SCM_RIGHTS, `pidfd_getfd`, dirfds, O_PATH misuse, hard links, bind aliases, proc magic links, rename/unlink, overlay copy-up, nested mounts, and filesystem-specific features. Include concurrent source mutation during snapshot/import.

**Exit:** a precise matrix of authority admitted, denied, retained, and observable. Private materialization must prevent unintended aliasing. Do not characterize deliberate inherited capabilities as a kernel vulnerability.

Record which files a working-tree import includes, how nested mount/subvolume boundaries are handled and whether a single source version was established. A coherent-revision request must reject mixed-generation input. A private working copy may report the exact staged manifest under its weaker capture contract. Measure what a workload sees through an overlay when its lower changes, by a rename-over save and by an in-place write, on each supported filesystem; the `unpinned` variant of §7.1 is offered only if the result is bounded staleness.

**Measured 2026-11-30 (bn-3c1): not bounded; `unpinned` is not offered.** An unprivileged overlay was mounted over a lower on ext4 and tmpfs on Linux 7.2.8, and on ext4, btrfs, xfs and tmpfs in a disposable Arch guest on 7.3.6, both plain and through the ID-mapped view the subordinate-ID workload gets. Then the lower was changed at its host path while mounted. All eight combinations gave the same result:

| Change in the lower | What the merged view showed |
|---|---|
| In-place write: unread, after a read, with an fd held, size grown | The new content, at once |
| New file, after the directory was listed | The file, also in a new listing |
| Rename-over save, never read through the view | The new content |
| Rename-over save, after a read | The old content, still at 300 s |
| Delete, after a read | The deleted file, still readable at 300 s |
| Directory renamed | Listed under both names |
| File already copied up | The upper's content |

So the view mixes versions that never existed together, without a time bound. This is how editors save (rename-over), so it is the common case.

Reflink import as the stable lower was measured in the guest. The tree had 20,000 files and 2.96 GB, and the guest disk was backed by host RAM, so the times are lower bounds and the byte counts are the robust figure:

| Filesystem | Reflink copy (`cp -a --reflink=always`) | Full copy |
|---|---|---|
| btrfs | 0.29-0.30 s, 39-41 MB written | 1.9-5.6 s, 3.0 GB written |
| xfs | 0.40-0.46 s, 10-15 MB written | 1.7-1.8 s, 3.0 GB written |

Further results:
- An unprivileged user made the import (FICLONE needs no privilege).
- The copy shares every extent with the source.
- An overlay mount over it took 1-12 ms.
- On 7.2.8 the ID-mapped view was refused (`EINVAL`), as §7.1 records.

**Decision for the first overlay workspace (bn-16s):**
- The lower is the run's own reflink import of the tree, made by the supervisor stage, never the operator's tree. It is stable because nothing outside the run holds a path into it.
- Where the tree's filesystem cannot reflink (ext4, tmpfs, or across filesystems), `overlay` is refused, naming `--workspace-copy`.
- The import costs a walk of the tree's metadata, not its bytes. Its capture semantics are those of `copy`: file by file, from a tree that may be changing.
- Not measured: cloning into a directory owned by the subordinate ID, copy-up cost on a large file, and times on a real disk.

### S05 — Successful-effect observer positive controls

**Question:** Does the observer detect actual unauthorized effects when prevention fails?

Keep `P_authorized` unchanged. In a disposable qualification build, deliberately omit/widen one enforcement control or grant a test-only helper a bounded ability to cause the forbidden effect. Produce a real write to a synthetic outside object, an actual datagram to a test receiver, a cgroup departure and return, and a prohibited broker effect. A separate fixture verifies effects and original subject identity.

**Exit:** the observer detects, attributes, reports, and triggers response for each claimed category, with the original policy rule and evidence stage. A denied attempt, changed policy that now permits the action, replay-only event, or unsuccessful exploit does not pass. Production builds must expose no remotely reachable bypass-enforcement switch.

*Result, 2026-12-05 (§14.16, bn-q77e, three runs):* in a guest with S09's identities and BPF guard, one enforcement control at a time was widened in spike code only, and the workload caused four real effects: a completed write to a synthetic object outside the policy, a UDP datagram to a test receiver by `sendto` and by `send` on a connected socket, a cgroup departure with a write from outside and a return (and a child that stayed out), and a ledger entry the pass broker wrote for a target the pass does not allow. Against the fixture's truth, the observer reported each as a violation of the `P_authorized` rule at its completion hook, attributed to the run by origin and pidfs inode (the broker's to the client it authenticated). It then revoked the run's broker authority, froze the run's cgroup, killed every task of the run by origin, the child outside the cgroup included, and closed the run `violated`. A denied operation, an action that a newer policy generation permitted, an attempt the kernel refused with the control widened (`EFAULT`, `EBUSY`, `ENOSPC`), and five replayed or forged ring records gave no violation, and each such run closed clean except the replay run; each forged record was rejected for its own reason and made the run incomplete. The observer does not see an operation Landlock refuses first: the denied operations left no record at all. Planted observers that counted attempts, admitted every record, judged against `P_compiled`, attributed by cgroup membership or did not respond were each caught. A connected UDP send's destination is established from the datagram's own headers at `ip_send_skb`: they named the receiving port for all 2000 racing sends in each run, each send successful and each datagram received once; the socket's peer at exit, for 51 to 73 %. A boundary request with the longest target and nonce the broker accepts was written whole by the widened broker and reported with its whole target, and refused by the intact one. No Cargo feature, `cfg` or environment variable in `src/` turns a control off. The one option that weakens one, `--without-landlock` (host Unix sockets hidden by mounts only), is the operator's, refused under `--profile native` and shown in the plan and report. `observed-native` keeps the four categories as §14.16 states them. The spike's code and results are in `docs/spikes/s05/`. Still open: IPv6 and corked UDP sends, `CLONE_INTO_CGROUP` departures, a lying broker, and the other cases §14.16 lists.

### S06 — Origin and identity stress

**Question:** Is provenance stable under concurrency and object reuse?

Exercise fork/exec storms within safe limits, threads, `PF_USER_WORKER` (`io-wq`) workers, `CLONE_INTO_CGROUP` initial cgroup recording (comparing the child's cgroup as read in `task_alloc` and in the fork tracepoints), injected `lsm/task_alloc` storage failure, nonleader exec, double-fork/reparent, credential changes, nested PID namespaces, cgroup move-out/reentry, namespace transitions, short-lived processes, PID reuse, and cgroup/namespace identity reuse. Include unrelated control workloads with similar names and numeric IDs at different lifetimes.

**Exit:** zero false attribution and no missing required origin in the corpus. A capacity/identity failure must become a coverage incident, never an unrelated clean task. Quantify maximum supported live lineage and evidence budgets.

*Result, 2026-12-04 (§14.13, bn-229s):* in a corpus of 14,387 tasks and 6,761 marker writes across fork/exec storms, threads, `io_uring` workers, `CLONE_INTO_CGROUP`, non-leader exec, reparenting, credential changes, nested PID namespaces, cgroup moves, namespace transitions, short-lived tasks and PID reuse, beside unenrolled controls with the same names, the origin set at `lsm/task_alloc` gave no false attribution and no missing origin, checked against the driver's truth by pidfs inode; the stored birth and parent birth of all 11,182 run tasks matched the truth's creator, including the tasks whose second stage was skipped, which were checked through their `task_free` incident. PIDs and nsfs inode numbers were reused; pidfs inodes, cgroup IDs and `NS_GET_ID` were not. Injected storage failure refused the fork with `ENOMEM`; so did a full live-lineage map, or, with refusal off, it marked the task incomplete with an incident. The `task_newtask` second stage was skipped for 2 to 4 % of a storm's run tasks by BPF's recursion guard; each skip is counted per program and was reported per task from `lsm/task_free`, and is now a loss condition. `observed-native` continues. The live-lineage map costs 96 bytes an entry, task storage about 350 bytes a task, and a 16 MiB ring took 5.7 to 9.1 million events a second without loss. The spike's code and results are in `docs/spikes/s06/`.

### S07 — Effect semantics and coverage feasibility

**Question:** Which successful effects can the chosen hooks actually establish?

Compare raw syscalls, libc paths, compat ABIs, partial/failed writes, `writev`/`pwritev2`, `truncate`/`ftruncate`/`fallocate`, `splice`/`sendfile`/`copy_file_range`, mapped writes, reads of files outside policy, metadata changes (`unlink`, `rename`, `chmod`, `setxattr`), exec, sockets, and qualified async paths (`io_uring`, AIO) against external fixtures. Measure the cost of host-wide probes on unrelated processes and how hooks fire on a stacked overlay (§8.1, §14.5). Separate open authority from reads, submission from completion, and send from delivery. Test a harmless prohibited write into a cooperative existing host process through each relevant memory/FD channel; later target behavior needs its own causal evidence.

**Exit:** a reviewed `coverage.json` with positive and negative controls for every allowed effect path. If mmap, kernel workers, or another path cannot support the promised claim, narrow the claim/surface or use a stronger boundary. Do not postpone this feasibility question until after writing the product UI.

*Result, 2026-12-04 (§14.12, bn-24im, three rounds):* each tested write, read, metadata, exec and send path, `O_DIRECT`, and each write into another process through `process_vm_writev`, `/proc/PID/mem` and `ptrace` has completion-stage evidence; stores and loads through a mapping, stores into memory shared with another process, and delivery do not. Mapped-write content leaves the `observed-native` claims, and the primary boundary refuses a shared writable mapping outside the run's own filesystems at `mmap_file` and its upgrade from read-only at `file_mprotect` (POSIX shared memory and a `memfd` the run did not create included), and `ptrace_access_check` against any task outside the run; a readable mapping counts as a read (superseded by §14.17: a readable mapping of an out-of-policy file is refused); a send is claimed as sent, not received, with its destination only for unconnected UDP (`sendto`) and Unix datagram sends; a write, buffered or `O_DIRECT`, is claimed as written, not durable, unless an `fsync` or `fdatasync` result on the same file (bound by inode) follows or the descriptor has `O_SYNC` or `O_DSYNC`. A missing program, a missing object identity or a lost record makes coverage incomplete, never clean. Yama refusals are not visible to BPF LSM. The spike's code and results are in `docs/spikes/s07/`. Still open for the exit: an `O_DIRECT` completion outside the submitter, TCP and Unix stream peers, the other paths §14.12 lists as not covered, and review of the tables as `coverage.json`.

### S08 — Loss, restart, and evidence corruption

**Question:** Can missing observation ever produce a clean report?

Force ring reservation failures, map insertion failures, queue/backpressure limits, decoder errors, collector death, disk full, partial records, fsync failures, witness partition, and counter reset/wrap. Test multiple overlapping runs with unattributable loss. Restart collector with maps retained, then loader with maps lost; include a surviving task outside its original cgroup, stale queued events, and ID reuse.

**Exit:** all affected runs retain historical incompleteness, prior independently supported findings remain visible, and the configured isolation action occurs. Recovery must neither invent closure nor launder surviving origins.

*Result, 2026-12-04 (§14.14, bn-253y, three runs):* a minimal sensor, collector and evaluator, with loss counters outside the ring, per-run sequence numbers and a framed, checksummed, fsynced journal per run, were run in a guest through 15 tests. They forced ring reservation failures, failed lineage insertions, a full collector queue, decoder errors from a corrupt and a partial record, recursion misses of the second stage, a counter wrap and reset, a torn journal record and collector death (restarted with the maps kept), a full journal disk, fsync `EIO`, and a loader killed with its maps lost, with a task that left its cgroup and survived, stale queued events and a reused run number. Against independent ground truth, no run that missed an effect or a task was reported clean. Loss that could not be attributed made every open run incomplete. Earlier findings stayed listed in incomplete runs. The collector froze each affected run's cgroup 3 to 9 ms after a trigger write, but not the task that had left it. A planted recovery that took an empty cgroup as closure was rejected, because closure needs the sensor's live count to reach 0 in the run's own epoch. A planted router that ignored the epoch put stale events into the new run 1, which became incomplete. The production rules this sets are in §14.14. Witness partition waits with S21. The spike's code and results are in `docs/spikes/s08/`.

### S09 — Observer and control-plane tamper resistance

**Question:** Can a workload control the observer through shared host identity or a privileged service?

Attempt same-UID signaling, ptrace/process-memory access, FD extraction, socket discovery/transfer, config/report replacement, sensor detach/load, map modification, resource starvation, and new-run admission from an enrolled subject. Use protected, synthetic service data. Test the exact SELinux/AppArmor/other chosen LSM policy; service-unit hardening alone is not a proof.

**Exit:** rootless limitations are explicit, supervised identity separation is demonstrated, every privileged operation is scoped, and an escaped subject cannot obtain a clean operator identity merely by connecting to the daemon.

*Result, 2026-12-04 (§14.15, bn-16m5, three runs after reviews cr-z2v34a, th-1l5jpk and th-pqrt5z):* in a guest with AppArmor and the BPF LSM, 37 attempts and a control ran against an observer, its sensor, its files and its admission socket. They ran under a shared operator UID with Yama 0 and 1 and with a non-dumpable observer, under the shared UID with only the AppArmor policy or only a BPF LSM guard, and under supervised identity separation with and without both policies. Ground truth came from a driver outside the workload. Under the shared UID the workload killed, stopped, froze and traced the observer, read and wrote its memory, and rewrote its config, reports and journal. Through the pinned maps it silenced the sensor, so that a run closed complete with a write missing. It also deleted its own origin record, and then the admission service admitted it as a clean operator run. Yama 1 left the journal open to `/proc/PID/fd`. The AppArmor path policy did not cover `BPF_OBJ_GET`. With separate UIDs every attempt failed, with or without the policies. In the proposed arrangement each attempt was blocked by the identity and by the guard, AppArmor or both. Only the socket's existence was visible. The full admission service refused enrolled, forged, passed-socket and exited senders, and a connection that an operator had passed on after a malformed frame; the planted services showed that each of its checks is needed. Under a 10 s connection flood the operator's own socket, which the workload's UID cannot reach, admitted all 5 operator requests within 210 ms in B and Bid, while a service with one shared pool and no deadline denied all of them. With 24 operator connections passed into the run and held idle or with valid frames, the operator's pool, which evicts the oldest connection without a frame, admitted all 5 operator requests within 382 ms, and refused the workload's own frames; a pool with a per-UID cap refused every operator request. Starvation either kept up or was recorded as loss. With the journal's filesystem full the observer closed every run incomplete and exited non-zero; a planted observer that forgot the failure closed runs complete with writes missing. The decision follows the §15 row: `observed-native` requires the installed service with a separate observer UID and the BPF guard, rootless observation makes no protection claim, and the hostile threat goes to `hostile`. The spike's code and results are in `docs/spikes/s09/`.

### S10 — Broker transactions and delayed effects

**Question:** Can a registered helper produce an unattributed or replayed effect?

Use two concurrent clients and a deterministic fake remote service with an independent effect log. Exercise forged run IDs, transferred connected sockets, sender exit/PID reuse, expired caps, nested delegation, replay, delayed queues, lost replies, cancellation races, and crashes around reservation/send/commit/ack/persistence. Include work that completes after the requester exits.

**Exit:** per-operation identity from `SCM_PIDFD` with `SCM_CREDENTIALS`, never from connection-time credentials, verified after sender exit and reaping and with a passed connected socket on every kernel at the profile's floor; every origin lookup failure refused except `ENOENT` for a sender still live, against an origin map only the service can write; monotonic attenuation, at-most-authorized spending, retained reservations for unknown outcomes, and accurate cancellation/closure. [L18]

### S11 — Network and non-IP channels

**Question:** Do all declared communication capabilities obey enforcement and revocation?

Retain Playpen's IPv4/IPv6 TCP/UDP corpus. Add UDP without connect, preconnected FDs, IPv6/fragment cases, DNS/proxy/redirect/rebinding fixtures, Unix pathname/abstract sockets, VSOCK, netlink, local metadata endpoints, NAT/proxy attribution, and inbound published services. Test revocation of existing flows and effects after namespace/cgroup departure. Use private receivers with packet/application logs.

**Exit:** declared channels match actual channels, denied destinations receive no traffic in prevention tests, and deliberately injected forbidden traffic is independently observed in detection tests. Do not treat packet counters as delivery receipts.

### S12 — Staged runtime restriction

**Question:** Can Ward's post-start deny-exec behavior survive extraction correctly?

Inspect the actual legacy `seccompiler::apply_filter` call and any newer strict bootstraps separately: at the pinned revision the legacy helper installs its filter on the calling thread only, while the strict bootstrap already requests thread synchronization. Create threads before transition; test exec from each, fork/clone after transition, synchronization failure, late threads, and inherited filters. The existing one-path `/bin/true` refusal is insufficient to prove all-thread restriction.

**Exit:** demonstrate a trusted in-process transition or qualified fresh-worker handoff. Bind it to the installed runtime and launch challenge. Test failure between installs, early input release, replayed readiness, and an equal-count filter with different semantics. Require evidence that every supported thread/process is covered before handing over input. A strict runtime with no qualified handoff is unavailable. [W10]

### S13 — Crash helpers, interpreters, and host-service side effects

**Question:** Which host actions happen without ordinary workload ancestry?

On a disposable host, inventory piped crash handlers, binfmt registrations, key upcalls, and any allowed filesystem/service helpers. Use small cooperative crashing/interpreter fixtures and an external host log; do not modify a production machine's global policies. Test origin propagation or explicit broker/helper association, storage limits, and secret exposure.

**Exit:** forbidden helper paths are prevented; authorized helper effects are bounded and identifiable; unsupported native configurations refuse the relevant profile. Cover the three `core_pattern` modes (file, pipe, and `@`/`@@` socket). Verify that a core limit of 1 stops pipe and file dumps and does not stop the kernel's socket connect; that a live `systemd-coredumpd` stores nothing at that limit, and what it records instead; that `observed-native`'s `PF_DUMPCORE` gate blocks socket-mode dumps without a host receiver; that crash reporting reads `PIDFD_INFO_EXIT`; and that the workload cannot undo the control across exec, credential changes, and new threads. [L8] [L9] [L10] [L15]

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

**Reduced S16 (deciding).** Boot; run one real toolchain command from a read-only image; enforce and count one approved and one refused destination outside the guest, with the rules for cut and expiry ahead of the rule that accepts established connections; export one artifact over the control channel; tear down with verified cleanup. Confirm that the VMM cannot remove its TAP device through `TUNSETPERSIST`. Run it on one host where `/dev/kvm` is world-accessible, under a subordinate-ID VMM, and on one where it is restricted to a group (Ubuntu or Debian), where the candidates are a caller-mapped VMM in an empty mount view, a VMM that accepts an inherited KVM descriptor, and device access through the installed service. Qualify a second VMM only if device access or TAP handling binds. Record cold start and workload readiness separately. *Done (§14.18, bn-3ccv): every item met on a world-accessible host (Arch, 7.3.6) and the `/dev/kvm` candidates compared on a group-restricted one (a nested Arch guest with Ubuntu's `0660 root:kvm`; Ubuntu's key fetch failed). The caller-mapped VMM and a service-added ACL work there; Firecracker accepts no inherited KVM descriptor. No second VMM is qualified.*

**Exit:** guest/host trust states remain separate, no host-kernel mount of hostile output, qualified boundary controls and evidence, measured startup/I/O costs. A guest-root test is not proof against VMM or KVM exploitation.

### S17 — Bounded gVisor comparison

**Question:** Does gVisor improve the product enough to justify a backend?

Run the same input/output, compatibility, lifecycle, network, and detection corpus against a pinned runsc configuration. Evaluate Sentry telemetry and its correlation to host processes, filesystem and socket behavior, toolchain/debugger needs, and lack-of-KVM cases. Do not assume bwrap-personality defaults match Playpen's contract.

**Exit:** accept or reject with an explicit workload/assurance/maintenance comparison. Stop the spike after a predetermined corpus and engineering budget; do not maintain a permanent unqualified third backend merely because it exists. [B1] [B2] [B3] [B4]

### S18 — Formal model and compiler differential tests

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

**Question:** Can policy/state-machine defects invalidate the product before kernel concerns arise?

Model launch, enrollment, loss, revocation, uncertain broker commits, resource reuse, and closure with nondeterministic failures. Differentially evaluate normalized policy, compiled expected rules, and observed effects. Inject compiler widening, dropped fields, version confusion, identity reuse, and delayed messages.

**Exit:** documented model assumptions, checked invariants, retained counterexamples, and matching implementation tests. Bounded verification results state bounds. No whole-product formal-verification claim.

### S19 — Ward workload and historical evidence migration

**Question:** Can real Ward behavior retain its requirements and evidence meaning?

Run analyzer, harness/controller, reproduction, Rust patch verification, Python strict runtime, and source-only staged execution through the new client. Include byte-exact streams, timeouts, refusals, source identity, interrupted launches, and incomplete observation. Compare old/new paths in separate runs, not accidental double wrapping. Verify historical witness readers against unchanged fixtures.

Use an independent byte generator and terminal fixture for S19. Exercise separate stdout and stderr, non-UTF-8 data, a fixed large stderr stream, consumer disconnect and a background writer. Record the host reader's maximum buffer occupancy and verify the claimed digest/retention interval and timeout behavior.

**Exit:** Ward rejects inadequate receipts for protected operations, no silent bare-spawn fallback, no reverse Playpen dependency, and historical evidence remains verifiable. Test fake executors are clearly ineligible for production proof promotion.

### S20 — Compatibility and performance envelope

**Question:** What does near-transparent execution cost, and which exceptions are justified?

Measure launch, materialization, runtime, I/O, evidence volume, cleanup, and detection/response separately on small commands, compiler/package builds, test suites, language servers, browsers, scanners, network tools, and multi-process services. Use cold/warm caches and fixed datasets; compare each qualified mode to a documented baseline. Test filesystem and kernel combinations intended for support.

Benchmark one run and the maximum supported number of concurrent runs under the same input corpus. Report end-to-end time to usable output including capture, copy-up, drain and required sync, alongside component timings, peak host-side buffer/storage use and any refused, timed-out or incomplete runs. State the sample count beside every percentile. The short offline launch baseline sets no tail or capacity target for observed runs.

**Exit:** a benchmark test that asserts the launch ceiling of §19.3, and a README list of the workloads that ran and those known not to work, each with its reason. Performance fixes must preserve required coverage; sampling away lifecycle events is not an optimization.

### S21 — Independent witness and trust downgrade

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

**Question:** Which guarantees survive guest, sensor, or host trust loss?

Partition the witness/gateway, replay checkpoints, replace local journals, simulate stolen local sensor identity, and declare a source compromised after records were stored. The witness uses independent credentials/storage; the external effect observer has its own fixture ground truth.

**Exit:** retained acknowledged history, no invented record completeness, fresh epochs, scoped source reclassification, and clear distinction between unchanged bytes and truthful claims. Document the unobservable residual: a compromised source that emits plausible but false records.

### S22 — Release/update and dependency regression

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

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
| ADM-09 | Two concurrent starts for one client operation, lost reply, restart and cancel | At most one workload release. Matching retries resolve to the same run, conflicts and expired retries are refused, and ambiguous release remains visible. |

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
| EVD-07 | Final record dequeued but uncommitted, a hole below the highest sequence, or death between closure and marker removal | Verified closure requires a durable contiguous accounting through each required fence. Reopening cannot turn a missing interval into complete coverage. |

#### Virtualization, artifacts, and consumers

| ID | Fixture | Required result |
|---|---|---|
| VM-01 | Guest root modifies guest telemetry | Guest trust downgrade does not fabricate host observations. |
| VM-02 | Host VMM/helper effect while still in own cgroup | Unauthorized object/effect detected; departure is not required. |
| VM-03 | Malicious guest filesystem/export/control stream | No host-kernel mounting; bounded isolated parsing and declared channels. |
| VM-04 | VMM/broker death and output flood | Host cleanup and coverage/closure correctly reported. |
| VM-05 | Snapshot/restore attempted in initial release | Refused. Later qualification must prevent stale lease/identity resurrection. |
| VM-06 | Routed peer, gateway-local service, helper traffic and two concurrent guest identities | Installed/read-back topology matches the approved paths. Oracles and direction-specific counters distinguish runs and cut/expiry. MMDS is disabled or declared independently. |
| ART-01 | Concurrent mmap/rename during scan/copy/hash | Promotion consumes protected staged bytes. |
| ART-02 | Destination edited; crash partway through batch | Conflict/partial commit preserved with recoverable manifest. |
| ART-03 | Exported hook or host-watched executable | Explicit promotion/provenance; no unsupported “safe code” claim. |
| INT-01 | Ward receives desired-policy JSON instead of receipt | Rejected as execution evidence. |
| INT-02 | Ward protected operation sees incomplete/unavailable result | Refuses promotion; no bare-spawn fallback. |
| INT-03 | Historical Ward witness fixture | Original verification remains valid without rewriting bytes. |
| INT-04 | Two authentic receipts with identical policy and command but different invocation challenges or output subjects | Only the receipt and complete required attachments bound to the consumer's pending invocation satisfy it. Archived original bytes remain independently verifiable. |

### 16.3 Qualification identity

`qualify` prints the version and SHA-256 of the binary it exercised, and of each helper or observer it used. A row that runs source-tree tests is development evidence. It does not count toward an installed package, which is qualified by launching the exact package artifact. A caller's selection of optional tests cannot stand in for a profile's required rows. For an instrumented run, name the components that differ from the distributed build.

Qualification records, validity domains, and cached results are parked ("Parked work" under "Read this first").

## 17. Verification, fuzzing, and operational security

### 17.1 Formal core

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

Keep a finite model of `run_state`, `authorized_policy`, `compiled_policy`, `installed_state`, `origin`, `epoch`, `coverage_gaps`, `grants`, `reservations`, `findings`, and `resources`. Model actors independently: client, constructor, workload, sensor, broker, response controller, witness. Permit reordering, crash, lost messages, retries, reuse, and delayed completion.

Check I01–I18 and these refinements:

- Release implies all required enrollment/enforcement acknowledgements belong to the same run, artifact set, and live epoch.
- Grant intersection is associative/monotonic under the normative policy semantics; failure never widens it.
- Every completed broker operation consumes an authorized reservation; ambiguous completion retains a conservative reservation.
- At each consumable parent budget, committed use plus outstanding and uncertain reservations across its children never exceeds the authorized total. Delegation partitions or shares that credit. Model two siblings that each request six of ten units, then crash, retry and reconcile after one has committed.
- A historical gap is monotonic, while source-trust reclassification can invalidate a derived conclusion without deleting its original record.
- Verified closure implies no unresolved authority in the declared encompassing boundary and reconciled evidence watermarks.

Liveness claims require explicit assumptions about a responsive kernel, scheduler, storage, and remote services. A proof under those assumptions must not become a hard guarantee under kernel compromise or permanent I/O failure. Validate counterexample fixes against the implementation, not just a more convenient model. [V1] [V2]

### 17.2 Fuzz the authority boundaries

Prioritize bounded policy/protocol parsers, canonical encodings, FD-role validation, image/archive intake, byte-path handling, event decoding, correlation logic, state recovery, and report verification. Use structured generators and property-based tests for grants and policy intersection. Preserve crashing/misclassified inputs as regression fixtures.

Differentially compare the independent policy interpreter against every compiler/backend representation, including mutated rules that widen access. Compare observer conclusions with oracle traces containing known outcomes, unknowns, partial effects, reordering, duplication, and source compromise. Unknown should be an explicit value through the pipeline, not a missing optional field accidentally defaulting to false.

Fuzzing and model checks complement native positive controls. They cannot establish that a hook fires for every real operation or that the kernel implements the modeled semantics.

### 17.3 Runtime and supply-chain hygiene

*Parked. "Parked work" under "Read this first" gives the condition that un-parks it.*

Pin security-critical dependencies and build artifacts; verify provenance according to the project's release model. Produce an SBOM and reproducible-build evidence where feasible. Separate source review, build identity, artifact authorization, and actual launched identity. Reproducibility alone does not establish benign source.

Monitor upstream kernel/runtime/observer advisories. The cited runc issues justify regression families for descriptor leakage, mount/proc interactions, and restore plumbing; their absence in a different runtime is not a security proof. Use public historical cases only in disposable qualification workers. [H1] [H2] [H3]

Define a supported update window, emergency disable/refuse mechanism for affected profiles, key rotation, and rollback protection. An old qualification receipt must not keep a known-revoked artifact eligible. Updates during live runs must either preserve a verified compatible observation interval or mark interruption and stop/reconcile those runs.

### 17.4 Incident and privacy operations

The incident report should answer: which policy was approved; what installed boundary was observed; which effect occurred; how it was attributed; what evidence remains trustworthy; what was revoked/terminated; and what remains unresolved. Provide machine-readable timelines plus a short human explanation.

Protect the evidence service from turning into a new secret collection problem. Default to metadata minimization, private access, quotas, and retention; allow explicit sensitive forensic capture with a declared audience. Protect witness credentials outside the workload and preferably outside the host being evaluated.

Automatic response acts only on enrolled handles or preauthorized encompassing workers. A detector must not grant itself arbitrary authority to kill unrelated host processes based on weak correlation.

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
| `crates/ward-adapter/src/lib.rs` | Migrate the stdout framing/queue bounds and replace the post-EOF stderr trim with a bounded byte reader. Preserve cancellation and identity, and distinguish a complete empty stream from truncation, error or drain timeout. |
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
| WP0 — Baseline (parked until WP7) | Current source/call-site/requirement inventory | None | S01; every execution path classified. |
| WP1 — Contract | Common request and refusal semantics; each profile's required qualification rows | Grows with each profile's package | Every claim has a passing test, and every refusal test has a permitted twin that succeeds. |
| WP2 — Feasibility | Native, observation and microVM spikes | None | A decision per §15, recorded in §14. WP3 consumes the native results, WP4 the observation results and WP8 the reduced S16 result. |
| WP3 — Native boundary | Rootless prevention, diagnostics and cleanup | WP2 native results: those in §14, and the spikes §15 lists as still open | The acceptance run below and the slice's required `qualify` rows pass against the installed binary, including the required refusal and cleanup cases. |
| WP4 — Protected service | Identity-separated admission/loader/observer/response, bounded protocol | WP1, WP2 | Same-UID/IPC/tamper and loss tests pass. |
| WP5 — Evidence | Authoritative journal, independent evaluation, health/coverage, verified closure | WP3, WP4 | Actual injected violations detected; missing evidence never clean. |
| WP6 — Capabilities | Credential/service brokers and staged artifact promotion | WP3–WP5 | Transaction, revocation, promotion, delayed-work tests pass. |
| WP7 — Ward migration | Thin client, workload/evidence integration, enforcement deletion | WP0, WP3–WP6 | M0–M6; all production consumers qualified. |
| WP8 — Hostile backend | Pinned microVM vertical slice; host observation where the service is installed | WP1, WP2 (reduced S16), WP3's launcher and network gate. WP4–WP6 only for protected observation and brokers | S16, VM/outer-boundary corpus; threat-specific claims. |
| WP9 — Witness (parked) | Independent checkpoints/gateway and trust-recovery behavior | WP5, WP8 for hostile bundle | S21; partition/replay/source-compromise semantics. |
| WP10 — Linux release | Packaging, diagnostics, compatibility corpus; for `native`, a release binary with its AppArmor profile and an install section (user decision, 2026-12-01; goal bn-14h) | Required preceding packages for shipped profiles | The required rows pass against the installed binary on the tested hosts; install, upgrade and uninstall exercised; independent review of the launch path; the README states what was tested. |
| WP11 — Sessions | Capability groups, persistent services, multi-tool accounting | Qualified command product | Full-session coverage and authority attenuation. |
| WP12 — Other platforms | macOS, then WSL2, optionally native Windows | Linux release and stable conformance contract | Separate platform claims; no inherited qualification. |

WP3 and WP4 can progress in parallel after feasibility; the observer must not be postponed until the launcher is considered finished. WP8 can be developed behind an experimental gate while native Linux is hardened. That does not authorize an unqualified hostile profile. WP7 can migrate individually eligible Ward workflows while stricter workflows remain blocked on their needed profile.

**First shippable slice.** WP3 plus the applicable packaging and qualification work in WP10 can ship rootless prevention. WP4 and WP5 gate protected observation. A preview states exactly what it covers. After the prevention release, promote the VM preview and observed profile as their respective gates pass.

1. Rootless `native`: a private mount view with a declared read-only toolchain closure (§7.1); a per-run subordinate-ID workload identity inside the single user-namespace arrangement of §7.4; Landlock file rights at the floor ABI; a seccomp baseline that includes the socket-family allowlist (§7.2); delegated cgroup limits; kill-on-supervisor-death through a PID namespace whose first process is held by an autokill pidfd (§7.5); crash-handler control (§7.7); `copy` workspaces, and `overlay` over a stable lower (§7.1); a stated output disposition; and the existing network gate. No installed service, no observer, and no broker beyond the existing pass broker, reached over a descriptor connected before release. Its report says `observation: self diagnostics`, records independent effect coverage as `not_assessed`, and claims prevention only.
2. Rootless `hostile` preview: the reduced S16 slice of §11.1, labelled experimental, with outer-boundary network evidence only.
3. `observed-native`: the installed loader and the minimal sensor of §8.7–§8.8, admitted effect class by effect class as `coverage.json` rows pass their positive controls. §14.17 lists the classes, what the primary boundary denies instead, and the privilege model.

**Acceptance for item 1.** On the reference host, `playpen run --profile native --workspace-copy . --net none -- cargo test --offline` runs the tests of the bones workspace to completion, with the same result for every test binary as an unconfined run on an identical copy (the command line is the proposed one of §13.1, plus the grant below). Its dependencies are already present: the cargo registry, and the download cache its ONNX Runtime dependency reads at build time, granted as a further read-only path (§7.1). The test also checks that the toolchain inside is the one outside, because an equal count does not show it (§14.5). Playpen's own integration suites are not the workload: many of them start a sandbox of their own. The host tree is unchanged afterwards. A planted write outside the workspace fails inside the run. Killing the supervisor leaves no process of the run. This run is the slice's demonstration; refusal tests alone do not complete it. `tests/acceptance.rs` is that test; it replaced a shell prototype of the launch sequence (§14.5), deleted in bn-284.

The first `native` release states the output disposition before launch. For a check-only command, private writes can expire at closure while bounded stdout, stderr and status are returned. A request to keep a build product requires a qualified, bounded immutable result with an owner, retrieval reference and retention period. Refuse that request until the handoff exists. Updating the user's existing tree remains a separate WP6 operation.

Everything else follows a slice that someone can run: credential and service brokers, artifact-promotion transactions, the witness, sessions, other platforms, and formal modelling beyond the launch and closure state machines. Scale is the reason. The two Ward crates the plan draws from are about 57,000 lines, 47,500 of them Rust outside the test directory, against about 25,500 lines of Rust in Playpen today, and the plan adds a privileged service, a kernel sensor, a journal, brokers, and a VMM integration on top. Sequence the work so that each addition lands on a released, qualified base.

The critical early decision is **whether the proposed native effect coverage is feasible under an acceptable privilege and overhead budget**. Resolve S05–S09 before investing heavily in cross-platform abstractions, UI, or broad compatibility adapters. S05–S09 have resolved it for `observed-native` (§14.17): completion-stage evidence and response for the claimed families, mapped writes and `io_uring` denied in the primary boundary, loss never reported clean (§14.14), and an installed service with separate identities and a BPF guard. What remains open is the list in §14.17 and the second kernel and real host.

### 19.2 Linux release gates

A profile's required cases are rows in the `qualify` list, and `qualify --profile PROFILE` (bn-378) fails when a required row fails or cannot run. Several §16 rows combine prevention and observed effects. When `observed-native` is built, split their assertions so that an unsupported observation phase cannot skip a mandatory prevention check or be counted as covered. Examples follow.

| Configuration | Selected mandatory assertions |
|---|---|
| Offline `native` command | The first release (user decision, 2026-12-01, bn-7sg) requires the rows that back a sentence the README makes: ADM-01 and ADM-02 for refusal and release, OBJ-01 and OBJ-02 for object prevention, OBJ-03 for inherited descriptors, NET-03 for channel prevention (the system call filter and host Unix sockets), LIFE-01 for bound tasks and cleanup, LIFE-02 for the memory and task ceilings, plus the real offline workload. ADM-03's thread exit, ADM-04 end to end, descriptor passing and mapped memory of OBJ-03, LIFE-02's CPU, descriptor and output pressure, and LIFE-03 are not claimed, and the README says so. Independent effect coverage is `not_assessed`. |
| `observed-native` with a completed file-write claim | The applicable `native` assertions plus a successful-write oracle, OBS-01/02/03 for origin after departure and identity reuse, OBS-04/07/08/09 for loss and restart, OBS-10 and ADM-07 for tamper and admission from the workload (S09), OBS-12 for unrelated subjects, and EVD-01/04/05/07 for the journal, final classification and closure (S08). Every advertised write path needs its own control. The rows run against the installed service (§14.17). ADM-01 and ADM-02 for `observed-native` (bn-1szh): refused before release, with one sentence, without the service, with a listener under the operator's UID, with fewer LSM programs attached than the sensor has, without `bpf` in the LSM list, or when a trust anchor of §14.17 does not hold (an operator-written or link-reached configuration, a writable directory above it, a service UID that is the command's or a subordinate one, a socket root did not make listen); a verdict reached through a symbolic link is not read; and no effect of the command before the service answers `ENROLL` (`tests/guest_observed.rs`, the `refused_before_release_*` and `adm02_*` cases, with `PLAYPEN_TEST_STOP_BEFORE_ENROLL`). They need root in a guest, so `qualify` has no `observed-native` profile yet: its rows run `cargo test` on the host. |
| VM preview with outer transport evidence | `qualify --profile hostile-preview` (bn-3ngg, §14.18): HOST-kvm (no usable `/dev/kvm` means cannot run), NET-01 for IPv4 TCP and UDP (IPv6 `not_assessed`), NET-05 for a stop's and an expiry's cut of an established flow, VM-03 and VM-04 for a hostile channel, a killed VMM and an output flood (bounded, reported, cleaned up), VM-05 for no API socket, snapshot or MMDS, Reduced S16's jail and teardown checks, the receiver's own bounds (S16 C19/C20), a real Python build and test from the image, and PLANTS-refused (the executable under test is no test build), each row but HOST-kvm with a plant that must fail it; the NET and receiver rows against a receiver outside the run. NET-01 refuses an unapproved port, a neighbouring address and the other protocol; the jail row reads one Landlock refusal (a file in the vsock directory) and the `TUNSETPERSIST` refusal from the jail's own check. Guest process attribution is outside this preview. |

These rows illustrate selection and phase splitting. The list for a configuration is its `qualify` rows at release.

A profile ships with its stated claims only when:

- Every required `qualify` row for the profile passes against the installed binary. A required row that fails, cannot run, or is inconclusive blocks release. Report an unclaimed property as `not_assessed`.
- Every protected observation claim has successful-effect, false-attribution and loss controls in addition to prevention tests. `native` requires launch, prevention, resource, compatibility, failure reporting and cleanup evidence. A preview publishes only the specific effects and configurations it has qualified.
- No unresolved critical source, identity, startup, authority, closure, or evidence defect contradicts the contract.
- Installation, upgrade, refusal, crash recovery, uninstall cleanup, and privileged-service boundaries are reviewed and exercised.
- Run a real non-Ward command for each shipping profile. Require a real Ward workload and compatible evidence verification for each Ward workflow advertised as migrated.
- The README states the kernels, distributions and workloads that were tested and what the profile does not cover.
- A reviewer independent of the implementing change has examined the launch path and each privileged interface, identity model and evidence conclusion used by the shipped profile.

“Nail Linux” means this set of claims is repeatably true for the configurations the README says were tested. It does not mean every Linux distribution, kernel, filesystem, device, and arbitrary host configuration is supported.

### 19.3 Performance budget: proposed research targets

These are starting targets for S20, **not measurements or security guarantees**. Revise them openly after baseline data; do not weaken required evidence to meet them. The first slice asserts only the launch ceiling, in one benchmark test. The other rows are targets for the slice that introduces what they measure.

| Metric | Initial target / reporting rule |
|---|---|
| Warm native control-path launch overhead | Baseline: the existing network-only launch of a trivial command on the reference host (Arch x86_64, Linux 7.2.8) measured median 23.7 ms and p95 28.4 ms in the §14.4 run, and median 22.7 ms and p95 28.6 ms over 50 warm launches of a clean offline build of 0.2.0 at the pinned source, against 0.39 ms and 0.61 ms for the bare command (§14.6). These are end-to-end process times. Budget the added confinement against that baseline with a p95 ceiling of 100 ms, excluding explicitly reported input materialization and command runtime, and time native setup, input capture, command, and cleanup separately when judging it. |
| Ordinary CPU-heavy build/test runtime | Investigate median overhead below 5%; report p95 and workload distribution. |
| Syscall/metadata-heavy workload | Measure overhead separately; investigate sustained regressions above 20%. |
| MicroVM readiness | Baseline: about 0.6 to 0.7 s from launch to guest init for a minimal rootless Firecracker guest on the reference host (§14.4), before any image or toolchain work. Measure cold image preparation, boot, warm pool/reset, and workload readiness independently. No assumed millisecond guarantee. |
| Event-to-alert and alert-to-egress-cut | Measure p50/p95/p99 and maximum observed under defined load; report all timeouts/losses. |
| Journal and graph volume | Measure bytes/events per workload and supported retention/concurrency; bounded memory is mandatory. |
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
| Host sensor implementation | Minimal Playpen-owned sensor with inline refusal where hooks allow; Tetragon as the differential reference. S05–S09 support it (§14.17). | BPF LSM availability on each supported distribution; the second kernel and a real host. |
| Supported Linux floor | Provisionally Linux 7.3 for the new profiles: the only maintained kernel that meets the 7.1 requirement the shipped firewall already has, and the first on which the rootless design is complete (§7.1). The alternative is a floor per profile, with Linux 6.18 for `hostile` and for a `copy`-only `native` (S02). Feature probes decide admission; the version is the documented expectation. Expect 7.4 to replace 7.3 as the maintained series. | S02 on the floor kernel, on 6.18, and on the newest stable kernel; the list of distributions that currently meet each; the hostile backend's validated host kernels (§11.1). |
| Filesystem default | Private import (`copy`) for an editable working tree. Overlay over a stable lower where one can be had cheaply (a snapshot or a reflink import) and the identity and filesystem combination is qualified, which for a subordinate-ID workload means Linux 7.3 or later. An authorized immutable version for hostile or reproducible work. Explicit `live` grants. No overlay directly over a live checkout: S04 showed its view unbounded (§15); the overlay's lower is the run's reflink import. | S04/S14/S20, including concurrent ordinary edits, scoped snapshot acquisition, behavior when the lower tree changes, the ID-mapped overlay on a real host, and total time to usable work. |
| Privileged service | Optional installation; mandatory only for host observation, a protected observer identity, and hosts without subordinate IDs or cgroup delegation. Workload identity separation and resource limits do not wait for it. | S09/S10; no claim that rootless is equally observable. |
| Required LSM integration | Separate identity plus the BPF LSM guard (S09, §14.17). AppArmor or SELinux is a second layer where the distribution has it; SELinux is not yet tested. | Target distributions and S02. |
| gVisor | Time-bounded evaluation, no automatic third production backend. | S17. |
| Hostile backend | Minimal Firecracker candidate behind a VMM-neutral backend interface, rootless first, with a second VMM qualified only if `/dev/kvm` access or TAP handling binds on a group-restricted host; isolated worker for the strongest threat. | Full S16; the host-kernel validation gap (7.3.6 tested as a deviation, §14.18); an Ubuntu or Debian host itself; the item-by-item jail comparison of §11.1; operational/compatibility evidence. Reduced S16, group-restricted `/dev/kvm` and `TUNSETPERSIST` confinement: §14.18. |
| Event retention and witness | Local protected journal required for observed runs; independent witness required only by its named profile. | S08/S21, privacy and deployment requirements. |
| Default CLI behavior | Preserve explicit network-only compatibility during rollout; deliberate stronger-default transition later. | Compatibility corpus and versioned release decision. |
| GPU, desktop, shared FS, checkpointing | Outside initial strong profiles. | Separate capability-specific threat model and qualification. |

These are engineering decisions to resolve through the specified experiments, not reasons to block all useful work waiting for more product questions.

## 22. Definition of completion

The first Linux prevention release is complete when the acceptance run of §19.1 passes and every required `native` qualification row passes. The Linux product with protected observation is complete when Playpen also preserves descendant origin, detects qualified effects after departure, distinguishes gaps and trust loss, revokes and accounts for authority, and produces a verifiable receipt.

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
| P11 | [Playpen pass broker](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/broker.rs) | Pinned commit in §3 |
| P12 | [Playpen ruleset compiler](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/ruleset.rs) | Pinned commit in §3 |
| P13 | [Playpen independent ruleset readback](https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/nft_readback.rs) | Pinned commit in §3 |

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
| L18 | [Linux AF_UNIX pidfd credentials (`SO_PEERPIDFD`, `SO_PASSPIDFD`, `SCM_PIDFD`)](https://github.com/torvalds/linux/blob/v7.2/net/unix/af_unix.c) | Linux 7.2; retrieved 2026-11-28 |
| L19 | [Linux TUN/TAP driver ownership and `TUNSETPERSIST`](https://github.com/torvalds/linux/blob/v7.2/drivers/net/tun.c) | Linux 7.2; retrieved 2026-11-28 |
| L20 | [Linux process creation: hook, cgroup, and tracepoint order in `copy_process`](https://github.com/torvalds/linux/blob/v7.2/kernel/fork.c) | Linux 7.2; retrieved 2026-11-28 |
| L21 | [Linux network namespace join rule (`netns_install`)](https://github.com/torvalds/linux/blob/v7.2/net/core/net_namespace.c) | Linux 7.2; retrieved 2026-11-28 |
| L22 | [Linux Landlock filesystem hooks: Unix socket lookup and its coredump exemption](https://github.com/torvalds/linux/blob/v7.2/security/landlock/fs.c) | Linux 7.2; retrieved 2026-11-28 |
| L23 | [systemd 262 release notes: kernel coredump socket receiver](https://github.com/systemd/systemd/blob/v262/NEWS) | systemd 262; retrieved 2026-11-28 |
| L24 | [systemd 262 coredump storage: core-limit check](https://github.com/systemd/systemd/blob/v262/src/coredump/coredump-submit.c) | systemd 262; retrieved 2026-11-28 |
| L25 | [Linux socket options: `SO_PEERPIDFD` for a reaped peer](https://github.com/torvalds/linux/blob/v6.16/net/core/sock.c) | Linux 6.16; retrieved 2026-11-28 |
| L26 | [kernel.org release list](https://www.kernel.org/releases.json) | Upstream; retrieved 2026-11-28 |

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
| O16 | [Linux BPF task-local storage (`BPF_MAP_TYPE_TASK_STORAGE`)](https://docs.kernel.org/bpf/map_task_storage.html) | Upstream; retrieved 2026-11-28 |
| O17 | [Linux BPF task storage implementation: lookup by pidfd](https://github.com/torvalds/linux/blob/v7.2/kernel/bpf/bpf_task_storage.c) | Linux 7.2; retrieved 2026-11-28 |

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
| B13 | [Firecracker production host setup](https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md) | Firecracker 1.18.0; retrieved 2026-11-28 |
| B14 | [systemd build options: `dev-kvm-mode`](https://github.com/systemd/systemd/blob/v262/meson_options.txt) | systemd 262; retrieved 2026-11-28 |
| B15 | [Ubuntu systemd packaging: `/dev/kvm` mode](https://git.launchpad.net/ubuntu/+source/systemd/tree/debian/rules) | Upstream; retrieved 2026-11-28 |
| B16 | [CentOS Stream 10 systemd packaging: `/dev/kvm` mode](https://gitlab.com/redhat/centos-stream/rpms/systemd/-/blob/c10s/systemd.spec) | Upstream; retrieved 2026-11-28 |
| B17 | [Podman `--userns` option: rootless default mapping](https://github.com/containers/podman/blob/main/docs/source/markdown/options/userns.container.md) | Upstream; retrieved 2026-11-28 |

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
[P11]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/broker.rs
[L18]: https://github.com/torvalds/linux/blob/v7.2/net/unix/af_unix.c
[L19]: https://github.com/torvalds/linux/blob/v7.2/drivers/net/tun.c
[O16]: https://docs.kernel.org/bpf/map_task_storage.html
[P12]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/ruleset.rs
[P13]: https://github.com/bobisme/playpen/blob/4ab7426f57b2cbc0896d548d05640e06db90a3cd/src/nft_readback.rs
[L20]: https://github.com/torvalds/linux/blob/v7.2/kernel/fork.c
[L21]: https://github.com/torvalds/linux/blob/v7.2/net/core/net_namespace.c
[L22]: https://github.com/torvalds/linux/blob/v7.2/security/landlock/fs.c
[L23]: https://github.com/systemd/systemd/blob/v262/NEWS
[L24]: https://github.com/systemd/systemd/blob/v262/src/coredump/coredump-submit.c
[L25]: https://github.com/torvalds/linux/blob/v6.16/net/core/sock.c
[L26]: https://www.kernel.org/releases.json
[O17]: https://github.com/torvalds/linux/blob/v7.2/kernel/bpf/bpf_task_storage.c
[B13]: https://github.com/firecracker-microvm/firecracker/blob/v1.18.0/docs/prod-host-setup.md
[B14]: https://github.com/systemd/systemd/blob/v262/meson_options.txt
[B15]: https://git.launchpad.net/ubuntu/+source/systemd/tree/debian/rules
[B16]: https://gitlab.com/redhat/centos-stream/rpms/systemd/-/blob/c10s/systemd.spec
[B17]: https://github.com/containers/podman/blob/main/docs/source/markdown/options/userns.container.md
