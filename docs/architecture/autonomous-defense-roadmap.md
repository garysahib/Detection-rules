# Wardlattice: autonomous defense vision and roadmap

**Status: detection foundation, experimental simulation-only defense contracts, contextual exposure risk, offline intelligence correlation, an executable synthetic response lab and an offline asset discovery graph; later stages are design direction, not production readiness claims.**

Wardlattice aims to be an open autonomous defense platform capable of continuous, evidence-driven improvement, detection, and proportionate remediation across diverse enterprise environments. It is not intended to replace an organization's SIEM, EDR, identity provider, network controls, or change-management systems; it should integrate with them through explicit, independently governed contracts.

## Foundational problem: know what we defend

Enterprises continuously create applications, services, cloud infrastructure, identities, workloads and AI systems. Inventory and telemetry coverage often lag deployment. Wardlattice's target architecture first reconciles independently obtained inventory, then establishes the security signals each asset needs and checks whether those signals actually arrive with usable semantics. A blind spot is a finding for review, not evidence of safety. The existing detection, vulnerability, risk, learning and response layers become downstream consumers of verified context; do not authorize changes from a discovery claim alone.

## Target defense loop

1. **Discover:** reconcile inventory across cloud, Kubernetes, DNS/network, deployment, identity and AI sources; preserve uncertainty and history.
2. **Assure telemetry:** define expected signals per asset, independently verify delivery/quality/freshness and map gaps to detection prerequisites.
3. **Observe:** ingest events through source adapters, normalize where appropriate, and preserve provenance, collection coverage, and evidence references.
4. **Learn:** build scoped behavioral baselines from approved, representative inputs; evaluate candidate changes against separate datasets.
5. **Detect:** combine portable Sigma detections, behavioral analytics, and backend-native signals; retain the rationale, uncertainty, and evidence.
6. **Assess:** determine threat risk and the separate operational risk of proposed actions, considering asset criticality, identity privilege, confidence, scope, blast radius, reversibility, and missing context.
7. **Respond:** recommend or execute only approved actions through a separately controlled authorization and execution boundary. Require human approval for high-risk actions. Deny prohibited or unverifiable actions.
8. **Verify:** independently check the intended state change and collateral impact; record the result, escalate failures, and use an explicitly authorized rollback if appropriate.
9. **Improve:** use reviewed outcomes to propose changes to detections, baselines, and response policies. Never automatically promote untrusted feedback to security policy.

## Architecture principles

- **Visibility before autonomy.** Inventory is never assumed complete; source claims, stale records, missing slices and conflicting attributes remain distinguishable. Verify telemetry independently before relying on detection or corrective action.
- **Interoperability by design.** Sigma and OCSF are preferred, not mandatory for every source or backend. Adapters keep producer, normalized event, and enforcement-platform contracts independent.
- **Independent enforcement.** An AI or detection component may propose an action but cannot grant itself permissions, approve its own proposal, alter its policy boundary, or disable auditing. A deterministic policy decision point must evaluate each request, with a separate least-privilege executor enforcing that decision.
- **Risk-proportionate autonomy.** Threat severity is not permission to act. A severe threat may justify an immediate investigation but not an unapproved high-impact action. An explicit policy must classify both the proposed action and its target; unknown or stale context must fail closed for state-changing actions.
- **Human authority.** High-risk changes require authenticated, accountable approval bound to the exact action, scope, policy version, and expiry. Approval cannot override a hard prohibition; a materially changed proposal requires reevaluation and, if necessary, fresh approval.
- **Safe execution.** Default to simulation, then allowlisted and tightly scoped automation only after evidence and policy gates. Enforce least privilege, rate and scope limits, expiry, idempotency, and independent emergency stop controls. No real action is authorized by a repository CI result.
- **Learning integrity.** Treat telemetry, model output, retrieved content, and feedback as potentially adversarial. Separate training and evaluation; quarantine suspect inputs; version baseline candidates and evaluate them before controlled promotion. Keep rollback and regression tests for detection and policy changes.
- **Accountability and recovery.** Record evidence, risk rationale, policy decisions, approval, execution status, outcome verification, and rollback in independently controlled audit storage. The executor must not be able to erase the evidence or falsely claim successful recovery.
- **Evidence over marketing.** Clearly distinguish a schema check, deterministic fixture replay, target-platform runtime conformance, isolated operational pilot, and production authorization. None automatically proves the next.

## Response governance model (target architecture)

| Policy outcome | Meaning | Illustrative behavior |
|---|---|---|
| Observe or recommend | No state-changing authorization | Record findings; recommend investigation or an action. |
| Simulate | Evaluate a proposed change without invoking a production actuator | Produce a dry-run plan, expected impact, and verification criteria. |
| Auto-execute | Explicit allowlist, low operational risk, verified context and bounded scope | Execute a previously authorized, reversible action through a constrained adapter; independently verify. |
| Approval required | High operational risk or action category requiring human authorization | Pause and present exact scope, evidence, impact, rollback plan and expiry to an authorized human. |
| Deny | Prohibited action, missing prerequisite, invalid approval, or unavailable authorization | No execution; preserve evidence and escalate when appropriate. |

Actual policies and risk thresholds are adopted and validated by each organization. These examples are not universal approvals, implementation claims, or instructions to modify real systems.

## Delivery roadmap

| Stage | Intended deliverable | Evidence required to progress |
|---|---|---|
| Foundation (present) | Governed catalog, Sigma rules, source/normalization contracts, backend conformance and offline behavioral detection | Repository validation and synthetic replay; target-SIEM evidence remains adopter-owned. |
| 1. Governed defense contracts (experimental reference) | Versioned findings, risk assessments, action proposals, policy decisions, approval records and execution/verification records; reference policy evaluator and simulation-only executor | Tests for invalid requests, missing evidence, policy denials, missing/expired approvals, changed scope and simulation-only behavior. |
| 2. Context and risk (experimental reference) | Scoped asset and identity context, bounded evidence correlation, separate threat/action risk and proactive zero-day / n-day exposure triage with CVSS, EPSS and KEV reference inputs | Synthetic tests, source/scope/freshness and changed-context approval tests; calibrated enterprise inputs and live intelligence integrations remain future work. |
| 2a. Vulnerability intelligence (experimental reference) | Read-only CycloneDX SBOM, curated vendor advisory, KEV, EPSS and OpenVEX export adapters; exact version matching and snapshot reassessment | Synthetic format, scope, freshness and replay tests; real collectors, complete inventory coverage, upstream format conformance and continuous scheduling remain adopter/future work. |
| 3. Controlled response (experimental synthetic lab) | Typed mock adapter, local persistent idempotency, emergency stop and rate limits, enterprise approval gate, separate readback, approved rollback and tamper-evident local audit | Synthetic transactional and negative-path tests; scoped real credentials, authenticated authorization, independent audit, real adapter/runtime and independent verifier remain future gates before any adopter-authorized pilot. |
| 4. Governed continuous learning (offline candidate evaluation) | Versioned baselines, drift detection, data-quality and poisoning safeguards, candidate evaluation, reviewed promotion and rollback | Regression and adversarial-data tests, provenance, measured false positives/negatives and reviewed promotion evidence. |
| 4b. Governed learning feedback (experimental local registry) | Exact independently reviewed baseline promotion and rollback, chronological holdout consumption, verified synthetic outcome review without automatic training | Local transaction and negative-path tests; authenticated reviewer, independent evidence, continuous collection and production rollout remain future work. |
| 4a. Optional language-model reasoning (experimental) | Provider-neutral advisory selection over minimized independently computed facts; offline replay and optional loopback chat adapter | Grounding, malformed output and mocked transport regression tests; real server/model evaluation and authenticated isolation remain adopter work. |
| 5a. Enterprise asset discovery (experimental offline graph) | Exact tenant-scoped asset identity and relationships, configured source/slice reconciliation, attributed claims and prior-bundle change review | Synthetic contract, scope, freshness, conflict, coverage and non-retirement tests; live collectors, verified completeness and persistent history remain future work. |
| 5b. Inventory connectors (experimental offline projections) | Scoped read-only EC2, Kubernetes and generic export adapters | Synthetic contract, page-chain, count and scope checks. Live collectors, direct API/version compatibility, authenticated completeness and source-specific additional projections remain future work. |
| 5c. Telemetry profiles (experimental offline expectations) | Independent typed signal requirements per asset kind, additive context rules, expected sources, semantic fields, freshness and sample thresholds | Synthetic kind, context, stale and missing-profile tests; adopter-reviewed signal mapping and runtime delivery evidence remain required. |
| 5d. Telemetry assurance (experimental offline receipt assessment) | Recompute expectations; evaluate scoped independently supplied window receipt counts, freshness, fields, periodic versus event-driven observations and missing evidence | Synthetic binding, missing, quality, stale and partial-window tests; authenticated live monitoring, continuous scheduling and real delivery remain future work. |
| 5e. Detection and risk coverage (experimental offline mapping) | Bind exact asset keys to governed detection UUIDs/entry digests, event/field prerequisites and independently supplied enterprise exposure snapshots | Synthetic scoped joins, missing prerequisite, catalog change and exposure-input tests; mapping fidelity, actual target-SIEM execution and authorization remain separate. |
| 5f. Governed visibility remediation (experimental simulation) | Derive typed scope-bound proposals from discovery and assurance gaps, allowlisted review simulation, independent approval for high-risk collection/mapping changes and later receipt assessment | Synthetic policy, expiry, approval-binding, context protection and follow-up tests; real execution, authenticated approvals, audit, rollback and causal verification are future work. |
| 6a. Continuous intake (experimental runtime) | Bounded read-only inbox polling, scoped graph and delivery assessment and transactional local cycle ledger | Synthetic restart, age, replay, missing evidence and capacity tests; authenticated live providers and persistent temporal queries are future work. |
| 6b. Enterprise knowledge graph (experimental local temporal view) | Read-only as-of reconstruction of retained asset/relationship sightings, source provenance, status changes and explicit unresolved absence | Synthetic disappearance/reappearance, freshness, history and digest checks; distributed persistence, retention, authentication and source fidelity remain future work. |
| 6c. Live source connectors (experimental EC2/Kubernetes) | Explicit live-capable read-only EC2 and Kubernetes clients, scope/identity checks and pagination; generic projections for remaining sources | Mock provider tests; real SDK/API compatibility, credentials and environment pilot, identity/DNS/CI/CD/security platform collectors and telemetry delivery collection remain planned. |
| 6d. Context enrichment (experimental offline) | Evidence-bound zone, data, authentication, authorization, privilege and directed flow claims; cross-zone/unknown boundary classification | Synthetic scope, conflict, freshness and unresolved-endpoint tests; actual control effectiveness, live context collection and proof remain future work. |
| 6e. Threat modeling (experimental advisory compiler) | Recomputable STRIDE-style asset and flow hypotheses with stable scenario IDs, contextual evidence and typed control/signal requirements | Synthetic six-category, uncertainty, changed-context and stable-ID tests; control effectiveness, mapping, path and change-risk evidence remain separate. |
| 6f. Threat coverage (experimental evidence mapping) | Map stable scenarios to allowed source/control claims, actual scoped telemetry prerequisite evidence and explicit catalog UUID bindings; missing and conflicting controls remain review | Synthetic claim-binding, stale, absent, contradictory, and mapping tests; real control test authentication and detection effectiveness remain unverified. |
| 6g. Continuous risk (experimental repeatable advisory review) | Recompute threat/coverage and exposure triage, bounded reported flow and reverse dependency paths, compare earlier and later threat reviews without closure inference | Synthetic bounded path, vulnerability, changed and missing evidence tests; actual continuous scheduling, exploitability/reachability, measured impact and calibrated risk remain future work. |
| 6h. Operational autonomy | Adopter-specific risk policies, approval workflow, limited pilots and health monitoring | Verified runtime outcomes, bounded impact, rollback rehearsals, operational owner sign-off and held-out evaluation. |

The asset discovery and telemetry-assurance stages are prioritized before real operational autonomy. Stage order denotes planned work, not an entitlement to automatic deployment. Real-world autonomy must remain opt-in and independently controlled.

## Current foundation

- [Enterprise asset discovery](../../defense/asset-discovery.md): offline reconciliation of normalized inventory claims and relationships, configured source/slice gaps, stale evidence, conflicts and prior-bundle review. Not live collection, authenticated completeness, telemetry assurance or authorization.
- [Detection catalog](../../catalog/README.md) and [detection quality standard](../detection-quality-standard.md).
- [Interoperability architecture](interoperability.md), [telemetry contracts](telemetry-contracts.md), and [adopter-owned SIEM conformance](adopter-siem-conformance.md).
- [Behavioral detection architecture](behavioral-detections.md) and [cross-domain behavioral starter pack](../detection-packs/cross-domain-behavioral-starter-pack.md).
- [Enterprise context and exposure triage](../../defense/enterprise-risk.md): standalone exposure prioritization, scoped vulnerability and source contracts, zero-day suspicion without CVE, disclosed CVE/advisory handling and context-bound response simulation. No live feeds, patching, confirmed zero-day diagnosis or production risk calibration.
- [Vulnerability intelligence and asset correlation](../../defense/vulnerability-intelligence.md): exact component/CVE matching, exported intelligence provenance, partial snapshot reassessment and VEX review without automated closure. No live collectors or scheduler.
- [Governed response laboratory](../../defense/lab-response.md): synthetic typed state transitions, persistent replay protection, role-attributed stop, approval/rollback, separate read-only connection and local hash-chained journal. No production adapter, authenticated roles or independent audit sink.
- [Governed defense simulation](../../defense/README.md): deterministic offline policy decisions, synthetic context and approvals, risk scoring, denial/approval tests, and proposed verification criteria. No live authorization or execution, signature verification, durable audit, or production risk calibration is implemented.

The existing offline behavioral engines use separate training and evaluation data; they do not autonomously learn from production feedback or perform remediation. Existing source adapters and backend examples do not establish production runtime compatibility. New defense functionality should be designed in separate, reviewable changes.
