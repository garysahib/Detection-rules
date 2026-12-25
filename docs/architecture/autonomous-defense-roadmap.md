# Wardlattice: autonomous defense vision and roadmap

**Status: detection foundation, experimental simulation-only defense contracts, contextual exposure risk, offline intelligence correlation and an executable synthetic response lab; later stages are design direction, not production readiness claims.**

Wardlattice aims to be an open autonomous defense platform capable of continuous, evidence-driven improvement, detection, and proportionate remediation across diverse enterprise environments. It is not intended to replace an organization's SIEM, EDR, identity provider, network controls, or change-management systems; it should integrate with them through explicit, independently governed contracts.

## Target defense loop

1. **Observe:** ingest events through source adapters, normalize where appropriate, and preserve provenance, collection coverage, and evidence references.
2. **Learn:** build scoped behavioral baselines from approved, representative inputs; evaluate candidate changes against separate datasets.
3. **Detect:** combine portable Sigma detections, behavioral analytics, and backend-native signals; retain the rationale, uncertainty, and evidence.
4. **Assess:** determine threat risk and the separate operational risk of proposed actions, considering asset criticality, identity privilege, confidence, scope, blast radius, reversibility, and missing context.
5. **Respond:** recommend or execute only approved actions through a separately controlled authorization and execution boundary. Require human approval for high-risk actions. Deny prohibited or unverifiable actions.
6. **Verify:** independently check the intended state change and collateral impact; record the result, escalate failures, and use an explicitly authorized rollback if appropriate.
7. **Improve:** use reviewed outcomes to propose changes to detections, baselines, and response policies. Never automatically promote untrusted feedback to security policy.

## Architecture principles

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
| 5. Operational autonomy | Adopter-specific risk policies, approval workflow, limited pilots and health monitoring | Verified runtime outcomes, bounded impact, rollback rehearsals, operational owner sign-off and held-out evaluation. |

Stage order denotes planned work, not an entitlement to automatic deployment. Real-world autonomy must remain opt-in and independently controlled.

## Current foundation

- [Detection catalog](../../catalog/README.md) and [detection quality standard](../detection-quality-standard.md).
- [Interoperability architecture](interoperability.md), [telemetry contracts](telemetry-contracts.md), and [adopter-owned SIEM conformance](adopter-siem-conformance.md).
- [Behavioral detection architecture](behavioral-detections.md) and [cross-domain behavioral starter pack](../detection-packs/cross-domain-behavioral-starter-pack.md).
- [Enterprise context and exposure triage](../../defense/enterprise-risk.md): standalone exposure prioritization, scoped vulnerability and source contracts, zero-day suspicion without CVE, disclosed CVE/advisory handling and context-bound response simulation. No live feeds, patching, confirmed zero-day diagnosis or production risk calibration.
- [Vulnerability intelligence and asset correlation](../../defense/vulnerability-intelligence.md): exact component/CVE matching, exported intelligence provenance, partial snapshot reassessment and VEX review without automated closure. No live collectors or scheduler.
- [Governed response laboratory](../../defense/lab-response.md): synthetic typed state transitions, persistent replay protection, role-attributed stop, approval/rollback, separate read-only connection and local hash-chained journal. No production adapter, authenticated roles or independent audit sink.
- [Governed defense simulation](../../defense/README.md): deterministic offline policy decisions, synthetic context and approvals, risk scoring, denial/approval tests, and proposed verification criteria. No live authorization or execution, signature verification, durable audit, or production risk calibration is implemented.

The existing offline behavioral engines use separate training and evaluation data; they do not autonomously learn from production feedback or perform remediation. Existing source adapters and backend examples do not establish production runtime compatibility. New defense functionality should be designed in separate, reviewable changes.
