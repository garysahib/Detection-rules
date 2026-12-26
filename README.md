# Wardlattice

**Open Autonomous Defense Platform**

*Discover continuously. Understand threats. Detect intelligently. Respond together.*

Wardlattice is an open-source, vendor-neutral, threat-model-centric enterprise defense platform in development. Its vision is to continuously understand what exists in an enterprise, how it changes, what threats matter, whether defenses actually have supporting evidence, and how to respond safely and learn from outcomes.

The expanded vision is an **open agentic security operations platform enabling managed detection and response (MDR)**: human SOC analysts, specialized AI agents and external MDR providers collaborating in a shared incident and evidence workspace. Wardlattice is intended for enterprise SOCs and MSSPs; these MDR capabilities are planned, not an operating managed service. The same platform targets self-managed enterprise SOCs, provider-managed MDR and hybrid operations with explicit shared responsibility.

## Why Wardlattice exists

Enterprises continually introduce applications, infrastructure, identities, dependencies and AI workloads. Security teams often discover them late, lack reliable environmental context, maintain static threat models, and cannot establish whether the right controls and detections cover each asset. Fragmented inventory, telemetry and security products make it difficult to connect a change to its security consequences.

Wardlattice aims to connect these capabilities into one evidence-driven defense loop rather than replace existing SIEM, EDR, cloud or deployment platforms.

## Vision

**Discover → Contextualize → Threat model → Assure → Detect → Investigate → Assess → Respond → Verify → Learn**

- Continuously discover applications and assets from independent sources and reconcile changes into a temporal enterprise knowledge graph.
- Understand identity, ownership, dependencies, data sensitivity, exposure and trust boundaries with explicit provenance and uncertainty.
- Maintain living threat hypotheses and map each to expected controls, telemetry and detection coverage.
- Prioritize zero-day and known vulnerability exposures, behavioral anomalies and visibility gaps in environmental context.
- Enable proportionate, independently authorized defense actions with verification, emergency stop and reviewed feedback.
- Remain vendor-neutral through portable Sigma detections, OCSF normalization, extensible adapters and model-agnostic reasoning.

- Support portable behavioral analytics across endpoint, identity, network, cloud, application, database and AI telemetry.
- Enable human analysts, specialized triage, investigation, hunting, response and recovery agents, and delegated MDR providers to collaborate with human takeover and explicit escalation.
- Support tenant-scoped case ownership, evidence timelines, configurable autonomy, independently enforced permissions and audited response.

AI may assist reasoning and propose actions; it must never control the enforcement boundary that governs its own permissions.

## Architecture at a glance

The following diagram describes the **target architecture**, including implemented reference components and planned production integrations. It is not a claim of live deployment or complete end-to-end automation.

![Wardlattice target architecture: continuous discovery, living threat models, open agentic SOC, adversarial validation, independent enforcement and reviewed learning](docs/architecture/wardlattice-architecture-v4.svg)

[Editable Mermaid source](docs/architecture/wardlattice-architecture.mmd)

Every observed enterprise change should trigger a review of its security implications. Missing or conflicting evidence remains explicit; the reasoning layer cannot authorize its own actions. Feedback is review-gated, not automatic policy or baseline promotion.

## Agentic MDR (target architecture)

Shared incident cases connect alerts to assets, living threat hypotheses, evidence, investigation tasks, human decisions and response outcomes. Enterprises may bring their own agents, models, SIEMs and MDR providers through planned portable APIs and adapters. Autonomy ranges from observation and recommendation to independently approved execution and bounded pre-authorized actions. Human takeover, tenant isolation, least privilege, independent approval, emergency stop and verification are mandatory design requirements. No agent may grant itself permissions. External MDR access must be scoped, revocable and audited.

## Open SOC ecosystem (planned)

Support bring-your-own agents and LLMs, portable APIs, MCP and A2A interoperability, isolated execution and independently enforced workload identity. Support federated detection content, portable incident evidence, shared responsibility policies, provider assurance, SOC economics and continuous evaluation. Wardlattice integrates existing SIEM, EDR, cloud, identity and network platforms rather than replacing their data planes. External providers and live agents remain disabled until tenant isolation, authorization, execution security and independent approval gates are validated.

## Continuous adversarial validation (planned)

Extend existing vulnerability intelligence and asset correlation with independently acquired exploitability evidence and runtime applicability. Threat-model-driven red-team agents coordinate approved isolated simulations; purple-team workflows correlate simulation evidence with telemetry, detection and control coverage. Independent verification and reviewed learning feed results back into the living threat model. Existing CVE/KEV/EPSS/SBOM/VEX, graph, approval, execution, verification and learning contracts are reused rather than duplicated. AI red teaming is part of the existing agent security assurance milestone. Default to synthetic fixtures and isolated authorized labs; no autonomous production exploitation or self-expanded scope. These are planned capabilities, not claims of live testing or verified exploitability.

## What is implemented today

The repository contains executable reference implementations and experimental components, not a production-validated autonomous defense service.

| Capability | Implemented scope |
| --- | --- |
| Detection engineering | Sigma catalog, OCSF-oriented adapters, Elastic and Splunk backend references, synthetic replay and conformance checks |
| Behavioral analytics | Linux command frequency, Windows process lineage, identity sequences, cloud API and AI-agent behavior references |
| Continuous discovery | Scoped EC2, Kubernetes and GitHub metadata collectors; bounded local collection runtime |
| Change intelligence | Signed GitHub webhook intake and reconciliation, Argo CD deployment changes, Terraform plan and drift intake |
| AWS environment signals | Independently selectable ACK and direct AWS collectors for VPCs and general-purpose S3 buckets, with scoped comparison |
| Enterprise knowledge graph | Temporal asset sightings, directed relationships, environmental context and trust-boundary claims |
| Living threat models | Deterministic STRIDE-style hypotheses, scoped control and telemetry requirements, explicit detection mappings |
| Security assurance | Asset-specific telemetry profiles, receipt-based assurance, catalog coverage and vulnerability exposure correlation |
| Continuous risk review | Evidence-based temporal comparisons and bounded reported flow/dependency review paths |
| Governed response | Signed approval gateway, local execution and repair intents, independent local outcome verification and compensating withdrawal |
| Governed learning | Offline baseline evaluation, drift review, adjudicated feedback and manual replay nominations |

The latest AWS environment change ([PR #53](https://github.com/garysahib/wardlattice/pull/53)) reports 489 passing local tests using synthetic provider clients. This is historical test evidence, not a fresh test run or proof of live integration, production coverage or remediation efficacy.

## Next implementation milestones

The following roadmap is proposed, not delivered:

1. Expand AWS resource discovery beyond the initial VPC and S3 scope.
2. Correlate source repositories, deployment declarations and runtime assets into application identities.
3. Expand enterprise context enrichment and cross-source reconciliation.
4. Connect observed changes to incremental threat-model reassessment.
5. Strengthen application-level control, telemetry and detection gap intelligence.
6. Integrate these capabilities into a unified continuous security orchestration workflow.

The subsequent behavioral analytics and agentic MDR workstreams are tracked in the [ordered implementation queue](docs/architecture/implementation-queue.md). All 49 milestones are proposed; no engineering PRs are implied by their roadmap IDs.

Production readiness additionally requires real provider and SIEM validation, independent identity and approval service integration, operational isolation, independently controlled audit, and validated production actuators. Missing or stale evidence must never be interpreted as safety.

See the [autonomous defense vision and roadmap](docs/architecture/autonomous-defense-roadmap.md).

Formerly known as Detection-rules; existing detection IDs, paths, schemas, evidence contracts, and Apache 2.0 license are retained.


[Adopt this project](docs/adoption/README.md) · [Entra ID audit mapping](docs/adoption/entra-id-identity-audit-mapping.md) · [CloudTrail event fidelity](docs/adoption/aws-cloudtrail-event-fidelity.md) · [Add a source](docs/adoption/add-a-source.md) · [Add a backend](docs/adoption/add-a-backend.md) · [Architecture](docs/architecture/README.md) · [Interoperability](docs/architecture/interoperability.md) · [Backend conformance](docs/architecture/backend-conformance.md) · [Adopter SIEM testing](docs/architecture/adopter-siem-conformance.md) · [Detection catalog](catalog/README.md) · [Cross-domain detection starter pack](docs/detection-packs/cross-domain-starter-pack.md) · [Detection quality coverage phase 1](docs/detection-packs/detection-quality-coverage-phase1.md) · [Identity, cloud, and endpoint coverage phase 2](docs/detection-packs/identity-cloud-endpoint-phase2.md) · [Real telemetry fidelity](docs/detection-packs/real-telemetry-fidelity-phase1.md) · [Quality and evidence standard](docs/detection-quality-standard.md) · [Detection testing](docs/detection-testing.md) · [Contributing](CONTRIBUTING.md) · [License](LICENSE)

## The defense loop (target architecture)

**Discover → Assure telemetry → Observe → Learn → Detect → Assess → Respond → Verify → Improve**

- Continuously reconcile enterprise assets across independent sources; surface newly observed assets, missing inventory and uncertain relationships.
- Establish which security signals each asset should produce; verify actual delivery, freshness, quality and detection prerequisites. Never equate missing data with safety.
- Collect and normalize evidence across enterprise telemetry sources; preserve provenance and coverage limits.
- Learn approved behavioral baselines and detect abnormal or policy-violating activity.
- Assess threat risk separately from the operational risk of a proposed defense action.
- Execute only explicitly authorized, bounded, low-impact actions automatically; require independent human approval for high-risk changes and deny prohibited actions.
- Verify outcomes, audit every decision, roll back when safe and appropriate, and feed reviewed outcomes into future improvements.

The AI or analytics layer may propose actions, but it must never authorize its own permissions or bypass the independent policy enforcement boundary.

## Enterprise asset discovery and telemetry assurance

The offline [asset discovery graph](defense/asset-discovery.md) reconciles exact, tenant-scoped identities and directed relationships from independently acquired normalized inventory exports. It preserves source provenance, separates current and stale sightings, reports coverage claims and conflicts, and compares snapshots without treating missing assets as retired. [Read-only inventory export adapters](defense/inventory-adapters.md) normalize sanitized EC2, Kubernetes and generic inventory projections with independent scope bindings and pagination checks. [Asset-specific telemetry profiles](defense/telemetry-profiles.md) derive expected periodic and event-driven security signals, required fields and conditional requirements from the reconciled graph. [Telemetry assurance](defense/telemetry-assurance.md) assesses independently supplied, scoped observation-window receipts for reported delivery, quality, freshness and unknown evidence. [Asset coverage mapping](defense/asset-coverage.md) joins exact asset-scoped telemetry prerequisites to real catalog IDs and independently bound zero-day/n-day exposure triage. [Governed visibility repair](defense/visibility-remediation.md) derives typed, risk-gated simulation proposals from inventory and assurance gaps, requires scoped independent approvals for collection/mapping changes, and assesses later source receipts without claiming causal remediation. The [continuous collection intake runtime](defense/collection-runtime.md) polls locally produced sanitized cycles with bounded age and a transactional, idempotent ledger. The [temporal enterprise graph](defense/temporal-graph.md) preserves retained first/last sightings, status transitions, unresolved missing assets and as-of freshness. [Live-capable read-only inventory collectors](defense/live-inventory.md) implement scoped EC2 and Kubernetes API projections with mocked conformance, no real environment tested. [Environmental context and trust boundaries](defense/environment-context.md) enrich graph assets and directed flow claims with independently attributed zone, data, authentication, authorization and privilege properties while preserving uncertainty. The [living threat-model compiler](defense/threat-model.md) derives stable, evidence-bound STRIDE-style threat hypotheses and explicit control/signal requirements. [Threat-centric coverage](defense/threat-coverage.md) associates exact threat hypotheses with scoped control-test claims, expected signal delivery and reviewed catalog/detection mappings. [Continuous risk review](defense/continuous-risk.md) compares recomputed threat and exposure evidence and produces bounded reported flow and dependency-impact review paths. The [signed approval gateway](defense/signed-approval.md) verifies challenge-bound independently signed identity and approver assertions, expiry, signer scope and one-time acceptance before a simulated high-risk decision. [Controlled local execution](defense/controlled-execution.md) recomputes decisions, re-verifies signed approvals and commits scoped review markers or repair intents under independent policy, idempotency, rate and stop gates. It does not mutate production. [Independent outcome verification and compensating withdrawal](defense/outcome-verification.md) read back committed local effects, evaluate later scoped signals without asserting causal remediation and authorize local withdrawal via a separately pinned signed policy. [Continuous governed learning feedback](defense/continuous-learning.md) recomputes temporal risk changes and independently read local outcomes into review-only candidates; a separate signed adjudication gate can nominate manual held-out replay without generating training labels or promoting controls. The [GitHub repository inventory connector](defense/github-inventory.md) adds a read-only installation-scoped GitHub Cloud collector with metadata-only credentials, stable repository identities, attributable metadata, temporal changes, and repository-specific signal/threat review. It does not inspect code or establish application deployment.

[GitHub change monitoring](defense/github-changes.md) queues authenticated repository, push and pull request events and reconciles inventory and missed delivery summaries. [Argo CD and Terraform changes](defense/deployment-changes.md) flag deployment state changes, infrastructure plans and resource drift for review. [ACK and AWS environment monitoring](defense/aws-environment.md) compares controller settings with direct VPC and S3 observations and exports scoped inventory. Real IdP integration, additional collectors, validated detection runtime and production remediation remain planned.

## Governed defense simulation (experimental)

The first offline defense decision engine evaluates scoped proposals against separately controlled policy, evidence, asset context and approval records. It separates threat risk from action-impact risk, requires independent approval for medium/high/critical action risk, and never authorizes or performs live changes. [Run the synthetic examples and inspect the security boundaries](defense/README.md).

## Enterprise context and zero-day / n-day exposure triage (experimental)

Proactively prioritize scoped component exposures, including suspected zero-days without an assigned CVE, published CVEs/advisories, patch availability, CVSS, EPSS and known-exploitation evidence. The offline [enterprise risk reference](defense/enterprise-risk.md) correlates scoped signals and raises action-impact risk for critical/privileged targets and dependencies while retaining the independent simulation-only policy boundary. The [vulnerability intelligence adapters](defense/vulnerability-intelligence.md) ingest independently acquired CycloneDX, advisory, CISA KEV, FIRST EPSS and OpenVEX exports, correlate exact package versions and compare exposure snapshots. No live network collection, vulnerability scanning, patching or production risk calibration is implemented.

## Governed response laboratory (experimental)

The [lab response reference](defense/lab-response.md) executes typed actions only against synthetic local state, after recomputing the enterprise decision and applying independently supplied lab controls. It includes persistent idempotency, approval gating, emergency stop, rate limiting, read-only outcome verification, separately approved rollback, and a tamper-evident local journal with external checkpoint support. No real actuator, independently authenticated approval service, or independent audit sink is implemented.

## Governed adaptive learning (experimental)

The [adaptive learning reference](defense/adaptive-learning.md) fits separate champion and candidate count baselines, evaluates them on independently reviewed held-out windows, detects drift, and gates recommendations against error and distribution changes. It never automatically promotes a baseline or changes policy.

## Optional model-assisted security reasoning

The [model-agnostic reasoning interface](defense/security-reasoning.md) independently recomputes minimized learning or exposure facts and validates model selections against grounded review codes. Offline replay works without a model; optional loopback chat inference requires an adopter-managed local server. Models never authorize execution.

## Model-assisted defense drafts (experimental)

The [review draft compiler](defense/review-candidates.md) generates typed behavioral count-window candidates from gated independent learning metrics and maps grounded mitigation suggestions to independently triaged exposures. It cannot deploy rules, choose arbitrary thresholds or authorize changes.

## Governed feedback and baseline promotion (experimental)

The [learning registry](defense/learning-registry.md) records independently reviewed promotion and rollback of offline baseline pointers, checks exact evidence and approval bindings, prevents reuse of consumed holdout windows and accepts adjudicated verified synthetic response feedback without automatically creating training records. No production model deployment or weight training is performed.

## Core model (implemented foundation)

- **Sigma** is the preferred portable source for event-pattern detections; **behavioral detectors** handle stateful baselines, frequency analysis, and sequences.
- **OCSF** is the preferred normalized event model, not a mandatory source wire format.
- **Source adapters** onboard producer telemetry and preserve raw evidence, provenance, and coverage semantics.
- **SIEM backends** provide normalized field projections, compilation checks, and controlled deployment guidance for platform-specific engines.
- **The governed detection catalog** tracks ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility independently of rule logic.
- **Backend-native detections** are supported when portable Sigma cannot express the required semantics.

## Stateful behavioral analytics

Behavioral detections are first-class catalog entries alongside Sigma. The initial offline Linux command-frequency reference engine consumes normalized process-execution events, uses separate training and evaluation datasets, and emits privacy-minimized findings. Additional experimental detectors cover Windows process lineage, identity sequences, cloud API activity, and AI-agent tool behavior. See the [behavioral detection architecture](docs/architecture/behavioral-detections.md) and [framework guide](behavioral/README.md).

## Quality over rule count

Every detection is expected to document its hypothesis, telemetry prerequisites, required field semantics, positive and negative evidence, false-positive guidance, lifecycle, and backend limitations. Synthetic fixtures prove deterministic logic only; they do not prove production telemetry coverage or live SIEM compatibility. CI checks repository consistency, not runtime enforcement.

## Reference implementations

The initial reference path is CrowdStrike Falcon → OCSF → ECS compatibility projection → Elastic Security 9.5. AWS CloudTrail management API activity provides a second source example, and Splunk CIM provides a second backend reference. These examples are not platform dependencies and do not imply production validation.

## License

Original project contributions are licensed under the [Apache License 2.0](LICENSE). Third-party rules, datasets, schemas, trademarks, and other imported materials may be subject to separate terms; their provenance and applicable license must be reviewed and retained. Do not assume this repository's license overrides upstream terms.

See [interoperability architecture](docs/architecture/interoperability.md), [backend conformance](docs/architecture/backend-conformance.md), [source adapter guidance](sources/README.md), and the [contribution guide](CONTRIBUTING.md).

## Behavioral detection packs

- [Cross-domain behavioral starter pack](docs/detection-packs/cross-domain-behavioral-starter-pack.md) — experimental Windows, identity, cloud, and AI-agent behavioral examples.
