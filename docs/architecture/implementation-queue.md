# Implementation queue

Proposed sequential engineering PRs; IDs below are roadmap identifiers, not GitHub PR numbers. No implementation or runtime validation is implied. Each PR must build on merged prerequisites, include focused positive/negative tests and document limitations. Existing reference components should be reused.

## Discovery and context

- [ ] W01 — Expanded AWS discovery
- [ ] W02 — Cross-source application identity
- [ ] W03 — Environment context enrichment
- [ ] W04 — Change-driven threat modeling
- [ ] W05 — Application-level coverage intelligence
- [ ] W06 — Unified orchestration

## Behavioral detection platform

- [ ] W07 — Unified YAML behavioral engine
- [ ] W08 — Persistent baseline management
- [ ] W09 — Streaming detection and event-time handling
- [ ] W10 — Behavioral algorithm library
- [ ] W11 — Cross-domain behavioral detectors
- [ ] W12 — OCSF and SIEM interoperability
- [ ] W13 — Threat-model integration
- [ ] W14 — Governed adaptive learning
- [ ] W15 — Scalability and runtime validation

## Agentic MDR

- [ ] W16 — Incident lifecycle and case management
- [ ] W17 — Human and agent participant registry
- [ ] W18 — Agent identity and capability contracts
- [ ] W19 — Alert correlation and incident creation
- [ ] W20 — Automated triage and investigation
- [ ] W21 — Incident evidence graph and timeline
- [ ] W22 — Threat hunting framework
- [ ] W23 — Response playbook engine
- [ ] W24 — Human-agent collaboration and escalation
- [ ] W25 — Configurable autonomy and approval policies
- [ ] W26 — External MDR provider integration
- [ ] W27 — Multi-tenant isolation and delegated access
- [ ] W28 — SOC dashboards and SLA metrics
- [ ] W29 — Incident simulation and response validation
- [ ] W30 — Post-incident learning and threat-model updates

## Open SOC and MDR ecosystem

- [ ] W31 — SOC operating models and ownership
- [ ] W32 — Bring your own LLM and model routing
- [ ] W33 — Agent interoperability: APIs, MCP and A2A
- [ ] W34 — Agent execution security and workload identity
- [ ] W35 — Agent security assurance and adversarial evaluation
- [ ] W36 — Shared responsibility framework
- [ ] W37 — Detection content federation and provenance
- [ ] W38 — Independent MDR provider assurance
- [ ] W39 — Incident and provider portability
- [ ] W40 — SOC economics and FinOps
- [ ] W41 — Continuous SOC evaluation and historical replay
- [ ] W42 — Enterprise deployment, resilience and disaster recovery

## Dependency and acceptance gates

W01–W42 are stable backlog IDs, not assigned PR numbers. Implement tenant isolation (W27), scoped identity (W18), independent approvals (W25) and execution isolation (W34) before enabling external provider access (W26) or live agent actions. Earlier milestones may use synthetic local fixtures only. W17 supports humans and third-party agents; W21 requires evidence provenance and chain of custody; W23 requires versioned dry-run and rollback; W24 requires takeover and shift handover; W28 includes MTTD, MTTR and investigation quality; W29 includes adversarial simulations. Each milestone requires regression tests, explicit limitations and review before merge.

## MDR security requirements

Humans, customer agents and external MDR providers are first-class participants with tenant-scoped identities, explicit case assignment, least privilege, evidence provenance, independent authorization and revocation. Cases support human takeover, escalation, evidence preservation and audit. Agent output and telemetry are untrusted; no agent may authorize itself. Autonomy ranges from observe and recommend to human-approved execution and bounded pre-authorized actions; advanced coordination never bypasses independent policy. High-impact actions require independent approval; stop controls, verification and safe rollback remain mandatory. External providers require tenant isolation, delegated access expiry and cross-tenant negative tests. Integrations are planned, not certified. Baseline promotion remains review-gated.
