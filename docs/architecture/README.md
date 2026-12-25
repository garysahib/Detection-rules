# Wardlattice architecture

The current architecture supports the detection-engineering foundation an experimental [simulation-only defense decision reference](../../defense/README.md), and [enterprise context / exposure triage](../../defense/enterprise-risk.md). See the [autonomous defense vision and roadmap](autonomous-defense-roadmap.md) for planned production response and governed learning layers, which are not yet implemented.

Organize portable detections by **technology domain → platform/product → detection category**. This repository taxonomy is not a replacement for Sigma `logsource` taxonomy.

- Sigma YAML is the preferred portable source for event-pattern detections; stateful behavioral detectors live under `behavioral/`.
- OCSF is the preferred normalized event contract, but source adapters may document another contract where OCSF coverage or semantics are unsuitable.
- Source adapters and SIEM backends are independent layers.
- The governed detection catalog tracks both Sigma and behavioral detector types, ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility.
- Elastic EQL, ES|QL, KQL, ECS projections, exceptions, and deployment assets remain under Elastic-specific paths.
- Splunk SPL, CIM projections, app packaging, and deployment guidance remain under `splunk/`.
- Other SIEM backends may query OCSF directly or project into their own data models.
- Atomic detections remain in domain folders; multi-event logic belongs in `correlations/`.
- Version tests and sanitized fixtures alongside the repository.
- CI validates syntax, metadata, catalog integrity, policy, fixture contracts, behavior, and pinned backend compilation independently.
- Generated query artifacts belong in build/deployment output, not hand-authored source folders.

See [stateful behavioral detections](behavioral-detections.md), [vendor-neutral interoperability](interoperability.md), [interoperability testing](interoperability-testing.md), [backend conformance](backend-conformance.md), [adopter SIEM conformance](adopter-siem-conformance.md), [universal telemetry contracts](telemetry-contracts.md), and the [detection catalog](../../catalog/README.md). Deploy through controlled stages with field mapping checks, approvals, enablement verification, and rollback.
