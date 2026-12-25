# Repository architecture

Organize portable detections by **technology domain → platform/product → detection category**. This repository taxonomy is not a replacement for Sigma `logsource` taxonomy.

- Sigma YAML is the preferred portable source of truth for supported detection logic.
- OCSF is the preferred normalized event contract, but source adapters may document another contract where OCSF coverage or semantics are unsuitable.
- Source adapters and SIEM backends are independent layers.
- The governed detection catalog tracks ownership, lifecycle, telemetry prerequisites, evidence maturity, and backend compatibility; it does not replace Sigma rule logic.
- Elastic EQL, ES|QL, KQL, ECS projections, exceptions, and deployment assets remain under Elastic-specific paths.
- Splunk SPL, CIM projections, app packaging, and deployment guidance remain under `splunk/`.
- Other SIEM backends may query OCSF directly or project into their own data models.
- Atomic detections remain in domain folders; multi-event logic belongs in `correlations/`.
- Version tests and sanitized fixtures alongside the repository.
- CI validates syntax, metadata, catalog integrity, policy, fixture contracts, behavior, and pinned backend compilation independently.
- Generated query artifacts belong in build/deployment output, not hand-authored source folders.

See [vendor-neutral interoperability](interoperability.md), [interoperability testing](interoperability-testing.md), [backend conformance](backend-conformance.md), [adopter SIEM conformance](adopter-siem-conformance.md), [universal telemetry contracts](telemetry-contracts.md), and the [detection catalog](../../catalog/README.md). Deploy through controlled stages with field mapping checks, approvals, enablement verification, and rollback.
