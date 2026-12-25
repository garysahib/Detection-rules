# Adopt Wardlattice

Wardlattice currently provides a reusable detection-engineering foundation for the [open autonomous defense platform](../architecture/autonomous-defense-roadmap.md). An optional [experimental defense simulation](../../defense/README.md) demonstrates risk-governed policy decisions without live action. [Enterprise context and exposure triage](../../defense/enterprise-risk.md) demonstrates proactive zero-day/n-day prioritization from pre-normalized, independently controlled snapshots without requiring a particular scanner or SIEM. The [enterprise asset discovery graph](../../defense/asset-discovery.md) accepts synthetic or sanitized normalized inventory exports to reconcile scoped asset and relationship claims before future telemetry assurance. You can adopt only the layers you need: detection content, source contracts, normalized schemas, backend projections, or the test framework. You do not need to use Falcon, OCSF exclusively, Elastic, or Splunk.

## Start here

1. Read the [interoperability architecture](../architecture/interoperability.md) and [quality standard](../detection-quality-standard.md).
2. Choose the integration path:
   - Add a telemetry producer: [source adapter guide](add-a-source.md).
   - Add a SIEM or detection platform: [backend guide](add-a-backend.md).
   - Reuse a detection: browse the [governed catalog](../../catalog/README.md) and inspect its telemetry prerequisites and evidence level.
3. Run the local validation workflow before opening a pull request.
4. Keep local credentials, customer telemetry, and proprietary adapter code outside this repository unless you are authorized to publish them.

## What is portable and what is not

| Layer | Shared here | Adopter-owned |
|---|---|---|
| Detection logic | Sigma rules, metadata, catalog | Local exceptions, tuning, deployment |
| Telemetry source | Adapter contract, mappings, safe fixtures | Collection credentials, agents, pipelines |
| Normalization | Preferred OCSF contracts and version guidance | Local parser/runtime and operational SLOs |
| SIEM backend | Conversion checks, projections, evidence format | SIEM tenant, data model, query execution |
| Defense simulation | Versioned decision contracts, synthetic policy/context/approval fixtures and offline evaluator | Independently authenticated inputs, production enforcement, audit, approval and outcome verification; not implemented here |
| Enterprise exposure context | Scoped inventory/exposure/signal contracts, offline CVE/advisory/zero-day triage and enrichment | Authentic inventory component matching, advisory/KEV/EPSS/CVSS sources, independent contextual approvals, patch validation and mitigation verification |
| Asset discovery | Offline scoped inventory graph, evidence provenance, freshness, configured coverage claims and change comparison | Read-only collectors, authenticated source scope and identity normalization, verified inventory completeness and persistence; live telemetry assurance is future work |
| Runtime validation | Case IDs, expected outcomes, evidence validator | Adapter, test environment, execution provenance |

## Minimum adoption checklist

- [ ] Identify asset inventory sources and expected scopes; preserve missing or stale-source evidence and resolve identity disagreements. Do not treat source-reported coverage as proven completeness.
- [ ] Identify the detections you intend to use and verify required telemetry is collected.
- [ ] Verify every required field's meaning, type, null behavior, and timestamp semantics.
- [ ] Review source coverage gaps, filtering, enrichment, and transformation behavior.
- [ ] Implement and test the backend projection; do not assume conversion alone is sufficient.
- [ ] Run positive and negative cases in a non-production or isolated-lab environment.
- [ ] Record exact product versions, adapter versions, mapping/query digests, and execution references.
- [ ] Review false positives, permissions, scheduling, performance, alert routing, and rollback before production use.

## Evidence and compatibility

Synthetic fixtures establish deterministic expected behavior only. A passing repository CI run does not prove that your source collects the required events or that your SIEM behaves equivalently. Follow the [adopter SIEM conformance contract](../architecture/adopter-siem-conformance.md). Runtime compatibility is a reviewed, version-specific claim—not an automatic result of compilation or evidence-file validation.

## Getting help

Use GitHub Issues for a proposed source adapter, backend, detection, or documentation improvement. Include product/version details, sanitized examples where permitted, expected behavior, known gaps, and the validation you performed. Never include secrets or unredacted production events.
