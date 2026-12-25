# Vendor-neutral detection interoperability

## Design objective

This repository is a reusable detection engineering library, not an Elastic-, Splunk-, or CrowdStrike-specific ruleset. Detection logic, telemetry onboarding, and SIEM deployment are separate concerns.

## Canonical layers

1. **Detection source:** Sigma YAML is the preferred portable source for single-event and supported correlation detections. Repository taxonomy organizes content by technology domain; Sigma `logsource` describes the telemetry required by the rule.
2. **Source adapters:** Each producer integration documents raw event families, collection prerequisites, parsing, field mapping, normalization, loss behavior, and provenance. Adapters may emit OCSF or another explicitly documented normalized contract.
3. **Normalized event contract:** OCSF is the preferred common model because it spans security telemetry domains. It is not a mandatory wire format and must not erase source-native evidence. Retain the original event and producer-specific fields.
4. **SIEM backends:** Backend packages map normalized fields and portable detections to platform-specific query languages, rule APIs, schedules, exceptions, and deployment formats. Elastic/ECS and Splunk/CIM are independent projections; neither is the canonical source schema.
5. **Validation and deployment:** Test source coverage, normalized semantics, backend compilation, positive/negative behavior, and deployment compatibility independently.

## Portability rules

- Do not put vendor-specific field names in a supposedly portable Sigma rule unless the rule is explicitly marked source-specific.
- Do not assume every Sigma rule converts to every backend. Conversion success is not semantic equivalence.
- Backend support is capability-based: document unsupported constructs, field requirements, query-language/version constraints, and known semantic gaps.
- Keep backend-native detections in a clearly labeled extension when Sigma cannot express the required behavior.
- Keep source adapters independent from SIEM backends. A source should not need a particular SIEM to produce normalized events.
- OCSF-to-ECS and OCSF-to-CIM are backend projections, not repository-wide schemas. Other backends may query OCSF directly or project to their own data models.
- Preserve schema version, adapter version, pipeline version, source identity, transformation outcome, and event provenance.

## Repository layout

- `<domain>/...`: portable Sigma detections.
- `sources/<producer>/<integration>/`: source adapter contracts, mappings, sanitized fixtures, and collection notes.
- `schemas/ocsf/`: OCSF version lock and conformance guidance.
- `pipelines/<backend>/`: backend-specific normalization/projection assets.
- `elastic/` and `splunk/`: backend-native query and deployment artifacts.
- `tests/fixtures/<source>/`: sanitized source and normalized fixtures.
- `tests/positive/` and `tests/negative/`: behavioral test cases.

The current Falcon and Elastic content is the first reference implementation, not a required architecture for contributors. Splunk is the second backend reference; its initial CIM mapping and SPL search are illustrative and require validation in a target Splunk environment.
