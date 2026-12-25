# Governed detection catalog

The catalog is the inventory and governance layer for detection content. Sigma files remain the source of detection logic; this registry adds ownership, scope, telemetry prerequisites, lifecycle, validation evidence, and backend compatibility without embedding SIEM-specific assumptions in portable rules.

## Structure

- `taxonomy/domains.yaml`: controlled technology-domain and subdomain vocabulary.
- `catalog/detections.yaml`: one registry record per portable Sigma rule.

A catalog record is keyed by the immutable Sigma UUID and points to exactly one rule path. CI rejects missing or orphaned records, duplicate IDs, path/domain mismatches, and invalid lifecycle or compatibility declarations.

## Required record content

- Stable ID, rule path, domain, platform, and behavior.
- Owner, lifecycle state, and maturity.
- Telemetry prerequisites and required normalized fields.
- ATT&CK techniques where applicable.
- Positive/negative test coverage references or an explicit documented gap.
- Backend support state and known limitations.

## Lifecycle

`experimental` → `test` → `stable` → `deprecated`.

Promotion is evidence-based, not automatic. A stable rule requires validated telemetry semantics, positive and negative behavior tests, reviewed false-positive handling, backend-specific validation for each claimed target, an accountable owner, and operational tuning guidance. Deprecation requires a replacement or rationale and a removal/migration plan.

## Compatibility states

- `validated`: tested against a named backend/version and representative fixtures or a controlled test environment; record evidence.
- `partial`: some required constructs or fields are not fully supported; explain the gap.
- `unsupported`: cannot be implemented safely or equivalently.
- `not-tested`: no compatibility claim.

Sigma conversion alone is not semantic validation. Do not label a backend validated solely because conversion succeeds.

## Adding detections

Add the Sigma rule under the appropriate domain/platform/behavior path, then add a matching registry record. Keep Sigma `logsource` aligned to actual telemetry, not repository folder names. Do not claim source or backend support without evidence. Synthetic fixtures are useful for deterministic logic tests but do not prove production telemetry coverage.
