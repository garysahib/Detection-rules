# Add a SIEM or detection backend

A backend consumes normalized telemetry or a documented source contract and implements detection behavior for a target platform. It must remain independent of source-adapter lifecycle and credentials.

## 1. Define the capability and version

Document the product, version range, query language, data model, supported Sigma constructs, field projection, and known limitations. Prefer a pinned pySigma backend when one exists. Do not claim all Sigma rules are portable to every target.

## 2. Add a backend package

Keep conversion, field mappings, native queries, deployment assets, and tests under a backend-specific directory. Document whether the backend queries OCSF directly or requires a projection into a product-specific model such as ECS or CIM.

For each mapping, record source field, target field, type conversion, null/case behavior, timestamp semantics, and loss behavior. Keep source adapters free of SIEM-specific assumptions.

## 3. Add conformance coverage

- Pin converter/plugin versions in the backend CI requirements.
- Register explicit target names and required field checks in `backends/conformance.yaml`.
- Add tests for generated query shape and unsupported constructs.
- Use the shared positive/negative cases for adopter-owned runtime execution.
- Produce evidence using `backends/adopter-evidence.schema.json` and validate it with `scripts/validate_siem_evidence.py`.

A compiler pass is only a compilation claim. It does not prove field projection, runtime semantics, alert delivery, performance, or operational readiness.

## 4. State compatibility conservatively

Use the catalog's supported compatibility vocabulary and explain evidence for each detection/backend pair. Do not promote to a validated/supported state without named product/version, reviewed field mappings, positive and negative runtime results, and operational evidence. A valid evidence JSON document is not independent proof that the SIEM was queried.

## 5. Keep adopter execution under adopter control

Do not add tenant credentials, API keys, customer event data, or a maintainer-hosted SIEM dependency to repository CI. Adopters implement their own adapter and execute tests in a non-production or isolated-lab environment. See the [runtime conformance contract](../architecture/adopter-siem-conformance.md).
