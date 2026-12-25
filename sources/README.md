# Telemetry source adapters

Each source integration should include an `adapter.yaml` based on [the adapter template](_template/adapter.yaml) and document:

- producer, product, version, event family, collection method, and prerequisites;
- raw fixture provenance and sanitization status, using an adjacent fixture `manifest.yaml`;
- parser/adapter version and normalized contract/version;
- field mappings, type conversions, timestamp semantics, and unmapped fields;
- coverage gaps, filtering/reduction behavior, quarantine and replay behavior;
- enrichment/hydration provenance and freshness semantics;
- test fixtures and expected normalized output.

Keep source adapters independent of SIEM-specific projections. Never label synthetic fixtures as production evidence. See [the universal telemetry contract](../docs/architecture/telemetry-contracts.md) for validation levels and schema governance.
