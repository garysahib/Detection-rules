# Telemetry source adapters

Each source integration should document:

- producer, product, version, event family, collection method, and prerequisites;
- raw fixture provenance and sanitization status;
- parser/adapter version and normalized contract/version;
- field mappings, type conversions, timestamp semantics, and unmapped fields;
- coverage gaps, filtering/reduction behavior, quarantine and replay behavior;
- enrichment/hydration provenance and freshness semantics;
- test fixtures and expected normalized output.

Keep source adapters independent of SIEM-specific projections. Never label synthetic fixtures as production evidence.
