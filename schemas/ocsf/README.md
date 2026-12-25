# OCSF schema governance

The repository's initial synthetic Process Activity fixture declares OCSF schema version `1.1.0`. This is a **provisional fixture baseline**, not a claim that a production Falcon pipeline has been verified against that release.

Before accepting production fixtures or mappings:

1. Confirm the exact OCSF release and schema artifact used by the producer pipeline.
2. Pin the upstream schema source to an immutable release/tag or commit; record its digest and license/redistribution terms.
3. Validate representative sanitized events against the complete upstream JSON Schema for that release in CI.
4. Review schema upgrades as explicit changes, including migration notes and fixture updates.
5. Keep source-specific extensions under documented OCSF extension/unmapped fields; never silently redefine standard attributes.

The current CI check validates the OCSF envelope and Process Activity identifiers for the synthetic fixture. It is a contract smoke test, **not full OCSF JSON Schema conformance**. Full schema validation is intentionally gated on selecting and pinning the authoritative upstream schema artifact rather than downloading a moving branch during CI.

Production readiness additionally requires sanitized events from each real source adapter, including positive, negative, malformed, and schema-drift examples.
