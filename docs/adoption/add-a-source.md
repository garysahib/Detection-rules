# Add a telemetry source

Source integrations are independent of SIEM backends. The goal is to describe what the producer emits and how it becomes a documented normalized event—not to bind it to one SIEM.

## 1. Create the adapter contract

Copy `sources/_template/adapter.yaml` to:

```text
sources/<producer>/<integration>/adapter.yaml
```

Complete the producer, product, integration, adapter version, event families, collection prerequisites, preferred normalized contract, and provenance/quality/coverage sections. Do not claim OCSF conformance unless the mapping and schema version have been checked.

## 2. Document field semantics

Add `mapping.md` with a field-level mapping table:

| Producer field | Normalized field | Type/transform | Semantics and caveats |
|---|---|---|---|
| Exact native field | Contract field | Conversion, if any | Meaning, nullability, timestamp, coverage |

Document event identity, event time vs. observation time, actor/target identity, source address, operation/action, outcome, unmapped fields, and known coverage gaps as applicable. Preserve the original event and unmapped producer fields. Never silently coerce or discard values.

## 3. Add fixtures and provenance

Use synthetic fixtures for deterministic tests. Sanitized production or public-reference fixtures require a manifest that accurately records provenance and sanitization. Remove secrets, personal data, tenant identifiers, hostnames, and other identifying values where appropriate. Do not fabricate realistic production claims from synthetic examples.

## 4. Validate and scope claims

- Run the telemetry contract validator and relevant unit tests.
- Add positive and negative mapping tests, including malformed and unknown-schema behavior where applicable.
- State which event families are covered and which are not.
- Explain replay, quarantine, filtering, sampling, enrichment, and hydration behavior.
- Keep SIEM-specific projections out of the source adapter.

## 5. Submit a contribution

Include producer/product and versions, collection prerequisites, event-family scope, mapping rationale, fixture provenance, validation commands/results, and explicit limitations. See [contributing](../../CONTRIBUTING.md).

A source adapter describes a contract; it does not prove an adopter's deployed collection pipeline is complete.
