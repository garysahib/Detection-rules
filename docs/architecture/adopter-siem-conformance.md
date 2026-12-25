# Adopter-driven SIEM conformance

## Goal

This repository defines a portable conformance contract. It does not require maintainers to own, host, or provide credentials for every SIEM. Each adopter runs an adapter in an environment they control and contributes sanitized, structured evidence.

## Separation of responsibilities

- **Repository maintainers** own fixture IDs, expected outcomes, the evidence schema, validator, and compatibility policy.
- **Adopters** own the SIEM-specific adapter, credentials, query execution, event ingestion, product configuration, and evidence provenance.
- **Repository CI** validates fixtures and the evidence contract using local tests. It never connects to an adopter SIEM and needs no SIEM credentials.

An adapter may be a script, container, CI job, or organization-specific integration. This repository intentionally does not prescribe an SDK or require proprietary adapter code to be contributed.

## Adapter contract

An adopter adapter must:

1. Identify its adapter name and version, SIEM product and exact version, and a non-production or isolated-lab environment label.
2. Load the checked-in fixtures referenced by `tests/detection-cases.yaml`.
3. Ingest or replay each fixture using the documented target field projection and required SIEM configuration.
4. Execute the corresponding detection query or rule and capture the observed match/no-match outcome.
5. Emit JSON conforming to `backends/adopter-evidence.schema.json`.
6. Record an auditable execution reference for each case and SHA-256 digests for the exact fixture and query used.
7. Keep raw events, alert payloads, credentials, tenant identifiers, hostnames, and other sensitive values out of committed evidence.

The adapter must not silently skip cases. If a case cannot be run, evidence is incomplete and validation fails.

## Evidence format and validation

After the adopter adapter has produced its evidence file, run:

```bash
python -m pip install --requirement requirements-ci.txt
python scripts/validate_siem_evidence.py path/to/evidence.json
```

The validator checks:
- Evidence schema and timestamp format.
- Detection IDs and case IDs against the governed catalog and replay manifest.
- Complete positive and negative case coverage for every submitted detection.
- Observed outcomes against repository expected outcomes.
- SHA-256 digest shape and explicit execution references.

It does not independently verify that a SIEM was queried, that the adapter is honest, or that target configuration is production-equivalent. Reviewers must assess execution references and supporting sanitized evidence before accepting a runtime compatibility claim.

## Evidence contribution

A contributor may submit:
- Sanitized evidence JSON, if organizational policy permits.
- A public CI run or immutable evidence artifact reference.
- Adapter source code, if it can be shared.
- A short report describing mappings, query semantics, product configuration, limitations, and unsupported cases.

Do not submit secrets or raw production telemetry. If evidence cannot be published, provide a redacted report and accountable reviewer attestation; do not mark a backend validated solely on an unreviewable assertion.

## Compatibility policy

Keep compatibility claims conservative:
- `not-tested`: no backend execution evidence.
- `partial`: compilation or limited execution evidence exists, or required semantics remain unverified.
- `supported`: all required positive and negative cases pass in a named SIEM version, mappings and semantics are reviewed, and operational requirements are evidenced.
- `unsupported`: required detection behavior cannot be represented safely.

A successful evidence-file validation is not itself a promotion decision. Backend compatibility remains a reviewed claim tied to product version, adapter version, field projection, and evidence. A different SIEM version or material mapping change may require revalidation.

## Minimal adopter workflow

1. Fork the repository and implement an adapter outside the portable rule directories.
2. Run the adapter in a non-production or isolated-lab SIEM environment.
3. Generate evidence JSON and run the validator.
4. Submit evidence and a concise mapping/limitations report through a pull request.
5. Request review before changing any catalog compatibility state.
