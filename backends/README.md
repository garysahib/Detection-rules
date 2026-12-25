# Backend conformance

## Maintainer-side compile checks

- `conformance.yaml`: pinned converter versions, detection-to-target matrix, and required query-field checks.
- `../scripts/validate_backend_conformance.py`: compiles declared Sigma rules and emits CI query artifacts.
- `../requirements-backend-ci.txt`: isolated, pinned conversion toolchain.

Add a compile target only after its pySigma backend is pinned and required field semantics are documented.

## Adopter-side runtime conformance

- `adopter-evidence.schema.json`: machine-readable evidence contract.
- `../scripts/validate_siem_evidence.py`: validates adopter-produced outcomes against repository positive and negative cases.
- [Adopter workflow and trust boundaries](../docs/architecture/adopter-siem-conformance.md).

The repository does not host SIEMs or run adopter adapters. Adopters own SIEM credentials, execution environment, data projections, and evidence provenance. A passing evidence validator checks completeness and expected outcomes; it does not independently attest that SIEM execution occurred.
