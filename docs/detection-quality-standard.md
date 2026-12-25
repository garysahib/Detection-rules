# Detection quality and evidence standard

This standard defines what a rule claim means in this repository. Rule count is not a quality metric.

## Evidence levels

| Level | Meaning | Permitted claim |
|---|---|---|
| synthetic | Deterministic, fabricated fixture exercises intended logic | Logic/contract example only |
| public-reference | Reproducible public event or dataset with provenance and license review | Public-data behavior demonstrated |
| sanitized-production | Approved, redacted production event with source and transformation provenance | Observed event shape for documented source and scope |
| controlled-environment | Executed against a named backend/version and controlled test telemetry | Backend behavior demonstrated in that environment |

Never promote evidence from one level to another by inference. A passing unit test or Sigma conversion is not production or backend validation.

## Required review dimensions

Every detection review should cover:
- Hypothesis: precise adversary behavior and why the signal is meaningful.
- Telemetry contract: event family, collection prerequisites, required fields, semantics, and known blind spots.
- Logic: positive and negative cases, boundary conditions, duplicate/replay behavior where relevant.
- False positives: realistic benign causes and operational triage guidance.
- Portability: source assumptions, Sigma coverage, backend field mappings, unsupported constructs, and semantic differences.
- Operations: severity rationale, tuning ownership, review date, expected volume where measurable, and safe rollout/rollback.
- Evidence: fixture provenance, evidence level, exact source/contract/backend versions, and what remains unvalidated.

## Lifecycle promotion

- experimental: hypothesis or telemetry semantics still being established.
- test: logic and telemetry prerequisites are documented and deterministic tests exist.
- stable: source semantics, positive/negative behavior, false-positive handling, and each claimed backend are validated with recorded evidence and accountable ownership.
- deprecated: replacement or retirement rationale and migration guidance are documented.

CI may enforce repository consistency, but it cannot prove collection completeness, runtime pipeline behavior, detection efficacy, or backend equivalence. Production enablement remains a separate approval.

## Contributor expectations

Prefer a small, well-evidenced rule over broad rules with guessed fields. Preserve raw source evidence and provenance. Do not commit customer data, secrets, live identifiers, or unredacted events. Use synthetic examples when production evidence cannot be safely shared, and state the limitation plainly.
