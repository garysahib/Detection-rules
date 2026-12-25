# Detection quality gates

A passing Sigma syntax check is necessary but not sufficient for production.

## Required before promotion

- Valid Sigma YAML and UUID; unique rule ID repository-wide.
- Required Sigma fields plus repository metadata (owner/author, dates, references, tags, false positives).
- Confirmed logsource and telemetry field availability in the target environment.
- Positive and negative test evidence using sanitized representative events.
- Backend conversion validation for the intended Elastic version and data view.
- Documented severity rationale, false-positive handling, response guidance, and rule owner.
- Peer review and change approval before production deployment.

## Lifecycle

Use `experimental` while validating telemetry and tuning. Promote to `test` when coverage is verified in a non-production environment, then `stable` after acceptance criteria are met. Use `deprecated` with a replacement reference and removal plan. Do not silently change a stable rule's detection semantics.
