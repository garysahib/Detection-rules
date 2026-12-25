# Detection quality and coverage — phase 1

This phase adds three focused detections and strengthens boundary coverage for existing rules. All new rules remain **experimental** and all new replay fixtures are synthetic.

## New detections

| Domain | Detection | Required telemetry | Important limitation |
|---|---|---|---|
| Cloud / AWS | Successful console login with CloudTrail `MFAUsed=No` | Native `signin.amazonaws.com` ConsoleLogin events, response status, MFAUsed | Federated IdP MFA may not be represented by this CloudTrail field; validate upstream MFA separately. |
| Endpoint / Linux | SSH `authorized_keys` created or changed | File auditing / integrity telemetry with reliable path and event type | Reads and metadata-only events must not be mapped as changes. |
| Application / Java | Java runtime spawns a Unix shell | Linux process creation with trustworthy parent-child lineage | Approved diagnostics and maintenance jobs can be legitimate. |

## Quality corrections and additional tests

- AWS AdministratorAccess matching now uses the exact AWS-managed policy ARN, avoiding similarly named customer-managed policies.
- PostgreSQL GRANT matching requires the SQL token boundary (`GRANT `) so a string beginning `GRANTOR` does not match.
- Dynamic-DNS detection is explicitly documented as an investigative indicator, not proof of command-and-control.
- CloudTrail trail-deletion logic now has its own positive replay fixture in addition to StopLogging.
- Identity MFA disablement, DNS suffix matching, AWS policy matching, and PostgreSQL statement matching gain additional negative boundary cases.

## Evidence and rollout

- New rules are catalogued with telemetry prerequisites, false-positive guidance, synthetic positive/negative replay cases, and backend status `not-tested`.
- Synthetic replay exercises only the repository's documented Sigma subset. It does not validate source collection, production event semantics, Sigma engine equivalence, or execution in Elastic/Splunk.
- Do not enable these rules in production based solely on this PR. Validate sanitized source events and run controlled tests in each target SIEM first.
