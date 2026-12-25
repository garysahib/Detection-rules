# Real telemetry fidelity — phase 1

This change tightens the boundary between a requested operation and a confirmed security-relevant change, and adds native Windows Security event detections for confirmed task/service installation events.

## Changes

### Windows confirmation events

- **Scheduled task registered:** Security event 4698.
- **Service installed:** Security event 4697.

The existing process-creation detections for `schtasks.exe /create` and `sc.exe create` remain useful as intent signals. The new Security-channel detections provide separate confirmation signals. Do not assume that every endpoint sensor collects these Security events: validate audit policy, event forwarding, and event-field preservation.

### AWS CloudTrail outcome semantics

- IAM `CreateAccessKey` now requires `errorCode: null`, so failed API attempts do not match a successful-creation detection.
- Public security-group ingress now requires normalized `event.outcome: success`.
- Added negative fixtures for failed API operations.

The security-group adapter must derive every IPv4 and IPv6 CIDR from every permission entry. The detection consumes the derived normalized field; the native request must remain available for investigation and replay.

### Source mapping guidance

- `docs/adoption/entra-id-identity-audit-mapping.md` documents conservative Entra ID audit mapping for OAuth consent and service-principal credential changes. Candidate activity display names are not treated as stable identifiers; adopters must verify their tenant's native identifiers and modified properties.
- `docs/adoption/aws-cloudtrail-event-fidelity.md` documents native CreateAccessKey and AuthorizeSecurityGroupIngress fields, outcome semantics, multi-range parsing, and evidence retention.

## Test evidence

Added synthetic positive/negative replay cases for Windows Security event IDs 4698 and 4697 and failed AWS CloudTrail operations. These tests prove only the declared Sigma predicates against synthetic JSON. They do not prove Windows audit policy coverage, Entra connector behavior, CloudTrail delivery completeness, field mapping correctness, or target SIEM execution.

## Rollout

All detections remain experimental. Elastic and Splunk runtime compatibility remains not-tested for the new Windows rules. Validate against sanitized tenant/host events and controlled non-production SIEM execution before any lifecycle or compatibility promotion. No deployment or production enablement is included.
