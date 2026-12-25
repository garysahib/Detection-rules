# AWS CloudTrail source adapter

This adapter is a source-integration reference for CloudTrail management API events. It is independent of any SIEM backend.

- Contract: OCSF 1.1.0, API Activity (class_uid 6003) for the initial general API activity scope.
- Input: native CloudTrail JSON; see the synthetic input example in tests/fixtures/aws-cloudtrail/cloudtrail-management-event.json.
- Mapping: see mapping.md.
- Output: normalized OCSF fixture in tests/fixtures/aws-cloudtrail/ocsf-api-activity.json.
- Provenance: synthetic only; not captured from a customer AWS account.
- Out of scope: ConsoleLogin, IAM-specific change classification, data events, Insights events, and service-specific event semantics.

Do not map every CloudTrail event to API Activity. Route event families with distinct semantics to appropriate OCSF classes in a later reviewed mapping. Preserve the complete source event as immutable evidence or in a protected raw-event store with a stable reference.
