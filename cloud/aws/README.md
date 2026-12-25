# AWS Cloud detections

Portable Sigma detections for AWS control-plane activity belong here. Rules in this directory must state their normalized field contract and must not imply coverage beyond the documented source adapter.

Current reference content:
- CloudTrail logging disabled or trail deleted: OCSF 1.1.0 API Activity (class_uid 6003), using api.service.name and api.operation.

The initial CloudTrail adapter scope is general management API activity. ConsoleLogin, IAM-specific change semantics, data events, Insights events, and service-specific mappings are not covered by this rule. See the adapter mapping at ../../sources/aws-cloudtrail/mapping.md.

All current fixture evidence is synthetic. Do not interpret this as validated production telemetry or live SIEM compatibility.
