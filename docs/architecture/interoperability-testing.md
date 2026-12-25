# End-to-end interoperability validation

## Purpose

The repository maintains an explicit source-to-backend compatibility matrix. Every declared source/backend pair has a status and rationale. This prevents a missing detection mapping from being mistaken for a successful integration.

## Current reference matrix

| Source fixture | Normalized class | Detection | Elastic | Splunk |
|---|---:|---|---|---|
| Falcon Process Activity / Launch | OCSF 1007 | Suspicious PowerShell encoded command | Supported reference | Supported reference |
| AWS CloudTrail management API activity | OCSF 6003 | Not applicable to current process-creation rule | Not applicable | Not applicable |

CloudTrail is intentionally not counted as a supported path for the PowerShell detection. It is API activity, not endpoint process-creation telemetry. Add a suitable CloudTrail detection before marking that source/backend combination as supported for a detection.

## Validation layers

CI runs scripts/validate_interoperability.py and its unit tests to verify:

1. Every matrix pair is declared exactly once.
2. Each fixture exists, matches its manifest, and has the declared OCSF version and class.
3. Positive and negative fixture semantics agree with the current portable Sigma predicate.
4. Elastic projection includes the expected OCSF Process Activity to ECS field behavior and does not drop events.
5. Splunk CIM field mappings and the SPL reference search retain the expected detection predicate and rule identity.
6. Unsupported or non-applicable combinations are explicit and carry a rationale.

## Validation boundary

These are offline repository contract and semantic smoke tests. They do not execute the Painless ingest pipeline in Elasticsearch, run SPL against Splunk, test Sigma conversion equivalence, validate target index/data-model configuration, or establish production telemetry coverage. Those require disposable target environments and sanitized events from the actual source pipeline.

Before production enablement, add environment-backed integration tests for each target release, verify field mappings and event-time behavior, run positive/negative cases in the SIEM, measure volume and latency, and obtain deployment approval. Keep production deployment disabled until those gates pass.
