# Splunk backend

This package is the Splunk-specific projection and deployment layer. Portable Sigma detections remain under their technology-domain paths; source adapters remain SIEM-independent.

## Supported baseline

- Splunk Enterprise / Splunk Cloud: validate against the actual target release before deployment.
- Search language: SPL.
- Normalized input: OCSF 1.1.0 Process Activity for the initial reference detection, with raw OCSF retained.
- Optional analytics model: Splunk Common Information Model (CIM) Processes data model. CIM acceleration and field aliases are operator-managed prerequisites, not created by these files.

## Layout

- `splunk/cim/ocsf-process-activity.yaml`: explicit OCSF-to-CIM field projection.
- `splunk/spl/`: reviewed backend-native SPL examples.
- `splunk/deployment/`: deployment and operational guardrails.

## Initial detection

`splunk/spl/suspicious_powershell_encoded_command.spl` is a Splunk-native equivalent of the portable Sigma rule at `endpoint/windows/process_creation/suspicious_powershell_encoded_command.yml`. It queries the Splunk CIM Processes data model populated from the OCSF-to-CIM projection. It sets `summariesonly=false`, so it does not rely exclusively on accelerated summaries; the CIM data model and field mappings must still exist and be populated. It is a reference search, not a production-ready scheduled alert.

Before enabling it:
1. Confirm process-creation coverage and OCSF field extraction using sanitized events from the actual source.
2. Set the correct index, sourcetype, time field, and retention.
3. Test positive and negative cases, event volume, search cost, and alert suppression.
4. If using CIM, validate field aliases and data-model constraints against the target Splunk release and add accelerated-model tests.
5. Review ownership, RBAC, search concurrency, notable-event routing, and rollback.
6. Deploy disabled in a non-production app first. No automatic deployment is provided.

## Portability boundary

A successful Sigma-to-SPL conversion is only a compilation result. Validate field mappings, null handling, case behavior, time semantics, aggregation/window behavior, and positive/negative event outcomes. Keep SPL-only logic clearly labeled here when Sigma cannot preserve behavior.
