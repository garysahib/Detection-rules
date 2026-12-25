# Rule authoring

1. State the adversary behavior and detection hypothesis.
2. Identify telemetry event families, collection prerequisites, and required fields.
3. Select the narrowest accurate Sigma logsource; do not infer it from the repository path.
4. Write deterministic logic and document exclusions and known blind spots.
5. Add valid ATT&CK tags and positive/negative fixtures.
6. Validate Sigma syntax and conversion, then inspect backend query semantics.
7. Register the rule in `catalog/detections.yaml` with owner, lifecycle, maturity, telemetry requirements, test evidence level, backend compatibility, false-positive guidance, and review dates.
8. Measure query cost and false positives before production.

Backend compatibility must distinguish validated, partial, unsupported, and not-tested. Conversion success is not proof of equivalent behavior. A stable/operational designation requires representative telemetry and behavioral evidence, not only synthetic fixtures.

For Elastic, account for ECS mappings, integration versions, timestamp semantics, ingest delay, and Falcon event normalization. For Splunk, account for CIM mappings, data-model population, acceleration, and SPL semantics. Other backends must document their own field projections and limitations.
