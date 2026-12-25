# Rule authoring

1. State the adversary behavior and detection hypothesis.
2. Identify telemetry and required fields.
3. Select the narrowest accurate Sigma logsource.
4. Write deterministic logic and document exclusions.
5. Add valid ATT&CK tags and positive/negative fixtures.
6. Validate Sigma conversion and inspect generated Elastic queries.
7. Measure query cost and false positives before production.

For Elastic, account for ECS mappings, integration versions, timestamp semantics, ingest delay, and Falcon event normalization. Falcon field names can differ across event streams and pipeline versions.
