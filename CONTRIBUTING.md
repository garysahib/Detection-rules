# Contributing detections

Sigma YAML is the portable source of truth. Keep Elastic-native EQL, ES|QL, KQL, exceptions, and deployment assets under `elastic/`. Every rule needs a stable UUID, descriptive title, status, description, logsource, detection, false positives, severity, and relevant ATT&CK tags.

Before PR: validate YAML and Sigma structure; add positive and negative tests; document telemetry, field mappings, prerequisites, tuning, and false positives; inspect converted Elastic queries and performance. Never commit secrets or customer data. Changes land through PR review.
