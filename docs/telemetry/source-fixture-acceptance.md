# Source fixture acceptance criteria

A fixture is one of: `synthetic`, `sanitized-production`, or `public-reference`. State this explicitly in fixture metadata or its adjacent README.

Before a source adapter is considered production-validated, provide:

- representative events for every in-scope event family and relevant versions;
- positive and negative examples for detections using those events;
- malformed and unknown-version examples proving quarantine behavior;
- source-to-normalized field mapping and type/timestamp verification;
- provenance showing producer, adapter, schema, and pipeline versions;
- evidence that required security events are not silently sampled or dropped;
- documented redaction so secrets, customer identifiers, and personal data are not committed.

Synthetic fixtures prove test logic only. They do not prove a vendor's actual event shape, collection coverage, or deployed pipeline behavior.
