# Enterprise telemetry pipeline security baseline

## Purpose

This baseline governs collection, normalization, enrichment, hydration, reduction, and delivery of security telemetry. It is a policy contract for pipeline implementations; it does not claim that every control is already enforced by the current Elastic ingest pipeline.

Reference flow: `source evidence -> OCSF normalization -> policy validation -> enrichment/hydration -> ECS compatibility projection -> detection stream`.

A separate analytics stream may apply approved cost controls. It must not silently reduce the security-complete detection stream.

## 1. Evidence integrity and provenance

- Preserve the original vendor event or a durable immutable reference to it.
- Preserve normalized OCSF; treat ECS as a derived compatibility projection.
- Attach stable source/event identity or a deterministic fingerprint for deduplication and replay.
- Record source, ingestion time, event time, pipeline build/version, OCSF schema version, policy version, and transformation outcome.
- Never overwrite source evidence during normalization, enrichment, or hydration.

## 2. Schema and contract governance

- Pin and publish the OCSF schema version used by each producer mapping.
- Validate event class, activity, required fields, types, and timestamp units at normalization.
- Quarantine malformed events and unknown schema versions; preserve the original payload and a machine-readable reason.
- Treat schema drift as observable. Do not silently coerce types or discard unknown fields.
- Promote producer mappings only after testing sanitized representative events and compatibility.

## 3. Reduction and event-loss prevention

- Do not sample, truncate, or drop events before security detections by default.
- If reduction is required, maintain a security-complete stream and a separately governed analytics stream.
- Every exclusion requires an approved policy ID, reason, owner, scope, and expiry/review date.
- Reconcile received, normalized, projected, quarantined, and dropped counts by source and time window.
- Alert on unexplained loss, gaps, lag, and abnormal volume changes.

## 4. Enrichment and hydration

- Prefer local caches and controlled reference datasets over synchronous external calls.
- Bound lookups by timeout, retry count, concurrency, and rate limit. Optional enrichment failure retains the original event; fail closed only for explicitly required security controls.
- Attach enrichment source, observed-at timestamp, freshness/TTL, confidence, and enrichment version.
- Keep endpoint-observed facts authoritative. Lower-confidence CMDB, identity, threat-intelligence, or inferred values must not overwrite them.
- Mark stale or unavailable enrichment explicitly; never represent missing data as a negative finding.

## 5. Runtime and data protection

- Use dedicated workload identities and least-privilege permissions for each pipeline stage.
- Prefer short-lived workload credentials; keep secrets out of source control and event payloads.
- Encrypt telemetry in transit and at rest. Restrict raw-event access because command lines and identity metadata may contain sensitive data.
- Separate administrative, deployment, and runtime identities. Audit policy changes and privileged access.
- Apply retention and access requirements consistently to raw, normalized, enriched, quarantine, and dead-letter data.

## 6. Reliability and recovery

- Make processing idempotent and support bounded retries with backoff.
- Isolate poison events in quarantine/dead-letter paths without blocking healthy traffic.
- Support replay from preserved source evidence with original pipeline and policy versions recorded.
- Apply backpressure and capacity controls; do not silently discard data during overload.
- Define recovery objectives, queue limits, and escalation ownership per source.

## 7. Detection and Elastic boundary

- Keep OCSF as the normalized contract and ECS as an Elastic-specific projection.
- Preserve OCSF/vendor fields when adding ECS fields; avoid destructive rename/move operations.
- Validate mappings against actual producer events and target Elasticsearch mappings.
- Test ingest pipelines with simulation and representative fixtures in non-production Elastic 9.5.
- Do not deploy or enable detections until telemetry coverage, field semantics, and event-loss behavior are verified.

## Required operational metrics

Emit counters for events received, normalized, projected, quarantined, and dropped; enrichment and hydration failures; schema drift; processing latency; and source-to-detection lag. Segment by source, event class, pipeline version, and outcome where practical.

An unexplained difference between received and terminal outcomes is an incident to investigate, not an acceptable sampling artifact.

## Enforcement and production promotion

The companion `telemetry-pipeline-policy-v1.yaml` is the machine-readable baseline. Each implementation must map controls to concrete enforcement points and tests. A policy declaration alone is not proof of enforcement.

Before production promotion, attach:
1. Sanitized source and OCSF samples for each supported event class.
2. Mapping and schema validation results.
3. Non-production Elastic ingest simulation output.
4. Event-count reconciliation and latency measurements.
5. Failure-mode, replay, and rollback test evidence.
6. Security owner approval and documented exceptions for deviations.
