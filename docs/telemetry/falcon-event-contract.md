# Falcon-to-Elastic event contract (initial)

## Assumed source shape

The initial adapter assumes a classic Falcon SIEM Connector / Event Streams envelope:

- `crowdstrike.metadata.eventType`
- `crowdstrike.metadata.eventCreationTime` (Unix milliseconds)
- `crowdstrike.event.*` for event-specific attributes

This shape is supported by Elastic's published CrowdStrike field reference and integration documentation, but your custom pipeline may rename, flatten, filter, or enrich these fields. Treat it as a starting contract, not a statement about your live index mappings.

## Canonical ECS projections

| Falcon source | ECS destination | Notes |
|---|---|---|
| `metadata.eventCreationTime` | `@timestamp` | Unix milliseconds |
| `event.ComputerName` | `host.name` | Preserve source |
| `event.UserName` | `user.name` | Preserve source |
| `event.FileName` | `process.name` | Detection-summary context only |
| `event.FilePath` | `process.executable` | May be a device path |
| `event.CommandLine` | `process.command_line` | Do not assume all event types contain it |
| `event.ProcessId` | `process.pid` | Source may exceed ECS integer bounds; validate mapping |
| `event.ParentProcessId` | `process.parent.pid` | Validate numeric mapping |
| `event.SHA256String` | `file.hash.sha256` | Preserve original |
| `event.MD5String` | `file.hash.md5` | Preserve original |
| `event.Severity` | `event.severity` | Retain vendor severity scale |
| `event.DetectName` | `rule.name` | Falcon detection title |
| `event.DetectDescription` | `message` | Human-readable context |

## Important boundaries

1. A `DetectionSummaryEvent` is an alert/detection summary, not a complete stream of every process start. Do not infer endpoint process coverage from this event family.
2. The first Sigma rule in this pack targets normalized Windows process-creation telemetry. It requires a process-creation source that populates ECS `process.name` and `process.command_line`; it is not expected to fire from the detection-summary fixture alone.
3. The sample ingest pipeline is non-destructive: it copies fields and does not drop events. It does not perform external hydration or enrichment. Add lookups only with explicit cache, timeout, failure, freshness, and provenance semantics.
4. Do not use event reduction/sampling before security-critical detections without a documented loss budget and coverage analysis. Prefer routing/filtering after required detections or retain a security-complete stream alongside a cost-optimized stream.
5. Before promotion, compare the fixture with real sanitized documents, inspect Elasticsearch mappings, and run the pipeline through `_ingest/pipeline/_simulate` in a non-production 9.5 environment.

## Hydration design

Hydrated attributes should be namespaced and provenance-aware. For example, store asset inventory enrichment under `asset.*`, identity enrichment under `user.*`, and threat-intelligence context under `threat.*`. Record enrichment source and observation time; never overwrite endpoint-observed values with lower-confidence directory or CMDB values.
