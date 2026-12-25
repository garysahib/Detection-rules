# CrowdStrike telemetry through OCSF into Elastic

## Contract and boundaries

OCSF is the normalized event contract for this pipeline. The expected flow is:

1. Preserve the original CrowdStrike/Falcon event (immutable source evidence).
2. Map the source into the selected OCSF schema version and event class.
3. Apply an Elastic-specific compatibility projection from OCSF to ECS for Elastic Security and Sigma rules.
4. Run detections on the appropriate event stream. Do not infer process execution coverage from alert summaries.

The sample in this PR uses **OCSF Process Activity, class_uid 1007**, with a synthetic process-launch event. The OCSF schema version and CrowdStrike-to-OCSF producer mapping must be confirmed against your deployed pipeline. This fixture is a contract example, not proof of your production field paths.

## Process Activity projection

| OCSF field | ECS projection | Notes |
|---|---|---|
| `time` | `@timestamp` | Confirm producer units and timestamp semantics before enabling date conversion |
| `device.hostname` | `host.name` | Preserve OCSF device object |
| `process.name` | `process.name` | Process being described by Process Activity |
| `process.cmd_line` | `process.command_line` | Full command line, if collected |
| `process.pid` | `process.pid` | Validate numeric type and mapping |
| `process.uid` | `process.entity_id` | Stable process identity where available |
| `process.file.path` | `process.executable` | Preserve OCSF file object |
| `process.parent_process.*` | `process.parent.*` | Selected name, cmd_line, pid and file.path projections |
| `actor.user.name` | `user.name` | Actor identity; confirm whether it represents initiating user |
| `metadata.product.name` | `event.provider` | Product provenance |

## Detection semantics

The sample Sigma rule targets Windows process-creation telemetry projected into ECS `process.name` and `process.command_line`. OCSF Process Activity Launch events are class_uid 1007 with activity_id 1 (type_uid 100701). Ensure the producer emits launch events with the process object populated; do not use a Detection Finding / DetectionSummaryEvent as a substitute for process activity.

## Reduction, enrichment and hydration controls

- Do not sample or discard security-relevant process activity before required detections unless coverage impact and loss budget are explicitly approved.
- Prefer a security-complete detection stream and a separate cost-optimized analytics stream when reduction is required.
- Preserve source event and OCSF event alongside ECS projections; record pipeline/schema versions.
- Hydrated fields must carry source, observed-at time, freshness/TTL and confidence. Never overwrite endpoint-observed values with lower-confidence CMDB or identity data.
- Enrichment failures must be bounded and observable; retain the event even when optional enrichment fails.

## Validation before deployment

1. Confirm the exact OCSF schema version and producer mapping used by the custom pipeline.
2. Compare sanitized real Process Activity launch events to the fixture and adjust paths/types.
3. Inspect Elasticsearch mappings for ECS field conflicts and numeric/string coercion.
4. Run the pipeline using Elasticsearch ingest simulation in a non-production Elastic 9.5 environment.
5. Test positive and negative process-creation fixtures and measure event loss/latency.
6. Promote only through the approved deployment workflow. This PR does not deploy the pipeline or detection.
