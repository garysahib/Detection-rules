# Elastic ingest pipelines

Version-controlled ingest pipeline definitions live here. Pipeline IDs are versioned; deploy a new version and switch the index/data-stream default only after simulation and non-production validation.

## Event contract

OCSF is the normalized event contract. Keep the original CrowdStrike payload and the OCSF event available for forensic fidelity and replay. This repository's Elastic adapters project selected OCSF fields into ECS fields used by Elastic Security and portable Sigma detections; OCSF and ECS are separate schemas, not substitutes.

- Keep vendor/source payload unless an approved privacy or storage policy requires removal.
- Normalize to OCSF before the Elastic-specific OCSF-to-ECS compatibility projection.
- Enrichment must be deterministic, bounded, observable, and safe when lookups fail.
- Do not silently drop events in normalization. Put filtering/sampling in a separate, explicitly approved stage and measure dropped-event counts.
- Hydration should use cached/reference data or bounded enrichment with timeout/failure policy. Do not make an unbounded external API call per event.
- Record schema/pipeline versions and transformation outcomes. Preserve enrichment source, observation time, and confidence.

`ocsf-to-ecs-normalize-v1.json` is an illustrative Elastic ingest pipeline for OCSF Process Activity events (class_uid 1007). It expects an OCSF-shaped document at the event root. Confirm your OCSF schema version, producer mappings, and actual field paths before deployment.
