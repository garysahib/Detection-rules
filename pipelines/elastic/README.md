# Elastic ingest pipelines

Version-controlled ingest pipeline definitions live here. Pipeline IDs are versioned; deploy a new version and switch the index/data-stream default only after simulation and non-production validation.

- Keep the vendor/source payload unless a documented privacy or storage policy requires removal.
- Normalize stable fields to ECS; preserve vendor fields for source fidelity.
- Enrichment must be deterministic, bounded, observable, and safe when lookups fail.
- Do not silently drop events in the normalization pipeline. Put filtering/sampling in a separate, explicitly approved pipeline and measure the dropped-event count.
- Hydration should use cached/reference data or an enrichment processor with a defined timeout/failure policy. Do not make an unbounded external API call per event.
- Record pipeline version and transformation outcome in fields such as `event.ingested`, `tags`, or a dedicated pipeline metadata field.

`crowdstrike-falcon-normalize-v1.json` is an illustrative adapter for the classic Falcon SIEM Connector / Event Streams envelope (`metadata` + `event`). It is not asserted to match every custom Falcon/FDR schema. It is non-destructive and maps only fields that exist. Review and adapt its source paths to your actual pre-processed document before deployment.
