# Asset-specific security telemetry profiles (experimental)

The [asset graph](asset-discovery.md) establishes source claims about assets. This separate, independently administered profile establishes which signals those assets should produce. It works with any SIEM or event schema; names and field paths are canonical semantic requirements, not a mandatory OCSF wire schema. Adopters map their event fields to these semantics and review all requirements before adoption.

```bash
python scripts/run_telemetry_profiles.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --telemetry-profile defense/telemetry_examples/profile.json \
  --at 2026-12-25T12:00:30Z
```

The strict versioned profile identifies a tenant, policy ID, a bounded catalog of signal requirements and additive rules. Each signal specifies an exact signal ID, periodic (e.g. collector health) versus event-driven (e.g. authentication) evidence, required canonical field semantics, allowed source IDs, maximum evidence age and minimum sample count. These are illustrative defaults, not claims that all enterprises should use the same sources, intervals or fields.

Each asset kind may have exactly one base rule, with additional rules conditioned on a bounded graph attribute. The sample covers all 25 asset kinds, including cloud, endpoints, applications, source repositories, databases, identity and AI. Internet-exposed application/workload/service/compute/agent contexts add network telemetry; unknown/conflicting/partly unknown context includes the conditional requirement for review rather than suppressing it. Requirements for a stale-only asset remain visible. A missing base profile explicitly lists the asset as unprofiled. No asset is invented from a missing inventory slice. Source IDs in a profile are expected logical producers, not authenticated collectors.

The deterministic result binds the original graph, discovery inputs and telemetry-profile digest, exact asset tuple and stable expectation ID. It emits 25 expectations in the sample, including two conditional-review expectations. It does not accept caller-supplied graph output, assume any event reached the SIEM, claim a percentage of real enterprise coverage, or treat a lack of events as proof of missing or healthy telemetry. Delivery status is always not_assessed. The next phase will independently evaluate bounded delivery evidence against these requirements, separating periodic health from event-driven observations and incomplete or unknown evidence. No live authorization.
