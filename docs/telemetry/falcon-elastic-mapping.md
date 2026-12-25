# CrowdStrike Falcon telemetry in Elastic

This repository treats Sigma as the portable detection source and Elastic ECS-normalized events as the preferred query contract. Confirm mappings against the actual Falcon data stream and Elastic integration version before authoring or promoting a rule; field availability varies by sensor, integration, and ingest pipeline.

## Mapping workflow

1. Identify the Falcon event family and source data stream (for example, process, network, file, registry, authentication, or detection events).
2. Inspect representative events in Discover and record the exact field names, types, and nullability.
3. Prefer ECS fields when the ingest pipeline reliably populates them; retain vendor fields when ECS has no equivalent.
4. Document the source field, normalized field, transformation, and coverage in a versioned mapping table.
5. Add positive and negative fixtures based on sanitized, representative events.
6. Test the Sigma rule with the target backend and confirm the generated Elastic query uses fields present in the target data stream.

## Common ECS targets to verify

| Event meaning | Candidate ECS field | Validation |
|---|---|---|
| Process executable | `process.executable` | Verify path and case normalization |
| Process name | `process.name` | Verify basename extraction |
| Command line | `process.command_line` | Check truncation and quoting |
| Parent process | `process.parent.executable`, `process.parent.command_line` | Verify parent enrichment |
| User identity | `user.name`, `user.id`, `user.domain` | Verify account and SID mapping |
| Host identity | `host.name`, `host.id` | Verify stable host identifier |
| Source/destination IP | `source.ip`, `destination.ip` | Verify IP type and direction |
| File hash | `file.hash.sha256` | Verify hash algorithm and normalization |

These are candidate ECS destinations, not claims that every Falcon event contains these fields.

## Required rule metadata

For each Falcon-backed rule, record the Falcon event family, required fields, integration/sensor assumptions, tested Elastic data stream, and any normalization dependency in the rule's documentation or adjacent test fixture. Never copy customer identifiers, tokens, or unredacted endpoint data into this repository.
