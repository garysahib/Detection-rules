# Cross-domain behavioral starter pack

Four experimental behavioral detectors complement the Linux command-frequency reference. Each consumes a vendor-neutral event contract; adapters must preserve native evidence and validate mappings rather than invent semantics.

| Domain | Detector | Signal | Required evidence |
|---|---|---|---|
| Windows endpoint | Novel shell parent-child pair | Shell interpreter launched by a parent-child pair absent from a mature user/host baseline | Complete process creation, stable user/host IDs, parent lineage |
| Identity | Service-principal credential then privilege sequence | Successful credential addition followed by privileged role assignment to the same target within 30 minutes | Identity audit events, success semantics, stable target and actor IDs |
| Cloud | API operation burst | Successful operation share rises above actor-specific historical distribution in a 15-minute window | Complete control-plane audit, stable principal and operation names |
| AI agents | Sensitive and novel tool invocation | Adapter-classified sensitive tool use and tools absent from mature agent baseline | Governed agent/tool audit and reviewed risk taxonomy |

## Trust boundaries

- These fields are adapter contracts, not claims that every vendor emits them.
- Preserve provider event IDs, timestamps, native action names, actor/target identities, result codes, and provenance.
- Canonical actions require reviewed provider-specific success/failure semantics.
- Stable pseudonymous IDs are acceptable for fixtures; do not commit personal identifiers.
- AI tool risk labels must come from governed policy; the detector does not infer risk from tool names or inspect arguments.
- Cloud bursts, new process lineages, and identity sequences are investigation signals, not proof of compromise or unauthorized change.

## Maturity

All four detectors remain experimental and use synthetic fixtures only. The runner is an offline reference harness, not a streaming service. It has no durable state, late-event correction, distributed processing, or automatic baseline learning. Validate sanitized real events, source coverage, baseline governance, false-positive rates, privacy, and target-backend execution before promotion.
