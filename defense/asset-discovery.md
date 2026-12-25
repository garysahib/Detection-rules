# Enterprise asset discovery and inventory graph (experimental)

Wardlattice's target is to continuously discover what an enterprise runs and verify that each discovered asset produces usable security signals. The asset graph is the first, offline foundation: reconcile independently acquired inventory exports before evaluating telemetry, vulnerability exposure, detection coverage or response risk.

**This reference does not discover assets over the network, collect inventory from live APIs, persist a continuous inventory, ingest logs, verify telemetry delivery or authorize remediation.** An observed asset is a source-attributed claim, not proof of existence, health, trust or ownership.

## Quick start

Install the repository's pinned CI dependencies. From the repository root:

```bash
python scripts/run_asset_discovery.py \
  --profile defense/discovery_examples/profile.json \
  --bundle defense/discovery_examples/current.json \
  --at 2026-12-25T12:00:30Z \
  --previous-bundle defense/discovery_examples/previous.json \
  --previous-at 2026-12-25T11:00:30Z
```

All sources, assets, timestamps and records are invented. Omit both previous arguments for a single graph instead of a comparison. Valid graphs (including gaps and conflicts) return JSON and exit 0. Invalid input returns exit 2 without a graph. Exit 0 is never an authorization.

The sample crosses infrastructure, Kubernetes, DNS/network, CI/CD, workload identity and AI inventories. It produces nine currently observed assets, one stale-only asset, eight reported relationships (one with a stale endpoint), and one conflicting asset. Eleven of fourteen configured source slices claim completeness; the three other slices have missing, partial or stale-record evidence. Comparison identifies a newly observed application, service and domain and a previously observed service requiring review, not automatic retirement. These are fixture results, not coverage metrics from any real enterprise.

## Versioned contract

[Discovery v1](schemas/discovery-v1.json) defines a profile, normalized observation bundle, graph and comparison. Use the independently controlled profile to enumerate expected sources and inventory slices. Each slice is a single identity namespace and asset kind, associated with a source. Examples: one AWS account/region's compute inventory, a Kubernetes cluster's workload inventory, or a scoped application's AI tool inventory.

| Layer | Meaning |
|---|---|
| Profile | One tenant, source IDs/kinds, attributed independence groups, authorized slices, source-specific maximum age, allowed relationship kinds and target slices. |
| Bundle | Positive sightings and directed relationship claims per source slice; batch and evidence references, collection time, declared counts and source-declared completeness. |
| Graph | Exact stable asset/relationship IDs, separate provenance per claim, freshness, reported/conflicting/unknown attributes, unresolved endpoints, configured inventory coverage and content digests. |
| Comparison | Reconciles both raw bundles under the same profile at their respective evaluation times; identifies newly observed, changed, stale, still observed and missing sightings without inferring deletion. |

Identity is a tuple of tenant, authoritative namespace, asset kind and native stable ID. Namespaces must prevent collisions across providers, accounts, regions, clusters or other independent identity authorities. Use sanitized opaque IDs and provider-stable IDs; never place secrets, emails, raw credentials or sensitive customer data in identifiers. Matching is exact, including case. An adapter must normalize identities from different sources to the same canonical tuple only when it has independently established equivalence. No fuzzy name, hostname or IP matching is performed. Domain, service, application, workload and identity remain separate assets, connected by claims rather than conflated.

Sources are bounded by the independent profile, including exact expected source slices and separate relationship target/kind permissions. Relationships (e.g. routes_to, runs_on, deployed_from, authenticates_as, depends_on, uses_model, uses_tool) are directed and scoped within the tenant; they do not create synthetic target observations. A relationship to an unobserved or stale endpoint stays visible as an unresolved claim.

## Evidence and uncertainty

- Keep all source-attributed claims, including stale observations. The graph resolves bounded attributes (lifecycle, environment, network exposure, criticality) only from current non-unknown claims, flags disagreement and reports unknown when no current known value exists. A reported retirement still requires independent verification.
- Freshness is measured against an explicit UTC second-precision evaluation time and each source's allowed age. Both record observation time and batch collection time must be current, and observation must not follow collection. Future records are rejected.
- Multiple configured independence groups are attributed corroboration, not independently verified evidence or a confidence score. Multiple feeds sharing an upstream inventory should use the same independence group.
- Batches must reconcile their declared counts, and batch/evidence IDs and per-slice assets/relationships must be unique. Identifiers, enumerations and input sizes are bounded. The CLI limits each bundle to 8 MiB and the profile to the existing shared bounded input size; a bundle can contain up to 512 slices, 4096 asset observations and 4096 relationships. Duplicate JSON keys and non-integer/non-finite JSON numbers are rejected.
- Hashes bind content for repeatable review, not signatures or authentication. The adopter must obtain the profile and source evidence separately, authenticate actual collectors, protect their credentials, validate provenance and independently establish inventory scope. A submitted source ID, evidence ID, count or completeness claim is not proof.
- The comparator requires an older evaluation time and rejects identical bundle content. It is not a durable replay defense or a persistent inventory: a missing former asset is included in comparison changes, not synthesized as a fresh current-graph node. Retain history externally until a governed persistent inventory is implemented.

## Coverage without false assurance

| Slice result | Interpretation |
|---|---|
| `claimed_complete` | A timely batch declares complete coverage of this configured slice, with no stale records. Not independently proven. |
| `partial` / `unknown` | Source explicitly reports incomplete or unknown coverage. |
| `stale` / `stale_records_review_required` | Batch or records exceed the freshness policy. |
| `missing` | Expected batch absent; its counts are null, not zero. |

An explicit empty complete slice is a source claim of zero sightings, not proof that no assets exist. Configured slice counts are not a denominator for actual enterprise asset coverage. Even if every configured slice claims completeness, enterprise visibility remains `not_established`, telemetry readiness remains `not_assessed`, and live authorization remains false. Unknown, missing, stale and conflicting evidence must not silently reduce security risk or permit state changes.

## Next delivery phases

1. Read-only inventory export adapters (cloud, Kubernetes, DNS/network, CI/CD, identity and AI) with source scope, pagination/completeness and fidelity tests.
2. Asset-kind and context-specific security telemetry profiles defining expected signals, source provenance and freshness/field requirements.
3. Compare expected signals with independently measured delivery, freshness, quality and coverage; distinguish missing, stale, incomplete and unknown evidence.
4. Map assets and verified telemetry to detection prerequisites, exposure triage and existing independent policy/risk contracts.
5. Generate governed proposals to close visibility gaps; verify actual signal arrival before claiming recovery. High-impact actions remain separately approved; no production execution until operational gates are independently verified.

The detection platform and existing offline defense, exposure, learning and response contracts remain unchanged by this reference. They are downstream consumers in the target architecture; graph-to-context authorization and telemetry assurance are not implemented yet.
