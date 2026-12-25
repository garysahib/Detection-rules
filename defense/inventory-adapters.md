# Read-only inventory export adapters (experimental)

These offline adapters normalize sanitized, independently collected export pages into the [asset discovery v1](asset-discovery.md) contract. They are **not live collectors or direct vendor API parsers**. The adopter owns authenticated, least-privilege collection, projection, authoritative identity mapping, scope/pagination verification, scheduler and durable evidence retention. No cloud credentials, live calls, scanning, state changes or SIEM dependence.

From the repo root:
```bash
python scripts/run_inventory_adapters.py \
  --exports defense/inventory_examples/exports.json \
  --bindings defense/inventory_examples/bindings.json \
  --profile defense/discovery_examples/profile.json \
  --at 2026-12-25T12:00:30Z > inventory.json
python scripts/run_asset_discovery.py \
  --bundle inventory.json --profile defense/discovery_examples/profile.json \
  --at 2026-12-25T12:00:30Z
```

## Projection formats and trust

The separate bindings document authorizes an exact tenant, source ID, discovery slice, adapter and collection scope. An export must echo the binding ID and exact scope, include a collection timestamp, completeness declaration and ordered pages. Each page has input/output opaque **sanitized cursor references** (not raw authentication tokens), declared row count and rows. The first cursor is null, each subsequent input must match its predecessor's output, and a complete export must have at least one page and terminate with null. Cycles, count mismatches, duplicate assets/bindings, unexpected sources and scopes fail closed. A partial export may stop with an open continuation; an unavailable export remains a missing slice. No binding may claim a broader slice than its actual independently established collection scope.

| Adapter | Scoped projection | Mapping |
| --- | --- | --- |
| aws_ec2_projection_v1 | Account ID and region; records with instance_id and state | cloud_compute, exact instance ID; reported lifecycle only. Network exposure, environment and criticality remain unknown. |
| kubernetes_list_projection_v1 | Cluster UID and one resource kind (Deployment, Pod, StatefulSet, DaemonSet, Job, CronJob, Service, Namespace); records with UID and resource_kind | workload, service or namespace; exact UID, all contextual attributes unknown. Presence does not prove readiness or reachability. |
| `github_repository_projection_v1` | Independently pinned GitHub App/installation/organization and repository selection; stable numeric repository IDs, bounded metadata | `source_repository`; repository scope only, no inferred runtime application. |
| generic_inventory_projection_v1 | Independently assigned authority ID; native_id and bounded discovery attributes | All existing asset kinds, including DNS, API, CI/CD, identity, artifact and AI inventory. No automatic cross-source equivalence. |

Configure separate canonical namespaces/source slices for distinct authorities and Kubernetes resource-kind collection scopes, including all required API resource types, clusters and accounts; otherwise a narrow export cannot represent the broader enterprise inventory. Only one binding is accepted per source slice. Stable IDs must be normalized by the authoritative collector. The initial adapters do not infer graph edges from labels, names, selectors, IPs or paths.

The output retains deterministic evidence IDs binding the original projection and binding contents; retain the original sanitized files to audit those digests. A complete page chain is only self-reported source evidence, never proof that collection permissions, selectors, filters or the upstream API covered every asset. A cursor chain can be fabricated; independently validate collector provenance and scope. Fixture success is not real product compatibility. Unsupported shape is rejected rather than silently dropping assets.

Limits: 512 bindings/exports/pages (aggregate pages), 4096 records total, existing 8 MiB export and bounded profile/binding CLI limits. The generic contract deliberately rejects free-text and extra fields. The sample yields five positive assets, three source-claimed complete slices, one partial slice and ten missing slices. No relationships or actual telemetry assurance. Future collectors can use these projection contracts without embedding product-specific code in graph reconciliation.
