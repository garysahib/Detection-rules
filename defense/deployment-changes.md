# Argo CD and Terraform change detection

These read-only collectors publish to the [change feed](github-changes.md). Each database is pinned to one tenant, environment and source configuration. Use separate protected ledgers for different sources. Run the collectors from a trusted deployment observer. Keep a stable, independent random secret of at least 32 bytes in WARDLATTICE_FINGERPRINT_KEY for each scope. A key change invalidates fingerprints, so rotate with a controlled baseline migration. No key is needed to consume the feed.

## Observe Argo CD Applications

Example argo.json for a single cluster and namespace:

```json
{"tenant_id":"lab","environment":"production","cluster_uid":"cluster-1","namespace":"argocd"}
```

Install the Kubernetes Python client in the collector environment. Give the observer get access to the kube-system namespace marker and list access to argoproj.io Applications in the configured namespace. Bind cluster_uid to the UID of the kube-system namespace. Schedule the following poll using an explicit trusted context or in-cluster.

```sh
python scripts/deployment_changes.py argocd --config argo.json --database argo.db --kube-context production
python scripts/deployment_changes.py argocd --config argo.json --database argo.db --after 0
```

Inventory uses immutable Kubernetes UIDs. A first complete list establishes the baseline and emits observations. Subsequent complete lists emit changes in the desired spec, sources, destination, sync policy, comparison revisions, operation result, health, sync status and deletion request. Multiple source revisions retain order. The observer stores keyed fingerprints of the spec and non-commit revisions. It excludes raw repository URLs, destinations, Helm values and error messages. Treat names and commit hashes as internal data. Cluster identity, resource version, pagination and scope failures leave the baseline intact. Absence requires review. A sync result reports controller state, with runtime verification and deployment provenance left to independent sources. Polling can miss transitions between observations.

## Observe a Terraform CI plan

Example terraform.json:

```json
{"tenant_id":"lab","environment":"production","workspace":"prod","pipeline_id":"ci-1"}
```

After an authorized CI planning step, use a private ephemeral job directory. Terraform plan JSON can contain plaintext secrets. Restrict access, never print it into job logs and remove it after processing. Provide a unique, stable CI run ID. The trusted CI publisher owns the binding of workspace, repository and plan. The JSON by itself does not authenticate those claims.

```sh
umask 077
terraform show -json saved.tfplan > "$PRIVATE_JOB_DIR/plan.json" &&
python scripts/deployment_changes.py terraform --config terraform.json --database terraform.db \
  --run-id "$CI_RUN_ID" --plan "$PRIVATE_JOB_DIR/plan.json"
python scripts/deployment_changes.py terraform --config terraform.json --database terraform.db --after 0
```

The input is Terraform JSON format 1.x, capped at 32 MiB and 4096 resource change/drift entries. Resource reviews distinguish plans from provider-reported drift, cover both replacement orders, moves, imports and forget actions, and flag destructive and access-boundary changes. The projection stores resource types and actions plus keyed fingerprints of addresses and changes. A run summary also records a fingerprint for replay protection. Unsupported actions or duplicate identities reject the run. Incomplete/errored plans require review. This code never applies a plan. Source file diffs without a generated plan, output-only changes and live resource verification are outside this collector's scope.

Read with --after and checkpoint next_after after handling each batch. Source evidence drives review topics. These queues never grant deployment authority. Validate live credentials, RBAC, source fidelity and retention under a controlled pilot.

[Argo CD Application specification](https://argo-cd.readthedocs.io/en/stable/user-guide/application-specification/) · [Kubernetes list semantics](https://kubernetes.io/docs/reference/using-api/api-concepts/) · [Terraform JSON format](https://developer.hashicorp.com/terraform/internals/json-format) · [Terraform show](https://developer.hashicorp.com/terraform/cli/commands/show)
