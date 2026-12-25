# GitHub repository inventory connector (experimental)

This first software-lifecycle connector discovers **source repositories**, not deployed applications. It integrates with the existing bounded collection-cycle, reconciliation, temporal history, and threat-model interfaces. It reads metadata only; repository contents, commits, PR diffs, CI job logs, build artifacts, and webhooks are intentionally out of scope.

## Setup and authority

1. Provision a dedicated GitHub App in your enterprise; grant only repository metadata read access, and install it on the intended organization with its approved repository selection. No contents, administration, actions, or write access is requested by this collector.
2. Configure an independently maintained inventory binding with `github_repository_projection_v1`, a `cicd` discovery source, `source_repository` asset kind, and a namespace representing the installation's approved scope. Pin the numeric App, installation and organization owner IDs and the expected selection (`all` or `selected`). See [synthetic config](github_examples/config.json). Use different namespaces/configured slices for distinct scopes; never merge them by name.
3. Supply a short-lived App JWT from an external trusted signing/broker service via the collector process environment variable `WARDLATTICE_GITHUB_APP_JWT`. The collector takes no app private key, never exports tokens, and issues a new metadata-read installation credential at collection time. It refuses broader returned token permissions. Credential issuance is the only POST; no repository mutation is authorized.
4. Run the existing collector under a trusted scheduler, with a fresh externally supplied JWT for each invocation. For example:

```bash
python scripts/collect_live_inventory.py --config /path/to/operator-config.json --cycle-id github-cycle-001 --github > /path/to/staging/github-cycle-001.tmp && \
  mv /path/to/staging/github-cycle-001.tmp /path/to/inbox/github-cycle-001.json
```

Publish completed files atomically to the watched inbox (write outside the watched directory, then rename on the same filesystem); use a unique cycle ID and operator-managed retention. The existing `run_collection_runtime.py` intake consumes and independently validates the sanitized cycle. Where multiple providers are enabled, use the existing scoped multi-provider collector invocation and a trusted combined configuration.

## Scope and security boundary

The collector verifies installation ID, App ID, organization ID, type, repository selection and non-suspension using the App credential before collection and after successful or partial positive collection. It mints an installation credential whose returned permissions must be exactly metadata read, and checks its expiration. The transport pins `https://api.github.com`, verified TLS, a versioned REST API, fixed paths, bounded response size and timeout, without redirects or ambient proxy routing. Link pagination is parsed and constrained to the expected sequential endpoint; count inconsistency, duplicates, cross-owner records, changed scope, capacity, denial, or incomplete pages cannot produce a false complete claim. Partial positive sightings survive only where the scope remains independently verified. No credentials, provider error payloads, descriptions, URLs, or permission payloads are exported.

GitHub Cloud only: GitHub Enterprise Server, enterprise proxy configurations and OAuth/fine-grained PAT alternatives are not implemented. Pagination is **not** a provider snapshot transaction; stable count and consecutive pages may still miss concurrent changes. A complete claim is limited to the accessible repository set of the configured installation, not an assurance of all enterprise repositories. Selected installations in particular can omit unapproved repositories. An independent inventory of installation/organization coverage is still needed. A repository no longer visible is not a confirmed deletion or retired application.

## Normalized evidence and graph semantics

- A stable native identity `github.com/repository/NUMERIC_ID` is keyed by tenant and configured namespace, never repo name. Rename/default branch/visibility and archive/disable changes are retained as fresh, source-attributed metadata and appear in graph comparison and temporal history. Cross-scope transfers do not create implicit equivalence.
- Metadata contains provider, repository ID, organization owner ID, full name, default branch (or unknown), visibility, archived and disabled flags. These fields can identify private repositories, so govern output and ledger access as confidential enterprise data. Other API fields are discarded. Unexpected metadata or unsupported branch spellings fail closed rather than being sanitized into falsely identified facts.
- Archive or disabled status can report an inactive **repository**; no fact about application deployment follows. Network exposure, environment and criticality remain unknown even for a public repository.
- The sample policy expects collection health, repo-change, authentication and administrative-change signals. These are required observations, **not** telemetry that this inventory connector collects or verifies. The repository integrity/audit/privilege threat hypotheses are review-only; there is no code-level vulnerability or runtime reachability assertion.

## Verification and next stages

Tests use synthetic installations and a mocked transport (no real GitHub credentials or org access required) for scoped auth, token permission, pagination, cross-owner invalidation, secret omission, diff, temporal retention, and expected security signals. Real authenticated enterprise conformance has not been performed. Later work introduces separately signed webhook ingestion, authoritative reconciliation, code/IaC analysis, CI/CD build intake, SBOM/provenance and deployed artifact correlation.

Provider references:
- [GitHub App installation authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)
- [GitHub Apps API](https://docs.github.com/en/rest/apps/apps?apiVersion=2026-03-10)
- [Installation repository list](https://docs.github.com/en/rest/apps/installations?apiVersion=2026-03-10)
- [REST pagination](https://docs.github.com/en/rest/using-the-rest-api/using-pagination-in-the-rest-api)
