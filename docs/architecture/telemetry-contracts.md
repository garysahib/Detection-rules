# Universal telemetry contract and validation

## Purpose

Every source integration declares what it collects, how it transforms events, which normalized contract/version it emits, and what evidence supports validation. This contract is source-neutral and does not require a specific SIEM.

## Layers

1. Producer evidence: preserve the original event or an immutable reference, subject to retention and privacy controls.
2. Source adapter: parse and normalize one producer/integration. Version the adapter independently from producer and schema.
3. Normalized contract: prefer OCSF where its event class and semantics fit. A documented alternative is allowed; do not force lossy mappings into OCSF.
4. SIEM projection: keep ECS, Splunk CIM, ASIM, and other backend models outside the source adapter.
5. Detection: prefer Sigma where semantics are supported. Backend-native logic is allowed when portable representation cannot preserve behavior.

## Adapter manifest

Copy `sources/_template/adapter.yaml` into each integration directory. Identify producer, product, integration, adapter version, event families, collection method, normalized contract/version, mapping document, provenance behavior, failure behavior, and coverage gaps.

Adapters preserve original evidence and unmapped fields, record source identity and transformation versions, quarantine malformed or unknown-version events, and document replay and filtering. Pre-detection sampling or dropping is prohibited for the security-complete detection stream.

## Fixture manifests

Every committed telemetry fixture has an adjacent `manifest.yaml` conforming to `schemas/contracts/telemetry-fixture-manifest.schema.json`. Fixture kinds are `synthetic`, `sanitized-production`, or `public-reference`. Paths must remain within the repository and point to existing files. Sanitized production fixtures require a redaction description and evidence reference.

## Validation levels

- `manifest`: validates metadata and repository path integrity.
- `repository-contract`: validates repository-owned structural and semantic invariants, including pinned OCSF version and event identifiers.
- `upstream-schema`: validates against a compiled upstream schema artifact with source release, commit, and digest recorded.

These levels are distinct. The current Falcon fixture is synthetic and validated at repository-contract level only. `schemas/ocsf/versions.lock.yaml` pins the historical OCSF version used by that fixture; it is not a copy of, nor a claim of conformance to, the full upstream OCSF schema.

## Schema upgrades

A schema upgrade updates the version lock, adapter manifests, fixtures, mapping tests, and release notes in one reviewed change. Do not use floating labels such as `latest`. Keep old versions available during migration. Unknown versions are quarantined or routed to an explicitly configured compatibility path, never silently treated as current.

## Portability

The adapter contract contains no SIEM-specific field names, query languages, deployment APIs, or privileges. Backend projections consume normalized events independently. OCSF is preferred, not mandatory; Sigma is preferred, not universal.
