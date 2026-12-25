# SIEM backend conformance

## Purpose

The portable Sigma rule is the source of truth. This framework compiles declared rules with pinned pySigma backends and checks that required source-field references survive conversion. Generated queries are written to `build/backend-conformance/<target>/<detection-id>.query` during CI.

## Pinned toolchain and plugin registration

The isolated backend validation environment is defined in `requirements-backend-ci.txt`. After installing the pinned packages, CI registers the Elasticsearch and Splunk backends with Sigma CLI using `sigma plugin install`. Package installation alone does not guarantee that a backend is registered as an available conversion target in current Sigma CLI releases.

The current reference targets are `elasticsearch` and `splunk`. Both run with `--without-pipeline` so this first pass preserves the rule's declared field names rather than silently applying an unrelated vendor mapping. A production deployment should use a reviewed processing pipeline and explicit field projection. Elasticsearch query output is the backend's default format; backend-specific formats can be declared explicitly as the conformance matrix expands.

## Compatibility states

- `supported`: conversion, field mapping, and target-runtime behavior have been validated with documented evidence.
- `partial`: only a subset of required behavior or target integration has evidence; limitations must be explicit.
- `not-tested`: no meaningful backend validation has been completed.
- `unsupported`: the backend cannot preserve the required detection semantics.

A successful converter run only proves that the pinned converter emitted a query. Required-field checks catch obvious mapping loss; they do not prove null behavior, case semantics, event-time handling, aggregation windows, suppression, query performance, alert delivery, or runtime equivalence.

## Current scope

The first conformance entry compiles the PowerShell encoded-command Sigma rule for Elasticsearch and Splunk. Both remain `partial`. The Splunk CIM Processes projection and its native SPL reference remain separately maintained; the generic Sigma-to-SPL output is not a replacement for the CIM-based search.

## Promotion evidence

Before changing a backend to `supported`, attach:
1. Target product and version, data model, and relevant configuration.
2. Verified source-to-target field mappings and preservation behavior.
3. Positive and negative execution results using the same sanitized event fixtures.
4. Query semantics review, including case/null/time behavior and any backend-specific processing.
5. Operational evidence for scheduling, permissions, performance, alert routing, and rollback.

Never promote a backend based on compilation alone.
