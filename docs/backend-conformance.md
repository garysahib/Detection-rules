# SIEM backend conformance

## Purpose

Compile portable Sigma source against pinned pySigma backend plugins and maintain
an explicit compatibility record per detection and backend. The framework
separates three different claims:

1. **Compilation:** the pinned converter accepts the rule and emits a query.
2. **Projection validation:** required normalized fields are mapped correctly
   for the backend's data model.
3. **Runtime validation:** positive and negative events produce expected results
   in a named SIEM version and configuration.

Only the first claim is automated by the initial compiler smoke test. A
successful conversion is not proof of field mapping, query equivalence, alert
delivery, or production readiness.

## Run locally

```bash
python -m pip install --requirement requirements-ci.txt
python -m pip install --requirement requirements-backends-ci.txt
sigma plugin list --plugin-type backend
python scripts/validate_backend_conformance.py
```

## Compatibility states

- `supported`: compilation, field projection, and runtime behavior have evidence
  for the declared target version and configuration.
- `partial`: a usable reference exists, but one or more capabilities or
  environment validations remain outstanding.
- `not-tested`: no meaningful backend validation has been completed.
- `unsupported`: known incompatibility or missing required capability.

Do not promote a backend to `supported` based only on successful compilation.
Record backend product/version, query language, processing pipeline revision,
required data model, fixture evidence, and validation date before promotion.

## Current scope

The initial CI job compiles detections marked `partial` or `supported` using
pinned Elasticsearch and Splunk pySigma plugins. Entries marked
`not-tested` or `unsupported` are intentionally skipped and remain visible
in the compatibility manifest. Backend-specific query artifacts are generated
in a temporary directory and are not committed as authoritative deployment
artifacts.

The first CloudTrail detection remains untested for both backends until a
reviewed OCSF API Activity field projection is implemented. The PowerShell
rule's compilation smoke tests do not replace the separate CIM and ECS mapping
reviews or live SIEM tests.

## Adding a backend

Add a pinned plugin to `requirements-backends-ci.txt`, add an explicit
compatibility entry, and test the target's output format. Add a reviewed
processing pipeline when source field names or normalized contract semantics
must be translated. Keep backend-specific deployment configuration separate
from source adapter definitions.
