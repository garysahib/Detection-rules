# Pull request contribution checklist

Use this checklist when proposing a source, backend, detection, or framework change.

## All contributions

- [ ] Scope and intended adopter benefit are clear.
- [ ] Changes preserve source/backend separation and do not add unnecessary vendor lock-in.
- [ ] No credentials, secrets, customer data, or unredacted production telemetry are included.
- [ ] Documentation states assumptions, prerequisites, limitations, and evidence level.
- [ ] Relevant local validators and tests were run; results are reported accurately.
- [ ] CI passes before merge.

## Detection contributions

- [ ] Sigma rule has a stable UUID and accurate logsource.
- [ ] Rule is registered in the governed catalog.
- [ ] Required telemetry and field semantics are documented.
- [ ] Positive and negative cases are added or a gap is explicitly justified.
- [ ] False positives, blind spots, and lifecycle/maturity are documented.

## Source contributions

- [ ] Adapter manifest and mapping documentation are included.
- [ ] Event families, collection prerequisites, coverage gaps, provenance, and replay behavior are documented.
- [ ] Fixtures are accurately labeled and accompanied by provenance manifests where required.
- [ ] Original and unmapped evidence preservation is addressed.

## Backend contributions

- [ ] Product/version, query language, data model, and field projection are documented.
- [ ] Converter dependencies are pinned where applicable.
- [ ] Compilation and runtime evidence are distinguished.
- [ ] Unsupported semantics and required adopter-side configuration are explicit.
