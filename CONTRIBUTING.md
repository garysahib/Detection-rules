# Contributing to Wardlattice

Review the [autonomous defense vision and roadmap](docs/architecture/autonomous-defense-roadmap.md) for the project's direction. The current contribution workflow supports detection content, integrations, and test evidence. The experimental [defense simulation](defense/README.md) has separate versioned proposal, context, policy, approval and result contracts. Defense changes require threat-boundary review, negative-path tests and accurate evidence claims; do not add live actuators, credential handling or production approval claims to the simulation reference. Future response and learning features require independent security designs and review. The [enterprise context and exposure risk reference](defense/enterprise-risk.md) additionally requires exact component/scope and intelligence identity binding, reviewed source provenance, explicit missing data, and no claim of proven exploitation or remediation from synthetic vulnerability fixtures.

Start with the [adoption guide](docs/adoption/README.md). It explains how to reuse this repository and how to add a source adapter or SIEM backend without coupling the two.

1. Create a feature branch; never commit detection changes directly to `main`.
2. Add portable source detections as Sigma YAML under the relevant technology and platform directory. Keep Sigma `logsource` accurate for the telemetry the rule requires.
3. Use a descriptive filename and immutable UUID in `id`; do not reuse IDs when a rule is renamed or moved.
4. Include Sigma-required fields and repository metadata: `status`, `level`, `author`, `date`, `modified`, `references`, `tags`, and `falsepositives`.
5. Confirm field names and semantics against the source adapter contract and representative events. Do not assume ECS, OCSF, or a vendor schema unless the rule explicitly targets it.
6. Add sanitized positive and negative fixtures or explain why fixtures cannot safely be committed. Label fixtures synthetic, sanitized-production, or public-reference.
7. Add or update source adapter documentation under `sources/` and backend-specific mappings under the relevant backend directory. Use the [source contribution guide](docs/adoption/add-a-source.md) and [backend contribution guide](docs/adoption/add-a-backend.md).
8. Register every portable Sigma rule in `catalog/detections.yaml`. Include an accountable owner, lifecycle/maturity, hypothesis, telemetry prerequisites and required fields, test evidence level, backend compatibility state and limitations, false-positive guidance, and review dates. Use `taxonomy/domains.yaml` for approved repository domains and subdomains.
9. Run the relevant validators and tests. At minimum, install `requirements-ci.txt`, run the Sigma syntax check, metadata/catalog/telemetry validators, and `python -m unittest discover -s tests -v`. For backend changes, also run the pinned backend conformance workflow.
10. Open a pull request with telemetry source, detection rationale, expected behavior, known blind spots, false positives, backend targets, and validation evidence. Use the [contribution checklist](docs/adoption/contribution-checklist.md).

Do not commit secrets, customer data, raw endpoint identifiers, or unredacted security events. Synthetic fixtures prove test logic only; they do not prove production event shape or collection coverage. A CI pass does not authorize production deployment; follow the backend's controlled deployment lifecycle.
