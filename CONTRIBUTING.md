# Contributing detection content

1. Create a feature branch; never commit detection changes directly to `main`.
2. Add portable source detections as Sigma YAML under the relevant technology and platform directory. Keep Sigma `logsource` accurate for the telemetry the rule requires.
3. Use a descriptive filename and immutable UUID in `id`; do not reuse IDs when a rule is renamed or moved.
4. Include Sigma-required fields and repository metadata: `status`, `level`, `author`, `date`, `modified`, `references`, `tags`, and `falsepositives`.
5. Confirm field names and semantics against the source adapter contract and representative events. Do not assume ECS, OCSF, or a vendor schema unless the rule explicitly targets it.
6. Add sanitized positive and negative fixtures or explain why fixtures cannot safely be committed. Label fixtures synthetic, sanitized-production, or public-reference.
7. Add or update source adapter documentation under `sources/` and backend-specific mappings under the relevant backend directory.
8. Register every portable Sigma rule in `catalog/detections.yaml`. Include an accountable owner, lifecycle/maturity, hypothesis, telemetry prerequisites and required fields, test evidence level, backend compatibility state and limitations, false-positive guidance, and review dates. Use `taxonomy/domains.yaml` for approved repository domains and subdomains.
9. Run `python -m pip install -r requirements-ci.txt`, `sigma check <rule.yml>`, `python scripts/validate_rule_metadata.py`, `python scripts/validate_detection_catalog.py`, `python scripts/validate_pipeline_policy.py`, `python scripts/validate_ocsf_contract.py`, and `python -m unittest discover -s tests -v`.
10. Open a pull request with telemetry source, detection rationale, expected behavior, known blind spots, false positives, backend targets, and validation evidence.

Do not commit secrets, customer data, raw endpoint identifiers, or unredacted security events. Synthetic fixtures prove test logic only; they do not prove production event shape or collection coverage. A CI pass does not authorize production deployment; follow the backend's controlled deployment lifecycle.
