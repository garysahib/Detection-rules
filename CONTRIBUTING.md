# Contributing detection content

1. Create a feature branch; never commit detection changes directly to `main`.
2. Add portable source detections as Sigma YAML under the relevant technology and platform directory.
3. Use a descriptive filename and immutable UUID in `id`; do not reuse IDs when a rule is renamed or moved.
4. Include Sigma-required fields and repository metadata: `status`, `level`, `author`, `date`, `modified`, `references`, `tags`, and `falsepositives`.
5. Confirm the logsource and every referenced field against real telemetry. For Falcon-backed rules, follow [the mapping guide](docs/telemetry/falcon-elastic-mapping.md).
6. Add sanitized positive and negative test fixtures or explain why fixtures cannot safely be committed.
7. Run `python -m pip install -r requirements-ci.txt`, `sigma check <rule.yml>`, `python scripts/validate_rule_metadata.py`, and `python -m unittest discover -s tests -v`.
8. Open a pull request with the telemetry source, detection rationale, expected behavior, known blind spots, false positives, and deployment target.

Do not commit secrets, customer data, raw endpoint identifiers, or unredacted security events. A CI pass does not authorize production deployment; follow the [Elastic deployment lifecycle](docs/deployment/elastic-lifecycle.md).
