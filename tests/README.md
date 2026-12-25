# Tests

Store sanitized fixtures and expected outcomes. Organize by positive and negative cases, then domain or rule ID. Keep fixture schemas documented.

The experimental [defense simulation](../defense/README.md) uses synthetic records under `defense/examples/` and `tests/test_defense_simulation.py` for contract, risk, independent approval, denial, and simulation-only regression tests. Run them with `python -m unittest discover -s tests -p 'test_defense_simulation.py' -v`. These are not live authorization, identity attestation or enforcement tests.

The [enterprise risk reference](../defense/enterprise-risk.md) uses synthetic snapshots and intelligence records under `defense/enterprise_examples/` and `tests/test_enterprise_risk.py`. Run `python -m unittest discover -s tests -p 'test_enterprise_risk.py' -v`. Tests cover zero-day and disclosed-CVE triage, evidence/source/freshness checks, context-bound approvals and no real execution. Fictional CVE-shaped IDs are not real vulnerability intelligence.

The [vulnerability intelligence adapters](../defense/vulnerability-intelligence.md) use fictional export bundles under `defense/intelligence_examples/` and regression tests in `tests/test_vulnerability_intelligence.py`. Run `python -m unittest discover -s tests -p 'test_vulnerability_intelligence.py' -v`. These tests do not query live feeds or scan deployed assets.

The [governed response lab](../defense/lab-response.md) uses `defense/response_examples/` and `tests/test_lab_response.py` to test typed mock execution, scope and approval, concurrent/idempotent dispatch, verification and rollback, emergency stop, rate limits, and local audit consistency. Run `python -m unittest discover -s tests -p 'test_lab_response.py' -v`. No real actuator, independently authenticated service, or production audit sink is tested.

The [enterprise asset discovery graph](../defense/asset-discovery.md) uses synthetic bundles in `defense/discovery_examples/` and `tests/test_asset_discovery.py`. Run `python -m unittest discover -s tests -p 'test_asset_discovery.py' -v`. Tests cover exact identity, source/slice scope, independent-group attribution, freshness, conflicts, missing inventory, unresolved relationships and comparison without inferred retirement. No live inventory or telemetry collection is tested.
