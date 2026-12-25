# Tests

Store sanitized fixtures and expected outcomes. Organize by positive and negative cases, then domain or rule ID. Keep fixture schemas documented.

The experimental [defense simulation](../defense/README.md) uses synthetic records under `defense/examples/` and `tests/test_defense_simulation.py` for contract, risk, independent approval, denial, and simulation-only regression tests. Run them with `python -m unittest discover -s tests -p 'test_defense_simulation.py' -v`. These are not live authorization, identity attestation or enforcement tests.
