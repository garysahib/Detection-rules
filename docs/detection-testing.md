# Detection replay and validation

The repository provides deterministic event replay for a deliberately small,
documented Sigma subset. It makes positive and negative behavior executable in
CI without requiring access to a commercial SIEM.

## Run locally

```bash
python -m pip install --requirement requirements-ci.txt
python scripts/run_detection_tests.py
python -m unittest discover -s tests -p 'test_*.py' -v
```

## Add a test case

Add a JSON event fixture and a case to `tests/detection-cases.yaml` with a
unique ID, repository-relative rule and event paths, and an explicit boolean
`expected_match`. Include both positive and negative cases. Keep fixtures
synthetic or approved and sanitized; never commit customer identifiers,
secrets, or unredacted production telemetry.

## Supported replay semantics

The current evaluator supports named Sigma selections joined by `and` and
`or`, with exact matching and the `contains`, `endswith`, and `startswith`
modifiers. String matching for these modifiers is case-insensitive. Unsupported
modifiers, condition syntax, missing selections, and paths outside the repository
fail closed. Extend the evaluator only with focused tests and documented Sigma
semantics; do not silently approximate unsupported constructs.

## What this proves—and what it does not

A passing replay proves that the checked-in event fixtures produce the expected
result under this evaluator's supported subset. It does not prove full Sigma
specification compatibility, source collection completeness, production event
semantics, backend query equivalence, alert delivery, or runtime enforcement.
Continue to use `sigma check` for Sigma syntax validation and validate backend
projections in named Elastic/Splunk versions and environments before claiming
backend compatibility or promoting a detection.
