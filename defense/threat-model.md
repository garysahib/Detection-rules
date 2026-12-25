# Living threat-model compiler (experimental advisory)

The deterministic compiler recomputes the [environmental context graph](environment-context.md) for each independently supplied observation cycle and generates scope-bound STRIDE-style threat hypotheses: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. It is a small auditable template reference, not a complete threat landscape, attack simulation, autonomous scanner or model-generated instruction engine.

```bash
python scripts/run_threat_model.py --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json --context-policy defense/context_examples/policy.json \
  --claims defense/context_examples/claims.json --at 2026-12-25T12:00:30Z
```

Stable scenario IDs bind tenant, template and exact asset/flow scope, independently of changing evidence and evaluation time. The model carries context-claim digests and graph/context bindings, asset criticality if reported, typed control requirements, and proposed telemetry signal IDs for the next control mapping phase. Reported adverse conditions (such as plaintext sensitive-data transport) are reviewable conditions, **not proof of attack or exploitability**. Missing, conflicting or stale context yields context_review; a non-adverse claim still requires control review. Same-zone flows and encrypted claims never prove safety. Candidate scenarios include identity assurance, privileged authorization, audit, availability, sensitive data, and AI tool integrity; no exploitation instructions or state-changing actions.

Template requirements are illustrative and intentionally conservative. Missing expected telemetry profiles, evidence of control effectiveness, exact detection mappings, platform applicability, attack paths, threat model delta and production risk calibration remain separate work. The report marks model completeness and live authorization false. Context could change or a scenario could disappear; that is not verified mitigation. No LLM is required to compile these baseline hypotheses; an optional model may propose review candidates in later guarded workflows, never authorize changes.
