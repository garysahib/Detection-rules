# Threat-centric control and detection coverage (experimental)

The compiler recomputes the threat model, environmental context, telemetry assurance and actual governed-catalog asset coverage from original inputs. A separately supplied policy authorizes source IDs, exact asset slices, permitted control IDs and report freshness, plus explicit threat/asset/detection bindings. A control-claim bundle binds the full generated threat-model digest; each claim names an exact scenario/control, observer, evidence ID, time, check method and reported result.

```bash
python scripts/run_threat_coverage.py --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json --context-policy defense/context_examples/policy.json \
  --context-claims defense/context_examples/claims.json --telemetry-profile defense/telemetry_examples/profile.json \
  --monitor-policy defense/telemetry_examples/monitor-policy.json --delivery-evidence defense/telemetry_examples/evidence.json \
  --asset-mappings defense/coverage_examples/mappings.json --exposures defense/coverage_examples/exposures.json \
  --control-policy defense/threat_coverage_examples/policy.json --control-claims defense/threat_coverage_examples/claims.json \
  --at 2026-12-25T12:00:30Z
```

Required control claims remain missing, stale, unknown, configuration/observation only, independently tested as reported, ineffective as reported or conflicting. A configuration review is not a test of efficacy. A negative or conflicting finding is not hidden by a positive claim. Flow controls require their source's scope to include both endpoints. Every required signal is checked for each applicable asset (both endpoints for a flow in this conservative reference); an absent profile or receipt is not a successful signal. Actual applicability and source/endpoint mappings require adopter review. A threat-to-detection binding references a real, explicitly asset-mapped catalog UUID; rule prerequisite evidence is distinct from runtime deployment or efficacy. Unmapped is explicit. No automatic one-rule-to-many-threat coverage is assumed.

The fictional example yields 51 scenarios with 80 individual control requirements: 77 without control evidence, one conflicting, one reported ineffective and one independently tested as reported. Two scenario/detection associations are explicitly mapped for review. This is not a percentage of enterprise threat coverage. The adopter must independently authenticate control tests, prove applicability, verify detection runtime and establish risk/recovery. No control effectiveness, threat coverage, enterprise completeness or state-changing authorization is asserted.
