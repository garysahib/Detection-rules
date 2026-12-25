# Behavioral detection framework

Behavioral detectors evaluate sequences and aggregates of events against an explicit baseline or policy. They complement Sigma; they do not replace it.

Conceptual inspiration: [gadievron/cmdhist-frequency-analysis](https://github.com/gadievron/cmdhist-frequency-analysis). This implementation is a clean, process-telemetry-first reference; no upstream source code is imported. Review upstream licensing separately before reusing any upstream code or assets.\n\n## Phase 1 scope

This reference implementation is an offline, deterministic batch engine and a Linux command-frequency detector. It consumes JSON Lines containing normalized process-execution events, builds a baseline from a separate training dataset, evaluates a later dataset, and emits explainable findings.

It is not a streaming service, endpoint agent, EDR replacement, or production deployment. It does not read shell-history files. Process-execution telemetry is the primary evidence; shell history may be retained by an adopter as separately sourced context.

## Event contract

One JSON object per line:

- `@timestamp`: ISO-8601 timestamp (UTC recommended).
- `user.name`: stable user identity.
- `host.name`: stable host identity.
- `process.executable` or `process.name`: executable name/path.
- `process.command_line`: optional and never emitted in findings.

The engine extracts only the executable basename. It does not persist or emit command arguments, reducing accidental exposure of secrets and sensitive data. Adapters should preserve raw source evidence in their own governed telemetry pipeline and supply a normalized projection to this engine.

## Run locally

```bash
python scripts/run_behavioral_detection.py \
  --detector behavioral/detectors/endpoint/linux/command_frequency/detector.yaml \
  --training tests/behavioral/fixtures/command-frequency-training.jsonl \
  --evaluation tests/behavioral/fixtures/command-frequency-evaluation.jsonl \
  --output build/behavioral/findings.json
```

Install dependencies from `requirements-ci.txt`. Output is a JSON array conforming to `behavioral/schemas/finding.schema.json`.

## Behavioral safety principles

- Training and evaluation data are separate; evaluation events never update the baseline.
- No automatic baseline promotion or online learning.
- A cold-start entity is not anomaly-scored until it meets the configured minimum training observations.
- Baselines are scoped by user and host.
- Findings aggregate repeated activity per evaluation batch to limit alert floods.
- Only executable names and aggregate counts are emitted; raw command lines and arguments are not.
- Input events are treated as untrusted. Malformed records fail the run rather than being silently accepted.
- Watchlist matches are policy signals, not proof of maliciousness.
- A new executable is an investigative signal, not proof of compromise.

## Limitations and next steps

This batch engine does not provide streaming state storage, event-time windows, late-event correction, distributed aggregation, identity resolution, process lineage scoring, or SIEM runtime parity. Those require separate designs and adopter-specific validation. Baseline poisoning controls in this phase are achieved by keeping training data explicitly supplied and immutable during evaluation, not by claiming an automated poisoning-resistant learning system.
