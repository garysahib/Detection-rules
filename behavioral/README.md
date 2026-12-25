# Behavioral detection framework

Behavioral detectors evaluate sequences and aggregates of events against an explicit baseline or policy. They complement Sigma; they do not replace it.

Conceptual inspiration: [gadievron/cmdhist-frequency-analysis](https://github.com/gadievron/cmdhist-frequency-analysis). This implementation is a clean, process-telemetry-first reference; no upstream source code is imported. Review upstream licensing separately before reusing any upstream code or assets.

## Phase 1 scope

This reference implementation is an offline, deterministic batch engine and a Linux command-frequency detector. It consumes JSON Lines containing normalized process-execution events, builds a baseline from a separate training dataset, evaluates a later dataset in bounded event-time windows, and emits explainable findings.

It is not a streaming service, endpoint agent, EDR replacement, or production deployment. It does not read shell-history files. Process-execution telemetry is the primary evidence; shell history may be retained by an adopter as separately sourced context.

## Event contract

One JSON object per line:

- `@timestamp`: ISO-8601 timestamp with timezone.
- `user.name`: stable user identity.
- `host.name`: stable host identity.
- `process.executable` or `process.name`: executable name/path.
- `event.id`: recommended stable source event identifier; repeated IDs are deduplicated within each input dataset.
- `process.command_line`: optional and never emitted in findings.

The engine extracts only the executable basename. It does not persist or emit command arguments, reducing accidental exposure of secrets and sensitive data. Adapters should preserve raw source evidence in their own governed telemetry pipeline and supply a normalized projection to this engine.

## Window and duplicate semantics

Evaluation uses fixed UTC tumbling windows. Each window is evaluated independently; counts from separate windows are never combined to satisfy the minimum spike count. The configured window is a batch/replay semantic, not a claim of streaming state or late-event handling. When `event.id` is present, duplicate IDs within the training dataset or within the evaluation dataset are counted once. Events without IDs are retained and cannot be reliably deduplicated by this reference engine.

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
- Training data must be approved, time-bounded, representative, and protected from unreviewed contamination. The detector's governance fields are declarative metadata; the engine does not independently attest approval, establish trustworthiness, or prevent poisoning.
- No automatic baseline promotion or online learning.
- A cold-start entity is not anomaly-scored until it meets the configured minimum training observations.
- Baselines are scoped by user and host.
- Findings aggregate repeated activity per bounded evaluation window to limit alert floods.
- Only executable names and aggregate counts are emitted; raw command lines and arguments are not.
- Input events are treated as untrusted. Malformed records fail the run rather than being silently accepted.
- Watchlist matches are policy signals, not proof of maliciousness.
- A new executable is an investigative signal, not proof of compromise.

## Limitations and next steps

This batch engine does not provide streaming state storage, sliding windows, late-event correction, distributed aggregation, identity resolution, process lineage scoring, or SIEM runtime parity. Those require separate designs and adopter-specific validation. Real telemetry validation is documented in [the adopter validation guide](../docs/adoption/behavioral-telemetry-validation.md). Synthetic replay is necessary but insufficient.
