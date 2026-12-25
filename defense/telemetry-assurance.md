# Telemetry delivery and quality assurance (experimental offline)

This stage compares [expected security telemetry](telemetry-profiles.md) with independently acquired, minimized observation-window receipts. It recomputes discovery and expectations from original inputs; it never trusts a caller-provided graph or readiness flag. It does not fetch logs, implement continuous scheduling, query a SIEM, authenticate the monitor or certify coverage.

```bash
python scripts/run_telemetry_assurance.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --telemetry-profile defense/telemetry_examples/profile.json \
  --monitor-policy defense/telemetry_examples/monitor-policy.json \
  --evidence defense/telemetry_examples/evidence.json \
  --at 2026-12-25T12:00:30Z
```

The separately managed monitor policy scopes eligible monitors to exact tenant, source IDs and namespace/asset-kind slices and sets maximum receipt/window-end age. The receipt bundle binds the exact computed graph and telemetry-profile digest. Each receipt identifies the exact expectation, asset tuple, signal's allowed source, monitor, collection window start/end, observation time, complete/partial/unknown capture status, reported total event count, valid sample count, per-required-field presence counts, and last event time (null when no events). The monitor must test actual value/type/semantic fidelity externally; a count is an attributed claim, not proof of parsing correctness or event authenticity. No raw events, credentials or PII are needed in this contract.

Receipts cannot cross assets, monitors, tenants or sources; duplicates, future/inconsistent times, impossible counts and mismatched profile/graph bindings are denied. One receipt per expectation/source prevents arbitrary selection between conflicting submissions. Preserve all accepted source records and their digests; compare separately obtained input windows in future continuous assurance. Receipt windows must match the signal's exact configured duration and end within the monitor freshness policy; otherwise they cannot establish a current complete sample. Measurement is over that observed window, not the entire enterprise or a guarantee about events after its end.

| Result | Meaning |
| --- | --- |
| usable_observed | A fresh, source-scoped complete window reports enough valid samples, all required fields and a recent event. Alternate source gaps remain visible. |
| quality_gap | An otherwise current complete window reports invalid events or missing required fields. |
| periodic_gap | All configured alternative sources report complete timely windows but lack sufficient recent periodic observations. |
| event_driven_unobserved / event_driven_insufficient | A complete event-driven window has no observations or too few/recent observations. Quiet activity is not proof of pipeline failure; investigate or use a separately authorized end-to-end test. |
| stale_evidence / partial_or_unknown_evidence / no_delivery_evidence | Cannot verify delivery. Missing receipts are not empty windows. |
| asset_stale_review | Inventory presence is stale; telemetry is not treated as proof of current asset context. |

Unprofiled assets, conditional context review and alternate source gaps remain visible. Even usable observations do not prove all expected events arrived, prove detection parity, or grant approval. Confidence in inventory completeness and genuine independent measurement remains adopter-owned. The sample includes 25 expectations: three usable, two quality gaps, one periodic gap, one event-driven unobserved, one stale receipt, one partial/unknown, two stale-asset reviews, and fourteen with no evidence. No live authorization.
