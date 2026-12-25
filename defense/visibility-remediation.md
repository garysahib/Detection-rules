# Governed visibility repair (experimental simulation)

This reference develops bounded proposals from the independently supplied [inventory and telemetry assurance inputs](telemetry-assurance.md), not from a model's arbitrary commands or a caller-supplied status flag. It follows the existing defense design: evidence first, independent policy, risk-proportionate decision, approval and separate follow-up. It is **simulation only**. No production collector installation, telemetry reconfiguration, rule changes, real actuator, credential access, automatic patch, real approval authentication, persistent replay protection or proof of causal remediation.

```bash
python scripts/run_visibility_remediation.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --telemetry-profile defense/telemetry_examples/profile.json \
  --monitor-policy defense/telemetry_examples/monitor-policy.json \
  --evidence defense/telemetry_examples/evidence.json \
  --policy defense/visibility_examples/policy.json \
  --at 2026-12-25T12:00:30Z
```

The sample produces 25 typed proposals. Select an exact proposal ID and add `--proposal-id ID --decision-at 2026-12-25T12:00:32Z` to evaluate the plan. The fictional AI agent's quality-gap proposal is `visibility-f79b05638f13b6f26e8421f3cd4ad9b4dc1e871ecd28fc1c70567e04cb69802a` and requires human approval. For this exact synthetic example only, add `--approval defense/visibility_examples/approval.json` for an approved simulation. Optionally add all of `--new-bundle defense/visibility_examples/followup-bundle.json --new-evidence defense/visibility_examples/followup-evidence.json --new-at 2026-12-25T13:00:32Z` to demonstrate a later complete independent receipt. All fixture identities, decisions and evidence are invented.

| Typed action | Fixed action-risk floor | Outcome |
| --- | --- | --- |
| record_review_marker | 10 | Allowlisted auto-simulation only, for missing/stale/partial/unknown inventory or delivery/profile/context evidence. No state change. |
| investigate_event_activity | 0 | Recommendation only for quiet/insufficient event-driven signals, never automatic pipeline changes. |
| restore_periodic_collection | 60 | Human approval required, only for an independently reported periodic gap with known active asset context. |
| correct_signal_mapping | 60 | Human approval required for reported data quality gaps, never a generated config/script. |

Higher asset criticality increases change-impact scores; missing or conflicted lifecycle/environment/exposure/criticality, stale assets, protected targets, disabled policy and unallowlisted actions block change simulation. Scores are illustrative, not calibrated real blast-radius measures. Proposal scope, graph/evidence/policy digests, immutable action and issue timestamp bind the exact review; an approval must be from an allowlisted independently attributed approver, not the proposer, bind the exact proposal and policy digest, be timely, unexpired and explicitly approve. Rejection or invalid approval denies. Policy is separately supplied; the requester cannot set the action-risk floor or override a blocker. Short bounded decision expiry is checked; live enforcement would need independently refreshed context at dispatch, authenticated approvals, scoped execution, idempotency, rate limits and independent kill/rollback controls.

Follow-up recomputes assurance at a later evaluation time, using the same discovery/telemetry/monitor policies. A complete usable receipt for each originally failing source must cover a window beginning at or after the simulated decision, on the exact currently observed asset and signal, without unresolved context or alternate-source review. Missing target, partial/stale evidence, an old window or a different source cannot establish recovery. Success is strictly `post_plan_signal_observed`; execution and causal remediation verification remain false. The existing lab response engine is a separate mock-execution reference. This visibility planner does not bypass or extend its authorization contracts.

The next operational phase must integrate authenticated collection, durable history, source-specific least-privilege real adapters, approval workflow, independent audit and measured rollout/rollback evidence before enabling any real corrections.
