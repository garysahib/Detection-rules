# Continuous threat, exposure and dependency review (experimental advisory)

This reference composes the [threat-centric control coverage](threat-coverage.md) with bounded graph analysis and existing zero-day/n-day exposure triage. Recompute original independently supplied inputs; never accept a caller's risk score or assertion that a threat was fixed.

```bash
python scripts/build_synthetic_risk_case.py > /tmp/synthetic-risk-case.json
python scripts/run_continuous_risk.py --case /tmp/synthetic-risk-case.json --max-hops 3
```

The case object contains the original discovery bundle/profile, context policy/claims, telemetry profile/monitor policy/delivery receipts, asset mappings/exposure inputs, control policy/claims and explicit evaluation time. The example builder reads only checked-in fictional fixtures. For an independently obtained prior case, add --previous-case with an older evaluation time. Each case is independently recomputed against the repository catalog. Stable threat IDs classify new, changed, unchanged or no-longer-observed hypotheses. A missing scenario is not closure; neither a better control claim nor a disappearing asset proves recovery.

The reported priority is an illustrative review queue, not calibrated probability, an exploitation forecast or authorization. High attention identifies a scenario associated with high reported exposure priority or an adverse condition/negative control claim on a high/critical asset. Exposure scores and zero-day/CVE classifications come from the existing risk reference. Unknown/missing exposure and telemetry/control gaps remain review, not zero risk.

Two deliberately distinct graph views:

- Flow review paths: shortest bounded directed paths along currently attributed flows with resolved endpoint zones, starting at currently reported internet-exposed assets. These are **data flow review paths, not confirmed attack paths, exploit steps, live connectivity or proof of lateral movement**.
- Dependency impact paths: reverse directed dependencies (runs_on, depends_on, authenticates_as, uses_component, deployed_from, stores_data, uses_model, uses_tool) starting at current assets with reported exposure assessment scores. They identify consumers for business-impact investigation, not measured blast radius.

No inferred paths from names or missing endpoints; unresolved or stale edges are explicitly reported. Breadth-first traversal retains one bounded shortest path per pair/start, avoids cycles, accepts 1–5 hops and denies excessive path counts (4096 per view). It does not enumerate all routes or assess firewall/authorization/control efficacy. The fixture produces 51 reviews (9 high attention), three flow review paths, one dependency impact path and two unresolved edges. Continuous scheduling, live topology validation, actual reachability/impact testing and causal recovery remain future work. No state-changing authority.
