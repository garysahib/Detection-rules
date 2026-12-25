#!/usr/bin/env python3
"""Print fictional checked-in risk-review inputs (no external collection)."""
import json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import load_json
ROOT=Path(__file__).resolve().parents[1]/"defense"
FILES={
 "bundle":"discovery_examples/current.json","discovery_profile":"discovery_examples/profile.json",
 "context_policy":"context_examples/policy.json","context_claims":"context_examples/claims.json",
 "telemetry_profile":"telemetry_examples/profile.json","monitor_policy":"telemetry_examples/monitor-policy.json",
 "delivery_evidence":"telemetry_examples/evidence.json","asset_mappings":"coverage_examples/mappings.json",
 "exposure_inputs":"coverage_examples/exposures.json","control_policy":"threat_coverage_examples/policy.json",
 "control_claims":"threat_coverage_examples/claims.json"}
def synthetic_case():return {**{k:load_json(ROOT/v) for k,v in FILES.items()},"evaluated_at":"2026-12-25T12:00:30Z"}
if __name__=="__main__":print(json.dumps(synthetic_case(),indent=2,sort_keys=True))
