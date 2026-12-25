#!/usr/bin/env python3
"""Evaluate scoped threat control and signal coverage evidence."""
import argparse,json,sys,yaml
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from scripts.run_asset_discovery import load_bundle
from defense.threat_coverage import evaluate
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("bundle","profile","context-policy","context-claims","telemetry-profile","monitor-policy","delivery-evidence","asset-mappings","exposures","control-policy","control-claims"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--at",required=True);a=p.parse_args()
    try:
        cat=yaml.safe_load((Path(__file__).resolve().parents[1]/"catalog/detections.yaml").read_text())
        r=evaluate(load_bundle(a.bundle),load_json(a.profile),load_json(a.context_policy),load_bundle(a.context_claims),load_json(a.telemetry_profile),load_json(a.monitor_policy),load_bundle(a.delivery_evidence),cat,load_bundle(a.asset_mappings),load_bundle(a.exposures),load_json(a.control_policy),load_bundle(a.control_claims),a.at)
    except(ContractError,RecursionError,OSError,yaml.YAMLError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "invalid_coverage_input"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
