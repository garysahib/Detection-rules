#!/usr/bin/env python3
"""Evaluate scoped detection prerequisites and existing exposure triage."""
import argparse
import json
from pathlib import Path
import sys
import yaml
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.run_asset_discovery import load_bundle
from defense.engine import ContractError, load_json
from defense.asset_coverage import coverage

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","profile","telemetry-profile","monitor-policy","evidence","mappings","exposures"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--at",required=True)
    a=p.parse_args()
    try:
        # The governed catalog is repository-controlled, never supplied by a detection proposal.
        catalog=yaml.safe_load((Path(__file__).resolve().parents[1]/"catalog/detections.yaml").read_text(encoding="utf-8"))
        r=coverage(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),load_json(a.monitor_policy),
                   load_bundle(a.evidence),catalog,load_bundle(a.mappings),load_bundle(a.exposures),a.at)
    except (ContractError,RecursionError, OSError, yaml.YAMLError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "invalid_coverage_input"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":
    sys.exit(main())
