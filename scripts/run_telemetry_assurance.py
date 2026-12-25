#!/usr/bin/env python3
"""Evaluate independently collected telemetry delivery receipts."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from scripts.run_asset_discovery import load_bundle
from defense.telemetry_assurance import assess

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","profile","telemetry-profile","monitor-policy","evidence"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--at",required=True)
    a=p.parse_args()
    try:
        result=assess(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),
                      load_json(a.monitor_policy),load_bundle(a.evidence),a.at)
    except (ContractError,RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "nesting_limit"),file=sys.stderr);return 2
    print(json.dumps(result,indent=2,sort_keys=True));return 0
if __name__=="__main__":
    sys.exit(main())
