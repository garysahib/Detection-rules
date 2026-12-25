#!/usr/bin/env python3
"""Repeatable risk review and bounded defensive dependency/path comparison."""
import argparse,json,sys,yaml
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError
from scripts.run_asset_discovery import load_bundle
from defense.continuous_risk import review,compare
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--case",type=Path,required=True);p.add_argument("--previous-case",type=Path);p.add_argument("--max-hops",type=int,default=3)
    a=p.parse_args()
    try:
        cat=yaml.safe_load((Path(__file__).resolve().parents[1]/"catalog/detections.yaml").read_text())
        case=load_bundle(a.case)
        r=compare(load_bundle(a.previous_case),case,cat,a.max_hops) if a.previous_case else review(case,cat,a.max_hops)
    except(ContractError,RecursionError,OSError,KeyError,yaml.YAMLError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "invalid_risk_input"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
