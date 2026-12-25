#!/usr/bin/env python3
"""Enrich observed asset graph with independently attributed environmental claims."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from scripts.run_asset_discovery import load_bundle
from defense.environment_context import enrich
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","profile","context-policy","claims"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--at",required=True);a=p.parse_args()
    try:r=enrich(load_bundle(a.bundle),load_json(a.profile),load_json(a.context_policy),load_bundle(a.claims),a.at)
    except (ContractError,RecursionError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "nesting_limit"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
