#!/usr/bin/env python3
"""Compile review-only drafts from independently recomputed facts and optional local model."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from defense.reasoning import ReplayReasoner, LoopbackReasoner
from defense.review_candidates import detection_drafts, mitigation_drafts

def main():
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest="task",required=True)
    for mode,options in (("detection",("champion","candidate","evaluation","policy")),("mitigation",("snapshot","profile"))):
        q=subs.add_parser(mode)
        for n in options:
            q.add_argument("--"+n,type=Path,required=True)
        g=q.add_mutually_exclusive_group(required=True)
        g.add_argument("--replay",type=Path)
        g.add_argument("--local-model")
        q.add_argument("--local-port",type=int,default=8080)
        q.add_argument("--at",required=True)
    a=p.parse_args()
    try:
        provider=ReplayReasoner(load_json(a.replay)) if a.replay else LoopbackReasoner(a.local_model,a.local_port)
        result=(detection_drafts(*(load_json(getattr(a,n)) for n in ("champion","candidate","evaluation","policy")),a.at,provider)
                if a.task=="detection" else mitigation_drafts(load_json(a.snapshot),load_json(a.profile),a.at,provider))
    except ContractError as exc:
        print("DENIED: "+str(exc),file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0

if __name__=="__main__":
    sys.exit(main())
