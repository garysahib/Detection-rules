#!/usr/bin/env python3
"""Review-only reasoning with an offline replay or explicitly enabled local model."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from defense.reasoning import ReplayReasoner, LoopbackReasoner, reason_learning, reason_exposure

def main():
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="task", required=True)
    for mode, options in (("learning", ("champion","candidate","evaluation","policy")),
                          ("exposure", ("snapshot","profile"))):
        q = subs.add_parser(mode)
        for n in options:
            q.add_argument("--"+n, required=True, type=Path)
        g=q.add_mutually_exclusive_group(required=True)
        g.add_argument("--replay", type=Path)
        g.add_argument("--local-model")
        q.add_argument("--local-port", type=int, default=8080)
        q.add_argument("--at", required=True)
    a=p.parse_args()
    try:
        backend=ReplayReasoner(load_json(a.replay)) if a.replay else LoopbackReasoner(a.local_model,a.local_port)
        report=(reason_learning(*(load_json(getattr(a,n)) for n in ("champion","candidate","evaluation","policy")),a.at,backend)
                if a.task=="learning" else reason_exposure(load_json(a.snapshot),load_json(a.profile),a.at,backend))
    except ContractError as exc:
        print("DENIED: "+str(exc),file=sys.stderr)
        return 2
    print(json.dumps(report,indent=2,sort_keys=True))
    return 0

if __name__=="__main__":
    sys.exit(main())
