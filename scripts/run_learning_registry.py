#!/usr/bin/env python3
"""Offline registry of independently reviewed baseline pointers and lab feedback."""
import argparse
import json
from pathlib import Path
import sqlite3
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from defense.learning_registry import LearningRegistry

def main():
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest="command",required=True)
    for mode in ("init","inspect","promote","rollback","feedback"):
        q=subs.add_parser(mode)
        q.add_argument("--db",type=Path,required=True)
        if mode!="inspect":q.add_argument("--at",required=True)
        if mode in ("init","promote"):
            for n in ("champion","candidate","evaluation","policy"):q.add_argument("--"+n,type=Path,required=True)
            q.add_argument("--evaluated-at",required=True)
        if mode=="init":q.add_argument("--governance",type=Path,required=True)
        if mode in ("promote","rollback"):q.add_argument("--approval",type=Path,required=True)
        if mode=="inspect":q.add_argument("--anchor")
        if mode=="feedback":
            for n in ("lab-db","receipt","review"):q.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    try:
        registry=LearningRegistry(a.db)
        if a.command in ("init","promote"):
            inputs=[load_json(getattr(a,n)) for n in ("champion","candidate","evaluation","policy")]
            if a.command=="init":
                registry=LearningRegistry.initialize(a.db,*inputs,load_json(a.governance),a.evaluated_at,a.at)
                result=registry.inspect()
            else:result=registry.promote(*inputs,a.evaluated_at,load_json(a.approval),a.at)
        elif a.command=="rollback":result=registry.rollback(load_json(a.approval),a.at)
        elif a.command=="feedback":result=registry.feedback(a.lab_db,load_json(a.receipt),load_json(a.review),a.at)
        else:result=registry.inspect(a.anchor)
    except (ContractError,sqlite3.Error,OSError,ValueError,KeyError,TypeError,RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "registry_storage_or_input_error"),file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,sort_keys=True))
    return 0

if __name__=="__main__":
    sys.exit(main())
