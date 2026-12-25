#!/usr/bin/env python3
"""Read independent local outcome or separately authorize a local withdrawal."""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from defense.collection_runtime import utc_now
from defense.outcome_verification import readback,RollbackStore
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--database",type=Path,required=True);p.add_argument("--execution-policy",type=Path,required=True)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--readback");g.add_argument("--request-withdrawal");g.add_argument("--withdraw")
    p.add_argument("--rollback-policy",type=Path);p.add_argument("--signed-authorization",type=Path);a=p.parse_args()
    try:
        policy=load_json(a.execution_policy)
        if a.readback:r=readback(a.database,policy,a.readback)
        else:
            if not a.rollback_policy:p.error("rollback policy required")
            with RollbackStore(a.database,policy,load_json(a.rollback_policy)) as s:
                if a.request_withdrawal:r=s.issue(a.request_withdrawal,utc_now())
                else:
                    if not a.signed_authorization:p.error("signed authorization required")
                    r=s.withdraw(a.withdraw,load_json(a.signed_authorization),utc_now())
    except (ContractError,sqlite3.Error,RecursionError,KeyError,ValueError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "outcome_storage_error"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
