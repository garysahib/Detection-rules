#!/usr/bin/env python3
"""Compile evidence-bound feedback candidates or record an independent signed review."""
import argparse,json,sqlite3,sys,yaml
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from defense.collection_runtime import utc_now
from defense.continuous_learning import build_queue,FeedbackStore
from scripts.run_asset_discovery import load_bundle
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--previous-case",type=Path,required=True);p.add_argument("--case",type=Path,required=True)
    p.add_argument("--execution-db",type=Path);p.add_argument("--execution-policy",type=Path);p.add_argument("--execution-id",action="append",default=[])
    g=p.add_mutually_exclusive_group();g.add_argument("--issue");g.add_argument("--accept");g.add_argument("--receipt")
    p.add_argument("--feedback-db",type=Path);p.add_argument("--feedback-policy",type=Path);p.add_argument("--signed-review",type=Path)
    a=p.parse_args()
    try:
        catalog=yaml.safe_load((Path(__file__).resolve().parents[1]/"catalog/detections.yaml").read_text())
        inputs=(load_bundle(a.previous_case),load_bundle(a.case),catalog,a.execution_db,load_json(a.execution_policy) if a.execution_policy else None,a.execution_id)
        if a.issue or a.accept or a.receipt:
            if not a.feedback_db or not a.feedback_policy:p.error("feedback database and policy required")
            with FeedbackStore(a.feedback_db,load_json(a.feedback_policy)) as s:
                if a.issue:r=s.issue(inputs,a.issue,utc_now())
                elif a.accept:
                    if not a.signed_review:p.error("signed review required")
                    r=s.accept(inputs,a.accept,load_json(a.signed_review),utc_now())
                else:r=s.receipt(a.receipt)
        else:r=build_queue(*inputs)
    except (ContractError,sqlite3.Error,OSError,RecursionError,KeyError,ValueError,yaml.YAMLError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "invalid_feedback_input"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
