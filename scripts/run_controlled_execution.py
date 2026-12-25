#!/usr/bin/env python3
"""Explicit local staging executor; no real provider mutation."""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from defense.collection_runtime import utc_now
from scripts.run_asset_discovery import load_bundle
from defense.signed_approval import ApprovalStore
from defense.controlled_execution import ExecutionStore
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--execution-policy",type=Path,required=True);p.add_argument("--database",type=Path,required=True)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--stop",action="store_true");g.add_argument("--proposal-id")
    for n in ("bundle","profile","telemetry-profile","monitor-policy","evidence","visibility-policy","gateway-policy","approval-database"):p.add_argument("--"+n,type=Path)
    p.add_argument("--assessment-at");p.add_argument("--request-id");a=p.parse_args()
    try:
        with ExecutionStore(a.database,load_json(a.execution_policy)) as s:
            if a.stop:r=s.stop()
            else:
                if not all([a.bundle,a.profile,a.telemetry_profile,a.monitor_policy,a.evidence,a.visibility_policy,a.assessment_at]):p.error("original visibility inputs required")
                args=(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),load_json(a.monitor_policy),load_bundle(a.evidence),load_json(a.visibility_policy),a.assessment_at)
                if a.request_id:
                    if not all([a.gateway_policy,a.approval_database]):p.error("approval policy/database required")
                    with ApprovalStore(a.approval_database,load_json(a.gateway_policy)) as approval:r=s.dispatch(args,a.proposal_id,utc_now(),approval,a.request_id)
                else:r=s.dispatch(args,a.proposal_id,utc_now())
    except (ContractError,sqlite3.Error,RecursionError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "execution_storage_error"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
