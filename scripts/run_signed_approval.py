#!/usr/bin/env python3
"""Issue/accept a challenge-bound signed approval for a visibility simulation."""
import argparse,json,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError,load_json
from defense.collection_runtime import utc_now
from scripts.run_asset_discovery import load_bundle
from defense.signed_approval import ApprovalStore
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("bundle","profile","telemetry-profile","monitor-policy","evidence","visibility-policy","gateway-policy","database"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--assessment-at",required=True)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument("--proposal-id");g.add_argument("--request-id")
    p.add_argument("--auth",type=Path);p.add_argument("--signed-approval",type=Path);a=p.parse_args()
    if (a.request_id and not (a.auth and a.signed_approval)) or (a.proposal_id and (a.auth or a.signed_approval)):p.error("signed envelopes required only when accepting a request")
    try:
        args=(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),load_json(a.monitor_policy),load_bundle(a.evidence),load_json(a.visibility_policy),a.assessment_at)
        with ApprovalStore(a.database,load_json(a.gateway_policy)) as s:
            r=s.issue(args,a.proposal_id,utc_now()) if a.proposal_id else s.accept(args,a.request_id,load_json(a.auth),load_json(a.signed_approval),utc_now())
    except(ContractError,sqlite3.Error,RecursionError) as exc:print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "approval_storage_error"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
