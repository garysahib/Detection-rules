#!/usr/bin/env python3
"""Generate and evaluate bounded, simulation-only visibility repair proposals."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.run_asset_discovery import load_bundle
from defense.engine import ContractError,load_json
from defense.visibility_remediation import proposals,decide,verify_followup

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("bundle","profile","telemetry-profile","monitor-policy","evidence","policy"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--at",required=True)
    p.add_argument("--proposal-id");p.add_argument("--decision-at")
    p.add_argument("--approval",type=Path)
    p.add_argument("--new-bundle",type=Path);p.add_argument("--new-evidence",type=Path);p.add_argument("--new-at")
    a=p.parse_args()
    if bool(a.proposal_id)!=bool(a.decision_at) or (a.approval and not a.proposal_id):p.error("proposal ID and decision time required for approval")
    follow=bool(a.new_bundle or a.new_evidence or a.new_at)
    if follow and not all([a.new_bundle,a.new_evidence,a.new_at,a.approval,a.proposal_id]):p.error("follow-up requires new bundle, evidence, time and approved proposal")
    try:
        args=(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),load_json(a.monitor_policy),load_bundle(a.evidence),load_json(a.policy),a.at)
        if follow:r=verify_followup(*args,a.proposal_id,a.decision_at,load_json(a.approval),load_bundle(a.new_bundle),load_bundle(a.new_evidence),a.new_at)
        elif a.proposal_id:r=decide(*args,a.proposal_id,a.decision_at,load_json(a.approval) if a.approval else None)
        else:r=proposals(*args)
    except (ContractError,RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "nesting_limit"),file=sys.stderr);return 2
    print(json.dumps(r,indent=2,sort_keys=True));return 0
if __name__=="__main__":
    sys.exit(main())
