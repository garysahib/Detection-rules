"""Bounded visibility repair planning, simulation-only governance and follow-up evidence."""
from defense.discovery import reconcile, require, validate, asset_id
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, sequence, identifier
from defense.telemetry_profiles import _ids
from defense.telemetry_assurance import assess

ACTIONS={"record_review_marker":10,"investigate_event_activity":0,"restore_periodic_collection":60,"correct_signal_mapping":60}
CHANGES={"restore_periodic_collection","correct_signal_mapping"}

def _controls(policy, tenant):
    exact(policy,"record_type contract_version tenant_id policy_id enabled proposer_id approvers allowed_actions protected_assets max_plan_age_seconds","invalid_visibility_policy")
    require(policy["record_type"]=="visibility_remediation_policy" and policy["contract_version"]=="1.0" and policy["tenant_id"]==tenant,"visibility_policy_scope_mismatch")
    identifier(policy["policy_id"]);identifier(policy["proposer_id"])
    _ids(policy["approvers"],128,"invalid_visibility_approvers")
    require(policy["proposer_id"] not in policy["approvers"],"visibility_self_approval")
    require(type(policy["enabled"]) is bool and type(policy["max_plan_age_seconds"]) is int and 1<=policy["max_plan_age_seconds"]<=3600,"invalid_visibility_policy_limits")
    sequence(policy["allowed_actions"],len(ACTIONS),"visibility_actions_limit")
    require(all(isinstance(a,str) and a in ACTIONS for a in policy["allowed_actions"]) and len(set(policy["allowed_actions"]))==len(policy["allowed_actions"]),"unknown_or_duplicate_visibility_action")
    sequence(policy["protected_assets"],4096,"visibility_protected_limit")
    for key in policy["protected_assets"]:
        validate("asset_key",key);require(key["tenant_id"]==tenant,"visibility_protected_scope_mismatch")
    require(len({asset_id(k) for k in policy["protected_assets"]})==len(policy["protected_assets"]),"duplicate_visibility_protected_asset")

def proposals(bundle, discovery_profile, telemetry_profile, monitor_policy, evidence, policy, assessed_at):
    assurance=assess(bundle,discovery_profile,telemetry_profile,monitor_policy,evidence,assessed_at)
    graph=reconcile(bundle,discovery_profile,assessed_at)
    _controls(policy,graph["tenant_id"])
    nodes={a["asset_id"]:a for a in graph["assets"]}
    policy_hash=digest(policy); evidence_hash=digest(assurance)
    protected={asset_id(k) for k in policy["protected_assets"]}
    output=[]
    def add(action, gap, scope, aid=None, sid=None, failing_sources=()):
        asset=nodes.get(aid)
        blockers=[]
        risk=ACTIONS[action]
        if action in CHANGES:
            if asset is None or asset["status"]!="observed_current":blockers.append("asset_not_current")
            elif any(asset["attributes"][k]["status"]!="reported" or asset["attributes"][k]["unknown_source_ids"]
                     for k in ("lifecycle","criticality","network_exposure","environment")):
                blockers.append("asset_context_unresolved")
            elif asset["attributes"]["lifecycle"]["value"]!="active":blockers.append("asset_not_active")
            if aid in protected:blockers.append("protected_asset")
            risk=min(100,risk+{"low":0,"medium":10,"high":30,"critical":40}.get(
                asset["attributes"]["criticality"]["value"] if asset else None,40))
        if not policy["enabled"]:blockers.append("policy_disabled")
        if action not in policy["allowed_actions"]:blockers.append("action_not_allowlisted")
        core={"record_type":"visibility_repair_proposal","contract_version":"1.0","mode":"simulation",
              "tenant_id":graph["tenant_id"],"issued_at":assessed_at,"proposer_id":policy["proposer_id"],
              "graph_id":graph["graph_id"],"assurance_digest":evidence_hash,"policy_digest":policy_hash,
              "scope":scope,"asset_id":aid,"signal_id":sid,"gap":gap,"failing_source_ids":sorted(failing_sources),
              "action":action,"action_risk":risk,"action_risk_band":"critical" if risk>=75 else "high" if risk>=50 else "low",
              "blockers":sorted(blockers),"live_authorization":False}
        output.append({"proposal_id":"visibility-"+digest(core),**core})
    for r in assurance["results"]:
        status=r["delivery_status"]
        scope={"asset":r["key"]}
        if status=="usable_observed":
            if not (r["context_review_required"] or r["source_review_required"]):continue
            gap="context_or_alternate_source_review";action="record_review_marker"
        else:
            gap=status
            action={"periodic_gap":"restore_periodic_collection","quality_gap":"correct_signal_mapping",
                    "event_driven_unobserved":"investigate_event_activity","event_driven_insufficient":"investigate_event_activity"}.get(status,"record_review_marker")
        failed=[x["source_id"] for x in r["receipts"] if x["status"] in ("quality_gap","periodic_gap")]
        add(action,gap,scope,r["asset_id"],r["signal"]["signal_id"],failed)
    for x in assurance["unprofiled_assets"]:
        add("record_review_marker","missing_telemetry_profile",{"asset":x["key"]},x["asset_id"])
    for c in graph["coverage"]:
        if c["status"]!="claimed_complete":
            add("record_review_marker","inventory_"+c["status"],{"source_id":c["source_id"],"slice":c["slice"]})
    return {"record_type":"visibility_repair_proposals","contract_version":"1.0","mode":"simulation","tenant_id":graph["tenant_id"],
            "assessed_at":assessed_at,"graph_id":graph["graph_id"],"policy_digest":policy_hash,
            "proposals":sorted(output,key=lambda x:x["proposal_id"]),"live_authorization":False}

def decide(bundle, discovery_profile, telemetry_profile, monitor_policy, evidence, policy, assessed_at, proposal_id, decision_at, approval=None):
    report=proposals(bundle,discovery_profile,telemetry_profile,monitor_policy,evidence,policy,assessed_at)
    proposal=next((x for x in report["proposals"] if x["proposal_id"]==proposal_id),None)
    require(proposal is not None,"unknown_visibility_proposal")
    start,now=timestamp(assessed_at),timestamp(decision_at)
    require(start<=now,"visibility_decision_before_assessment")
    blockers=list(proposal["blockers"])
    if (now-start).total_seconds()>=policy["max_plan_age_seconds"]:blockers.append("visibility_proposal_expired")
    if approval is not None:
        exact(approval,"record_type contract_version approval_id tenant_id approver_id proposal_digest policy_digest decision issued_at expires_at","invalid_visibility_approval")
        for k in ("approval_id","approver_id"):identifier(approval[k])
        require(approval["record_type"]=="visibility_approval" and approval["contract_version"]=="1.0" and approval["decision"] in ("approve","reject"),"invalid_visibility_approval")
        issued,expires=timestamp(approval["issued_at"]),timestamp(approval["expires_at"])
        if not (approval["tenant_id"]==proposal["tenant_id"] and approval["proposal_digest"]==digest(proposal)
                and approval["policy_digest"]==digest(policy) and approval["approver_id"] in policy["approvers"]
                and approval["approver_id"]!=proposal["proposer_id"] and start<=issued<=now<expires
                and (expires-start).total_seconds()<=policy["max_plan_age_seconds"]):
            blockers.append("invalid_visibility_approval_binding")
        elif approval["decision"]=="reject":blockers.append("visibility_approval_rejected")
    if blockers:status="deny"
    elif proposal["action"]=="investigate_event_activity":status="recommend_only"
    elif proposal["action"] in CHANGES:status="approved_simulation" if approval else "approval_required"
    else:status="auto_simulation"
    plan=None
    if status in ("approved_simulation","auto_simulation"):
        plan={"action":proposal["action"],"scope":proposal["scope"],"signal_id":proposal["signal_id"],
              "failing_source_ids":proposal["failing_source_ids"],"mode":"simulation",
              "verification":"independent_post_plan_delivery_receipts_required" if proposal["action"] in CHANGES else "review_marker_only",
              "rollback":"separate_review_and_authorization_required" if proposal["action"] in CHANGES else "no_state_changed"}
    return {"record_type":"visibility_repair_decision","contract_version":"1.0","mode":"simulation","proposal":proposal,
            "decision_at":decision_at,"decision":status,"reasons":sorted(set(blockers)),"approval_digest":digest(approval) if approval else None,
            "plan":plan,"executed":False,"live_authorization":False}

def verify_followup(bundle, discovery_profile, telemetry_profile, monitor_policy, evidence, policy, assessed_at,
                    proposal_id, decision_at, approval, new_bundle, new_evidence, new_at):
    decision=decide(bundle,discovery_profile,telemetry_profile,monitor_policy,evidence,policy,assessed_at,proposal_id,decision_at,approval)
    require(decision["decision"]=="approved_simulation" and decision["proposal"]["action"] in CHANGES,"visibility_followup_requires_approved_plan")
    require(timestamp(new_at)>timestamp(decision_at),"visibility_followup_not_later")
    report=assess(new_bundle,discovery_profile,telemetry_profile,monitor_policy,new_evidence,new_at)
    require(new_evidence["evidence_id"] != evidence["evidence_id"] and not ({r["receipt_id"] for r in new_evidence["receipts"]} & {r["receipt_id"] for r in evidence["receipts"]}), "visibility_followup_receipt_replay")
    p=decision["proposal"]
    x=next((r for r in report["results"] if r["asset_id"]==p["asset_id"] and r["signal"]["signal_id"]==p["signal_id"]),None)
    sources=set(p["failing_source_ids"])
    usable={r["source_id"] for r in x["receipts"] if r["status"]=="usable_observed"
            and timestamp(r["window_start"])>=timestamp(decision_at)} if x else set()
    # Never infer success from another source, older sample, partial window or a
    # disappearing target; a synthetic plan did not actually change anything.
    observed=bool(x and x["delivery_status"]=="usable_observed" and not x["source_review_required"]
                  and not x["context_review_required"] and sources and sources<=usable)
    return {"record_type":"visibility_followup","contract_version":"1.0","mode":"simulation",
            "decision_digest":digest(decision),"new_assurance_digest":digest(report),"status":"post_plan_signal_observed" if observed else "recovery_not_established",
            "executed":False,"causal_remediation_verified":False,"live_authorization":False}
