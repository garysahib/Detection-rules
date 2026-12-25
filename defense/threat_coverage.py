"""Map generated threat hypotheses to independently attributed control and detection evidence."""
from collections import defaultdict
from defense.threat_model import model
from defense.environment_context import enrich
from defense.asset_coverage import coverage
from defense.telemetry_assurance import assess
from defense.discovery import require,validate
from defense.engine import digest,timestamp
from defense.inventory_adapters import exact,identifier,sequence
MAX_CONTROL_CLAIMS=16384

def evaluate(bundle,discovery_profile,context_policy,context_claims,telemetry_profile,monitor_policy,delivery_evidence,
             catalog,asset_mappings,exposure_inputs,control_policy,control_claims,evaluated_at):
    threats=model(bundle,discovery_profile,context_policy,context_claims,evaluated_at)
    context=enrich(bundle,discovery_profile,context_policy,context_claims,evaluated_at)
    assurance=assess(bundle,discovery_profile,telemetry_profile,monitor_policy,delivery_evidence,evaluated_at)
    mapped=coverage(bundle,discovery_profile,telemetry_profile,monitor_policy,delivery_evidence,catalog,asset_mappings,exposure_inputs,evaluated_at)
    tenant=threats["tenant_id"];now=timestamp(evaluated_at);tm_hash=digest(threats)
    exact(control_policy,"record_type contract_version tenant_id policy_id sources detection_bindings","invalid_threat_control_policy")
    require(control_policy["record_type"]=="threat_control_policy" and control_policy["contract_version"]=="1.0" and control_policy["tenant_id"]==tenant,"threat_control_policy_scope_mismatch")
    identifier(control_policy["policy_id"]);sequence(control_policy["sources"],128,"control_source_limit")
    sources={}
    for s in control_policy["sources"]:
        exact(s,"source_id max_age_seconds slices control_ids","invalid_control_source");sid=identifier(s["source_id"])
        require(sid not in sources and type(s["max_age_seconds"]) is int and 1<=s["max_age_seconds"]<=604800,"invalid_control_source")
        sequence(s["slices"],512,"control_slice_limit");sequence(s["control_ids"],128,"control_id_limit")
        for k in s["slices"]:validate("slice",k)
        for control in s["control_ids"]:identifier(control)
        slices={(k["namespace"],k["kind"]) for k in s["slices"]}
        require(slices and len(slices)==len(s["slices"]) and s["control_ids"] and len(set(s["control_ids"]))==len(s["control_ids"]),"invalid_control_scope")
        sources[sid]=(s,slices)
    scenarios={s["scenario_id"]:s for s in threats["scenarios"]}
    assets={a["asset_id"]:a for a in context["assets"]}
    flows={f["flow_id"]:f for f in context["flows"]}
    def keys(s):
        scope=s["scope"]
        if "asset_id" in scope:return [assets[scope["asset_id"]]["key"]]
        f=flows[scope["flow_id"]];return [f["from_key"],f["to_key"]]
    def asset_ids(s):
        scope=s["scope"]
        return [scope["asset_id"]] if "asset_id" in scope else [scope["from_asset_id"],scope["to_asset_id"]]
    exact(control_claims,"record_type contract_version tenant_id threat_model_digest claims","invalid_control_claims")
    require(control_claims["record_type"]=="threat_control_claims" and control_claims["contract_version"]=="1.0"
            and control_claims["tenant_id"]==tenant and control_claims["threat_model_digest"]==tm_hash,"control_model_binding_mismatch")
    sequence(control_claims["claims"],MAX_CONTROL_CLAIMS,"control_claim_limit")
    seen,ids,claims=set(),set(),defaultdict(list)
    for c in control_claims["claims"]:
        exact(c,"scenario_id control_id source_id evidence_id observed_at method state","invalid_control_claim")
        sc=identifier(c["scenario_id"]);cid=identifier(c["control_id"]);sid=identifier(c["source_id"]);eid=identifier(c["evidence_id"])
        require(sc in scenarios and cid in scenarios[sc]["required_controls"] and sid in sources and eid not in ids and (sc,cid,sid) not in seen,"unknown_or_duplicate_control_claim")
        ids.add(eid);seen.add((sc,cid,sid));source,slices=sources[sid]
        require(cid in source["control_ids"] and all((k["namespace"],k["kind"]) in slices for k in keys(scenarios[sc])),"control_claim_scope_mismatch")
        require(c["method"] in ("configuration_review","independent_test","telemetry_review") and c["state"] in ("reported_effective","reported_ineffective","unknown"),"invalid_control_result")
        t=timestamp(c["observed_at"]);require(t<=now,"future_control_claim")
        claims[(sc,cid)].append({**c,"fresh":(now-t).total_seconds()<=source["max_age_seconds"],"claim_digest":digest(c)})
    detection_results={(d["asset_id"],d["detection_id"]):d for d in mapped["detections"]}
    binding_results=defaultdict(list);slots=set()
    sequence(control_policy["detection_bindings"],4096,"threat_detection_binding_limit")
    for b in control_policy["detection_bindings"]:
        exact(b,"scenario_id asset_id detection_id","invalid_threat_detection_binding")
        sc,aid,rid=map(identifier,(b["scenario_id"],b["asset_id"],b["detection_id"]))
        require(sc in scenarios and aid in asset_ids(scenarios[sc]) and (aid,rid) in detection_results and (sc,aid,rid) not in slots,"invalid_or_duplicate_threat_detection_binding")
        slots.add((sc,aid,rid));binding_results[sc].append(detection_results[(aid,rid)])
    telemetry={(r["asset_id"],r["signal"]["signal_id"]):r for r in assurance["results"]}
    results=[]
    for s in threats["scenarios"]:
        sc=s["scenario_id"];control_results=[];signals=[]
        for cid in s["required_controls"]:
            rows=sorted(claims.get((sc,cid),[]),key=lambda c:c["source_id"])
            fresh=[c for c in rows if c["fresh"]]
            states={c["state"] for c in fresh}
            if "reported_ineffective" in states:status="conflicting_claims" if "reported_effective" in states else "ineffective_reported"
            elif any(c["state"]=="unknown" for c in fresh):status="unknown_control"
            elif any(c["method"]=="independent_test" and c["state"]=="reported_effective" for c in fresh):status="effective_test_reported"
            elif "reported_effective" in states:status="configured_or_observed_claim_only"
            else:status="stale_control_evidence" if rows else "no_control_evidence"
            control_results.append({"control_id":cid,"status":status,"claims":rows})
        for aid in asset_ids(s):
            for sid in s["required_signal_ids"]:
                r=telemetry.get((aid,sid));status=r["delivery_status"] if r else "signal_not_profiled"
                signals.append({"asset_id":aid,"signal_id":sid,"status":status,"review_required":r is None or status!="usable_observed" or r["context_review_required"] or r["source_review_required"]})
        detections=binding_results.get(sc,[])
        results.append({"scenario":s,"controls":control_results,"signals":signals,
                        "detections":[{"detection_id":d["detection_id"],"asset_id":d["asset_id"],"status":d["status"],
                                       "runtime_detection_status":d["runtime_detection_status"]} for d in detections],
                        "detection_mapping_status":"mapped_for_review" if detections else "not_mapped",
                        "control_effectiveness_established":False,"threat_coverage_established":False,"review_required":True})
    return {"record_type":"threat_control_coverage","contract_version":"1.0","mode":"advisory","tenant_id":tenant,
            "evaluated_at":evaluated_at,"graph_id":threats["graph_id"],"threat_model_digest":tm_hash,
            "assurance_digest":digest(assurance),"asset_coverage_digest":digest(mapped),"control_policy_digest":digest(control_policy),
            "control_claims_digest":digest(control_claims),"results":results,"exposures":mapped["exposures"],
            "enterprise_visibility":"not_established","live_authorization":False}
