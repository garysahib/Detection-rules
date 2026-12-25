"""Bounded defensive path, blast-radius and threat-change review from original evidence."""
from collections import defaultdict,deque
from defense.environment_context import enrich
from defense.threat_coverage import evaluate
from defense.engine import digest,timestamp
from defense.discovery import require
from defense.inventory_adapters import exact

DEPENDENCIES={"depends_on","runs_on","authenticates_as","uses_component","deployed_from","stores_data","uses_model","uses_tool"}
MAX_PATHS=4096
CASE_FIELDS="bundle discovery_profile context_policy context_claims telemetry_profile monitor_policy delivery_evidence asset_mappings exposure_inputs control_policy control_claims evaluated_at"

def _paths(adjacency,starts,max_hops):
    paths=[]
    for start in sorted(starts):
        visited={start};queue=deque([(start,[],[])])
        while queue:
            node,nodes,edges=queue.popleft()
            if len(edges)>=max_hops:continue
            for target,eid in sorted(adjacency.get(node,[])):
                if target in visited:continue
                visited.add(target);nn=nodes+[target];ee=edges+[eid]
                require(len(paths)<MAX_PATHS,"risk_path_limit")
                paths.append({"path_id":"path-"+digest([start,nn,ee]),"start_asset_id":start,"end_asset_id":target,"asset_ids":[start]+nn,"edge_ids":ee})
                queue.append((target,nn,ee))
    return paths

def review(case,catalog,max_hops=3):
    exact(case,CASE_FIELDS,"invalid_risk_case")
    require(type(max_hops) is int and 1<=max_hops<=5,"invalid_risk_path_bound")
    b,dp,cp,cc,tp,mp,de,am,ei,ctp,ctc,at=[case[k] for k in CASE_FIELDS.split()]
    cov=evaluate(b,dp,cp,cc,tp,mp,de,catalog,am,ei,ctp,ctc,at)
    ctx=enrich(b,dp,cp,cc,at)
    assets={a["asset_id"]:a for a in ctx["assets"]}
    current={k for k,a in assets.items() if a["asset_status"]=="observed_current"}
    def known(a,f):
        v=a["inventory_attributes"][f]
        return v["value"] if v["status"]=="reported" and not v["unknown_source_ids"] else None
    starts={k for k in current if known(assets[k],"network_exposure")=="internet_exposed"}
    flow_adj=defaultdict(list);dep_adj=defaultdict(list);uncertain=[]
    for f in ctx["flows"]:
        a,b=f["from_asset_id"],f["to_asset_id"]
        if f["boundary_status"] in ("cross_zone","same_zone") and a in current and b in current:
            flow_adj[a].append((b,f["flow_id"]))
        else:uncertain.append({"edge_id":f["flow_id"],"reason":f["boundary_status"]})
    for e in ctx["inventory_relationships"]:
        if e["kind"] not in DEPENDENCIES:continue
        a,b=e["from_asset_id"],e["to_asset_id"]
        if e["status"]=="observed_current" and a in current and b in current:
            dep_adj[b].append((a,e["relationship_id"]))
        else:uncertain.append({"edge_id":e["relationship_id"],"reason":"dependency_not_current"})
    exposure={x["asset_id"]:x for x in cov["exposures"]}
    # Reverse dependency paths show consumers that may be affected, not reachable
    # exploit steps. Start at explicitly mapped exposures with reported scores.
    blast_starts={aid for aid,x in exposure.items() if aid in current and x["triage"] is not None and x["triage"]["max_exposure_score"] is not None}
    blast=_paths(dep_adj,blast_starts,max_hops)
    flow_paths=_paths(flow_adj,starts,max_hops)
    rows=[]
    for item in cov["results"]:
        s=item["scenario"];scope=s["scope"];ids=[scope["asset_id"]] if "asset_id" in scope else [scope["from_asset_id"],scope["to_asset_id"]]
        linked=[{"asset_id":aid,"status":exposure[aid]["status"],"max_exposure_score":exposure[aid]["triage"]["max_exposure_score"] if exposure[aid]["triage"] else None,
                 "exposure_assessments":exposure[aid]["triage"]["exposure_assessments"] if exposure[aid]["triage"] else []}
                for aid in ids if aid in exposure]
        risk=[]
        if s["status"]=="condition_reported":risk.append("adverse_condition_reported")
        if s["status"]=="context_review":risk.append("context_unresolved")
        if any(c["status"] in ("ineffective_reported","conflicting_claims") for c in item["controls"]):risk.append("negative_or_conflicting_control_evidence")
        if any(c["status"]!="effective_test_reported" for c in item["controls"]):risk.append("control_review_required")
        if any(x["review_required"] for x in item["signals"]):risk.append("telemetry_review_required")
        if item["detection_mapping_status"]=="not_mapped":risk.append("detection_mapping_missing")
        if len(linked)<len(set(ids)) or any(x["max_exposure_score"] is None or x["status"]!="triage_reported" for x in linked):risk.append("exposure_evidence_incomplete")
        if any(x["max_exposure_score"] is not None and x["max_exposure_score"]>=70 for x in linked):risk.append("high_reported_exposure_priority")
        high="high_reported_exposure_priority" in risk or (s["asset_criticality"] in ("high","critical") and any(x in risk for x in ("adverse_condition_reported","negative_or_conflicting_control_evidence")))
        rows.append({"scenario_id":s["scenario_id"],"status":s["status"],"scope":scope,"review_priority":"high_attention" if high else "review_required",
                     "review_reasons":sorted(risk),"linked_exposures":linked,"runtime_attack_established":False})
    return {"record_type":"continuous_risk_review","contract_version":"1.0","mode":"advisory","tenant_id":cov["tenant_id"],"evaluated_at":at,
            "graph_id":cov["graph_id"],"threat_coverage_digest":digest(cov),"review_rows":rows,"flow_review_paths":flow_paths,
            "dependency_impact_paths":blast,"unresolved_edges":sorted(uncertain,key=lambda e:e["edge_id"]),
            "public_exposure_candidates":sorted(starts),"exposure_bound_assets":sorted(exposure),
            "path_limit_hops":max_hops,"attack_reachability_established":False,"impact_established":False,"live_authorization":False}

def compare(previous,current,catalog,max_hops=3):
    require(timestamp(previous["evaluated_at"])<timestamp(current["evaluated_at"]),"risk_comparison_not_older")
    a,b=review(previous,catalog,max_hops),review(current,catalog,max_hops)
    require(a["tenant_id"]==b["tenant_id"],"risk_comparison_tenant_mismatch")
    old={r["scenario_id"]:r for r in a["review_rows"]};new={r["scenario_id"]:r for r in b["review_rows"]}
    changes=[]
    for key in sorted(set(old)|set(new)):
        status="new_review" if key not in old else "not_observed_review_required" if key not in new else "changed_review" if old[key]!=new[key] else "unchanged_review"
        changes.append({"scenario_id":key,"status":status,"prior":old.get(key),"current":new.get(key),"closure_verified":False})
    return {"record_type":"risk_review_comparison","contract_version":"1.0","tenant_id":a["tenant_id"],"previous_review_digest":digest(a),
            "current_review":b,"changes":changes,"closure_verified":False,"live_authorization":False}
