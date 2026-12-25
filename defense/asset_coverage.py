"""Join scoped telemetry receipt prerequisites and independently bound exposure triage."""
from defense.discovery import reconcile, require, validate, asset_id
from defense.engine import digest
from defense.inventory_adapters import exact, sequence, identifier
from defense.telemetry_assurance import assess
from defense.enterprise import triage, validate_enterprise

MAX_MAPPINGS=4096

def coverage(bundle, discovery_profile, telemetry_profile, monitor_policy, evidence, catalog, mappings,
             exposure_inputs, evaluated_at):
    assurance=assess(bundle,discovery_profile,telemetry_profile,monitor_policy,evidence,evaluated_at)
    graph=reconcile(bundle,discovery_profile,evaluated_at)
    tenant=graph["tenant_id"]
    require(isinstance(catalog,dict) and catalog.get("catalog_version")=="1.0","invalid_coverage_catalog")
    sequence(catalog.get("detections"),10000,"coverage_catalog_limit")
    rules={}
    for r in catalog["detections"]:
        require(isinstance(r,dict) and isinstance(r.get("telemetry"),dict),"invalid_catalog_detection")
        rid=identifier(r.get("id"))
        require(rid not in rules,"duplicate_catalog_detection")
        for field in ("required_fields","event_families"):
            vals=r["telemetry"].get(field)
            require(isinstance(vals,list) and 0<len(vals)<=128 and all(isinstance(v,str) and 0<len(v)<=256 for v in vals)
                    and len(set(vals))==len(vals),"invalid_catalog_telemetry")
        rules[rid]=r
    exact(mappings,"record_type contract_version tenant_id mapping_id detection_mappings exposure_bindings","invalid_coverage_mapping")
    require(mappings["record_type"]=="asset_coverage_mapping" and mappings["contract_version"]=="1.0" and mappings["tenant_id"]==tenant,"coverage_mapping_scope_mismatch")
    identifier(mappings["mapping_id"])
    sequence(mappings["detection_mappings"],MAX_MAPPINGS,"detection_mapping_limit")
    sequence(mappings["exposure_bindings"],MAX_MAPPINGS,"exposure_binding_limit")
    assets={a["asset_id"]:a for a in graph["assets"]}
    delivered={(x["asset_id"],x["signal"]["signal_id"]):x for x in assurance["results"]}
    mapped,seen,det_results=set(),set(),[]
    for m in mappings["detection_mappings"]:
        exact(m,"asset detection_id catalog_entry_digest event_signals field_signals","invalid_detection_mapping")
        validate("asset_key",m["asset"]);require(m["asset"]["tenant_id"]==tenant,"coverage_asset_tenant_mismatch")
        aid=asset_id(m["asset"]);rid=identifier(m["detection_id"])
        require(rid in rules and m["catalog_entry_digest"]==digest(rules[rid]),"detection_catalog_binding_mismatch")
        require((aid,rid) not in seen,"duplicate_detection_mapping");seen.add((aid,rid));mapped.add(aid)
        rule=rules[rid];families=rule["telemetry"]["event_families"];fields=rule["telemetry"]["required_fields"]
        ef,ff=m["event_signals"],m["field_signals"]
        require(isinstance(ef,dict) and set(ef)<=set(families) and isinstance(ff,dict) and set(ff)<=set(fields),"unexpected_detection_prerequisite")
        for signal in ef.values():identifier(signal)
        for binding in ff.values():
            exact(binding,"signal_id field","invalid_detection_field_mapping")
            identifier(binding["signal_id"]);identifier(binding["field"])
            require(binding["signal_id"] in ef.values(),"field_signal_without_event_family")
        reasons=[];prereqs=[]
        if aid not in assets or assets[aid]["status"]!="observed_current":reasons.append("asset_not_current")
        if rule.get("lifecycle")=="deprecated":reasons.append("detection_deprecated")
        for family in families:
            sid=ef.get(family);x=delivered.get((aid,sid))
            state="unmapped_event_family" if sid is None else "signal_not_profiled" if x is None else x["delivery_status"]
            prereqs.append({"kind":"event_family","name":family,"signal_id":sid,"status":state})
            if state!="usable_observed":reasons.append(state)
            if x and (x["context_review_required"] or x["source_review_required"]):reasons.append("telemetry_context_or_source_review")
        for field in fields:
            f=ff.get(field);x=delivered.get((aid,f["signal_id"])) if f else None
            if not f:state="unmapped_required_field"
            elif not x or f["field"] not in x["signal"]["required_fields"]:state="required_field_not_profiled"
            else:state=x["delivery_status"]
            prereqs.append({"kind":"required_field","name":field,"mapping":f,"status":state})
            if state!="usable_observed":reasons.append(state)
            if x and (x["context_review_required"] or x["source_review_required"]):reasons.append("telemetry_context_or_source_review")
        det_results.append({"asset_id":aid,"asset":m["asset"],"detection_id":rid,"catalog_entry_digest":m["catalog_entry_digest"],
                            "lifecycle":rule["lifecycle"],"status":"review_required" if reasons else "prerequisites_observed",
                            "review_reasons":sorted(set(reasons)),"prerequisites":prereqs,
                            "runtime_detection_status":"not_tested","deployment_status":"not_assessed"})
    bindings={};bound_assets=set();bound_targets=set()
    for b in mappings["exposure_bindings"]:
        exact(b,"binding_id asset scope","invalid_exposure_binding")
        bid=identifier(b["binding_id"]);validate("asset_key",b["asset"])
        validate_enterprise("scope", b["scope"])
        require(b["asset"]["tenant_id"]==b["scope"]["tenant_id"]==tenant,"exposure_binding_tenant_mismatch")
        for k in ("target_type","target_id"):identifier(b["scope"][k])
        aid=asset_id(b["asset"]);tk=(b["scope"]["target_type"],b["scope"]["target_id"])
        require(bid not in bindings and aid not in bound_assets and tk not in bound_targets,"duplicate_exposure_binding")
        bindings[bid]=b;bound_assets.add(aid);bound_targets.add(tk)
    exact(exposure_inputs,"record_type contract_version tenant_id records","invalid_exposure_inputs")
    require(exposure_inputs["record_type"]=="asset_exposure_inputs" and exposure_inputs["contract_version"]=="1.0"
            and exposure_inputs["tenant_id"]==tenant,"exposure_input_tenant_mismatch")
    sequence(exposure_inputs["records"],MAX_MAPPINGS,"exposure_input_limit")
    supplied={}
    for rec in exposure_inputs["records"]:
        exact(rec,"binding_id snapshot profile","invalid_exposure_input")
        bid=identifier(rec["binding_id"]);require(bid in bindings and bid not in supplied,"unknown_or_duplicate_exposure_input")
        validate_enterprise("snapshot",rec["snapshot"])
        require(rec["snapshot"]["scope"]==bindings[bid]["scope"],"exposure_snapshot_scope_mismatch")
        supplied[bid]=rec
    exposure_results=[]
    for bid,b in sorted(bindings.items()):
        aid=asset_id(b["asset"]);rec=supplied.get(bid)
        if rec is None:
            status="missing_exposure_input";report=None
        else:
            report=triage(rec["snapshot"],rec["profile"],evaluated_at)
            status="triage_review_required" if report["status"]!="assessed" else "triage_reported"
        if aid not in assets or assets[aid]["status"]!="observed_current":status="asset_not_current_review"
        exposure_results.append({"asset_id":aid,"asset":b["asset"],"binding_id":bid,"scope":b["scope"],"status":status,
                                 "triage":report,"exposure_absence_established":False})
    return {"record_type":"asset_security_coverage","contract_version":"1.0","mode":"offline","tenant_id":tenant,
            "evaluated_at":evaluated_at,"graph_id":graph["graph_id"],"assurance_digest":digest(assurance),
            "mapping_digest":digest(mappings),"catalog_digest":digest(catalog),
            "detections":det_results,"exposures":exposure_results,
            "assets_without_detection_mapping":sorted(set(assets)-mapped),
            "assets_without_exposure_binding":sorted(set(assets)-bound_assets),
            "catalog_rules_without_mapping":sorted(set(rules)-{r["detection_id"] for r in det_results}),
            "inventory_coverage":graph["summary"]["configured_coverage"],"enterprise_visibility":"not_established","live_authorization":False}
