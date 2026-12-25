"""Deterministic, evidence-bound STRIDE-style threat hypotheses, not compromise findings."""
from defense.environment_context import enrich
from defense.engine import digest
from defense.discovery import require

MAX_SCENARIOS=32768
SERVICE_KINDS={"application","service","api","workload","container","host","cloud_compute","ai_agent","ai_model","ai_tool"}
AUDIT_KINDS=SERVICE_KINDS|{"cloud_account","cluster","namespace","database","storage","human_identity","service_identity","artifact","source_repository"}
def _value(fields,name):
    x=fields.get(name,{})
    return x.get("value") if x.get("status")=="reported" and not x.get("unknown_source_ids") else None

def model(bundle,discovery_profile,context_policy,claims,evaluated_at):
    context=enrich(bundle,discovery_profile,context_policy,claims,evaluated_at)
    tenant=context["tenant_id"];scenarios=[]
    assets={a["asset_id"]:a for a in context["assets"]}
    def add(template,category,scope,condition,status,controls,signal_ids,evidence,criticality):
        require(len(scenarios)<MAX_SCENARIOS,"threat_scenario_limit")
        scenarios.append({"scenario_id":"threat-"+digest([tenant,template,scope]),"template_id":template,"category":category,
                          "scope":scope,"condition":condition,"status":status,"required_controls":sorted(set(controls)),
                          "required_signal_ids":sorted(set(signal_ids)),"context_claim_digests":sorted(set(evidence)),
                          "asset_criticality":criticality,"compromise_established":False,"live_authorization":False})
    def state(value, adverse, current=True):
        if not current or value is None or value=="unknown":return "context_review"
        return "condition_reported" if value in adverse else "control_review"
    for aid,a in sorted(assets.items()):
        k=a["key"]["kind"];fields=a["context"];inv=a["inventory_attributes"];current=a["asset_status"]=="observed_current"
        critical=_value(inv,"criticality");exposure=_value(inv,"network_exposure");auth=_value(fields,"authentication")
        priv=_value(fields,"privilege");authz=_value(fields,"authorization");classification=_value(fields,"data_classification")
        refs=[c["claim_digest"] for c in a["claims"]];scope={"asset_id":aid}
        if k in SERVICE_KINDS:
            add("asset-authentication","spoofing",scope,"authentication_assurance_required",state(auth,{"none"},current),["independent_authentication"],["authentication","collection_health"],refs,critical)
            # Reachability evidence is not attack execution or service capacity evidence.
            add("asset-availability","denial_of_service",scope,"availability_controls_required",state(exposure,{"internet_exposed"},current),["bounded_resource_use","network_protection"],["collection_health","network_activity"],refs,critical)
        if k in AUDIT_KINDS:
            add("asset-audit","repudiation",scope,"independent_audit_required","control_review" if current else "context_review",["tamper_resistant_audit"],["collection_health"],refs,critical)
            if priv is None or priv in ("elevated","administrator") or authz in (None,"none"):
                st="context_review" if not current or priv is None or authz is None else "condition_reported"
                add("asset-privilege","elevation_of_privilege",scope,"privileged_or_unresolved_authorization",st,["least_privilege","independent_authorization"],["authentication","administrative_change"],refs,critical)
        if k in SERVICE_KINDS|{"database","storage","artifact"}:
            if classification is None or classification in ("restricted","confidential"):
                st="context_review" if not current or classification is None or exposure is None else "condition_reported" if exposure=="internet_exposed" else "control_review"
                add("asset-sensitive-data","information_disclosure",scope,"sensitive_data_access_review",st,["data_access_control","data_minimization"],["data_access","collection_health"],refs,critical)
        if k=="source_repository":
            add("repository-change-integrity","tampering",scope,"source_change_integrity_review","control_review" if current else "context_review",
                ["source_change_integrity","independent_change_review","tamper_resistant_audit"],["repository_change","collection_health"],refs,critical)
        if k in ("ai_agent","ai_tool"):
            add("agent-tool-boundary","tampering",scope,"tool_invocation_integrity_review","control_review" if current else "context_review",
                ["independent_agent_enforcement","bounded_tool_permissions","tamper_resistant_audit"],["ai_tool_activity","collection_health"],refs,critical)
    for f in context["flows"]:
        a,b=f["from_asset_id"],f["to_asset_id"];target=assets.get(b);current=f["boundary_status"] in ("same_zone","cross_zone")
        scope={"flow_id":f["flow_id"],"from_asset_id":a,"to_asset_id":b}
        fields=f["context"];auth=_value(fields,"authentication");enc=_value(fields,"encryption");classification=_value(fields,"data_classification")
        refs=[c["claim_digest"] for c in f["claims"]];critical=_value(target["inventory_attributes"],"criticality") if target else None
        add("flow-identity","spoofing",scope,"flow_identity_verification_required",state(auth,{"none"},current),["independent_authentication"],["network_activity","authentication"],refs,critical)
        add("flow-integrity","tampering",scope,"transport_integrity_review",state(enc,{"plaintext"},current),["transport_integrity"],["network_activity"],refs,critical)
        if classification is None or classification in ("confidential","restricted"):
            st="context_review" if not current or enc is None or classification is None else "condition_reported" if enc=="plaintext" else "control_review"
            add("flow-sensitive-data","information_disclosure",scope,"sensitive_data_transport_review",st,["protected_transport","data_access_control"],["network_activity","data_access"],refs,critical)
    return {"record_type":"enterprise_threat_model","contract_version":"1.0","template_version":"stride-reference-v1",
            "mode":"advisory","tenant_id":tenant,"evaluated_at":evaluated_at,"graph_id":context["graph_id"],"context_digest":digest(context),
            "scenarios":sorted(scenarios,key=lambda x:x["scenario_id"]),"unresolved_context_claims":context["unresolved_asset_claims"],
            "inventory_coverage":context["inventory_coverage"],"enterprise_visibility":"not_established",
            "threat_model_complete":False,"live_authorization":False}
