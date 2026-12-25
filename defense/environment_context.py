"""Evidence-bound contextual enrichment and trust-boundary/data-flow claims."""
from collections import defaultdict
from copy import deepcopy
from defense.discovery import reconcile,validate,require,asset_id
from defense.engine import digest,timestamp
from defense.inventory_adapters import exact,sequence,identifier

ASSET_FIELDS={
 "data_classification":{"public","internal","confidential","restricted","unknown"},
 "authentication":{"none","enterprise_sso","workload_identity","api_key","other","unknown"},
 "authorization":{"none","role_based","attribute_based","relationship_based","other","unknown"},
 "privilege":{"none","limited","elevated","administrator","unknown"},
}
FLOW_FIELDS={"data_classification":ASSET_FIELDS["data_classification"],
 "authentication":ASSET_FIELDS["authentication"],"encryption":{"encrypted","plaintext","unknown"}}
MAX_CLAIMS=8192

def _resolution(claims,field):
    current=[c for c in claims if c["fresh"]]
    values=sorted({c["attributes"][field] for c in current if c["attributes"][field]!="unknown"})
    unknown=sorted({c["source_id"] for c in current if c["attributes"][field]=="unknown"})
    return {"status":"conflicting" if len(values)>1 else "reported" if values else "unknown",
            "value":values[0] if len(values)==1 else None,"reported_values":values,"unknown_source_ids":unknown}
def _attributes(value,fields,zones=None):
    require(isinstance(value,dict) and set(value)==set(fields)|({"trust_zone"} if zones is not None else set()),"invalid_context_attributes")
    for k,allowed in fields.items():
        require(isinstance(value[k],str) and value[k] in allowed,"invalid_context_attribute_value")
    if zones is not None:require(isinstance(value["trust_zone"],str) and value["trust_zone"] in zones|{"unknown"},"invalid_context_zone")
def enrich(bundle,discovery_profile,context_policy,claims_bundle,evaluated_at):
    graph=reconcile(bundle,discovery_profile,evaluated_at);tenant=graph["tenant_id"];now=timestamp(evaluated_at)
    exact(context_policy,"record_type contract_version tenant_id policy_id zones sources","invalid_context_policy")
    require(context_policy["record_type"]=="environment_context_policy" and context_policy["contract_version"]=="1.0" and context_policy["tenant_id"]==tenant,"context_policy_scope_mismatch")
    identifier(context_policy["policy_id"])
    sequence(context_policy["zones"],128,"context_zone_limit");zones={}
    for z in context_policy["zones"]:
        exact(z,"zone_id zone_kind","invalid_context_zone");zid=identifier(z["zone_id"])
        require(zid not in zones and zid!="unknown" and z["zone_kind"] in ("public","partner","production","nonproduction","management","other"),"invalid_context_zone")
        zones[zid]=z["zone_kind"]
    sequence(context_policy["sources"],128,"context_source_limit");sources={}
    for s in context_policy["sources"]:
        exact(s,"source_id independence_group max_age_seconds slices","invalid_context_source")
        sid=identifier(s["source_id"]);identifier(s["independence_group"])
        require(sid not in sources and type(s["max_age_seconds"]) is int and 1<=s["max_age_seconds"]<=604800,"invalid_context_source")
        sequence(s["slices"],512,"context_slice_limit")
        for x in s["slices"]:validate("slice",x)
        scopes={(x["namespace"],x["kind"]) for x in s["slices"]}
        require(scopes and len(scopes)==len(s["slices"]),"invalid_context_slices")
        sources[sid]=(s,scopes)
    exact(claims_bundle,"record_type contract_version tenant_id graph_id bundle_id asset_claims flow_claims","invalid_context_bundle")
    require(claims_bundle["record_type"]=="environment_context_claims" and claims_bundle["contract_version"]=="1.0" and claims_bundle["tenant_id"]==tenant and claims_bundle["graph_id"]==graph["graph_id"],"context_graph_binding_mismatch")
    identifier(claims_bundle["bundle_id"])
    sequence(claims_bundle["asset_claims"],MAX_CLAIMS,"context_claim_limit")
    sequence(claims_bundle["flow_claims"],MAX_CLAIMS,"context_claim_limit")
    require(len(claims_bundle["asset_claims"])+len(claims_bundle["flow_claims"])<=MAX_CLAIMS,"context_claim_limit")
    ids=set();slots=set();asset_claims=defaultdict(list);flow_claims=defaultdict(list);flow_keys={};asset_claim_keys={}
    nodes={x["asset_id"]:x for x in graph["assets"]}
    def proof(c,keys,slot):
        eid=identifier(c["evidence_id"]);sid=identifier(c["source_id"])
        require(eid not in ids and (sid,slot) not in slots and sid in sources,"duplicate_or_unauthorized_context_claim")
        ids.add(eid);slots.add((sid,slot))
        s,scopes=sources[sid]
        for key in keys:
            validate("asset_key",key)
            require(key["tenant_id"]==tenant and (key["namespace"],key["kind"]) in scopes,"context_claim_scope_mismatch")
        seen=timestamp(c["observed_at"]);require(seen<=now,"future_context_claim")
        return {"source_id":sid,"independence_group":s["independence_group"],"evidence_id":eid,"observed_at":c["observed_at"],
                "fresh":(now-seen).total_seconds()<=s["max_age_seconds"],"claim_digest":digest(c),"attributes":deepcopy(c["attributes"])}
    for c in claims_bundle["asset_claims"]:
        exact(c,"asset source_id evidence_id observed_at attributes","invalid_asset_context_claim")
        validate("asset_key",c["asset"]);aid=asset_id(c["asset"])
        _attributes(c["attributes"],ASSET_FIELDS,set(zones))
        asset_claim_keys[aid]=deepcopy(c["asset"]);asset_claims[aid].append(proof(c,[c["asset"]],("asset",aid)))
    for c in claims_bundle["flow_claims"]:
        exact(c,"from to flow_kind source_id evidence_id observed_at attributes","invalid_flow_claim")
        validate("asset_key",c["from"]);validate("asset_key",c["to"])
        require(c["from"]!=c["to"] and c["flow_kind"] in ("api_request","data_access","identity_authentication","model_inference","tool_invocation","deployment","other"),"invalid_flow_kind")
        _attributes(c["attributes"],FLOW_FIELDS)
        a,b=asset_id(c["from"]),asset_id(c["to"]);fid="flow-"+digest([a,b,c["flow_kind"]])
        flow_keys[fid]=(a,b,c["from"],c["to"],c["flow_kind"])
        flow_claims[fid].append(proof(c,[c["from"],c["to"]],("flow",fid)))
    assets={}
    for aid,node in nodes.items():
        claims=sorted(asset_claims.get(aid,[]),key=lambda x:x["source_id"])
        fields={field:_resolution(claims,field) for field in (*ASSET_FIELDS,"trust_zone")}
        assets[aid]={"asset_id":aid,"key":node["key"],"asset_status":node["status"],"inventory_attributes":node["attributes"],
                     "context":fields,"claims":claims,"review_required":node["status"]!="observed_current" or any(v["status"]!="reported" or v["unknown_source_ids"] for v in fields.values())}
    flows=[]
    for fid,claims in sorted(flow_claims.items()):
        a,b,ak,bk,kind=flow_keys[fid];claims=sorted(claims,key=lambda x:x["source_id"])
        fields={field:_resolution(claims,field) for field in FLOW_FIELDS}
        def zone(aid):
            v=assets.get(aid,{}).get("context",{}).get("trust_zone",{})
            return v.get("value") if v.get("status")=="reported" and not v["unknown_source_ids"] else None
        az,bz=zone(a),zone(b)
        current=all(x in assets and assets[x]["asset_status"]=="observed_current" for x in (a,b))
        fresh=any(c["fresh"] for c in claims)
        boundary="endpoint_not_current" if not current else "flow_stale" if not fresh else "zone_unknown" if not (az and bz) else "cross_zone" if az!=bz else "same_zone"
        flows.append({"flow_id":fid,"from_asset_id":a,"to_asset_id":b,"from_key":ak,"to_key":bk,"flow_kind":kind,
                      "from_zone":az,"to_zone":bz,"boundary_status":boundary,"context":fields,"claims":claims,
                      "review_required":boundary not in ("cross_zone","same_zone") or any(v["status"]!="reported" or v["unknown_source_ids"] for v in fields.values())})
    return {"record_type":"environment_context_graph","contract_version":"1.0","mode":"advisory","tenant_id":tenant,"evaluated_at":evaluated_at,
            "graph_id":graph["graph_id"],"context_policy_digest":digest(context_policy),"claims_digest":digest(claims_bundle),"zones":zones,
            "assets":list(assets.values()),"flows":flows,"inventory_relationships":graph["relationships"],
            "unresolved_asset_claims":[{"asset_id":a,"key":asset_claim_keys[a],"claims":c} for a,c in sorted(asset_claims.items()) if a not in nodes],
            "inventory_coverage":graph["summary"]["configured_coverage"],"enterprise_visibility":"not_established","live_authorization":False}
