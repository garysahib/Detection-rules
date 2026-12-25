"""Read-only reconstruction of history from the local collection cycle ledger."""
from pathlib import Path
import json
import sqlite3
from defense.collection_runtime import config_check, MAX_RECORD
from defense.discovery import reconcile, require, repository_claim_state
from defense.engine import digest, timestamp

MAX_CYCLES=1000
MAX_SIGHTINGS=32768

def historical_graph(database, config, as_of):
    tenant=config_check(config);timestamp(as_of);cfg=digest(config)
    # No creation or update through the historical query path.
    uri=Path(database).resolve().as_uri()+"?mode=ro"
    db=sqlite3.connect(uri,uri=True,isolation_level=None)
    try:
        db.execute("PRAGMA query_only=ON");db.execute("BEGIN")
        require(db.execute("SELECT tenant_id,config_digest FROM runtime_meta WHERE id=1").fetchone()==(tenant,cfg),"history_config_mismatch")
        rows=db.execute("SELECT cycle_id,evaluated_at,input_digest,report_digest,length(report_json) FROM collection_cycles WHERE evaluated_at<=? ORDER BY evaluated_at LIMIT ?",(as_of,MAX_CYCLES+1)).fetchall()
        require(len(rows)<=MAX_CYCLES,"history_cycle_limit")
        assets,edges={},{};latest=None;total=0;previous_at=None;cycles=[]
        def incorporate(table,items,id_key,cycle_id,at):
            ids=set()
            for item in items:
                key=item[id_key];require(key not in ids,"history_duplicate_node");ids.add(key)
                last=table.get(key)
                status=item["status"]
                if last is None:
                    last={"first_seen_cycle":cycle_id,"first_seen_at":at,"last_seen_cycle":cycle_id,"last_seen_at":at,
                          "last_fresh_cycle":None,"last_fresh_at":None,"last_record":item,"transitions":[]}
                    table[key]=last
                last["last_seen_cycle"]=cycle_id;last["last_seen_at"]=at
                if status=="observed_current":last["last_fresh_cycle"]=cycle_id;last["last_fresh_at"]=at
                # Fingerprint meaningful status/context, not routine observation timestamps.
                parts=[status,item.get("attributes"),item.get("endpoint_status"),item["review_reasons"],item["fresh_source_ids"]]
                if item.get("key",{}).get("kind")=="source_repository":parts.append(repository_claim_state(item))
                fingerprint=digest(parts)
                if not last["transitions"] or last["transitions"][-1]["fingerprint"]!=fingerprint:
                    last["transitions"].append({"cycle_id":cycle_id,"at":at,"status":status,"fingerprint":fingerprint})
                last["last_record"]=item
            for key,record in table.items():
                if key not in ids:
                    status="not_observed_review_required";fingerprint=digest([status])
                    if record["transitions"][-1]["fingerprint"]!=fingerprint:
                        record["transitions"].append({"cycle_id":cycle_id,"at":at,"status":status,"fingerprint":fingerprint})
        for cid,at,input_hash,report_hash,size in rows:
            require(previous_at is None or timestamp(at)>timestamp(previous_at),"history_cycle_order")
            previous_at=at
            require(size<=MAX_RECORD,"history_record_limit")
            raw=db.execute("SELECT report_json FROM collection_cycles WHERE cycle_id=?",(cid,)).fetchone()[0]
            report=json.loads(raw)
            require(digest(report)==report_hash and report["record_type"]=="collection_cycle_report"
                    and report["cycle_id"]==cid and report["evaluated_at"]==at and report["tenant_id"]==tenant
                    and report["config_digest"]==cfg and report["input_digest"]==input_hash
                    and report["live_authorization"] is False,"history_report_integrity")
            graph=reconcile(report["bundle"],config["discovery_profile"],at)
            require(graph==report["graph"],"history_graph_mismatch")
            total+=len(graph["assets"])+len(graph["relationships"])
            require(total<=MAX_SIGHTINGS,"history_sighting_limit")
            incorporate(assets,graph["assets"],"asset_id",cid,at)
            incorporate(edges,graph["relationships"],"relationship_id",cid,at)
            latest=report;cycles.append({"cycle_id":cid,"evaluated_at":at,"graph_id":graph["graph_id"],"report_digest":report_hash})
        db.commit()
    finally:db.close()
    current=reconcile(latest["bundle"],config["discovery_profile"],as_of) if latest else None
    def finish(table,items,id_key):
        active={x[id_key]:x for x in items}
        return [{id_key:key,**history,"as_of_status":active[key]["status"] if key in active else "not_observed_review_required",
                 "as_of_record":active.get(key),"retirement_established":False}
                for key,history in sorted(table.items())]
    return {"record_type":"temporal_enterprise_graph","contract_version":"1.0","mode":"read_only_history","tenant_id":tenant,
            "as_of":as_of,"config_digest":cfg,"cycles":cycles,"latest_cycle_at":latest["evaluated_at"] if latest else None,
            "as_of_graph_id":current["graph_id"] if current else None,"assets":finish(assets,current["assets"] if current else [],"asset_id"),
            "relationships":finish(edges,current["relationships"] if current else [],"relationship_id"),
            "inventory_coverage":current["coverage"] if current else [],"enterprise_visibility":"not_established","live_authorization":False}
