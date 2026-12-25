"""Independent, transactional local staging executor. Never calls production actuators."""
from datetime import timedelta
import json,sqlite3
from defense.engine import digest,timestamp
from defense.discovery import reconcile,require,validate,asset_id
from defense.inventory_adapters import exact,identifier,sequence
from defense.visibility_remediation import decide,CHANGES
from defense.signed_approval import verify_signed
from defense.telemetry_assurance import assess

ALLOWED={"record_review_marker"}|CHANGES

def _policy(policy):
    exact(policy,"record_type contract_version tenant_id policy_id enabled allowed_actions protected_assets max_dispatch_age_seconds max_actions_per_minute","invalid_execution_policy")
    require(policy["record_type"]=="local_execution_policy" and policy["contract_version"]=="1.0","invalid_execution_policy")
    identifier(policy["tenant_id"]);identifier(policy["policy_id"])
    require(type(policy["enabled"]) is bool and type(policy["max_dispatch_age_seconds"]) is int and 1<=policy["max_dispatch_age_seconds"]<=120 and type(policy["max_actions_per_minute"]) is int and 1<=policy["max_actions_per_minute"]<=60,"invalid_execution_limits")
    sequence(policy["allowed_actions"],len(ALLOWED),"execution_action_limit")
    require(all(isinstance(s,str) and s in ALLOWED for s in policy["allowed_actions"]) and len(set(policy["allowed_actions"]))==len(policy["allowed_actions"]),"invalid_execution_actions")
    sequence(policy["protected_assets"],4096,"execution_protection_limit")
    for a in policy["protected_assets"]:
        validate("asset_key",a);require(a["tenant_id"]==policy["tenant_id"],"execution_protection_scope")

class ExecutionStore:
    def __init__(self,path,policy):
        _policy(policy);self.policy=policy;self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS execution_meta(id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL, halted INTEGER NOT NULL CHECK(halted IN (0,1)))")
            self.db.execute("CREATE TABLE IF NOT EXISTS local_intents(execution_id TEXT PRIMARY KEY, proposal_id TEXT UNIQUE NOT NULL, scope_digest TEXT NOT NULL, dispatched_at TEXT NOT NULL, state TEXT NOT NULL, record_digest TEXT NOT NULL, record_json TEXT NOT NULL)")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_active_scope ON local_intents(scope_digest) WHERE state='active'")
            self.db.execute("INSERT OR IGNORE INTO execution_meta VALUES(1,?,0)",(digest(policy),))
            require(self.db.execute("SELECT policy_digest FROM execution_meta WHERE id=1").fetchone()[0]==digest(policy),"execution_store_policy_mismatch")
            self.db.commit()
        except Exception:self.db.rollback();self.db.close();raise
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def close(self):self.db.close()
    def stop(self):
        self.db.execute("UPDATE execution_meta SET halted=1 WHERE id=1")
        return {"status":"halted","production_executed":False,"live_authorization":False}
    def dispatch(self,visibility_args,proposal_id,now,approval_store=None,request_id=None):
        b,dp,tp,mp,e,vp,at=visibility_args
        p=self.policy;current=timestamp(now)
        require(0<=(current-timestamp(at)).total_seconds()<p["max_dispatch_age_seconds"],"execution_assessment_stale_or_future")
        provisional=decide(*visibility_args,proposal_id,now)
        q=provisional["proposal"];action=q["action"]
        require(q["tenant_id"]==p["tenant_id"] and p["enabled"] and action in p["allowed_actions"] and q["asset_id"] not in {asset_id(a) for a in p["protected_assets"]},"execution_scope_or_policy_denial")
        signed_receipt=None
        if action in CHANGES:
            require(approval_store is not None and request_id is not None,"execution_requires_signed_approval")
            signed_receipt=approval_store.receipt(request_id)
            req=signed_receipt["request"]
            require(req["proposal_id"]==proposal_id and req["proposal_digest"]==digest(q) and signed_receipt["decision"]["decision"]=="approved_simulation","execution_approval_scope_mismatch")
            approval=verify_signed(approval_store.policy,req,signed_receipt["auth"],signed_receipt["signed_approval"],now)
            result=decide(*visibility_args,proposal_id,now,approval)
            require(result["decision"]=="approved_simulation","execution_decision_denied")
            # Separately age the original asset context at dispatch. This does
            # not prove a live unchanged target; execution is local staging.
            graph=reconcile(b,dp,now)
            node=next((a for a in graph["assets"] if a["asset_id"]==q["asset_id"]),None)
            require(node is not None and node["status"]=="observed_current" and all(node["attributes"][k]["status"]=="reported" and not node["attributes"][k]["unknown_source_ids"] for k in ("lifecycle","environment","network_exposure","criticality"))
                    and node["attributes"]["lifecycle"]["value"]=="active","execution_context_expired")
            assurance=assess(b,dp,tp,mp,e,at)
            signal=next((r for r in assurance["results"] if r["asset_id"]==q["asset_id"] and r["signal"]["signal_id"]==q["signal_id"]),None)
            fresh={r["source_id"] for r in signal["receipts"] if (current-timestamp(r["window_end"])).total_seconds()<=mp["max_monitor_age_seconds"]} if signal else set()
            require(q["failing_source_ids"] and set(q["failing_source_ids"])<=fresh,"execution_delivery_evidence_expired")
        else:
            require(approval_store is None and request_id is None and provisional["decision"]=="auto_simulation" and action=="record_review_marker","execution_decision_denied")
            result=provisional
        scope_digest=digest([q["tenant_id"],q["scope"],q["signal_id"],action])
        execution_id="local-"+digest([proposal_id,digest(p),digest(signed_receipt) if signed_receipt else None])
        record={"record_type":"local_visibility_execution","contract_version":"1.0","mode":"local_staging",
                "tenant_id":q["tenant_id"],"execution_id":execution_id,"proposal_id":proposal_id,"scope_digest":scope_digest,
                "proposal_digest":digest(q),"execution_policy_digest":digest(p),"approval_receipt_digest":digest(signed_receipt) if signed_receipt else None,
                "approval_subject":signed_receipt["signed_approval"]["payload"]["approval"]["approver_id"] if signed_receipt else None,
                "approval_signer_key_digest":digest(next(k["public_key"] for k in approval_store.policy["approver_keys"] if k["key_id"]==signed_receipt["signed_approval"]["key_id"])) if signed_receipt else None,
                "dispatched_at":now,"action":action,"scope":q["scope"],"signal_id":q["signal_id"],"decision":result,
                "effect":"repair_intent_staged" if action in CHANGES else "review_marker_created","local_state_changed":True,
                "production_executed":False,"live_authorization":False}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.db.execute("SELECT halted FROM execution_meta WHERE id=1").fetchone()[0]==0,"execution_halted")
            old=self.db.execute("SELECT execution_id,record_digest,record_json,state FROM local_intents WHERE proposal_id=?",(proposal_id,)).fetchone()
            if old:
                saved=json.loads(old[2]);require(old[0]==execution_id and digest(saved)==old[1],"execution_replay_conflict")
                self.db.commit();return {"status":"already_processed","record":saved,"current_state":old[3]}
            require(self.db.execute("SELECT COUNT(*) FROM local_intents").fetchone()[0]<10000,"execution_storage_capacity")
            latest=self.db.execute("SELECT MAX(dispatched_at) FROM local_intents").fetchone()[0]
            require(latest is None or timestamp(latest)<=current,"execution_clock_regressed")
            cutoff=(current-timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            require(self.db.execute("SELECT COUNT(*) FROM local_intents WHERE dispatched_at>?",(cutoff,)).fetchone()[0]<p["max_actions_per_minute"],"execution_rate_limit")
            require(self.db.execute("SELECT 1 FROM local_intents WHERE scope_digest=? AND state='active'",(scope_digest,)).fetchone() is None,"execution_scope_already_active")
            self.db.execute("INSERT INTO local_intents VALUES(?,?,?,?,'active',?,?)",(execution_id,proposal_id,scope_digest,now,digest(record),json.dumps(record,sort_keys=True)))
            self.db.commit();return {"status":"local_effect_committed","record":record,"current_state":"active"}
        except Exception:self.db.rollback();raise
