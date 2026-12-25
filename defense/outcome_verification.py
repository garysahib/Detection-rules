"""Independent local readback and separately signed compensating withdrawal."""
from datetime import timedelta
from pathlib import Path
import json,secrets,sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from defense.engine import ContractError,digest,timestamp
from defense.discovery import require
from defense.inventory_adapters import exact,identifier,sequence
from defense.controlled_execution import _policy,ALLOWED
from defense.signed_approval import _bytes,verify_signed
from defense.visibility_remediation import verify_followup,CHANGES
ROLLBACK_DOMAIN=b"wardlattice-rollback-v1\0"

def _connection(path,mode):
    return sqlite3.connect(Path(path).resolve().as_uri()+"?mode="+mode,uri=True,isolation_level=None,timeout=5)
def _read(db,policy,eid):
    require(db.execute("SELECT policy_digest FROM execution_meta WHERE id=1").fetchone()==(digest(policy),),"readback_policy_mismatch")
    row=db.execute("SELECT proposal_id,scope_digest,state,record_digest,record_json FROM local_intents WHERE execution_id=?",(eid,)).fetchone()
    require(row is not None,"execution_not_observed")
    r=json.loads(row[4])
    require(digest(r)==row[3] and r["execution_id"]==eid and r["tenant_id"]==policy["tenant_id"] and r["proposal_id"]==row[0]
            and r["scope_digest"]==row[1] and r["execution_policy_digest"]==digest(policy) and r["production_executed"] is False,"execution_readback_integrity")
    require(row[2] in ("active","withdrawn"),"unknown_local_state")
    event=None
    if row[2]=="withdrawn":
        e=db.execute("SELECT event_digest,event_json FROM rollback_events WHERE execution_id=?",(eid,)).fetchone()
        require(e is not None,"rollback_evidence_missing");event=json.loads(e[1])
        require(digest(event)==e[0] and event["execution_id"]==eid and event["original_record_digest"]==row[3] and event["status"]=="local_intent_withdrawn","rollback_event_integrity")
    return {"record_type":"independent_local_readback","contract_version":"1.0","execution_id":eid,"state":row[2],
            "record_digest":row[3],"record":r,"rollback_event":event,"status":"local_effect_observed" if row[2]=="active" else "withdrawal_observed",
            "production_remediation_verified":False,"live_authorization":False}

def readback(path,policy,eid):
    _policy(policy);identifier(eid)
    db=_connection(path,"ro")
    try:
        db.execute("PRAGMA query_only=ON");db.execute("BEGIN");r=_read(db,policy,eid);db.commit();return r
    finally:db.close()

def followup(path,policy,eid,visibility_args,approval_store,request_id,new_bundle,new_evidence,new_at):
    observed=readback(path,policy,eid);r=observed["record"]
    require(observed["state"]=="active" and r["action"] in CHANGES,"followup_requires_active_staged_repair")
    approval=approval_store.receipt(request_id)
    require(digest(approval)==r["approval_receipt_digest"],"followup_approval_binding_mismatch")
    a=verify_signed(approval_store.policy,approval["request"],approval["auth"],approval["signed_approval"],r["dispatched_at"])
    f=verify_followup(*visibility_args,r["proposal_id"],r["dispatched_at"],a,new_bundle,new_evidence,new_at)
    return {"record_type":"local_execution_followup","contract_version":"1.0","readback_digest":digest(observed),"signal_followup":f,
            "local_effect_observed":True,"production_remediation_verified":False,"causal_recovery_verified":False,"live_authorization":False}

def rollback_message(payload):
    return ROLLBACK_DOMAIN+json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
def _rollback_policy(p,tenant):
    exact(p,"record_type contract_version tenant_id policy_id enabled max_request_age_seconds keys","invalid_rollback_policy")
    require(p["record_type"]=="local_rollback_policy" and p["contract_version"]=="1.0" and p["tenant_id"]==tenant,"rollback_policy_scope_mismatch")
    identifier(p["policy_id"]);require(type(p["enabled"]) is bool and type(p["max_request_age_seconds"]) is int and 1<=p["max_request_age_seconds"]<=3600,"invalid_rollback_policy_bounds")
    sequence(p["keys"],128,"rollback_key_limit");keys={};public=set()
    for key in p["keys"]:
        exact(key,"key_id subject public_key actions","invalid_rollback_key");kid=identifier(key["key_id"]);identifier(key["subject"]);raw=_bytes(key["public_key"],32)
        require(kid not in keys and raw not in public,"duplicate_rollback_key");public.add(raw)
        sequence(key["actions"],len(ALLOWED),"rollback_action_limit")
        require(key["actions"] and all(isinstance(a,str) and a in ALLOWED for a in key["actions"]) and len(set(key["actions"]))==len(key["actions"]),"invalid_rollback_actions")
        keys[kid]=key
    require(keys,"empty_rollback_keys")
    return keys

class RollbackStore:
    def __init__(self,path,execution_policy,rollback_policy):
        self.path=path;self.ep=execution_policy;self.rp=rollback_policy;_policy(execution_policy);self.keys=_rollback_policy(rollback_policy,execution_policy["tenant_id"])
        self.db=_connection(path,"rw")
        try:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.db.execute("SELECT policy_digest FROM execution_meta WHERE id=1").fetchone()==(digest(self.ep),),"rollback_execution_policy_mismatch")
            self.db.execute("CREATE TABLE IF NOT EXISTS rollback_meta(id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS rollback_requests(request_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL, request_json TEXT NOT NULL, consumed INTEGER NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS rollback_events(execution_id TEXT PRIMARY KEY, event_digest TEXT NOT NULL, event_json TEXT NOT NULL)")
            self.db.execute("INSERT OR IGNORE INTO rollback_meta VALUES(1,?)",(digest(self.rp),))
            require(self.db.execute("SELECT policy_digest FROM rollback_meta WHERE id=1").fetchone()==(digest(self.rp),),"rollback_policy_pinned")
            self.db.commit()
        except Exception:self.db.rollback();self.db.close();raise
    def __enter__(self):return self
    def __exit__(self,*_):self.db.close()
    def issue(self,eid,now):
        require(self.rp["enabled"],"rollback_disabled")
        observed=readback(self.path,self.ep,eid)
        require(observed["state"]=="active" and timestamp(now)>=timestamp(observed["record"]["dispatched_at"]),"rollback_not_eligible")
        end=timestamp(now)+timedelta(seconds=self.rp["max_request_age_seconds"])
        r={"record_type":"local_rollback_request","contract_version":"1.0","tenant_id":self.rp["tenant_id"],
           "request_id":"rollback-"+secrets.token_hex(16),"nonce":secrets.token_hex(32),"execution_id":eid,
           "record_digest":observed["record_digest"],"readback_digest":digest(observed),"rollback_policy_digest":digest(self.rp),
           "action":observed["record"]["action"],"issued_at":now,"expires_at":end.strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.db.execute("SELECT COUNT(*) FROM rollback_requests").fetchone()[0]<10000,"rollback_capacity")
            require(digest(_read(self.db,self.ep,eid))==r["readback_digest"],"rollback_readback_changed")
            self.db.execute("INSERT INTO rollback_requests VALUES(?,?,?,0)",(r["request_id"],digest(r),json.dumps(r,sort_keys=True)))
            self.db.commit();return r
        except Exception:self.db.rollback();raise
    def withdraw(self,request_id,signed,now):
        require(self.rp["enabled"],"rollback_disabled")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT request_digest,request_json,consumed FROM rollback_requests WHERE request_id=?",(request_id,)).fetchone()
            require(row is not None and row[2]==0,"rollback_request_unknown_or_consumed")
            q=json.loads(row[1]);require(digest(q)==row[0] and q["rollback_policy_digest"]==digest(self.rp),"rollback_request_integrity")
            t,start,end=map(timestamp,(now,q["issued_at"],q["expires_at"]));require(start<=t<end,"rollback_request_expired")
            exact(signed,"key_id payload signature","invalid_rollback_signature");key=self.keys.get(identifier(signed["key_id"]))
            require(key is not None and q["action"] in key["actions"],"rollback_key_scope")
            a=signed["payload"];exact(a,"record_type contract_version tenant_id subject request_digest decision issued_at expires_at","invalid_rollback_authorization")
            try:Ed25519PublicKey.from_public_bytes(_bytes(key["public_key"],32)).verify(_bytes(signed["signature"],64),rollback_message(a))
            except InvalidSignature:raise ContractError("rollback_signature_invalid") from None
            issued,expiry=map(timestamp,(a["issued_at"],a["expires_at"]))
            require(a["record_type"]=="local_rollback_authorization" and a["contract_version"]=="1.0" and a["tenant_id"]==q["tenant_id"]
                    and a["subject"]==key["subject"] and a["request_digest"]==digest(q) and a["decision"]=="approve" and start<=issued<=t<expiry<=end,"rollback_authorization_invalid")
            observed=_read(self.db,self.ep,q["execution_id"]);r=observed["record"]
            require(observed["state"]=="active" and digest(observed)==q["readback_digest"] and observed["record_digest"]==q["record_digest"],"rollback_target_changed")
            require(key["subject"]!=r["decision"]["proposal"]["proposer_id"] and key["subject"]!=r.get("approval_subject") and digest(key["public_key"])!=r.get("approval_signer_key_digest"),"rollback_not_independent")
            if r["action"] in CHANGES:require(r.get("approval_subject") and r.get("approval_signer_key_digest"),"rollback_original_signer_unknown")
            event={"record_type":"local_rollback_event","contract_version":"1.0","execution_id":q["execution_id"],"original_record_digest":q["record_digest"],
                   "request_digest":digest(q),"authorization_digest":digest(signed),"withdrawn_at":now,"status":"local_intent_withdrawn",
                   "production_rollback_executed":False,"live_authorization":False}
            self.db.execute("UPDATE local_intents SET state='withdrawn' WHERE execution_id=? AND state='active'",(q["execution_id"],))
            self.db.execute("INSERT INTO rollback_events VALUES(?,?,?)",(q["execution_id"],digest(event),json.dumps(event,sort_keys=True)))
            self.db.execute("UPDATE rollback_requests SET consumed=1 WHERE request_id=?",(request_id,))
            self.db.commit();return event
        except Exception:self.db.rollback();raise
