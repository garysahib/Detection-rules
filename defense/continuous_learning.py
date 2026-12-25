"""Evidence-bound feedback for independent review, never automatic learning or deployment."""
import json,secrets,sqlite3
from datetime import timedelta
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from defense.engine import ContractError,digest,timestamp
from defense.discovery import require
from defense.inventory_adapters import exact,identifier,sequence
from defense.continuous_risk import compare
from defense.outcome_verification import readback
from defense.visibility_remediation import CHANGES
from defense.signed_approval import _bytes

DOMAIN=b"wardlattice-feedback-v1\0"
KINDS={"review_missing_scenario","review_environment_context","review_control_evidence","review_telemetry","review_detection_mapping","review_exposure","review_local_intent","review_risk_change"}
REASONS={
    "adverse_condition_reported":"review_environment_context","context_unresolved":"review_environment_context",
    "negative_or_conflicting_control_evidence":"review_control_evidence","control_review_required":"review_control_evidence",
    "telemetry_review_required":"review_telemetry","detection_mapping_missing":"review_detection_mapping",
    "exposure_evidence_incomplete":"review_exposure","high_reported_exposure_priority":"review_exposure",
}

def build_queue(previous,current,catalog,execution_path=None,execution_policy=None,execution_ids=()):
    result=compare(previous,current,catalog)
    tenant=result["tenant_id"];at=result["current_review"]["evaluated_at"];candidates=[]
    compare_digest=digest(result)
    def add(kind,scope,source,status,kinds,excluded_subjects=(),excluded_keys=()):
        c={"record_type":"continuous_learning_candidate","contract_version":"1.0","tenant_id":tenant,"kind":kind,"scope":scope,
           "source_digest":source,"observed_status":status,"review_topics":sorted(set(kinds)),"observed_at":at,
           "excluded_subjects":sorted(set(excluded_subjects)),"excluded_key_digests":sorted(set(excluded_keys)),
           "requires_independent_review":True,"training_label":None,"closure_verified":False,"live_authorization":False}
        require(len(candidates)<10000,"feedback_candidate_limit")
        candidates.append(dict(c,candidate_id="feedback-"+digest(c)))
    for change in result["changes"]:
        row=change["current"] or change["prior"]
        if change["status"]=="unchanged_review" and row["review_priority"]!="high_attention":continue
        topics=sorted({REASONS[x] for x in row["review_reasons"] if x in REASONS})
        kind="review_missing_scenario" if change["status"]=="not_observed_review_required" else "review_risk_change"
        add(kind,{"scenario_id":change["scenario_id"],"target":row["scope"]},
            digest([compare_digest,change]),change["status"],topics)
    require(isinstance(execution_ids,(list,tuple)) and len(execution_ids)<=128,"feedback_execution_limit")
    for eid in execution_ids:identifier(eid)
    require(len(set(execution_ids))==len(execution_ids),"feedback_duplicate_execution")
    require((execution_path is None)==(execution_policy is None) and (not execution_ids or execution_path is not None),"feedback_execution_input")
    if execution_path is not None:
        require(execution_policy["tenant_id"]==tenant,"feedback_execution_tenant")
        for eid in sorted(execution_ids):
            observed=readback(execution_path,execution_policy,eid);r=observed["record"]
            require(timestamp(r["dispatched_at"])<=timestamp(at),"feedback_future_execution")
            if r["action"] in CHANGES:require(r.get("approval_subject") and r.get("approval_signer_key_digest"),"feedback_original_signer_unknown")
            if observed["rollback_event"] is not None:
                require(timestamp(observed["rollback_event"]["withdrawn_at"])<=timestamp(at),"feedback_future_withdrawal")
            add("review_local_intent",{"execution_id":eid,"target":r["scope"],"signal_id":r["signal_id"]},
                digest(observed),observed["status"],["review_telemetry"],
                [s for s in (r["decision"]["proposal"]["proposer_id"],r.get("approval_subject")) if s],
                [r["approval_signer_key_digest"]] if r.get("approval_signer_key_digest") else [])
    return {"record_type":"continuous_learning_queue","contract_version":"1.0","tenant_id":tenant,"evaluated_at":at,
            "comparison_digest":compare_digest,"candidates":sorted(candidates,key=lambda c:c["candidate_id"]),
            "automatic_promotion":False,"training_labels_generated":False,"live_authorization":False}

def signing_message(payload):
    return DOMAIN+json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _policy(p):
    exact(p,"record_type contract_version tenant_id policy_id enabled max_age_seconds producer_id reviewer_keys","invalid_feedback_policy")
    require(p["record_type"]=="continuous_feedback_policy" and p["contract_version"]=="1.0","invalid_feedback_policy")
    for k in ("tenant_id","policy_id","producer_id"):identifier(p[k])
    require(type(p["enabled"]) is bool and type(p["max_age_seconds"]) is int and 1<=p["max_age_seconds"]<=3600,"invalid_feedback_policy_bounds")
    sequence(p["reviewer_keys"],128,"feedback_key_limit");keys={};public=set()
    for k in p["reviewer_keys"]:
        exact(k,"key_id subject public_key kinds","invalid_feedback_key");kid=identifier(k["key_id"]);subject=identifier(k["subject"]);raw=_bytes(k["public_key"],32)
        require(kid not in keys and raw not in public and subject!=p["producer_id"],"feedback_key_not_independent")
        sequence(k["kinds"],len(KINDS),"feedback_kind_limit")
        require(k["kinds"] and all(isinstance(x,str) and x in KINDS for x in k["kinds"]) and len(set(k["kinds"]))==len(k["kinds"]),"invalid_feedback_kinds")
        keys[kid]=k;public.add(raw)
    require(keys,"feedback_no_reviewers");return keys

class FeedbackStore:
    """Recompute evidence at issue and acceptance; persist signed review-only decisions."""
    def __init__(self,path,policy):
        self.policy=policy;self.keys=_policy(policy);self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS feedback_meta(id INTEGER PRIMARY KEY CHECK(id=1),policy_digest TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS feedback_requests(request_id TEXT PRIMARY KEY,request_digest TEXT NOT NULL,request_json TEXT NOT NULL,consumed INTEGER NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS feedback_reviews(candidate_id TEXT PRIMARY KEY,receipt_digest TEXT NOT NULL,receipt_json TEXT NOT NULL)")
            self.db.execute("INSERT OR IGNORE INTO feedback_meta VALUES(1,?)",(digest(policy),))
            require(self.db.execute("SELECT policy_digest FROM feedback_meta WHERE id=1").fetchone()==(digest(policy),),"feedback_policy_pinned")
            self.db.commit()
        except Exception:self.db.rollback();self.db.close();raise
    def __enter__(self):return self
    def __exit__(self,*_):self.db.close()
    def _candidate(self,inputs,candidate_id,now):
        require(self.policy["enabled"],"feedback_disabled")
        q=build_queue(*inputs)
        t,at=map(timestamp,(now,q["evaluated_at"]))
        require(q["tenant_id"]==self.policy["tenant_id"] and 0<=(t-at).total_seconds()<self.policy["max_age_seconds"],"feedback_queue_scope_or_age")
        c=next((c for c in q["candidates"] if c["candidate_id"]==candidate_id),None)
        require(c is not None,"feedback_candidate_unknown")
        return q,c
    def issue(self,inputs,candidate_id,now):
        q,c=self._candidate(inputs,candidate_id,now)
        end=timestamp(q["evaluated_at"])+timedelta(seconds=self.policy["max_age_seconds"])
        r={"record_type":"continuous_feedback_request","contract_version":"1.0","tenant_id":q["tenant_id"],"request_id":"feedback-request-"+secrets.token_hex(16),
           "nonce":secrets.token_hex(32),"candidate_id":candidate_id,"candidate_digest":digest(c),"queue_digest":digest(q),"policy_digest":digest(self.policy),
           "issued_at":now,"expires_at":end.strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.db.execute("SELECT COUNT(*) FROM feedback_requests").fetchone()[0]<10000,"feedback_storage_capacity")
            require(self.db.execute("SELECT 1 FROM feedback_reviews WHERE candidate_id=?",(candidate_id,)).fetchone() is None,"feedback_already_reviewed")
            self.db.execute("INSERT INTO feedback_requests VALUES(?,?,?,0)",(r["request_id"],digest(r),json.dumps(r,sort_keys=True)))
            self.db.commit();return r
        except Exception:self.db.rollback();raise
    def accept(self,inputs,request_id,signed,now):
        require(self.policy["enabled"],"feedback_disabled")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT request_digest,request_json,consumed FROM feedback_requests WHERE request_id=?",(request_id,)).fetchone()
            require(row is not None and row[2]==0,"feedback_unknown_or_consumed_request")
            r=json.loads(row[1]);require(digest(r)==row[0] and r["policy_digest"]==digest(self.policy),"feedback_request_integrity")
            start,end,t=map(timestamp,(r["issued_at"],r["expires_at"],now));require(start<=t<end,"feedback_expired")
            q,c=self._candidate(inputs,r["candidate_id"],now)
            require(digest(q)==r["queue_digest"] and digest(c)==r["candidate_digest"],"feedback_evidence_changed")
            exact(signed,"key_id payload signature","invalid_feedback_signature");k=self.keys.get(identifier(signed["key_id"]))
            require(k is not None and c["kind"] in k["kinds"] and k["subject"] not in c["excluded_subjects"] and digest(k["public_key"]) not in c["excluded_key_digests"],"feedback_reviewer_scope")
            a=signed["payload"];exact(a,"record_type contract_version tenant_id subject request_digest decision issued_at expires_at","invalid_feedback_review")
            try:Ed25519PublicKey.from_public_bytes(_bytes(k["public_key"],32)).verify(_bytes(signed["signature"],64),signing_message(a))
            except InvalidSignature:raise ContractError("feedback_signature_invalid") from None
            issued,expiry=map(timestamp,(a["issued_at"],a["expires_at"]))
            require(a["record_type"]=="continuous_feedback_review" and a["contract_version"]=="1.0" and a["tenant_id"]==q["tenant_id"]
                    and a["subject"]==k["subject"] and a["request_digest"]==digest(r) and a["decision"] in ("manual_replay","review_only","reject")
                    and start<=issued<=t<expiry<=end,"feedback_review_invalid")
            # One decision per candidate, even if another request was issued.
            require(self.db.execute("SELECT 1 FROM feedback_reviews WHERE candidate_id=?",(c["candidate_id"],)).fetchone() is None,"feedback_already_reviewed")
            receipt={"record_type":"continuous_feedback_receipt","contract_version":"1.0","candidate":c,"request":r,"signed_review":signed,
                     "accepted_at":now,"status":"eligible_for_manual_replay" if a["decision"]=="manual_replay" else a["decision"],
                     "training_label":None,"automatic_promotion":False,"deployment":"not_deployed","live_authorization":False}
            self.db.execute("INSERT INTO feedback_reviews VALUES(?,?,?)",(c["candidate_id"],digest(receipt),json.dumps(receipt,sort_keys=True)))
            self.db.execute("UPDATE feedback_requests SET consumed=1 WHERE request_id=?",(request_id,))
            self.db.commit();return receipt
        except Exception:self.db.rollback();raise
    def receipt(self,candidate_id):
        r=self.db.execute("SELECT receipt_digest,receipt_json FROM feedback_reviews WHERE candidate_id=?",(candidate_id,)).fetchone()
        require(r is not None,"feedback_review_missing");out=json.loads(r[1])
        require(digest(out)==r[0] and out["candidate"]["candidate_id"]==candidate_id,"feedback_receipt_integrity")
        return out
