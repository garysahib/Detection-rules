"""Independent Ed25519-authenticated approval records for simulation plans.

A separately managed identity broker signs a challenge-bound MFA assertion;
the approver signs the exact approval. This is not an IdP or proof of human
presence by itself. No private keys are accepted by the gateway.
"""
import base64,binascii,json,secrets,sqlite3
from datetime import timedelta
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from defense.engine import ContractError,digest,timestamp
from defense.discovery import require
from defense.inventory_adapters import exact,identifier,sequence
from defense.visibility_remediation import decide,CHANGES

AUTH_DOMAIN=b"wardlattice-auth-v1\0"
APPROVAL_DOMAIN=b"wardlattice-approval-v1\0"

def _bytes(v,n):
    try:
        require(isinstance(v,str) and len(v)<=256,"invalid_signature_encoding")
        raw=base64.b64decode(v,validate=True)
        require(len(raw)==n and base64.b64encode(raw).decode("ascii")==v,"invalid_signature_encoding")
        return raw
    except (ValueError,binascii.Error):raise ContractError("invalid_signature_encoding") from None

def signing_message(domain,payload):
    require(domain in (AUTH_DOMAIN,APPROVAL_DOMAIN),"unsupported_signature_domain")
    return domain+json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def _signature(key,domain,payload,signature):
    try:Ed25519PublicKey.from_public_bytes(_bytes(key,32)).verify(_bytes(signature,64),signing_message(domain,payload))
    except InvalidSignature:raise ContractError("approval_signature_invalid") from None

def _policy(policy):
    exact(policy,"record_type contract_version tenant_id policy_id max_request_age_seconds max_auth_age_seconds issuer_keys approver_keys","invalid_signed_approval_policy")
    require(policy["record_type"]=="signed_approval_policy" and policy["contract_version"]=="1.0","invalid_signed_approval_policy")
    identifier(policy["tenant_id"]);identifier(policy["policy_id"])
    require(type(policy["max_request_age_seconds"]) is int and 1<=policy["max_request_age_seconds"]<=3600
            and type(policy["max_auth_age_seconds"]) is int and 1<=policy["max_auth_age_seconds"]<=3600,"signed_approval_policy_bounds")
    all_ids=set();all_keys=set();issuer={};approver={}
    for kind,table,fields in (("issuer_keys",issuer,"key_id public_key issuer_id"),("approver_keys",approver,"key_id public_key subject actions")):
        sequence(policy[kind],128,"signed_approval_key_limit");require(policy[kind],"empty_approval_key_set")
        for k in policy[kind]:
            exact(k,fields,"invalid_approval_key")
            kid=identifier(k["key_id"]);raw=_bytes(k["public_key"],32)
            require(kid not in all_ids and raw not in all_keys,"approval_key_reuse")
            all_ids.add(kid);all_keys.add(raw)
            if kind=="issuer_keys":identifier(k["issuer_id"])
            else:
                identifier(k["subject"]);sequence(k["actions"],len(CHANGES),"approval_action_limit")
                require(k["actions"] and all(isinstance(a,str) and a in CHANGES for a in k["actions"]) and len(set(k["actions"]))==len(k["actions"]),"invalid_approval_key_actions")
            table[kid]=k
    return issuer,approver

def verify_signed(policy,request,auth,approval,now):
    issuers,approvers=_policy(policy)
    exact(request,"record_type contract_version tenant_id request_id nonce proposal_id proposal_digest visibility_policy_digest gateway_policy_digest proposer_id action issued_at expires_at","invalid_approval_request")
    require(request["record_type"]=="signed_approval_request" and request["contract_version"]=="1.0"
            and request["tenant_id"]==policy["tenant_id"] and request["gateway_policy_digest"]==digest(policy)
            and request["action"] in CHANGES,"approval_request_scope_mismatch")
    start,end,t=map(timestamp,(request["issued_at"],request["expires_at"],now))
    require(start<=t<end and (end-start).total_seconds()<=policy["max_request_age_seconds"],"approval_request_expired")
    exact(auth,"key_id assertion signature","invalid_auth_envelope");issuer=issuers.get(identifier(auth["key_id"]))
    require(issuer is not None,"unknown_identity_issuer_key")
    assertion=auth["assertion"]
    exact(assertion,"record_type contract_version tenant_id issuer_id subject audience request_digest authenticated_at expires_at mfa","invalid_auth_assertion")
    _signature(issuer["public_key"],AUTH_DOMAIN,assertion,auth["signature"])
    authenticated,expires=map(timestamp,(assertion["authenticated_at"],assertion["expires_at"]))
    require(assertion["record_type"]=="human_auth_assertion" and assertion["contract_version"]=="1.0" and assertion["tenant_id"]==policy["tenant_id"]
            and assertion["issuer_id"]==issuer["issuer_id"] and assertion["audience"]=="wardlattice-approval"
            and assertion["request_digest"]==digest(request) and assertion["mfa"] is True and start<=authenticated<=t<expires<=end
            and (t-authenticated).total_seconds()<=policy["max_auth_age_seconds"],"approval_identity_assertion_invalid")
    subject=identifier(assertion["subject"])
    exact(approval,"key_id payload signature","invalid_signed_approval_envelope");key=approvers.get(identifier(approval["key_id"]))
    require(key is not None and key["subject"]==subject and subject!=request["proposer_id"] and request["action"] in key["actions"],"approval_signer_not_authorized")
    payload=approval["payload"];exact(payload,"request_digest auth_digest approval","invalid_signed_approval_payload")
    _signature(key["public_key"],APPROVAL_DOMAIN,payload,approval["signature"])
    require(payload["request_digest"]==digest(request) and payload["auth_digest"]==digest(auth),"approval_challenge_mismatch")
    a=payload["approval"]
    exact(a,"record_type contract_version approval_id tenant_id approver_id proposal_digest policy_digest decision issued_at expires_at","invalid_visibility_approval")
    require(a["record_type"]=="visibility_approval" and a["contract_version"]=="1.0" and a["decision"] in ("approve","reject"),"invalid_visibility_approval")
    identifier(a["approval_id"]);issued,expiry=map(timestamp,(a["issued_at"],a["expires_at"]))
    require(a["tenant_id"]==policy["tenant_id"] and a["approver_id"]==subject and a["proposal_digest"]==request["proposal_digest"]
            and a["policy_digest"]==request["visibility_policy_digest"] and authenticated<=issued<=t<expiry<=expires,"signed_approval_binding_invalid")
    return a

class ApprovalStore:
    def __init__(self,path,policy):
        _policy(policy);self.policy=policy;self.db=sqlite3.connect(path,isolation_level=None,timeout=5)
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS approval_meta(id INTEGER PRIMARY KEY CHECK(id=1), policy_digest TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS approval_requests(request_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL, request_json TEXT NOT NULL, status TEXT NOT NULL, receipt_json TEXT, receipt_digest TEXT)")
            self.db.execute("INSERT OR IGNORE INTO approval_meta VALUES(1,?)",(digest(policy),))
            require(self.db.execute("SELECT policy_digest FROM approval_meta WHERE id=1").fetchone()[0]==digest(policy),"approval_store_policy_mismatch")
            self.db.commit()
        except Exception:self.db.rollback();self.db.close();raise
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def close(self):self.db.close()
    def issue(self,visibility_args,proposal_id,now):
        d=decide(*visibility_args,proposal_id,now)
        q=d["proposal"];vp=visibility_args[-2];assessed=visibility_args[-1]
        require(d["decision"]=="approval_required" and q["tenant_id"]==self.policy["tenant_id"],"approval_request_not_eligible")
        end=min(timestamp(now)+timedelta(seconds=self.policy["max_request_age_seconds"]),timestamp(assessed)+timedelta(seconds=vp["max_plan_age_seconds"]))
        require(end>timestamp(now),"approval_request_expired")
        req={"record_type":"signed_approval_request","contract_version":"1.0","tenant_id":q["tenant_id"],
             "request_id":"request-"+secrets.token_hex(16),"nonce":secrets.token_hex(32),"proposal_id":proposal_id,
             "proposal_digest":digest(q),"visibility_policy_digest":digest(vp),"gateway_policy_digest":digest(self.policy),
             "proposer_id":q["proposer_id"],"action":q["action"],"issued_at":now,"expires_at":end.strftime("%Y-%m-%dT%H:%M:%SZ")}
        self.db.execute("BEGIN IMMEDIATE")
        try:
            require(self.db.execute("SELECT COUNT(*) FROM approval_requests").fetchone()[0]<10000,"approval_store_capacity")
            self.db.execute("INSERT INTO approval_requests VALUES(?,?,?,'pending',NULL,NULL)",(req["request_id"],digest(req),json.dumps(req,sort_keys=True)))
            self.db.commit();return req
        except Exception:self.db.rollback();raise
    def accept(self,visibility_args,request_id,auth,signed,now):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row=self.db.execute("SELECT request_digest,request_json,status FROM approval_requests WHERE request_id=?",(request_id,)).fetchone()
            require(row is not None and row[2]=="pending","approval_request_unknown_or_consumed")
            req=json.loads(row[1]);require(digest(req)==row[0],"approval_request_integrity")
            a=verify_signed(self.policy,req,auth,signed,now)
            result=decide(*visibility_args,req["proposal_id"],now,a)
            require(digest(result["proposal"])==req["proposal_digest"],"approval_proposal_changed")
            status="accepted" if result["decision"]=="approved_simulation" else "denied"
            receipt={"record_type":"verified_approval_receipt","contract_version":"1.0","mode":"simulation","request":req,
                     "auth":auth,"signed_approval":signed,"decision":result,"verified_at":now,"status":status,
                     "executed":False,"live_authorization":False}
            self.db.execute("UPDATE approval_requests SET status=?,receipt_json=?,receipt_digest=? WHERE request_id=?",(status,json.dumps(receipt,sort_keys=True),digest(receipt),request_id))
            self.db.commit();return receipt
        except Exception:self.db.rollback();raise
    def receipt(self,request_id):
        row=self.db.execute("SELECT status,receipt_json,receipt_digest FROM approval_requests WHERE request_id=?",(request_id,)).fetchone()
        require(row is not None and row[0]=="accepted" and row[1] is not None,"approval_receipt_unavailable")
        r=json.loads(row[1]);require(digest(r)==row[2],"approval_receipt_integrity")
        return r
