import base64,unittest,tempfile
from copy import deepcopy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from defense.engine import load_json,digest,ContractError
from defense.visibility_remediation import proposals
from defense.signed_approval import ApprovalStore,signing_message,AUTH_DOMAIN,APPROVAL_DOMAIN,verify_signed
D=Path(__file__).resolve().parents[1]/"defense";AT="2026-12-25T12:00:30Z";ISSUED="2026-12-25T12:00:31Z";NOW="2026-12-25T12:00:32Z";END="2026-12-25T12:01:30Z"
def b64(x):return base64.b64encode(x).decode("ascii")
class SignedApprovalTests(unittest.TestCase):
    def setUp(self):
        b,dp=[load_json(D/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        tp,mp,e=[load_json(D/"telemetry_examples"/(n+".json")) for n in ("profile","monitor-policy","evidence")]
        vp=load_json(D/"visibility_examples/policy.json")
        self.args=(b,dp,tp,mp,e,vp,AT)
        q=proposals(*self.args)["proposals"];self.pid=next(r["proposal_id"] for r in q if r["action"]=="correct_signal_mapping" and r["scope"]["asset"]["kind"]=="ai_agent")
        self.issuer=Ed25519PrivateKey.generate();self.reviewer=Ed25519PrivateKey.generate()
        self.policy=dict(record_type="signed_approval_policy",contract_version="1.0",tenant_id=vp["tenant_id"],policy_id="synthetic-gateway",max_request_age_seconds=120,max_auth_age_seconds=60,
          issuer_keys=[dict(key_id="broker-key",public_key=b64(self.issuer.public_key().public_bytes_raw()),issuer_id="synthetic-broker")],
          approver_keys=[dict(key_id="human-key",public_key=b64(self.reviewer.public_key().public_bytes_raw()),subject="synthetic-reviewer",actions=["correct_signal_mapping"])])
    def envelopes(self,req,decision="approve",mfa=True):
        assertion=dict(record_type="human_auth_assertion",contract_version="1.0",tenant_id=req["tenant_id"],issuer_id="synthetic-broker",subject="synthetic-reviewer",audience="wardlattice-approval",request_digest=digest(req),authenticated_at=ISSUED,expires_at=END,mfa=mfa)
        auth=dict(key_id="broker-key",assertion=assertion,signature=b64(self.issuer.sign(signing_message(AUTH_DOMAIN,assertion))))
        a=dict(record_type="visibility_approval",contract_version="1.0",approval_id="signed-synthetic-approval",tenant_id=req["tenant_id"],approver_id="synthetic-reviewer",proposal_digest=req["proposal_digest"],policy_digest=req["visibility_policy_digest"],decision=decision,issued_at=ISSUED,expires_at=END)
        payload=dict(request_digest=digest(req),auth_digest=digest(auth),approval=a)
        signed=dict(key_id="human-key",payload=payload,signature=b64(self.reviewer.sign(signing_message(APPROVAL_DOMAIN,payload))))
        return auth,signed
    def test_valid_signed_approval_and_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"approvals.db"
            with ApprovalStore(path,self.policy) as s:
                q=s.issue(self.args,self.pid,ISSUED);a,b=self.envelopes(q)
                r=s.accept(self.args,q["request_id"],a,b,NOW)
                self.assertEqual(r["status"],"accepted");self.assertFalse(r["live_authorization"])
            with ApprovalStore(path,self.policy) as s:
                self.assertEqual(s.receipt(q["request_id"]),r)
                with self.assertRaisesRegex(ContractError,"consumed"):s.accept(self.args,q["request_id"],a,b,NOW)
    def test_wrong_signature_and_mfa(self):
        with ApprovalStore(":memory:",self.policy) as s:
            q=s.issue(self.args,self.pid,ISSUED);a,b=self.envelopes(q,mfa=False)
            with self.assertRaisesRegex(ContractError,"identity_assertion"):s.accept(self.args,q["request_id"],a,b,NOW)
            a,b=self.envelopes(q);b["payload"]["approval"]["decision"]="reject"
            with self.assertRaisesRegex(ContractError,"signature_invalid"):s.accept(self.args,q["request_id"],a,b,NOW)
            a,b=self.envelopes(q);self.assertEqual(s.accept(self.args,q["request_id"],a,b,NOW)["status"],"accepted")
    def test_challenge_replay_and_expiry(self):
        with ApprovalStore(":memory:",self.policy) as s:
            q=s.issue(self.args,self.pid,ISSUED);q2=s.issue(self.args,self.pid,ISSUED);a,b=self.envelopes(q)
            with self.assertRaises(ContractError):s.accept(self.args,q2["request_id"],a,b,NOW)
            with self.assertRaises(ContractError):s.accept(self.args,q["request_id"],a,b,END)
    def test_signed_rejection_consumes(self):
        with ApprovalStore(":memory:",self.policy) as s:
            q=s.issue(self.args,self.pid,ISSUED);a,b=self.envelopes(q,"reject")
            self.assertEqual(s.accept(self.args,q["request_id"],a,b,NOW)["status"],"denied")
            with self.assertRaises(ContractError):s.receipt(q["request_id"])
    def test_key_separation(self):
        bad=deepcopy(self.policy);bad["approver_keys"][0]["public_key"]=bad["issuer_keys"][0]["public_key"]
        with self.assertRaisesRegex(ContractError,"key_reuse"):ApprovalStore(":memory:",bad)
    def test_only_approval_required_request(self):
        with ApprovalStore(":memory:",self.policy) as s:
            p=next(r for r in proposals(*self.args)["proposals"] if r["action"]=="record_review_marker")
            with self.assertRaisesRegex(ContractError,"not_eligible"):s.issue(self.args,p["proposal_id"],ISSUED)
