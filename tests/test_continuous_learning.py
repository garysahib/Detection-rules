import tempfile,unittest
from pathlib import Path
from copy import deepcopy
import test_continuous_risk as risk
import test_controlled_execution as execution
import test_signed_approval as fixture
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from defense.engine import ContractError,digest
from defense.controlled_execution import ExecutionStore
from defense.signed_approval import ApprovalStore
from defense.continuous_learning import build_queue,FeedbackStore,signing_message
AT="2026-12-25T12:00:33Z";NOW="2026-12-25T12:00:34Z";END="2026-12-25T12:01:00Z"

class FeedbackTests(unittest.TestCase):
    def setUp(self):
        self.f=risk.RiskTests();self.f.setUp();self.later=self.f.later()
        self.later["context_claims"]["flow_claims"][1]["attributes"]["encryption"]="encrypted";self.f.rebind(self.later)
        self.inputs=(self.f.c,self.later,self.f.cat)
        self.key=Ed25519PrivateKey.generate()
        self.policy=dict(record_type="continuous_feedback_policy",contract_version="1.0",tenant_id="lab-enterprise",policy_id="feedback-lab",enabled=True,max_age_seconds=120,producer_id="risk-compiler",
            reviewer_keys=[dict(key_id="reviewer-key",subject="independent-analyst",public_key=fixture.b64(self.key.public_key().public_bytes_raw()),kinds=["review_risk_change","review_missing_scenario","review_local_intent"])])
    def sign(self,q,decision="manual_replay"):
        a=dict(record_type="continuous_feedback_review",contract_version="1.0",tenant_id=q["tenant_id"],subject=self.policy["reviewer_keys"][0]["subject"],
               request_digest=digest(q),decision=decision,issued_at=AT,expires_at=END)
        return dict(key_id="reviewer-key",payload=a,signature=fixture.b64(self.key.sign(signing_message(a))))
    def test_queue_deterministic_no_labels(self):
        q=build_queue(*self.inputs)
        self.assertEqual(q,build_queue(*self.inputs))
        self.assertTrue(any(c["observed_status"]=="changed_review" for c in q["candidates"]))
        self.assertTrue(q["candidates"]);self.assertFalse(q["automatic_promotion"])
        self.assertTrue(all(c["training_label"] is None and not c["closure_verified"] and not c["live_authorization"] for c in q["candidates"]))
    def test_empty_receipts_not_success(self):
        x=deepcopy(self.later);x["delivery_evidence"]["receipts"]=[];self.f.rebind(x)
        q=build_queue(self.f.c,x,self.f.cat)
        self.assertTrue(any("review_telemetry" in c["review_topics"] for c in q["candidates"]))
        self.assertFalse(q["training_labels_generated"])
    def test_disappearing_scenario_is_not_closed(self):
        x=deepcopy(self.later);x["context_claims"]["flow_claims"]=[];self.f.rebind(x)
        from defense.threat_model import model
        tm=model(x["bundle"],x["discovery_profile"],x["context_policy"],x["context_claims"],x["evaluated_at"])
        ids={s["scenario_id"] for s in tm["scenarios"]}
        x["control_claims"]["claims"]=[c for c in x["control_claims"]["claims"] if c["scenario_id"] in ids]
        x["control_policy"]["detection_bindings"]=[c for c in x["control_policy"]["detection_bindings"] if c["scenario_id"] in ids]
        q=build_queue(self.f.c,x,self.f.cat)
        missing=[c for c in q["candidates"] if c["kind"]=="review_missing_scenario"]
        self.assertTrue(missing);self.assertTrue(all(not c["closure_verified"] and c["training_label"] is None for c in missing))
    def test_review_signed_and_restart(self):
        cid=build_queue(*self.inputs)["candidates"][0]["candidate_id"]
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"feedback.db"
            with FeedbackStore(path,self.policy) as s:
                q=s.issue(self.inputs,cid,AT);q2=s.issue(self.inputs,cid,AT)
                signed=self.sign(q);r=s.accept(self.inputs,q["request_id"],signed,NOW)
                self.assertEqual(r["status"],"eligible_for_manual_replay")
                self.assertFalse(r["automatic_promotion"]);self.assertIsNone(r["training_label"])
                with self.assertRaisesRegex(ContractError,"consumed"):s.accept(self.inputs,q["request_id"],signed,NOW)
                with self.assertRaisesRegex(ContractError,"already_reviewed"):s.accept(self.inputs,q2["request_id"],self.sign(q2),NOW)
            with FeedbackStore(path,self.policy) as s:self.assertEqual(s.receipt(cid),r)
    def test_changed_evidence_wrong_signature_and_expiry(self):
        cid=build_queue(*self.inputs)["candidates"][0]["candidate_id"]
        with FeedbackStore(":memory:",self.policy) as s:
            q=s.issue(self.inputs,cid,AT);a=self.sign(q);a["payload"]["decision"]="reject"
            with self.assertRaisesRegex(ContractError,"signature_invalid"):s.accept(self.inputs,q["request_id"],a,NOW)
            with self.assertRaisesRegex(ContractError,"expired"):s.accept(self.inputs,q["request_id"],self.sign(q),q["expires_at"])
            x=deepcopy(self.later);x["delivery_evidence"]["receipts"]=[];self.f.rebind(x)
            with self.assertRaises(ContractError):s.accept((self.f.c,x,self.f.cat),q["request_id"],self.sign(q),NOW)
            self.assertEqual(s.accept(self.inputs,q["request_id"],self.sign(q,"reject"),NOW)["status"],"reject")
    def test_producer_not_reviewer_and_review_scope(self):
        p=deepcopy(self.policy);p["reviewer_keys"][0]["subject"]=p["producer_id"]
        with self.assertRaisesRegex(ContractError,"not_independent"):FeedbackStore(":memory:",p)
        p=deepcopy(self.policy);p["reviewer_keys"][0]["kinds"]=["review_local_intent"]
        cid=build_queue(*self.inputs)["candidates"][0]["candidate_id"]
        with FeedbackStore(":memory:",p) as s:
            q=s.issue(self.inputs,cid,AT)
            with self.assertRaisesRegex(ContractError,"reviewer_scope"):s.accept(self.inputs,q["request_id"],self.sign(q),NOW)
    def test_execution_feedback_uses_readback_excludes_approver(self):
        ex=execution.ExecutionTests();ex.setUp()
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"execution.db"
            with ExecutionStore(path,ex.policy) as s,ApprovalStore(":memory:",ex.f.policy) as a:
                rec=s.dispatch(ex.args,ex.high,fixture.NOW,a,ex.approved(a))["record"]
            later=deepcopy(self.later);later["evaluated_at"]=AT;self.f.rebind(later)
            inputs=(self.f.c,later,self.f.cat,path,ex.policy,[rec["execution_id"]])
            q=build_queue(*inputs);c=next(c for c in q["candidates"] if c["kind"]=="review_local_intent")
            self.assertEqual(c["observed_status"],"local_effect_observed");self.assertIn("synthetic-reviewer",c["excluded_subjects"])
            self.assertIsNone(c["training_label"]);self.policy["reviewer_keys"][0]["subject"]="synthetic-reviewer"
            with FeedbackStore(":memory:",self.policy) as s:
                req=s.issue(inputs,c["candidate_id"],AT)
                with self.assertRaisesRegex(ContractError,"reviewer_scope"):s.accept(inputs,req["request_id"],self.sign(req),NOW)
            with self.assertRaisesRegex(ContractError,"future_execution"):build_queue(*self.inputs,path,ex.policy,[rec["execution_id"]])
