import sqlite3,tempfile,unittest
from pathlib import Path
import test_signed_approval as fixture
import test_controlled_execution as exfixture
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from defense.engine import ContractError,digest,load_json
from defense.controlled_execution import ExecutionStore
from defense.signed_approval import ApprovalStore
from defense.outcome_verification import readback,followup,RollbackStore,rollback_message
T="2026-12-25T12:00:33Z";W="2026-12-25T12:00:34Z";E="2026-12-25T12:01:00Z"
class OutcomeTests(unittest.TestCase):
    def setUp(self):
        self.x=exfixture.ExecutionTests();self.x.setUp()
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"execution.db"
        self.a=ApprovalStore(":memory:",self.x.f.policy);self.addCleanup(self.a.close)
        self.req=self.x.approved(self.a)
        with ExecutionStore(self.path,self.x.policy) as s:
            self.r=s.dispatch(self.x.args,self.x.high,fixture.NOW,self.a,self.req)["record"]
        self.eid=self.r["execution_id"];self.key=Ed25519PrivateKey.generate()
        self.p=dict(record_type="local_rollback_policy",contract_version="1.0",tenant_id="lab-enterprise",policy_id="rollback-lab",enabled=True,max_request_age_seconds=120,
                    keys=[dict(key_id="rb-key",subject="synthetic-rollback-operator",public_key=fixture.b64(self.key.public_key().public_bytes_raw()),actions=["correct_signal_mapping"])])
    def signed(self,q,**kw):
        a=dict(record_type="local_rollback_authorization",contract_version="1.0",tenant_id=q["tenant_id"],subject=self.p["keys"][0]["subject"],
               request_digest=digest(q),decision="approve",issued_at=T,expires_at=E)
        a.update(kw)
        return dict(key_id="rb-key",payload=a,signature=fixture.b64(self.key.sign(rollback_message(a))))
    def test_independent_readback_and_policy_pin(self):
        obs=readback(self.path,self.x.policy,self.eid)
        self.assertEqual(obs["record"],self.r);self.assertEqual(obs["state"],"active")
        self.assertFalse(obs["production_remediation_verified"])
        with self.assertRaises(ContractError):readback(self.path,dict(self.x.policy,enabled=False),self.eid)
        with self.assertRaises(ContractError):readback(self.path,self.x.policy,"unknown")
    def test_readback_detects_corruption(self):
        with sqlite3.connect(self.path) as db:db.execute("UPDATE local_intents SET record_digest='bad'")
        with self.assertRaisesRegex(ContractError,"integrity"):readback(self.path,self.x.policy,self.eid)
    def test_followup_independent_not_causal(self):
        nb=load_json(fixture.D/"visibility_examples/followup-bundle.json")
        ne=load_json(fixture.D/"visibility_examples/followup-evidence.json")
        f=followup(self.path,self.x.policy,self.eid,self.x.args,self.a,self.req,nb,ne,"2026-12-25T13:00:32Z")
        self.assertEqual(f["signal_followup"]["status"],"post_plan_signal_observed")
        self.assertFalse(f["causal_recovery_verified"])
        ne["receipts"]=[]
        self.assertEqual(followup(self.path,self.x.policy,self.eid,self.x.args,self.a,self.req,nb,ne,"2026-12-25T13:00:32Z")["signal_followup"]["status"],"recovery_not_established")
    def test_signed_withdrawal_after_stop_restart(self):
        with ExecutionStore(self.path,self.x.policy) as s:s.stop()
        with RollbackStore(self.path,self.x.policy,self.p) as s:q=s.issue(self.eid,T)
        with RollbackStore(self.path,self.x.policy,self.p) as s:
            event=s.withdraw(q["request_id"],self.signed(q),W);self.assertFalse(event["production_rollback_executed"])
            with self.assertRaisesRegex(ContractError,"consumed"):s.withdraw(q["request_id"],self.signed(q),W)
            with self.assertRaisesRegex(ContractError,"eligible"):s.issue(self.eid,W)
        obs=readback(self.path,self.x.policy,self.eid)
        self.assertEqual(obs["state"],"withdrawn");self.assertEqual(obs["rollback_event"],event)
        with ExecutionStore(self.path,self.x.policy) as s:
            with self.assertRaisesRegex(ContractError,"halted"):s.dispatch(self.x.args,self.x.low,fixture.NOW)
    def test_bad_signature_wrong_request_expiry_and_policy_pin(self):
        with RollbackStore(self.path,self.x.policy,self.p) as s:
            q=s.issue(self.eid,T);q2=s.issue(self.eid,T)
            bad=self.signed(q);bad["payload"]["decision"]="reject"
            with self.assertRaisesRegex(ContractError,"signature_invalid"):s.withdraw(q["request_id"],bad,W)
            with self.assertRaisesRegex(ContractError,"authorization_invalid"):s.withdraw(q2["request_id"],self.signed(q),W)
            with self.assertRaisesRegex(ContractError,"expired"):s.withdraw(q["request_id"],self.signed(q),q["expires_at"])
        with self.assertRaisesRegex(ContractError,"pinned"):RollbackStore(self.path,self.x.policy,dict(self.p,enabled=False))
    def test_separate_operator_and_key(self):
        self.p["keys"][0]["subject"]="synthetic-reviewer"
        with RollbackStore(self.path,self.x.policy,self.p) as s:
            q=s.issue(self.eid,T)
            with self.assertRaisesRegex(ContractError,"not_independent"):s.withdraw(q["request_id"],self.signed(q),W)
        self.assertEqual(readback(self.path,self.x.policy,self.eid)["state"],"active")
    def test_unauthenticated_withdrawal_not_evidence(self):
        with RollbackStore(self.path,self.x.policy,self.p):pass
        with sqlite3.connect(self.path) as db:db.execute("UPDATE local_intents SET state='withdrawn'")
        with self.assertRaisesRegex(ContractError,"evidence_missing"):readback(self.path,self.x.policy,self.eid)
