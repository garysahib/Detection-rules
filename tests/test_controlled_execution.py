from pathlib import Path
from copy import deepcopy
import tempfile,unittest
import test_signed_approval as fixture
from defense.engine import ContractError
from defense.controlled_execution import ExecutionStore
from defense.signed_approval import ApprovalStore
from defense.visibility_remediation import proposals

class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SignedApprovalTests();self.f.setUp()
        self.args=self.f.args;self.high=self.f.pid
        self.low=next(q["proposal_id"] for q in proposals(*self.args)["proposals"] if q["action"]=="record_review_marker")
        self.policy=dict(record_type="local_execution_policy",contract_version="1.0",tenant_id="lab-enterprise",policy_id="synthetic-local-policy",enabled=True,
                         allowed_actions=["record_review_marker","correct_signal_mapping"],protected_assets=[],max_dispatch_age_seconds=60,max_actions_per_minute=10)
    def approved(self,store):
        q=store.issue(self.args,self.high,fixture.ISSUED);a,b=self.f.envelopes(q);store.accept(self.args,q["request_id"],a,b,fixture.NOW);return q["request_id"]
    def test_low_risk_local_effect_restart_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"local.db"
            with ExecutionStore(path,self.policy) as s:
                r=s.dispatch(self.args,self.low,fixture.NOW);self.assertEqual(r["record"]["effect"],"review_marker_created")
                self.assertTrue(r["record"]["local_state_changed"]);self.assertFalse(r["record"]["production_executed"])
            with ExecutionStore(path,self.policy) as s:
                self.assertEqual(s.dispatch(self.args,self.low,fixture.NOW)["status"],"already_processed");self.assertEqual(s.db.execute("SELECT COUNT(*) FROM local_intents").fetchone()[0],1)
    def test_high_needs_signed_approval_and_stages_only(self):
        with ExecutionStore(":memory:",self.policy) as s,ApprovalStore(":memory:",self.f.policy) as a:
            with self.assertRaisesRegex(ContractError,"signed_approval"):s.dispatch(self.args,self.high,fixture.NOW)
            req=self.approved(a);r=s.dispatch(self.args,self.high,fixture.NOW,a,req)
            self.assertEqual(r["record"]["effect"],"repair_intent_staged");self.assertFalse(r["record"]["live_authorization"])
    def test_stop_and_policy(self):
        with ExecutionStore(":memory:",self.policy) as s:
            s.stop()
            with self.assertRaisesRegex(ContractError,"halted"):s.dispatch(self.args,self.low,fixture.NOW)
        self.policy["enabled"]=False
        with ExecutionStore(":memory:",self.policy) as s:
            with self.assertRaisesRegex(ContractError,"policy_denial"):s.dispatch(self.args,self.low,fixture.NOW)
    def test_rate_limit(self):
        self.policy["max_actions_per_minute"]=1
        low2=next(q["proposal_id"] for q in proposals(*self.args)["proposals"] if q["action"]=="record_review_marker" and q["proposal_id"]!=self.low)
        with ExecutionStore(":memory:",self.policy) as s:
            s.dispatch(self.args,self.low,fixture.NOW)
            with self.assertRaisesRegex(ContractError,"rate_limit"):s.dispatch(self.args,low2,fixture.NOW)
    def test_protected_expired_and_unapproved(self):
        q=next(q for q in proposals(*self.args)["proposals"] if q["proposal_id"]==self.high)
        self.policy["protected_assets"]=[q["scope"]["asset"]]
        with ExecutionStore(":memory:",self.policy) as s,ApprovalStore(":memory:",self.f.policy) as a:
            with self.assertRaisesRegex(ContractError,"policy_denial"):s.dispatch(self.args,self.high,fixture.NOW,a,self.approved(a))
            with self.assertRaisesRegex(ContractError,"stale_or_future"):s.dispatch(self.args,self.low,"2026-12-25T12:01:30Z")
