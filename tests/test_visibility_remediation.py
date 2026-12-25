from copy import deepcopy
from pathlib import Path
import unittest
from defense.engine import ContractError,load_json,digest
from defense.visibility_remediation import proposals,decide,verify_followup
ROOT=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:30Z"; DECISION="2026-12-25T12:00:32Z"; FOLLOW="2026-12-25T13:00:32Z"
class VisibilityRepairTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(ROOT/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        self.tp,self.mp,self.e=[load_json(ROOT/"telemetry_examples"/(n+".json")) for n in ("profile","monitor-policy","evidence")]
        self.p,self.a,self.nb,self.ne=[load_json(ROOT/"visibility_examples"/(n+".json")) for n in ("policy","approval","followup-bundle","followup-evidence")]
    def args(self):
        return self.b,self.dp,self.tp,self.mp,self.e,self.p,AT
    def list(self):return proposals(*self.args())["proposals"]
    def pick(self,action,kind=None):
        return next(p for p in self.list() if p["action"]==action and (kind is None or p["scope"].get("asset",{}).get("kind")==kind))
    def decision(self,proposal,approval=None,at=DECISION):
        return decide(*self.args(),proposal["proposal_id"],at,approval)
    def test_proposals_deterministic_and_scope(self):
        r=self.list();self.assertEqual(len(r),25)
        self.assertEqual(r,self.list());self.assertTrue(all(not p["live_authorization"] for p in r))
        self.assertTrue(any(p["gap"]=="inventory_missing" for p in r))
    def test_low_review_marker_simulates_only(self):
        p=self.pick("record_review_marker");r=self.decision(p)
        self.assertEqual(r["decision"],"auto_simulation");self.assertFalse(r["executed"]);self.assertFalse(r["live_authorization"])
    def test_event_driven_quiet_investigate_not_change(self):
        p=self.pick("investigate_event_activity");r=self.decision(p)
        self.assertEqual(r["decision"],"recommend_only");self.assertIsNone(r["plan"])
    def test_quality_change_needs_approval(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        self.assertEqual(p["action_risk"],70)
        self.assertEqual(self.decision(p)["decision"],"approval_required")
        r=self.decision(p,self.a);self.assertEqual(r["decision"],"approved_simulation");self.assertFalse(r["executed"])
    def test_conflicted_context_blocks_even_approval(self):
        p=self.pick("restore_periodic_collection","service")
        a=dict(self.a,proposal_digest=digest(p))
        r=self.decision(p,a);self.assertEqual(r["decision"],"deny");self.assertIn("asset_context_unresolved",r["reasons"])
    def test_protection_and_action_policy(self):
        self.p["protected_assets"]=[self.pick("correct_signal_mapping","ai_agent")["scope"]["asset"]]
        p=self.pick("correct_signal_mapping","ai_agent")
        self.assertIn("protected_asset",self.decision(p)["reasons"])
        self.p["allowed_actions"].remove("record_review_marker")
        self.assertEqual(self.decision(self.pick("record_review_marker"))["decision"],"deny")
    def test_expiry(self):
        p=self.pick("record_review_marker")
        self.assertEqual(self.decision(p,at="2026-12-25T12:05:30Z")["decision"],"deny")
    def test_invalid_approval_does_not_bypass(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        for changed in (dict(approver_id="synthetic-planner"),dict(proposal_digest="bad"),dict(policy_digest="bad"),
                        dict(tenant_id="other"),dict(decision="reject"),dict(expires_at=DECISION),
                        dict(issued_at="2026-12-25T12:00:33Z")):
            self.assertEqual(self.decision(p,dict(self.a,**changed))["decision"],"deny")
    def test_unknown_proposal_and_independent_approver(self):
        with self.assertRaisesRegex(ContractError,"unknown_visibility_proposal"):
            decide(*self.args(),"unknown",DECISION)
        self.p["approvers"].append(self.p["proposer_id"])
        with self.assertRaisesRegex(ContractError,"self_approval"):self.list()
    def test_followup_is_not_causal_verification(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        r=verify_followup(*self.args(),p["proposal_id"],DECISION,self.a,self.nb,self.ne,FOLLOW)
        self.assertEqual(r["status"],"post_plan_signal_observed")
        self.assertFalse(r["causal_remediation_verified"]);self.assertFalse(r["executed"])
    def test_followup_missing_receipt_not_recovered(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        self.ne["receipts"]=[]
        r=verify_followup(*self.args(),p["proposal_id"],DECISION,self.a,self.nb,self.ne,FOLLOW)
        self.assertEqual(r["status"],"recovery_not_established")
    def test_followup_window_must_be_after_plan(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        r=self.ne["receipts"][0]
        r.update(window_start="2026-12-25T12:00:31Z",window_end="2026-12-25T13:00:31Z",last_event_at="2026-12-25T13:00:29Z")
        x=verify_followup(*self.args(),p["proposal_id"],DECISION,self.a,self.nb,self.ne,FOLLOW)
        self.assertEqual(x["status"],"recovery_not_established")
    def test_followup_requires_approval_and_new_time(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        with self.assertRaisesRegex(ContractError,"approved_plan"):
            verify_followup(*self.args(),p["proposal_id"],DECISION,None,self.nb,self.ne,FOLLOW)
        with self.assertRaisesRegex(ContractError,"not_later"):
            verify_followup(*self.args(),p["proposal_id"],DECISION,self.a,self.nb,self.ne,DECISION)
    def test_followup_receipt_replay_denied(self):
        p=self.pick("correct_signal_mapping","ai_agent")
        self.ne["receipts"][0]["receipt_id"]=self.e["receipts"][-1]["receipt_id"]
        with self.assertRaisesRegex(ContractError,"receipt_replay"):
            verify_followup(*self.args(),p["proposal_id"],DECISION,self.a,self.nb,self.ne,FOLLOW)
