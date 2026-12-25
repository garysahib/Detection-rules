import copy
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from defense.engine import ContractError,load_json,digest,timestamp
from defense.learning import propose
from defense.learning_registry import LearningRegistry
from defense.response import LabStore

D=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:00Z"
LATER="2026-12-25T12:00:10Z"
class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"registry.db"
        self.inputs=[load_json(D/"learning_examples"/(n+".json")) for n in ("champion_training","candidate_training","evaluation","policy")]
        self.g=load_json(D/"registry_examples/governance.json")
        self.r=LearningRegistry.initialize(self.path,*self.inputs,self.g,AT,AT)
        self.a=load_json(D/"registry_examples/promotion-approval.json")
        self.b=load_json(D/"registry_examples/rollback-approval.json")
    def promote(self,a=None,at=LATER):
        return self.r.promote(*self.inputs,AT,a or self.a,at)
    def test_promote_and_rollback_fixtures(self):
        promoted=self.promote()
        self.assertEqual(promoted["state"]["generation"],1)
        self.assertEqual(digest(promoted["state"]["active"]),self.a["to_digest"])
        self.assertFalse(promoted["live_authorization"])
        self.r=LearningRegistry(self.path)
        rolled=self.r.rollback(self.b,"2026-12-25T12:00:20Z")
        self.assertEqual(rolled["state"]["generation"],2)
        self.assertEqual(digest(rolled["state"]["active"]),self.a["from_digest"])
    def test_approval_changes_denied(self):
        for key,value in (("decision","reject"),("generation",True),("anchor","0"*64),("to_digest","0"*64),
                          ("report_digest","0"*64),("from_digest","0"*64),("reviewer_id","lab-baseline-builder")):
            with self.subTest(key=key):
                with self.assertRaises(ContractError):
                    self.promote({**self.a,key:value})
        self.assertEqual(self.r.inspect()["state"]["generation"],0)
    def test_stale_approval(self):
        with self.assertRaisesRegex(ContractError,"registry_approval_window"):
            self.promote(at="2026-12-25T12:05:00Z")
    def test_changed_data_invalidates_review(self):
        self.inputs[2]["samples"][0]["value"]=3
        with self.assertRaisesRegex(ContractError,"registry_candidate_binding_mismatch"):
            self.promote()
    def test_failed_learning_gate_cannot_promote(self):
        for s in self.inputs[1]["samples"]:s["value"]=100
        with self.assertRaisesRegex(ContractError,"registry_learning_gate_failed"):
            self.promote()
    def test_replay_and_stale_generation(self):
        self.promote()
        with self.assertRaisesRegex(ContractError,"registry_approval_binding_mismatch"):
            self.promote()
        self.assertEqual(self.r.inspect()["state"]["generation"],1)
    def test_concurrent_promotion_applies_once(self):
        def call(_):
            try:
                LearningRegistry(self.path).promote(*self.inputs,AT,self.a,LATER)
                return "ok"
            except ContractError:return "deny"
        with ThreadPoolExecutor(max_workers=2) as ex:
            self.assertEqual(sorted(ex.map(call,range(2))),["deny","ok"])
    def test_rollback_binding(self):
        self.promote()
        with self.assertRaises(ContractError):
            self.r.rollback({**self.b,"to_digest":"0"*64},"2026-12-25T12:00:20Z")
        self.assertEqual(self.r.inspect()["state"]["generation"],1)
    def test_no_rollback_without_prior(self):
        with self.assertRaises(ContractError):
            self.r.rollback(self.b,LATER)
    def test_promotion_review_roles_separate(self):
        g=copy.deepcopy(self.g)
        g["reviewer_ids"]=["lab-analyst"]
        with self.assertRaisesRegex(ContractError,"registry_roles_not_independent"):
            LearningRegistry.initialize(Path(self.tmp.name)/"wrong.db",*self.inputs,g,AT,AT)
    def test_anchor_and_tamper(self):
        initial=self.r.inspect()["anchor"]
        self.promote()
        self.assertEqual(self.r.inspect(initial)["state"]["generation"],1)
        with sqlite3.connect(self.path) as c:
            c.execute("UPDATE journal SET hash=? WHERE seq=2",("0"*64,))
        with self.assertRaisesRegex(ContractError,"registry_audit_invalid"):
            self.r.inspect()
    def test_no_overwrite(self):
        with self.assertRaises(FileExistsError):
            LearningRegistry.initialize(self.path,*self.inputs,self.g,AT,AT)
    def next_inputs(self,reuse=False):
        old=copy.deepcopy(self.inputs[1])
        new,evaluation=copy.deepcopy(self.inputs[1:3])
        new["dataset_id"]="new-training";evaluation["dataset_id"]="new-evaluation"
        for k,seq in enumerate((new,evaluation)):
            for i,s in enumerate(seq["samples"]):
                s["sample_id"]=f"cycle2-{k}-{i}";s["evidence_id"]=f"cycle2-ev-{k}-{i}"
                start=timestamp("2026-12-25T10:20:00Z" if reuse else "2026-12-25T11:00:00Z")
                s["window_at"]=(start+timedelta(minutes=5*(8*k+i))).strftime("%Y-%m-%dT%H:%M:%SZ")
                s["value"]+=1
        return [old,new,evaluation,self.inputs[-1]]
    def test_next_cycle_exact_promoted_champion(self):
        self.promote()
        new=self.next_inputs()
        at="2026-12-25T12:30:00Z"
        rep=propose(*new,at)
        self.assertEqual(rep["champion_digest"],self.a["to_digest"])
        self.assertEqual(rep["status"],"candidate_ready_for_review")
        status=self.r.inspect()
        a={**self.a,"approval_id":"lab-promote-02","generation":1,"anchor":status["anchor"],
           "from_digest":rep["champion_digest"],"to_digest":rep["candidate_digest"],"report_digest":digest(rep),
           "issued_at":at,"expires_at":"2026-12-25T12:35:00Z"}
        self.assertEqual(self.r.promote(*new,at,a,at)["state"]["generation"],2)
    def test_consumed_holdout_windows_not_reused_as_training(self):
        self.promote()
        new=self.next_inputs(reuse=True)
        at="2026-12-25T12:30:00Z"
        rep=propose(*new,at)
        a={**self.a,"approval_id":"lab-promote-02","generation":1,"anchor":self.r.inspect()["anchor"],
           "from_digest":rep["champion_digest"],"to_digest":rep["candidate_digest"],"report_digest":digest(rep),
           "issued_at":at,"expires_at":"2026-12-25T12:35:00Z"}
        with self.assertRaisesRegex(ContractError,"registry_holdout_reuse"):
            self.r.promote(*new,at,a,at)
    def test_feedback_verified_and_adjudicated_but_not_training(self):
        # Set up distinct one-target registry whose scope matches fictional response lab.
        inputs=copy.deepcopy(self.inputs);scope={**inputs[-1]["scope"],"target_id":"synthetic-host-01"}
        for x in inputs:
            x["scope"]=scope
            for s in x.get("samples",[]):s["scope"]=scope
        g={**self.g,"scope":scope}
        registry=LearningRegistry.initialize(Path(self.tmp.name)/"host-reg.db",*inputs,g,AT,AT)
        lab=LabStore.initialize(Path(self.tmp.name)/"lab.db",load_json(D/"response_examples/state.json"),
                                 load_json(D/"response_examples/controls.json"),"2026-12-25T12:00:30Z")
        receipt=lab.execute(load_json(D/"examples/low-impact-proposal.json"),load_json(D/"examples/context.json"),
                            load_json(D/"examples/policy.json"),load_json(D/"response_examples/low-impact-snapshot.json"),
                            load_json(D/"enterprise_examples/profile.json"),"2026-12-25T12:00:30Z",
                            digest(lab.audit()["state"]))["receipt"]
        before=registry.inspect()["state"]
        review={"contract_version":"1.0","review_id":"lab-feedback-01","reviewer_id":"lab-learning-reviewer","scope":scope,
                "receipt_digest":digest(receipt),"lab_anchor":lab.audit()["anchor"],"issued_at":"2026-12-25T12:00:31Z",
                "expires_at":"2026-12-25T12:05:00Z","effect_review":"effective","finding_disposition":"unknown"}
        report=registry.feedback(lab.path,receipt,review,"2026-12-25T12:00:31Z")
        self.assertEqual(report["state"],before)
        self.assertFalse(report["events"][-1]["details"]["training_eligible"])
        with self.assertRaisesRegex(ContractError,"feedback_replay"):
            registry.feedback(lab.path,receipt,review,"2026-12-25T12:00:31Z")
        bad=copy.deepcopy(receipt);bad["status"]="needs_review"
        with self.assertRaisesRegex(ContractError,"feedback_not_verified"):
            registry.feedback(lab.path,bad,review,"2026-12-25T12:00:31Z")
