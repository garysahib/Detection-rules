from pathlib import Path
import unittest
from defense.engine import load_json, ContractError, digest
from defense.reasoning import ReplayReasoner, exposure_packet
from defense.review_candidates import detection_drafts, mitigation_drafts
D=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:00Z"
EXPOSURE_AT="2026-12-25T12:00:30Z"
class DraftTests(unittest.TestCase):
    def setUp(self):
        self.inputs=[load_json(D/"learning_examples"/(n+".json")) for n in ("champion_training","candidate_training","evaluation","policy")]
        self.answer=load_json(D/"reasoning_examples"/"learning-reply.json")
        self.snapshot=load_json(D/"enterprise_examples/snapshot.json")
        self.profile=load_json(D/"enterprise_examples/profile.json")
    def detection(self, answer=None):
        return detection_drafts(*self.inputs,AT,ReplayReasoner(self.answer if answer is None else answer))
    def test_deterministic_typed_draft(self):
        r=self.detection()
        self.assertEqual(r,self.detection())
        self.assertFalse(r["live_authorization"])
        self.assertEqual(len(r["drafts"]),1)
        d=r["drafts"][0]
        self.assertEqual(d["predicate"],{"operator":"greater_than","threshold":6})
        self.assertEqual(d["input"]["window_seconds"],300)
        self.assertEqual(d["deployment"],"not_deployed")
        self.assertEqual(d["heldout_metrics"]["fn"],0)
    def test_draft_id_content_bound(self):
        draft=self.detection()["drafts"][0]
        key=draft.pop("draft_id")
        self.assertEqual(key,"behavioral-draft-"+digest(draft))
    def test_no_detection_selection_no_draft(self):
        self.assertEqual(self.detection({"recommendations":[{"code":"review_baseline_candidate","fact_id":"learning-0"}]})["drafts"],[])
    def test_failed_gate_no_draft_even_if_model_selects(self):
        for s in self.inputs[1]["samples"]:
            s["value"]=50
        self.assertEqual(self.detection({"recommendations":[{"code":"review_detection_candidate","fact_id":"learning-0"}]})["drafts"],[])
    def test_model_cannot_supply_threshold_or_pattern(self):
        self.answer["recommendations"][0]["threshold"]=0
        with self.assertRaises(ContractError):
            self.detection()
    def test_model_cannot_deploy(self):
        with self.assertRaises(ContractError):
            self.detection({"recommendations":[{"code":"deploy","fact_id":"learning-0"}]})
    def test_mitigations_grounded_to_actual_exposure(self):
        packet=exposure_packet(self.snapshot,self.profile,EXPOSURE_AT)
        items=[{"fact_id":f["fact_id"],"code":"prioritize_patch_validation"} for f in packet["facts"] if "prioritize_patch_validation" in f["allowed_codes"]]
        r=mitigation_drafts(self.snapshot,self.profile,EXPOSURE_AT,ReplayReasoner({"recommendations":items}))
        self.assertTrue(r["drafts"])
        d=r["drafts"][0]
        self.assertEqual(d["cve_id"],"CVE-2099-0001")
        self.assertEqual(d["review_kind"],"patch_validation_review")
        self.assertEqual(d["action_authorization"],"none")
        self.assertFalse(d["live_authorization"])
    def test_zero_day_remains_unassigned(self):
        packet=exposure_packet(self.snapshot,self.profile,EXPOSURE_AT)
        items=[{"fact_id":f["fact_id"],"code":"investigate_behavior"} for f in packet["facts"] if "investigate_behavior" in f["allowed_codes"]]
        r=mitigation_drafts(self.snapshot,self.profile,EXPOSURE_AT,ReplayReasoner({"recommendations":items}))
        self.assertIsNone(r["drafts"][0]["cve_id"])
    def test_incomplete_context_only_review(self):
        self.snapshot["coverage"]="partial"
        result=mitigation_drafts(self.snapshot,self.profile,EXPOSURE_AT,ReplayReasoner({"recommendations":[{"fact_id":"coverage-review","code":"verify_inventory_and_sources"}]}))
        self.assertIsNone(result["drafts"][0]["exposure_id"])
        self.assertFalse(result["live_authorization"])
    def test_ungrounded_mitigation_denied(self):
        with self.assertRaises(ContractError):
            mitigation_drafts(self.snapshot,self.profile,EXPOSURE_AT,ReplayReasoner({"recommendations":[{"fact_id":"exposure-0","code":"patch_now"}]}))
