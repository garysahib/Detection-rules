import copy
import json
from pathlib import Path
import unittest
from jsonschema import Draft202012Validator
from defense.engine import ContractError, digest
from defense.learning import SCHEMA, propose

F = Path(__file__).resolve().parents[1] / "defense" / "learning_examples"
AT = "2026-12-25T12:00:00Z"

class LearningTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.e, self.p = [json.loads((F/(n+".json")).read_text()) for n in
                                         ("champion_training", "candidate_training", "evaluation", "policy")]
    def run_report(self):
        return propose(self.a, self.b, self.e, self.p, AT)
    def reject(self, reason):
        with self.assertRaisesRegex(ContractError, reason):
            self.run_report()
    def test_schema(self):
        Draft202012Validator.check_schema(json.loads(SCHEMA.read_text()))
    def test_improvement_and_no_promotion(self):
        r = self.run_report()
        self.assertEqual(r, self.run_report())
        self.assertEqual(r["status"], "candidate_ready_for_review")
        self.assertEqual(r["champion_metrics"]["fp"], 1)
        self.assertEqual(r["candidate_metrics"]["fp"], 0)
        self.assertEqual(r["candidate_metrics"]["fn"], 0)
        self.assertEqual(r["promotion"], "not_performed")
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r["candidate_digest"], digest(r["candidate"]))
    def test_inputs_immutable(self):
        before = copy.deepcopy((self.a,self.b,self.e,self.p))
        self.run_report()
        self.assertEqual(before,(self.a,self.b,self.e,self.p))
    def test_incomplete_coverage(self):
        self.b["coverage"]="partial"
        self.reject("learning_incomplete_coverage")
    def test_scope_mismatch(self):
        self.b["scope"]["tenant_id"]="other"
        self.reject("learning_scope_mismatch")
    def test_row_scope_mismatch(self):
        self.e["samples"][1]["scope"]["target_id"]="other"
        self.reject("learning_row_scope_mismatch")
    def test_unauthorized_source(self):
        self.b["samples"][0]["source_id"]="unknown"
        self.reject("learning_untrusted_attribution")
    def test_unauthorized_reviewer(self):
        self.b["samples"][0]["reviewer_id"]="unknown"
        self.reject("learning_untrusted_attribution")
    def test_roles_not_independent(self):
        self.p["reviewer_ids"].append("lab-telemetry")
        self.reject("learning_roles_not_independent")
    def test_unreviewed_training(self):
        self.b["samples"][0]["label"]="unknown"
        self.reject("learning_training_not_reviewed_benign")
    def test_threat_training(self):
        self.b["samples"][0]["label"]="threat"
        self.reject("learning_training_not_reviewed_benign")
    def test_value_bound(self):
        self.b["samples"][0]["value"]=101
        self.reject("learning_value_outside_bound")
    def test_bool_not_number(self):
        self.b["samples"][0]["value"]=True
        self.reject("invalid_learning_dataset")
    def test_duplicate_sample(self):
        self.b["samples"][1]["sample_id"]=self.b["samples"][0]["sample_id"]
        self.reject("learning_duplicate_sample_or_window")
    def test_duplicate_evidence(self):
        self.b["samples"][1]["evidence_id"]=self.b["samples"][0]["evidence_id"]
        self.reject("learning_duplicate_sample_or_window")
    def test_duplicate_window(self):
        self.b["samples"][1]["window_at"]=self.b["samples"][0]["window_at"]
        self.reject("learning_duplicate_sample_or_window")
    def test_cross_dataset_leakage(self):
        self.e["samples"][0]["evidence_id"]=self.a["samples"][0]["evidence_id"]
        self.reject("learning_dataset_leakage")
    def test_temporal_leakage(self):
        for a,b in zip(self.a["samples"],self.b["samples"]):
            b["window_at"]=a["window_at"]
        self.reject("learning_temporal_leakage")
    def test_gap(self):
        self.b["samples"][-1]["window_at"]="2026-12-25T10:25:00Z"
        self.reject("learning_window_gap")
    def test_future_window(self):
        self.e["samples"][-1]["window_at"]=AT
        self.reject("learning_incomplete_or_future_window")
    def test_wrong_purpose(self):
        self.b["purpose"]="evaluation"
        self.reject("learning_dataset_purpose_mismatch")
    def test_insufficient_windows(self):
        self.b["samples"].pop()
        self.reject("learning_insufficient_samples")
    def test_unknown_eval_labels(self):
        self.e["samples"][0]["label"]="unknown"
        self.assertIn("unreviewed_evaluation_labels",self.run_report()["review_reasons"])
    def test_false_negative_regression(self):
        for r in self.b["samples"]:
            r["value"]=50
        result=self.run_report()
        self.assertIn("false_negative_regression",result["review_reasons"])
        self.assertIn("threshold_shift_requires_investigation",result["review_reasons"])
        self.assertIn("training_distribution_shift",result["review_reasons"])
    def test_false_positive_regression(self):
        for r in self.b["samples"]:
            r["value"]=0
        self.assertIn("false_positive_regression",self.run_report()["review_reasons"])
    def test_drift_gate(self):
        for r in self.e["samples"]:
            r["value"]+=20
        self.assertIn("evaluation_distribution_shift",self.run_report()["review_reasons"])
    def test_insufficient_labeled_classes(self):
        for r in self.e["samples"]:
            r["label"]="benign"
        self.assertIn("insufficient_heldout_labels",self.run_report()["review_reasons"])
    def test_no_threshold_change(self):
        for a,b in zip(self.a["samples"],self.b["samples"]):
            b["value"]=a["value"]
        self.assertIn("no_threshold_change",self.run_report()["review_reasons"])
    def test_robust_against_one_outlier(self):
        self.b["samples"][-1]["value"]=100
        self.assertEqual(self.run_report()["candidate"]["threshold"],6)
