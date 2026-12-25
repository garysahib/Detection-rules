from pathlib import Path
from copy import deepcopy
import unittest,yaml
from defense.engine import ContractError,digest
from defense.discovery import reconcile
from defense.threat_model import model
from defense.continuous_risk import review,compare
from scripts.build_synthetic_risk_case import synthetic_case
ROOT=Path(__file__).resolve().parents[1]
class RiskTests(unittest.TestCase):
    def setUp(self):
        self.c=synthetic_case();self.cat=yaml.safe_load((ROOT/"catalog/detections.yaml").read_text())
    def later(self):
        x=deepcopy(self.c);x["evaluated_at"]="2026-12-25T12:00:31Z";return x
    def rebind(self,c):
        graph=reconcile(c["bundle"],c["discovery_profile"],c["evaluated_at"])
        c["context_claims"]["graph_id"]=graph["graph_id"];c["delivery_evidence"]["graph_id"]=graph["graph_id"]
        c["control_claims"]["threat_model_digest"]=digest(model(c["bundle"],c["discovery_profile"],c["context_policy"],c["context_claims"],c["evaluated_at"]))
    def test_report_priorities_and_bounded_paths(self):
        r=review(self.c,self.cat)
        self.assertEqual(len(r["review_rows"]),51)
        self.assertEqual(sum(x["review_priority"]=="high_attention" for x in r["review_rows"]),9)
        self.assertEqual(len(r["flow_review_paths"]),3);self.assertEqual(len(r["dependency_impact_paths"]),1)
        self.assertEqual(len(r["unresolved_edges"]),2);self.assertFalse(r["attack_reachability_established"]);self.assertFalse(r["live_authorization"])
        self.assertTrue(all(len(p["edge_ids"])<=1 for p in review(self.c,self.cat,1)["flow_review_paths"]))
    def test_vulnerabilities_retained(self):
        r=review(self.c,self.cat)
        c={e["classification"] for row in r["review_rows"] for x in row["linked_exposures"] for e in x["exposure_assessments"]}
        self.assertEqual(c,{"suspected_zero_day","known_vulnerability"})
    def test_later_change_review_not_closed(self):
        x=self.later();x["context_claims"]["flow_claims"][1]["attributes"]["encryption"]="encrypted";self.rebind(x)
        r=compare(self.c,x,self.cat)
        self.assertTrue(any(s["status"]=="changed_review" for s in r["changes"]))
        self.assertTrue(all(not s["closure_verified"] for s in r["changes"]))
    def test_no_new_receipts_no_false_recovery(self):
        x=self.later();x["delivery_evidence"]["receipts"]=[];self.rebind(x)
        r=compare(self.c,x,self.cat);self.assertFalse(r["closure_verified"])
    def test_wrong_time_and_bound(self):
        with self.assertRaisesRegex(ContractError,"not_older"):compare(self.c,self.c,self.cat)
        with self.assertRaisesRegex(ContractError,"path_bound"):review(self.c,self.cat,6)
    def test_changed_context_requires_new_bound_evidence(self):
        x=self.later()
        with self.assertRaises(ContractError):compare(self.c,x,self.cat)
