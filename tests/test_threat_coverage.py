from pathlib import Path
from copy import deepcopy
from collections import Counter
import unittest,yaml
from defense.engine import load_json,ContractError
from defense.threat_coverage import evaluate
ROOT=Path(__file__).resolve().parents[1];D=ROOT/"defense";AT="2026-12-25T12:00:30Z"
class ThreatCoverageTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(D/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        self.cp,self.cc=[load_json(D/"context_examples"/(n+".json")) for n in ("policy","claims")]
        self.tp,self.mp,self.e=[load_json(D/"telemetry_examples"/(n+".json")) for n in ("profile","monitor-policy","evidence")]
        self.m,self.x=[load_json(D/"coverage_examples"/(n+".json")) for n in ("mappings","exposures")]
        self.p,self.c=[load_json(D/"threat_coverage_examples"/(n+".json")) for n in ("policy","claims")]
        self.catalog=yaml.safe_load((ROOT/"catalog/detections.yaml").read_text())
    def args(self):return self.b,self.dp,self.cp,self.cc,self.tp,self.mp,self.e,self.catalog,self.m,self.x
    def report(self):return evaluate(*self.args(),self.p,self.c,AT)
    def test_required_controls_separate_from_detection(self):
        r=self.report();self.assertEqual(len(r["results"]),51)
        counts=Counter(c["status"] for x in r["results"] for c in x["controls"])
        self.assertEqual(counts,{"no_control_evidence":77,"conflicting_claims":1,"effective_test_reported":1,"ineffective_reported":1})
        self.assertTrue(all(x["review_required"] and not x["threat_coverage_established"] for x in r["results"]))
        self.assertEqual(sum(x["detection_mapping_status"]=="mapped_for_review" for x in r["results"]),2)
        self.assertFalse(r["live_authorization"])
    def test_missing_claims_not_healthy(self):
        self.c["claims"]=[]
        self.assertTrue(all(c["status"]=="no_control_evidence" for r in self.report()["results"] for c in r["controls"]))
    def test_configuration_review_not_effectiveness(self):
        self.c["claims"]=[self.c["claims"][0]]
        self.assertIn("configured_or_observed_claim_only",[c["status"] for r in self.report()["results"] for c in r["controls"]])
    def test_stale_claim(self):
        self.c["claims"]=[dict(self.c["claims"][3],observed_at="2026-12-25T10:00:00Z")]
        self.assertIn("stale_control_evidence",[c["status"] for r in self.report()["results"] for c in r["controls"]])
    def test_invalid_control_bindings(self):
        cases=[
         lambda p,c:c.update(threat_model_digest="wrong"),
         lambda p,c:c["claims"][0].update(scenario_id="unknown"),
         lambda p,c:c["claims"][0].update(control_id="unknown"),
         lambda p,c:c["claims"][0].update(source_id="unknown"),
         lambda p,c:c["claims"][0].update(observed_at="2026-12-25T13:00:00Z"),
         lambda p,c:c["claims"].append(deepcopy(c["claims"][0])),
         lambda p,c:p["sources"][0].update(slices=[]),
         lambda p,c:p["detection_bindings"][0].update(asset_id="other"),
         lambda p,c:p["detection_bindings"][0].update(detection_id="other"),
        ]
        for i,fn in enumerate(cases):
            p,c=deepcopy(self.p),deepcopy(self.c);fn(p,c)
            with self.subTest(i=i),self.assertRaises(ContractError):evaluate(*self.args(),p,c,AT)
    def test_cannot_reuse_on_context_change(self):
        self.cc["flow_claims"][1]["attributes"]["encryption"]="encrypted"
        with self.assertRaisesRegex(ContractError,"model_binding"):self.report()
