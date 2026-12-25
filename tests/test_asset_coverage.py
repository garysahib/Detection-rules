from copy import deepcopy
from pathlib import Path
import unittest
import yaml
from defense.engine import ContractError,load_json
from defense.asset_coverage import coverage
ROOT=Path(__file__).resolve().parents[1]
D=ROOT/"defense"
AT="2026-12-25T12:00:30Z"
class AssetCoverageTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(D/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        self.tp,self.mp,self.e=[load_json(D/"telemetry_examples"/(n+".json")) for n in ("profile","monitor-policy","evidence")]
        self.m,self.x=[load_json(D/"coverage_examples"/(n+".json")) for n in ("mappings","exposures")]
        self.c=yaml.safe_load((ROOT/"catalog/detections.yaml").read_text())
    def run_report(self):
        return coverage(self.b,self.dp,self.tp,self.mp,self.e,self.c,self.m,self.x,AT)
    def test_actual_catalog_and_exposure_join(self):
        r=self.run_report()
        self.assertEqual([d["status"] for d in r["detections"]],["prerequisites_observed","review_required","review_required","review_required"])
        self.assertTrue(all(d["runtime_detection_status"]=="not_tested" for d in r["detections"]))
        self.assertEqual(len(r["assets_without_detection_mapping"]),6)
        self.assertEqual(len(r["assets_without_exposure_binding"]),9)
        triage=r["exposures"][0]["triage"]
        self.assertEqual({a["classification"] for a in triage["exposure_assessments"]},{"known_vulnerability","suspected_zero_day"})
        self.assertFalse(r["exposures"][0]["exposure_absence_established"]);self.assertFalse(r["live_authorization"])
    def test_generic_signal_not_enough_for_required_fields(self):
        r=self.run_report()
        self.assertIn("required_field_not_profiled",r["detections"][1]["review_reasons"])
        self.assertIn("quality_gap",r["detections"][2]["review_reasons"])
        self.assertIn("unmapped_required_field",r["detections"][3]["review_reasons"])
    def test_no_exposure_input_explicit(self):
        self.x["records"]=[]
        r=self.run_report();self.assertEqual(r["exposures"][0]["status"],"missing_exposure_input");self.assertIsNone(r["exposures"][0]["triage"])
    def test_missing_rule_asset_not_current(self):
        self.m["detection_mappings"][0]["asset"]["native_id"]="not-observed"
        self.assertIn("asset_not_current",self.run_report()["detections"][0]["review_reasons"])
    def test_missing_mapping_not_covered(self):
        self.m["detection_mappings"]=[];r=self.run_report()
        self.assertEqual(len(r["assets_without_detection_mapping"]),10)
        self.assertEqual(len(r["catalog_rules_without_mapping"]),len(self.c["detections"]))
    def test_negative_mappings_and_inputs(self):
        cases=[
          lambda m,x:m.update(tenant_id="other"),
          lambda m,x:m["detection_mappings"][0].update(detection_id="unknown"),
          lambda m,x:m["detection_mappings"][0].update(catalog_entry_digest="bad"),
          lambda m,x:m["detection_mappings"].append(deepcopy(m["detection_mappings"][0])),
          lambda m,x:m["detection_mappings"][0]["asset"].update(tenant_id="other"),
          lambda m,x:m["detection_mappings"][0]["event_signals"].update(unknown="cloud_control_activity"),
          lambda m,x:m["detection_mappings"][0]["field_signals"]["@timestamp"].update(signal_id="unmapped"),
          lambda m,x:m["exposure_bindings"].append(deepcopy(m["exposure_bindings"][0])),
          lambda m,x:m["exposure_bindings"][0]["scope"].update(tenant_id="other"),
          lambda m,x:x["records"][0]["snapshot"]["scope"].update(target_id="other"),
          lambda m,x:x["records"][0].update(binding_id="unknown"),
          lambda m,x:x["records"].append(deepcopy(x["records"][0])),
        ]
        for i,mut in enumerate(cases):
            m,x=deepcopy(self.m),deepcopy(self.x);mut(m,x)
            with self.subTest(case=i),self.assertRaises(ContractError):
                coverage(self.b,self.dp,self.tp,self.mp,self.e,self.c,m,x,AT)
    def test_catalog_change_invalidates_mapping(self):
        rid=self.m["detection_mappings"][0]["detection_id"]
        next(r for r in self.c["detections"] if r["id"]==rid)["telemetry"]["required_fields"].append("extra")
        with self.assertRaisesRegex(ContractError,"catalog_binding"):self.run_report()
    def test_stale_exposure_not_zero(self):
        self.x["records"][0]["snapshot"]["captured_at"]="2026-12-25T01:00:00Z"
        x=self.run_report()["exposures"][0]
        self.assertEqual(x["status"],"triage_review_required");self.assertIsNone(x["triage"]["max_exposure_score"])
