from copy import deepcopy
from pathlib import Path
import unittest
from defense.engine import ContractError,load_json
from defense.telemetry_assurance import assess

ROOT=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:30Z"
class AssuranceTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(ROOT/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        self.tp,self.mp,self.e=[load_json(ROOT/"telemetry_examples"/(n+".json")) for n in ("profile","monitor-policy","evidence")]
    def run_report(self):
        return assess(self.b,self.dp,self.tp,self.mp,self.e,AT)
    def result(self,kind,signal):
        return next(x for x in self.run_report()["results"] if x["key"]["kind"]==kind and x["signal"]["signal_id"]==signal)
    def test_expected_results(self):
        r=self.run_report()
        self.assertEqual(r["summary"],{"asset_stale_review":2,"event_driven_unobserved":1,"no_delivery_evidence":14,"partial_or_unknown_evidence":1,"periodic_gap":1,"quality_gap":2,"stale_evidence":1,"usable_observed":3})
        self.assertFalse(r["live_authorization"]);self.assertEqual(r["enterprise_visibility"],"not_established")
        self.assertEqual(r,self.run_report())
    def test_periodic_vs_event_driven(self):
        self.assertEqual(self.result("service","collection_health")["delivery_status"],"periodic_gap")
        self.assertEqual(self.result("service","application_audit")["delivery_status"],"event_driven_unobserved")
    def test_absent_is_not_zero(self):
        self.e["receipts"]=[]
        self.assertEqual(self.run_report()["summary"],{"no_delivery_evidence":23,"asset_stale_review":2})
        self.assertEqual(self.result("cloud_compute","collection_health")["receipts"],[])
    def test_stale_partial_quality(self):
        self.assertEqual(self.result("application","collection_health")["delivery_status"],"stale_evidence")
        self.assertEqual(self.result("service","network_activity")["delivery_status"],"partial_or_unknown_evidence")
        self.assertEqual(self.result("cloud_compute","process_activity")["delivery_status"],"quality_gap")
    def test_one_usable_source_does_not_hide_other_gap(self):
        r=deepcopy(self.e["receipts"][2]);r.update(receipt_id="second-source",source_id="runtime-sensor",valid_count=2)
        r["field_counts"]={f:2 for f in r["field_counts"]};self.e["receipts"].append(r)
        x=self.result("cloud_compute","process_activity")
        self.assertEqual(x["delivery_status"],"usable_observed");self.assertTrue(x["source_review_required"])
        self.assertEqual(len(x["receipts"]),2)
    def test_short_window_does_not_prove_gap(self):
        r=self.e["receipts"][3];r["window_start"]="2026-12-25T11:59:59Z"
        self.assertEqual(self.result("service","collection_health")["delivery_status"],"partial_or_unknown_evidence")
    def test_changed_expectations_reject_old_receipts(self):
        self.tp["signals"][0]["max_age_seconds"]=301
        with self.assertRaisesRegex(ContractError,"binding_mismatch"):self.run_report()
    def test_negative_contracts(self):
        cases=[
          lambda e,m:e.update(tenant_id="other"), lambda e,m:e.update(graph_id="wrong"),
          lambda e,m:e["receipts"][0].update(expectation_id="unknown"),
          lambda e,m:e["receipts"][0]["asset"].update(native_id="other"),
          lambda e,m:e["receipts"][0].update(source_id="forged"),lambda e,m:e["receipts"][0].update(monitor_id="forged"),
          lambda e,m:m["monitors"][0].update(slices=[]), lambda e,m:m["monitors"][0]["source_ids"].remove("health-monitor"),
          lambda e,m:e["receipts"].append(deepcopy(e["receipts"][0])),
          lambda e,m:e["receipts"].append(dict(e["receipts"][0],receipt_id="duplicate-source")),
          lambda e,m:e["receipts"][0].update(observed_at="2026-12-25T12:01:00Z"),
          lambda e,m:e["receipts"][0].update(window_start="2026-12-25T12:00:30Z"),
          lambda e,m:e["receipts"][0].update(event_count=True),
          lambda e,m:e["receipts"][0].update(valid_count=3),
          lambda e,m:e["receipts"][0].update(last_event_at=None),
          lambda e,m:e["receipts"][3].update(last_event_at="2026-12-25T12:00:00Z"),
          lambda e,m:e["receipts"][0]["field_counts"].pop("time"),
          lambda e,m:e["receipts"][0]["field_counts"].update(time=1),
          lambda e,m:e["receipts"][0].update(capture_status="healthy"),
        ]
        for i,mut in enumerate(cases):
            e,m=deepcopy(self.e),deepcopy(self.mp);mut(e,m)
            with self.subTest(case=i),self.assertRaises(ContractError):
                assess(self.b,self.dp,self.tp,m,e,AT)
    def test_inputs_unchanged(self):
        before=deepcopy((self.b,self.dp,self.tp,self.mp,self.e));self.run_report()
        self.assertEqual(before,(self.b,self.dp,self.tp,self.mp,self.e))
