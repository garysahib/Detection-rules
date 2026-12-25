from copy import deepcopy
from pathlib import Path
import unittest
from defense.engine import ContractError, load_json
from defense.telemetry_profiles import expected_signals, profile_policy

ROOT=Path(__file__).resolve().parents[1]/"defense"
AT="2026-12-25T12:00:30Z"
class TelemetryProfileTests(unittest.TestCase):
    def setUp(self):
        self.bundle=load_json(ROOT/"discovery_examples/current.json")
        self.discovery=load_json(ROOT/"discovery_examples/profile.json")
        self.policy=load_json(ROOT/"telemetry_examples/profile.json")
    def run_expected(self):
        return expected_signals(self.bundle,self.discovery,self.policy,AT)
    def test_all_fixture_assets_and_context_review(self):
        r=self.run_expected(); self.assertEqual(len(r["expectations"]),25)
        self.assertEqual(sum(x["context_review_required"] for x in r["expectations"]),2)
        self.assertEqual(r["unprofiled_assets"],[])
        self.assertEqual(r["telemetry_readiness"],"not_assessed"); self.assertFalse(r["live_authorization"])
        self.assertEqual(r,self.run_expected())
    def test_all_asset_kinds_have_base(self):
        from defense.discovery import SCHEMA
        import json
        _,kinds=profile_policy(self.policy,self.discovery["tenant_id"])
        self.assertEqual(kinds,set(json.loads(SCHEMA.read_text())["$defs"]["asset_kind"]["enum"]))
    def test_conflict_includes_additive_requirement(self):
        matches=[x for x in self.run_expected()["expectations"] if x["key"]["native_id"]=="synthetic-service-uid-01" and x["signal"]["signal_id"]=="network_activity"]
        self.assertEqual(len(matches),1); self.assertTrue(matches[0]["context_review_required"])
    def test_stale_asset_not_dropped(self):
        entries=[x for x in self.run_expected()["expectations"] if x["key"]["kind"]=="ai_tool"]
        self.assertEqual(len(entries),2); self.assertTrue(all(x["asset_status"]=="stale_only" for x in entries))
    def test_clear_internal_context_excludes_condition(self):
        matches=[x for x in self.run_expected()["expectations"] if x["key"]["kind"]=="cloud_compute" and x["signal"]["signal_id"]=="network_activity"]
        self.assertEqual(matches,[])
    def test_no_profile_explicit(self):
        self.policy["rules"]=[r for r in self.policy["rules"] if r["asset_kind"]!="ai_tool"]
        self.assertEqual(self.run_expected()["unprofiled_assets"][0]["reason"],"no_base_telemetry_profile")
    def test_profile_rejections(self):
        cases=[
          lambda p:p.update(tenant_id="other"), lambda p:p["signals"].append(deepcopy(p["signals"][0])),
          lambda p:p["signals"][0].update(max_age_seconds=True),lambda p:p["signals"][0].update(min_samples=0),
          lambda p:p["signals"][0].update(source_ids=[]), lambda p:p["signals"][0].update(required_fields=["time","time"]),
          lambda p:p["signals"][0].update(evidence_mode="unknown"), lambda p:p["rules"][0].update(signal_ids=["absent"]),
          lambda p:p["rules"].append(deepcopy(p["rules"][0])),
          lambda p:p["rules"][-1]["when"].update(attribute="other"),
          lambda p:p["rules"][-1]["when"].update(values=["unknown"]),
          lambda p:p.update(rules=[r for r in p["rules"] if r["rule_id"]!="base-ai_agent"]),
        ]
        for mut in cases:
            p=deepcopy(self.policy); mut(p)
            with self.subTest(p=p["policy_id"]),self.assertRaises(ContractError):
                expected_signals(self.bundle,self.discovery,p,AT)
    def test_new_asset_and_inputs_unchanged(self):
        old=deepcopy((self.bundle,self.discovery,self.policy)); self.run_expected()
        self.assertEqual(old,(self.bundle,self.discovery,self.policy))
        previous=load_json(ROOT/"discovery_examples/previous.json")
        a=expected_signals(previous,self.discovery,self.policy,"2026-12-25T11:00:30Z")
        self.assertNotEqual(a["graph_id"],self.run_expected()["graph_id"])
