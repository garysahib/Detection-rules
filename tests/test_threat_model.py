from pathlib import Path
import unittest
from copy import deepcopy
from defense.engine import load_json,ContractError
from defense.threat_model import model
D=Path(__file__).resolve().parents[1]/"defense";AT="2026-12-25T12:00:30Z"
class ThreatModelTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(D/"discovery_examples"/(n+".json")) for n in ("current","profile")]
        self.p,self.c=[load_json(D/"context_examples"/(n+".json")) for n in ("policy","claims")]
    def report(self):return model(self.b,self.dp,self.p,self.c,AT)
    def test_categories_and_determinism(self):
        r=self.report();self.assertEqual({s["category"] for s in r["scenarios"]},{"spoofing","tampering","repudiation","information_disclosure","denial_of_service","elevation_of_privilege"})
        self.assertEqual(r,self.report());self.assertFalse(r["threat_model_complete"]);self.assertFalse(r["live_authorization"])
        self.assertEqual(len(r["scenarios"]),len({s["scenario_id"] for s in r["scenarios"]}))
        self.assertTrue(all(not s["compromise_established"] for s in r["scenarios"]))
    def test_plaintext_sensitive_flow(self):
        r=self.report();x=[s for s in r["scenarios"] if s["template_id"]=="flow-sensitive-data" and s["status"]=="condition_reported"]
        self.assertEqual(len(x),1);self.assertIn("protected_transport",x[0]["required_controls"])
    def test_context_unknown_stays_review(self):
        self.c["asset_claims"]=[];r=self.report()
        self.assertTrue(all(s["status"]=="context_review" for s in r["scenarios"] if s["template_id"] in ("asset-authentication","flow-identity")))
    def test_stale_tool_never_observed_condition(self):
        from defense.environment_context import enrich
        a=next(a["asset_id"] for a in enrich(self.b,self.dp,self.p,self.c,AT)["assets"] if a["key"]["kind"]=="ai_tool")
        self.assertTrue(all(s["status"]=="context_review" for s in self.report()["scenarios"] if s["scope"].get("asset_id")==a))
    def test_stable_scenario_id_under_enrichment(self):
        before={s["scenario_id"]:s for s in self.report()["scenarios"]}
        self.c["flow_claims"][1]["attributes"]["encryption"]="encrypted"
        after={s["scenario_id"]:s for s in self.report()["scenarios"]}
        changed=[(before[k],after[k]) for k in before.keys()&after.keys() if before[k]["status"]!=after[k]["status"]]
        self.assertTrue(changed)
        self.assertTrue(all(a["scenario_id"]==b["scenario_id"] for a,b in changed))
    def test_invalid_graph_binding(self):
        self.c["graph_id"]="not-graph"
        with self.assertRaises(ContractError):self.report()
