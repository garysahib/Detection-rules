from pathlib import Path
from copy import deepcopy
import unittest
from defense.engine import load_json,ContractError
from defense.environment_context import enrich
D=Path(__file__).resolve().parents[1]/"defense"; AT="2026-12-25T12:00:30Z"
class ContextTests(unittest.TestCase):
    def setUp(self):
        self.b,self.dp=[load_json(D/"discovery_examples"/(n+".json")) for n in ["current","profile"]]
        self.p,self.c=[load_json(D/"context_examples"/(n+".json")) for n in ["policy","claims"]]
    def run_context(self):return enrich(self.b,self.dp,self.p,self.c,AT)
    def test_context_and_boundaries(self):
        r=self.run_context();self.assertEqual(len(r["assets"]),10)
        self.assertEqual(sorted(f["boundary_status"] for f in r["flows"]),["cross_zone","endpoint_not_current","same_zone","same_zone"])
        app=next(a for a in r["assets"] if a["key"]["kind"]=="application");self.assertEqual(app["context"]["privilege"]["status"],"conflicting")
        self.assertTrue(app["review_required"]);self.assertFalse(r["live_authorization"]);self.assertEqual(r,self.run_context())
    def test_missing_context_not_none(self):
        self.c["asset_claims"]=[]
        r=self.run_context();self.assertTrue(all(a["context"]["authentication"]["status"]=="unknown" for a in r["assets"]))
        self.assertTrue(all(f["boundary_status"] in ("endpoint_not_current","zone_unknown") for f in r["flows"]))
    def test_stale_claims(self):
        self.c["flow_claims"][0]["observed_at"]="2026-12-25T10:00:00Z"
        r=self.run_context();self.assertIn("flow_stale",[f["boundary_status"] for f in r["flows"]])
    def test_unobserved_context_remains_unresolved(self):
        row=self.c["asset_claims"][0];row["asset"]["native_id"]="new-unresolved"
        r=self.run_context();self.assertEqual(r["unresolved_asset_claims"][0]["key"]["native_id"],"new-unresolved");self.assertEqual(len(r["assets"]),10)
    def test_conflicting_zone_does_not_assert_boundary(self):
        base=deepcopy(self.c["asset_claims"][1]);base.update(source_id="network-context",evidence_id="zone-conflict")
        base["attributes"]["trust_zone"]="prod";self.c["asset_claims"].append(base)
        r=self.run_context();self.assertEqual(sum(f["boundary_status"]=="zone_unknown" for f in r["flows"]),2)
    def test_rejections(self):
        cases=[
          lambda p,c:c.update(tenant_id="other"),lambda p,c:c.update(graph_id="wrong"),
          lambda p,c:c["asset_claims"][0]["asset"].update(tenant_id="other"),
          lambda p,c:c["asset_claims"][0]["attributes"].update(trust_zone="unconfigured"),
          lambda p,c:c["asset_claims"][0]["attributes"].update(privilege="trusted"),
          lambda p,c:c["asset_claims"][0].update(source_id="unknown"),
          lambda p,c:c["asset_claims"][0].update(observed_at="2026-12-25T13:00:00Z"),
          lambda p,c:c["asset_claims"].append(deepcopy(c["asset_claims"][0])),
          lambda p,c:c["flow_claims"][0].update(to=deepcopy(c["flow_claims"][0]["from"])),
          lambda p,c:p["sources"][0].update(slices=[]),
        ]
        for i,fn in enumerate(cases):
            p,c=deepcopy(self.p),deepcopy(self.c);fn(p,c)
            with self.subTest(i=i),self.assertRaises(ContractError):enrich(self.b,self.dp,p,c,AT)
