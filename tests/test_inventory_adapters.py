from copy import deepcopy
from pathlib import Path
import unittest
from defense.engine import ContractError, load_json
from defense.discovery import reconcile
from defense.inventory_adapters import normalize

ROOT = Path(__file__).resolve().parents[1] / "defense"
AT = "2026-12-25T12:00:30Z"

class InventoryAdapterTests(unittest.TestCase):
    def setUp(self):
        self.bindings, self.exports = [load_json(ROOT / "inventory_examples" / (x + ".json")) for x in ("bindings", "exports")]
        self.profile = load_json(ROOT / "discovery_examples" / "profile.json")
    def run_bundle(self):
        return normalize(self.exports, self.bindings, self.profile, AT)
    def test_reconcile(self):
        b = self.run_bundle()
        g = reconcile(b, self.profile, AT)
        self.assertEqual(g["summary"]["observed_assets"], 5)
        self.assertEqual(g["summary"]["slices_claimed_complete"], 3)
        self.assertEqual(g["summary"]["slices_requiring_review"], 11)
        self.assertEqual(g["summary"]["enterprise_visibility"], "not_established")
        self.assertEqual(g["relationships"], [])
        self.assertEqual(b, self.run_bundle())
    def test_ec2_mapping(self):
        rows = self.run_bundle()["batches"][0]["observations"]
        self.assertEqual([r["attributes"]["lifecycle"] for r in rows], ["active", "inactive"])
        self.assertEqual(rows[0]["attributes"]["network_exposure"], "unknown")
        self.assertEqual(rows[0]["asset"]["native_id"], "i-00000000000000001")
    def test_kubernetes_uid_not_readiness(self):
        row = self.run_bundle()["batches"][1]["observations"][0]
        self.assertEqual(row["asset"]["native_id"], "synthetic-deploy-1")
        self.assertEqual(row["attributes"]["lifecycle"], "unknown")
    def test_partial_and_missing_preserved(self):
        self.exports["exports"][0]["collection_status"] = "partial"
        self.exports["exports"][0]["pages"].pop()
        self.exports["exports"].pop(1)
        g = reconcile(self.run_bundle(), self.profile, AT)
        self.assertEqual(g["summary"]["slices_claimed_complete"], 1)
        self.assertEqual(g["summary"]["observed_assets"], 3)
    def test_empty_complete_explicit_page(self):
        e = self.exports["exports"][0]
        e["pages"] = [dict(cursor_in=None,cursor_out=None,declared_count=0,rows=[])]
        self.assertEqual(self.run_bundle()["batches"][0]["asset_count"],0)
    def test_unknown_empty_export(self):
        e = self.exports["exports"][0]; e["pages"] = []; e["collection_status"] = "unknown"
        self.assertEqual(self.run_bundle()["batches"][0]["coverage"], "unknown")
    def test_rejections(self):
        cases = [
          ("tenant", lambda b,e: e.update(tenant_id="other")),
          ("bad_adapter", lambda b,e: b["bindings"][0].update(adapter="unknown")),
          ("unknown_source", lambda b,e: b["bindings"][0].update(source_id="unknown")),
          ("scope", lambda b,e: e["exports"][0]["scope"].update(region="other")),
          ("account", lambda b,e: b["bindings"][0]["scope"].update(account_id="not-an-account")),
          ("unmapped_slice", lambda b,e: b["bindings"][0]["slice"].update(namespace="other")),
          ("duplicate_binding", lambda b,e: b["bindings"].append(deepcopy(b["bindings"][0]))),
          ("duplicate_export", lambda b,e: e["exports"].append(deepcopy(e["exports"][0]))),
          ("unknown_binding", lambda b,e: e["exports"][0].update(binding_id="unknown")),
          ("future", lambda b,e: e["exports"][0].update(collected_at="2026-12-25T13:00:00Z")),
          ("broken_cursor", lambda b,e: e["exports"][0]["pages"][1].update(cursor_in="wrong")),
          ("cursor_cycle", lambda b,e: e["exports"][0]["pages"][1].update(cursor_out="next-page-hash")),
          ("open_cursor", lambda b,e: e["exports"][0]["pages"].pop()),
          ("no_page", lambda b,e: e["exports"][0].update(pages=[])),
          ("count", lambda b,e: e["exports"][0]["pages"][0].update(declared_count=2)),
          ("bool_count", lambda b,e: e["exports"][0]["pages"][0].update(declared_count=True)),
          ("unknown_row", lambda b,e: e["exports"][0]["pages"][0]["rows"][0].update(secret="x")),
          ("bad_instance", lambda b,e: e["exports"][0]["pages"][0]["rows"][0].update(instance_id="not-instance")),
          ("duplicate_asset", lambda b,e: e["exports"][0]["pages"][1]["rows"][0].update(instance_id="i-00000000000000001")),
          ("wrong_kube_kind", lambda b,e: e["exports"][1]["pages"][0]["rows"][0].update(resource_kind="Service")),
          ("kube_kind_slice", lambda b,e: b["bindings"][1]["scope"].update(resource_kind="Service")),
          ("unknown_attributes", lambda b,e: e["exports"][3]["pages"][0]["rows"][0]["attributes"].update(criticality="trusted")),
        ]
        for name, mutate in cases:
            with self.subTest(name=name):
                b,e=deepcopy(self.bindings),deepcopy(self.exports); mutate(b,e)
                with self.assertRaises(ContractError):
                    normalize(e,b,self.profile,AT)
    def test_input_unchanged(self):
        before=deepcopy((self.bindings,self.exports,self.profile)); self.run_bundle()
        self.assertEqual(before,(self.bindings,self.exports,self.profile))
