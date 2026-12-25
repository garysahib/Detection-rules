from copy import deepcopy
from pathlib import Path
import json
import tempfile
import unittest
from defense.engine import ContractError
from defense.collection_runtime import CycleStore,read_cycle,evaluate_cycle,poll_once

P=Path(__file__).resolve().parents[1]/"defense/runtime_examples"
AT="2026-12-25T12:00:31Z"
class CollectionRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.c,self.x=[read_cycle(P/(n+".json")) for n in ("config","cycle")]
    def new(self):
        x=deepcopy(self.x);x["cycle_id"]="synthetic-cycle-02";x["evaluated_at"]="2026-12-25T12:00:31Z";x["inventory_exports"]["export_id"]="next-export"
        return x
    def test_process_no_evidence(self):
        with CycleStore(":memory:",self.c) as s:
            r=s.process(self.x,AT)
            self.assertEqual(r["inventory_summary"]["observed_assets"],5);self.assertEqual(r["telemetry_summary"],{"no_delivery_evidence":19})
            self.assertFalse(r["live_authorization"])
    def test_idempotent_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"state.db"
            with CycleStore(path,self.c) as s:s.process(self.x,AT)
            with CycleStore(path,self.c) as s:
                self.assertEqual(s.process(self.x,"2026-12-25T18:00:00Z")["status"],"already_processed")
                self.assertEqual(s.process(self.new(),AT)["status"],"processed")
                self.assertEqual(s.db.execute("SELECT COUNT(*) FROM collection_cycles").fetchone()[0],2)
    def test_changed_id_rejected(self):
        with CycleStore(":memory:",self.c) as s:
            s.process(self.x,AT);changed=self.new();changed["cycle_id"]=self.x["cycle_id"]
            with self.assertRaisesRegex(ContractError,"cycle_id_reused"):s.process(changed,AT)
    def test_export_replay_rejected(self):
        with CycleStore(":memory:",self.c) as s:
            s.process(self.x,AT);changed=self.new();changed["inventory_exports"]["export_id"]=self.x["inventory_exports"]["export_id"]
            with self.assertRaisesRegex(ContractError,"export_replayed"):s.process(changed,AT)
    def test_age_and_order(self):
        with CycleStore(":memory:",self.c) as s:
            with self.assertRaisesRegex(ContractError,"stale_or_future"):s.process(self.x,"2026-12-25T12:00:29Z")
            with self.assertRaisesRegex(ContractError,"stale_or_future"):s.process(self.x,"2026-12-25T12:02:31Z")
            s.process(self.new(),AT)
            with self.assertRaisesRegex(ContractError,"out_of_order"):s.process(self.x,AT)
    def test_capacity_fail_closed(self):
        self.c["max_retained_cycles"]=1
        with CycleStore(":memory:",self.c) as s:
            s.process(self.x,AT)
            with self.assertRaisesRegex(ContractError,"capacity"):s.process(self.new(),AT)
    def test_config_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"state.db"
            with CycleStore(path,self.c):pass
            self.c["max_ingest_delay_seconds"]=121
            with self.assertRaisesRegex(ContractError,"config_mismatch"):CycleStore(path,self.c)
    def test_report_integrity_replay(self):
        with CycleStore(":memory:",self.c) as s:
            s.process(self.x,AT);s.db.execute("UPDATE collection_cycles SET report_json='{}'")
            with self.assertRaisesRegex(ContractError,"integrity"):s.process(self.x,AT)
    def test_delivery_receipts_bound(self):
        r=evaluate_cycle(self.c,self.x)
        x=deepcopy(self.x);x["delivery_evidence"]={"record_type":"telemetry_delivery_evidence","contract_version":"1.0","tenant_id":"lab-enterprise","graph_id":r["graph"]["graph_id"],"telemetry_profile_digest":r["assurance"]["telemetry_profile_digest"],"evidence_id":"actual-empty-receipt-bundle","receipts":[]}
        self.assertTrue(evaluate_cycle(self.c,x)["delivery_evidence_supplied"])
        x["delivery_evidence"]["graph_id"]="wrong"
        with self.assertRaisesRegex(ContractError,"binding_mismatch"):evaluate_cycle(self.c,x)
    def test_poll_sort_and_reject_without_mutation(self):
        with tempfile.TemporaryDirectory() as tmp, CycleStore(":memory:",self.c) as s:
            p=Path(tmp);(p/"z.json").write_text(json.dumps(self.x));(p/"a.json").write_text(json.dumps(self.new()));(p/"bad.json").write_text('{"x":1,"x":2}')
            (p/"symlink.json").symlink_to(p/"a.json")
            r=poll_once(s,p,AT)
            self.assertEqual([x["status"] for x in r],["rejected","rejected","processed","processed"])
            self.assertEqual([x["file"] for x in r[-2:]],["z.json","a.json"])
            self.assertEqual(len(list(p.iterdir())),4)
    def test_tenant_reject(self):
        self.x["tenant_id"]="another"
        with CycleStore(":memory:",self.c) as s:
            with self.assertRaisesRegex(ContractError,"scope_mismatch"):s.process(self.x,AT)
