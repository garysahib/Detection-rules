from copy import deepcopy
from pathlib import Path
import tempfile,unittest,sqlite3,json
from defense.collection_runtime import CycleStore,read_cycle
from defense.temporal_graph import historical_graph
from defense.engine import ContractError,digest
P=Path(__file__).resolve().parents[1]/"defense/runtime_examples"
class TemporalGraphTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
        self.db=Path(self.t.name)/"state.db"
        self.c,self.x=[read_cycle(P/(n+".json")) for n in ("config","cycle")]
        self.a="2026-12-25T12:00:30Z";self.b="2026-12-25T12:01:30Z";self.d="2026-12-25T12:02:30Z"
    def next_cycle(self,at,cid,remove=False):
        x=deepcopy(self.x);x["cycle_id"]=cid;x["evaluated_at"]=at;x["inventory_exports"]["export_id"]=cid
        if remove:x["inventory_exports"]["exports"]=[e for e in x["inventory_exports"]["exports"] if e["binding_id"]!="ai"]
        return x
    def seed(self):
        with CycleStore(self.db,self.c) as s:
            s.process(self.x,self.a);s.process(self.next_cycle(self.b,"cycle-two",True),self.b);s.process(self.next_cycle(self.d,"cycle-three"),self.d)
    def test_temporal_missing_reappears_not_retired(self):
        self.seed()
        r=historical_graph(self.db,self.c,self.b)
        agent=next(x for x in r["assets"] if x["last_record"]["key"]["kind"]=="ai_agent")
        self.assertEqual(agent["as_of_status"],"not_observed_review_required");self.assertFalse(agent["retirement_established"])
        self.assertEqual(agent["last_seen_at"],self.a)
        current=next(x for x in historical_graph(self.db,self.c,self.d)["assets"] if x["last_record"]["key"]["kind"]=="ai_agent")
        self.assertEqual([x["status"] for x in current["transitions"]],["observed_current","not_observed_review_required","observed_current"])
    def test_as_of_excludes_future_cycles(self):
        self.seed()
        r=historical_graph(self.db,self.c,self.a);self.assertEqual(len(r["cycles"]),1);self.assertEqual(len(r["assets"]),5)
        self.assertEqual(r,historical_graph(self.db,self.c,self.a));self.assertFalse(r["live_authorization"])
    def test_as_of_ages_claims(self):
        self.seed();r=historical_graph(self.db,self.c,"2026-12-25T15:00:00Z")
        self.assertTrue(all(x["as_of_status"]=="stale_only" for x in r["assets"]))
    def test_empty_history_is_unknown(self):
        with CycleStore(self.db,self.c):pass
        r=historical_graph(self.db,self.c,self.a);self.assertIsNone(r["latest_cycle_at"]);self.assertEqual(r["assets"],[])
    def test_config_and_tampered_reports(self):
        self.seed()
        bad=deepcopy(self.c);bad["max_retained_cycles"]=3
        with self.assertRaisesRegex(ContractError,"config_mismatch"):historical_graph(self.db,bad,self.a)
        with sqlite3.connect(self.db) as db:
            r=json.loads(db.execute("SELECT report_json FROM collection_cycles WHERE cycle_id=?",(self.x["cycle_id"],)).fetchone()[0]);r["graph"]["summary"]["observed_assets"]=0
            db.execute("UPDATE collection_cycles SET report_json=?,report_digest=? WHERE cycle_id=?",(json.dumps(r),digest(r),self.x["cycle_id"]))
        with self.assertRaisesRegex(ContractError,"graph_mismatch"):historical_graph(self.db,self.c,self.a)
    def test_missing_database_not_created(self):
        with self.assertRaises(sqlite3.Error):historical_graph(self.db,self.c,self.a)
        self.assertFalse(self.db.exists())
