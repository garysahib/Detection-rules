"""Bounded, continuous read-only intake of independently collected export cycles."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
from defense.engine import ContractError, digest, timestamp, _unique_object, _reject_nonfinite, _reject_float
from defense.discovery import reconcile, require, validate
from defense.inventory_adapters import exact, identifier, normalize
from defense.telemetry_profiles import expected_signals
from defense.telemetry_assurance import assess

MAX_FILE = 8 * 1024 * 1024
MAX_RECORD = 32 * 1024 * 1024

def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def read_cycle(path):
    """Read regular, bounded UTF-8 JSON without following a final-component symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode),"cycle_not_regular_file")
            data=stream.read(MAX_FILE+1)
        require(len(data)<=MAX_FILE,"cycle_file_limit")
        return json.loads(data.decode("utf-8"),object_pairs_hook=_unique_object,
                          parse_constant=_reject_nonfinite,parse_float=_reject_float)
    except ContractError:
        raise
    except (OSError,UnicodeError,ValueError,RecursionError):
        raise ContractError("invalid_cycle_file") from None

def config_check(config):
    exact(config,"record_type contract_version tenant_id max_ingest_delay_seconds max_retained_cycles discovery_profile inventory_bindings telemetry_profile monitor_policy","invalid_runtime_config")
    require(config["record_type"]=="collection_runtime_config" and config["contract_version"]=="1.0","invalid_runtime_config")
    tenant=identifier(config["tenant_id"])
    for field in ("discovery_profile","inventory_bindings","telemetry_profile","monitor_policy"):
        require(isinstance(config[field],dict) and config[field].get("tenant_id")==tenant,"runtime_config_tenant_mismatch")
    validate("profile",config["discovery_profile"])
    require(type(config["max_ingest_delay_seconds"]) is int and 1<=config["max_ingest_delay_seconds"]<=3600
            and type(config["max_retained_cycles"]) is int and 1<=config["max_retained_cycles"]<=10000,"runtime_config_bounds")
    return tenant

def evaluate_cycle(config, cycle):
    tenant=config_check(config)
    exact(cycle,"record_type contract_version tenant_id cycle_id evaluated_at inventory_exports delivery_evidence","invalid_collection_cycle")
    require(cycle["record_type"]=="collection_cycle" and cycle["contract_version"]=="1.0" and cycle["tenant_id"]==tenant,"runtime_cycle_scope_mismatch")
    identifier(cycle["cycle_id"]); at=cycle["evaluated_at"];timestamp(at)
    bundle=normalize(cycle["inventory_exports"],config["inventory_bindings"],config["discovery_profile"],at)
    graph=reconcile(bundle,config["discovery_profile"],at)
    ex=expected_signals(bundle,config["discovery_profile"],config["telemetry_profile"],at)
    evidence=cycle["delivery_evidence"]
    if evidence is None:
        # Empty receipts are explicit unmeasured evidence, never a measured zero-event window.
        evidence={"record_type":"telemetry_delivery_evidence","contract_version":"1.0","tenant_id":tenant,
                  "graph_id":ex["graph_id"],"telemetry_profile_digest":ex["telemetry_profile_digest"],
                  "evidence_id":"missing-"+digest([tenant,cycle["cycle_id"]]),"receipts":[]}
    assurance=assess(bundle,config["discovery_profile"],config["telemetry_profile"],config["monitor_policy"],evidence,at)
    return {"record_type":"collection_cycle_report","contract_version":"1.0","mode":"read_only_intake","tenant_id":tenant,
            "cycle_id":cycle["cycle_id"],"evaluated_at":at,"input_digest":digest(cycle),"config_digest":digest(config),
            "delivery_evidence_supplied":cycle["delivery_evidence"] is not None,"bundle":bundle,"graph":graph,"assurance":assurance,
            "enterprise_visibility":"not_established","live_authorization":False}

class CycleStore:
    """One tenant/config, transactional append-only local history, bounded capacity."""
    def __init__(self,path,config):
        self.tenant=config_check(config);self.config=config;self.config_digest=digest(config)
        self.db=sqlite3.connect(path,timeout=5,isolation_level=None)
        try:
            self.db.execute("PRAGMA busy_timeout=5000")
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS runtime_meta (id INTEGER PRIMARY KEY CHECK(id=1), tenant_id TEXT NOT NULL, config_digest TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS collection_cycles (cycle_id TEXT PRIMARY KEY, evaluated_at TEXT UNIQUE NOT NULL, export_id TEXT UNIQUE NOT NULL, input_digest TEXT NOT NULL, report_digest TEXT NOT NULL, report_json TEXT NOT NULL)")
            self.db.execute("INSERT OR IGNORE INTO runtime_meta VALUES(1,?,?)",(self.tenant,self.config_digest))
            require(self.db.execute("SELECT tenant_id,config_digest FROM runtime_meta WHERE id=1").fetchone()==(self.tenant,self.config_digest),"runtime_store_config_mismatch")
            self.db.commit()
        except Exception:
            self.db.rollback();self.db.close();raise
    def close(self):self.db.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def process(self,cycle,now):
        # Ordering, capacity, evaluation and append are checked under the write lock.
        exact(cycle,"record_type contract_version tenant_id cycle_id evaluated_at inventory_exports delivery_evidence","invalid_collection_cycle")
        cid=identifier(cycle["cycle_id"]);now_dt=timestamp(now);at=timestamp(cycle["evaluated_at"]);input_hash=digest(cycle)
        require(cycle["tenant_id"]==self.tenant,"runtime_cycle_scope_mismatch")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old=self.db.execute("SELECT input_digest,report_digest,report_json FROM collection_cycles WHERE cycle_id=?",(cid,)).fetchone()
            if old:
                require(old[0]==input_hash,"cycle_id_reused_with_different_content")
                old_report=json.loads(old[2])
                require(digest(old_report)==old[1],"runtime_report_integrity_error")
                self.db.commit()
                return {"status":"already_processed","cycle_id":cid,"graph_id":old_report["graph"]["graph_id"],"live_authorization":False}
            require(0<=(now_dt-at).total_seconds()<=self.config["max_ingest_delay_seconds"],"cycle_stale_or_future")
            latest=self.db.execute("SELECT MAX(evaluated_at),COUNT(*) FROM collection_cycles").fetchone()
            require(latest[0] is None or cycle["evaluated_at"]>latest[0],"cycle_out_of_order")
            require(latest[1]<self.config["max_retained_cycles"],"runtime_capacity_reached")
            report=evaluate_cycle(self.config,cycle)
            export_id=cycle["inventory_exports"]["export_id"]
            require(self.db.execute("SELECT 1 FROM collection_cycles WHERE export_id=?",(export_id,)).fetchone() is None,"inventory_export_replayed")
            encoded=json.dumps(report,sort_keys=True,separators=(",",":"),ensure_ascii=True)
            require(len(encoded.encode("utf-8"))<=MAX_RECORD,"runtime_report_limit")
            self.db.execute("INSERT INTO collection_cycles VALUES(?,?,?,?,?,?)",(cid,cycle["evaluated_at"],export_id,input_hash,digest(report),encoded))
            self.db.commit()
            return {"status":"processed","cycle_id":cid,"graph_id":report["graph"]["graph_id"],
                    "inventory_summary":report["graph"]["summary"],"telemetry_summary":report["assurance"]["summary"],
                    "live_authorization":False}
        except Exception:
            self.db.rollback();raise

def poll_once(store,inbox,now,limit=512):
    """Poll a dedicated inbox. Files are never modified, removed or executed."""
    require(type(limit) is int and 1<=limit<=512,"runtime_poll_limit")
    paths=[]
    with os.scandir(inbox) as scan:
        for entry in scan:
            if entry.name.endswith(".json"):
                paths.append(Path(entry.path))
                require(len(paths)<=limit,"runtime_inbox_limit")
    pending=[];out=[]
    for path in sorted(paths):
        try:
            cycle=read_cycle(path)
            require(isinstance(cycle,dict),"invalid_collection_cycle")
            timestamp(cycle.get("evaluated_at"))
            pending.append((cycle["evaluated_at"],path.name,cycle))
        except ContractError as exc:
            out.append({"status":"rejected","file":path.name,"reason":str(exc),"live_authorization":False})
    for _,name,cycle in sorted(pending,key=lambda c:(c[0],c[1])):
        try:out.append({"file":name,**store.process(cycle,now)})
        except ContractError as exc:out.append({"status":"rejected","file":name,"reason":str(exc),"live_authorization":False})
    return out
