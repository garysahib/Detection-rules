"""Offline governance registry: reviewed baseline pointers and outcome evidence.

No deployed detector, model weights, authorization policy or actuator is changed.
"""
from __future__ import annotations
from copy import deepcopy
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import sqlite3

from defense.engine import ContractError, digest, timestamp
from defense.learning import propose, require
from defense.response import LabStore, validate as validate_lab

MAX_EVENTS=1024
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
HEX=re.compile(r"[a-f0-9]{64}")

def _object(value,keys):
    require(isinstance(value,dict) and set(value)==set(keys),"invalid_registry_record")

def _id(value):
    require(isinstance(value,str) and ID.fullmatch(value),"invalid_registry_id")

def _digest(value):
    require(isinstance(value,str) and HEX.fullmatch(value),"invalid_registry_digest")

def _window(record,at,max_age):
    issued,expires,now=map(timestamp,(record["issued_at"],record["expires_at"],at))
    require(issued<=now<expires and 0<(expires-issued).total_seconds()<=max_age,"registry_approval_window")

def _governance(g,policy):
    _object(g,("contract_version","scope","builder_id","reviewer_ids","max_review_age_seconds"))
    require(g["contract_version"]=="1.0" and g["scope"]==policy["scope"],"registry_scope_mismatch")
    _id(g["builder_id"])
    require(isinstance(g["reviewer_ids"],list) and 1<=len(g["reviewer_ids"])<=16,"invalid_registry_reviewers")
    for r in g["reviewer_ids"]:_id(r)
    roles=set(g["reviewer_ids"])
    require(len(roles)==len(g["reviewer_ids"]) and g["builder_id"] not in roles
            and not roles.intersection(policy["reviewer_ids"]+policy["source_ids"]),"registry_roles_not_independent")
    require(type(g["max_review_age_seconds"]) is int and 1<=g["max_review_age_seconds"]<=3600,"invalid_registry_age")

def _approval(a,kind,state,head,at):
    _object(a,("contract_version","kind","approval_id","reviewer_id","decision","scope","generation",
               "anchor","from_digest","to_digest","report_digest","issued_at","expires_at","reason"))
    require(a["contract_version"]=="1.0" and a["kind"]==kind and a["decision"]=="approve","registry_approval_denied")
    _id(a["approval_id"]);_id(a["reviewer_id"])
    for key in ("anchor","from_digest","to_digest"):_digest(a[key])
    require(a["scope"]==state["governance"]["scope"] and type(a["generation"]) is int
            and a["generation"]==state["generation"] and a["anchor"]==head,"registry_approval_binding_mismatch")
    require(a["reviewer_id"] in state["governance"]["reviewer_ids"],"registry_reviewer_not_allowed")
    _window(a,at,state["governance"]["max_review_age_seconds"])
    require(a["from_digest"]==digest(state["active"]),"registry_active_changed")
    if kind=="promote":
        _digest(a["report_digest"])
        require(a["reason"]=="reviewed_candidate","registry_invalid_approval_reason")
    else:
        require(a["report_digest"] is None and a["reason"] in ("quality_incident","degraded_metrics","drift"),
                "registry_invalid_approval_reason")

class LearningRegistry:
    def __init__(self,path):
        self.path=Path(path).resolve()

    @contextmanager
    def _connect(self,write=False):
        conn=sqlite3.connect(self.path.as_uri()+"?mode="+("rw" if write else "ro"),uri=True,isolation_level=None,timeout=5)
        try:
            conn.row_factory=sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _append(conn,events,at,kind,state,details):
        require(len(events)<MAX_EVENTS,"registry_capacity")
        now=timestamp(at)
        require(not events or now>=timestamp(events[-1]["at"]),"registry_clock_regressed")
        event={"seq":len(events)+1,"at":at,"kind":kind,"state":state,"details":details,
               "previous_hash":events[-1]["hash"] if events else "0"*64}
        h=digest(event)
        conn.execute("INSERT INTO journal VALUES(?,?,?)",(event["seq"],json.dumps(event,sort_keys=True,separators=(",",":")),h))
        return {**event,"hash":h}

    @staticmethod
    def _read(conn,anchor=None):
        events=[]
        for row in conn.execute("SELECT * FROM journal ORDER BY seq"):
            e=json.loads(row["event"])
            require(len(events)<MAX_EVENTS and row["seq"]==e["seq"]==len(events)+1
                    and e["previous_hash"]==(events[-1]["hash"] if events else "0"*64)
                    and digest(e)==row["hash"],"registry_audit_invalid")
            require(not events or timestamp(e["at"])>=timestamp(events[-1]["at"]),"registry_clock_regressed")
            events.append({**e,"hash":row["hash"]})
        require(events and events[0]["kind"]=="initialized","registry_missing")
        if anchor is not None:
            _digest(anchor)
            require(any(e["hash"]==anchor for e in events),"registry_anchor_mismatch")
        return events

    @classmethod
    def initialize(cls,path,champion,candidate,evaluation,policy,governance,evaluated_at,at):
        report=propose(champion,candidate,evaluation,policy,evaluated_at)
        _governance(governance,policy)
        require(timestamp(evaluated_at)<=timestamp(at),"registry_evaluation_from_future")
        fd=os.open(Path(path),os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        store=cls(path)
        with store._connect(True) as conn:
            conn.execute("CREATE TABLE journal(seq INTEGER PRIMARY KEY,event TEXT NOT NULL,hash TEXT NOT NULL)")
            state={"generation":0,"governance":deepcopy(governance),"active":report["champion"],"previous":None}
            store._append(conn,[],at,"initialized",state,{"policy_digest":digest(policy)})
        return store

    def inspect(self,anchor=None):
        with self._connect() as conn:
            events=self._read(conn,anchor)
            return {"mode":"offline_registry","state":events[-1]["state"],"anchor":events[-1]["hash"],
                    "events":events,"deployment":"not_deployed","live_authorization":False}

    def promote(self,champion,candidate,evaluation,policy,evaluated_at,approval,at):
        report=propose(champion,candidate,evaluation,policy,evaluated_at)
        require(report["status"]=="candidate_ready_for_review","registry_learning_gate_failed")
        with self._connect(True) as conn:
            events=self._read(conn)
            state=deepcopy(events[-1]["state"])
            _governance(state["governance"],policy)
            _approval(approval,"promote",state,events[-1]["hash"],at)
            require(report["champion_digest"]==digest(state["active"]) and approval["to_digest"]==report["candidate_digest"]
                    and approval["report_digest"]==digest(report),"registry_candidate_binding_mismatch")
            require(timestamp(evaluated_at)<=timestamp(approval["issued_at"])
                    and 0<=(timestamp(at)-timestamp(evaluated_at)).total_seconds()<=state["governance"]["max_review_age_seconds"],
                    "registry_stale_evaluation")
            require(not any(e["details"].get("approval_id")==approval["approval_id"] for e in events),"registry_approval_reused")
            # Never reuse a previously consumed evaluation window (even if
            # sample IDs were renamed), or train on that older evaluation era.
            last=max((e["details"]["holdout_end"] for e in events if e["kind"]=="promoted"),default=None)
            if last:
                require(timestamp(report["candidate"]["training_start"])>timestamp(last),"registry_holdout_reuse")
            state["previous"]=state["active"]
            state["active"]=report["candidate"]
            state["generation"]+=1
            self._append(conn,events,at,"promoted",state,{"approval_id":approval["approval_id"],
                         "approval_digest":digest(approval),"report_digest":digest(report),
                         "holdout_end":max(r["window_at"] for r in evaluation["samples"])})
        return self.inspect()

    def rollback(self,approval,at):
        with self._connect(True) as conn:
            events=self._read(conn)
            state=deepcopy(events[-1]["state"])
            _approval(approval,"rollback",state,events[-1]["hash"],at)
            require(state["previous"] is not None and approval["to_digest"]==digest(state["previous"]),
                    "registry_rollback_target_mismatch")
            require(not any(e["details"].get("approval_id")==approval["approval_id"] for e in events),"registry_approval_reused")
            state["active"],state["previous"]=state["previous"],None
            state["generation"]+=1
            self._append(conn,events,at,"rolled_back",state,{"approval_id":approval["approval_id"],
                         "approval_digest":digest(approval)})
        return self.inspect()

    def feedback(self,lab_db,receipt,review,at):
        validate_lab("receipt",receipt)
        _object(review,("contract_version","review_id","reviewer_id","scope","receipt_digest","lab_anchor",
                        "issued_at","expires_at","effect_review","finding_disposition"))
        require(review["contract_version"]=="1.0","invalid_registry_record")
        _id(review["review_id"]);_id(review["reviewer_id"]);_digest(review["receipt_digest"])
        require(review["effect_review"] in ("effective","ineffective","uncertain")
                and review["finding_disposition"] in ("confirmed_threat","benign","unknown"),"invalid_feedback_label")
        require(receipt["status"]=="verified" and receipt["verification"]["status"]=="matched"
                and receipt["verification"]["observed_digest"]==digest(receipt["after"])
                and receipt["before"]!=receipt["after"],"feedback_not_verified")
        require(digest(receipt)==review["receipt_digest"],"feedback_receipt_mismatch")
        audit=LabStore(lab_db).audit(review["lab_anchor"])
        require(audit["anchor"]==review["lab_anchor"],"feedback_lab_anchor_changed")
        matches=[e["data"]["receipt_digest"] for e in audit["events"]
                 if e["data"].get("operation_id")==receipt["operation_id"] and "receipt_digest" in e["data"]]
        require(matches and matches[-1]==digest(receipt),"feedback_not_in_lab_journal")
        with self._connect(True) as conn:
            events=self._read(conn)
            state=events[-1]["state"]
            g=state["governance"]
            require(review["scope"]==g["scope"] and all(receipt["scope"][k]==g["scope"][k] for k in ("tenant_id","target_id")),
                    "registry_scope_mismatch")
            require(review["reviewer_id"] in g["reviewer_ids"] and review["reviewer_id"] not in
                    (receipt["requester_id"],receipt["approver_id"],receipt["executor_id"],receipt["verifier_id"]),
                    "registry_reviewer_not_allowed")
            _window(review,at,g["max_review_age_seconds"])
            require(timestamp(review["issued_at"])>=timestamp(receipt["verification"]["at"]),"feedback_review_predates_verification")
            require(not any(e["details"].get("receipt_digest")==digest(receipt) or e["details"].get("review_id")==review["review_id"]
                            for e in events),"feedback_replay")
            # Outcome verification proves only mock state readback, not that the
            # alert or the reviewer label is correct. Never convert to training data.
            self._append(conn,events,at,"feedback_reviewed",state,{"receipt_digest":digest(receipt),
                         "review_id":review["review_id"],"review_digest":digest(review),"lab_anchor":review["lab_anchor"],
                         "effect_review":review["effect_review"],"finding_disposition":review["finding_disposition"],
                         "training_eligible":False})
        return self.inspect()
