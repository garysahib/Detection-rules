"""Durable synthetic response reference. No real actuator or network path.

All state lives in a single explicitly initialized SQLite lab database.
Role labels and human approvals are synthetic; the caller is responsible for
independent authentication. Never deploy this as a live enforcement service.
"""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3

from jsonschema import FormatChecker

from defense.engine import ContractError, StrictValidator, digest, timestamp, validate_record
from defense.enterprise import evaluate_enterprise, triage, validate_enterprise

SCHEMA = Path(__file__).parent / "schemas" / "lab-response-v1.json"
MAX_EVENTS = 4096
ZERO = "0" * 64
MODE = "lab_only"
ACTIONS = {"tag_for_review", "isolate_endpoint", "revoke_session"}
REVERSIBLE = {"tag_for_review", "isolate_endpoint"}


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def validate(kind, record):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = StrictValidator(
        {"$schema": schema["$schema"], "$defs": schema["$defs"], "$ref": "#/$defs/" + kind},
        format_checker=FormatChecker(),
    )
    require(validator.is_valid(record), "invalid_lab_" + kind)


def scope(record):
    return {key: record[key] for key in ("tenant_id", "target_type", "target_id")}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def decode(value):
    return json.loads(value)


def window(record, at, maximum=600):
    issued, expires, now = map(timestamp, (record["issued_at"], record["expires_at"], at))
    require(issued <= now < expires and 0 < (expires - issued).total_seconds() <= maximum,
            "invalid_or_expired_control_window")


def validate_controls(record, at):
    validate("controls", record)
    window(record, at)
    roles = {record[key] for key in ("controller_id", "executor_id", "verifier_id")}
    require(len(roles) == 3 and not roles.intersection(record["rollback_approvers"]), "lab_roles_not_independent")


def validate_state(record):
    validate("state", record)
    require(record["status"] in ({"active", "isolated"} if record["scope"]["target_type"] == "endpoint"
                                 else {"active", "revoked"}), "invalid_lab_target_status")


def review_binding(context, policy, snapshot, profile):
    return digest([context, policy, snapshot, profile])


def planned_state(before, kind):
    """Vendor-neutral action semantics for the synthetic adapter only."""
    after = deepcopy(before)
    if kind == "tag_for_review":
        after["review_tag"] = True
    elif kind == "isolate_endpoint" and before["scope"]["target_type"] == "endpoint":
        after["status"] = "isolated"
    elif kind == "revoke_session" and before["scope"]["target_type"] == "identity_session":
        after["status"] = "revoked"
    else:
        raise ContractError("unsupported_lab_action")
    if after != before:
        after["revision"] += 1
    validate_state(after)
    return after


def result(status, reason, receipt=None, replayed=False, decision=None):
    summary = None if decision is None else {"decision": decision["decision"], "reason": decision["reason"],
                                            "digest": digest(decision)}
    return {"record_type": "lab_response", "contract_version": "1.0", "mode": MODE,
            "status": status, "reason": reason, "receipt": deepcopy(receipt), "replayed": replayed,
            "decision": summary, "live_authorization": False}


class LabStore:
    """One target per local lab DB; transactional mock state, receipts and audit."""

    def __init__(self, path):
        self.path = Path(path).resolve()

    @contextmanager
    def _connect(self, readonly=False):
        # Never implicitly create a database from an execution request.
        mode = "ro" if readonly else "rw"
        uri = self.path.as_uri() + "?mode=" + mode
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema=OFF")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _transaction(self):
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    @classmethod
    def initialize(cls, path, state, controls, at):
        validate_state(state)
        validate_controls(controls, at)
        require(state["scope"] == controls["scope"], "lab_scope_mismatch")
        require(state["revision"] == 0 and controls["sequence"] == 1, "invalid_initial_lab_revision")
        # Only create a brand new file; never overwrite.
        fd = os.open(Path(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        store = cls(path)
        with store._transaction() as conn:
            for sql in (
                "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)",
                "CREATE TABLE controls (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)",
                "CREATE TABLE operations (id TEXT PRIMARY KEY, value TEXT NOT NULL)",
                "CREATE TABLE journal (seq INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL,"
                " data TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)",
            ):
                conn.execute(sql)
            conn.execute("INSERT INTO state VALUES(1,?)", (encode(state),))
            conn.execute("INSERT INTO controls VALUES(1,?)", (encode(controls),))
            store._append(conn, at, "initialized", {"state_digest": digest(state), "controls_digest": digest(controls)})
        return store

    @staticmethod
    def _row(conn, table):
        # table is a fixed internal literal, never user input.
        require(table in ("state", "controls"), "invalid_lab_table")
        record = conn.execute("SELECT value FROM " + table + " WHERE id=1").fetchone()
        require(record is not None, "lab_record_missing")
        return decode(record["value"])

    @staticmethod
    def _operation(conn, operation_id):
        record = conn.execute("SELECT value FROM operations WHERE id=?", (operation_id,)).fetchone()
        return decode(record["value"]) if record else None

    @staticmethod
    def _append(conn, at, kind, data):
        last = conn.execute("SELECT seq,at,hash FROM journal ORDER BY seq DESC LIMIT 1").fetchone()
        seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, ZERO)
        require(seq <= MAX_EVENTS, "lab_audit_capacity_reached")
        timestamp(at)
        if last:
            require(timestamp(at) >= timestamp(last["at"]), "lab_clock_regressed")
        event = {"sequence": seq, "at": at, "kind": kind, "data": data, "previous_hash": prev}
        event_hash = digest(event)
        conn.execute("INSERT INTO journal VALUES(?,?,?,?,?,?)", (seq, at, kind, encode(data), prev, event_hash))
        return event_hash

    def _check(self, conn, anchor=None):
        """Check chain and current state/controls/receipts against journal commitments."""
        prev, last_time, state_hash, control_hash = ZERO, None, None, None
        ops, events = {}, []
        for row in conn.execute("SELECT * FROM journal ORDER BY seq"):
            data = decode(row["data"])
            event = {"sequence": row["seq"], "at": row["at"], "kind": row["kind"],
                     "data": data, "previous_hash": row["prev"]}
            require(row["seq"] == len(events) + 1 and row["seq"] <= MAX_EVENTS and row["prev"] == prev
                    and digest(event) == row["hash"], "lab_audit_chain_invalid")
            current = timestamp(row["at"])
            require(last_time is None or current >= last_time, "lab_audit_clock_invalid")
            last_time, prev = current, row["hash"]
            state_hash = data.get("state_digest", state_hash)
            control_hash = data.get("controls_digest", control_hash)
            if "receipt_digest" in data:
                ops[data["operation_id"]] = data["receipt_digest"]
            events.append({**event, "hash": prev})
        require(events and events[0]["kind"] == "initialized", "lab_audit_missing")
        state, controls = self._row(conn, "state"), self._row(conn, "controls")
        validate_state(state)
        validate("controls", controls)
        require(digest(state) == state_hash and digest(controls) == control_hash, "lab_state_or_controls_tampered")
        actual_ops = {}
        for row in conn.execute("SELECT id,value FROM operations"):
            receipt = decode(row["value"])
            validate("receipt", receipt)
            require(receipt["operation_id"] == row["id"], "lab_receipt_identity_mismatch")
            actual_ops[row["id"]] = digest(receipt)
        require(actual_ops == ops, "lab_receipt_tampered")
        if anchor is not None:
            require(isinstance(anchor, dict) and set(anchor) == {"sequence", "hash"}
                    and type(anchor["sequence"]) is int and 1 <= anchor["sequence"] <= len(events)
                    and events[anchor["sequence"] - 1]["hash"] == anchor["hash"], "lab_audit_anchor_mismatch")
        return state, controls, events

    def audit(self, anchor=None):
        with self._connect(readonly=True) as conn:
            conn.execute("BEGIN")
            state, controls, events = self._check(conn, anchor)
            return {"mode": MODE, "state": state, "controls": controls, "events": events,
                    "anchor": {"sequence": len(events), "hash": events[-1]["hash"]},
                    "live_authorization": False}

    def set_controls(self, controls, at):
        validate_controls(controls, at)
        with self._transaction() as conn:
            state, current, events = self._check(conn)
            require(controls["scope"] == state["scope"] == current["scope"], "lab_scope_mismatch")
            require(controls["controller_id"] == current["controller_id"], "controller_identity_changed")
            require(controls["sequence"] == current["sequence"] + 1
                    and timestamp(controls["issued_at"]) >= timestamp(current["issued_at"]), "lab_control_replay")
            conn.execute("UPDATE controls SET value=? WHERE id=1", (encode(controls),))
            self._append(conn, at, "controls_updated", {"controls_digest": digest(controls), "stop": controls["stop"]})
        return self.audit()

    @staticmethod
    def _gate(state, controls, requested_scope, at, events):
        require(requested_scope == state["scope"] == controls["scope"], "lab_scope_mismatch")
        require(timestamp(at) >= timestamp(events[-1]["at"]), "lab_clock_regressed")
        require(not controls["stop"], "emergency_stop")
        validate_controls(controls, at)

    @staticmethod
    def _roles(controls, requester, approver):
        roles = {controls[key] for key in ("controller_id", "executor_id", "verifier_id")}
        require(requester not in roles and approver not in roles and
                (approver is None or approver != requester), "lab_roles_not_independent")

    @staticmethod
    def _budget(events, at, controls):
        now = timestamp(at)
        recent = sum(e["kind"] in ("mutation", "rollback_mutation")
                     and 0 <= (now - timestamp(e["at"])).total_seconds() < 60 for e in events)
        require(recent < controls["max_mutations_per_minute"], "lab_mutation_rate_limited")
        # Reserve an audit entry for the independent readback.
        require(len(events) + 2 <= MAX_EVENTS, "lab_audit_capacity_reached")

    def _record(self, conn, at, receipt, mutation):
        validate("receipt", receipt)
        if mutation:
            current = self._row(conn, "state")
            require(current == receipt["before"], "lab_compare_and_swap_failed")
            conn.execute("UPDATE state SET value=? WHERE id=1", (encode(receipt["after"]),))
        conn.execute("INSERT INTO operations VALUES(?,?)", (receipt["operation_id"], encode(receipt)))
        kind = ("rollback_mutation" if receipt["direction"] == "rollback" else "mutation") if mutation else "no_change"
        self._append(conn, at, kind, {"operation_id": receipt["operation_id"], "receipt_digest": digest(receipt),
                                     "state_digest": digest(receipt["after"])})

    @staticmethod
    def _receipt(operation_id, request_hash, state, after, controls, kind, at, requester, approver,
                 decision, decision_hash, original=None):
        return {"contract_version": "1.0", "mode": MODE, "operation_id": operation_id,
                "request_digest": request_hash, "scope": deepcopy(state["scope"]), "action": kind,
                "direction": "forward" if original is None else "rollback", "original_operation_id": original,
                "decision": decision, "decision_digest": decision_hash, "controls_digest": digest(controls),
                "requester_id": requester, "approver_id": approver, "executor_id": controls["executor_id"],
                "verifier_id": controls["verifier_id"], "occurred_at": at, "before": state, "after": after,
                "status": "pending_verification" if after != state else "no_change",
                "verification": {"status": "pending" if after != state else "not_needed",
                                 "observed_digest": None, "at": None}, "live_authorization": False}

    def _observe(self):
        # Separate read-only connection, after the writer transaction committed.
        # This is a synthetic role separation, not an independently authenticated service.
        with self._connect(readonly=True) as conn:
            conn.execute("BEGIN")
            observed, _, _ = self._check(conn)
            return observed

    def _verify(self, receipt, at):
        if receipt["status"] != "pending_verification":
            return receipt
        try:
            observed = self._observe()
        except (ContractError, OSError, sqlite3.Error):
            observed = None
        with self._transaction() as conn:
            state, controls, events = self._check(conn)
            require(timestamp(at) >= timestamp(events[-1]["at"]), "lab_clock_regressed")
            current = self._operation(conn, receipt["operation_id"])
            require(current is not None, "lab_receipt_missing")
            if current["status"] != "pending_verification":
                return current  # Another worker finalized the same operation.
            # The verifier observed an exact revision and state after commit;
            # a concurrent write must never make a stale observation successful.
            independent_role = controls["verifier_id"] == current["verifier_id"]
            matched = independent_role and observed is not None and observed == current["after"] == state
            verdict = "matched" if matched else "unavailable" if observed is None or not independent_role else "mismatch"
            current["status"] = "verified" if matched else "needs_review"
            current["verification"] = {"status": verdict, "observed_digest": digest(observed) if observed is not None else None,
                                       "at": at}
            validate("receipt", current)
            conn.execute("UPDATE operations SET value=? WHERE id=?", (encode(current), current["operation_id"]))
            self._append(conn, at, "verification", {"operation_id": current["operation_id"],
                                                  "receipt_digest": digest(current), "status": verdict})
            return current

    def verify_pending(self, operation_id, verifier_id, at):
        """Reconcile a persisted pending receipt without dispatching a mutation.

        Permitted during emergency stop/expiry: no target write is possible.
        The caller must independently authenticate the synthetic verifier role.
        """
        validate("digest", operation_id)
        validate("lab_id", verifier_id)
        with self._connect(readonly=True) as conn:
            conn.execute("BEGIN")
            _, controls, events = self._check(conn)
            require(timestamp(at) >= timestamp(events[-1]["at"]), "lab_clock_regressed")
            receipt = self._operation(conn, operation_id)
            require(receipt is not None, "lab_receipt_missing")
            require(verifier_id == controls["verifier_id"] == receipt["verifier_id"],
                    "lab_verifier_not_allowed")
        verified = self._verify(receipt, at)
        return result(verified["status"], "readback_only", verified, replayed=True)

    def execute(self, proposal, context, policy, snapshot, profile, at, expected_state_digest, approval=None):
        # Recompute the enterprise decision from independent inputs, never accept
        # a planner-supplied result, plan, score or arbitrary command.
        decision = evaluate_enterprise(proposal, context, policy, snapshot, profile, at, approval)
        validate("digest", expected_state_digest)
        action = proposal["action"]
        operation_id = digest(["forward", scope(action), proposal["proposal_id"]])
        request_hash = digest([proposal, context, policy, snapshot, profile, expected_state_digest, approval])
        replayed = False
        with self._transaction() as conn:
            state, controls, events = self._check(conn)
            conn.execute("SAVEPOINT attempt")
            try:
                self._gate(state, controls, scope(action), at, events)
                self._roles(controls, proposal["requester_id"], approval["approver_id"] if approval else None)
                if decision["decision"] not in ("auto_simulation", "approved_simulation"):
                    # A denied/approval-required/recommend-only decision cannot
                    # consume an idempotency key or create a lab mutation.
                    self._append(conn, at, "decision_not_authorized", {"decision_digest": digest(decision)})
                    return result(decision["decision"], (decision["defense_decision"] or decision)["reason"], decision=decision)
                kind = action["kind"]
                require(kind in ACTIONS and kind in controls["allowed_actions"], "lab_action_not_allowlisted")
                receipt = self._operation(conn, operation_id)
                if receipt is not None:
                    require(receipt["request_digest"] == request_hash, "lab_idempotency_conflict")
                    replayed = True
                else:
                    # No new mutation while a prior write awaits verification or
                    # needs manual reconciliation. A retry may verify but never reapply.
                    require(not any(e["status"] in ("pending_verification", "needs_review") for e in
                                    (decode(r["value"]) for r in conn.execute("SELECT value FROM operations"))),
                            "lab_unverified_operation")
                    require(digest(state) == expected_state_digest, "lab_expected_state_changed")
                    require(state["status"] == context["target"]["state"] == "active", "lab_target_state_changed")
                    if decision["decision"] == "auto_simulation":
                        require(kind == "tag_for_review" and decision["risk"]["effective_action_score"] < 25,
                                "lab_auto_action_not_low_risk")
                    after = planned_state(state, kind)
                    if after != state:
                        self._budget(events, at, controls)
                    receipt = self._receipt(operation_id, request_hash, state, after, controls, kind, at,
                                            proposal["requester_id"], approval["approver_id"] if approval else None,
                                            decision["decision"], digest(decision))
                    self._record(conn, at, receipt, after != state)
            except ContractError as exc:
                conn.execute("ROLLBACK TO attempt")
                # Do not append on invalid time/corrupt scope, or pretend such a
                # denial can be reliably audited by the caller's clock.
                if len(events) < MAX_EVENTS and str(exc) not in ("lab_clock_regressed", "lab_scope_mismatch", "lab_audit_capacity_reached"):
                    self._append(conn, at, "response_denied", {"reason": str(exc), "request_digest": request_hash})
                return result("deny", str(exc), decision=decision if str(exc) != "lab_scope_mismatch" else None)
        receipt = self._verify(receipt, at)
        return result(receipt["status"], "historical_receipt_no_new_mutation" if replayed else "lab_response_only",
                      receipt, replayed, decision)

    def rollback(self, approval, context, policy, snapshot, profile, at):
        """Independently approved, compare-and-swap restoration of a verified lab mutation."""
        validate("rollback_approval", approval)
        for kind, item in (("context", context), ("policy", policy)):
            validate_record(kind, item)
        validate_enterprise("snapshot", snapshot)
        validate_enterprise("profile", profile)
        request_hash = digest([approval, context, policy, snapshot, profile])
        operation_id = digest(["rollback", approval["scope"], approval["operation_id"]])
        replayed = False
        with self._transaction() as conn:
            state, controls, events = self._check(conn)
            conn.execute("SAVEPOINT attempt")
            try:
                self._gate(state, controls, approval["scope"], at, events)
                window(approval, at, min(300, policy["max_approval_ttl_seconds"]))
                require(approval["decision"] == "approve", "rollback_rejected")
                require(approval["controls_digest"] == digest(controls), "rollback_controls_changed")
                require(approval["review_digest"] == review_binding(context, policy, snapshot, profile),
                        "rollback_review_changed")
                original = self._operation(conn, approval["operation_id"])
                require(original is not None and original["direction"] == "forward"
                        and original["status"] == "verified", "rollback_original_not_verified")
                require(digest(original) == approval["receipt_digest"], "rollback_receipt_changed")
                kind = original["action"]
                require(kind in REVERSIBLE and kind in controls["rollback_actions"], "rollback_not_permitted")
                approver = approval["approver_id"]
                self._roles(controls, original["requester_id"], approver)
                self._roles(controls, context["requester_id"], approver)
                require(approver in controls["rollback_approvers"] and approver in policy["approvers"],
                        "rollback_approver_not_allowed")
                require(scope(context["target"]) == scope(context["finding"]) == snapshot["scope"] == state["scope"],
                        "lab_scope_mismatch")
                now = timestamp(at)
                require(policy["enabled"] and state["scope"]["tenant_id"] in policy["allowed_tenants"]
                        and kind not in policy["prohibited_actions"], "rollback_policy_denied")
                rules = {rule["kind"]: rule for rule in policy["allowed_actions"]}
                require(len(rules) == len(policy["allowed_actions"]) and kind in rules
                        and state["scope"]["target_type"] in rules[kind]["target_types"], "rollback_policy_denied")
                require(context["requester_id"] in policy["requesters"], "rollback_requester_not_allowed")
                captured = timestamp(context["captured_at"])
                require(all(0 <= (now - timestamp(t)).total_seconds() <= policy["max_context_age_seconds"]
                            and timestamp(t) <= captured for t in
                            (context["captured_at"], context["target"]["observed_at"], context["finding"]["observed_at"])),
                        "rollback_context_stale")
                require(timestamp(snapshot["captured_at"]) <= timestamp(approval["issued_at"])
                        and captured <= timestamp(approval["issued_at"]), "rollback_approval_predates_context")
                require(not context["target"]["protected"] and not snapshot["asset"]["protected"]
                        and "unknown" not in (context["target"]["criticality"], context["target"]["privilege"])
                        and context["target"]["state"] == "active"
                        and triage(snapshot, profile, at)["status"] == "assessed", "rollback_context_requires_review")
                require(timestamp(approval["issued_at"]) >= timestamp(original["verification"]["at"]),
                        "rollback_approval_predates_verification")
                receipt = self._operation(conn, operation_id)
                if receipt is not None:
                    require(receipt["request_digest"] == request_hash, "lab_idempotency_conflict")
                    replayed = True
                else:
                    require(state == original["after"] and digest(state) == approval["state_digest"],
                            "rollback_state_changed")
                    require(not any(e["status"] in ("pending_verification", "needs_review") for e in
                                    (decode(r["value"]) for r in conn.execute("SELECT value FROM operations"))),
                            "lab_unverified_operation")
                    self._budget(events, at, controls)
                    after = deepcopy(original["before"])
                    after["revision"] = state["revision"] + 1
                    validate_state(after)
                    receipt = self._receipt(operation_id, request_hash, state, after, controls, kind, at,
                                            context["requester_id"], approver, "rollback_approved", digest(approval),
                                            original["operation_id"])
                    self._record(conn, at, receipt, True)
            except ContractError as exc:
                conn.execute("ROLLBACK TO attempt")
                if len(events) < MAX_EVENTS and str(exc) not in ("lab_clock_regressed", "lab_scope_mismatch", "lab_audit_capacity_reached"):
                    self._append(conn, at, "rollback_denied", {"reason": str(exc), "request_digest": request_hash})
                return result("deny", str(exc))
        receipt = self._verify(receipt, at)
        return result(receipt["status"], "historical_receipt_no_new_mutation" if replayed else "lab_rollback_only",
                      receipt, replayed)
