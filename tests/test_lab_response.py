"""Synthetic lab response and durable governance regression tests."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from defense.engine import ContractError, digest, load_json
from defense.enterprise import evaluate_enterprise
from defense.intelligence import reassess
from defense.response import LabStore, SCHEMA, review_binding, validate

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / "defense"
EXAMPLES = D / "examples"
ENT = D / "enterprise_examples"
LAB = D / "response_examples"
AT = "2026-12-25T12:00:30Z"
LATER = "2026-12-25T12:00:31Z"


class ResponseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "lab.db"
        self.state = load_json(LAB / "state.json")
        self.controls = load_json(LAB / "controls.json")
        self.store = LabStore.initialize(self.path, self.state, self.controls, AT)
        self.expected = digest(self.state)
        self.low = load_json(EXAMPLES / "low-impact-proposal.json")
        self.high = load_json(EXAMPLES / "high-impact-proposal.json")
        self.context = load_json(EXAMPLES / "context.json")
        self.policy = load_json(EXAMPLES / "policy.json")
        self.low_snapshot = load_json(LAB / "low-impact-snapshot.json")
        self.high_snapshot = load_json(ENT / "snapshot.json")
        self.profile = load_json(ENT / "profile.json")
        self.approval = load_json(ENT / "synthetic-enterprise-approval.json")

    def execute(self, proposal=None, snapshot=None, approval=None, at=AT, expected=None):
        return self.store.execute(proposal or self.low, self.context, self.policy,
                                  snapshot or self.low_snapshot, self.profile, at,
                                  self.expected if expected is None else expected, approval)

    def high_execute(self, at=AT, approval=None):
        return self.execute(self.high, self.high_snapshot, approval, at)

    def state_now(self):
        return self.store.audit()["state"]

    def mutations(self):
        return [e for e in self.store.audit()["events"] if e["kind"] in ("mutation", "rollback_mutation")]

    def denied(self, report, reason=None):
        self.assertEqual(report["status"], "deny", report)
        self.assertIsNone(report["receipt"])
        if reason:
            self.assertEqual(report["reason"], reason)
        self.assertFalse(report["live_authorization"])
        self.assertNotIn("plan", report.get("decision") or {})

    def change_controls(self, at=LATER, **fields):
        changed = deepcopy(self.store.audit()["controls"])
        changed.update(sequence=changed["sequence"] + 1, issued_at=at)
        changed.update(fields)
        self.store.set_controls(changed, at)
        return changed

    def rollback_approval(self, receipt, at=LATER):
        return {"contract_version": "1.0", "mode": "lab_only", "scope": deepcopy(receipt["scope"]),
                "approval_id": "lab-test-rollback", "approver_id": "lab-security-reviewer", "decision": "approve",
                "issued_at": at, "expires_at": "2026-12-25T12:04:00Z",
                "operation_id": receipt["operation_id"], "receipt_digest": digest(receipt),
                "state_digest": digest(receipt["after"]), "controls_digest": digest(self.store.audit()["controls"]),
                "review_digest": review_binding(self.context, self.policy, self.low_snapshot, self.profile)}

    def rollback(self, approval, at=LATER, snapshot=None):
        return self.store.rollback(approval, self.context, self.policy, snapshot or self.low_snapshot, self.profile, at)

    def test_schema_and_initial_audit(self):
        Draft202012Validator.check_schema(json.loads(SCHEMA.read_text()))
        audit = self.store.audit()
        self.assertEqual(audit["state"], self.state)
        self.assertEqual(audit["anchor"]["sequence"], 1)
        self.assertEqual(audit["mode"], "lab_only")
        self.assertFalse(audit["live_authorization"])

    def test_automatic_low_impact_only_mutates_lab(self):
        r = self.execute()
        self.assertEqual(r["status"], "verified")
        self.assertEqual(r["decision"]["decision"], "auto_simulation")
        self.assertEqual(r["receipt"]["verification"]["status"], "matched")
        self.assertEqual(r["receipt"]["verification"]["observed_digest"], digest(r["receipt"]["after"]))
        self.assertEqual(self.state_now()["revision"], 1)
        self.assertTrue(self.state_now()["review_tag"])
        self.assertEqual(len(self.mutations()), 1)
        self.assertFalse(r["receipt"]["live_authorization"])
        validate("receipt", r["receipt"])

    def test_threat_risk_does_not_authorize_containment(self):
        result = self.high_execute()
        self.assertEqual(result["status"], "approval_required")
        self.assertIsNone(result["receipt"])
        self.assertEqual(self.state_now(), self.state)
        self.assertEqual(self.mutations(), [])

    def test_previously_unapproved_operation_can_receive_approval(self):
        self.assertEqual(self.high_execute()["status"], "approval_required")
        r = self.high_execute(LATER, self.approval)
        self.assertEqual(r["status"], "verified")
        self.assertEqual(r["receipt"]["decision"], "approved_simulation")
        self.assertEqual(self.state_now()["status"], "isolated")
        self.assertEqual(len(self.mutations()), 1)

    def test_context_change_invalidates_approval(self):
        self.high_snapshot["asset"]["dependency_impact"] = "critical"
        self.denied(self.high_execute(approval=self.approval))
        self.assertEqual(self.state_now(), self.state)

    def test_self_approval_denied(self):
        self.approval["approver_id"] = self.high["requester_id"]
        self.denied(self.high_execute(approval=self.approval))
        self.assertFalse(self.mutations())

    def test_approval_rejection_denied(self):
        self.approval["decision"] = "reject"
        self.denied(self.high_execute(approval=self.approval))
        self.assertFalse(self.mutations())

    def test_high_risk_low_impact_action_requires_approval(self):
        r = self.execute(snapshot=self.high_snapshot)
        self.assertEqual(r["status"], "approval_required")
        self.assertFalse(self.mutations())

    def test_protected_and_hard_deny(self):
        self.low_snapshot["asset"]["protected"] = True
        self.denied(self.execute())
        self.low_snapshot["asset"]["protected"] = False
        self.policy["prohibited_actions"] = ["tag_for_review"]
        self.denied(self.execute())
        self.assertFalse(self.mutations())

    def test_recommend_only_never_dispatches(self):
        self.low["action"]["kind"] = "recommend_investigation"
        r = self.execute()
        self.assertEqual(r["status"], "recommend_only")
        self.assertFalse(self.mutations())

    def test_partial_intelligence_snapshot_cannot_dispatch(self):
        folder = D / "intelligence_examples"
        base, profile, bundle = [load_json(folder / (name + ".json")) for name in ("base", "profile", "bundle")]
        snapshot = reassess(base, profile, bundle, AT)["snapshot"]
        self.profile = profile
        self.denied(self.execute(snapshot=snapshot), "enterprise_review_required")
        self.assertFalse(self.mutations())

    def test_control_action_allowlist_is_independent(self):
        self.change_controls(allowed_actions=["isolate_endpoint"])
        self.denied(self.execute(at=LATER), "lab_action_not_allowlisted")
        self.assertFalse(self.mutations())

    def test_control_stop_persistent_across_reopen(self):
        self.change_controls(stop=True)
        self.store = LabStore(self.path)
        self.denied(self.execute(at=LATER), "emergency_stop")
        self.assertFalse(self.mutations())
        self.change_controls(at="2026-12-25T12:00:32Z", stop=False)
        self.assertEqual(self.execute(at="2026-12-25T12:00:32Z")["status"], "verified")

    def test_control_replay_and_wrong_controller(self):
        self.change_controls(stop=True)
        with self.assertRaisesRegex(ContractError, "lab_control_replay"):
            self.store.set_controls(self.controls, LATER)
        changed = deepcopy(self.store.audit()["controls"])
        changed.update(sequence=3, controller_id="lab-other-admin")
        with self.assertRaisesRegex(ContractError, "controller_identity_changed"):
            self.store.set_controls(changed, LATER)
        self.assertTrue(self.store.audit()["controls"]["stop"])

    def test_control_scope_mismatch(self):
        bad = deepcopy(self.controls)
        bad.update(sequence=2)
        bad["scope"]["target_id"] = "synthetic-other"
        with self.assertRaisesRegex(ContractError, "lab_scope_mismatch"):
            self.store.set_controls(bad, LATER)

    def test_control_expiration(self):
        self.change_controls(expires_at="2026-12-25T12:00:32Z")
        self.denied(self.execute(at="2026-12-25T12:00:32Z"), "invalid_or_expired_control_window")

    def test_clock_regression_no_write(self):
        self.change_controls()
        count = len(self.store.audit()["events"])
        self.denied(self.execute(), "lab_clock_regressed")
        self.assertEqual(len(self.store.audit()["events"]), count)

    def test_invalid_roles_rejected(self):
        terrible = deepcopy(self.controls)
        terrible.update(sequence=2, verifier_id=terrible["executor_id"])
        with self.assertRaisesRegex(ContractError, "lab_roles_not_independent"):
            self.store.set_controls(terrible, LATER)

    def test_requester_cannot_be_executor(self):
        self.low["requester_id"] = self.controls["executor_id"]
        self.context["requester_id"] = self.low["requester_id"]
        self.policy["requesters"].append(self.low["requester_id"])
        self.denied(self.execute(), "lab_roles_not_independent")

    def test_approver_cannot_be_verifier(self):
        self.approval["approver_id"] = self.controls["verifier_id"]
        self.policy["approvers"].append(self.controls["verifier_id"])
        self.denied(self.high_execute(approval=self.approval), "lab_roles_not_independent")

    def test_cross_scope_no_write(self):
        proposal, context, snapshot = deepcopy((self.low, self.context, self.low_snapshot))
        proposal["action"]["target_id"] = "synthetic-other"
        context["finding"]["target_id"] = "synthetic-other"
        context["target"]["target_id"] = "synthetic-other"
        snapshot["scope"]["target_id"] = "synthetic-other"
        snapshot["signals"] = []
        snapshot["exposures"] = []
        r = self.store.execute(proposal, context, self.policy, snapshot, self.profile, AT, self.expected)
        self.denied(r, "lab_scope_mismatch")
        self.assertIsNone(r["decision"])
        self.assertFalse(self.mutations())

    def test_nonfictional_scope_refused_at_initialization(self):
        state = deepcopy(self.state)
        state["scope"]["target_id"] = "production-server"
        with self.assertRaisesRegex(ContractError, "invalid_lab_state"):
            LabStore.initialize(Path(self.tmp.name) / "bad.db", state, self.controls, AT)

    def test_invalid_state_type(self):
        state = deepcopy(self.state)
        state["status"] = "revoked"
        with self.assertRaisesRegex(ContractError, "invalid_lab_target_status"):
            LabStore.initialize(Path(self.tmp.name) / "bad.db", state, self.controls, AT)

    def test_never_overwrite_existing_db(self):
        with self.assertRaises(FileExistsError):
            LabStore.initialize(self.path, self.state, self.controls, AT)
        self.assertEqual(self.state_now(), self.state)

    def test_idempotency_across_reopen(self):
        first = self.execute()
        self.store = LabStore(self.path)
        second = self.execute(at=LATER)
        self.assertEqual(second["receipt"], first["receipt"])
        self.assertTrue(second["replayed"])
        self.assertEqual(len(self.mutations()), 1)
        self.assertEqual(self.state_now()["revision"], 1)

    def test_concurrent_same_request_applies_once(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: LabStore(self.path).execute(
                self.low, self.context, self.policy, self.low_snapshot, self.profile, AT, self.expected), range(2)))
        self.assertEqual([r["status"] for r in results], ["verified", "verified"])
        self.assertEqual(sum(r["replayed"] for r in results), 1)
        self.assertEqual(len(self.mutations()), 1)

    def test_concurrent_distinct_requests_cannot_reuse_old_state(self):
        second = deepcopy(self.low)
        second["proposal_id"] = "lab-second-proposal"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda proposal: LabStore(self.path).execute(
                proposal, self.context, self.policy, self.low_snapshot, self.profile, AT, self.expected),
                [self.low, second]))
        self.assertEqual(sorted(r["status"] for r in results), ["deny", "verified"])
        self.assertEqual(len(self.mutations()), 1)

    def test_changed_request_same_id_denied(self):
        self.execute()
        self.low["expires_at"] = "2026-12-25T12:04:00Z"
        self.denied(self.execute(at=LATER), "lab_idempotency_conflict")
        self.assertEqual(len(self.mutations()), 1)

    def test_expected_state_is_compare_and_swap_precondition(self):
        self.execute()
        self.low["proposal_id"] = "lab-second-proposal"
        self.denied(self.execute(at=LATER), "lab_expected_state_changed")
        self.assertEqual(len(self.mutations()), 1)

    def test_new_proposal_already_tagged_is_no_change(self):
        self.execute()
        self.low["proposal_id"] = "lab-second-proposal"
        r = self.execute(at=LATER, expected=digest(self.state_now()))
        self.assertEqual(r["status"], "no_change")
        self.assertEqual(r["receipt"]["before"], r["receipt"]["after"])
        self.assertEqual(len(self.mutations()), 1)

    def test_rate_limit_blocks_rollback_until_window_passes(self):
        self.change_controls(at=AT, max_mutations_per_minute=1)
        r = self.execute()
        a = self.rollback_approval(r["receipt"])
        self.denied(self.rollback(a), "lab_mutation_rate_limited")
        self.assertTrue(self.state_now()["review_tag"])
        later = "2026-12-25T12:01:30Z"
        self.assertEqual(self.rollback(a, later)["status"], "verified")

    def test_independent_readback_mismatch_and_no_further_actions(self):
        wrong = deepcopy(self.state)
        with patch.object(self.store, "_observe", return_value=wrong):
            r = self.execute()
        self.assertEqual(r["status"], "needs_review")
        self.assertEqual(r["receipt"]["verification"]["status"], "mismatch")
        self.assertTrue(self.state_now()["review_tag"])
        self.low["proposal_id"] = "lab-second-proposal"
        self.denied(self.execute(at=LATER, expected=digest(self.state_now())), "lab_unverified_operation")

    def test_readback_unavailable_never_success(self):
        with patch.object(self.store, "_observe", side_effect=sqlite3.OperationalError("offline")):
            r = self.execute()
        self.assertEqual(r["status"], "needs_review")
        self.assertEqual(r["receipt"]["verification"]["status"], "unavailable")
        self.assertEqual(len(self.mutations()), 1)

    def test_interrupted_after_commit_resumes_readback_without_remutation(self):
        with patch.object(self.store, "_verify", side_effect=RuntimeError("simulated process loss")):
            with self.assertRaises(RuntimeError):
                self.execute()
        self.store = LabStore(self.path)
        r = self.execute(at=LATER)
        self.assertTrue(r["replayed"])
        self.assertEqual(r["status"], "verified")
        self.assertEqual(len(self.mutations()), 1)

    def test_pending_readback_can_be_verified_during_stop(self):
        with patch.object(self.store, "_verify", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.execute()
        op = self.mutations()[0]["data"]["operation_id"]
        self.change_controls(stop=True)
        with self.assertRaisesRegex(ContractError, "lab_verifier_not_allowed"):
            self.store.verify_pending(op, "lab-imposter", LATER)
        r = self.store.verify_pending(op, self.controls["verifier_id"], LATER)
        self.assertEqual(r["status"], "verified")
        self.assertTrue(r["replayed"])
        self.assertEqual(len(self.mutations()), 1)
        self.assertTrue(self.store.audit()["controls"]["stop"])

    def test_documented_high_impact_rollback_fixture(self):
        self.assertEqual(self.high_execute()["status"], "approval_required")
        forward = self.high_execute(LATER, self.approval)
        self.assertEqual(forward["status"], "verified")
        approval = load_json(LAB / "synthetic-rollback-approval.json")
        r = self.rollback(approval, "2026-12-25T12:00:33Z", self.high_snapshot)
        self.assertEqual(r["status"], "verified")
        self.assertEqual(self.state_now()["status"], "active")

    def test_audit_capacity_fails_closed(self):
        # Bound the lab ledger during this test; no write may escape the journal.
        with patch("defense.response.MAX_EVENTS", 2):
            self.denied(self.execute(), "lab_audit_capacity_reached")
            self.assertEqual(self.state_now(), self.state)
            self.assertEqual(self.mutations(), [])

    def test_no_change_is_transactional_when_audit_full(self):
        self.execute()
        self.low["proposal_id"] = "lab-new-proposal"
        with patch("defense.response.MAX_EVENTS", 3):
            self.denied(self.execute(at=LATER, expected=digest(self.state_now())), "lab_audit_capacity_reached")
            self.assertEqual(len(self.mutations()), 1)
            self.assertEqual(self.state_now()["revision"], 1)

    def test_rollback_requires_separate_exact_approval(self):
        first = self.execute()
        approval = self.rollback_approval(first["receipt"])
        r = self.rollback(approval)
        self.assertEqual(r["status"], "verified")
        self.assertEqual(r["receipt"]["direction"], "rollback")
        self.assertEqual(r["receipt"]["original_operation_id"], first["receipt"]["operation_id"])
        self.assertEqual(self.state_now()["revision"], 2)
        self.assertFalse(self.state_now()["review_tag"])
        self.assertEqual(len(self.mutations()), 2)
        replay = self.rollback(approval, "2026-12-25T12:00:32Z")
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["receipt"], r["receipt"])
        self.assertEqual(len(self.mutations()), 2)

    def test_rollback_rejects_modified_receipt_or_state_binding(self):
        forward = self.execute()
        approval = self.rollback_approval(forward["receipt"])
        for field, reason in (("receipt_digest", "rollback_receipt_changed"), ("state_digest", "rollback_state_changed"),
                              ("controls_digest", "rollback_controls_changed"), ("review_digest", "rollback_review_changed")):
            with self.subTest(field=field):
                invalid = {**approval, field: "0" * 64}
                self.denied(self.rollback(invalid), reason)
        self.assertTrue(self.state_now()["review_tag"])

    def test_rollback_not_authorized_by_forward_approver_record(self):
        self.execute()
        with self.assertRaisesRegex(ContractError, "invalid_lab_rollback_approval"):
            self.rollback(self.approval)

    def test_rollback_reject_or_expiry(self):
        forward = self.execute()
        approval = self.rollback_approval(forward["receipt"])
        self.denied(self.rollback({**approval, "decision": "reject"}), "rollback_rejected")
        self.denied(self.rollback({**approval, "expires_at": LATER}), "invalid_or_expired_control_window")
        self.assertTrue(self.state_now()["review_tag"])

    def test_rollback_requester_and_unknown_approver_denied(self):
        forward = self.execute()
        a = self.rollback_approval(forward["receipt"])
        self.denied(self.rollback({**a, "approver_id": "lab-other-reviewer"}), "rollback_approver_not_allowed")
        self.context["requester_id"] = "lab-security-reviewer"
        self.policy["requesters"].append("lab-security-reviewer")
        a = self.rollback_approval(forward["receipt"])
        self.denied(self.rollback(a), "lab_roles_not_independent")

    def test_stop_blocks_rollback(self):
        forward = self.execute()
        self.change_controls(stop=True)
        self.denied(self.rollback(self.rollback_approval(forward["receipt"])), "emergency_stop")
        self.assertTrue(self.state_now()["review_tag"])

    def test_rollback_requires_reviewed_context(self):
        forward = self.execute()
        self.low_snapshot["coverage"] = "partial"
        self.denied(self.rollback(self.rollback_approval(forward["receipt"])), "rollback_context_requires_review")

    def test_rollback_protected_target_denied(self):
        forward = self.execute()
        self.low_snapshot["asset"]["protected"] = True
        self.denied(self.rollback(self.rollback_approval(forward["receipt"])), "rollback_context_requires_review")

    def test_rollback_new_policy_prohibition_denied(self):
        forward = self.execute()
        self.policy["prohibited_actions"] = ["tag_for_review"]
        self.denied(self.rollback(self.rollback_approval(forward["receipt"])), "rollback_policy_denied")

    def test_rollback_state_revision_changed_after_distinct_action(self):
        first = self.execute()
        self.high_snapshot = self.low_snapshot
        # Independently bind new high-impact approval to the current enterprise context.
        decision = evaluate_enterprise(self.high, self.context, self.policy, self.high_snapshot, self.profile, LATER)
        ap = deepcopy(self.approval)
        ap["context_digest"] = decision["effective_context_digest"]
        r = self.execute(self.high, self.high_snapshot, ap, LATER, digest(self.state_now()))
        self.assertEqual(r["status"], "verified")
        self.denied(self.rollback(self.rollback_approval(first["receipt"])), "rollback_state_changed")
        self.assertEqual(self.state_now()["status"], "isolated")

    def test_rollback_unverified_original_denied(self):
        with patch.object(self.store, "_observe", return_value=self.state):
            forward = self.execute()
        self.denied(self.rollback(self.rollback_approval(forward["receipt"])), "rollback_original_not_verified")

    def test_session_revocation_irreversible(self):
        state, controls, context, snapshot, proposal, policy = deepcopy(
            (self.state, self.controls, self.context, self.low_snapshot, self.high, self.policy))
        for item in (state["scope"], controls["scope"], context["finding"], context["target"], snapshot["scope"], proposal["action"]):
            item.update(target_type="identity_session", target_id="synthetic-session")
        snapshot["signals"] = []
        snapshot["exposures"] = []
        proposal["action"]["kind"] = "revoke_session"
        controls["allowed_actions"] = ["revoke_session"]
        store = LabStore.initialize(Path(self.tmp.name) / "session.db", state, controls, AT)
        base = evaluate_enterprise(proposal, context, policy, snapshot, self.profile, AT)
        approval = deepcopy(self.approval)
        approval.update(proposal_digest=digest(proposal), context_digest=base["effective_context_digest"], policy_digest=digest(policy))
        r = store.execute(proposal, context, policy, snapshot, self.profile, AT, digest(state), approval)
        self.assertEqual(r["status"], "verified")
        self.assertEqual(store.audit()["state"]["status"], "revoked")
        self.store, self.context, self.policy, self.low_snapshot = store, context, policy, snapshot
        self.denied(self.rollback(self.rollback_approval(r["receipt"])), "rollback_not_permitted")

    def test_audit_detects_event_edit(self):
        self.execute()
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE journal SET kind='forged' WHERE seq=2")
        with self.assertRaisesRegex(ContractError, "lab_audit_chain_invalid"):
            self.store.audit()

    def test_audit_detects_state_edit(self):
        self.execute()
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE state SET value=?", (json.dumps(self.state),))
        with self.assertRaisesRegex(ContractError, "lab_state_or_controls_tampered"):
            self.store.audit()

    def test_audit_detects_control_edit(self):
        with sqlite3.connect(self.path) as conn:
            bad = {**self.controls, "stop": True}
            conn.execute("UPDATE controls SET value=?", (json.dumps(bad),))
        with self.assertRaisesRegex(ContractError, "lab_state_or_controls_tampered"):
            self.execute()

    def test_audit_detects_receipt_edit(self):
        r = self.execute()["receipt"]
        r["verification"]["status"] = "mismatch"
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE operations SET value=?", (json.dumps(r),))
        with self.assertRaisesRegex(ContractError, "lab_receipt_tampered"):
            self.store.audit()

    def test_external_anchor_detects_tail_truncation_even_without_state_change(self):
        self.high_execute()  # only append denial/approval-required event
        anchor = self.store.audit()["anchor"]
        with sqlite3.connect(self.path) as conn:
            conn.execute("DELETE FROM journal WHERE seq=2")
        # The local chain cannot prove an unanchored suffix ever existed.
        self.assertEqual(self.store.audit()["anchor"]["sequence"], 1)
        with self.assertRaisesRegex(ContractError, "lab_audit_anchor_mismatch"):
            self.store.audit(anchor)

    def test_prior_anchor_remains_valid_after_append(self):
        first = self.store.audit()["anchor"]
        self.execute()
        self.assertGreater(self.store.audit(first)["anchor"]["sequence"], first["sequence"])

    def test_transaction_rolls_back_if_mutation_audit_fails(self):
        original = self.store._append
        def fail(conn, at, kind, data):
            if kind == "mutation":
                raise ContractError("injected_audit_failure")
            return original(conn, at, kind, data)
        with patch.object(self.store, "_append", side_effect=fail):
            self.denied(self.execute(), "injected_audit_failure")
        self.assertEqual(self.state_now(), self.state)
        self.assertFalse(self.mutations())

    def test_cli_fictional_example(self):
        def run(*args):
            p = subprocess.run([sys.executable, str(ROOT / "scripts/run_lab_response.py"), *map(str, args)],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            return json.loads(p.stdout)
        args = ["--db", self.path, "--at", AT, "--proposal", EXAMPLES / "low-impact-proposal.json",
                "--context", EXAMPLES / "context.json", "--policy", EXAMPLES / "policy.json",
                "--snapshot", LAB / "low-impact-snapshot.json", "--profile", ENT / "profile.json",
                "--expected-state-digest", self.expected]
        r = run("execute", *args)
        self.assertEqual(r["status"], "verified")
        self.assertEqual(run("audit", "--db", self.path)["state"]["revision"], 1)


if __name__ == "__main__":
    unittest.main()
