"""Contract, governance, and negative-path tests using only synthetic input."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator
from defense.engine import SCHEMA, ContractError, digest, evaluate, load_json, validate_record

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "defense" / "examples"
AT = "2026-12-25T12:00:30Z"


class DefenseTests(unittest.TestCase):
    def setUp(self):
        self.policy = load_json(EXAMPLES / "policy.json")
        self.context = load_json(EXAMPLES / "context.json")
        self.low = load_json(EXAMPLES / "low-impact-proposal.json")
        self.high = load_json(EXAMPLES / "high-impact-proposal.json")
        self.approval = load_json(EXAMPLES / "synthetic-high-impact-approval.json")

    def run_decision(self, proposal=None, approval=None, at=AT):
        result = evaluate(self.low if proposal is None else proposal, self.context, self.policy, at, approval)
        self.assertEqual(result["mode"], "simulation")
        self.assertEqual(result["execution"], {"status": "not_executed", "live_authorization": False})
        self.assertEqual(result["verification"]["status"], "not_performed")
        if result["decision"] not in {"auto_simulation", "approved_simulation"}:
            self.assertIsNone(result["plan"])
        else:
            self.assertEqual(result["plan"]["status"], "planned_not_executed")
        return result

    def bound_approval(self, proposal=None):
        approval = deepcopy(self.approval)
        approval.update(proposal_digest=digest(self.high if proposal is None else proposal),
                        context_digest=digest(self.context), policy_digest=digest(self.policy))
        return approval

    def assert_denied(self, reason, proposal=None, approval=None, at=AT):
        result = self.run_decision(proposal, approval, at)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["reason"], reason)
        return result

    def test_schema_is_valid_and_examples_conform(self):
        schema = json.loads(SCHEMA.read_text())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        for path in EXAMPLES.glob("*.json"):
            with self.subTest(path=path.name):
                validator.validate(load_json(path))

    def test_low_action_with_critical_threat_can_only_simulate(self):
        result = self.run_decision()
        self.assertEqual(result["decision"], "auto_simulation")
        self.assertEqual(result["risk"]["threat"]["band"], "critical")
        self.assertEqual(result["risk"]["action"]["band"], "low")
        self.assertEqual(result["risk"]["threat_factors"]["severity"], "critical")
        self.assertEqual(result["risk"]["action_factors"], {"floor_points": 10, "asset_points": 0, "privilege_points": 0})

    def test_high_action_requires_approval_even_if_policy_allows_auto(self):
        self.policy["allowed_actions"][2]["allow_auto_simulation"] = True
        result = self.run_decision(self.high)
        self.assertEqual(result["decision"], "approval_required")
        self.assertEqual(result["risk"]["action"]["band"], "high")

    def test_valid_independent_approval_is_simulation_only(self):
        result = self.run_decision(self.high, self.approval)
        self.assertEqual(result["decision"], "approved_simulation")
        self.assertEqual(result["approval"]["approver_id"], "lab-security-reviewer")

    def test_identity_session_revocation_has_high_impact_floor(self):
        self.high["action"]["kind"] = "revoke_session"
        for record in (self.high["action"], self.context["finding"], self.context["target"]):
            record["target_type"] = "identity_session"
        self.context["finding"]["severity"] = "low"
        self.policy["allowed_actions"][3]["allow_auto_simulation"] = True
        pending = self.run_decision(self.high)
        self.assertEqual(pending["decision"], "approval_required")
        self.assertEqual(pending["risk"]["threat"]["band"], "low")
        self.assertEqual(pending["risk"]["action"]["band"], "high")
        self.assertEqual(self.run_decision(self.high, self.bound_approval())["decision"], "approved_simulation")

    def test_result_schema_disallows_live_execution_and_denied_plans(self):
        result = self.run_decision()
        result["execution"]["live_authorization"] = True
        with self.assertRaisesRegex(ContractError, "^invalid_result$"):
            validate_record("result", result)
        result["execution"]["live_authorization"] = False
        result["decision"] = "deny"
        with self.assertRaisesRegex(ContractError, "^invalid_result$"):
            validate_record("result", result)

    def test_explicit_rejection_denies_even_low_risk(self):
        approval = self.bound_approval(self.low)
        approval["decision"] = "reject"
        self.assert_denied("approval_rejected", self.low, approval)

    def test_low_risk_auto_disabled_requires_approval(self):
        self.policy["allowed_actions"][1]["allow_auto_simulation"] = False
        self.assertEqual(self.run_decision()["decision"], "approval_required")

    def test_recommendation_has_no_plan(self):
        self.low["action"]["kind"] = "recommend_investigation"
        self.assertEqual(self.run_decision()["decision"], "recommend_only")

    def test_low_impact_on_critical_or_privileged_asset_requires_approval(self):
        for field, value in (("criticality", "critical"), ("privilege", "yes")):
            with self.subTest(field=field):
                original = self.context["target"][field]
                self.context["target"][field] = value
                self.assertEqual(self.run_decision()["decision"], "approval_required")
                self.context["target"][field] = original

    def test_policy_disabled_overrides_approval(self):
        self.policy["enabled"] = False
        self.assert_denied("policy_disabled", self.high, self.bound_approval())

    def test_duplicate_action_rules_denied(self):
        self.policy["allowed_actions"][3] = {"kind": "tag_for_review",
                                               "target_types": ["endpoint"],
                                               "allow_auto_simulation": False}
        self.assert_denied("duplicate_policy_action")

    def test_explicit_prohibition_overrides_allow_and_approval(self):
        self.policy["prohibited_actions"] = ["isolate_endpoint"]
        self.assert_denied("prohibited_action", self.high, self.bound_approval())

    def test_action_not_allowlisted(self):
        self.policy["allowed_actions"].pop(2)
        self.assert_denied("action_not_allowlisted", self.high, self.bound_approval())

    def test_unsupported_action(self):
        self.low["action"]["kind"] = "arbitrary_action"
        self.assert_denied("unsupported_action")

    def test_hard_target_type_constraint_cannot_be_overridden(self):
        self.policy["allowed_actions"][2]["target_types"].append("identity_session")
        for record in (self.high["action"], self.context["finding"], self.context["target"]):
            record["target_type"] = "identity_session"
        self.assert_denied("target_type_not_allowed", self.high, self.bound_approval())

    def test_protected_target_cannot_be_approved(self):
        self.context["target"]["protected"] = True
        self.assert_denied("protected_target", self.high, self.bound_approval())

    def test_unknown_context_is_denied(self):
        for field in ("criticality", "privilege", "state"):
            with self.subTest(field=field):
                original = self.context["target"][field]
                self.context["target"][field] = "unknown"
                self.assert_denied("unknown_target_context")
                self.context["target"][field] = original

    def test_inactive_target_is_denied(self):
        self.context["target"]["state"] = "inactive"
        self.assert_denied("inactive_target")

    def test_low_confidence_denied_with_approval(self):
        self.context["finding"]["confidence"] = 59
        self.assert_denied("insufficient_confidence", self.high, self.bound_approval())

    def test_stale_or_future_context_is_denied(self):
        for record, key, stale, future in (
            (self.context, "captured_at", "2026-12-25T11:54:00Z", "2026-12-25T12:00:31Z"),
            (self.context["finding"], "observed_at", "2026-12-25T11:54:00Z", "2026-12-25T12:00:11Z"),
            (self.context["target"], "observed_at", "2026-12-25T11:54:00Z", "2026-12-25T12:00:11Z"),
        ):
            original = record[key]
            for value in (stale, future):
                with self.subTest(key=key, value=value):
                    record[key] = value
                    self.assert_denied("stale_or_future_context")
            record[key] = original

    def test_context_cannot_claim_later_finding_before_proposal(self):
        self.context["captured_at"] = "2026-12-25T12:00:20Z"
        self.context["finding"]["observed_at"] = "2026-12-25T12:00:11Z"
        self.assert_denied("stale_or_future_context")

    def test_proposal_expiry_is_exclusive(self):
        self.assert_denied("expired_proposal", at=self.low["expires_at"])

    def test_proposal_from_future_is_denied(self):
        self.low["issued_at"] = "2026-12-25T12:00:31Z"
        self.assert_denied("proposal_from_future")

    def test_invalid_proposal_ttl_denied(self):
        self.low["expires_at"] = "2026-12-25T13:00:00Z"
        self.assert_denied("invalid_proposal_window")

    def test_requester_must_match_separate_context(self):
        self.low["requester_id"] = "fake-requester"
        self.assert_denied("requester_mismatch")

    def test_requester_must_be_allowed(self):
        self.policy["requesters"] = ["other-requester"]
        self.assert_denied("requester_not_allowed")

    def test_tenant_not_allowed(self):
        self.policy["allowed_tenants"] = ["other-tenant"]
        self.assert_denied("tenant_not_allowed")

    def test_cross_target_or_cross_tenant_finding_never_exposes_evidence(self):
        for field in ("target_id", "tenant_id"):
            with self.subTest(field=field):
                original = self.context["finding"][field]
                self.context["finding"][field] = "other-scope"
                result = self.assert_denied("finding_mismatch")
                self.assertEqual(result["evidence_ids"], [])
                self.context["finding"][field] = original

    def test_finding_id_must_match(self):
        self.low["finding_id"] = "other-finding"
        self.assert_denied("finding_mismatch")

    def test_target_context_must_match(self):
        self.context["target"]["target_id"] = "other-host"
        self.assert_denied("target_mismatch")

    def test_approval_rejects_changed_proposal(self):
        self.high["proposal_id"] = "new-proposal"
        self.assert_denied("approval_binding_mismatch", self.high, self.approval)

    def test_approval_rejects_changed_action_and_scope(self):
        self.high["action"]["kind"] = "tag_for_review"
        self.assert_denied("approval_binding_mismatch", self.high, self.approval)
        self.high["action"]["kind"] = "isolate_endpoint"
        for record in (self.high["action"], self.context["finding"], self.context["target"]):
            record["target_id"] = "other-target"
        self.assert_denied("approval_binding_mismatch", self.high, self.approval)

    def test_approval_rejects_updated_policy_even_same_version(self):
        self.policy["min_confidence"] = 61
        self.assert_denied("approval_binding_mismatch", self.high, self.approval)

    def test_approval_rejects_updated_context(self):
        self.context["finding"]["confidence"] = 91
        self.assert_denied("approval_binding_mismatch", self.high, self.approval)

    def test_self_approval_denied_even_if_identity_is_on_approver_list(self):
        self.policy["approvers"].append(self.high["requester_id"])
        approval = self.bound_approval()
        approval["approver_id"] = self.high["requester_id"]
        self.assert_denied("approval_not_independent", self.high, approval)

    def test_unauthorized_approver_denied(self):
        self.approval["approver_id"] = "unauthorized-human"
        self.assert_denied("approver_not_allowed", self.high, self.approval)

    def test_approval_expiry_is_exclusive(self):
        self.approval["expires_at"] = AT
        self.assert_denied("approval_invalid_window", self.high, self.approval)

    def test_future_and_predated_approval_denied(self):
        for value in ("2026-12-25T12:00:31Z", "2026-12-25T12:00:09Z"):
            with self.subTest(value=value):
                self.approval["decided_at"] = value
                self.assert_denied("approval_invalid_window", self.high, self.approval)

    def test_approval_must_not_outlive_proposal_or_policy_ttl(self):
        self.approval["expires_at"] = "2026-12-25T12:05:01Z"
        self.assert_denied("approval_invalid_window", self.high, self.approval)
        self.approval["expires_at"] = "2026-12-25T12:04:00Z"
        self.policy["max_approval_ttl_seconds"] = 10
        self.assert_denied("approval_invalid_window", self.high, self.bound_approval())

    def test_untrusted_request_cannot_supply_approval_policy_or_risk_override(self):
        for key, value in (("approval", self.approval), ("risk", 0), ("policy", self.policy)):
            with self.subTest(key=key):
                proposal = {**self.high, key: value}
                with self.assertRaisesRegex(ContractError, "^invalid_proposal$"):
                    self.run_decision(proposal)

    def test_wildcards_and_arbitrary_parameters_rejected(self):
        self.low["action"]["target_id"] = "*"
        with self.assertRaisesRegex(ContractError, "^invalid_proposal$"):
            self.run_decision()
        self.low["action"]["target_id"] = "synthetic-host-01"
        self.low["action"]["parameters"] = {"command": "not-an-action"}
        with self.assertRaisesRegex(ContractError, "^invalid_proposal$"):
            self.run_decision()

    def test_unknown_config_fields_and_non_simulation_mode_rejected(self):
        self.policy["mode"] = "live"
        with self.assertRaisesRegex(ContractError, "^invalid_policy$"):
            self.run_decision()
        self.policy["mode"] = "simulation"
        self.policy["unexpected"] = True
        with self.assertRaisesRegex(ContractError, "^invalid_policy$"):
            self.run_decision()

    def test_invalid_types_empty_evidence_and_missing_fields_rejected(self):
        for confidence in (True, 90.0, 999, "90"):
            with self.subTest(confidence=confidence):
                self.context["finding"]["confidence"] = confidence
                with self.assertRaisesRegex(ContractError, "^invalid_context$"):
                    self.run_decision()
        self.context["finding"]["confidence"] = 90
        self.context["finding"]["evidence_ids"] = []
        with self.assertRaisesRegex(ContractError, "^invalid_context$"):
            self.run_decision()
        self.context["finding"]["evidence_ids"] = ["fixture"]
        del self.context["finding"]["confidence"]
        with self.assertRaisesRegex(ContractError, "^invalid_context$"):
            self.run_decision()

    def test_malformed_approval_and_bad_time_fail_closed(self):
        with self.assertRaisesRegex(ContractError, "^invalid_approval$"):
            self.run_decision(self.high, {})
        with self.assertRaisesRegex(ContractError, "^invalid_evaluation_time$"):
            self.run_decision(at="not-a-time")

    def test_duplicate_json_keys_and_nonfinite_numbers_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for raw, reason in (('{"enabled":true,"enabled":false}', "duplicate_json_key"),
                                ('{"confidence":NaN}', "nonfinite_json_number"),
                                ('{"confidence":1e999}', "noninteger_json_number"),
                                ('{"confidence":90.0}', "noninteger_json_number"),
                                ('not-json', "invalid_json")):
                with self.subTest(raw=raw):
                    path.write_text(raw)
                    with self.assertRaisesRegex(ContractError, "^" + reason + "$"):
                        load_json(path)

    def test_oversize_input_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            path.write_bytes(b" " * (256 * 1024 + 1))
            with self.assertRaisesRegex(ContractError, "^input_too_large$"):
                load_json(path)

    def test_deterministic_decision_and_digest(self):
        first = self.run_decision()
        second = self.run_decision()
        self.assertEqual(first, second)
        reversed_policy_keys = dict(reversed(list(self.policy.items())))
        self.assertEqual(digest(self.policy), digest(reversed_policy_keys))


class CLITests(unittest.TestCase):
    def command(self, name, approval=None):
        args = [sys.executable, str(ROOT / "scripts/run_defense_simulation.py"),
                "--proposal", str(EXAMPLES / name), "--context", str(EXAMPLES / "context.json"),
                "--policy", str(EXAMPLES / "policy.json"), "--at", AT]
        if approval is not None:
            args += ["--approval", str(approval)]
        return subprocess.run(args, text=True, capture_output=True, check=False)

    def test_cli_high_impact_without_approval(self):
        cp = self.command("high-impact-proposal.json")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(json.loads(cp.stdout)["decision"], "approval_required")

    def test_cli_approved_high_impact_simulation(self):
        cp = self.command("high-impact-proposal.json", EXAMPLES / "synthetic-high-impact-approval.json")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(json.loads(cp.stdout)["decision"], "approved_simulation")

    def test_cli_malformed_approval_no_plan_or_sensitive_echo(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "approval.json"
            for raw in ("null", '{"secret":"do-not-echo"}'):
                path.write_text(raw)
                cp = self.command("low-impact-proposal.json", path)
                self.assertEqual(cp.returncode, 2)
                self.assertEqual(cp.stdout, "")
                self.assertNotIn("do-not-echo", cp.stderr)


if __name__ == "__main__":
    unittest.main()
