"""Synthetic enterprise exposure triage and decision regressions."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from jsonschema import Draft202012Validator
from defense.engine import ContractError, digest, load_json
from defense.enterprise import SCHEMA, evaluate_enterprise, triage, validate_enterprise

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "defense/enterprise_examples"
BASE = ROOT / "defense/examples"
AT = "2026-12-25T12:00:30Z"


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = load_json(EXAMPLES / "snapshot.json")
        self.profile = load_json(EXAMPLES / "profile.json")
        self.low = load_json(BASE / "low-impact-proposal.json")
        self.high = load_json(BASE / "high-impact-proposal.json")
        self.context = load_json(BASE / "context.json")
        self.policy = load_json(BASE / "policy.json")
        self.approval = load_json(EXAMPLES / "synthetic-enterprise-approval.json")
        self.zero, self.known = self.snapshot["exposures"]

    def triage(self):
        r = triage(self.snapshot, self.profile, AT)
        self.assertEqual(r["execution"], {"status": "not_executed", "live_authorization": False})
        return r

    def decision(self, proposal=None, approval=None):
        result = evaluate_enterprise(self.low if proposal is None else proposal,
                                     self.context, self.policy, self.snapshot, self.profile, AT, approval)
        self.assertEqual(result["execution"], {"status": "not_executed", "live_authorization": False})
        trace = result["defense_decision"]
        if trace:
            self.assertEqual(trace["execution"], result["execution"])
            self.assertEqual(trace["verification"]["status"], "not_performed")
            self.assertEqual(trace["decision"], result["decision"])
            if result["decision"] not in {"auto_simulation", "approved_simulation"}:
                self.assertIsNone(trace["plan"])
        return result

    def review(self, reason, *, suppress_assessments=True):
        r = self.triage()
        self.assertEqual(r["status"], "review_required")
        self.assertIn(reason, r["review_reasons"])
        if suppress_assessments:
            self.assertEqual(r["exposure_assessments"], [])
            self.assertIsNone(r["max_exposure_score"])
        decision = self.decision()
        self.assertEqual(decision["decision"], "deny")
        self.assertEqual(decision["reason"], "enterprise_review_required")
        self.assertIsNone(decision["defense_decision"])
        return r

    def row(self, exposure_id):
        r = self.triage()
        return next(a for a in r["exposure_assessments"] if a["exposure_id"] == exposure_id)

    def fresh_approval(self, proposal):
        r = self.decision(proposal)
        approval = deepcopy(self.approval)
        approval["proposal_digest"] = digest(proposal)
        approval["context_digest"] = r["effective_context_digest"]
        approval["policy_digest"] = digest(self.policy)
        return approval

    def test_schema_and_examples(self):
        schema = json.loads(SCHEMA.read_text())
        Draft202012Validator.check_schema(schema)
        validate_enterprise("snapshot", self.snapshot)
        validate_enterprise("profile", self.profile)
        validate_enterprise("triage", self.triage())
        validate_enterprise("decision", self.decision())

    def test_standalone_zero_day_without_cve_cvss_epss_or_patch(self):
        row = self.row(self.zero["exposure_id"])
        self.assertEqual(row["classification"], "suspected_zero_day")
        self.assertIsNone(row["cve_id"])
        self.assertIsNone(row["disclosure_age_days"])
        self.assertIsNone(row["intel"]["epss"])
        self.assertEqual(row["factors"]["zero_day_floor"], 80)
        self.assertGreaterEqual(row["score"], 80)
        self.assertIn("review_compensating_controls", row["recommendations"])
        self.assertIn("investigate_behavior", row["recommendations"])
        self.assertIn("monitor_for_advisory", row["recommendations"])

    def test_unassigned_suspected_zero_day_not_confirmed_by_behavior(self):
        self.zero["exploitation_status"] = "unknown"
        self.zero["exploitation_evidence"] = None
        row = self.row(self.zero["exposure_id"])
        self.assertEqual(row["exploitation_status"], "unknown")
        self.assertEqual(row["classification"], "suspected_zero_day")
        self.assertIsNone(row["cve_id"])
        self.assertEqual(row["factors"]["exploit_floor"], 0)
        self.assertIn("investigate_behavior", row["recommendations"])

    def test_known_n_day_kev_prioritized_with_patch_recommendation(self):
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["factors"]["kev_floor"], 85)
        self.assertEqual(row["intel"]["cvss"]["base_tenths"], 72)
        self.assertEqual(row["intel"]["epss"]["probability_basis_points"], 3000)
        self.assertEqual(row["disclosure_age_days"], 30)
        self.assertIn("prioritize_patch_validation", row["recommendations"])
        self.assertIn("escalate_incident_review", row["recommendations"])

    def test_cve_assignment_does_not_require_available_patch(self):
        self.known["patch_status"] = "unavailable"
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["classification"], "known_vulnerability")
        self.assertIn("review_compensating_controls", row["recommendations"])
        self.assertNotIn("prioritize_patch_validation", row["recommendations"])

    def test_suspected_zero_day_may_have_assigned_cve(self):
        self.zero["cve_id"] = "CVE-2099-0002"
        row = self.row(self.zero["exposure_id"])
        self.assertEqual(row["classification"], "suspected_zero_day")
        self.assertEqual(row["cve_id"], "CVE-2099-0002")

    def test_zero_day_to_disclosed_n_day_preserves_exposure_id_and_rebinds_approval(self):
        original_id = self.zero["exposure_id"]
        self.zero.update(classification="known_vulnerability", cve_id="CVE-2099-0002",
                         advisory_id="synthetic-new-advisory", disclosed_at="2026-12-25T12:00:00Z",
                         patch_status="available")
        row = self.row(original_id)
        self.assertEqual(row["exposure_id"], original_id)
        self.assertEqual(row["disclosure_age_days"], 0)
        self.assertGreaterEqual(row["score"], 95)
        self.assertIn("prioritize_patch_validation", row["recommendations"])
        self.assertEqual(self.decision(self.high, self.approval)["defense_decision"]["reason"],
                         "approval_binding_mismatch")

    def test_known_advisory_without_cve_supported(self):
        self.known.update(cve_id=None, epss=None, kev=None)
        self.known["cvss"].update(reference_type="advisory", reference_id=self.known["advisory_id"])
        row = self.row(self.known["exposure_id"])
        self.assertIsNone(row["cve_id"])
        self.assertEqual(row["factors"]["cvss_points"], 72)

    def test_cve_feeds_missing_not_zero_or_no_exploitation(self):
        self.known.update(kev=None, epss=None, cvss=None,
                          exploitation_status="unknown", exploitation_evidence=None)
        row = self.row(self.known["exposure_id"])
        self.assertIsNone(row["intel"]["cvss"])
        self.assertIsNone(row["intel"]["epss"])
        self.assertIsNone(row["intel"]["kev"])
        self.assertGreaterEqual(row["score"], 40)
        self.assertIn("no_epss", row["gaps"])

    def test_explicit_zero_epss_distinguished_from_unavailable(self):
        self.known["epss"]["probability_basis_points"] = 0
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["intel"]["epss"]["probability_basis_points"], 0)
        self.assertNotIn("no_epss", row["gaps"])

    def test_not_listed_kev_does_not_cancel_observed_exploitation(self):
        self.known["kev"]["status"] = "not_listed"
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["factors"]["kev_floor"], 0)
        self.assertEqual(row["factors"]["exploit_floor"], 85)
        self.assertGreaterEqual(row["score"], 85)

    def test_kev_overrides_conflicting_no_known_exploitation_claim(self):
        self.known.update(exploitation_status="no_known_exploitation", exploitation_evidence=None)
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["factors"]["kev_floor"], 85)
        self.assertIn("conflicting_exploitation_status", row["gaps"])
        self.assertIn("review_intelligence_conflict", row["recommendations"])
        self.review("conflicting_intelligence", suppress_assessments=False)

    def test_low_epss_cannot_reduce_kev_priority(self):
        self.known["epss"]["probability_basis_points"] = 1
        row = self.row(self.known["exposure_id"])
        self.assertGreaterEqual(row["score"], 85)

    def test_not_affected_is_not_scored_even_when_kev_listed(self):
        self.known["applicability"] = "not_affected"
        row = self.row(self.known["exposure_id"])
        self.assertIsNone(row["score"])
        self.assertIsNone(row["band"])
        self.assertIsNone(row["factors"])

    def test_applied_patch_cannot_claim_fixed_if_still_affected(self):
        before = self.row(self.known["exposure_id"])["score"]
        self.known["patch_status"] = "applied"
        row = self.row(self.known["exposure_id"])
        self.assertEqual(row["score"], before)
        self.assertIn("patch_requires_verification", row["gaps"])
        self.assertIn("verify_patch_effectiveness", row["recommendations"])

    def test_mitigation_status_does_not_silently_lower_risk(self):
        before = self.row(self.zero["exposure_id"])["score"]
        self.zero["mitigation_status"] = "verified"
        self.assertEqual(self.row(self.zero["exposure_id"])["score"], before)

    def test_empty_reviewed_inventory_not_assumed_zero_risk(self):
        self.snapshot["exposures"] = []
        r = self.triage()
        self.assertEqual(r["status"], "assessed")
        self.assertIsNone(r["max_exposure_score"])
        self.assertEqual(r["exposure_assessments"], [])

    def test_partial_or_unknown_coverage_blocks_simulation(self):
        for value in ("partial", "unknown"):
            with self.subTest(coverage=value):
                self.snapshot["coverage"] = value
                r = self.review("coverage_incomplete", suppress_assessments=False)
                self.assertEqual(len(r["exposure_assessments"]), 2)

    def test_unknown_applicability_requires_review_not_zero(self):
        self.zero["applicability"] = "unknown"
        r = self.review("unknown_applicability", suppress_assessments=False)
        row = next(a for a in r["exposure_assessments"] if a["exposure_id"] == self.zero["exposure_id"])
        self.assertIsNone(row["score"])
        self.assertIn("verify_affected_component", row["recommendations"])

    def test_conflicting_local_exploitation_and_not_affected_review(self):
        self.zero["applicability"] = "not_affected"
        r = self.review("conflicting_applicability", suppress_assessments=False)
        self.assertIn("escalate_incident_review", r["recommendations"])

    def test_out_of_scope_signal_rejected(self):
        self.snapshot["signals"][0]["scope"]["target_id"] = "other-target"
        self.review("scope_mismatch")

    def test_out_of_scope_exposure_rejected(self):
        self.known["scope"]["tenant_id"] = "other-tenant"
        self.review("scope_mismatch")

    def test_snapshot_out_of_scope_proposal_rejected_without_output(self):
        self.snapshot["scope"]["tenant_id"] = "other-tenant"
        with self.assertRaisesRegex(ContractError, "^enterprise_scope_mismatch$"):
            self.decision()

    def test_duplicate_signal_id_rejected(self):
        self.snapshot["signals"][1]["signal_id"] = self.snapshot["signals"][0]["signal_id"]
        self.review("duplicate_signal_or_evidence")

    def test_duplicate_signal_evidence_not_counted_as_independent(self):
        self.snapshot["signals"][1]["provenance"]["evidence_id"] = self.snapshot["signals"][0]["provenance"]["evidence_id"]
        self.review("duplicate_signal_or_evidence")

    def test_duplicate_component_cve_even_new_exposure_id_rejected(self):
        other = deepcopy(self.known)
        other["exposure_id"] = "duplicate-cve"
        self.snapshot["exposures"].append(other)
        self.review("duplicate_exposure_or_component_vulnerability")

    def test_duplicate_component_advisory_even_new_cve_rejected(self):
        other = deepcopy(self.known)
        other["exposure_id"] = "duplicate-advisory"
        other["cve_id"] = "CVE-2099-0002"
        self.snapshot["exposures"].append(other)
        self.review("duplicate_exposure_or_component_vulnerability")

    def test_each_intel_record_must_match_the_exact_cve(self):
        for kind, key in (("cvss", "reference_id"), ("epss", "cve_id"), ("kev", "cve_id")):
            with self.subTest(kind=kind):
                original = self.known[kind][key]
                self.known[kind][key] = "CVE-2099-0002"
                self.review("intelligence_identity_mismatch")
                self.known[kind][key] = original

    def test_source_allowlists_apply_to_every_kind(self):
        for record in (self.snapshot["asset"], self.snapshot["signals"][0],
                       self.zero, self.known["cvss"], self.known["epss"], self.known["kev"]):
            with self.subTest(record=record["provenance"]["source_id"]):
                original = record["provenance"]["source_id"]
                record["provenance"]["source_id"] = "untrusted-source"
                self.review("source_not_allowlisted")
                record["provenance"]["source_id"] = original
        self.zero["exploitation_evidence"]["source_id"] = "untrusted-source"
        self.review("source_not_allowlisted")

    def test_stale_snapshot_is_rejected(self):
        self.snapshot["captured_at"] = "2026-12-25T11:50:00Z"
        self.review("snapshot_stale_or_future")

    def test_future_snapshot_rejected(self):
        self.snapshot["captured_at"] = "2026-12-25T12:00:31Z"
        self.review("snapshot_stale_or_future")

    def test_future_or_stale_all_source_records_rejected(self):
        for record, reason, stale in (
            (self.snapshot["asset"]["provenance"], "inventory_stale_or_future", "2026-12-23T12:00:00Z"),
            (self.snapshot["signals"][0]["provenance"], "signal_stale_or_future", "2026-12-25T11:50:00Z"),
            (self.known["provenance"], "exposure_stale_or_future", "2026-12-23T12:00:00Z"),
            (self.zero["exploitation_evidence"], "exposure_stale_or_future", "2026-12-23T12:00:00Z"),
            (self.known["epss"]["provenance"], "intelligence_stale_or_future", "2026-12-22T12:00:00Z"),
        ):
            original = record["observed_at"]
            for value in (stale, "2026-12-25T12:00:11Z"):
                with self.subTest(reason=reason, value=value):
                    record["observed_at"] = value
                    self.review(reason)
            record["observed_at"] = original

    def test_future_disclosure_rejected(self):
        self.known["disclosed_at"] = "2026-12-25T13:00:00Z"
        self.review("future_disclosure")

    def test_unknown_inventory_blocks(self):
        for field in ("criticality", "identity_privilege", "dependency_impact", "network_exposure"):
            with self.subTest(field=field):
                original = self.snapshot["asset"][field]
                self.snapshot["asset"][field] = "unknown"
                self.review("unknown_inventory")
                self.snapshot["asset"][field] = original

    def test_risk_decouples_threat_and_action_and_raises_dependency_impact(self):
        result = self.decision()
        self.assertEqual(result["decision"], "approval_required")
        self.assertEqual(result["risk"]["effective_criticality"], "high")
        self.assertEqual(result["risk"]["effective_action_score"], 40)
        self.assertGreaterEqual(result["risk"]["enterprise_priority_score"], 90)
        self.assertEqual(result["risk"]["correlation_points"], 10)

    def test_high_exposure_priority_does_not_authorize_high_impact(self):
        result = self.decision(self.high)
        self.assertEqual(result["decision"], "approval_required")
        self.assertEqual(result["risk"]["enterprise_priority_band"], "critical")
        self.assertIsNone(result["defense_decision"]["plan"])

    def test_vulnerability_urgency_does_not_raise_action_impact_artificially(self):
        self.snapshot["asset"].update(criticality="low", dependency_impact="low")
        result = self.decision()
        self.assertEqual(result["decision"], "auto_simulation")
        self.assertEqual(result["risk"]["effective_action_score"], 10)
        self.assertEqual(result["risk"]["enterprise_priority_band"], "critical")

    def test_inventory_never_downgrades_base_criticality_or_privilege(self):
        self.context["target"].update(criticality="critical", privilege="yes")
        self.snapshot["asset"].update(criticality="low", dependency_impact="low", identity_privilege="no")
        result = self.decision()
        self.assertEqual(result["risk"]["effective_criticality"], "critical")
        self.assertEqual(result["risk"]["effective_privilege"], "yes")
        self.assertEqual(result["decision"], "approval_required")

    def test_privilege_escalation_independently_increases_action_impact(self):
        self.snapshot["asset"].update(criticality="low", dependency_impact="low", identity_privilege="yes")
        result = self.decision()
        self.assertEqual(result["risk"]["effective_privilege"], "yes")
        self.assertEqual(result["risk"]["effective_action_score"], 40)
        self.assertEqual(result["decision"], "approval_required")

    def test_enterprise_protected_target_denies_even_with_bound_approval(self):
        self.snapshot["asset"]["protected"] = True
        approval = self.fresh_approval(self.high)
        result = self.decision(self.high, approval)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["defense_decision"]["reason"], "protected_target")

    def test_base_denial_not_overridden_and_exposure_details_not_echoed(self):
        self.policy["enabled"] = False
        result = self.decision(self.high, self.approval)
        self.assertEqual(result["reason"], "base_policy_denied")
        self.assertEqual(result["decision"], "deny")
        self.assertIsNone(result["triage"])
        self.assertIsNone(result["effective_context_digest"])
        self.assertEqual(result["defense_decision"]["reason"], "policy_disabled")

    def test_unauthorized_requester_cannot_receive_enterprise_triage(self):
        self.policy["requesters"] = ["another-requester"]
        result = self.decision()
        self.assertEqual(result["decision"], "deny")
        self.assertIsNone(result["triage"])

    def test_independent_signal_sources_not_event_count(self):
        self.snapshot["signals"][1]["provenance"]["source_id"] = self.snapshot["signals"][0]["provenance"]["source_id"]
        result = self.decision()
        self.assertEqual(len(result["risk"]["distinct_signal_sources"]), 1)
        self.assertEqual(result["risk"]["correlation_points"], 0)

    def test_base_and_exposure_evidence_not_double_counted(self):
        self.snapshot["signals"][0]["provenance"]["evidence_id"] = self.context["finding"]["evidence_ids"][0]
        self.snapshot["signals"][1]["provenance"]["evidence_id"] = self.zero["exploitation_evidence"]["evidence_id"]
        result = self.decision()
        self.assertEqual(result["risk"]["correlated_signal_ids"], [])
        self.assertEqual(result["risk"]["correlation_points"], 0)

    def test_inventory_evidence_not_counted_as_independent_behavior(self):
        self.snapshot["signals"][0]["provenance"]["evidence_id"] = self.snapshot["asset"]["provenance"]["evidence_id"]
        result = self.decision()
        self.assertEqual(result["risk"]["correlation_points"], 0)
        self.assertEqual(result["risk"]["correlated_signal_ids"], ["signal-02"])

    def test_low_confidence_and_exposure_only_signal_not_promoted(self):
        self.snapshot["signals"][0]["confidence"] = 69
        self.snapshot["signals"][1]["category"] = "exposure_observation"
        self.assertEqual(self.decision()["risk"]["correlation_points"], 0)

    def test_valid_enriched_approval_simulates_and_legacy_approval_denied(self):
        result = self.decision(self.high, self.approval)
        self.assertEqual(result["decision"], "approved_simulation")
        legacy = load_json(BASE / "synthetic-high-impact-approval.json")
        result = self.decision(self.high, legacy)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["defense_decision"]["reason"], "approval_binding_mismatch")

    def test_changed_snapshot_or_risk_profile_invalidates_approval(self):
        self.snapshot["exposures"][1]["epss"]["probability_basis_points"] += 1
        result = self.decision(self.high, self.approval)
        self.assertEqual(result["defense_decision"]["reason"], "approval_binding_mismatch")
        self.snapshot["exposures"][1]["epss"]["probability_basis_points"] -= 1
        self.profile["min_signal_confidence"] += 1
        result = self.decision(self.high, self.approval)
        self.assertEqual(result["defense_decision"]["reason"], "approval_binding_mismatch")

    def test_context_mutation_cannot_bypass_base_prohibition(self):
        self.policy["prohibited_actions"] = ["isolate_endpoint"]
        result = self.decision(self.high, self.approval)
        self.assertEqual(result["decision"], "deny")
        self.assertEqual(result["defense_decision"]["reason"], "prohibited_action")
        self.assertIsNone(result["triage"])

    def test_invalid_exposure_contract_fails_closed(self):
        for key, value in (("cve_id", "not-a-cve"), ("exploitation_evidence", None)):
            with self.subTest(key=key):
                old = self.known[key]
                self.known[key] = value
                with self.assertRaisesRegex(ContractError, "^invalid_enterprise_snapshot$"):
                    self.triage()
                self.known[key] = old

    def test_unassigned_exposure_cannot_claim_epss_or_kev(self):
        self.zero["epss"] = deepcopy(self.known["epss"])
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_snapshot$"):
            self.triage()

    def test_missing_known_advisory_and_cve_rejected(self):
        self.known.update(cve_id=None, advisory_id=None, cvss=None, epss=None, kev=None)
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_snapshot$"):
            self.triage()

    def test_numeric_range_and_non_integer_risk_data_rejected(self):
        for value in (True, 72.0, -1, 101):
            with self.subTest(value=value):
                self.known["cvss"]["base_tenths"] = value
                with self.assertRaisesRegex(ContractError, "^invalid_enterprise_snapshot$"):
                    self.triage()

    def test_no_live_mode_or_embedded_policy_override(self):
        self.profile["mode"] = "live"
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_profile$"):
            self.triage()
        self.profile["mode"] = "simulation"
        self.snapshot["approval"] = self.approval
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_snapshot$"):
            self.triage()

    def test_deterministic_results_and_no_mutation(self):
        original = deepcopy((self.context, self.snapshot, self.profile, self.policy))
        self.assertEqual(self.decision(), self.decision())
        self.assertEqual((self.context, self.snapshot, self.profile, self.policy), original)

    def test_decision_schema_rejects_inconsistent_embedded_plan_or_missing_trace(self):
        result = self.decision(self.high, self.approval)
        result["decision"] = "deny"
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_decision$"):
            validate_enterprise("decision", result)
        result["decision"] = "approved_simulation"
        result["defense_decision"] = None
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_decision$"):
            validate_enterprise("decision", result)

    def test_decision_schema_rejects_live_execution(self):
        result = self.decision()
        result["execution"]["live_authorization"] = True
        with self.assertRaisesRegex(ContractError, "^invalid_enterprise_decision$"):
            validate_enterprise("decision", result)


class EnterpriseCLITests(unittest.TestCase):
    def command(self, mode, approval=None):
        args = [sys.executable, str(ROOT / "scripts/run_enterprise_risk.py"), mode,
                "--snapshot", str(EXAMPLES / "snapshot.json"), "--profile", str(EXAMPLES / "profile.json"),
                "--at", AT]
        if mode == "decide":
            args += ["--proposal", str(BASE / "high-impact-proposal.json"),
                     "--context", str(BASE / "context.json"), "--policy", str(BASE / "policy.json")]
        if approval is not None:
            args += ["--approval", str(approval)]
        return subprocess.run(args, text=True, capture_output=True, check=False)

    def test_proactive_triage_requires_no_proposal_or_detector(self):
        cp = self.command("triage")
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(json.loads(cp.stdout)["record_type"], "enterprise_triage")

    def test_pending_and_approved_decisions(self):
        for approval, expected in ((None, "approval_required"),
                                   (EXAMPLES / "synthetic-enterprise-approval.json", "approved_simulation")):
            with self.subTest(expected=expected):
                cp = self.command("decide", approval)
                self.assertEqual(cp.returncode, 0, cp.stderr)
                self.assertEqual(json.loads(cp.stdout)["decision"], expected)

    def test_malformed_approval_emits_no_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "approval.json"
            path.write_text("null")
            cp = self.command("decide", path)
            self.assertEqual(cp.returncode, 2)
            self.assertEqual(cp.stdout, "")


if __name__ == "__main__":
    unittest.main()
