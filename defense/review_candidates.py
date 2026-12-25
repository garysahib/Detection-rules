"""Compile grounded model suggestions into typed, review-only defense drafts."""
from __future__ import annotations
from copy import deepcopy

from defense.engine import digest
from defense.enterprise import triage
from defense.learning import propose
from defense.reasoning import reason_learning, reason_exposure

# No arbitrary query or executable text is accepted. Count windows cannot be
# faithfully represented as an ordinary single-event Sigma predicate.
MITIGATION = {
    "investigate_behavior": "investigation_review",
    "monitor_for_advisory": "advisory_monitoring_review",
    "prioritize_patch_validation": "patch_validation_review",
    "review_compensating_controls": "compensating_control_review",
    "escalate_incident_review": "incident_escalation_review",
    "verify_patch_effectiveness": "patch_effectiveness_review",
    "verify_affected_component": "component_applicability_review",
    "review_intelligence_conflict": "intelligence_conflict_review",
    "verify_inventory_and_sources": "inventory_quality_review",
}


def detection_drafts(champion, candidate, evaluation, policy, at, reasoner):
    report = propose(champion, candidate, evaluation, policy, at)
    reviewed = reason_learning(champion, candidate, evaluation, policy, at, reasoner)
    drafts = []
    selected = any(x["code"] == "review_detection_candidate" for x in reviewed["recommendations"])
    if selected and report["status"] == "candidate_ready_for_review":
        model = report["candidate"]
        # All executable semantics are compiled from independently recomputed
        # statistical facts. The model cannot choose thresholds or raw fields.
        scope = deepcopy(report["scope"])
        rule = {"record_type": "behavioral_detection_draft", "contract_version": "1.0",
                "status": "experimental_review_required", "scope": scope,
                "input": {"feature": scope["feature"], "window_seconds": 300,
                          "requires_complete_coverage": True, "requires_reviewed_provenance": True},
                "predicate": {"operator": "greater_than", "threshold": model["threshold"]},
                "candidate_baseline_digest": report["candidate_digest"],
                "evaluation_digest": report["evaluation_digest"],
                "heldout_metrics": deepcopy(report["candidate_metrics"]),
                "review_requirements": ["independent_detection_review", "additional_unseen_replay",
                                        "telemetry_contract_validation", "backend_runtime_validation"],
                "deployment": "not_deployed", "live_authorization": False}
        rule["draft_id"] = "behavioral-draft-" + digest(rule)
        drafts.append(rule)
    return {"record_type": "detection_draft_review", "contract_version": "1.0",
            "reasoning_digest": digest(reviewed), "learning_digest": digest(report),
            "status": "review_required", "drafts": drafts,
            "reason": "candidate_generated" if drafts else "learning_gate_or_model_selection_not_met",
            "deployment": "not_deployed", "live_authorization": False}


def mitigation_drafts(snapshot, profile, at, reasoner):
    # Exact exposure IDs never enter the model packet. Map the opaque fact
    # handles back only after deterministic validation of its selections.
    report = triage(snapshot, profile, at)
    reviewed = reason_exposure(snapshot, profile, at, reasoner)
    exposures = {f"exposure-{i}": record for i, record in enumerate(report["exposure_assessments"])}
    drafts = []
    for item in reviewed["recommendations"]:
        exposure = exposures.get(item["fact_id"])
        draft = {"record_type": "mitigation_review_draft", "contract_version": "1.0",
                 "scope": deepcopy(snapshot["scope"]), "exposure_id": exposure["exposure_id"] if exposure else None,
                 "cve_id": exposure["cve_id"] if exposure else None, "review_kind": MITIGATION[item["code"]],
                 "fact_id": item["fact_id"], "triage_digest": digest(report),
                 "status": "review_required", "requires_independent_assessment": True,
                 "action_authorization": "none", "live_authorization": False}
        draft["draft_id"] = "mitigation-draft-" + digest(draft)
        drafts.append(draft)
    return {"record_type": "mitigation_draft_review", "contract_version": "1.0",
            "reasoning_digest": digest(reviewed), "triage_digest": digest(report),
            "status": "review_required", "drafts": drafts, "live_authorization": False}
