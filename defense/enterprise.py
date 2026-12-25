"""Offline enterprise context and vulnerability triage, composed with defense v1.

This module accepts separately controlled, pre-normalized input; it does not
discover assets, download intelligence, scan, exploit, patch or enforce controls.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

from jsonschema import FormatChecker
from referencing import Registry, Resource

from defense.engine import (
    SCHEMA as BASE_SCHEMA, ContractError, StrictValidator, digest, evaluate,
    timestamp, validate_record,
)

SCHEMA = Path(__file__).parent / "schemas" / "enterprise-risk-v1.json"
MODEL = "enterprise-risk-v1"
CRITICALITIES = ("low", "medium", "high", "critical")
NO_EXECUTION = {"status": "not_executed", "live_authorization": False}


def validate_enterprise(kind, record):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    base = json.loads(BASE_SCHEMA.read_text(encoding="utf-8"))
    # Only the checked-in schema is registered. No network schema resolution.
    registry = Registry().with_resource(base["$id"], Resource.from_contents(base))
    validator = StrictValidator(
        {"$schema": schema["$schema"], "$defs": schema["$defs"],
         "$ref": "#/$defs/" + kind},
        registry=registry, format_checker=FormatChecker(),
    )
    if not validator.is_valid(record):
        raise ContractError("invalid_enterprise_" + kind)


def _scope(record):
    return {key: record[key] for key in ("tenant_id", "target_type", "target_id")}


def _band(score):
    return "low" if score < 25 else "medium" if score < 50 else "high" if score < 75 else "critical"


def _fresh(value, now, max_age, latest):
    observed = timestamp(value)
    return 0 <= (now - observed).total_seconds() <= max_age and observed <= latest


def _priority(exposure, asset, now):
    """Illustrative conservative prioritization, never permission to act."""
    gaps, recommendations = [], set()
    for field, name in (("cve_id", "no_cve"), ("disclosed_at", "no_disclosure"),
                        ("cvss", "no_cvss"), ("epss", "no_epss"), ("kev", "no_kev")):
        if exposure[field] is None:
            gaps.append(name)
    if exposure["patch_status"] == "unknown":
        gaps.append("patch_unknown")
    if exposure["exploitation_status"] == "unknown":
        gaps.append("exploit_status_unknown")
    if exposure["mitigation_status"] == "unknown":
        gaps.append("mitigation_unknown")
    if exposure["applicability"] == "unknown":
        gaps.append("applicability_unknown")
    if (exposure["kev"] is not None and exposure["kev"]["status"] == "listed"
            and exposure["exploitation_status"] == "no_known_exploitation"):
        gaps.append("conflicting_exploitation_status")
        recommendations.add("review_intelligence_conflict")
    if exposure["patch_status"] == "applied" and exposure["applicability"] != "not_affected":
        gaps.append("patch_requires_verification")
        recommendations.add("verify_patch_effectiveness")

    score = factors = None
    affected = exposure["applicability"] in {"affected", "suspected_affected"}
    if exposure["applicability"] in {"suspected_affected", "unknown"}:
        recommendations.add("verify_affected_component")
    if affected:
        cvss = exposure["cvss"]["base_tenths"] if exposure["cvss"] else None
        exploit = {"observed_local": 95, "reported_in_wild": 85}.get(exposure["exploitation_status"], 0)
        kev = 85 if exposure["kev"] and exposure["kev"]["status"] == "listed" else 0
        zero_day = 80 if exposure["classification"] == "suspected_zero_day" else 0
        # Published CVSS score is severity, not probability. Missing EPSS is
        # explicitly null in intel and never treated as proof of no risk.
        epss = exposure["epss"]["probability_basis_points"] if exposure["epss"] else None
        epss_points = 20 if epss is not None and epss >= 5000 else 10 if epss is not None and epss >= 1000 else 0
        internet_points = 10 if asset["network_exposure"] == "internet_exposed" else 0
        criticality = max((asset["criticality"], asset["dependency_impact"]), key=CRITICALITIES.index)
        asset_points = {"low": 0, "medium": 5, "high": 10, "critical": 15}[criticality]
        factors = {
            "cvss_points": cvss, "applicability_floor": 40,
            "exploit_floor": exploit, "kev_floor": kev, "zero_day_floor": zero_day,
            "epss_points": epss_points, "internet_points": internet_points, "asset_points": asset_points,
        }
        score = min(100, max(40, cvss if cvss is not None else 0, exploit, kev, zero_day)
                    + epss_points + internet_points + asset_points)
        if exploit or kev:
            recommendations.add("escalate_incident_review")
        if exposure["classification"] == "suspected_zero_day":
            recommendations.update(("investigate_behavior", "monitor_for_advisory"))
        if exposure["patch_status"] == "available":
            recommendations.add("prioritize_patch_validation")
        elif exposure["patch_status"] == "applied":
            recommendations.add("verify_patch_effectiveness")
        else:
            recommendations.update(("review_compensating_controls", "monitor_for_advisory"))
    elif exposure["exploitation_status"] == "observed_local":
        # A claimed local observation conflicting with applicability is review
        # evidence, not a reason to declare the target uncompromised.
        recommendations.add("escalate_incident_review")

    return {
        "exposure_id": exposure["exposure_id"], "component_id": exposure["component_id"],
        "cve_id": exposure["cve_id"], "advisory_id": exposure["advisory_id"],
        "classification": exposure["classification"], "applicability": exposure["applicability"],
        "patch_status": exposure["patch_status"], "mitigation_status": exposure["mitigation_status"],
        "exploitation_status": exposure["exploitation_status"],
        "disclosure_age_days": (now - timestamp(exposure["disclosed_at"])).days if exposure["disclosed_at"] else None,
        "score": score, "band": _band(score) if score is not None else None, "factors": factors,
        "intel": {k: deepcopy(exposure[k]) for k in ("cvss", "epss", "kev")},
        "provenance": deepcopy(exposure["provenance"]),
        "exploitation_evidence": deepcopy(exposure["exploitation_evidence"]), "gaps": sorted(gaps),
        "recommendations": sorted(recommendations),
    }


def triage(snapshot, profile, evaluated_at):
    """Assess target-scoped exposures without requiring a detection or proposal."""
    validate_enterprise("snapshot", snapshot)
    validate_enterprise("profile", profile)
    now = timestamp(evaluated_at)
    captured = timestamp(snapshot["captured_at"])
    snap_hash, profile_hash = digest(snapshot), digest(profile)
    result = {
        "record_type": "enterprise_triage", "contract_version": "1.0",
        "evaluation_id": digest([MODEL, snap_hash, profile_hash, evaluated_at]),
        "evaluated_at": evaluated_at, "mode": "simulation", "snapshot_id": snapshot["snapshot_id"],
        "scope": deepcopy(snapshot["scope"]), "snapshot_digest": snap_hash, "profile_digest": profile_hash,
        "profile_id": profile["profile_id"], "profile_version": profile["profile_version"], "model": MODEL,
        "status": "assessed", "review_reasons": [], "coverage": snapshot["coverage"],
        "max_exposure_score": None, "exposure_assessments": [], "recommendations": [],
        "execution": dict(NO_EXECUTION),
    }

    def finish(reasons=(), assessments=()):
        result["status"] = "review_required" if reasons else "assessed"
        result["review_reasons"] = sorted(set(reasons))
        result["exposure_assessments"] = list(assessments)
        scores = [a["score"] for a in assessments if a["score"] is not None]
        result["max_exposure_score"] = max(scores) if scores else None
        recs = {r for a in assessments for r in a["recommendations"]}
        if reasons:
            recs.add("verify_inventory_and_sources")
        result["recommendations"] = sorted(recs)
        validate_enterprise("triage", result)
        return result

    if not _fresh(snapshot["captured_at"], now, profile["max_snapshot_age_seconds"], now):
        return finish(["snapshot_stale_or_future"])
    asset = snapshot["asset"]
    allowed = profile["source_allowlists"]

    def check_source(provenance, category, freshness, stale_reason):
        if provenance["source_id"] not in allowed[category]:
            return "source_not_allowlisted"
        if not _fresh(provenance["observed_at"], now, profile[freshness], captured):
            return stale_reason
        return None

    reason = check_source(asset["provenance"], "inventory", "max_inventory_age_seconds", "inventory_stale_or_future")
    if reason:
        return finish([reason])
    if "unknown" in (asset["criticality"], asset["identity_privilege"],
                     asset["dependency_impact"], asset["network_exposure"]):
        return finish(["unknown_inventory"])

    signal_ids, signal_evidence = set(), set()
    for signal in snapshot["signals"]:
        if signal["scope"] != snapshot["scope"]:
            return finish(["scope_mismatch"])
        provenance = signal["provenance"]
        if signal["signal_id"] in signal_ids or provenance["evidence_id"] in signal_evidence:
            return finish(["duplicate_signal_or_evidence"])
        signal_ids.add(signal["signal_id"])
        signal_evidence.add(provenance["evidence_id"])
        reason = check_source(provenance, "signal", "max_signal_age_seconds", "signal_stale_or_future")
        if reason:
            return finish([reason])

    # Separate IDs cannot be used to count the same CVE/advisory on a component
    # twice. An unassigned zero-day retains its unique internal exposure ID.
    exposure_ids, component_keys = set(), set()
    for exposure in snapshot["exposures"]:
        if exposure["scope"] != snapshot["scope"]:
            return finish(["scope_mismatch"])
        keys = {(exposure["component_id"], namespace, exposure[field])
                for namespace, field in (("cve", "cve_id"), ("advisory", "advisory_id"))
                if exposure[field] is not None}
        if exposure["exposure_id"] in exposure_ids or keys & component_keys:
            return finish(["duplicate_exposure_or_component_vulnerability"])
        exposure_ids.add(exposure["exposure_id"])
        component_keys.update(keys)
        reason = check_source(exposure["provenance"], "exposure", "max_exposure_age_seconds", "exposure_stale_or_future")
        if reason:
            return finish([reason])
        if exposure["disclosed_at"] and timestamp(exposure["disclosed_at"]) > captured:
            return finish(["future_disclosure"])
        if exposure["exploitation_evidence"] is not None:
            reason = check_source(exposure["exploitation_evidence"], "exploitation",
                                  "max_exposure_age_seconds", "exposure_stale_or_future")
            if reason:
                return finish([reason])
        for kind in ("cvss", "epss", "kev"):
            intel = exposure[kind]
            if intel is not None:
                if kind == "cvss":
                    expected = exposure["cve_id"] if intel["reference_type"] == "cve" else exposure["advisory_id"]
                    matched = expected is not None and intel["reference_id"] == expected
                else:
                    matched = exposure["cve_id"] is not None and intel["cve_id"] == exposure["cve_id"]
                if not matched:
                    return finish(["intelligence_identity_mismatch"])
                reason = check_source(intel["provenance"], kind, "max_intel_age_seconds", "intelligence_stale_or_future")
                if reason:
                    return finish([reason])

    assessments = [_priority(e, asset, now) for e in snapshot["exposures"]]
    # Null is unassessed/not applicable, never a zero interest score.
    assessments.sort(key=lambda a: (a["score"] is None, -(a["score"] or 0), a["exposure_id"]))
    review = []
    if snapshot["coverage"] != "reviewed":
        review.append("coverage_incomplete")
    if any(e["applicability"] == "unknown" for e in snapshot["exposures"]):
        review.append("unknown_applicability")
    if any(e["applicability"] == "not_affected" and e["exploitation_status"] == "observed_local"
           for e in snapshot["exposures"]):
        review.append("conflicting_applicability")
    if any("conflicting_exploitation_status" in a["gaps"] for a in assessments):
        review.append("conflicting_intelligence")
    return finish(review, assessments)


def _effective_context(context, snapshot, profile):
    """Conservatively raise context, never reduce existing target protections."""
    effective = deepcopy(context)
    asset = snapshot["asset"]
    target = effective["target"]
    target["criticality"] = max((target["criticality"], asset["criticality"], asset["dependency_impact"]),
                                key=CRITICALITIES.index)
    target["privilege"] = "yes" if "yes" in (target["privilege"], asset["identity_privilege"]) else "no"
    target["protected"] = target["protected"] or asset["protected"]
    effective["captured_at"] = max(context["captured_at"], snapshot["captured_at"])
    # Even changes to source metadata, risk profile or optional intelligence
    # invalidate the earlier approval. The original source timestamps remain.
    effective["context_id"] = "enterprise-" + digest([MODEL, digest(context), digest(snapshot), digest(profile)])
    return effective


def _correlate(snapshot, profile, finding):
    """Count distinct allowlisted sources with fresh, non-overlapping evidence."""
    seen_base = set(finding["evidence_ids"])
    seen_base.add(snapshot["asset"]["provenance"]["evidence_id"])
    # Exposure and exploitation references already contribute to exposure risk.
    # Do not count them again as independent correlation evidence.
    for exposure in snapshot["exposures"]:
        seen_base.add(exposure["provenance"]["evidence_id"])
        if exposure["exploitation_evidence"] is not None:
            seen_base.add(exposure["exploitation_evidence"]["evidence_id"])
        for kind in ("cvss", "epss", "kev"):
            if exposure[kind] is not None:
                seen_base.add(exposure[kind]["provenance"]["evidence_id"])
    qualifying = [
        signal for signal in snapshot["signals"]
        if signal["category"] in {"exploit_like_behavior", "suspicious_activity", "control_failure"}
        and signal["confidence"] >= profile["min_signal_confidence"]
        and signal["provenance"]["evidence_id"] not in seen_base
    ]
    sources = sorted({s["provenance"]["source_id"] for s in qualifying})
    # At least two independently attributed sources, as configured; bounded.
    points = min(20, 10 + 5 * (len(sources) - profile["min_independent_sources"])) if len(sources) >= profile["min_independent_sources"] else 0
    return sources, sorted(s["signal_id"] for s in qualifying), sorted(s["provenance"]["evidence_id"] for s in qualifying), points


def evaluate_enterprise(proposal, context, policy, snapshot, profile, evaluated_at, approval=None):
    """Constrain defense v1 with enriched context; never accept a v1-only approval."""
    # Validate and evaluate the unchanged base boundary before enrichment.
    # A baseline denial cannot be overridden by intelligence or risk scoring.
    if approval is not None:
        validate_record("approval", approval)
    base = evaluate(proposal, context, policy, evaluated_at)
    # Validate shape before scope comparison, but never echo another tenant's
    # triage details in a proposal-associated decision.
    validate_enterprise("snapshot", snapshot)
    validate_enterprise("profile", profile)
    if snapshot["scope"] != _scope(proposal["action"]):
        raise ContractError("enterprise_scope_mismatch")
    result = {
        "record_type": "enterprise_decision", "contract_version": "1.0", "mode": "simulation",
        "evaluated_at": evaluated_at,
        "evaluation_id": digest([MODEL, digest(proposal), digest(context), digest(policy),
                                 digest(snapshot), digest(profile), digest(approval) if approval is not None else None, evaluated_at]),
        "proposal_digest": digest(proposal), "base_context_digest": digest(context),
        "policy_digest": digest(policy), "snapshot_digest": digest(snapshot), "profile_digest": digest(profile),
        "approval_digest": digest(approval) if approval is not None else None,
        "effective_context_digest": None, "triage": None, "risk": None,
        "decision": "deny", "reason": "base_policy_denied", "defense_decision": None,
        "execution": dict(NO_EXECUTION),
    }

    def finish(reason, defense=None):
        result["reason"] = reason
        if defense is not None:
            result["decision"] = defense["decision"]
            result["defense_decision"] = defense
        validate_enterprise("decision", result)
        return result

    if base["decision"] == "deny":
        return finish("base_policy_denied", base)
    assessment = triage(snapshot, profile, evaluated_at)
    result["triage"] = assessment
    if assessment["status"] != "assessed":
        # Do not expose a provisional base plan or authorize any simulation
        # when enterprise context is incomplete, stale or inconsistent.
        return finish("enterprise_review_required")

    effective = _effective_context(context, snapshot, profile)
    result["effective_context_digest"] = digest(effective)
    defense = evaluate(proposal, effective, policy, evaluated_at, approval)
    if defense["risk"] is not None and base["risk"] is not None:
        sources, signals, evidence, correlation = _correlate(snapshot, profile, context["finding"])
        threat_score = defense["risk"]["threat"]["score"]
        exposure_score = assessment["max_exposure_score"]
        internet_points = 10 if snapshot["asset"]["network_exposure"] == "internet_exposed" else 0
        # Exposure and threat are alternative floors, not additive probabilities.
        priority = min(100, max(threat_score + internet_points,
                                exposure_score if exposure_score is not None else 0) + correlation)
        result["risk"] = {
            "base_threat_score": base["risk"]["threat"]["score"],
            "effective_threat_score": threat_score, "effective_action_score": defense["risk"]["action"]["score"],
            "effective_criticality": effective["target"]["criticality"],
            "effective_privilege": effective["target"]["privilege"],
            "network_exposure": snapshot["asset"]["network_exposure"], "distinct_signal_sources": sources,
            "correlated_signal_ids": signals, "correlated_evidence_ids": evidence,
            "correlation_points": correlation, "network_points": internet_points,
            "max_exposure_score": exposure_score, "enterprise_priority_score": priority,
            "enterprise_priority_band": _band(priority),
        }
    return finish("effective_policy_decision", defense)
