"""Deterministic, offline response decision reference.

No adapters, network calls, credentials, commands, or live execution paths.
Trusted inputs must be supplied by an independently controlled caller; their
authenticity is outside this simulation reference.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, validators

SCHEMA = Path(__file__).parent / "schemas" / "decision-contract-v1.json"
MAX_INPUT_BYTES = 256 * 1024
StrictValidator = validators.extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _checker, instance: type(instance) is int
    ),
)
ACTION_TARGETS = {
    "recommend_investigation": {"endpoint", "identity_session"},
    "tag_for_review": {"endpoint", "identity_session"},
    "isolate_endpoint": {"endpoint"},
    "revoke_session": {"identity_session"},
}
# Floors are deliberately independent of the supplied policy. A permissive
# policy cannot label containment or session revocation low risk.
ACTION_FLOORS = {
    "recommend_investigation": 0,
    "tag_for_review": 10,
    "isolate_endpoint": 60,
    "revoke_session": 60,
}
SEVERITY = {"informational": 0, "low": 20, "medium": 40, "high": 60, "critical": 80}
THREAT_CONTEXT = {"low": 0, "medium": 5, "high": 10, "critical": 20}
ACTION_CONTEXT = {"low": 0, "medium": 10, "high": 30, "critical": 60}
PLANS = {
    "tag_for_review": {
        "expected_outcome": "A review marker would be recorded for the exact target.",
        "verification_criteria": "Read back the intended target marker from an independent source.",
        "rollback_consideration": "A separately authorized removal would restore the previous marker state.",
    },
    "isolate_endpoint": {
        "expected_outcome": "The exact endpoint would enter a contained state.",
        "verification_criteria": "Independently confirm containment, management access, and collateral impact.",
        "rollback_consideration": "A separately authorized release requires current safety checks and verified recovery.",
    },
    "revoke_session": {
        "expected_outcome": "The exact identity session would become invalid.",
        "verification_criteria": "Independently verify session invalidation and assess affected access.",
        "rollback_consideration": "Revocation may be irreversible; separately governed reauthentication may be necessary.",
    },
}


class ContractError(ValueError):
    """Invalid input; intentionally contains no untrusted input values."""


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError("duplicate_json_key")
        result[key] = value
    return result


def _reject_nonfinite(_):
    raise ContractError("nonfinite_json_number")


def _reject_float(_):
    raise ContractError("noninteger_json_number")


def load_json(path: Path):
    """Read bounded UTF-8 JSON; reject ambiguous duplicate keys and NaN."""
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ContractError("input_too_large")
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_nonfinite, parse_float=_reject_float)
    except ContractError:
        raise
    except (OSError, UnicodeError, ValueError, RecursionError):
        raise ContractError("invalid_json") from None


def _validator(kind):
    root = json.loads(SCHEMA.read_text(encoding="utf-8"))
    return StrictValidator(
        {"$schema": root["$schema"], "$defs": root["$defs"],
         "$ref": "#/$defs/" + kind},
        format_checker=FormatChecker(),
    )


def validate_record(kind, value):
    if not _validator(kind).is_valid(value):
        raise ContractError("invalid_" + kind)


def timestamp(value: str) -> datetime:
    # UTC, second precision only: same representation for digest and ordering.
    try:
        if len(value) != 20 or not value.endswith("Z"):
            raise ValueError
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
            raise ValueError
        return parsed
    except (ValueError, TypeError, AttributeError):
        raise ContractError("invalid_evaluation_time") from None


def digest(record) -> str:
    # Schema v1 contains only bounded ASCII IDs, booleans, integers, timestamps,
    # fixed enums and arrays. Array ordering is intentionally part of binding.
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _score(points):
    points = min(100, points)
    band = "low" if points < 25 else "medium" if points < 50 else "high" if points < 75 else "critical"
    return {"score": points, "band": band}


def assess_risk(finding, target, kind):
    """Separate threat risk from action-impact risk; never use threat as authorization."""
    criticality = target["criticality"]
    privilege = target["privilege"]
    severity_points = SEVERITY[finding["severity"]]
    threat_asset_points = THREAT_CONTEXT[criticality]
    floor_points = ACTION_FLOORS[kind]
    action_asset_points = ACTION_CONTEXT[criticality] if kind != "recommend_investigation" else 0
    privilege_points = 30 if kind != "recommend_investigation" and privilege == "yes" else 0
    return {
        "threat": _score(severity_points + threat_asset_points),
        "action": _score(floor_points + action_asset_points + privilege_points),
        "threat_factors": {"severity": finding["severity"], "severity_points": severity_points,
                           "asset_points": threat_asset_points},
        "action_factors": {"floor_points": floor_points, "asset_points": action_asset_points,
                           "privilege_points": privilege_points},
        "confidence": finding["confidence"],
        "asset_criticality": criticality,
        "privilege": privilege,
    }


def _scope(record):
    return tuple(record[key] for key in ("tenant_id", "target_type", "target_id"))


def _fresh(value, now, seconds):
    age = (now - timestamp(value)).total_seconds()
    return 0 <= age <= seconds


def evaluate(proposal, context, policy, evaluated_at, approval=None):
    """Validate trusted inputs, evaluate policy and return a simulation audit record.

    Invalid contracts raise ContractError with no plan. A well-formed but denied
    proposal returns a deny record with plan=null. The caller is responsible for
    authenticating/isolating the policy, context and approval sources.
    """
    for kind, value in (("proposal", proposal), ("context", context), ("policy", policy)):
        validate_record(kind, value)
    if approval is not None:
        validate_record("approval", approval)
    now = timestamp(evaluated_at)
    p_hash, c_hash, pol_hash = (digest(x) for x in (proposal, context, policy))
    a_hash = digest(approval) if approval is not None else None
    result = {
        "record_type": "result",
        "contract_version": "1.0",
        "evaluation_id": digest([p_hash, c_hash, pol_hash, a_hash, evaluated_at]),
        "evaluated_at": evaluated_at,
        "mode": "simulation",
        "proposal_id": proposal["proposal_id"],
        "requester_id": proposal["requester_id"],
        "finding_id": proposal["finding_id"],
        "action": dict(proposal["action"]),
        "policy_id": policy["policy_id"],
        "policy_version": policy["policy_version"],
        "proposal_digest": p_hash,
        "policy_digest": pol_hash,
        "context_digest": c_hash,
        "approval_digest": a_hash,
        "approval": None,
        "evidence_ids": [],
        "risk": None,
        "decision": "deny",
        "reason": "policy_disabled",
        "plan": None,
        "execution": {"status": "not_executed", "live_authorization": False},
        "verification": {"status": "not_performed", "reason": "simulation_only"},
    }

    def finish(reason, decision="deny"):
        result["reason"], result["decision"] = reason, decision
        if decision in {"auto_simulation", "approved_simulation"}:
            result["plan"] = {"status": "planned_not_executed", **PLANS[kind]}
        validate_record("result", result)
        return result

    if not policy["enabled"]:
        return finish("policy_disabled")
    rules = {rule["kind"]: rule for rule in policy["allowed_actions"]}
    if len(rules) != len(policy["allowed_actions"]):
        return finish("duplicate_policy_action")
    issued, expires = timestamp(proposal["issued_at"]), timestamp(proposal["expires_at"])
    ttl = (expires - issued).total_seconds()
    if not 0 < ttl <= policy["max_proposal_ttl_seconds"]:
        return finish("invalid_proposal_window")
    if issued > now:
        return finish("proposal_from_future")
    if now >= expires:
        return finish("expired_proposal")
    requester = proposal["requester_id"]
    if requester != context["requester_id"]:
        return finish("requester_mismatch")
    if requester not in policy["requesters"]:
        return finish("requester_not_allowed")
    action, finding, target = proposal["action"], context["finding"], context["target"]
    kind = action["kind"]
    if action["tenant_id"] not in policy["allowed_tenants"]:
        return finish("tenant_not_allowed")
    if proposal["finding_id"] != finding["finding_id"] or _scope(action) != _scope(finding):
        return finish("finding_mismatch")
    if _scope(action) != _scope(target):
        return finish("target_mismatch")
    freshness = policy["max_context_age_seconds"]
    captured = timestamp(context["captured_at"])
    if (not all(_fresh(value, now, freshness) for value in
                (context["captured_at"], finding["observed_at"], target["observed_at"]))
            or timestamp(finding["observed_at"]) > issued
            or any(timestamp(value) > captured for value in
                   (finding["observed_at"], target["observed_at"]))):
        return finish("stale_or_future_context")
    result["evidence_ids"] = list(finding["evidence_ids"])
    if "unknown" in (target["criticality"], target["privilege"], target["state"]):
        return finish("unknown_target_context")
    if target["state"] != "active":
        return finish("inactive_target")
    if kind not in ACTION_TARGETS:
        return finish("unsupported_action")
    result["risk"] = assess_risk(finding, target, kind)
    if kind in policy["prohibited_actions"]:
        return finish("prohibited_action")
    if kind not in rules:
        return finish("action_not_allowlisted")
    if action["target_type"] not in ACTION_TARGETS[kind] or action["target_type"] not in rules[kind]["target_types"]:
        return finish("target_type_not_allowed")
    if target["protected"] and kind != "recommend_investigation":
        return finish("protected_target")
    if finding["confidence"] < policy["min_confidence"]:
        return finish("insufficient_confidence")

    if approval is not None:
        if (approval["proposal_digest"], approval["context_digest"], approval["policy_digest"]) != (p_hash, c_hash, pol_hash):
            return finish("approval_binding_mismatch")
        approver = approval["approver_id"]
        if approver == requester:
            return finish("approval_not_independent")
        if approver not in policy["approvers"]:
            return finish("approver_not_allowed")
        decided, approval_expires = timestamp(approval["decided_at"]), timestamp(approval["expires_at"])
        if (not max(issued, captured) <= decided <= now < approval_expires <= expires
                or (approval_expires - decided).total_seconds() > policy["max_approval_ttl_seconds"]):
            return finish("approval_invalid_window")
        result["approval"] = {field: approval[field] for field in ("approval_id", "approver_id", "decision")}
        if approval["decision"] == "reject":
            return finish("approval_rejected")

    if kind == "recommend_investigation":
        return finish("recommend_only", "recommend_only")
    if approval is not None:
        return finish("approval_valid", "approved_simulation")
    if result["risk"]["action"]["band"] == "low" and rules[kind]["allow_auto_simulation"]:
        return finish("low_risk_allowlisted", "auto_simulation")
    return finish("approval_required", "approval_required")
