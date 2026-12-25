"""Offline governed baseline candidate evaluation; never promotes or acts."""
from __future__ import annotations
from copy import deepcopy
from pathlib import Path
import json
from statistics import median_low

from jsonschema import FormatChecker
from defense.engine import ContractError, StrictValidator, digest, timestamp

SCHEMA = Path(__file__).parent / "schemas" / "learning-v1.json"
MODEL = "robust-count-v1"
FEATURES = ("identity_auth_failures", "endpoint_novel_commands", "cloud_sensitive_api_calls", "ai_sensitive_tool_calls")
WINDOW = 300


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def validate(kind, value):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = StrictValidator({"$schema": schema["$schema"], "$defs": schema["$defs"], "$ref": "#/$defs/" + kind},
                                format_checker=FormatChecker())
    require(validator.is_valid(value), "invalid_learning_" + kind)


def _dataset(data, policy, purpose, at):
    validate("dataset", data)
    require(data["purpose"] == purpose or (purpose == "champion_training" and data["purpose"] == "candidate_training"),
            "learning_dataset_purpose_mismatch")
    require(data["scope"] == policy["scope"], "learning_scope_mismatch")
    require(data["coverage"] == "complete", "learning_incomplete_coverage")
    require(len(data["samples"]) >= policy["min_samples"], "learning_insufficient_samples")
    seen_samples, seen_evidence, seen_windows = set(), set(), set()
    ordered = sorted(data["samples"], key=lambda row: row["window_at"])
    for row in ordered:
        require(row["scope"] == data["scope"], "learning_row_scope_mismatch")
        require(row["source_id"] in policy["source_ids"] and row["reviewer_id"] in policy["reviewer_ids"]
                and row["source_id"] != row["reviewer_id"], "learning_untrusted_attribution")
        require(row["value"] <= policy["max_value"], "learning_value_outside_bound")
        t = timestamp(row["window_at"])
        require(int(t.timestamp()) % WINDOW == 0 and t.timestamp() + WINDOW <= timestamp(at).timestamp(),
                "learning_incomplete_or_future_window")
        require(row["sample_id"] not in seen_samples and row["evidence_id"] not in seen_evidence
                and row["window_at"] not in seen_windows, "learning_duplicate_sample_or_window")
        seen_samples.add(row["sample_id"])
        seen_evidence.add(row["evidence_id"])
        seen_windows.add(row["window_at"])
        if purpose != "evaluation":
            require(row["label"] == "benign", "learning_training_not_reviewed_benign")
    require(all(timestamp(b["window_at"]).timestamp() - timestamp(a["window_at"]).timestamp() == WINDOW
                for a, b in zip(ordered, ordered[1:])), "learning_window_gap")
    return ordered, seen_samples, seen_evidence


def _fit(rows, data, policy):
    values = [r["value"] for r in rows]
    center = median_low(values)
    mad = median_low([abs(x - center) for x in values])
    scale = max(1, mad)
    return {"model": MODEL, "scope": deepcopy(data["scope"]), "dataset_digest": digest(data),
            "policy_digest": digest(policy), "sample_count": len(values), "median": center,
            "mad": mad, "threshold": center + policy["mad_multiplier"] * scale,
            "training_start": rows[0]["window_at"], "training_end": rows[-1]["window_at"]}


def _measure(model, rows):
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "unknown": 0, "alerts": 0}
    predictions = []
    for row in rows:
        alert = row["value"] > model["threshold"]
        counts["alerts"] += int(alert)
        label = row["label"]
        if label == "unknown":
            counts["unknown"] += 1
        else:
            counts[("tp" if alert else "fn") if label == "threat" else ("fp" if alert else "tn")] += 1
        predictions.append({"sample_id": row["sample_id"], "alert": alert})
    return counts, predictions


def propose(champion_data, candidate_data, evaluation_data, policy, at):
    """Fit two robust one-dimensional count baselines; compare on held-out data."""
    validate("policy", policy)
    timestamp(at)
    require(not set(policy["source_ids"]) & set(policy["reviewer_ids"]), "learning_roles_not_independent")
    datasets = [champion_data, candidate_data, evaluation_data]
    parts = [_dataset(d, policy, purpose, at) for d, purpose in
             zip(datasets, ("champion_training", "candidate_training", "evaluation"))]
    require(len({d["dataset_id"] for d in datasets}) == 3, "learning_duplicate_dataset")
    for i in range(3):
        for j in range(i):
            require(not parts[i][1] & parts[j][1] and not parts[i][2] & parts[j][2],
                    "learning_dataset_leakage")
    for left, right in zip(parts, parts[1:]):
        require(timestamp(left[0][-1]["window_at"]) < timestamp(right[0][0]["window_at"]),
                "learning_temporal_leakage")
    champion = _fit(parts[0][0], champion_data, policy)
    candidate = _fit(parts[1][0], candidate_data, policy)
    old, old_predictions = _measure(champion, parts[2][0])
    new, new_predictions = _measure(candidate, parts[2][0])
    reasons = []
    if new["tp"] + new["fn"] < policy["min_labeled_per_class"] or new["tn"] + new["fp"] < policy["min_labeled_per_class"]:
        reasons.append("insufficient_heldout_labels")
    if new["unknown"]:
        reasons.append("unreviewed_evaluation_labels")
    if new["fn"] > old["fn"] or new["fn"] > policy["max_false_negatives"]:
        reasons.append("false_negative_regression")
    if new["fp"] > old["fp"] or new["fp"] > policy["max_false_positives"]:
        reasons.append("false_positive_regression")
    if abs(candidate["threshold"] - champion["threshold"]) > policy["max_threshold_shift"]:
        reasons.append("threshold_shift_requires_investigation")
    # Positive drift needs investigation even if it might reflect a legitimate
    # workload change; do not treat observed drift as benign training data.
    observed_median = median_low([r["value"] for r in parts[2][0]])
    drift = abs(observed_median - champion["median"])
    if abs(candidate["median"] - champion["median"]) > policy["max_median_shift"]:
        reasons.append("training_distribution_shift")
    if drift > policy["max_median_shift"]:
        reasons.append("evaluation_distribution_shift")
    if champion["threshold"] == candidate["threshold"]:
        reasons.append("no_threshold_change")
    status = "review_required" if reasons else "candidate_ready_for_review"
    return {"record_type": "learning_evaluation", "contract_version": "1.0", "mode": "offline",
            "scope": deepcopy(policy["scope"]), "evaluated_at": at,
            "evaluation_id": digest([MODEL, *(digest(d) for d in datasets), digest(policy), at]),
            "policy_digest": digest(policy), "evaluation_digest": digest(evaluation_data),
            "champion": champion, "candidate": candidate, "champion_digest": digest(champion),
            "candidate_digest": digest(candidate), "champion_metrics": old, "candidate_metrics": new,
            "champion_predictions": old_predictions, "candidate_predictions": new_predictions,
            "drift": {"observed_median": observed_median, "absolute_shift": drift},
            "status": status, "review_reasons": sorted(reasons),
            "promotion": "not_performed", "live_authorization": False}
