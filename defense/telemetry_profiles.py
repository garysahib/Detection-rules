"""Offline, additive security-signal requirements for discovered asset kinds."""
from copy import deepcopy
from defense.discovery import reconcile, require, validate, ATTRIBUTES
from defense.engine import digest
from defense.inventory_adapters import exact, sequence, identifier

MAX_SIGNALS, MAX_RULES, MAX_EXPECTED = 128, 128, 16384
ATTRIBUTE_VALUES = {
    "lifecycle": {"active", "inactive", "retirement_reported"},
    "environment": {"production", "nonproduction"},
    "network_exposure": {"internet_exposed", "internal_only"},
    "criticality": {"low", "medium", "high", "critical"},
}

def _ids(values, limit, reason):
    sequence(values, limit, reason)
    require(bool(values), reason)
    for value in values:
        identifier(value)
    require(len(set(values)) == len(values), reason)

def profile_policy(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id signals rules", "invalid_telemetry_profile")
    require(policy["record_type"] == "telemetry_profile" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "telemetry_profile_scope_mismatch")
    identifier(policy["policy_id"])
    sequence(policy["signals"], MAX_SIGNALS, "telemetry_signal_limit")
    sequence(policy["rules"], MAX_RULES, "telemetry_rule_limit")
    signals, rule_ids, base_kinds = {}, set(), set()
    for s in policy["signals"]:
        exact(s, "signal_id evidence_mode required_fields source_ids max_age_seconds min_samples", "invalid_signal")
        sid = identifier(s["signal_id"])
        require(sid not in signals, "duplicate_signal")
        require(s["evidence_mode"] in ("periodic", "event_driven"), "invalid_signal_mode")
        _ids(s["required_fields"], 32, "invalid_required_fields")
        _ids(s["source_ids"], 32, "invalid_signal_sources")
        require(type(s["max_age_seconds"]) is int and 1 <= s["max_age_seconds"] <= 604800
                and type(s["min_samples"]) is int and 1 <= s["min_samples"] <= 1000, "invalid_signal_bounds")
        signals[sid] = s
    for r in policy["rules"]:
        exact(r, "rule_id asset_kind when signal_ids", "invalid_telemetry_rule")
        rid = identifier(r["rule_id"])
        require(rid not in rule_ids, "duplicate_telemetry_rule")
        rule_ids.add(rid)
        validate("asset_kind", r["asset_kind"])
        _ids(r["signal_ids"], MAX_SIGNALS, "invalid_rule_signals")
        require(all(i in signals for i in r["signal_ids"]), "unknown_rule_signal")
        if r["when"] is None:
            require(r["asset_kind"] not in base_kinds, "duplicate_base_profile")
            base_kinds.add(r["asset_kind"])
        else:
            exact(r["when"], "attribute values", "invalid_context_condition")
            attr = r["when"]["attribute"]
            require(isinstance(attr, str) and attr in ATTRIBUTES, "unknown_context_attribute")
            _ids(r["when"]["values"], 4, "invalid_context_values")
            require(set(r["when"]["values"]) <= ATTRIBUTE_VALUES[attr], "unknown_context_value")
    require(all(r["asset_kind"] in base_kinds for r in policy["rules"]), "conditional_profile_without_base")
    return signals, base_kinds

def expected_signals(bundle, discovery_profile, policy, evaluated_at):
    graph = reconcile(bundle, discovery_profile, evaluated_at)
    signals, base_kinds = profile_policy(policy, graph["tenant_id"])
    entries, unprofiled = [], []
    rules_by_kind = {}
    for r in policy["rules"]:
        rules_by_kind.setdefault(r["asset_kind"], []).append(r)
    for asset in graph["assets"]:
        kind = asset["key"]["kind"]
        if kind not in base_kinds:
            unprofiled.append({"asset_id": asset["asset_id"], "key": asset["key"], "asset_status": asset["status"],
                               "reason": "no_base_telemetry_profile"})
            continue
        selected = {}
        for rule in rules_by_kind[kind]:
            condition = rule["when"]
            uncertain = False
            if condition is not None:
                state = asset["attributes"][condition["attribute"]]
                # Unknown, conflicting or partly unknown claims cannot dismiss
                # conditional requirements. Include as review, even if every
                # currently known value would otherwise exclude the condition.
                uncertain = state["status"] != "reported" or bool(state["unknown_source_ids"])
                if not uncertain and state["value"] not in condition["values"]:
                    continue
            for sid in rule["signal_ids"]:
                selected.setdefault(sid, []).append({"rule_id": rule["rule_id"], "conditional_review": uncertain})
        require(len(entries) + len(selected) <= MAX_EXPECTED, "expected_signal_limit")
        for sid, reasons in sorted(selected.items()):
            entries.append({"expectation_id": "expect-" + digest([graph["tenant_id"], asset["asset_id"], sid]),
                            "asset_id": asset["asset_id"], "key": deepcopy(asset["key"]), "asset_status": asset["status"],
                            "signal": deepcopy(signals[sid]), "rules": sorted(reasons, key=lambda r: r["rule_id"]),
                            "context_review_required": any(r["conditional_review"] for r in reasons),
                            "delivery_status": "not_assessed"})
    return {"record_type": "telemetry_expectations", "contract_version": "1.0", "mode": "offline",
            "tenant_id": graph["tenant_id"], "evaluated_at": evaluated_at, "graph_id": graph["graph_id"],
            "discovery_profile_digest": graph["profile_digest"], "inventory_bundle_digest": graph["bundle_digest"],
            "telemetry_profile_digest": digest(policy), "expectations": entries, "unprofiled_assets": unprofiled,
            "inventory_coverage": graph["summary"]["configured_coverage"],
            "enterprise_visibility": "not_established", "telemetry_readiness": "not_assessed", "live_authorization": False}
