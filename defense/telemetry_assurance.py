"""Evaluate attributed delivery-window claims, not live telemetry or source health."""
from defense.engine import digest, timestamp
from defense.discovery import require, validate, asset_id
from defense.inventory_adapters import exact, sequence, identifier
from defense.telemetry_profiles import expected_signals, _ids

MAX_RECEIPTS = 16384

def assess(bundle, discovery_profile, telemetry_profile, monitor_policy, evidence, evaluated_at):
    expected = expected_signals(bundle, discovery_profile, telemetry_profile, evaluated_at)
    now = timestamp(evaluated_at)
    tenant = expected["tenant_id"]
    exact(monitor_policy, "record_type contract_version tenant_id policy_id max_monitor_age_seconds monitors", "invalid_monitor_policy")
    require(monitor_policy["record_type"] == "telemetry_monitor_policy" and monitor_policy["contract_version"] == "1.0"
            and monitor_policy["tenant_id"] == tenant, "monitor_policy_scope_mismatch")
    identifier(monitor_policy["policy_id"])
    age = monitor_policy["max_monitor_age_seconds"]
    require(type(age) is int and 1 <= age <= 3600, "invalid_monitor_age")
    sequence(monitor_policy["monitors"], 128, "monitor_limit")
    monitors = {}
    for m in monitor_policy["monitors"]:
        exact(m, "monitor_id source_ids slices", "invalid_monitor")
        mid = identifier(m["monitor_id"])
        require(mid not in monitors, "duplicate_monitor")
        _ids(m["source_ids"], 128, "invalid_monitor_sources")
        sequence(m["slices"], 512, "monitor_slice_limit")
        for s in m["slices"]:
            validate("slice", s)
        scopes = {(s["namespace"], s["kind"]) for s in m["slices"]}
        require(scopes and len(scopes) == len(m["slices"]), "invalid_monitor_slices")
        monitors[mid] = (set(m["source_ids"]), scopes)
    exact(evidence, "record_type contract_version tenant_id graph_id telemetry_profile_digest evidence_id receipts", "invalid_delivery_evidence")
    require(evidence["record_type"] == "telemetry_delivery_evidence" and evidence["contract_version"] == "1.0"
            and evidence["tenant_id"] == tenant and evidence["graph_id"] == expected["graph_id"]
            and evidence["telemetry_profile_digest"] == expected["telemetry_profile_digest"], "delivery_evidence_binding_mismatch")
    identifier(evidence["evidence_id"])
    sequence(evidence["receipts"], MAX_RECEIPTS, "delivery_receipt_limit")
    lookup = {x["expectation_id"]: x for x in expected["expectations"]}
    claims, seen, ids = {}, set(), set()
    for r in evidence["receipts"]:
        exact(r, "receipt_id expectation_id asset source_id monitor_id window_start window_end observed_at capture_status event_count valid_count field_counts last_event_at", "invalid_delivery_receipt")
        rid = identifier(r["receipt_id"])
        require(rid not in ids, "duplicate_receipt_id"); ids.add(rid)
        eid = identifier(r["expectation_id"])
        require(eid in lookup, "unknown_expectation")
        x = lookup[eid]; spec = x["signal"]
        validate("asset_key", r["asset"])
        require(r["asset"] == x["key"] and asset_id(r["asset"]) == x["asset_id"], "delivery_asset_mismatch")
        source = identifier(r["source_id"]); mid = identifier(r["monitor_id"])
        require(source in spec["source_ids"] and mid in monitors and mid != source, "delivery_source_or_monitor_not_allowlisted")
        source_scope, slice_scope = monitors[mid]
        require(source in source_scope and (r["asset"]["namespace"],r["asset"]["kind"]) in slice_scope,
                "delivery_monitor_scope_mismatch")
        slot = (eid,source)
        require(slot not in seen, "duplicate_delivery_source_claim"); seen.add(slot)
        start,end,observed = map(timestamp,(r["window_start"],r["window_end"],r["observed_at"]))
        require(start < end <= observed <= now, "delivery_timestamp_order")
        require((end-start).total_seconds() <= 604800, "delivery_window_too_large")
        require(r["capture_status"] in ("complete","partial","unknown"), "invalid_capture_status")
        count,valid=r["event_count"],r["valid_count"]
        require(type(count) is int and type(valid) is int and 0 <= valid <= count <= 1000000, "invalid_delivery_counts")
        require(isinstance(r["field_counts"],dict) and set(r["field_counts"])==set(spec["required_fields"]), "delivery_field_mismatch")
        require(all(type(n) is int and valid <= n <= count for n in r["field_counts"].values()), "invalid_delivery_field_counts")
        last = r["last_event_at"]
        if count:
            require(last is not None and start <= timestamp(last) <= end, "delivery_last_event_mismatch")
        else:
            require(last is None, "delivery_last_event_mismatch")
        if (now-end).total_seconds()>age or (now-observed).total_seconds()>age:
            status="stale_evidence"
        elif r["capture_status"]!="complete" or (end-start).total_seconds()!=spec["max_age_seconds"]:
            status="partial_or_unknown_evidence"
        elif count and (valid < count or any(n < count for n in r["field_counts"].values())):
            status="quality_gap"
        elif count and (now-timestamp(last)).total_seconds()<=spec["max_age_seconds"] and valid>=spec["min_samples"]:
            status="usable_observed"
        elif spec["evidence_mode"]=="periodic":
            status="periodic_gap"
        else:
            status="event_driven_unobserved" if not count else "event_driven_insufficient"
        claims[slot]={"receipt_id":rid,"source_id":source,"monitor_id":mid,"status":status,"window_start":r["window_start"],
                      "window_end":r["window_end"],"event_count":count,"valid_count":valid,"last_event_at":last,
                      "field_counts":r["field_counts"],"claim_digest":digest(r)}
    results=[]
    for x in expected["expectations"]:
        receipts=[claims[(x["expectation_id"],s)] for s in x["signal"]["source_ids"] if (x["expectation_id"],s) in claims]
        missing=sorted(set(x["signal"]["source_ids"])-{r["source_id"] for r in receipts})
        statuses={r["status"] for r in receipts}
        if x["asset_status"]!="observed_current":
            status="asset_stale_review"
        elif "usable_observed" in statuses:
            status="usable_observed"
        elif "quality_gap" in statuses:
            status="quality_gap"
        elif "periodic_gap" in statuses and not missing and statuses=={"periodic_gap"}:
            status="periodic_gap"
        elif not missing and statuses=={"event_driven_unobserved"}:
            status="event_driven_unobserved"
        elif not missing and statuses<= {"event_driven_unobserved", "event_driven_insufficient"}:
            status="event_driven_insufficient"
        elif statuses=={"stale_evidence"} and not missing:
            status="stale_evidence"
        elif receipts:
            status="partial_or_unknown_evidence"
        else:
            status="no_delivery_evidence"
        results.append({**x,"delivery_status":status,"receipts":receipts,"sources_without_receipts":missing,
                        "source_review_required":bool(missing or statuses-{"usable_observed"})})
    summary={}
    for x in results:
        s=x["delivery_status"]; summary[s]=summary.get(s,0)+1
    return {"record_type":"telemetry_assurance","contract_version":"1.0","mode":"offline","tenant_id":tenant,
            "evaluated_at":evaluated_at,"graph_id":expected["graph_id"],"telemetry_profile_digest":expected["telemetry_profile_digest"],
            "monitor_policy_digest":digest(monitor_policy),"evidence_digest":digest(evidence),
            "results":results,"unprofiled_assets":expected["unprofiled_assets"],"inventory_coverage":expected["inventory_coverage"],
            "summary":summary,"enterprise_visibility":"not_established","live_authorization":False}
