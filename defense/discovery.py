"""Offline, tenant-scoped enterprise asset reconciliation.

Only independently acquired, normalized claims are accepted. No scanning,
cloud credentials, network discovery, telemetry ingestion, or authorization.
"""
from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import json
from pathlib import Path

from jsonschema import FormatChecker

from defense.engine import ContractError, StrictValidator, digest, timestamp

SCHEMA = Path(__file__).parent / "schemas" / "discovery-v1.json"
MODEL = "asset-reconciliation-v1"
MAX_SLICES = 512
MAX_OBSERVATIONS = 4096
MAX_RELATIONSHIPS = 4096
ATTRIBUTES = ("lifecycle", "environment", "network_exposure", "criticality")


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def validate(kind, value):
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    validator = StrictValidator({"$schema": schema["$schema"], "$defs": schema["$defs"],
                                 "$ref": "#/$defs/" + kind}, format_checker=FormatChecker())
    require(validator.is_valid(value), "invalid_discovery_" + kind)


def slice_key(record):
    return record["namespace"], record["kind"]


def asset_id(key):
    """Exact canonical stable identity, not a name/IP/fuzzy-match heuristic."""
    return "asset-" + digest(["wardlattice-asset-key-v1", key])


def relationship_id(source, target, kind):
    return "relationship-" + digest(["wardlattice-relationship-key-v1", source, target, kind])


def _unique(items, key, reason):
    result = {}
    for item in items:
        k = key(item)
        require(k not in result, reason)
        result[k] = item
    return result


def _profile(profile):
    validate("profile", profile)
    sources = _unique(profile["sources"], lambda s: s["source_id"], "duplicate_discovery_source")
    expected = {}
    for source_id, source in sources.items():
        require(bool(source["relationship_kinds"]) == bool(source["relationship_targets"]), "invalid_relationship_permission")
        for s in source["expected_slices"]:
            expected[(source_id, *slice_key(s))] = s
    require(len(expected) <= MAX_SLICES, "too_many_discovery_slices")
    return sources, expected


def _fresh(observed, now, limit):
    return 0 <= (now - timestamp(observed)).total_seconds() <= limit


def _provenance(batch, source, record, now):
    observed = timestamp(record["observed_at"])
    collected = timestamp(batch["collected_at"])
    require(observed <= collected <= now, "future_or_inconsistent_discovery_timestamp")
    fresh = _fresh(record["observed_at"], now, source["max_age_seconds"]) and _fresh(
        batch["collected_at"], now, source["max_age_seconds"])
    return {"source_id": source["source_id"], "source_kind": source["source_kind"],
            "independence_group": source["independence_group"], "batch_id": batch["batch_id"],
            "evidence_id": record["evidence_id"], "observed_at": record["observed_at"],
            "collected_at": batch["collected_at"], "claim_digest": digest(record), "fresh": fresh}


def _link_semantics(link):
    target = link["to"]["kind"]
    kind = link["kind"]
    target_kinds = {
        "runs_on": {"cloud_compute", "cluster", "namespace", "workload", "container", "host"},
        "exposes": {"api", "domain", "network_resource", "service"},
        "authenticates_as": {"human_identity", "service_identity"},
        "owned_by": {"team", "business_service"},
        "uses_component": {"software_component", "artifact"},
        "deployed_from": {"artifact"},
        "stores_data": {"database", "storage"},
        "uses_model": {"ai_model"},
        "uses_tool": {"ai_tool"},
        "routes_to": {"service", "workload", "api", "network_resource"},
    }
    require(kind not in target_kinds or target in target_kinds[kind], "invalid_relationship_target_kind")
    require(link["from"] != link["to"], "self_relationship_not_supported")


def _summary(claims):
    fresh = [p for p in claims if p["fresh"]]
    sources = sorted({p["source_id"] for p in fresh})
    groups = sorted({p["independence_group"] for p in fresh})
    return {
        "status": "observed_current" if fresh else "stale_only",
        "fresh_source_ids": sources,
        "stale_source_ids": sorted({p["source_id"] for p in claims if not p["fresh"]}),
        "attributed_independence_groups": groups,
        "corroboration": ("multiple_attributed_groups" if len(groups) > 1 else
                          "single_attributed_group" if groups else "no_fresh_claim"),
        "latest_observed_at": max(p["observed_at"] for p in claims),
    }


def _asset_node(key, claims):
    claims = sorted(claims, key=lambda c: (c["source_id"], c["evidence_id"]))
    fresh = [p for p in claims if p["fresh"]]
    resolution, review = {}, set()
    for attr in ATTRIBUTES:
        values = sorted({p["attributes"][attr] for p in fresh if p["attributes"][attr] != "unknown"})
        unknown = sorted({p["source_id"] for p in fresh if p["attributes"][attr] == "unknown"})
        mode = "conflicting" if len(values) > 1 else "reported" if values else "unknown"
        resolution[attr] = {"status": mode, "value": values[0] if len(values) == 1 else None,
                            "reported_values": values, "unknown_source_ids": unknown}
        if mode == "conflicting":
            review.add("attribute_conflict:" + attr)
        elif mode == "unknown":
            review.add("attribute_unknown:" + attr)
    if not fresh:
        review.add("no_fresh_asset_observation")
    if "retirement_reported" in resolution["lifecycle"]["reported_values"]:
        review.add("retirement_requires_independent_verification")
    return {"asset_id": asset_id(key), "key": deepcopy(key), **_summary(claims),
            "attributes": resolution, "review_reasons": sorted(review), "claims": claims}


def _edge(source, target, kind, claims, nodes):
    claims = sorted(claims, key=lambda c: (c["source_id"], c["evidence_id"]))
    from_id, to_id = asset_id(source), asset_id(target)
    endpoint_status = {name: nodes[aid]["status"] if aid in nodes else "not_observed"
                       for name, aid in (("from", from_id), ("to", to_id))}
    review = []
    if any(s != "observed_current" for s in endpoint_status.values()):
        review.append("relationship_endpoint_not_current")
    summary = _summary(claims)
    if summary["status"] != "observed_current":
        review.append("no_fresh_relationship_observation")
    return {"relationship_id": relationship_id(from_id, to_id, kind),
            "from_asset_id": from_id, "to_asset_id": to_id, "from_key": deepcopy(source),
            "to_key": deepcopy(target), "kind": kind, **summary,
            "endpoint_status": endpoint_status, "review_reasons": sorted(review), "claims": claims}


def reconcile(bundle, profile, evaluated_at):
    """Reconcile exactly scoped positive sightings; never infer absence or safety."""
    sources, expected = _profile(profile)
    now = timestamp(evaluated_at)
    # Cheap shape/size checks before full JSON Schema traversal.
    require(isinstance(bundle, dict) and isinstance(bundle.get("batches"), list)
            and len(bundle["batches"]) <= MAX_SLICES, "invalid_discovery_bundle")
    require(all(isinstance(b, dict) and isinstance(b.get("observations"), list)
                and isinstance(b.get("relationships"), list) for b in bundle["batches"]), "invalid_discovery_bundle")
    require(sum(len(b["observations"]) for b in bundle["batches"]) <= MAX_OBSERVATIONS, "too_many_discovery_observations")
    require(sum(len(b["relationships"]) for b in bundle["batches"]) <= MAX_RELATIONSHIPS, "too_many_discovery_relationships")
    validate("bundle", bundle)
    require(bundle["tenant_id"] == profile["tenant_id"], "discovery_tenant_mismatch")
    asset_claims, edge_claims = defaultdict(list), defaultdict(list)
    asset_keys, edge_keys, coverage = {}, {}, {}
    evidence_ids, batch_ids = set(), set()

    def evidence(eid):
        require(eid not in evidence_ids, "duplicate_discovery_evidence")
        evidence_ids.add(eid)

    for batch in bundle["batches"]:
        require(batch["tenant_id"] == profile["tenant_id"], "discovery_tenant_mismatch")
        source_id = batch["source_id"]
        require(source_id in sources, "discovery_source_not_allowlisted")
        source = sources[source_id]
        k = (source_id, *slice_key(batch["slice"]))
        require(k in expected, "discovery_slice_not_allowlisted")
        require(k not in coverage and batch["batch_id"] not in batch_ids, "duplicate_discovery_batch_or_slice")
        batch_ids.add(batch["batch_id"])
        evidence(batch["coverage_evidence_id"])
        require(timestamp(batch["collected_at"]) <= now, "future_or_inconsistent_discovery_timestamp")
        require(batch["asset_count"] == len(batch["observations"]) and
                batch["relationship_count"] == len(batch["relationships"]), "discovery_count_mismatch")
        allowed_targets = {slice_key(s) for s in source["relationship_targets"]}
        seen_assets, seen_links = set(), set()
        stale_assets, stale_links = 0, 0

        def check_key(key, origin=True):
            require(key["tenant_id"] == profile["tenant_id"], "discovery_tenant_mismatch")
            if origin:
                require(slice_key(key) == slice_key(batch["slice"]), "discovery_observation_outside_slice")
            else:
                require(slice_key(key) in allowed_targets, "discovery_relationship_target_not_allowlisted")

        for observation in batch["observations"]:
            key = observation["asset"]
            check_key(key)
            evidence(observation["evidence_id"])
            aid = asset_id(key)
            require(aid not in seen_assets, "duplicate_discovery_asset_in_slice")
            seen_assets.add(aid)
            proof = _provenance(batch, source, observation, now)
            stale_assets += int(not proof["fresh"])
            asset_keys[aid] = key
            claim={**proof, "attributes": deepcopy(observation["attributes"])}
            if "repository_metadata" in observation:
                m=observation["repository_metadata"]
                require(key["kind"]=="source_repository" and source["source_kind"]=="cicd" and key["native_id"]=="github.com/repository/"+m["repository_id"],"repository_metadata_scope_mismatch")
                claim["repository_metadata"]=deepcopy(m)
            asset_claims[aid].append(claim)
        for link in batch["relationships"]:
            check_key(link["from"])
            check_key(link["to"], origin=False)
            require(link["kind"] in source["relationship_kinds"], "discovery_relationship_not_allowlisted")
            _link_semantics(link)
            evidence(link["evidence_id"])
            rid = relationship_id(asset_id(link["from"]), asset_id(link["to"]), link["kind"])
            require(rid not in seen_links, "duplicate_discovery_relationship_in_slice")
            seen_links.add(rid)
            proof = _provenance(batch, source, link, now)
            stale_links += int(not proof["fresh"])
            edge_keys[rid] = (link["from"], link["to"], link["kind"])
            edge_claims[rid].append(proof)
        if not _fresh(batch["collected_at"], now, source["max_age_seconds"]):
            status = "stale"
        elif stale_assets or stale_links:
            status = "stale_records_review_required"
        else:
            status = "claimed_complete" if batch["coverage"] == "complete" else batch["coverage"]
        coverage[k] = {"source_id": source_id, "source_kind": source["source_kind"],
                       "independence_group": source["independence_group"], "slice": deepcopy(batch["slice"]),
                       "status": status, "declared_coverage": batch["coverage"], "batch_id": batch["batch_id"],
                       "coverage_evidence_id": batch["coverage_evidence_id"], "collected_at": batch["collected_at"],
                       "asset_count": batch["asset_count"], "relationship_count": batch["relationship_count"],
                       "stale_asset_count": stale_assets, "stale_relationship_count": stale_links,
                       "batch_digest": digest(batch)}

    for k, s in expected.items():
        if k not in coverage:
            source = sources[k[0]]
            coverage[k] = {"source_id": source["source_id"], "source_kind": source["source_kind"],
                           "independence_group": source["independence_group"], "slice": deepcopy(s),
                           "status": "missing", "declared_coverage": None, "batch_id": None,
                           "coverage_evidence_id": None, "collected_at": None, "asset_count": None,
                           "relationship_count": None, "stale_asset_count": None,
                           "stale_relationship_count": None, "batch_digest": None}
    nodes = {aid: _asset_node(asset_keys[aid], claims) for aid, claims in sorted(asset_claims.items())}
    edges = [_edge(*edge_keys[rid], claims, nodes) for rid, claims in sorted(edge_claims.items())]
    inventory = [coverage[k] for k in sorted(coverage)]
    gaps = [c for c in inventory if c["status"] != "claimed_complete"]
    report = {"record_type": "enterprise_asset_graph", "contract_version": "1.0", "model": MODEL,
            "mode": "offline", "tenant_id": profile["tenant_id"], "evaluated_at": evaluated_at,
            "graph_id": digest([MODEL, digest(bundle), digest(profile), evaluated_at]),
            "bundle_digest": digest(bundle), "profile_digest": digest(profile), "assets": list(nodes.values()),
            "relationships": edges, "coverage": inventory,
            "summary": {"observed_assets": sum(n["status"] == "observed_current" for n in nodes.values()),
                        "stale_only_assets": sum(n["status"] == "stale_only" for n in nodes.values()),
                        "assets_with_attribute_conflicts": sum(any(v["status"] == "conflicting" for v in n["attributes"].values()) for n in nodes.values()),
                        "relationships": len(edges),
                        "relationships_with_unobserved_or_stale_endpoints": sum("relationship_endpoint_not_current" in e["review_reasons"] for e in edges),
                        "expected_slices": len(inventory), "slices_claimed_complete": len(inventory) - len(gaps),
                        "slices_requiring_review": len(gaps),
                        "configured_coverage": "review_required" if gaps else "all_configured_slices_claim_complete",
                        "enterprise_visibility": "not_established", "telemetry_readiness": "not_assessed"},
            "live_authorization": False}
    validate("graph", report)
    return report


def repository_claim_state(node):
    """Fresh, source-attributed metadata only; no assertion of runtime state."""
    return sorted((c["source_id"],digest(c["repository_metadata"])) for c in node.get("claims",[]) if c["fresh"] and "repository_metadata" in c)


def compare(previous_bundle, previous_at, bundle, profile, evaluated_at):
    """Re-evaluate prior input under the same independently supplied profile.

    Missing current sightings stay explicitly unresolved; no deletion/closure.
    """
    require(timestamp(previous_at) < timestamp(evaluated_at), "discovery_previous_not_older")
    previous = reconcile(previous_bundle, profile, previous_at)
    current = reconcile(bundle, profile, evaluated_at)
    require(previous["bundle_digest"] != current["bundle_digest"], "discovery_bundle_replayed")

    def changes(old, new, id_key, key_names):
        left, right = [{r[id_key]: r for r in data} for data in (old, new)]
        result = []
        for key in sorted(left.keys() | right.keys()):
            before, after = left.get(key), right.get(key)
            if after is None:
                status = "not_observed_review_required"
            elif after["status"] == "stale_only":
                status = "stale_review_required"
            elif before is None:
                status = "newly_observed"
            elif before["status"] == "stale_only":
                status = "observed_again"
            elif any(before.get(f) != after.get(f) for f in ("attributes", "fresh_source_ids", "corroboration", "endpoint_status")) or repository_claim_state(before)!=repository_claim_state(after):
                status = "claims_changed_review"
            else:
                status = "still_observed"
            item = after or before
            result.append({id_key: key, **{name: deepcopy(item[name]) for name in key_names},
                           "status": status, "previous_status": before["status"] if before else None,
                           "current_status": after["status"] if after else None})
        return result

    report = {"record_type": "asset_graph_comparison", "contract_version": "1.0", "mode": "offline",
            "previous_graph_id": previous["graph_id"], "previous_bundle_digest": previous["bundle_digest"],
            "current_graph": current, "asset_changes": changes(previous["assets"], current["assets"], "asset_id", ("key",)),
            "relationship_changes": changes(previous["relationships"], current["relationships"], "relationship_id",
                                            ("from_asset_id", "to_asset_id", "kind")),
            "absence_is_retirement": False, "live_authorization": False}
    validate("comparison", report)
    return report
