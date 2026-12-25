"""Read-only vulnerability intelligence adapters and exact component correlation.

Input files are independently acquired and attributed by the adopter. No
network, package installation, vulnerability scanning or response execution.
"""
from __future__ import annotations

from copy import deepcopy
from decimal import Decimal, ROUND_CEILING
import re
from datetime import datetime, timezone

from defense.engine import ContractError, digest, timestamp
from defense.enterprise import triage, validate_enterprise

MODEL = "intelligence-v1"
MAX_ROWS = 100_000
MAX_COMPONENTS = 2_048
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,23}")
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
# Deliberately narrow exact, versioned package URL subset. No range matching,
# canonicalization, aliases, CPE guessing, or implicit qualifier stripping.
PURL = re.compile(r"pkg:[a-z][a-z0-9.+-]*/[A-Za-z0-9_.%+/-]+@[A-Za-z0-9_.%+~-]+(?:\?[A-Za-z0-9_.%+~=&-]+)?(?:#[A-Za-z0-9_.%+/-]+)?")
KINDS = {
    "sbom": ("inventory", "max_inventory_age_seconds"),
    "advisories": ("exposure", "max_exposure_age_seconds"),
    "kev": ("kev", "max_intel_age_seconds"),
    "epss": ("epss", "max_intel_age_seconds"),
    "vex": ("exposure", "max_exposure_age_seconds"),
}


def require(condition, reason="invalid_intelligence_document"):
    if not condition:
        raise ContractError(reason)


def obj(value, keys=None):
    require(isinstance(value, dict))
    if keys is not None:
        require(set(value) == set(keys))
    return value


def rows(value, limit=MAX_ROWS):
    require(isinstance(value, list) and len(value) <= limit, "invalid_or_oversize_rows")
    return value


def matches(value, regex, limit=512):
    return isinstance(value, str) and len(value) <= limit and regex.fullmatch(value) is not None


def cve(value):
    require(matches(value, CVE, 32), "invalid_cve")
    return value


def identifier(value):
    require(matches(value, IDENT, 128), "invalid_identifier")
    return value


def purl(value):
    require(matches(value, PURL), "unsupported_package_url")
    return value


def external_time(value):
    """Normalize explicit timezone timestamps; preserve conservative seconds."""
    require(isinstance(value, str) and len(value) <= 40)
    require(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", value))
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        raise ContractError("invalid_source_timestamp") from None


def day_time(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value))
    result = value + "T00:00:00Z"
    timestamp(result)
    return result


def fresh(value, cutoff, age):
    delta = (timestamp(cutoff) - timestamp(value)).total_seconds()
    require(0 <= delta <= age, "stale_or_future_intelligence")


def ref(feed, key, observed_at=None):
    return {"source_id": feed["source_id"],
            "evidence_id": "intel-" + digest([feed["digest"], key]),
            "observed_at": observed_at or feed["observed_at"]}


def index_put(index, key, value):
    require(key not in index, "duplicate_intelligence_identity")
    index[key] = value


def parse_sbom(data):
    obj(data)
    require(data.get("bomFormat") == "CycloneDX" and data.get("specVersion") in ("1.5", "1.6", "1.7"),
            "unsupported_sbom")
    result, seen, skipped = {}, set(), 0
    pending = list(rows(data.get("components", []), MAX_COMPONENTS))
    if "metadata" in data:
        root = obj(data["metadata"]).get("component")
        if root is not None:
            pending.append(root)
    count = 0
    while pending:
        component = obj(pending.pop())
        count += 1
        require(count <= MAX_COMPONENTS, "too_many_components")
        pending.extend(rows(component.get("components", []), MAX_COMPONENTS))
        key, package = component.get("bom-ref"), component.get("purl")
        # Even skipped/no-PURL components must not shadow a known bom-ref.
        if key is not None:
            require(isinstance(key, str) and len(key) <= 512 and key not in seen,
                    "duplicate_or_invalid_bom_ref")
            seen.add(key)
        if not matches(package, PURL) or not key:
            skipped += 1
            continue
        component_id = key if matches(key, IDENT, 128) else "component-" + digest(key)
        index_put(result, component_id, package)
    return result, skipped


def parse_advisories(data, cutoff):
    """Curated vendor advisory export, not a generic vendor document parser."""
    obj(data, {"format", "records"})
    require(data["format"] == "wardlattice-advisories-v1")
    result = {}
    for record in rows(data["records"]):
        obj(record, {"cve_id", "advisory_id", "disclosed_at", "affected_purls", "patch_status", "cvss"})
        key = cve(record["cve_id"])
        identifier(record["advisory_id"])
        require(timestamp(record["disclosed_at"]) <= timestamp(cutoff), "future_disclosure")
        require(record["patch_status"] in ("available", "unavailable", "unknown"))
        cvss = record["cvss"]
        if cvss is not None:
            obj(cvss, {"version", "base_tenths"})
            require(cvss["version"] in ("3.0", "3.1", "4.0") and type(cvss["base_tenths"]) is int
                    and 0 <= cvss["base_tenths"] <= 100)
        packages = rows(record["affected_purls"], MAX_COMPONENTS)
        require(packages)
        for package in packages:
            index_put(result, (purl(package), key), record)
        require(len(result) <= MAX_ROWS, "too_many_advisory_matches")
    return result


def parse_kev(data, cutoff, age):
    obj(data)
    released = external_time(data.get("dateReleased"))
    fresh(released, cutoff, age)
    entries = rows(data.get("vulnerabilities"))
    require(type(data.get("count")) is int and data["count"] == len(entries), "kev_count_mismatch")
    result = {}
    for item in entries:
        obj(item)
        key = cve(item.get("cveID"))
        require(timestamp(day_time(item.get("dateAdded"))) <= timestamp(released), "future_kev_entry")
        index_put(result, key, released)
    return result


def parse_epss(data, cutoff, age):
    """FIRST v1 JSON lookup response. Missing or unreturned CVEs are unknown."""
    obj(data)
    require(data.get("status") == "OK" and type(data.get("status-code")) is int
            and data["status-code"] == 200 and data.get("version") == "1.0", "epss_feed_error")
    entries = rows(data.get("data"))
    require(type(data.get("total")) is int and type(data.get("offset")) is int
            and data["offset"] >= 0 and data["total"] >= data["offset"] + len(entries))
    result = {}
    for item in entries:
        obj(item)
        key = cve(item.get("cve"))
        observed = day_time(item.get("date"))
        fresh(observed, cutoff, age)
        value = item.get("epss")
        require(isinstance(value, str) and re.fullmatch(r"(?:0(?:\.\d{1,12})?|1(?:\.0{1,12})?)", value))
        # Round upward to avoid undershooting a risk threshold.
        probability = int((Decimal(value) * 10000).to_integral_value(rounding=ROUND_CEILING))
        index_put(result, key, (probability, observed))
    return result


def parse_vex(data, cutoff, age):
    """OpenVEX exact product PURL and CVE-name subset; advisory-only output."""
    obj(data)
    require(data.get("@context") == "https://openvex.dev/ns/v0.2.0", "unsupported_vex")
    document_time = external_time(data.get("timestamp"))
    fresh(document_time, cutoff, age)
    result = {}
    for statement in rows(data.get("statements")):
        obj(statement)
        key = cve(obj(statement.get("vulnerability")).get("name"))
        status = statement.get("status")
        require(status in ("affected", "not_affected", "fixed", "under_investigation"))
        observed = external_time(statement.get("timestamp", document_time))
        fresh(observed, cutoff, age)
        require(timestamp(observed) <= timestamp(document_time), "vex_statement_after_document")
        products = rows(statement.get("products"), MAX_COMPONENTS)
        require(products)
        for product in products:
            package = purl(obj(product).get("@id"))
            # Subcomponent/product-context assertions are not flattened.
            require("subcomponents" not in product, "unsupported_vex_subcomponents")
            index_put(result, (package, key), (status, observed))
        require(len(result) <= MAX_ROWS, "too_many_vex_statements")
    return result


def _feed(bundle, kind, profile, captured):
    feed = obj(bundle["feeds"][kind], {"source_id", "observed_at", "data"})
    category, age_key = KINDS[kind]
    require(identifier(feed["source_id"]) in profile["source_allowlists"][category],
            "intelligence_source_not_allowlisted")
    fresh(feed["observed_at"], captured, profile[age_key])
    return {**feed, "digest": digest(feed)}


def _deltas(previous, current):
    prior = {entry["exposure_id"]: entry for entry in previous["exposures"]} if previous else {}
    now = {entry["exposure_id"]: entry for entry in current["exposures"]}
    result = []
    for key in sorted(prior.keys() | now.keys()):
        before, after = prior.get(key), now.get(key)
        if before is None:
            status = "newly_observed"
        elif after is None:
            status = "not_observed_review_required"
        elif before["component_id"] != after["component_id"] or before["cve_id"] != after["cve_id"]:
            status = "identity_changed_review_required"
        elif before == after:
            status = "unchanged"
        else:
            status = "changed_reassess"
        result.append({"exposure_id": key, "status": status})
    return result


def reassess(base, profile, bundle, evaluated_at, previous=None):
    """Create a partial, traceable snapshot and triage; never authorize action."""
    validate_enterprise("snapshot", base)
    validate_enterprise("profile", profile)
    timestamp(evaluated_at)
    captured = base["captured_at"]
    fresh(captured, evaluated_at, profile["max_snapshot_age_seconds"])
    obj(bundle, {"contract_version", "scope", "feeds"})
    require(bundle["contract_version"] == "1.0" and bundle["scope"] == base["scope"], "intelligence_scope_mismatch")
    obj(bundle["feeds"])
    require({"sbom", "advisories"} <= bundle["feeds"].keys() <= KINDS.keys(), "invalid_feed_set")
    feeds = {kind: _feed(bundle, kind, profile, captured) for kind in sorted(bundle["feeds"])}
    require(feeds["sbom"]["source_id"] != feeds["advisories"]["source_id"], "nonindependent_inventory_advisory")
    sbom, advisory = feeds["sbom"], feeds["advisories"]
    components, skipped = parse_sbom(sbom["data"])
    advisories = parse_advisories(advisory["data"], advisory["observed_at"])
    intel_age = profile["max_intel_age_seconds"]
    kev = parse_kev(feeds["kev"]["data"], feeds["kev"]["observed_at"], intel_age) if "kev" in feeds else {}
    epss = parse_epss(feeds["epss"]["data"], feeds["epss"]["observed_at"], intel_age) if "epss" in feeds else {}
    vex = parse_vex(feeds["vex"]["data"], feeds["vex"]["observed_at"],
                    profile["max_exposure_age_seconds"]) if "vex" in feeds else {}
    # Source timestamps cannot be made fresh by replaying an old document.
    for value in kev.values():
        fresh(value, captured, intel_age)
    for _, observed in epss.values():
        fresh(observed, captured, intel_age)
    for _, observed in vex.values():
        fresh(observed, captured, profile["max_exposure_age_seconds"])

    if previous is not None:
        validate_enterprise("snapshot", previous)
        require(previous["scope"] == base["scope"], "previous_scope_mismatch")
        require(timestamp(previous["captured_at"]) < timestamp(captured), "previous_not_older")
        require(all(e["scope"] == previous["scope"] for e in previous["exposures"]), "previous_scope_mismatch")
        require(len({e["exposure_id"] for e in previous["exposures"]}) == len(previous["exposures"]),
                "duplicate_previous_exposure")

    snapshot = deepcopy(base)
    snapshot["coverage"] = "partial"  # Exact positive matches cannot certify complete inventory or applicability.
    base_assessment = triage(base, profile, evaluated_at)
    bundle_digest = digest(bundle)
    snapshot["snapshot_id"] = "intel-" + digest([MODEL, digest(base), bundle_digest, digest(profile)])
    by_key = {}
    for entry in snapshot["exposures"]:
        require(entry["scope"] == base["scope"], "base_exposure_scope_mismatch")
        if entry["cve_id"] is not None:
            index_put(by_key, (entry["component_id"], entry["cve_id"]), entry)
    matched, notes = [], []
    by_package = {}
    for (package, key), record in advisories.items():
        by_package.setdefault(package, []).append((key, record))
    for component, package in sorted(components.items()):
        for key, record in sorted(by_package.get(package, [])):
            evidence = ref(advisory, [component, package, key, sbom["digest"]],
                           min(sbom["observed_at"], advisory["observed_at"]))
            entry = by_key.get((component, key))
            if entry is None:
                entry = {
                    "exposure_id": "exposure-" + digest([base["scope"], component, package, key]),
                    "component_id": component, "scope": deepcopy(base["scope"]), "provenance": evidence,
                    "classification": "known_vulnerability", "cve_id": key, "advisory_id": record["advisory_id"],
                    "disclosed_at": record["disclosed_at"], "applicability": "affected",
                    "patch_status": record["patch_status"], "mitigation_status": "unknown",
                    "exploitation_status": "unknown", "exploitation_evidence": None,
                    "cvss": None, "epss": None, "kev": None,
                }
                snapshot["exposures"].append(entry)
                by_key[(component, key)] = entry
            else:
                # Conflicting independent baseline claims must not disappear.
                if entry["applicability"] != "affected" or entry["patch_status"] != record["patch_status"]:
                    notes.append({"exposure_id": entry["exposure_id"], "reason": "baseline_advisory_conflict"})
                    if entry["applicability"] in ("unknown", "not_affected"):
                        entry["applicability"] = "suspected_affected"
                    if entry["patch_status"] != record["patch_status"]:
                        entry["patch_status"] = "unknown"
            if record["cvss"] is not None:
                require(advisory["source_id"] in profile["source_allowlists"]["cvss"], "cvss_source_not_allowlisted")
                candidate = {**record["cvss"], "reference_type": "cve", "reference_id": key,
                             "provenance": ref(advisory, [key, "cvss"])}
                if entry["cvss"] is None:
                    entry["cvss"] = candidate
                elif entry["cvss"]["base_tenths"] != candidate["base_tenths"]:
                    notes.append({"exposure_id": entry["exposure_id"], "reason": "cvss_conflict"})
                    if candidate["base_tenths"] > entry["cvss"]["base_tenths"]:
                        entry["cvss"] = candidate
            matched.append({"exposure_id": entry["exposure_id"], "component_id": component, "purl": package,
                            "cve_id": key, "match_evidence": evidence})
            require(len(snapshot["exposures"]) <= 128, "too_many_exposures")

    # Enrich all CVE-bearing baseline exposures, including ones not in this SBOM.
    # No CVE assignment, zero-day resolution, patch or VEX-based clearance.
    for entry in snapshot["exposures"]:
        key = entry["cve_id"]
        if key in kev:
            prior = entry["kev"]
            if prior and prior["status"] == "not_listed":
                notes.append({"exposure_id": entry["exposure_id"], "reason": "kev_conflict"})
            if (prior is None or prior["status"] != "listed"
                    or timestamp(kev[key]) > timestamp(prior["provenance"]["observed_at"])):
                entry["kev"] = {"cve_id": key, "status": "listed", "provenance": ref(feeds["kev"], key, kev[key])}
        if key in epss:
            probability, observed = epss[key]
            prior = entry["epss"]
            if prior is None or timestamp(observed) > timestamp(prior["provenance"]["observed_at"]):
                entry["epss"] = {"cve_id": key, "probability_basis_points": probability,
                                 "provenance": ref(feeds["epss"], key, observed)}
            elif timestamp(observed) == timestamp(prior["provenance"]["observed_at"]) and probability != prior["probability_basis_points"]:
                notes.append({"exposure_id": entry["exposure_id"], "reason": "epss_conflict"})
                if probability > prior["probability_basis_points"]:
                    entry["epss"] = {"cve_id": key, "probability_basis_points": probability,
                                     "provenance": ref(feeds["epss"], key, observed)}
    vex_assertions = []
    vex_by_package = {}
    for (pkg, key), value in vex.items():
        vex_by_package.setdefault(pkg, []).append((key, value))
    for component, package in sorted(components.items()):
        for key, (status, observed) in sorted(vex_by_package.get(package, [])):
            vex_assertions.append({"component_id": component, "purl": package, "cve_id": key, "status": status,
                                   "provenance": ref(feeds["vex"], [package, key], observed)})
            require(len(vex_assertions) <= MAX_COMPONENTS, "too_many_vex_matches")
            exposure = by_key.get((component, key))
            if exposure is not None and status in ("not_affected", "fixed"):
                notes.append({"exposure_id": exposure["exposure_id"], "reason": "vex_clearance_requires_independent_review"})
            elif exposure is None:
                notes.append({"component_id": component, "cve_id": key, "reason": "vex_without_advisory_match_review"})

    snapshot["exposures"].sort(key=lambda item: item["exposure_id"])
    assessment = triage(snapshot, profile, evaluated_at)
    return {
        "record_type": "intelligence_reassessment", "contract_version": "1.0", "model": MODEL,
        "mode": "simulation", "bundle_digest": bundle_digest, "base_digest": digest(base),
        "previous_digest": digest(previous) if previous is not None else None,
        "feed_digests": {kind: feed["digest"] for kind, feed in feeds.items()},
        "unprovided_feeds": sorted(KINDS.keys() - feeds.keys()),
        "coverage": "partial", "component_count": len(components), "skipped_components": skipped,
        "base_triage_status": base_assessment["status"], "base_review_reasons": base_assessment["review_reasons"],
        "matches": matched, "vex_assertions": vex_assertions, "review_notes": notes,
        "changes": _deltas(previous, snapshot), "snapshot": snapshot, "triage": assessment,
        "execution": {"status": "not_executed", "live_authorization": False},
    }
