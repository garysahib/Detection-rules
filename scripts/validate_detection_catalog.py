#!/usr/bin/env python3
"""Validate Sigma and behavioral detector entries in the governed catalog."""
from __future__ import annotations

import pathlib
import sys
import uuid

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
TAXONOMY = ROOT / "taxonomy/domains.yaml"
CATALOG = ROOT / "catalog/detections.yaml"
EXCLUDED = {
    ".git", ".github", "tests", "templates", "vendor", "pipelines", "docs",
    "schemas", "sources", "splunk", "elastic", "backends", "catalog", "taxonomy",
    "behavioral", ".venv",
}
LIFECYCLES = {"experimental", "test", "stable", "deprecated"}
MATURITIES = {"initial", "developing", "validated", "operational"}
BACKEND_STATES = {"validated", "partial", "unsupported", "not-tested"}


def sigma_files() -> set[str]:
    return {
        p.relative_to(ROOT).as_posix()
        for p in ROOT.rglob("*")
        if p.is_file() and p.suffix in {".yml", ".yaml"}
        and not (set(p.relative_to(ROOT).parts) & EXCLUDED)
    }


def behavioral_files() -> set[str]:
    base = ROOT / "behavioral/detectors"
    return {p.relative_to(ROOT).as_posix() for p in base.rglob("*.yaml") if p.is_file()} if base.exists() else set()


def require(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def validate() -> list[str]:
    errors: list[str] = []
    try:
        taxonomy = yaml.safe_load(TAXONOMY.read_text(encoding="utf-8"))
        catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"unable to load taxonomy/catalog YAML: {exc}"]

    domains = taxonomy.get("domains", {}) if isinstance(taxonomy, dict) else {}
    records = catalog.get("detections", []) if isinstance(catalog, dict) else []
    require(isinstance(domains, dict) and bool(domains), "taxonomy domains must be a non-empty mapping", errors)
    require(isinstance(records, list), "catalog detections must be a list", errors)
    if not isinstance(records, list):
        return errors

    sigma_paths, behavioral_paths = sigma_files(), behavioral_files()
    registered_sigma: set[str] = set()
    registered_behavioral: set[str] = set()
    registered_ids: set[str] = set()

    for index, record in enumerate(records, 1):
        prefix = f"catalog record {index}"
        if not isinstance(record, dict):
            errors.append(f"{prefix}: must be a mapping")
            continue

        rid = str(record.get("id", ""))
        try:
            uuid.UUID(rid)
        except (ValueError, AttributeError):
            errors.append(f"{prefix}: id must be a valid UUID")
        if rid in registered_ids:
            errors.append(f"{prefix}: duplicate detection id {rid}")
        registered_ids.add(rid)

        detector_type = record.get("type", "sigma")
        path = str(record.get("path", ""))
        if not path or pathlib.PurePosixPath(path).is_absolute() or ".." in pathlib.PurePosixPath(path).parts:
            errors.append(f"{prefix}: path must be a safe repository-relative path")
            continue
        target_paths = behavioral_paths if detector_type == "behavioral" else sigma_paths if detector_type == "sigma" else set()
        registered = registered_behavioral if detector_type == "behavioral" else registered_sigma
        if detector_type not in {"sigma", "behavioral"}:
            errors.append(f"{prefix}: type must be sigma or behavioral")
            continue
        if path not in target_paths:
            errors.append(f"{prefix}: {detector_type} path does not identify a source file: {path}")
            continue
        if path in registered:
            errors.append(f"{prefix}: duplicate detector path {path}")
        registered.add(path)

        domain, platform, behavior = record.get("domain"), record.get("platform"), record.get("behavior")
        require(domain in domains, f"{prefix}: unknown domain {domain!r}", errors)
        if domain in domains:
            allowed = domains[domain].get("subdomains", [])
            if platform:
                require(platform in allowed, f"{prefix}: platform {platform!r} is not a declared {domain} subdomain", errors)
            if detector_type == "sigma":
                require(pathlib.PurePosixPath(path).parts[0] == domain,
                        f"{prefix}: Sigma rule path must be rooted under domain {domain}", errors)

        require(bool(behavior), f"{prefix}: behavior is required", errors)
        require(bool(record.get("owner")), f"{prefix}: owner is required", errors)
        require(record.get("lifecycle") in LIFECYCLES,
                f"{prefix}: lifecycle must be one of {sorted(LIFECYCLES)}", errors)
        require(record.get("maturity") in MATURITIES,
                f"{prefix}: maturity must be one of {sorted(MATURITIES)}", errors)
        require(bool(record.get("hypothesis")), f"{prefix}: detection hypothesis is required", errors)

        telemetry = record.get("telemetry", {})
        require(isinstance(telemetry, dict) and bool(telemetry.get("event_families")),
                f"{prefix}: telemetry.event_families is required", errors)
        require(isinstance(telemetry, dict) and bool(telemetry.get("required_fields")),
                f"{prefix}: telemetry.required_fields is required", errors)
        require(isinstance(telemetry, dict) and bool(telemetry.get("source_requirements")),
                f"{prefix}: telemetry.source_requirements is required", errors)

        attack = record.get("attack", {})
        require(isinstance(attack, dict) and isinstance(attack.get("techniques", []), list),
                f"{prefix}: attack.techniques must be a list when present", errors)
        testing = record.get("testing", {})
        require(isinstance(testing, dict) and bool(testing.get("evidence_level")),
                f"{prefix}: testing.evidence_level is required", errors)
        require(isinstance(testing, dict) and (testing.get("positive") or testing.get("negative")),
                f"{prefix}: positive or negative test coverage must be referenced", errors)

        backends = record.get("backends", {})
        require(isinstance(backends, dict) and bool(backends),
                f"{prefix}: at least one backend compatibility declaration is required", errors)
        if isinstance(backends, dict):
            for backend, declaration in backends.items():
                require(isinstance(declaration, dict), f"{prefix}: backend {backend} declaration must be a mapping", errors)
                if isinstance(declaration, dict):
                    require(declaration.get("status") in BACKEND_STATES,
                            f"{prefix}: backend {backend} status must be one of {sorted(BACKEND_STATES)}", errors)
                    if declaration.get("status") == "validated":
                        require(bool(declaration.get("evidence")),
                                f"{prefix}: validated backend {backend} requires evidence", errors)

        review = record.get("review", {})
        require(isinstance(review, dict) and bool(review.get("last_reviewed")),
                f"{prefix}: review.last_reviewed is required", errors)
        require(isinstance(review, dict) and bool(review.get("next_review")),
                f"{prefix}: review.next_review is required", errors)

        try:
            source = yaml.safe_load((ROOT / path).read_text(encoding="utf-8"))
            if detector_type == "sigma":
                require(isinstance(source, dict) and str(source.get("id")) == rid,
                        f"{prefix}: Sigma UUID does not match catalog UUID", errors)

                require(isinstance(source, dict) and source.get("status") == record.get("lifecycle"),
                        f"{prefix}: catalog lifecycle must match Sigma status", errors)
            else:
                require(isinstance(source, dict) and bool(source.get("id")),
                        f"{prefix}: behavioral detector ID is required", errors)
                require(isinstance(source, dict) and source.get("type") == "behavioral",
                        f"{prefix}: behavioral source must declare type: behavioral", errors)
                require(isinstance(source, dict) and source.get("status") == record.get("lifecycle"),
                        f"{prefix}: catalog lifecycle must match behavioral detector status", errors)
                require(isinstance(source, dict) and source.get("id") == record.get("detector_id"),
                        f"{prefix}: catalog detector_id must match behavioral source id", errors)
        except Exception as exc:
            errors.append(f"{prefix}: unable to read detector source: {exc}")

    for path in sorted(sigma_paths - registered_sigma):
        errors.append(f"Sigma rule is missing a catalog record: {path}")
    for path in sorted(registered_sigma - sigma_paths):
        errors.append(f"catalog references a non-Sigma path: {path}")
    for path in sorted(behavioral_paths - registered_behavioral):
        errors.append(f"behavioral detector is missing a catalog record: {path}")
    for path in sorted(registered_behavioral - behavioral_paths):
        errors.append(f"catalog references a non-behavioral path: {path}")
    return errors


def main() -> int:
    errors = validate()
    for error in errors:
        print(f"ERROR: {error}")
    print(f"Detection catalog validation: {len(errors)} issue(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
