"""Validate source adapter manifests and telemetry fixture manifests."""
from pathlib import Path
import json
import sys

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_SCHEMA = ROOT / "schemas/contracts/telemetry-fixture-manifest.schema.json"
OCSF_LOCK = ROOT / "schemas/ocsf/versions.lock.yaml"


def safe_repo_file(value, label):
    candidate = (ROOT / value).resolve()
    try:
        candidate.relative_to(ROOT.resolve())
    except ValueError as exc:
        raise ValueError(f"{label} escapes the repository") from exc
    if not candidate.is_file():
        raise ValueError(f"{label} does not exist: {value}")
    return candidate


def validate_adapter(path):
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    required = ("adapter_contract_version", "source", "collection", "normalization",
                "provenance", "quality", "coverage")
    if not isinstance(data, dict) or any(key not in data for key in required):
        raise ValueError(f"{path.relative_to(ROOT)}: adapter manifest is missing required sections")
    source = data["source"]
    for key in ("id", "producer", "product", "integration", "adapter_version", "event_families"):
        if not source.get(key):
            raise ValueError(f"{path.relative_to(ROOT)}: source.{key} is required")
    normalization = data["normalization"]
    if not normalization.get("preferred_contract") or not normalization.get("contract_version"):
        raise ValueError(f"{path.relative_to(ROOT)}: normalized contract and version are required")
    if normalization.get("preserve_original_event") is not True:
        raise ValueError(f"{path.relative_to(ROOT)}: original event preservation is mandatory")
    if normalization.get("preserve_unmapped_fields") is not True:
        raise ValueError(f"{path.relative_to(ROOT)}: unmapped field preservation is mandatory")
    quality = data["quality"]
    if quality.get("unknown_schema_behavior") != "quarantine":
        raise ValueError(f"{path.relative_to(ROOT)}: unknown schemas must be quarantined")
    if quality.get("malformed_event_behavior") != "quarantine":
        raise ValueError(f"{path.relative_to(ROOT)}: malformed events must be quarantined")
    coverage = data["coverage"]
    if coverage.get("pre_detection_sampling") is not False or coverage.get("pre_detection_dropping") is not False:
        raise ValueError(f"{path.relative_to(ROOT)}: pre-detection sampling/dropping is prohibited")


def validate_fixture_manifest(path, lock):
    manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
    schema = json.loads(MANIFEST_SCHEMA.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(manifest), key=lambda error: list(error.path))
    if errors:
        raise ValueError(f"{path.relative_to(ROOT)}: {errors[0].message}")
    fixture_path = safe_repo_file(manifest["fixture"]["path"], "fixture.path")
    level = manifest["validation"]["level"]
    contract = manifest["contract"]
    if level == "upstream-schema":
        schema_ref = contract.get("schema_ref")
        if not schema_ref:
            raise ValueError(f"{path}: upstream-schema validation requires contract.schema_ref")
        compiled_schema = json.loads(safe_repo_file(schema_ref, "contract.schema_ref").read_text(encoding="utf-8"))
        event = json.loads(fixture_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(compiled_schema)
        errors = list(Draft202012Validator(compiled_schema).iter_errors(event))
        if errors:
            raise ValueError(f"{path}: upstream schema validation failed: {errors[0].message}")
    elif contract["type"] == "ocsf":
        version = contract["version"]
        if version not in lock["versions"]:
            raise ValueError(f"{path}: OCSF version {version} is not pinned")
        event = json.loads(fixture_path.read_text(encoding="utf-8"))
        if event.get("metadata", {}).get("version") != version:
            raise ValueError(f"{path}: fixture metadata.version does not match manifest contract.version")
        expected_class = contract.get("ocsf_class_uid")
        if expected_class is not None and event.get("class_uid") != expected_class:
            raise ValueError(f"{path}: fixture class_uid does not match manifest")
    if manifest["fixture"]["kind"] == "sanitized-production":
        if not manifest["fixture"].get("redaction") or not manifest["fixture"].get("evidence_reference"):
            raise ValueError(f"{path}: sanitized-production fixtures require redaction and evidence_reference")


def main():
    try:
        lock = yaml.safe_load(OCSF_LOCK.read_text(encoding="utf-8"))
        if not isinstance(lock, dict) or not lock.get("default_version") or not lock.get("versions"):
            raise ValueError("OCSF version lock is incomplete")
        adapters = sorted((ROOT / "sources").glob("**/adapter.yaml"))
        fixtures = sorted((ROOT / "tests/fixtures").glob("**/manifest.yaml"))
        for path in adapters:
            validate_adapter(path)
        if not fixtures:
            raise ValueError("no telemetry fixture manifests found")
        for path in fixtures:
            validate_fixture_manifest(path, lock)
        print(f"Telemetry contract validation passed ({len(adapters)} adapter(s), {len(fixtures)} fixture manifest(s)).")
        return 0
    except (OSError, json.JSONDecodeError, yaml.YAMLError, ValueError, TypeError) as exc:
        print(f"Telemetry contract validation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
