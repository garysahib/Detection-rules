"""Offline source -> normalized contract -> detection -> backend compatibility checks.

This validates repository fixtures and declared projections. It does not execute
Elastic ingest pipelines, Splunk SPL, or prove live SIEM behavior.
"""
from pathlib import Path
import json
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[1]
MATRIX = ROOT / "tests/interoperability/matrix.yaml"
SIGMA_RULE = ROOT / "endpoint/windows/process_creation/suspicious_powershell_encoded_command.yml"


def repo_file(value):
    candidate = (ROOT / value).resolve()
    try:
        candidate.relative_to(ROOT.resolve())
    except ValueError as exc:
        raise ValueError(f"path escapes repository: {value}") from exc
    if not candidate.is_file():
        raise ValueError(f"required file does not exist: {value}")
    return candidate


def detect_encoded_powershell(event):
    process = event.get("process") or {}
    name = (process.get("name") or "").lower()
    command = (process.get("cmd_line") or process.get("command_line") or "").lower()
    return name.endswith("powershell.exe") and bool(
        re.search(r"(^|\s)-(enc|encodedcommand)(\s|$)", command)
    )


def validate():
    matrix = yaml.safe_load(MATRIX.read_text(encoding="utf-8"))
    sources = matrix["sources"]
    backends = matrix["backends"]
    coverage = matrix["coverage"]
    expected_pairs = {(s, b) for s in sources for b in backends}
    actual_pairs = {(x["source"], x["backend"]) for x in coverage}
    if actual_pairs != expected_pairs or len(coverage) != len(expected_pairs):
        raise ValueError("coverage must declare every source/backend pair exactly once")

    for source_id, source in sources.items():
        fixture = json.loads(repo_file(source["fixture"]).read_text(encoding="utf-8"))
        manifest = yaml.safe_load(repo_file(source["manifest"]).read_text(encoding="utf-8"))
        contract = source["contract"]
        if manifest["fixture"]["path"] != source["fixture"]:
            raise ValueError(f"{source_id}: fixture path differs from its manifest")
        if fixture.get("metadata", {}).get("version") != contract["version"]:
            raise ValueError(f"{source_id}: normalized schema version mismatch")
        if fixture.get("class_uid") != contract["class_uid"]:
            raise ValueError(f"{source_id}: normalized class_uid mismatch")
        if manifest["contract"]["version"] != contract["version"]:
            raise ValueError(f"{source_id}: manifest contract version mismatch")
        expected = source.get("expected_detection", False)
        actual = detect_encoded_powershell(fixture)
        if actual is not expected:
            raise ValueError(f"{source_id}: detection outcome {actual}, expected {expected}")

    rule = yaml.safe_load(SIGMA_RULE.read_text(encoding="utf-8"))
    detection = rule["detection"]
    if detection["condition"] != "selection_image and selection_encoded":
        raise ValueError("portable Sigma condition changed; update interoperability semantics")
    if not any("powershell.exe" in str(v).lower() for v in detection["selection_image"].values()):
        raise ValueError("Sigma process image predicate is missing")
    if not any("encodedcommand" in str(v).lower() or " -enc " in str(v).lower()
               for v in detection["selection_encoded"].values()):
        raise ValueError("Sigma encoded argument predicate is missing")

    elastic = json.loads(repo_file(backends["elastic"]["projection"]).read_text(encoding="utf-8"))
    elastic_script = " ".join(p.get("script", {}).get("source", "") for p in elastic["processors"])
    for token in ("class_uid == 1007", "ctx.process.command_line", "ctx.host.name", "ctx.user.name"):
        if token not in elastic_script:
            raise ValueError(f"Elastic projection missing expected mapping behavior: {token}")
    if any("drop" in processor for processor in elastic["processors"]):
        raise ValueError("Elastic projection must not drop source events")

    splunk_map = yaml.safe_load(repo_file(backends["splunk"]["projection"]).read_text(encoding="utf-8"))
    mappings = {item["source"]: item["target"] for item in splunk_map["field_mappings"]}
    for field, target in (("process.name", "process_name"), ("process.cmd_line", "process"), ("time", "_time")):
        if mappings.get(field) != target:
            raise ValueError(f"Splunk CIM projection mismatch: {field} -> {target}")
    spl = repo_file(backends["splunk"]["query"]).read_text(encoding="utf-8").lower()
    for token in ('process_name="powershell.exe"', "encodedcommand", "source_rule_id"):
        if token not in spl:
            raise ValueError(f"Splunk reference search missing expected predicate/identity: {token}")

    for item in coverage:
        if item["status"] not in {"supported-reference", "not-applicable"}:
            raise ValueError(f"unknown coverage status: {item['status']}")
        if not item.get("rationale"):
            raise ValueError("every matrix entry requires a rationale")
        source = sources[item["source"]]
        if source.get("expected_detection") and item["status"] != "supported-reference":
            raise ValueError("positive detection source must have supported backend reference coverage")
        if not source.get("expected_detection") and item["status"] != "not-applicable":
            raise ValueError("non-matching telemetry must be explicitly marked not-applicable")

    return len(sources), len(backends), len(coverage)


def main():
    try:
        source_count, backend_count, pair_count = validate()
    except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError, yaml.YAMLError) as exc:
        print(f"Interoperability validation failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"Interoperability contract validation passed: {source_count} sources, "
        f"{backend_count} backends, {pair_count} declared paths. "
        "Offline reference checks only; no live SIEM execution."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
