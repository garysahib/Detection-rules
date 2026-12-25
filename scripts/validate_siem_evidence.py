#!/usr/bin/env python3
"""Validate adopter-produced SIEM execution evidence against repository cases.

This checks evidence shape, coverage, and expected outcomes. It does not
connect to a SIEM, authenticate, execute queries, or certify runtime parity.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Any

import jsonschema
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = ROOT / "backends/adopter-evidence.schema.json"
CASES = ROOT / "tests/detection-cases.yaml"
CATALOG = ROOT / "catalog/detections.yaml"


def validate_evidence(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        evidence: Any = json.loads(path.read_text(encoding="utf-8"))
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        validator = jsonschema.Draft202012Validator(
            schema, format_checker=jsonschema.FormatChecker()
        )
        schema_errors = sorted(
            validator.iter_errors(evidence),
            key=lambda item: list(map(str, item.absolute_path)),
        )
        errors.extend(
            f"schema: {'.'.join(str(part) for part in error.absolute_path) or '<root>'}: {error.message}"
            for error in schema_errors
        )
        if errors:
            return errors

        case_manifest = yaml.safe_load(CASES.read_text(encoding="utf-8"))
        catalog = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
        rule_to_detection = {entry["path"]: entry["id"] for entry in catalog["detections"]}
        expected_by_detection: dict[str, dict[str, bool]] = {}
        for case in case_manifest["cases"]:
            detection_id = rule_to_detection.get(case["rule"])
            if detection_id:
                expected_by_detection.setdefault(detection_id, {})[case["id"]] = case["expected_match"]

        seen_detections: set[str] = set()
        for detection in evidence["detections"]:
            detection_id = detection["id"]
            if detection_id in seen_detections:
                errors.append(f"{detection_id}: duplicate detection entry")
                continue
            seen_detections.add(detection_id)
            expected_cases = expected_by_detection.get(detection_id)
            if expected_cases is None:
                errors.append(f"{detection_id}: detection is not in the catalog or has no replay cases")
                continue

            observed_ids: set[str] = set()
            for result in detection["cases"]:
                case_id = result["case_id"]
                if case_id in observed_ids:
                    errors.append(f"{detection_id}: duplicate case result {case_id}")
                    continue
                observed_ids.add(case_id)
                if case_id not in expected_cases:
                    errors.append(f"{detection_id}: unexpected case {case_id}")
                    continue
                if result["observed_match"] != expected_cases[case_id]:
                    errors.append(
                        f"{detection_id}/{case_id}: expected match={expected_cases[case_id]}, "
                        f"observed match={result['observed_match']}"
                    )

            missing = sorted(set(expected_cases) - observed_ids)
            if missing:
                errors.append(f"{detection_id}: missing case results: {', '.join(missing)}")

        if not errors:
            count = sum(len(item["cases"]) for item in evidence["detections"])
            print(
                f"PASS evidence: {evidence['siem']['product']} {evidence['siem']['version']} "
                f"via adapter {evidence['adapter']['id']} {evidence['adapter']['version']}; "
                f"{count} case result(s)"
            )
            print("NOTE: evidence is adopter-supplied; this validator does not independently verify SIEM execution.")
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        errors.append(f"unable to validate evidence: {exc}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=pathlib.Path, help="path to adopter-produced evidence JSON")
    args = parser.parse_args()
    path = args.evidence.resolve()
    if not path.is_file():
        print(f"FAIL evidence file not found: {path}")
        return 1
    errors = validate_evidence(path)
    for error in errors:
        print(f"FAIL {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
