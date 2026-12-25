#!/usr/bin/env python3
"""Replay deterministic JSON events against the supported Sigma subset.

This is a repository test harness, not a replacement for Sigma's backend
converters or a SIEM execution engine. Unsupported condition syntax fails closed.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
from typing import Any

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
CASE_FILE = ROOT / "tests/detection-cases.yaml"


def load_repo_file(relative: str) -> pathlib.Path:
    candidate = (ROOT / relative).resolve()
    if not candidate.is_relative_to(ROOT):
        raise ValueError(f"path escapes repository: {relative}")
    if not candidate.is_file():
        raise ValueError(f"repository file does not exist: {relative}")
    return candidate


def get_field(event: dict[str, Any], dotted: str) -> Any:
    value: Any = event
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def scalar_match(actual: Any, expected: Any, modifier: str | None) -> bool:
    actual_values = actual if isinstance(actual, list) else [actual]
    expected_values = expected if isinstance(expected, list) else [expected]
    for item in actual_values:
        for wanted in expected_values:
            # Sigma null matching covers both an absent field and an explicit
            # JSON null. Handle it before skipping null actual values.
            if modifier is None and item is None and wanted is None:
                return True
            if item is None:
                continue
            if modifier == "contains" and isinstance(item, str) and isinstance(wanted, str):
                if wanted.casefold() in item.casefold():
                    return True
            elif modifier == "endswith" and isinstance(item, str) and isinstance(wanted, str):
                if item.casefold().endswith(wanted.casefold()):
                    return True
            elif modifier == "startswith" and isinstance(item, str) and isinstance(wanted, str):
                if item.casefold().startswith(wanted.casefold()):
                    return True
            elif modifier is None and item == wanted:
                return True
    return False


def selection_match(event: dict[str, Any], selection: dict[str, Any]) -> bool:
    if not isinstance(selection, dict) or not selection:
        raise ValueError("Sigma selections must be non-empty mappings")
    for field, expected in selection.items():
        parts = str(field).split("|")
        if len(parts) > 2:
            raise ValueError(f"unsupported Sigma modifier chain: {field}")
        modifier = parts[1] if len(parts) == 2 else None
        if modifier not in {None, "contains", "endswith", "startswith"}:
            raise ValueError(f"unsupported Sigma modifier: {modifier}")
        if not scalar_match(get_field(event, parts[0]), expected, modifier):
            return False
    return True


def evaluate_condition(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    detection = rule.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise ValueError("Sigma rule has no detection condition")
    condition = str(detection["condition"]).strip()
    if any(token in condition for token in ("(", ")", "not ", "1 of ", "all of ", "*")):
        raise ValueError(f"condition syntax is outside replay harness subset: {condition}")
    selections = {name: value for name, value in detection.items() if name != "condition"}
    # Deliberately support only named selections joined by AND/OR. AND binds
    # tighter than OR, matching conventional boolean expression precedence.
    if not re.fullmatch(r"[A-Za-z0-9_]+(?:\s+(?:and|or)\s+[A-Za-z0-9_]+)*", condition):
        raise ValueError(f"unsupported condition expression: {condition}")
    or_terms = re.split(r"\s+or\s+", condition)
    for term in or_terms:
        names = re.split(r"\s+and\s+", term)
        results = []
        for name in names:
            if name not in selections:
                raise ValueError(f"condition references missing selection: {name}")
            results.append(selection_match(event, selections[name]))
        if all(results):
            return True
    return False


def run_cases() -> list[str]:
    manifest = yaml.safe_load(CASE_FILE.read_text(encoding="utf-8"))
    cases = manifest.get("cases", []) if isinstance(manifest, dict) else []
    errors: list[str] = []
    if not isinstance(cases, list) or not cases:
        return ["tests/detection-cases.yaml must contain a non-empty cases list"]
    seen: set[str] = set()
    for case in cases:
        case_id = str(case.get("id", "<missing>")) if isinstance(case, dict) else "<invalid>"
        try:
            if not isinstance(case, dict):
                raise ValueError("case must be a mapping")
            if not case_id or case_id in seen:
                raise ValueError(f"missing or duplicate case id: {case_id}")
            seen.add(case_id)
            rule = yaml.safe_load(load_repo_file(str(case["rule"])).read_text(encoding="utf-8"))
            event = json.loads(load_repo_file(str(case["event"])).read_text(encoding="utf-8"))
            if not isinstance(rule, dict) or not isinstance(event, dict):
                raise ValueError("rule and event must both be JSON/YAML objects")
            actual = evaluate_condition(event, rule)
            expected = case.get("expected_match")
            if not isinstance(expected, bool):
                raise ValueError("expected_match must be a boolean")
            if actual != expected:
                raise ValueError(f"expected match={expected}, got match={actual}")
            print(f"PASS {case_id}: {case.get('description', '')}")
        except Exception as exc:
            errors.append(f"{case_id}: {exc}")
    return errors


def main() -> int:
    errors = run_cases()
    for error in errors:
        print(f"FAIL {error}")
    print(f"Detection replay: {len(errors)} failure(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
