#!/usr/bin/env python3
"""Repository-specific quality gates layered on top of Sigma CLI."""
from __future__ import annotations
import pathlib, re, sys, uuid
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXCLUDED = {".git", ".github", "tests", "templates", "vendor", "pipelines", "docs", "schemas", "sources", "splunk", "elastic", "catalog", "taxonomy", "backends", "behavioral", ".venv"}
REQUIRED = ("title", "id", "status", "description", "logsource", "detection", "level")
ALLOWED_STATUS = {"stable", "test", "experimental", "deprecated"}
ALLOWED_LEVEL = {"informational", "low", "medium", "high", "critical"}

def rule_files():
    return sorted(p for p in ROOT.rglob("*") if p.is_file() and p.suffix in {".yml", ".yaml"}
                  and not (set(p.relative_to(ROOT).parts) & EXCLUDED))

def validate(path, doc):
    errors = []
    if not isinstance(doc, dict):
        return ["document must be a YAML mapping"]
    for key in REQUIRED:
        if key not in doc or doc[key] in (None, "", {}):
            errors.append(f"missing required field: {key}")
    if doc.get("status") not in ALLOWED_STATUS:
        errors.append(f"status must be one of {sorted(ALLOWED_STATUS)}")
    if doc.get("level") not in ALLOWED_LEVEL:
        errors.append(f"level must be one of {sorted(ALLOWED_LEVEL)}")
    try:
        uuid.UUID(str(doc.get("id", "")))
    except (ValueError, AttributeError):
        errors.append("id must be a valid UUID")
    if not isinstance(doc.get("logsource"), dict) or not doc.get("logsource"):
        errors.append("logsource must be a non-empty mapping")
    if not isinstance(doc.get("detection"), dict) or "condition" not in doc.get("detection", {}):
        errors.append("detection must be a mapping with condition")
    for key in ("author", "date", "modified", "references", "tags", "falsepositives"):
        if key not in doc:
            errors.append(f"recommended metadata missing: {key}")
    if doc.get("date") and not re.fullmatch(r"\d{4}/\d{2}/\d{2}", str(doc["date"])):
        errors.append("date must use YYYY/MM/DD")
    return errors

def main():
    seen, failures, count = {}, 0, 0
    for path in rule_files():
        count += 1
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except Exception as exc:
            print(f"ERROR {path}: YAML parse failed: {exc}")
            failures += 1
            continue
        for index, doc in enumerate(docs, 1):
            if doc is None:
                continue
            errors = validate(path, doc)
            rid = str(doc.get("id", "")).lower() if isinstance(doc, dict) else ""
            if rid and rid in seen:
                errors.append(f"duplicate id also used by {seen[rid]}")
            elif rid:
                seen[rid] = path
            for error in errors:
                print(f"ERROR {path} document {index}: {error}")
                failures += 1
    print(f"Scanned {count} rule files; found {len(seen)} IDs and {failures} issue(s).")
    return 1 if failures else 0

if __name__ == "__main__":
    sys.exit(main())
