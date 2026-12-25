"""Validate the repository's OCSF fixture envelope and Process Activity identifiers.

This is deliberately a contract smoke test, not a substitute for the complete
upstream OCSF JSON Schema. See schemas/ocsf/README.md.
"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/falcon/ocsf-process-activity-launch.json"
EXPECTED_SCHEMA_VERSION = "1.1.0"


def validate(event):
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")
    metadata = event.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if metadata.get("version") != EXPECTED_SCHEMA_VERSION:
        raise ValueError(f"metadata.version must equal pinned fixture baseline {EXPECTED_SCHEMA_VERSION}")
    for field in ("class_uid", "category_uid", "activity_id", "type_uid", "time"):
        value = event.get(field)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{field} must be an integer")
    if event["type_uid"] != event["class_uid"] * 100 + event["activity_id"]:
        raise ValueError("type_uid does not match class_uid/activity_id composition")
    if event["class_uid"] == 1007:
        process = event.get("process")
        if not isinstance(process, dict) or not process.get("name"):
            raise ValueError("Process Activity requires process.name in this fixture contract")


def main():
    try:
        validate(json.loads(FIXTURE.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"OCSF contract validation failed: {exc}", file=sys.stderr)
        return 1
    print("OCSF fixture contract smoke test passed (not full schema conformance).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
