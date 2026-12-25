#!/usr/bin/env python3
"""Compile registered Sigma rules with pinned pySigma backend plugins."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "backends/compatibility.yaml"
ALLOWED = {"supported", "partial", "not-tested", "unsupported"}


def main() -> int:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="sigma-backend-") as temp:
        output_root = pathlib.Path(temp)
        for detection in manifest.get("detections", []):
            rule_rel = detection.get("rule", "")
            rule = (ROOT / rule_rel).resolve()
            if not rule.is_relative_to(ROOT) or not rule.is_file():
                errors.append(f"{rule_rel}: invalid or missing rule path")
                continue
            for backend, config in detection.get("backends", {}).items():
                status = config.get("status")
                if status not in ALLOWED:
                    errors.append(f"{rule_rel}/{backend}: invalid status {status!r}")
                    continue
                if status in {"not-tested", "unsupported"}:
                    continue
                target = config.get("target")
                if target != backend:
                    errors.append(f"{rule_rel}/{backend}: target must match backend key")
                    continue
                command = ["sigma", "convert", "--target", target, "--format", config.get("format", "default")]
                pipeline = config.get("pipeline")
                if pipeline:
                    command.extend(["--pipeline", str(pipeline)])
                command.append(str(rule))
                result = subprocess.run(command, text=True, capture_output=True, check=False)
                if result.returncode:
                    errors.append(f"{rule_rel}/{backend}: conversion failed: {result.stderr.strip()}")
                    continue
                if not result.stdout.strip():
                    errors.append(f"{rule_rel}/{backend}: conversion returned empty output")
                    continue
                dest = output_root / backend / (rule.stem + (".spl" if backend == "splunk" else ".query"))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(result.stdout, encoding="utf-8")
                print(f"PASS {backend}: {rule_rel} -> {dest.name}")
    for error in errors:
        print(f"FAIL {error}")
    print(f"Backend conformance compilation: {len(errors)} failure(s).")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
