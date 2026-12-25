#!/usr/bin/env python3
"""Compile catalogued Sigma rules against pinned SIEM backends.

Compilation and field-presence checks are not proof of runtime semantic parity.
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
CONFIG = ROOT / "backends/conformance.yaml"
SIGMA = pathlib.Path(sys.executable).with_name("sigma")


def main() -> int:
    try:
        manifest = yaml.safe_load(CONFIG.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERROR: unable to read backend conformance manifest: {exc}")
        return 1

    if not isinstance(manifest, dict) or manifest.get("version") != "1.0":
        print("ERROR: unsupported backend conformance manifest")

    detections = manifest.get("detections")
    if not isinstance(detections, list) or not detections:
        print("ERROR: backend conformance requires at least one detection")
        return 1

    errors: list[str] = []
    output_root = ROOT / "build/backend-conformance"
    output_root.mkdir(parents=True, exist_ok=True)

    for item in detections:
        if not isinstance(item, dict):
            errors.append("detection entry must be a mapping")
            continue
        rule_rel = str(item.get("rule", ""))
        rule = (ROOT / rule_rel).resolve()
        if not rule.is_relative_to(ROOT) or not rule.is_file():
            errors.append(f"{item.get('id', '<unknown>')}: invalid rule path {rule_rel!r}")
            continue

        targets = item.get("targets", {})
        source_fields = item.get("source_fields", [])
        if not isinstance(source_fields, list) or not source_fields:
            errors.append(f"{item.get('id')}: source_fields must be a non-empty list")
            continue
        if not isinstance(targets, dict) or not targets:
            errors.append(f"{item.get('id')}: targets must be a non-empty mapping")
            continue

        for target, declaration in targets.items():
            if not isinstance(declaration, dict):
                errors.append(f"{item.get('id')} / {target}: target declaration must be a mapping")
                continue
            required_terms = declaration.get("required_query_terms", [])
            sigma_target = declaration.get("sigma_target")
            if not isinstance(sigma_target, str) or not sigma_target.strip():
                errors.append(f"{item.get('id')} / {target}: sigma_target must be a non-empty string")
                continue
            if not isinstance(required_terms, list) or not required_terms:
                errors.append(f"{item.get('id')} / {target}: required_query_terms must be non-empty")
                continue
            if declaration.get("compatibility") not in {"supported", "partial", "not-tested", "unsupported"}:
                errors.append(f"{item.get('id')} / {target}: invalid compatibility state")
                continue

            command = [str(SIGMA), "convert", "--target", sigma_target]
            if declaration.get("without_pipeline", False):
                command.append("--without-pipeline")
            output_format = declaration.get("output_format")
            if output_format:
                command.extend(["--format", str(output_format)])
            command.append(str(rule))
            try:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired) as exc:
                detail = getattr(exc, "stderr", "") or str(exc)
                errors.append(f"{item.get('id')} / {target}: Sigma conversion failed: {detail.strip()}")
                continue

            query = result.stdout.strip()
            if not query:
                errors.append(f"{item.get('id')} / {target}: converter produced empty output")
                continue
            missing = [term for term in required_terms if term.casefold() not in query.casefold()]
            if missing:
                errors.append(f"{item.get('id')} / {target}: converted query missing required field references: {missing}")
                continue

            target_dir = output_root / str(target)
            target_dir.mkdir(parents=True, exist_ok=True)
            output_file = target_dir / f"{item.get('id')}.query"
            output_file.write_text(query + "\n", encoding="utf-8")
            print(
                f"PASS {item.get('id')} / {target} (Sigma target={sigma_target}): compiled; "
                f"required field references present; declared compatibility={declaration['compatibility']}"
            )

    print(f"Backend conformance compilation: {len(errors)} failure(s).")
    for error in errors:
        print(f"ERROR: {error}")
    print("NOTE: compilation and field checks do not establish runtime equivalence.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
