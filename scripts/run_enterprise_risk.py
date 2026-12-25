#!/usr/bin/env python3
"""Offline enterprise exposure triage and governed defense simulation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from defense.enterprise import evaluate_enterprise, triage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("triage", "decide"):
        p = modes.add_parser(name)
        p.add_argument("--snapshot", required=True, type=Path)
        p.add_argument("--profile", required=True, type=Path)
        p.add_argument("--at", required=True, help="Explicit simulation time, UTC YYYY-MM-DDTHH:MM:SSZ")
        if name == "decide":
            for option in ("proposal", "context", "policy"):
                p.add_argument("--" + option, required=True, type=Path)
            p.add_argument("--approval", type=Path)
    args = parser.parse_args()
    try:
        snapshot, profile = load_json(args.snapshot), load_json(args.profile)
        if args.mode == "triage":
            result = triage(snapshot, profile, args.at)
        else:
            approval = load_json(args.approval) if args.approval else None
            if args.approval and approval is None:
                raise ContractError("invalid_approval")
            result = evaluate_enterprise(load_json(args.proposal), load_json(args.context),
                                         load_json(args.policy), snapshot, profile, args.at, approval)
    except ContractError as exc:
        print(f"DENIED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
