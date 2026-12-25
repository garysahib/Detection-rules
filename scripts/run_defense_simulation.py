#!/usr/bin/env python3
"""Run the offline Wardlattice reference; never invoke enforcement systems."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, evaluate, load_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proposal", required=True, type=Path)
    parser.add_argument("--context", required=True, type=Path, help="Separately controlled synthetic/trusted context")
    parser.add_argument("--policy", required=True, type=Path, help="Separately controlled simulation policy")
    parser.add_argument("--approval", type=Path, help="Separately controlled approval record, optional")
    parser.add_argument("--at", required=True, help="Explicit evaluation time (UTC, YYYY-MM-DDTHH:MM:SSZ); simulation only")
    args = parser.parse_args()
    try:
        approval = load_json(args.approval) if args.approval else None
        if args.approval and approval is None:
            raise ContractError("invalid_approval")
        result = evaluate(load_json(args.proposal), load_json(args.context),
                          load_json(args.policy), args.at, approval)
    except ContractError as exc:
        # No output plan on malformed input. Error messages never echo values.
        print(f"DENIED: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    # A valid deny/approval_required record is a successful evaluation, not
    # permission to act. No live authorization is ever possible.
    return 0


if __name__ == "__main__":
    sys.exit(main())
