#!/usr/bin/env python3
"""Offline governed baseline comparison."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from defense.learning import propose

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("champion", "candidate", "evaluation", "policy"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--at", required=True)
    a = p.parse_args()
    try:
        report = propose(*(load_json(getattr(a, n)) for n in ("champion", "candidate", "evaluation", "policy")), a.at)
    except ContractError as exc:
        print("DENIED: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
