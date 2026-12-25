#!/usr/bin/env python3
"""Normalize sanitized, independently collected inventory pages to discovery v1."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json
from defense.inventory_adapters import normalize
from scripts.run_asset_discovery import load_bundle

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exports", "bindings", "profile"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--at", required=True)
    a = p.parse_args()
    try:
        result = normalize(load_bundle(a.exports), load_json(a.bindings), load_json(a.profile), a.at)
    except (ContractError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "nesting_limit"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main())
