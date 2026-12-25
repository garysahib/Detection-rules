#!/usr/bin/env python3
"""Derive expected security-signal contracts; no delivery assessment."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.run_asset_discovery import load_bundle
from defense.engine import ContractError, load_json
from defense.telemetry_profiles import expected_signals

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "telemetry-profile"):
        p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--at", required=True)
    a=p.parse_args()
    try:
        r=expected_signals(load_bundle(a.bundle),load_json(a.profile),load_json(a.telemetry_profile),a.at)
    except (ContractError, RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc, ContractError) else "nesting_limit"),file=sys.stderr)
        return 2
    print(json.dumps(r,indent=2,sort_keys=True)); return 0
if __name__ == "__main__":
    sys.exit(main())
