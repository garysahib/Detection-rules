#!/usr/bin/env python3
"""Offline asset graph reconciliation and prior-bundle comparison."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, load_json, _unique_object, _reject_nonfinite, _reject_float
from defense.discovery import reconcile, compare

MAX_BUNDLE_BYTES=8*1024*1024

def load_bundle(path):
    try:
        with path.open("rb") as stream:
            data=stream.read(MAX_BUNDLE_BYTES+1)
        if len(data)>MAX_BUNDLE_BYTES:
            raise ContractError("discovery_bundle_too_large")
        return json.loads(data.decode("utf-8"),object_pairs_hook=_unique_object,
                          parse_constant=_reject_nonfinite,parse_float=_reject_float)
    except ContractError:
        raise
    except (OSError,UnicodeError,ValueError,RecursionError):
        raise ContractError("invalid_discovery_json") from None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle",type=Path,required=True)
    p.add_argument("--profile",type=Path,required=True)
    p.add_argument("--at",required=True)
    p.add_argument("--previous-bundle",type=Path)
    p.add_argument("--previous-at")
    a=p.parse_args()
    if bool(a.previous_bundle)!=bool(a.previous_at):
        p.error("--previous-bundle and --previous-at must be supplied together")
    try:
        bundle,profile=load_bundle(a.bundle),load_json(a.profile)
        r=(compare(load_bundle(a.previous_bundle),a.previous_at,bundle,profile,a.at)
           if a.previous_bundle else reconcile(bundle,profile,a.at))
    except (ContractError,RecursionError) as exc:
        print("DENIED: "+(str(exc) if isinstance(exc,ContractError) else "nesting_limit"),file=sys.stderr)
        return 2
    print(json.dumps(r,indent=2,sort_keys=True))
    return 0

if __name__=="__main__":
    sys.exit(main())
