#!/usr/bin/env python3
"""Operate an explicitly synthetic local response lab; never a production executor."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import ContractError, digest, load_json
from defense.response import LabStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "controls", "execute", "rollback", "verify", "audit"):
        p = commands.add_parser(name)
        p.add_argument("--db", required=True, type=Path)
        if name != "audit":
            p.add_argument("--at", required=True)
        if name in ("init", "controls"):
            p.add_argument("--controls", required=True, type=Path)
        if name == "init":
            p.add_argument("--state", required=True, type=Path)
        if name in ("execute", "rollback"):
            for option in ("context", "policy", "snapshot", "profile"):
                p.add_argument("--" + option, required=True, type=Path)
            p.add_argument("--approval", required=name == "rollback", type=Path)
        if name == "execute":
            p.add_argument("--proposal", required=True, type=Path)
            p.add_argument("--expected-state-digest", required=True)
        if name == "verify":
            p.add_argument("--operation-id", required=True)
            p.add_argument("--verifier-id", required=True)
        if name == "audit":
            p.add_argument("--anchor", type=Path, help="Prior independently stored audit checkpoint JSON")
    args = parser.parse_args()
    try:
        store = LabStore(args.db)
        if args.command == "init":
            store = LabStore.initialize(args.db, load_json(args.state), load_json(args.controls), args.at)
            report = store.audit()
        elif args.command == "controls":
            report = store.set_controls(load_json(args.controls), args.at)
        elif args.command == "verify":
            report = store.verify_pending(args.operation_id, args.verifier_id, args.at)
        elif args.command == "audit":
            anchor = load_json(args.anchor) if args.anchor else None
            if args.anchor and anchor is None:
                raise ContractError("invalid_lab_anchor")
            report = store.audit(anchor)
        else:
            context, policy, snapshot, profile = [load_json(getattr(args, name))
                                                  for name in ("context", "policy", "snapshot", "profile")]
            approval = load_json(args.approval) if args.approval else None
            if args.approval and approval is None:
                raise ContractError("invalid_approval")
            if args.command == "execute":
                report = store.execute(load_json(args.proposal), context, policy, snapshot, profile,
                                       args.at, args.expected_state_digest, approval)
            else:
                report = store.rollback(approval, context, policy, snapshot, profile, args.at)
        # This digest is a convenience for independently read state preconditions, not authorization.
        if "state" in report:
            report["state_digest"] = digest(report["state"])
    except (ContractError, sqlite3.Error, OSError, ValueError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "lab_storage_or_input_error"),
              file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
