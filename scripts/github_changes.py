#!/usr/bin/env python3
"""Run a scheduled GitHub reconciliation or consume the local change feed."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.change_monitor import ChangeFeed
from defense.collection_runtime import read_cycle
from defense.engine import ContractError
from defense.github_changes import github_scope, reconcile_changes, webhook_app
from defense.github_inventory import GitHubCloudClient


def create_app():
    return webhook_app(read_cycle(Path(os.environ["WARDLATTICE_GITHUB_CONFIG"])),
                       os.environ["WARDLATTICE_GITHUB_DB"], os.environ["WARDLATTICE_WEBHOOK_SECRET"].encode())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--database", type=Path, required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--reconcile", metavar="CYCLE_ID")
    group.add_argument("--after", type=int)
    args = p.parse_args()
    try:
        config = read_cycle(args.config)
        if args.reconcile:
            client = GitHubCloudClient(os.environ.get("WARDLATTICE_GITHUB_APP_JWT"))
            out = reconcile_changes(config, args.database, client, args.reconcile)
        else:
            with ChangeFeed(args.database, github_scope(config)) as feed:
                out = feed.read(args.after)
    except (ContractError, KeyError, ValueError, OSError, sqlite3.Error):
        print("GitHub change processing failed", file=sys.stderr)
        return 2
    print(json.dumps(out, sort_keys=True))
    return int(bool(args.reconcile and (out["inventory"] != "complete" or out["history"] != "listed")))


if __name__ == "__main__":
    sys.exit(main())
