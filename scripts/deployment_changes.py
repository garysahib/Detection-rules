#!/usr/bin/env python3
"""Observe Argo CD on a schedule, consume a CI-produced Terraform JSON plan, or read the feed."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.change_monitor import ChangeFeed
from defense.collection_runtime import read_cycle
from defense.deployment_changes import argo_scope, terraform_scope, kube_clients, poll_argo, ingest_plan, load_plan


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", choices=["argocd", "terraform"])
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--database", type=Path, required=True)
    op = p.add_mutually_exclusive_group(required=True)
    op.add_argument("--after", type=int)
    op.add_argument("--kube-context")
    op.add_argument("--plan", type=Path)
    p.add_argument("--run-id")
    a = p.parse_args()
    try:
        cfg = read_cycle(a.config)
        scope = (argo_scope if a.source == "argocd" else terraform_scope)(cfg)
        if a.after is not None:
            with ChangeFeed(a.database, scope) as feed:
                result = feed.read(a.after)
        else:
            key = os.environ["WARDLATTICE_FINGERPRINT_KEY"].encode()
            if a.source == "argocd" and a.kube_context:
                result = poll_argo(cfg, a.database, kube_clients(a.kube_context), key)
            elif a.source == "terraform" and a.plan and a.run_id:
                result = ingest_plan(cfg, a.database, load_plan(a.plan), a.run_id, key)
            else:
                p.error("use --kube-context for Argo CD or --plan and --run-id for Terraform")
    except Exception:
        print("Deployment intake failed. Check the trusted scope, source and ledger.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(result.get("plan_status", result.get("status")) == "incomplete")


if __name__ == "__main__":
    sys.exit(main())
