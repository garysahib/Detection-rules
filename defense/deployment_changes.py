"""Read-only Argo CD snapshots and Terraform plan/drift review events."""
import hashlib
import hmac
import json
import math
import re
from pathlib import Path

from defense.change_monitor import ChangeFeed, MAX_ITEMS
from defense.collection_runtime import utc_now
from defense.discovery import asset_id, require
from defense.engine import ContractError, digest, _unique_object, _reject_nonfinite
from defense.inventory_adapters import exact, identifier

ARGO = ("argoproj.io", "v1alpha1", "applications", "Application")
TOPICS = ["deployment_context", "threat_model", "telemetry_coverage", "risk_assessment"]
MAX_PLAN = 32 * 1024 * 1024
ACTIONS = {("no-op",), ("create",), ("read",), ("update",), ("delete",),
           ("delete", "create"), ("create", "delete"), ("forget",), ("create", "forget")}


def object_value(value):
    require(isinstance(value, dict), "invalid_source_object")
    return value


def checked_scope(config, source, fields):
    exact(config, "tenant_id environment " + fields, "invalid_source_scope")
    for value in config.values():
        identifier(value)
    require(config["environment"] in ("production", "nonproduction", "unknown"), "invalid_environment")
    return {"provider": source, **config}


def fingerprint(key, value):
    require(isinstance(key, bytes) and len(key) >= 32, "fingerprint_key_required")
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hmac.new(key, encoded, hashlib.sha256).hexdigest()


def kube_clients(context):
    from kubernetes import client, config
    conf = client.Configuration()
    if context == "in-cluster":
        config.load_incluster_config(client_configuration=conf)
    else:
        config.load_kube_config(context=context, client_configuration=conf)
    require(conf.verify_ssl, "kubernetes_tls_verification_required")
    api = client.ApiClient(conf)
    return client.CoreV1Api(api), client.CustomObjectsApi(api)


def custom_snapshot(clients, scope, descriptor, project):
    """Fetch every page for one namespaced CRD or reject the snapshot."""
    core, custom = clients
    group, version, plural, kind = descriptor
    ns = scope["namespace"]

    def check_cluster():
        marker = core.read_namespace("kube-system", _request_timeout=(5, 20))
        require(marker.metadata.uid == scope["cluster_uid"], "cluster_binding_mismatch")

    check_cluster()
    cursor = rv = None
    seen, rows = set(), {}
    for _ in range(64):
        page = object_value(custom.list_namespaced_custom_object(
            group=group, version=version, namespace=ns, plural=plural,
            limit=100, _continue=cursor, _request_timeout=(5, 30)))
        meta = object_value(page.get("metadata"))
        revision = meta.get("resourceVersion")
        require(isinstance(revision, str) and revision and rv in (None, revision), "inconsistent_resource_version")
        rv = revision
        items = page.get("items")
        require(isinstance(items, list) and len(items) <= 100 and len(items) + len(rows) <= MAX_ITEMS,
                "invalid_custom_page")
        for item in items:
            m = object_value(object_value(item).get("metadata"))
            require(item.get("apiVersion") == group + "/" + version and item.get("kind") == kind
                    and m.get("namespace") == ns, "custom_object_scope_mismatch")
            uid = identifier(m.get("uid"))
            require(uid not in rows, "duplicate_resource_uid")
            rows[uid] = project(item)
        cursor = meta.get("continue")
        if cursor in (None, ""):
            check_cluster()
            return rows
        require(isinstance(cursor, str) and len(cursor) <= 16384 and cursor not in seen, "invalid_custom_cursor")
        seen.add(cursor)
    raise ContractError("custom_page_limit")


def _status(value, choices):
    return value if isinstance(value, str) and value in choices else "Unknown"


def _revisions(obj, key):
    values = obj.get("revisions") or ([obj["revision"]] if obj.get("revision") else [])
    require(isinstance(values, list) and len(values) <= 64
            and all(isinstance(v, str) and len(v) <= 1024 for v in values), "invalid_argo_revision")
    return [v if re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", v) else fingerprint(key, v) for v in values]


def _application(item, key):
    spec = object_value(item.get("spec"))
    status = object_value(item.get("status", {}))
    sync = object_value(status.get("sync", {}))
    op = object_value(status.get("operationState", {}))
    health = object_value(status.get("health", {}))
    result = object_value(op.get("syncResult", {}))
    # Keep status separate from intended source/destination, never persist Helm values.
    return {"application": identifier(item["metadata"].get("name"), "native_id"),
            "desired_spec": fingerprint(key, spec),
            "desired_sources": fingerprint(key, [spec.get("source"), spec.get("sources")]),
            "destination": fingerprint(key, spec.get("destination")),
            "sync_policy": fingerprint(key, spec.get("syncPolicy")),
            "sync": _status(sync.get("status"), {"Synced", "OutOfSync"}),
            "health": _status(health.get("status"), {"Healthy", "Degraded", "Suspended", "Missing", "Progressing"}),
            "operation": _status(op.get("phase"), {"Running", "Terminating", "Succeeded", "Failed", "Error"}),
            "comparison_revisions": _revisions(sync, key), "operation_revisions": _revisions(result, key),
            "deletion_requested": bool(item["metadata"].get("deletionTimestamp")),
            "deployment_verified": False}


def argo_scope(config):
    return checked_scope(config, "argocd", "cluster_uid namespace")


def poll_argo(config, path, clients, key, clock=utc_now):
    scope = argo_scope(config)
    fingerprint(key, None)
    at = clock()
    resources = custom_snapshot(clients, scope, ARGO, lambda item: _application(item, key))
    items = {asset_id({"tenant_id": scope["tenant_id"], "namespace": "argocd." + digest(scope["cluster_uid"]),
                       "kind": "application", "native_id": uid}): row for uid, row in resources.items()}
    with ChangeFeed(path, scope) as feed, feed.transaction():
        count = feed.snapshot("argocd_application", at, items, TOPICS)
    return {"observed": len(items), "changes": count, "live_authorization": False}


def terraform_scope(config):
    return checked_scope(config, "terraform", "workspace pipeline_id")


def load_plan(path):
    def finite(value):
        number = float(value)
        require(math.isfinite(number), "invalid_plan_number")
        return number
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_PLAN + 1)
    require(0 < len(raw) <= MAX_PLAN, "invalid_plan_size")
    return json.loads(raw.decode(), object_pairs_hook=_unique_object, parse_constant=_reject_nonfinite, parse_float=finite)


def _resource(change, key, source):
    c = object_value(change)
    detail = object_value(c.get("change"))
    actions = detail.get("actions")
    require(isinstance(actions, list) and all(isinstance(a, str) for a in actions)
            and tuple(actions) in ACTIONS, "unsupported_terraform_action")
    address = c.get("address")
    require(isinstance(address, str) and 0 < len(address) <= 4096 and c.get("mode") in ("managed", "data"),
            "invalid_terraform_resource")
    kind = identifier(c.get("type"))
    subject = fingerprint(key, [address, c.get("deposed")])
    moved = "previous_address" in c
    importing = detail.get("importing") is not None
    if actions == ["no-op"] and not moved and not importing:
        return subject, None
    topics = ["infrastructure_context", "threat_model", "risk_assessment"]
    if "delete" in actions or "forget" in actions:
        topics.append("destructive_change")
    if any(term in kind for term in ("iam", "policy", "security_group", "public_access", "acl", "route")):
        topics.append("access_boundary")
    return subject, {"source": source, "subject": subject, "resource_type": kind, "mode": c["mode"],
                     "actions": actions, "moved": moved, "importing": importing,
                     "change_fingerprint": fingerprint(key, detail), "review_topics": topics, "applied": False}


def ingest_plan(config, path, plan, run_id, key, clock=utc_now):
    scope = terraform_scope(config)
    identifier(run_id)
    version = object_value(plan).get("format_version")
    require(isinstance(version, str) and re.fullmatch(r"1\.[0-9]+", version), "unsupported_plan_format")
    require("resource_changes" in plan or "planned_values" in plan, "terraform_plan_required")
    for flag in ("errored", "complete", "applyable"):
        require(flag not in plan or type(plan[flag]) is bool, "invalid_plan_flag")
    records, seen = [], set()
    for field, source in (("resource_changes", "terraform_plan"), ("resource_drift", "terraform_drift")):
        rows = plan.get(field, [])
        require(isinstance(rows, list) and len(rows) + len(seen) <= MAX_ITEMS, "terraform_resource_limit")
        for item in rows:
            subject, row = _resource(item, key, source)
            require((source, subject) not in seen, "duplicate_terraform_resource")
            seen.add((source, subject))
            if row:
                records.append(row)
    status = "incomplete" if plan.get("complete") is False or plan.get("errored") or plan.get("deferred_changes") else "reported"
    summary = {"source": "terraform_run", "subject": run_id, "status": status,
               "run_fingerprint": fingerprint(key, plan), "resource_reviews": len(records),
               "review_topics": ["plan_completeness"] if status == "incomplete" else ["change_review"],
               "applied": False}
    at = clock()
    with ChangeFeed(path, scope) as feed, feed.transaction():
        # Bind even a no-change run to its input. Never treat successive plans as inventory snapshots.
        if not feed.append(["run", run_id], at, summary, digest([run_id, summary["run_fingerprint"]])):
            return {"status": "duplicate", "plan_status": status, "changes": 0, "live_authorization": False}
        for record in records:
            feed.append([run_id, record["source"], record["subject"]], at, dict(record, run_id=run_id))
    return {"status": status, "changes": len(records), "live_authorization": False}
