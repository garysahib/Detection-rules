"""Authenticated GitHub App webhook queue and read-only reconciliation."""
import hashlib
import hmac
import json
import re
import sqlite3
from urllib.parse import urlsplit, parse_qs

from defense.change_monitor import ChangeFeed
from defense.collection_runtime import config_check, utc_now
from defense.discovery import asset_id, require
from defense.engine import ContractError, digest, _unique_object, _reject_nonfinite
from defense.github_inventory import LINK, _id
from defense.inventory_adapters import normalize
from defense.live_inventory import collect

MAX_BODY = 25 * 1024 * 1024
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
TOPICS = {
    "repository": ["refresh_inventory", "repository_integrity", "telemetry_coverage"],
    "push": ["source_change", "threat_model", "risk_assessment"],
    "pull_request": ["proposed_change", "threat_model", "risk_assessment"],
}
ACTIONS = {
    "repository": {"created", "deleted", "archived", "unarchived", "edited", "renamed",
                   "publicized", "privatized", "transferred"},
    "pull_request": {"opened", "synchronize", "edited", "reopened", "closed", "ready_for_review",
                     "converted_to_draft", "enqueued", "dequeued", "auto_merge_enabled", "auto_merge_disabled"},
}


def github_scope(config):
    tenant = config_check(config)
    bindings = config["inventory_bindings"]
    normalize({"record_type": "inventory_exports", "contract_version": "1.0", "tenant_id": tenant,
               "export_id": "validate", "exports": []}, bindings, config["discovery_profile"], utc_now())
    selected = [b for b in bindings["bindings"] if b["adapter"] == "github_repository_projection_v1"]
    require(len(selected) == 1, "one_github_binding_required")
    b = selected[0]
    return {"tenant_id": tenant, "binding_id": b["binding_id"], "provider": "github",
            "namespace": b["slice"]["namespace"], **b["scope"]}


def _object(value):
    require(isinstance(value, dict), "invalid_webhook_object")
    return value


def _subject(scope, repo_id):
    return asset_id({"tenant_id": scope["tenant_id"], "namespace": scope["namespace"],
                     "kind": "source_repository", "native_id": "github.com/repository/" + repo_id})


def _guid(value):
    require(isinstance(value, str) and GUID.fullmatch(value), "invalid_delivery_id")
    return value.lower()


def _sha(value):
    require(isinstance(value, str) and SHA.fullmatch(value), "invalid_commit_id")
    return value


def _project(scope, event, payload):
    require(_id(_object(payload.get("installation")).get("id")) == scope["installation_id"],
            "webhook_installation_mismatch")
    repo = _object(payload.get("repository"))
    require(_id(_object(repo.get("owner")).get("id")) == scope["owner_id"], "webhook_owner_mismatch")
    if payload.get("organization") is not None:
        require(_id(_object(payload["organization"]).get("id")) == scope["owner_id"], "webhook_org_mismatch")
    rid = _id(repo.get("id"))
    row = {"source": "github_webhook", "event": event, "subject": _subject(scope, rid),
           "repository_id": rid, "review_topics": TOPICS[event], "deployment_verified": False}
    if event == "push":
        ref = payload.get("ref")
        require(isinstance(ref, str) and len(ref) <= 1024 and ref.startswith("refs/")
                and "pull_request" not in payload and "action" not in payload, "invalid_push")
        row.update(before=_sha(payload.get("before")), after=_sha(payload.get("after")),
                   ref_digest=digest(ref), ref_kind="branch" if ref.startswith("refs/heads/") else "other")
        for flag in ("created", "deleted", "forced"):
            require(type(payload.get(flag)) is bool, "invalid_push_flag")
            row[flag] = payload[flag]
    else:
        action = payload.get("action")
        require(isinstance(action, str) and action in ACTIONS[event], "unsupported_change_action")
        row["action"] = action
        if event == "pull_request":
            pr = _object(payload.get("pull_request"))
            base, head = _object(pr.get("base")), _object(pr.get("head"))
            require(_id(_object(base.get("repo")).get("id")) == rid, "pr_base_scope")
            row.update(number=_id(payload.get("number")), base=_sha(base.get("sha")), head=_sha(head.get("sha")))
        else:
            require(set(payload) <= {"action", "repository", "organization", "sender", "installation",
                                     "enterprise", "changes", "starred_at", "requester", "repository_selection"}
                    and "starred_at" not in payload, "unexpected_repository_payload")
    return row


def verify_body(secret, raw, signature):
    require(isinstance(secret, bytes) and secret and isinstance(raw, bytes) and 0 < len(raw) <= MAX_BODY,
            "invalid_webhook_input")
    expected = "sha256=" + hmac.digest(secret, raw, "sha256").hex()
    require(isinstance(signature, str) and signature.isascii() and hmac.compare_digest(signature, expected),
            "invalid_webhook_signature")


def ingest(path, scope, secret, raw, signature, event, delivery, now):
    verify_body(secret, raw, signature)
    guid = _guid(delivery)
    require(event in (*TOPICS, "ping"), "unsupported_github_event")
    try:
        payload = _object(json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                                     parse_constant=_reject_nonfinite))
    except (ValueError, RecursionError):
        raise ContractError("invalid_webhook_json") from None
    if event == "ping":
        require(isinstance(payload.get("zen"), str), "invalid_ping")
        return "ping"
    record = _project(scope, event, payload)
    record["delivery_id"] = guid
    with ChangeFeed(path, scope) as feed, feed.transaction():
        added = feed.append(["delivery", guid], now, record, hashlib.sha256(raw).hexdigest())
    return "queued" if added else "duplicate"


def webhook_app(config, path, secret):
    """WSGI callable for a TLS-terminated route dedicated to one installation."""
    scope = github_scope(config)
    require(isinstance(secret, bytes) and len(secret) >= 32, "webhook_secret_required")

    def receive(env, start_response):
        try:
            require(env["REQUEST_METHOD"] == "POST" and env["PATH_INFO"] == "/github", "invalid_route")
            require(env["CONTENT_TYPE"].split(";")[0].strip().lower() == "application/json"
                    and not env.get("HTTP_CONTENT_ENCODING"), "invalid_content_type")
            length = int(env["CONTENT_LENGTH"])
            require(0 < length <= MAX_BODY, "invalid_webhook_length")
            raw = env["wsgi.input"].read(length)
            require(len(raw) == length, "short_webhook_read")
            result = ingest(path, scope, secret, raw, env.get("HTTP_X_HUB_SIGNATURE_256"),
                            env.get("HTTP_X_GITHUB_EVENT"), env.get("HTTP_X_GITHUB_DELIVERY"), utc_now())
            code = "202 Accepted" if result == "queued" else "200 OK"
        except (sqlite3.Error, OSError):
            code, result = "503 Service Unavailable", "storage_unavailable"
        except ContractError as exc:
            code = "503 Service Unavailable" if str(exc) == "change_feed_capacity" else "400 Bad Request"
            result = "denied"
        except (ValueError, KeyError, TypeError):
            code, result = "400 Bad Request", "denied"
        start_response(code, [("Content-Type", "application/json"), ("Cache-Control", "no-store")])
        return [json.dumps({"status": result}).encode("ascii")]
    return receive


def _cursor(link):
    if not link:
        return None
    require(isinstance(link, str) and len(link) <= 8192, "bad_delivery_link")
    seen = set()
    cursor = None
    for entry in link.split(","):
        m = LINK.fullmatch(entry)
        require(m and m[2] not in seen, "bad_delivery_link")
        seen.add(m[2])
        url = urlsplit(m[1])
        require(url.scheme == "https" and url.netloc == "api.github.com"
                and url.path == "/app/hook/deliveries" and not url.fragment, "bad_delivery_origin")
        if m[2] == "next":
            q = parse_qs(url.query, strict_parsing=True, keep_blank_values=True)
            require(set(q) == {"cursor", "per_page"} and q["per_page"] == ["100"]
                    and len(q["cursor"]) == 1 and 0 < len(q["cursor"][0]) <= 512, "bad_delivery_cursor")
            cursor = q["cursor"][0]
    return cursor


def _history(client, scope, max_pages):
    cursor, seen, rows = None, set(), {}
    for _ in range(max_pages):
        page, link = client.delivery_page(cursor)
        require(isinstance(page, list) and len(page) <= 100, "invalid_delivery_page")
        for item in page:
            item = _object(item)
            if str(item.get("installation_id")) != scope["installation_id"] or item.get("event") not in TOPICS:
                continue
            guid, rid = _guid(item.get("guid")), _id(item.get("repository_id"))
            value = (rid, item["event"])
            require(guid not in rows or rows[guid] == value, "delivery_history_conflict")
            rows[guid] = value
        cursor = _cursor(link)
        if cursor is None:
            return rows, "listed"
        require(cursor not in seen, "delivery_cursor_cycle")
        seen.add(cursor)
    return rows, "page_limit"


def reconcile_changes(config, path, client, cycle_id, clock=utc_now, max_pages=20):
    """Schedule externally. History metadata can recover a review even for a missed push."""
    scope = github_scope(config)
    require(type(max_pages) is int and 1 <= max_pages <= 100, "invalid_history_limit")
    cycle, reports = collect(config, cycle_id, github_client=client, clock=clock)
    result = {"inventory": reports[0]["status"], "history": "unavailable", "changes": 0, "gaps": 0,
              "enterprise_visibility": "not_established", "live_authorization": False}
    if result["inventory"] != "complete":
        return result
    export = cycle["inventory_exports"]["exports"][0]
    repos = {_subject(scope, r["repository_id"]): r for page in export["pages"] for r in page["rows"]}
    try:
        history, result["history"] = _history(client, scope, max_pages)
    except (ContractError, ValueError, TypeError, OSError):
        history = {}
    now = cycle["evaluated_at"]
    with ChangeFeed(path, scope) as feed, feed.transaction():
        result["changes"] = feed.snapshot("github_inventory", now, repos, TOPICS["repository"])
        for guid, (rid, event) in history.items():
            key = digest([scope, ["delivery", guid]])
            match = feed.db.execute("SELECT item FROM changes WHERE identity=?", (key,)).fetchone()
            if match:
                signed = json.loads(match[0])["evidence"]
                if signed["repository_id"] == rid and signed["event"] == event:
                    continue
            subject = _subject(scope, rid)
            record = {"source": "github_delivery_gap", "subject": subject, "delivery_id": guid,
                      "event": event, "repository_id": rid, "review_topics": TOPICS[event],
                      "currently_observed": subject in repos, "payload_recovered": False}
            result["gaps"] += feed.append(["gap", guid, rid, event], now, record)
    return result
