import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace as NS

from defense.change_monitor import ChangeFeed
from defense.deployment_changes import argo_scope, terraform_scope, poll_argo, ingest_plan, load_plan
from defense.engine import ContractError

KEY = b"synthetic-test-only-12345678901234567890"
ARGO = dict(tenant_id="lab", environment="production", namespace="argocd", cluster_uid="cluster-1")
TF = dict(tenant_id="lab", environment="production", workspace="prod", pipeline_id="ci-1")
T1 = "2026-12-25T12:00:00Z"
T2 = "2026-12-25T12:01:00Z"
T3 = "2026-12-25T12:02:00Z"


class Kube:
    def __init__(self, pages, cluster="cluster-1"):
        self.pages = list(pages)
        self.cluster = cluster
        self.calls = []

    def read_namespace(self, name, **kw):
        return NS(metadata=NS(uid=self.cluster))

    def list_namespaced_custom_object(self, **kwargs):
        self.calls.append(kwargs)
        page = self.pages.pop(0)
        if isinstance(page, Exception):
            raise page
        return page


def page(*items, cursor="", version="1"):
    return {"metadata": {"resourceVersion": version, "continue": cursor}, "items": list(items)}


def app(uid="app-1"):
    return {"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
            "metadata": {"uid": uid, "namespace": "argocd", "name": "checkout"},
            "spec": {"destination": {"server": "private-endpoint"}, "sources": [{"path": "app", "targetRevision": "main"}]},
            "status": {"sync": {"status": "OutOfSync", "revisions": ["a"*40, "v2"]},
                       "health": {"status": "Degraded"},
                       "operationState": {"phase": "Failed", "message": "sensitive-debug",
                                          "syncResult": {"revision": "b"*40}}}}


def resource(actions, suffix=""):
    return {"type": "aws_security_group", "mode": "managed", "address": "sensitive-key" + suffix,
            "change": {"actions": actions, "before": {"password": "sensitive-value"},
                       "after": {"password": "sensitive-new"}, "after_sensitive": {"password": True}}}


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "changes.db"

    def poll(self, kube, at=T1):
        return poll_argo(ARGO, self.db, (kube, kube), KEY, lambda: at)

    def read(self, scope):
        with ChangeFeed(self.db, scope) as feed:
            return [item["evidence"] for item in feed.read()["records"]]

    def plan(self, rows, **kwargs):
        return ingest_plan(TF, self.db, dict(format_version="1.2", resource_changes=rows, **kwargs),
                           "ci-123", KEY, lambda: T1)

    def test_argo_status_multisource_and_no_volatile_noise(self):
        a = app()
        self.assertEqual(self.poll(Kube([page(a)]))["changes"], 1)
        a["metadata"]["resourceVersion"] = "200"
        self.assertEqual(self.poll(Kube([page(a)]), T2)["changes"], 0)
        a["status"]["operationState"]["phase"] = "Succeeded"
        a["spec"]["destination"]["namespace"] = "new"
        self.poll(Kube([page(a)]), T3)
        records = self.read(argo_scope(ARGO))
        self.assertEqual(len(records), 2)
        previous, current = records[1]["previous"], records[1]["current"]
        self.assertEqual(previous["operation"], "Failed")
        self.assertEqual(previous["comparison_revisions"][0], "a"*40)
        self.assertEqual(previous["operation_revisions"], ["b"*40])
        self.assertNotEqual(previous["destination"], current["destination"])
        self.assertFalse(current["deployment_verified"])
        self.assertNotIn(b"private-endpoint", self.db.read_bytes())
        self.assertNotIn(b"sensitive-debug", self.db.read_bytes())

    def test_failed_or_mixed_snapshot_preserves_baseline(self):
        self.poll(Kube([page(app())]))
        for pages in ([page(cursor="next"), RuntimeError("unavailable")],
                      [page(cursor="next"), page(version="2")],
                      [page(cursor="next"), page(cursor="next")],
                      [page(app(), app())]):
            with self.assertRaises((ContractError, RuntimeError)):
                self.poll(Kube(pages), T2)
        self.assertEqual(len(self.read(argo_scope(ARGO))), 1)
        self.poll(Kube([page()]), T3)
        last = self.read(argo_scope(ARGO))[-1]
        self.assertEqual(last["status"], "not_observed_review_required")
        self.assertFalse(last["retirement_established"])

    def test_argo_scope_and_pagination(self):
        k = Kube([page(app(), cursor="p"), page(app("app-2"))])
        self.assertEqual(self.poll(k)["observed"], 2)
        self.assertEqual(k.calls[1]["_continue"], "p")
        bad = app()
        bad["metadata"]["namespace"] = "other"
        for client in [Kube([], "another"), Kube([page(bad)])]:
            with self.assertRaises(ContractError):
                self.poll(client, T2)

    def test_terraform_replace_drift_move_and_redaction(self):
        rows = [resource(["delete", "create"]), resource(["no-op"], "2"),
                dict(resource(["no-op"], "3"), previous_address="sensitive-address")]
        drift = [resource(["update"])]
        self.assertEqual(self.plan(rows, resource_drift=drift)["changes"], 3)
        self.assertEqual(self.plan(rows, resource_drift=drift)["status"], "duplicate")
        out = self.read(terraform_scope(TF))
        self.assertEqual(out[1]["actions"], ["delete", "create"])
        self.assertIn("destructive_change", out[1]["review_topics"])
        self.assertIn("access_boundary", out[1]["review_topics"])
        self.assertTrue(out[2]["moved"])
        self.assertEqual(out[3]["source"], "terraform_drift")
        self.assertFalse(any(r["applied"] for r in out))
        self.assertNotIn(b"sensitive-", self.db.read_bytes())
        with self.assertRaises(ContractError):
            self.plan([resource(["delete"])])

    def test_incomplete_and_invalid_plans(self):
        self.assertEqual(self.plan([], complete=False)["status"], "incomplete")
        for plan in ({"format_version": "1.0", "values": {}}, {"format_version": "2.0", "resource_changes": []},
                     {"format_version": "1.0", "resource_changes": [resource(["unknown"])]}):
            with self.assertRaises(ContractError):
                ingest_plan(TF, self.db, plan, "other", KEY)
        self.assertEqual(len(self.read(terraform_scope(TF))), 1)
        with self.assertRaises(ContractError):
            ChangeFeed(self.db, terraform_scope(dict(TF, tenant_id="other")))

    def test_json_plan_accepts_real_numbers_rejects_duplicate_fields(self):
        f = self.db.with_suffix(".json")
        f.write_text('{"format_version":"1.1","resource_changes":[],"variables":{"x":{"value":1.2}}}')
        self.assertEqual(ingest_plan(TF, self.db, load_plan(f), "ok", KEY)["changes"], 0)
        f.write_text('{"x":1,"x":2}')
        with self.assertRaises(ContractError):
            load_plan(f)
