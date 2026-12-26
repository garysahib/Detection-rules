import hashlib
import hmac
import io
import json
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import test_github_inventory as fixture
from defense.change_monitor import ChangeFeed
from defense.collection_runtime import read_cycle
from defense.engine import ContractError
from defense.github_changes import github_scope, ingest, reconcile_changes, verify_body, webhook_app
from defense.github_inventory import GitHubCloudClient

SECRET = b"synthetic-only-0123456789-abcdefghijklmnopqrstuvwxyz"
GUID = "12345678-1234-1234-1234-123456789012"
OTHER = "abcd5678-1234-1234-1234-123456789012"


def signature(raw):
    return "sha256=" + hmac.new(SECRET, raw, hashlib.sha256).hexdigest()


def encode(payload):
    return json.dumps(payload, ensure_ascii=False).encode()


def history(guid=GUID, install=100):
    return {"guid": guid, "repository_id": 1, "event": "push", "installation_id": install}


class Changes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "feed.db"
        self.config = read_cycle(fixture.CONFIG)
        self.scope = github_scope(self.config)
        self.base = {"repository": fixture.repo(), "installation": {"id": 100}}
        self.push = dict(self.base, before="a"*40, after="b"*40, ref="refs/heads/main",
                         created=False, deleted=False, forced=True, commits=[{"message": "private-🚀"}])

    def post(self, obj=None, event="push", delivery=GUID):
        raw = encode(obj if obj is not None else self.push)
        return ingest(self.db, self.scope, SECRET, raw, signature(raw), event, delivery, fixture.AT)

    def read(self, after=0):
        with ChangeFeed(self.db, self.scope) as feed:
            return feed.read(after)["records"]

    def poll(self, pages, at=fixture.AT, max_pages=20):
        api = fixture.API(pages)
        client = GitHubCloudClient(fixture.JWT, api, clock=lambda: at)
        return reconcile_changes(self.config, self.db, client, "poll", clock=lambda: at, max_pages=max_pages)

    def test_github_reference_and_tamper(self):
        verify_body(b"It's a Secret to Everybody", b"Hello, World!",
                    "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")
        raw = encode(self.push)
        for sig in [None, "sha1=abc", signature(raw + b" ")]:
            with self.assertRaises(ContractError):
                ingest(self.db, self.scope, SECRET, raw, sig, "push", GUID, fixture.AT)
        self.assertFalse(self.db.exists())

    def test_events_minimization_and_durable_offsets(self):
        self.assertEqual(self.post(), "queued")
        self.assertEqual(self.post(dict(self.base, action="created"), "repository", OTHER), "queued")
        pr = dict(self.base, action="synchronize", number=42, pull_request={
            "base": {"sha": "a"*40, "repo": {"id": 1}}, "head": {"sha": "b"*40},
            "body": "private-pr-text"})
        self.post(pr, "pull_request", "fedc5678-1234-1234-1234-123456789012")
        self.assertEqual(len(self.read()), 3)
        self.assertEqual(self.read(2)[0]["evidence"]["number"], "42")
        self.assertFalse(any(x["live_authorization"] for x in self.read()))
        for text in (b"private-", b"sensitive-description", SECRET, b"refs/heads/main"):
            self.assertNotIn(text, self.db.read_bytes())

    def test_replay_collision_relabel_and_concurrency(self):
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(lambda _: self.post(), range(3)))
        self.assertEqual(results.count("queued"), 1)
        self.assertEqual(self.post(delivery=OTHER), "duplicate")
        with self.assertRaisesRegex(ContractError, "conflict"):
            self.post(dict(self.push, after="c"*40))
        with self.assertRaises(ContractError):
            self.post(event="repository", delivery=OTHER)
        self.assertEqual(len(self.read()), 1)

    def test_cross_scope_and_malformed_input(self):
        for item in (dict(self.push, installation={"id": 101}), dict(self.push, organization={"id": 301}),
                     dict(self.push, repository=fixture.repo(owner={"id": 301})), dict(self.push, before="bad")):
            with self.assertRaises(ContractError):
                self.post(item)
        with self.assertRaises(ContractError):
            self.post(dict(self.base, action="opened", number=1, pull_request={
                "base": {"repo": {"id": 2}, "sha": "1"*40}, "head": {"sha": "2"*40}}), "pull_request")
        with self.assertRaises(ContractError):
            self.post(delivery="bad")
        raw = b'{"ref":"x","ref":"z"}'
        with self.assertRaises(ContractError):
            ingest(self.db, self.scope, SECRET, raw, signature(raw), "push", GUID, fixture.AT)
        self.assertFalse(self.db.exists())

    def test_route(self):
        app = webhook_app(self.config, self.db, SECRET)
        raw = encode(self.push)
        def call(**kw):
            env = dict(REQUEST_METHOD="POST", PATH_INFO="/github", CONTENT_LENGTH=str(len(raw)),
                       CONTENT_TYPE="application/json", HTTP_X_HUB_SIGNATURE_256=signature(raw),
                       HTTP_X_GITHUB_DELIVERY=GUID, HTTP_X_GITHUB_EVENT="push")
            env["wsgi.input"] = io.BytesIO(raw)
            codes = []
            app({**env, **kw}, lambda code, _: codes.append(code))
            return codes[0].split()[0]
        self.assertEqual(call(CONTENT_LENGTH="9999999999"), "400")
        self.assertEqual(call(PATH_INFO="/other"), "400")
        self.assertEqual(call(HTTP_X_HUB_SIGNATURE_256="bad"), "400")
        self.assertEqual(call(), "202")
        self.assertEqual(call(), "200")

    def test_poll_recovers_missing_review_and_skips_other_tenants(self):
        link = '<https://api.github.com/app/hook/deliveries?per_page=100&cursor=a%2Bb>; rel="next"'
        pages = [fixture.page([fixture.repo()]), ([history(OTHER, 999)], link), ([history()], None)]
        result = self.poll(pages)
        self.assertEqual((result["changes"], result["gaps"]), (1, 1))
        self.assertFalse(self.read()[-1]["evidence"]["payload_recovered"])
        self.assertEqual(self.poll(pages, fixture.LATER)["gaps"], 0)
        self.assertEqual(self.post(), "queued")
        self.assertEqual(len(self.read()), 3)
        self.assertEqual(len({r["evidence"]["subject"] for r in self.read()}), 1)

    def test_poll_no_false_gap_or_retirement(self):
        self.post()
        r = self.poll([fixture.page([fixture.repo()]), ([history()], None)])
        self.assertEqual(r["gaps"], 0)
        self.assertEqual(self.poll([fixture.page([], 3)], fixture.LATER)["inventory"], "unknown")
        self.assertEqual(len(self.read()), 2)
        self.poll([fixture.page([]), ([], None)], fixture.LATER)
        self.assertEqual(self.read()[-1]["evidence"]["status"], "not_observed_review_required")

    def test_history_bounds_foreign_cursor_and_storage_binding(self):
        link = '<https://api.github.com/app/hook/deliveries?per_page=100&cursor=abc>; rel="next"'
        result = self.poll([fixture.page([]), ([], link)], max_pages=1)
        self.assertEqual(result["history"], "page_limit")
        r = self.poll([fixture.page([]), ([], link.replace("api.github.com", "example.invalid"))], fixture.LATER)
        self.assertEqual(r["history"], "unavailable")
        with self.assertRaisesRegex(ContractError, "scope_mismatch"):
            ChangeFeed(self.db, dict(self.scope, owner_id="999"))
