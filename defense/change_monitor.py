"""Durable, scope-bound advisory change feed shared by read-only collectors."""
from contextlib import contextmanager
import json
import sqlite3

from defense.discovery import require
from defense.engine import digest, timestamp

MAX_CHANGES = 100000
MAX_ITEMS = 4096


class ChangeFeed:
    """One database per trusted source binding. Consumers own their read offsets."""

    def __init__(self, path, scope):
        self.scope = json.loads(json.dumps(scope))
        self.db = sqlite3.connect(path, isolation_level=None, timeout=3)
        try:
            with self.transaction():
                self.db.execute("CREATE TABLE IF NOT EXISTS feed_meta(id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL)")
                self.db.execute("INSERT OR IGNORE INTO feed_meta VALUES(1,?)", (digest(self.scope),))
                require(self.db.execute("SELECT scope FROM feed_meta").fetchone() == (digest(self.scope),),
                        "change_feed_scope_mismatch")
                self.db.execute("""CREATE TABLE IF NOT EXISTS changes(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, identity TEXT UNIQUE NOT NULL,
                    body_hash TEXT UNIQUE, item TEXT NOT NULL, checksum TEXT NOT NULL)""")
                self.db.execute("""CREATE TABLE IF NOT EXISTS snapshots(
                    stream TEXT PRIMARY KEY, observed TEXT NOT NULL, snapshot TEXT NOT NULL, checksum TEXT NOT NULL)""")
        except Exception:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    @contextmanager
    def transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def append(self, identity, at, record, body_hash=None):
        require(self.db.in_transaction, "change_transaction_required")
        timestamp(at)
        key = digest([self.scope, identity])
        old = self.db.execute("SELECT body_hash FROM changes WHERE identity=?", (key,)).fetchone()
        if old:
            require(old[0] == body_hash, "delivery_id_conflict")
            return False
        if body_hash and self.db.execute("SELECT 1 FROM changes WHERE body_hash=?", (body_hash,)).fetchone():
            return False
        require(self.db.execute("SELECT COALESCE(MAX(seq),0) FROM changes").fetchone()[0] < MAX_CHANGES,
                "change_feed_capacity")
        item = {"record_type": "defense_change_review", "contract_version": "1.0",
                "change_id": key, "scope": self.scope, "observed_at": at, "evidence": record,
                "review_required": True, "live_authorization": False}
        self.db.execute("INSERT INTO changes(identity,body_hash,item,checksum) VALUES(?,?,?,?)",
                        (key, body_hash, json.dumps(item, sort_keys=True), digest(item)))
        return True

    def read(self, after=0, limit=100):
        require(type(after) is int and 0 <= after <= MAX_CHANGES and type(limit) is int and 1 <= limit <= 500,
                "invalid_change_cursor")
        records = []
        for seq, raw, checksum in self.db.execute(
                "SELECT seq,item,checksum FROM changes WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)):
            item = json.loads(raw)
            require(digest(item) == checksum and item["scope"] == self.scope, "change_feed_integrity")
            records.append({"sequence": seq, **item})
        return {"records": records, "next_after": records[-1]["sequence"] if records else after}

    def snapshot(self, stream, observed, items, topics):
        """Caller must validate a complete source snapshot before replacing its baseline."""
        require(self.db.in_transaction and len(items) <= MAX_ITEMS, "invalid_snapshot")
        now = timestamp(observed)
        last = self.db.execute("SELECT observed,snapshot,checksum FROM snapshots WHERE stream=?", (stream,)).fetchone()
        previous = {}
        if last:
            previous = json.loads(last[1])
            require(digest([stream, last[0], previous]) == last[2], "snapshot_integrity")
            require(now >= timestamp(last[0]), "snapshot_clock_regressed")
            if observed == last[0]:
                require(previous == items, "snapshot_time_conflict")
                return 0
        count = 0
        for uid in sorted(set(previous) | set(items)):
            old, new = previous.get(uid), items.get(uid)
            if old == new:
                continue
            status = ("not_observed_review_required" if new is None else
                      "newly_observed" if old is None else "changed")
            record = {"source": stream, "subject": uid, "status": status,
                      "previous": old, "current": new, "review_topics": topics,
                      "retirement_established": False}
            count += self.append([stream, observed, uid, digest(record)], observed, record)
        self.db.execute("INSERT OR REPLACE INTO snapshots VALUES(?,?,?,?)",
                        (stream, observed, json.dumps(items, sort_keys=True), digest([stream, observed, items])))
        return count
