"""Authenticated application checkpoints. Database tables are projections."""
import copy
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from .core import Error, check, encode, load, save

# Only authorization-bearing state belongs here. Historical audit and request
# receipts are not policy inputs; copying them on each lease renewal would make
# five-second platform updates grow progressively more expensive.
TABLES = ("kv", "credentials", "platforms", "nodes", "frontend_sources", "auth_observations")


class Guard:
    def __init__(self, root):
        self.root = Path(root)
        self.key = bytes.fromhex(load(self.root / "service-state.key")["key"])
        check(len(self.key) == 32, 503, "state_unavailable")
        self.paths = [self.root / "state.current", self.root / "state.previous"]
        self.last = None

    @staticmethod
    def provision(root, db):
        root = Path(root)
        check(not (root / "service-state.key").exists(), 409, "state_already_initialized")
        save(root / "service-state.key", {"key": secrets.token_hex(32)}, exclusive=True)
        guard = Guard(root)
        guard.write(guard.capture(db), 0)

    def tag(self, payload):
        return hmac.new(self.key, b"gate-state-v1\0" + encode(payload), hashlib.sha256).hexdigest()

    def capture(self, db):
        return {t: sorted([list(r) for r in db.execute("SELECT * FROM " + t)], key=encode) for t in TABLES}

    def alert(self, kind):
        save(self.root / "integrity-status.json", {"status": "change_rejected", "at": int(time.time()),
             "kind": kind, "valid_state_preserved": True})

    def read(self):
        valid, damaged = [], False
        for path in self.paths:
            try:
                v = load(path)
                check(set(v) == {"payload", "tag"} and hmac.compare_digest(self.tag(v["payload"]), v["tag"]), 503, "state_unavailable")
                check(type(v["payload"]["sequence"]) is int and set(v["payload"]["tables"]) == set(TABLES), 503, "state_unavailable")
                valid.append(v)
            except (Error, ValueError, KeyError, TypeError, OSError):
                damaged = True
        if self.last is not None:
            valid.append(self.last)
        check(valid, 503, "state_unavailable_restore_required")
        best = max(valid, key=lambda v: v["payload"]["sequence"])
        check(all(v == best for v in valid if v["payload"]["sequence"] == best["payload"]["sequence"]), 503, "state_conflict")
        if damaged or any(v != best for v in valid):
            self.alert("state_record_changed")
        for path in self.paths:
            try:
                same = load(path) == best
            except (OSError, ValueError):
                same = False
            if not same: save(path, best)
        self.last = copy.deepcopy(best)
        return best["payload"]

    def enter(self, db):
        current = self.read()
        if self.capture(db) != current["tables"]:
            for table, rows in current["tables"].items():
                db.execute("DELETE FROM " + table)
                if rows:
                    db.executemany("INSERT INTO " + table + " VALUES(" + ",".join("?" for _ in rows[0]) + ")", rows)
            self.alert("database_changed")
        return current

    def write(self, tables, sequence):
        payload = {"sequence": sequence, "tables": tables}
        record = {"payload": payload, "tag": self.tag(payload)}
        # The first atomic replacement is the commit point. On restart the
        # highest valid record repairs a stale database or interrupted mirror.
        save(self.paths[0], record)
        self.last = copy.deepcopy(record)
        save(self.paths[1], record)

    def finish(self, db, before):
        tables = self.capture(db)
        if tables != before["tables"]:
            self.write(tables, before["sequence"] + 1)
