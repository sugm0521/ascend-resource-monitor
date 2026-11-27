"""Persistent protocol and policy state. No host-authentication executor."""
import contextlib
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_REVISION = 2**53 - 1
MAX_BODY = 131072
WINDOW = 90
ID = r"[a-z][a-z0-9-]{0,47}"
FRONTEND_PATHS = frozenset("/client/" + p for p in (
    "challenge", "login", "state", "logout", "publish", "queue-ticket",
    "queue-redeem", "queue-profile", "queue-legacy-policy", "validate", "targets", "admin-prepare", "admin-apply", "key-status", "personnel-snapshot",
    "node-state", "node-probe", "node-prepare", "node-apply"))
DEFAULT_POLICY = {"mode": "observe", "ssh_keys_enabled": True,
                  "fixed_password_ips_enabled": True, "platform_ips_enabled": True,
                  "session_cleanup": "none", "ssh_key_sync": "off"}
_transactions = threading.local()


class Error(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code
        super().__init__(code)


def check(condition, status=400, code="invalid_request"):
    if not condition:
        raise Error(status, code)


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def sha(value):
    return hashlib.sha256(encode(value)).hexdigest()


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def save(path, value, exclusive=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Export files must never silently replace an existing credential.
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encode(value) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        return
    tmp = path.with_name(path.name + "." + secrets.token_hex(8) + ".tmp")
    try:
        save(tmp, value, exclusive=True)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def identifier(value):
    check(isinstance(value, str) and re.fullmatch(ID, value), code="invalid_id")
    return value


def url_base(value):
    u = urllib.parse.urlsplit(value)
    check(u.scheme == "http" and u.hostname and not u.username and not u.password
          and u.path in ("", "/") and not u.query and not u.fragment, code="http_base_url_required")
    try:
        check(u.port is None or 1 <= u.port <= 65535)
    except ValueError:
        raise Error(400, "invalid_port")
    return value.rstrip("/")


def mac(secret, *parts):
    return hmac.new(bytes.fromhex(secret), "\n".join(parts).encode(), hashlib.sha256).hexdigest()


def request_headers(credential, method, path, raw, stamp=None, nonce=None):
    stamp, nonce = str(int(time.time()) if stamp is None else stamp), nonce or secrets.token_hex(16)
    h = {"Content-Type": "application/json", "X-Instance-Id": credential["instance_id"],
         "X-Client-Id": credential["client_id"], "X-Key-Id": credential["key_id"],
         "X-Timestamp": stamp, "X-Nonce": nonce}
    h["X-Signature"] = mac(credential["secret"], "GATE-REQUEST-V1", h["X-Instance-Id"],
        h["X-Client-Id"], h["X-Key-Id"], method, path, stamp, nonce, hashlib.sha256(raw).hexdigest())
    return h


def response_mac(credential, nonce, status, raw):
    return mac(credential["secret"], "GATE-RESPONSE-V1", credential["instance_id"],
               credential["client_id"], credential["key_id"], nonce, str(status), hashlib.sha256(raw).hexdigest())


def request(credential, method, path, value=None):
    base = url_base(credential["manager_url"])
    raw = b"" if value is None else encode(value)
    check(len(raw) <= MAX_BODY, 413, "request_too_large")
    h = request_headers(credential, method, path, raw)
    req = urllib.request.Request(base + path, data=raw if value is not None else None, headers=h, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(req, timeout=8)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        body = response.read(MAX_BODY + 1)
        check(len(body) <= MAX_BODY, 502, "response_too_large")
        expected = response_mac(credential, h["X-Nonce"], response.status, body)
        check(hmac.compare_digest(expected, response.headers.get("X-Response-Signature", "")),
              502, "untrusted_manager_response")
        result = json.loads(body)
        if response.status != 200:
            raise Error(response.status, result.get("error", "request_failed"))
        return result


class Store:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.guard = None
        if ((self.root.parent / "INSTALLATION.json").exists() or
                (self.root.parent / "runtime.json").exists() or (self.root / "service-state.key").exists()):
            from .state_guard import Guard
            self.guard = Guard(self.root)
        if str(self.root.resolve()) in getattr(_transactions, "active", {}):
            return
        if self.guard:
            with self.tx(): pass
            return
        with self.tx() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS kv(name TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS credentials(key_id TEXT PRIMARY KEY,client_id TEXT,role TEXT,
                subject TEXT,secret TEXT,enabled INTEGER,valid_until INTEGER);
            CREATE TABLE IF NOT EXISTS nonces(key_id TEXT,nonce TEXT,expires INTEGER,PRIMARY KEY(key_id,nonce));
            CREATE TABLE IF NOT EXISTS platforms(id TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS updates(platform TEXT,stream TEXT,request_id TEXT,hash TEXT,result TEXT,
                PRIMARY KEY(platform,stream,request_id));
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,time INTEGER,event TEXT,value TEXT);
            CREATE TABLE IF NOT EXISTS frontend_sources(id TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS auth_observations(node TEXT,fingerprint TEXT,ip TEXT,value TEXT,
                PRIMARY KEY(node,fingerprint,ip));
            """)
            for name, value in (("policy", DEFAULT_POLICY), ("revision", 0),
                                ("ssh-keys", {"source_revision": 0, "entries": []}),
                                ("password-ips", {"source_revision": 0, "entries": []})):
                db.execute("INSERT OR IGNORE INTO kv VALUES(?,?)", (name, encode(value).decode()))
        if os.name == "posix":
            os.chmod(self.root / "backend.sqlite", 0o600)

    @contextlib.contextmanager
    def tx(self):
        identity = str(self.root.resolve())
        active = getattr(_transactions, "active", None)
        if active is None:
            active = _transactions.active = {}
        if identity in active:
            yield active[identity]
            return
        with self.lock:
            db = sqlite3.connect(str(self.root / "backend.sqlite"), timeout=10)
            db.row_factory = sqlite3.Row
            try:
                db.execute("BEGIN IMMEDIATE")
                before = self.guard.enter(db) if self.guard else None
                active[identity] = db
                yield db
                if self.guard:
                    self.guard.finish(db, before)
                db.commit()
            except Exception:
                db.rollback()
                raise
            finally:
                active.pop(identity, None)
                db.close()

    @staticmethod
    def get(db, name):
        row = db.execute("SELECT value FROM kv WHERE name=?", (name,)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def put(db, name, value):
        db.execute("INSERT OR REPLACE INTO kv VALUES(?,?)", (name, encode(value).decode()))

    @staticmethod
    def event(db, event, value):
        db.execute("INSERT INTO audit(time,event,value) VALUES(?,?,?)", (int(time.time()), event, encode(value).decode()))

    def bump(self, db):
        revision = self.get(db, "revision")
        check(revision < MAX_REVISION, 409, "manager_revision_exhausted")
        self.put(db, "revision", revision + 1)

    def issue(self, db, role, subject, instance_id, manager_url):
        key_id = "k-" + secrets.token_hex(12)
        client_id = role + ":" + subject
        secret = secrets.token_hex(32)
        db.execute("INSERT INTO credentials VALUES(?,?,?,?,?,1,NULL)", (key_id, client_id, role, subject, secret))
        self.event(db, "credential_created", {"key_id": key_id, "role": role, "subject": subject})
        return {"protocol_version": 1, "instance_id": instance_id, "manager_url": url_base(manager_url),
                "client_id": client_id, "key_id": key_id, "secret": secret, "role": role, "subject": subject}

    def authenticate(self, instance_id, method, path, raw, headers):
        key_id, stamp, nonce = (headers.get(k, "") for k in ("X-Key-Id", "X-Timestamp", "X-Nonce"))
        check(headers.get("X-Instance-Id") == instance_id and re.fullmatch(r"[0-9]{9,12}", stamp)
              and re.fullmatch(r"[a-f0-9]{32}", nonce), 401, "authentication_failed")
        check(abs(time.time() - int(stamp)) <= WINDOW, 401, "request_expired")
        with self.tx() as db:
            row = db.execute("SELECT * FROM credentials WHERE key_id=?", (key_id,)).fetchone()
            check(row and row["enabled"] and (row["valid_until"] is None or time.time() < row["valid_until"])
                  and row["client_id"] == headers.get("X-Client-Id"), 401, "authentication_failed")
            cred = {**dict(row), "instance_id": instance_id}
            expected = request_headers(cred, method, path, raw, stamp, nonce)["X-Signature"]
            check(hmac.compare_digest(expected, headers.get("X-Signature", "")), 401, "authentication_failed")
            db.execute("DELETE FROM nonces WHERE expires<?", (int(time.time()),))
            try:
                db.execute("INSERT INTO nonces VALUES(?,?,?)", (key_id, nonce, int(stamp) + WINDOW + 1))
            except sqlite3.IntegrityError:
                raise Error(409, "replayed_request")
            return cred

    def platform_update(self, platform_id, value):
        check(isinstance(value, dict) and set(value) == {"stream_id", "request_id", "source_revision", "ips", "ttl_seconds"}, code="invalid_fields")
        stream, rid, seq, ips, ttl = (value[k] for k in ("stream_id", "request_id", "source_revision", "ips", "ttl_seconds"))
        check(isinstance(stream, str) and isinstance(rid, str) and re.fullmatch(r"[A-Za-z0-9_.-]{8,80}", rid), code="invalid_request_id")
        check(type(seq) is int and 1 <= seq <= MAX_REVISION, code="revision_out_of_range")
        check(type(ttl) is int and 1 <= ttl <= 86400, code="invalid_ttl")
        check(isinstance(ips, list) and len(ips) <= 64, code="invalid_ips")
        normalized = []
        for value_ip in ips:
            try:
                check(isinstance(value_ip, str) and "%" not in value_ip, code="invalid_ip")
                ip = ipaddress.ip_address(value_ip)
                check(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local), code="invalid_ip")
                normalized.append(str(ip))
            except ValueError:
                raise Error(400, "invalid_ip")
        check(len(set(normalized)) == len(normalized), code="duplicate_ip")
        with self.tx() as db:
            row = db.execute("SELECT value FROM platforms WHERE id=?", (platform_id,)).fetchone()
            check(row is not None, 404, "platform_not_found")
            platform = json.loads(row[0])
            check(platform["enabled"], 403, "platform_disabled")
            check(ttl <= platform.get("lease_ttl_seconds", 300), code="ttl_exceeds_platform_limit")
            check(stream == platform["stream_id"], 409, "retired_or_unknown_stream")
            old = db.execute("SELECT hash,result FROM updates WHERE platform=? AND stream=? AND request_id=?", (platform_id, stream, rid)).fetchone()
            if old:
                check(old[0] == sha(value), 409, "idempotency_conflict")
                return {**json.loads(old[1]), "idempotent": True}
            check(seq > platform["source_revision"], 409, "outdated_source_revision")
            now = int(time.time())
            platform.update(source_revision=seq, ips=sorted(normalized), expires_at=now + ttl)
            db.execute("UPDATE platforms SET value=? WHERE id=?", (encode(platform).decode(), platform_id))
            self.bump(db)
            self.check_capacity(db)
            result = {"status": "accepted_observe_only", "stream_id": stream, "source_revision": seq,
                      "revision": self.get(db, "revision"), "expires_at": now + ttl, "idempotent": False,
                      "firewall_applied": False, "ssh_authorization_applied": False}
            db.execute("INSERT INTO updates VALUES(?,?,?,?,?)", (platform_id, stream, rid, sha(value), encode(result).decode()))
            self.event(db, "platform_update", {"platform_id": platform_id, "source_revision": seq})
            return result

    def set_policy(self, changes, node=None):
        check(isinstance(changes, dict) and changes and set(changes) <= set(DEFAULT_POLICY), code="invalid_policy")
        changes = dict(changes)
        if "mode" in changes and "session_cleanup" not in changes:
            # A deliberate mode transition also selects the normal cleanup
            # behavior. Ordinary data synchronization never activates cleanup.
            changes["session_cleanup"] = "idle" if changes["mode"] == "enforce" else "none"
        with self.tx() as db:
            overrides = self.get(db, "node-policies") or {}
            if node:
                check(db.execute("SELECT 1 FROM nodes WHERE id=?", (node,)).fetchone(), 404, "node_not_found")
            policy = {**DEFAULT_POLICY, **self.get(db, "policy"), **(overrides.get(node, {}) if node else {}), **changes}
            affected = [node] if node else [r[0] for r in db.execute("SELECT id FROM nodes")]
            if changes.get("mode") == "observe":
                for target in affected:
                    before = {**self.get(db, "policy"), **overrides.get(target, {})}
                    check(before["mode"] != "enforce", 409, "disable_before_observe")
            check(policy["mode"] in ("observe", "disabled", "enforce"), code="invalid_mode")
            check(policy["session_cleanup"] in ("none", "idle", "all"), code="invalid_session_cleanup")
            check(policy["mode"] != "enforce" or policy["session_cleanup"] in ("none", "idle"), 409, "session_cleanup_all_not_enabled")
            check(all(type(policy[k]) is bool for k in ("ssh_keys_enabled", "fixed_password_ips_enabled", "platform_ips_enabled")), code="invalid_policy_flag")
            def validate_key_sync(value):
                check(value.get("ssh_key_sync", "off") in ("off", "managed"), code="invalid_ssh_key_sync")
                check(value.get("ssh_key_sync", "off") != "managed" or
                      (value["mode"] == "observe" and value["ssh_keys_enabled"]),
                      409, "key_sync_requires_observe_keys_enabled")
            validate_key_sync(policy)
            if node:
                overrides[node] = {**overrides.get(node, {}), **changes}
                self.put(db, "node-policies", overrides)
            else:
                # Validate existing overrides against the resulting global policy too.
                for override in overrides.values():
                    merged = {**policy, **override}
                    validate_key_sync(merged)
                    check(merged["mode"] != "enforce" or merged["session_cleanup"] in ("none", "idle"), 409, "session_cleanup_all_not_enabled")
                self.put(db, "policy", policy)
            self.bump(db)
            if "mode" in changes:
                actions = self.get(db, "mode-actions") or {}
                actions[node or "*"] = {"id": secrets.token_hex(16), "mode": changes["mode"],
                                         "revision": self.get(db, "revision"), "issued_at": int(time.time())}
                self.put(db, "mode-actions", actions)
            self.event(db, "policy_changed", {"node": node, "changes": changes})
            return {"revision": self.get(db, "revision"), "policy": policy, "applied": False}

    def snapshot(self, node, db=None):
        if db is None:
            with self.tx() as connection:
                return self.snapshot(node, connection)
        check(db.execute("SELECT 1 FROM nodes WHERE id=?", (node,)).fetchone(), 404, "node_not_found")
        fixed = {}
        for name in ("ssh-keys", "password-ips"):
            state = self.get(db, name)
            entries = [{**e, "targets": [t for t in e["targets"] if t["node_id"] == node]} for e in state["entries"]
                       if any(t["node_id"] == node for t in e["targets"])]
            fixed[name] = {**state, "entries": entries}
        from .linked_sources import derived
        fixed["password-ips"]["entries"] += derived(self, db, node)
        platforms = [json.loads(row[0]) for row in db.execute("SELECT value FROM platforms ORDER BY id")]
        node_state = json.loads(db.execute("SELECT value FROM nodes WHERE id=?", (node,)).fetchone()[0])
        overrides = (self.get(db, "node-policies") or {}).get(node, {})
        actions = self.get(db, "mode-actions") or {}
        snapshot = {"instance_id": self.get(db, "instance_id"), "node_id": node,
                    "revision": self.get(db, "revision"), "policy": {**DEFAULT_POLICY, **self.get(db, "policy"), **(self.get(db, "node-policies") or {}).get(node, {})}, **fixed,
                    "mode_action": actions.get(node if "mode" in overrides else "*"),
                    "ssh_endpoints": node_state.get("ssh_endpoints", []),
                    "platforms": [p for p in platforms if node in p["node_ids"]],
                    "firewall_applied": False, "ssh_authorization_applied": False}
        check(len(encode(snapshot)) < MAX_BODY - 1024, 507, "snapshot_capacity_exceeded")
        return {"snapshot": snapshot, "sha256": sha(snapshot), "server_time": time.time()}

    def check_capacity(self, db):
        for row in db.execute("SELECT id FROM nodes").fetchall():
            self.snapshot(row[0], db)
