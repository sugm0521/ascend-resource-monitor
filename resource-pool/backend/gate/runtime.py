"""HTTP services, SSH-signature authority and node synchronization."""
import base64
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import secrets
import threading
import time

from . import __version__, legacy_console, legacy_policy, machine_ownership
from .core import (Error, FRONTEND_PATHS, MAX_BODY, MAX_REVISION, Store, check, encode,
                   load, request, response_mac, save, sha)


class Authority(legacy_console.Authority):
    """Keep the existing SSH-signature contract; keep authority on the manager."""
    def __init__(self, config, store):
        self.store = store
        cfg = {**config, "pilot_path": str(Path(__file__).with_name("legacy_policy.py")),
               "state_dir": str(Path(config["root"]) / "authority"),
               "principals_file": str(Path(config["root"]) / "principals.json"), "nodes": []}
        with store.tx() as db:
            cfg["nodes"] = [r[0] for r in db.execute("SELECT id FROM nodes ORDER BY id")]
        super().__init__(cfg)
        self.pilot = legacy_policy
        with self.lock:
            self.finish_pending()
        from .node_lifecycle import Lifecycle
        self.node_management = Lifecycle(config, store, self)

    def principals(self):
        from .bootstrap import read_registry
        return read_registry(self.config["root"], self.store)["principals"]

    def get(self, name):
        with self.store.tx() as db:
            return self.store.get(db, "console:" + name)

    def put(self, name, value):
        with self.store.tx() as db:
            self.store.put(db, "console:" + name, value)

    def finish_pending(self):
        with self.store.tx() as db:
            pending = self.get("pending")
            if not pending: return
            document, previous = pending["document"], self.get("canonical")
            current = self.manager("GET", "/v1/admin/ssh-keys")
            if current["entries"] != document["entries"]:
                self.manager("POST", "/v1/admin/ssh-keys", {
                    "source_revision": current["source_revision"] + 1, "entries": document["entries"]})
            old_fps = {e["fingerprint"] for e in previous["entries"]}
            new_fps = {e["fingerprint"] for e in document["entries"]}
            self.put("revoked_fingerprints", sorted((set(self.get("revoked_fingerprints") or []) | (old_fps - new_fps)) - new_fps))
            managed = set(self.get("managed_employees") or [])
            for entry in previous["entries"] + document["entries"]:
                if entry["rule_id"].startswith("console-"):
                    match = re.fullmatch(r"([a-z][0-9]{8})\s+(.{1,60})", entry["owner"])
                    if match: managed.add(match[1])
            self.put("managed_employees", sorted(managed))
            self.put("canonical", document)
            self.put("pending", None)
            lifecycle = self.store.get(db, 'node-lifecycle:v1')
            if lifecycle is not None:
                # Scope is a verified signed intent, never an inference from
                # a legacy grant which happens to cover every current node.
                old_ids = {e['rule_id'] for e in previous['entries']}
                known_ids = {e['rule_id'] for e in document['entries']}
                all_pool = set(lifecycle.get('all_pool_rule_ids', [])) & known_ids
                try:
                    message = json.loads(document['authorization']['message'])
                    purpose = message['purpose']
                    intent = json.loads(base64.b64decode(message['intent_b64'], validate=True)) if purpose in ('add-key', 'update-key') else {}
                except (ValueError, KeyError, TypeError):
                    purpose, intent = '', {}
                if purpose == 'update-key': all_pool.discard(intent.get('rule_id'))
                if intent.get('scope') == 'cluster':
                    if purpose == 'add-key': all_pool.update(known_ids - old_ids)
                    elif purpose == 'update-key' and intent.get('rule_id') in known_ids: all_pool.add(intent['rule_id'])
                lifecycle['all_pool_rule_ids'] = sorted(all_pool)
                self.store.put(db, 'node-lifecycle:v1', lifecycle)
            self.store.event(db, "users_accepted", {"actor": pending["actor"], "version": document["version"]})
        removed = old_fps - new_fps
        self.sessions = {k: v for k, v in self.sessions.items() if v["fingerprint"] not in removed}
        self.queue_grants = {k: v for k, v in self.queue_grants.items() if v["session"] in self.sessions}
        self.queue_tickets = {k: v for k, v in self.queue_tickets.items() if v["session"] in self.sessions}
        save(self.root / "accepted.json", document)
        self.audit("accepted", actor=pending["actor"], version=document["version"])

    def manager(self, method, path, value=None):
        with self.store.tx() as db:
            nodes = [r[0] for r in db.execute("SELECT id FROM nodes ORDER BY id")]
            self.config["nodes"] = nodes
            current = self.store.get(db, "ssh-keys")
            if path == "/v1/admin/ssh-keys" and method == "GET":
                return {**current, "revision": current["source_revision"]}
            if path == "/v1/admin/ssh-keys" and method == "POST":
                check(value["source_revision"] == current["source_revision"] + 1, 409, "fixed_revision_conflict")
                check(value["source_revision"] <= MAX_REVISION, 409, "fixed_revision_exhausted")
                entries = legacy_policy.normalize_static_entries("ssh-keys", value["entries"], nodes)
                check(all(t["kind"] == "host" for e in entries for t in e["targets"]), code="containers_not_managed")
                from .linked_sources import prune
                prune(db, entries)
                self.store.put(db, "ssh-keys", {"source_revision": value["source_revision"], "entries": entries})
                self.store.bump(db)
                self.store.check_capacity(db)
                self.store.event(db, "ssh_keys_changed", {"source_revision": value["source_revision"]})
                return {"status": "accepted_observe_only"}
            if path == "/v1/admin/static-status" and method == "GET":
                result = []
                for r in db.execute("SELECT id,value FROM nodes ORDER BY id"):
                    receipt = json.loads(r[1]).get("receipt")
                    result.append({"node_id": r[0], "receipt": receipt,
                                   "online": bool(receipt and time.time() - receipt["received_at"] < 20)})
                return {"key_revision": current["source_revision"], "nodes": result}
        raise Error(404, "ssh_keys_only")

    def challenge(self, data):
        self.manager("GET", "/v1/admin/ssh-keys")
        purpose = data.get("purpose")
        check(purpose in ("login", "add-key", "update-key", "remove-key", "confirm-current"))
        if purpose == "login":
            check(set(data) == {"purpose", "fingerprint"})
            principal, intent_b64 = self.principal(data["fingerprint"]), ""
        else:
            check(set(data) == {"purpose", "session", "intent_b64"})
            principal, intent_b64 = self.session(data["session"], admin=True), data["intent_b64"]
            check(isinstance(intent_b64, str) and len(intent_b64) < 20000)
        current, nonce = self.get("canonical"), secrets.token_hex(20)
        message = {"namespace": legacy_console.NAMESPACE, "instance_id": self.config["instance_id"],
                   "purpose": purpose, "fingerprint": principal["fingerprint"], "nonce": nonce,
                   "expires_at": int(time.time()) + 120, "base_version": current["version"],
                   "base_digest": self.digest(current), "intent_b64": intent_b64}
        result = {"message": self.encode(message).decode(), "profile": self.profile(principal)}
        if purpose in ("add-key", "update-key", "remove-key"):
            intent = json.loads(base64.b64decode(intent_b64, validate=True))
            result["candidate_entries"] = self.apply_intent(purpose, intent, nonce, current["entries"])
        elif purpose == "confirm-current":
            check(intent_b64 == "", code="confirmation_has_no_changes")
            result["candidate_entries"] = current["entries"]
        self.db.execute("DELETE FROM challenges WHERE expires<?", (time.time() - 86400,))
        check(self.db.execute("SELECT count(*) FROM challenges WHERE used=0 AND expires>?", (time.time(),)).fetchone()[0] < 256, 429, "too_many_pending_requests")
        self.db.execute("INSERT INTO challenges VALUES(?,?,0,?)", (nonce, result["message"], message["expires_at"]))
        self.db.commit()
        return result

    def add_entry(self, intent, nonce, entries):
        candidate = super().add_entry(intent, nonce, entries)
        added = next(e for e in candidate if e['rule_id'] == 'console-' + nonce[:20])
        # The node's registered SSH endpoint is authoritative. Keeping the
        # legacy default for nodes without endpoint metadata preserves old
        # installations; a non-default endpoint must not silently grant 22.
        targets = []
        with self.store.tx() as db:
            for node_id in intent['node_ids']:
                row = db.execute('SELECT value FROM nodes WHERE id=?', (node_id,)).fetchone()
                check(row is not None, 409, 'target_node_not_active')
                endpoints = json.loads(row[0]).get('ssh_endpoints', [])
                ports = sorted({e['port'] for e in endpoints
                                if e.get('kind') == 'host' and e.get('account') == 'root'}) or [22]
                targets.extend({'node_id': node_id, 'kind': 'host', 'account': 'root', 'ssh_port': port}
                               for port in ports)
        added['targets'] = targets
        candidate = self.pilot.normalize_static_entries('ssh-keys', candidate, self.config['nodes'])
        for node_id in self.config['nodes']:
            filtered = [{**e, 'targets': [t for t in e['targets'] if t['node_id'] == node_id]}
                        for e in candidate if any(t['node_id'] == node_id for t in e['targets'])]
            check(len(self.encode(filtered)) < 14000, 400, 'node_policy_capacity_reached')
        return candidate

    def apply_intent(self, purpose, intent, nonce, entries):
        if purpose == "remove-key": return self.remove_entry(intent, entries)
        check(isinstance(intent, dict), code='invalid_key_intent')
        scope = intent.get('scope')
        check(scope is None or scope == 'cluster', code='invalid_key_scope')
        intent = {k: v for k, v in intent.items() if k != 'scope'}
        value = intent
        rest, old = entries, None
        if purpose == "update-key":
            check(isinstance(intent, dict) and set(intent) == {"rule_id", "fingerprint", "owner", "public_key", "node_ids", "expires_at"})
            matches = [e for e in entries if e["rule_id"] == intent["rule_id"] and e["fingerprint"] == intent["fingerprint"]]
            check(len(matches) == 1, 409, "public_key_changed_refresh_first")
            old = matches[0]
            check(not old["rule_id"].startswith("host-root-key-"), 403, "machine_key_is_protected")
            value = {k: intent[k] for k in ("owner", "public_key", "node_ids", "expires_at")}
            rest = [e for e in entries if e is not old]
        check(isinstance(value, dict))
        targets = value.get('node_ids', [])
        if isinstance(targets, list):
            with self.store.tx() as db:
                node_rows = db.execute('SELECT id,value FROM nodes').fetchall()
                allowed = {r[0] for r in node_rows
                           if json.loads(r[1]).get('management', {}).get('lifecycle') not in ('retired', 'draining', 'pending')}
                if scope == 'cluster':
                    check(not any(json.loads(r[1]).get('management', {}).get('lifecycle') in ('pending', 'draining') for r in node_rows),
                          409, 'node_membership_change_in_progress_retry')
            check(set(targets) <= allowed, 409, 'target_node_not_active')
            if scope == 'cluster':
                check(set(targets) == allowed and bool(allowed), 409, 'cluster_scope_requires_all_live_nodes')
        _, fp = self.pilot.public_key_info(value.get("public_key", ""))
        admins = [p for p in self.principals() if p.get("enabled") and p["role"] == "key_admin"]
        claimed_id = str(value.get("owner", "")).split(" ", 1)[0]
        check(not any(p["id"] == claimed_id and p["fingerprint"] != fp for p in admins), 403, "administrator_identity_is_protected")
        if any(p["fingerprint"] == fp for p in admins):
            check(value.get("expires_at") is None, 409, "administrator_ssh_key_must_be_permanent")
        if old and any(p["fingerprint"] == old["fingerprint"] for p in admins):
            check(fp == old["fingerprint"], 403, "administrator_key_requires_backend_command")
        candidate = self.add_entry(value, nonce, rest)
        if old:
            added = next(e for e in candidate if e["rule_id"] not in {x["rule_id"] for x in rest})
            added["rule_id"] = old["rule_id"]
        return sorted(candidate, key=lambda e: e["rule_id"])

    def validate_document(self, document):
        check(isinstance(document, dict) and set(document) == {"version", "entries", "authorization"}, code="source_document_invalid")
        purpose = json.loads(document["authorization"]["message"]).get("purpose")
        check(purpose in ("add-key", "update-key", "remove-key", "confirm-current"), 403, "signature_context_invalid")
        actor, message = self.verify(document["authorization"], purpose)
        current = self.get("canonical")
        check(message.get("instance_id") == self.config["instance_id"], 403, "signature_instance_mismatch")
        check(type(document["version"]) is int and document["version"] == current["version"] + 1
              and message["base_version"] == current["version"] and message["base_digest"] == self.digest(current), 409, "source_version_conflict")
        if purpose == "confirm-current":
            check(message["intent_b64"] == "", 403, "confirmation_has_no_changes")
            expected = current["entries"]
        else:
            intent = json.loads(base64.b64decode(message["intent_b64"], validate=True))
            expected = self.apply_intent(purpose, intent, message["nonce"], current["entries"])
        check(document["entries"] == expected, 403, "source_content_changed")
        check(len(self.encode(document)) < 40000, 413, "source_capacity_reached")
        return actor, message

    def accept_source_document(self, document, source_id):
        with self.lock, self.store.tx():
            self.finish_pending()
            current = self.get("canonical")
            if document == current:
                return {"status": "already_accepted", "version": current["version"]}
            actor, message = self.validate_document(document)
            self.db.execute("UPDATE challenges SET used=1 WHERE nonce=?", (message["nonce"],))
            self.put("pending", {"document": document, "actor": actor["id"], "source_id": source_id})
            self.db.commit()
            self.finish_pending()
            return {"status": "accepted", "version": document["version"], "mode": "per_node"}

    def targets(self, principal):
        current = self.get("canonical")
        entries = [e for e in current["entries"] if e["fingerprint"] == principal["fingerprint"] and e["enabled"]
                   and not e.get("simulation") and (e["expires_at"] is None or e["expires_at"] > time.time())]
        targets = []
        with self.store.tx() as db:
            for entry in entries:
                for target in entry["targets"]:
                    row = db.execute("SELECT value FROM nodes WHERE id=?", (target["node_id"],)).fetchone()
                    if not row: continue
                    node = json.loads(row[0])
                    snapshot = self.store.snapshot(target["node_id"], db)["snapshot"]
                    execution = node.get("execution") or {}
                    ready = bool(execution.get("applied") and execution.get("revision") == snapshot["revision"]
                                 and time.time() - execution.get("received_at", 0) < 20)
                    endpoints = [e for e in node.get("ssh_endpoints", []) if e["port"] == target["ssh_port"] and e["account"] == target["account"]]
                    targets.append({**target, "ssh_endpoints": endpoints, "expires_at": entry["expires_at"],
                                    "address_configured": bool(endpoints), "mode": snapshot["policy"]["mode"],
                                    "desired_revision": snapshot["revision"], "gate_applied": ready,
                                    "commands": ["ssh -p %d root@%s" % (e["port"], e["address"]) for e in endpoints]})
        return {"profile": self.profile(principal), "targets": targets}

    def state_for(self, principal):
        result = super().state_for(principal)
        result["contact"] = self.config.get("contact", "")
        with self.store.tx() as db:
            nodes = [{"node_id": r[0], **json.loads(r[1])} for r in db.execute("SELECT id,value FROM nodes ORDER BY id")]
            result["gate_enabled"] = any((n.get("execution") or {}).get("applied") or (n.get("execution") or {}).get("previous_applied") for n in nodes)
            if result["gate_enabled"]: result["mode"] = "enforce-or-needs-attention"
        if principal["role"] == "key_admin":
            result['nodes'] = [n['node_id'] for n in nodes
                               if n.get('management', {}).get('lifecycle') not in ('retired', 'draining', 'pending')]
            result["execution"] = [{"node_id": n["node_id"], "result": n.get("execution")} for n in nodes]
            integrity = Path(self.config["root"]) / "state" / "integrity-status.json"
            result["integrity"] = load(integrity) if integrity.exists() else {"status": "ok"}
            profiles = {p["fingerprint"]: {**self.profile(p), "enabled": p["enabled"]} for p in self.principals()}
            for entry in self.get("canonical")["entries"]:
                if entry["rule_id"].startswith("console-") and entry["fingerprint"] not in profiles:
                    profiles[entry["fingerprint"]] = {**self.profile({"id": entry["rule_id"], "name": entry["owner"],
                        "role": "viewer", "fingerprint": entry["fingerprint"]}), "enabled": entry["enabled"]}
            result["identities"] = list(profiles.values())
        return result

    def frontend(self, path, data):
        check(path in FRONTEND_PATHS, 404, "frontend_route_not_allowed")
        if path in ('/client/node-state', '/client/node-probe', '/client/node-prepare', '/client/node-apply'):
            with self.lock:
                principal = self.session(data.get('session'), admin=True)
            if path == '/client/node-state':
                check(set(data) == {'session'}, code='invalid_node_request')
                return self.node_management.state()
            if path == '/client/node-probe':
                check({'session', 'target'} <= set(data) and set(data) <= {'session', 'target', 'connection'}, code='invalid_node_request')
                return self.node_management.probe(data['target'], data.get('connection'))
            if path == '/client/node-prepare':
                check(set(data) == {'session', 'change'}, code='invalid_node_request')
                return self.node_management.prepare(data['change'], principal)
            check({'session', 'authorization'} <= set(data) and set(data) <= {'session', 'authorization', 'connection'}, code='invalid_node_request')
            return self.node_management.apply(data['authorization'], principal, data.get('connection'))
        with self.lock:
            if path == "/client/personnel-snapshot":
                check(data == {}, code="invalid_personnel_snapshot_request")
                canonical = self.get("canonical")
                fingerprints = {e["fingerprint"] for e in canonical["entries"]}
                fingerprints.update(p["fingerprint"] for p in self.principals())
                people = {}
                for fingerprint in sorted(fingerprints):
                    try:
                        profile = self.profile(self.principal(fingerprint))
                    except legacy_console.Failure as exc:
                        if exc.status == 403: continue
                        raise
                    employee = profile.get("employee")
                    if not employee: continue  # Host/service keys are not personnel.
                    name = profile["name"]
                    check(employee not in people or people[employee] == name, 503, "personnel_name_conflict")
                    people[employee] = name
                return {"instance_id": self.config["instance_id"], "version": canonical["version"],
                        "people": [{"employee": e, "name": n} for e, n in sorted(people.items())]}
            if path == "/client/key-status":
                check(set(data) == {"fingerprint"} and isinstance(data["fingerprint"], str)
                      and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", data["fingerprint"]))
                try:
                    self.principal(data["fingerprint"])
                except legacy_console.Failure as exc:
                    if exc.status != 403:
                        raise
                    return {"authorized": False}
                return {"authorized": True}
            if path in ("/client/admin-prepare", "/client/admin-apply"):
                from . import approval, cli
                principal = self.session(data.get("session"), admin=True)
                if path == "/client/admin-prepare":
                    check(set(data) == {"session", "change"})
                    change = data["change"]
                    check(isinstance(change, dict) and change.get("action") in ("add", "disable"), code="invalid_admin_change")
                    fields = {"command": "admin", "action": change["action"], "id": change.get("id")}
                    from .bootstrap import identity
                    identity(fields["id"])
                    inputs = {}
                    if change["action"] == "add":
                        check(set(change) == {"action", "id", "name", "public_key"}, code="invalid_admin_change")
                        key, _ = self.pilot.public_key_info(change["public_key"])
                        fields["name"], inputs["public_key"] = change["name"], key
                    else:
                        check(set(change) == {"action", "id"}, code="invalid_admin_change")
                    req = approval.prepare(self.config, {"arguments": fields, "inputs": inputs})
                    return {"message": encode(req).decode(), "fingerprint": principal["fingerprint"]}
                check(set(data) == {"session", "authorization"})
                envelope = data["authorization"]
                check(envelope.get("fingerprint") == principal["fingerprint"]
                      and envelope.get("request", {}).get("arguments", {}).get("command") == "admin", 403, "approval_context_mismatch")
                return approval.apply_envelope(self.config, envelope, cli.execute)
            if path in ("/client/publish", "/client/validate"):
                check(set(data) == {"session", "document"})
                p = self.session(data["session"], admin=True)
                document = data["document"]
                if path == "/client/publish" and document == self.get("canonical"):
                    return {"status": "already_accepted", "version": document["version"]}
                actor, message = self.validate_document(document)
                check(p["fingerprint"] == actor["fingerprint"], 403, "signer_session_mismatch")
                if path == "/client/validate":
                    return {"status": "signature_valid", "version": document["version"]}
                source_file = Path(self.config["root"]) / "source" / "source.json"
                if source_file.exists():
                    pending = load(source_file)
                    check(pending == self.get("canonical") or pending == document, 409, "source_has_pending_update")
                save(source_file, document)
                return {"status": "submitted_waiting_for_accept", "version": document["version"]}
            if path == "/client/targets":
                return self.targets(self.session(data.get("session")))
            return self.bridge("POST", path.replace("/client/", "/bridge/", 1), data)


class Manager:
    def __init__(self, config):
        self.config = config
        from .bootstrap import validate_registry
        validate_registry(config["root"])
        check((Path(config["root"]) / "state" / "backend.sqlite").is_file(), 409, "manager_state_missing_restore_required")
        self.store = Store(Path(config["root"]) / "state")
        with self.store.tx() as db:
            check(self.store.get(db, "instance_id") == config["instance_id"], 409, "manager_instance_mismatch")
        self.authority = Authority(config, self.store)
        source_file = Path(config["root"]) / "source" / "source.json"
        if not source_file.exists(): save(source_file, self.authority.get("canonical"))
        from .frontend_sync import FrontendSync
        self.frontend_sync = FrontendSync(self)

    def close(self):
        self.authority.close()

    def dispatch(self, method, path, data, credential):
        role, subject = credential["role"], credential["subject"]
        match = re.fullmatch(r"/v1/platforms/([a-z][a-z0-9-]{0,47})/(status|whitelist)", path)
        if match:
            platform_id, operation = match.groups()
            check(role == "platform" and subject == platform_id, 403, "forbidden")
            if operation == "whitelist" and method == "POST":
                return self.store.platform_update(platform_id, data)
            if operation == "status" and method == "GET":
                with self.store.tx() as db:
                    row = db.execute("SELECT value FROM platforms WHERE id=?", (platform_id,)).fetchone()
                    check(row, 404, "platform_not_found")
                    p = json.loads(row[0])
                    check(p["enabled"], 403, "platform_disabled")
                    targets = []
                    for node_id in p["node_ids"]:
                        node = json.loads(db.execute("SELECT value FROM nodes WHERE id=?", (node_id,)).fetchone()[0])
                        execution = node.get("execution") or {}
                        desired = self.store.snapshot(node_id, db)["snapshot"]
                        fresh = time.time() - execution.get("received_at", 0) < 20
                        effective = bool(p["expires_at"] > time.time() and desired["policy"]["mode"] == "enforce"
                                         and execution.get("applied") and execution.get("pam_gate_applied")
                                         and execution.get("revision") == desired["revision"] and fresh)
                        targets.append({"node_id": node_id, "desired_revision": desired["revision"],
                                        "applied_revision": execution.get("revision"), "mode": desired["policy"]["mode"],
                                        "effective": effective, "execution": execution})
                    return {**p, "targets": targets, "ready": bool(targets) and all(t["effective"] for t in targets),
                            "expired": p["expires_at"] <= time.time(), "max_source_revision": MAX_REVISION,
                            "next_source_revision": p["source_revision"] + 1 if p["source_revision"] < MAX_REVISION else None}
        frontend = re.fullmatch(r"/v1/frontends/([a-z][a-z0-9-]{0,47})/console", path)
        if frontend:
            check(role == "frontend" and subject == frontend[1], 403, "forbidden")
            check(method == "POST" and set(data) == {"path", "data"}, code="invalid_fields")
            with self.store.tx() as db:
                row = db.execute("SELECT value FROM frontend_sources WHERE id=?", (subject,)).fetchone()
                check(row and json.loads(row[0])["enabled"], 403, "frontend_disabled")
            return self.authority.frontend(data["path"], data["data"])
        match = re.fullmatch(r"/v1/nodes/([a-z][a-z0-9-]{0,47})/(snapshot|receipt|execution|frontend|auth-observations)", path)
        if match:
            node, operation = match.groups()
            check(role == "node" and subject == node, 403, "forbidden")
            if operation == "snapshot" and method == "GET":
                return self.store.snapshot(node)
            if operation == "auth-observations" and method == "POST":
                check(set(data) == {"observations"} and isinstance(data["observations"], list) and len(data["observations"]) <= 64)
                from .linked_sources import record
                with self.store.tx() as db:
                    record(self.store, db, node, data["observations"])
                return {"status": "observations_recorded", "auto_authorized": True, "applied": False}
            if operation == "receipt" and method == "POST":
                check(isinstance(data, dict) and set(data) == {"revision", "sha256", "status", "key_revision", "firewall_applied", "ssh_authorization_applied"}, code="invalid_receipt")
                check(data["status"] == "synced_observe_only" and data["firewall_applied"] is False
                      and data["ssh_authorization_applied"] is False, code="invalid_receipt")
                # Compare and store in one transaction; no receipt may claim a future version.
                with self.store.tx() as db:
                    row = db.execute("SELECT value FROM nodes WHERE id=?", (node,)).fetchone()
                    check(row, 404, "node_not_found")
                    check(type(data["revision"]) is int and data["revision"] == self.store.get(db, "revision"), 409, "policy_changed_refetch")
                    expected = self.store.snapshot(node, db)
                    check(data["sha256"] == expected["sha256"] and data["key_revision"] == expected["snapshot"]["ssh-keys"]["source_revision"], 409, "policy_changed_refetch")
                    state = json.loads(row[0])
                    state["receipt"] = {**data, "received_at": int(time.time())}
                    db.execute("UPDATE nodes SET value=? WHERE id=?", (encode(state).decode(), node))
                return {"status": "receipt_recorded", "applied": False}
            if operation == "execution" and method == "POST":
                check(isinstance(data, dict) and len(encode(data)) < 4096 and type(data.get("applied")) is bool
                      and isinstance(data.get("status"), str), code="invalid_execution_receipt")
                with self.store.tx() as db:
                    row = db.execute("SELECT value FROM nodes WHERE id=?", (node,)).fetchone()
                    check(row, 404, "node_not_found")
                    state = json.loads(row[0])
                    state["execution"] = {**data, "received_at": int(time.time())}
                    db.execute("UPDATE nodes SET value=? WHERE id=?", (encode(state).decode(), node))
                return {"status": "execution_receipt_recorded"}
            if operation == "frontend" and method == "POST":
                with self.store.tx() as db:
                    state = json.loads(db.execute("SELECT value FROM nodes WHERE id=?", (node,)).fetchone()[0])
                check(state["frontend_enabled"], 403, "frontend_not_enabled_for_node")
                check(isinstance(data, dict) and set(data) == {"path", "data"} and isinstance(data["data"], dict))
                return self.authority.frontend(data["path"], data["data"])
        raise Error(404, "not_found")


def observation(snapshot, clock_offset=0):
    now = time.time() + clock_offset
    policy = snapshot["policy"]
    active = lambda e: e["enabled"] and not e.get("simulation", False) and (e.get("expires_at") is None or e["expires_at"] > now)
    enabled = policy["mode"] in ("observe", "enforce")
    keys = [e["fingerprint"] for e in snapshot["ssh-keys"]["entries"] if enabled and policy["ssh_keys_enabled"] and active(e)]
    fixed = sorted({ip for e in snapshot["password-ips"]["entries"] if enabled and policy["fixed_password_ips_enabled"] and active(e) for ip in e["source_ips"]})
    dynamic = sorted({ip for p in snapshot["platforms"] if enabled and policy["platform_ips_enabled"] and p["enabled"] and p["expires_at"] > now for ip in p["ips"]})
    return {"revision": snapshot["revision"], "mode": policy["mode"], "observed_at": int(now),
            "eligible_key_fingerprints": sorted(set(keys)), "eligible_fixed_password_ips": fixed,
            "eligible_platform_password_ips": dynamic, "session_cleanup_plan": policy["session_cleanup"],
            "firewall_applied": False, "ssh_authorization_applied": False, "sessions_terminated": 0,
            "executor_available": True, "executor_armed": False}


class Worker:
    def __init__(self, config):
        self.config = config
        self.root = Path(config["root"])
        self.credential_file = Path(config.get("credential_file", self.root / "node-credential.json"))
        self.credential = self._load_credential()
        self.offset = 0
        self.lock = threading.Lock()

    def _load_credential(self):
        credential = load(self.credential_file)
        # The local config is bound to the machine registry before startup.
        # Credential rotation must never redirect this installation to a
        # different cluster, including during polling or gateway forwarding.
        check(isinstance(credential, dict) and credential.get("instance_id") == self.config["instance_id"],
              409, "worker_credential_cluster_mismatch")
        return credential

    def sync_once(self):
        with self.lock:
            cred = self.credential = self._load_credential()
            from .lease import anchor
            clock = anchor()
            result = request(cred, "GET", "/v1/nodes/" + cred["subject"] + "/snapshot")
            snapshot = result["snapshot"]
            check(snapshot["instance_id"] == cred["instance_id"] and snapshot["node_id"] == cred["subject"]
                  and sha(snapshot) == result["sha256"], 502, "invalid_snapshot")
            check(type(snapshot["revision"]) is int and 0 <= snapshot["revision"] <= MAX_REVISION, 502, "invalid_revision")
            old_file = self.root / "cache" / "snapshot.json"
            from . import cache_guard
            if old_file.exists():
                try:
                    old = cache_guard.read(self.root)
                except Error as exc:
                    if exc.code != "verified_cache_unavailable": raise
                    old = None
                if old is not None:
                    check(snapshot["revision"] >= old["snapshot"]["revision"], 409, "manager_revision_rollback")
                    check(snapshot["revision"] != old["snapshot"]["revision"] or result["sha256"] == old["sha256"], 409, "same_revision_content_changed")
            check(snapshot["policy"]["mode"] in ("observe", "disabled", "enforce"), code="invalid_mode")
            self.offset = result["server_time"] - time.time()
            # Preserve signed response metadata; expiry uses absolute manager time, never cache age.
            clock["server_time"] = result["server_time"]
            cache_guard.write(self.root, {**result, "received_at": int(time.time()), "clock_offset": self.offset, "lease_clock": clock})
            from .lease import boottime
            save(self.root / "cache" / "controller-contact.json", {"boot_id": clock["boot_id"], "boottime": boottime(),
                 "revision": snapshot["revision"], "instance_id": cred["instance_id"], "node_id": cred["subject"]})
            save(self.root / "cache" / "observation.json", observation(snapshot, self.offset))
            receipt = {"revision": snapshot["revision"], "sha256": result["sha256"], "status": "synced_observe_only",
                       "key_revision": snapshot["ssh-keys"]["source_revision"],
                       "firewall_applied": False, "ssh_authorization_applied": False}
            request(cred, "POST", "/v1/nodes/" + cred["subject"] + "/receipt", receipt)
            # This opt-in executor only runs after authenticated fresh snapshot
            # acknowledgement. Failed polling never reconciles an empty fallback.
            from .key_sync import run as sync_keys
            key_status = sync_keys(self.config, cache_guard.read(self.root))
            execution = self.root / "cache" / "execution-status.json"
            gate_status = load(execution) if execution.exists() else {"status": "observe_only", "applied": False}
            request(cred, "POST", "/v1/nodes/" + cred["subject"] + "/execution", {**gate_status, "ssh_key_sync": key_status,
                    "ssh_authorization_applied": gate_status.get("ssh_authorization_applied", False) or key_status["ssh_authorization_applied"],
                    "system_mutations": key_status["system_mutations"] if key_status["mode"] == "managed" else gate_status.get("system_mutations", 0)})
            save(self.root / "cache" / "sync-status.json", {"status": "synced_observe_only", "revision": snapshot["revision"], "at": int(time.time()), "applied": False, "ssh_key_sync": key_status})
            from .auth_logs import collect
            try:
                collect(self, snapshot)
            except Exception as exc:
                save(self.root / "cache" / "auth-log-status.json", {"status": "unavailable", "error": getattr(exc, "code", type(exc).__name__)})
            return receipt

    def poll(self, stop):
        while not stop.is_set():
            try:
                self.sync_once()
            except Exception as exc:
                # Keep last verified snapshot; never publish an empty or permissive fallback.
                save(self.root / "cache" / "sync-status.json", {"status": "sync_failed", "error": getattr(exc, "code", type(exc).__name__), "at": int(time.time()), "applied": False})
                cached = self.root / "cache" / "snapshot.json"
                if cached.exists():
                    try:
                        from .cache_guard import read
                        result = read(self.root)
                        save(self.root / "cache" / "observation.json", observation(result["snapshot"], result.get("clock_offset", 0)))
                    except Exception: pass
            stop.wait(self.config.get("poll_seconds", 5))

    def frontend(self, path, data):
        cred = self._load_credential()
        return request(cred, "POST", "/v1/nodes/" + cred["subject"] + "/frontend", {"path": path, "data": data})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address, service, gateway=False):
        self.service, self.gateway = service, gateway
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, Handler)

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(8)
        return conn, addr

    def process_request(self, conn, addr):
        if not self.slots.acquire(False):
            self.shutdown_request(conn)
            return
        try:
            super().process_request(conn, addr)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, conn, addr):
        try:
            super().process_request_thread(conn, addr)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "SSHGate/" + __version__, ""

    def log_message(self, *_):
        pass

    def answer(self, status, value):
        raw = encode(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if getattr(self, "credential", None):
            self.send_header("X-Response-Signature", response_mac(self.credential, self.headers["X-Nonce"], status, raw))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def serve(self):
        self.credential = None
        service = self.server.service
        try:
            check(not self.headers.get("Transfer-Encoding") and len(self.headers.get_all("Content-Length", [])) <= 1, code="unsupported_framing")
            check(all(len(self.headers.get_all(k, [])) <= 1 for k in ("X-Key-Id", "X-Client-Id", "X-Instance-Id", "X-Timestamp", "X-Nonce", "X-Signature")), code="ambiguous_auth_headers")
            length = self.headers.get("Content-Length", "0")
            check(re.fullmatch(r"[0-9]{1,6}", length) and int(length) <= MAX_BODY, 413, "body_too_large")
            if self.command == "POST":
                check(self.headers.get_content_type() == "application/json", 415, "json_required")
            raw = self.rfile.read(int(length))
            check(len(raw) == int(length), code="incomplete_body")
            if self.command == "GET" and self.path == "/healthz":
                return self.answer(200, {"service": "ssh-key-console" if self.server.gateway else "ssh-gate", "version": __version__, "instance_id": service.config["instance_id"],
                                         "role": "source" if self.server.gateway else service.config["role"],
                                         "backend_role": service.config["role"], "contact": service.config.get("contact", ""),
                                         "gate_enabled": False, "executor_available": True})
            if not self.server.gateway:
                self.credential = service.store.authenticate(service.config["instance_id"], self.command, self.path, raw, self.headers)
            data = json.loads(raw) if raw else {}
            check(isinstance(data, dict))
            if self.server.gateway:
                # Gateway is reachable through SSH forwarding. Browser scripts cannot call it directly.
                check(ipaddress.ip_address(self.client_address[0]).is_loopback and not self.headers.get("Origin"), 403, "ssh_local_bridge_required")
                check(self.command == "POST" and self.path in FRONTEND_PATHS, 404, "not_found")
                target = service.authority if isinstance(service, Manager) else service
                value = target.frontend(self.path, data)
            else:
                value = service.dispatch(self.command, self.path, data, self.credential)
            self.answer(202 if self.server.gateway and self.path == '/client/node-apply'
                        and value.get('status') in ('pending', 'running') else 200, value)
        except (Error, legacy_console.Failure, legacy_policy.Invalid) as exc:
            self.answer(exc.status, {"error": exc.code, "applied": False, **getattr(exc, 'details', {})})
        except (ValueError, KeyError, TypeError, UnicodeError):
            self.answer(400, {"error": "invalid_request"})
        except (TimeoutError, BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as exc:
            print(json.dumps({"event": "request_error", "type": type(exc).__name__}), flush=True)
            self.answer(500, {"error": "internal_error"})

    do_GET = serve
    do_POST = serve


@contextlib.contextmanager
def running(config, *, ownership_lock_fd=None):
    with machine_ownership.runtime_guard("backend", config["instance_id"], config["installation_id"],
                                        config["root"], inherited_fd=ownership_lock_fd):
        with _running_owned(config) as result:
            yield result


@contextlib.contextmanager
def _running_owned(config):
    stop = threading.Event()
    service = Manager(config) if config["role"] == "manager" else Worker(config)
    servers, threads = [], []
    try:
        if config["role"] == "manager":
            servers.append(Server((config["listen_host"], config["listen_port"]), service))
        if config.get("gateway_port"):
            servers.append(Server(("127.0.0.1", config["gateway_port"]), service, gateway=True))
        for server in servers:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)
        if isinstance(service, Manager):
            thread = threading.Thread(target=service.frontend_sync.poll, args=(stop,), daemon=True)
            thread.start()
            threads.append(thread)
        workers = [service] if isinstance(service, Worker) else []
        if isinstance(service, Manager) and config.get("manage_local_host"):
            local_config = {**config, "role": "worker", "credential_file": str(Path(config["root"]) / "local-node-credential.json")}
            workers.append(Worker(local_config))
        for worker in workers:
            thread = threading.Thread(target=worker.poll, args=(stop,), daemon=True)
            thread.start(); threads.append(thread)
            from .executor import watch
            thread = threading.Thread(target=watch, args=(worker.config["root"], stop), daemon=True)
            thread.start()
            threads.append(thread)
        yield service, servers
    finally:
        stop.set()
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=20)
        if isinstance(service, Manager):
            service.close()
