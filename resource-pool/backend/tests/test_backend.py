import base64
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate import cli, legacy_console, legacy_policy
from gate.core import Error, MAX_REVISION, Store, encode, load, request, request_headers, save
from gate.runtime import Manager, Server, Worker, running, observation
from gate.executor import Executor, includes, file_hash
from platform_client import submit
from ownership_fixtures import isolated_machine


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def command(root, *args):
    parsed = cli.parser().parse_args(["--root", str(root), *map(str, args)])
    target = Path(parsed.prefix) if parsed.command == "install" else Path(root)
    with isolated_machine(target.parent / (".machine-" + target.name)):
        return _command(parsed, root)


def _command(parsed, root):
    from gate import approval
    if approval.sensitive(parsed):
        config = cli.configuration(root)
        request_value = approval.prepare(config, approval.material(parsed))
        envelope = approval.sign(request_value, Path(root).parent / "admin")
        return approval.apply_envelope(config, envelope, cli.execute)
    return cli.execute(parsed)


def keypair(path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True, capture_output=True)
    return legacy_policy.public_key_info(Path(str(path) + ".pub").read_text().strip())


class Integration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="gate-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.admin_key, self.fp = keypair(self.root / "admin")
        self.viewer_key, self.viewer_fp = keypair(self.root / "viewer")
        self.manager_root, self.worker_root = self.root / "manager", self.root / "worker"
        # The protocol fixture models two distinct hosts on one OS. Ownership
        # behavior itself is exercised without mocks in test_machine_ownership.
        ownership_context = isolated_machine(self.root / ".machine-manager")
        ownership_context.__enter__()
        self.addCleanup(ownership_context.__exit__, None, None, None)
        self.api_port, self.gateway_port = port(), port()
        self.base = "http://127.0.0.1:" + str(self.api_port)
        command(self.root, "install", "--role", "manager", "--prefix", self.manager_root,
                "--admin-key", self.root / "admin.pub", "--admin-id", "operator", "--admin-name", "Test Operator",
                "--port", self.api_port, "--gateway-port", self.gateway_port)
        self.join = self.root / "join.json"
        command(self.manager_root, "node", "add", "--id", "worker-a", "--export", self.join,
                "--manager-url", self.base, "--frontend")
        command(self.root, "install", "--role", "worker", "--prefix", self.worker_root, "--join", self.join, "--gateway-port", port())
        self.ctx = running(load(self.manager_root / "runtime.json"))
        self.manager, self.servers = self.ctx.__enter__()
        self.addCleanup(self.ctx.__exit__, None, None, None)
        self.worker = Worker(load(self.worker_root / "runtime.json"))
        self.store = self.manager.store

    def create_platform(self, name="aurora"):
        path = self.root / (name + ".json")
        command(self.manager_root, "platform", "create", "--id", name, "--node", "worker-a", "--manager-url", self.base, "--export", path)
        return load(path), path

    def body(self, cred, revision=1, request_id="request-0001", ttl=300):
        return {"stream_id": cred["stream_id"], "request_id": request_id, "source_revision": revision,
                "ips": ["192.0.2.50", "2001:db8::50"], "ttl_seconds": ttl}

    def sign(self, message, private="admin"):
        path = self.root / ("message-" + str(time.time_ns()))
        path.write_text(message, encoding="utf-8")
        subprocess.run(["ssh-keygen", "-Y", "sign", "-n", legacy_console.NAMESPACE, "-f", str(self.root / private), str(path)], check=True, capture_output=True)
        return {"message": message, "signature": Path(str(path) + ".sig").read_text()}

    def login(self, fp=None, private="admin"):
        data = self.worker.frontend("/client/challenge", {"purpose": "login", "fingerprint": fp or self.fp})
        self.assertEqual(json.loads(data["message"])["instance_id"], self.worker.config["instance_id"])
        return self.worker.frontend("/client/login", self.sign(data["message"], private))["session"]

    def edit(self, session, purpose, intent):
        data = {"purpose": purpose, "session": session, "intent_b64": base64.b64encode(encode(intent)).decode()}
        prepared = self.worker.frontend("/client/challenge", data)
        message = json.loads(prepared["message"])
        doc = {"version": message["base_version"] + 1, "entries": prepared["candidate_entries"], "authorization": self.sign(prepared["message"])}
        result = self.worker.frontend("/client/publish", {"session": session, "document": doc})
        self.manager.frontend_sync.pull_once()
        return result

    def test_clean_install_defaults_and_no_host_mutation(self):
        self.worker.sync_once()
        cached = load(self.worker_root / "cache" / "snapshot.json")
        self.assertEqual(cached["snapshot"]["policy"]["mode"], "observe")
        self.assertFalse((self.worker_root / "enforcement").exists())
        self.assertFalse(load(self.worker_root / "cache" / "observation.json")["ssh_authorization_applied"])
        self.assertFalse((self.manager_root / "node-credential.json").exists())
        with self.assertRaises(Error):
            command(self.root, "install", "--role", "worker", "--prefix", self.worker_root, "--join", self.join)
        self.assertTrue((self.worker_root / "runtime.json").exists())

    def test_platform_sync_idempotency_and_lease(self):
        cred, _ = self.create_platform()
        body = self.body(cred)
        first = request(cred, "POST", "/v1/platforms/aurora/whitelist", body)
        again = request(cred, "POST", "/v1/platforms/aurora/whitelist", body)
        self.assertTrue(again["idempotent"])
        self.assertEqual(first["expires_at"], again["expires_at"])
        newer = self.body(cred, 2, "request-0002")
        request(cred, "POST", "/v1/platforms/aurora/whitelist", newer)
        self.assertTrue(request(cred, "POST", "/v1/platforms/aurora/whitelist", body)["idempotent"])
        self.worker.sync_once()
        snap = load(self.worker_root / "cache" / "snapshot.json")["snapshot"]
        self.assertEqual(observation(snap)["eligible_platform_password_ips"], body["ips"])
        self.assertEqual(observation(snap, 90000)["eligible_platform_password_ips"], [])
        with self.store.tx() as db:
            receipt = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-a'").fetchone()[0])["receipt"]
        self.assertEqual(receipt["status"], "synced_observe_only")

    def test_revisions_invalid_order_conflict_and_max(self):
        cred, _ = self.create_platform()
        for value in (0, -1, True, MAX_REVISION + 1, 1.5):
            with self.assertRaises(Error) as caught:
                request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, value))
            self.assertEqual(caught.exception.code, "revision_out_of_range")
        request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, MAX_REVISION))
        with self.assertRaises(Error) as caught:
            request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, MAX_REVISION, "other-request"))
        self.assertEqual(caught.exception.code, "outdated_source_revision")
        with self.assertRaises(Error) as caught:
            request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, MAX_REVISION, ttl=60))
        self.assertEqual(caught.exception.code, "idempotency_conflict")
        self.assertIsNone(request(cred, "GET", "/v1/platforms/aurora/status")["next_source_revision"])

    def test_role_isolation_replay_and_restart_persistence(self):
        cred, _ = self.create_platform()
        path = "/v1/platforms/aurora/status"
        headers = request_headers(cred, "GET", path, b"")
        self.store.authenticate(cred["instance_id"], "GET", path, b"", headers)
        other_store = Store(self.manager_root / "state")
        with self.assertRaises(Error) as caught:
            other_store.authenticate(cred["instance_id"], "GET", path, b"", headers)
        self.assertEqual(caught.exception.code, "replayed_request")
        for forbidden in ("/v1/platforms/another/status", "/v1/nodes/worker-a/snapshot"):
            with self.assertRaises(Error) as caught: request(cred, "GET", forbidden)
            self.assertEqual(caught.exception.status, 403)
        with self.assertRaises(Error): request(load(self.join), "GET", path)
        first = request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred))
        self.assertTrue(other_store.platform_update("aurora", self.body(cred))["idempotent"])
        with self.assertRaises(Error):
            other_store.platform_update("aurora", self.body(cred, 1, "new-request-id"))
        self.assertEqual(first["source_revision"], 1)

    def test_key_rotation_revocation_and_stream_reset(self):
        cred, _ = self.create_platform()
        request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, 50))
        rotated = self.root / "rotated.json"
        command(self.manager_root, "platform", "rotate", "--id", "aurora", "--manager-url", self.base,
                "--export", rotated, "--grace-seconds", 0)
        new = load(rotated)
        self.assertNotEqual(cred["key_id"], new["key_id"])
        self.assertEqual(request(new, "GET", "/v1/platforms/aurora/status")["source_revision"], 50)
        with self.assertRaises(Error): request(cred, "GET", "/v1/platforms/aurora/status")
        reset = self.root / "reset.json"
        command(self.manager_root, "platform", "reset-stream", "--id", "aurora", "--manager-url", self.base, "--export", reset)
        latest = load(reset)
        with self.assertRaises(Error): request(new, "GET", "/v1/platforms/aurora/status")
        with self.assertRaises(Error) as caught: request(latest, "POST", "/v1/platforms/aurora/whitelist", self.body(cred, 51))
        self.assertEqual(caught.exception.code, "retired_or_unknown_stream")
        request(latest, "POST", "/v1/platforms/aurora/whitelist", self.body(latest))
        command(self.manager_root, "platform", "revoke", "--id", "aurora")
        self.worker.sync_once()
        self.assertEqual(load(self.worker_root / "cache" / "observation.json")["eligible_platform_password_ips"], [])

    def test_frontend_ssh_signature_add_remove_and_protected_admin(self):
        session = self.login()
        for key, owner in ((self.admin_key, "管理员"), (self.viewer_key, "u00000001 测试用户")):
            self.edit(session, "add-key", {"owner": owner, "public_key": key, "node_ids": ["worker-a"], "expires_at": None})
        viewer_session = self.login(self.viewer_fp, "viewer")
        state = self.worker.frontend("/client/state", {"session": viewer_session})
        self.assertEqual(state["profile"]["role"], "viewer")
        with self.assertRaises(Error):
            self.worker.frontend("/client/challenge", {"purpose": "confirm-current", "session": viewer_session, "intent_b64": ""})
        admin_state = self.worker.frontend("/client/state", {"session": session})
        admin_entry = next(e for e in admin_state["entries"] if e["fingerprint"] == self.fp)
        with self.assertRaises(Error) as caught:
            self.edit(session, "remove-key", {"rule_id": admin_entry["rule_id"], "fingerprint": self.fp})
        self.assertEqual(caught.exception.code, "last_administrator_is_protected")
        viewer_entry = next(e for e in admin_state["entries"] if e["fingerprint"] == self.viewer_fp)
        self.edit(session, "remove-key", {"rule_id": viewer_entry["rule_id"], "fingerprint": self.viewer_fp})
        with self.assertRaises(Error): self.worker.frontend("/client/state", {"session": viewer_session})
        self.worker.sync_once()
        self.assertEqual(load(self.worker_root / "cache" / "observation.json")["eligible_key_fingerprints"], [self.fp])

    def test_forged_login_frontend_permission_and_descriptor(self):
        challenge = self.worker.frontend("/client/challenge", {"purpose": "login", "fingerprint": self.fp})
        with self.assertRaises(Error): self.worker.frontend("/client/login", self.sign(challenge["message"], "viewer"))
        command(self.manager_root, "frontend", "export", "--node", "worker-a", "--ssh-host", "192.0.2.10",
                "--ssh-host-key", self.root / "admin.pub", "--export-dir", self.root / "frontend")
        binding = load(self.root / "frontend" / "frontend-binding.json")
        self.assertFalse(binding["private_credentials_included"])
        self.assertNotIn("secret", (self.root / "frontend" / "client.json").read_text())
        command(self.manager_root, "node", "frontend", "--id", "worker-a", "--enabled", "false")
        with self.assertRaises(Error) as caught: self.login()
        self.assertEqual(caught.exception.code, "frontend_not_enabled_for_node")

    def test_signed_key_grant_uses_registered_nondefault_ssh_port(self):
        with self.store.tx() as db:
            row = json.loads(db.execute('SELECT value FROM nodes WHERE id=?', ('worker-a',)).fetchone()[0])
            row['ssh_endpoints'] = [
                {'address': address, 'port': 23313, 'kind': 'host', 'account': 'root'}
                for address in ('192.0.2.10', '192.0.2.11')]
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(row).decode(), 'worker-a'))
            self.store.bump(db)
        session = self.login()
        self.edit(session, 'add-key', {'owner': 'u00000001 测试用户', 'public_key': self.viewer_key,
                                     'node_ids': ['worker-a'], 'expires_at': None})
        state = self.worker.frontend('/client/state', {'session': session})
        entry = next(e for e in state['entries'] if e['fingerprint'] == self.viewer_fp)
        self.assertEqual(entry['targets'], [{'node_id': 'worker-a', 'kind': 'host', 'account': 'root', 'ssh_port': 23313}])
        self.worker.sync_once()
        cached = load(self.worker_root / 'cache/snapshot.json')['snapshot']['ssh-keys']['entries']
        self.assertEqual(cached[0]['targets'], entry['targets'])
        self.edit(session, 'remove-key', {'rule_id': entry['rule_id'], 'fingerprint': entry['fingerprint']})
        self.worker.sync_once()
        self.assertEqual(load(self.worker_root / 'cache/snapshot.json')['snapshot']['ssh-keys']['entries'], [])

    def test_http_observation_automatically_grants_and_signed_delete_revokes(self):
        session = self.login()
        self.edit(session, "add-key", {"owner":"u00000001 Test", "public_key":self.viewer_key,
                                       "node_ids":["worker-a"], "expires_at":None})
        self.worker.sync_once()
        response = request(self.worker.credential, "POST", "/v1/nodes/worker-a/auth-observations",
                           {"observations":[{"fingerprint":self.viewer_fp,"ip":"192.0.2.77","event_at":int(time.time())}]})
        self.assertTrue(response["auto_authorized"])
        self.worker.sync_once()
        snapshot = load(self.worker_root / "cache/snapshot.json")["snapshot"]
        self.assertIn("192.0.2.77/32", observation(snapshot)["eligible_fixed_password_ips"])
        self.assertFalse((self.worker_root / "enforcement").exists())
        state = self.worker.frontend("/client/state", {"session":session})
        entry = next(e for e in state["entries"] if e["fingerprint"] == self.viewer_fp)
        self.edit(session,"remove-key",{"rule_id":entry["rule_id"],"fingerprint":self.viewer_fp})
        self.worker.sync_once()
        snapshot = load(self.worker_root / "cache/snapshot.json")["snapshot"]
        self.assertNotIn("192.0.2.77/32", observation(snapshot)["eligible_fixed_password_ips"])
        self.assertFalse((self.worker_root / "enforcement").exists())

    def test_platform_list_contains_no_credential_secret(self):
        credential, _ = self.create_platform("example-platform")
        result = command(self.manager_root,"platform","list")
        self.assertEqual(result["platforms"][0]["platform_id"],"example-platform")
        self.assertNotIn(credential["secret"],json.dumps(result))

    def test_policy_runtime_per_node_and_executor_capability(self):
        change = self.root / "policy.json"; save(change, {"mode": "enforce"})
        command(self.manager_root, "policy", "set", "--node", "worker-a", "--file", change)
        self.worker.sync_once()
        self.assertEqual(load(self.worker_root / "cache" / "snapshot.json")["snapshot"]["policy"]["mode"], "enforce")
        self.assertEqual(load(self.worker_root / "cache" / "snapshot.json")["snapshot"]["policy"]["session_cleanup"], "idle")
        self.assertEqual(command(self.manager_root, "policy", "get")["mode"], "observe")
        self.assertEqual(Executor(self.worker_root).reconcile(load(self.worker_root / "cache" / "snapshot.json"))["status"], "not_armed")
        with self.assertRaises(Error): self.store.set_policy({"session_cleanup": "all"}, "worker-a")

    def test_sdk_pending_retry_and_renewal(self):
        cred, path = self.create_platform()
        pending = self.root / "pending.json"
        result = submit(path, pending, ["192.0.2.7"], ttl=60)
        self.assertFalse(pending.exists())
        result2 = submit(path, pending, ["192.0.2.7"], ttl=60)
        self.assertEqual(result2["source_revision"], result["source_revision"] + 1)
        body = self.body(cred, 10, "retry-request")
        first = request(cred, "POST", "/v1/platforms/aurora/whitelist", body)
        save(pending, {"instance_id": cred["instance_id"], "client_id": cred["client_id"], "body": body})
        retry = submit(path, pending, retry=True)
        self.assertTrue(retry["idempotent"])
        self.assertEqual(first["expires_at"], retry["expires_at"])

    def test_worker_rollback_tamper_and_receipt_validation(self):
        self.worker.sync_once()
        result = load(self.worker_root / "cache" / "snapshot.json")
        with patch("gate.runtime.request", return_value={**result, "sha256": "0" * 64}):
            with self.assertRaises(Error): self.worker.sync_once()
        result["snapshot"]["revision"] += 100
        save(self.worker_root / "cache" / "snapshot.json", result)
        self.worker.sync_once()
        self.assertLess(load(self.worker_root / "cache/snapshot.json")["snapshot"]["revision"], result["snapshot"]["revision"])
        with self.assertRaises(Error):
            request(load(self.join), "POST", "/v1/nodes/worker-a/receipt", {"status": "applied"})

    def test_capacity_rejection_keeps_previous_committed_state(self):
        cred, _ = self.create_platform()
        previous = request(cred, "GET", "/v1/platforms/aurora/status")
        with patch("gate.core.MAX_BODY", 1200):
            with self.assertRaises(Error) as caught:
                request(cred, "POST", "/v1/platforms/aurora/whitelist", self.body(cred))
        self.assertEqual(caught.exception.code, "snapshot_capacity_exceeded")
        self.assertEqual(request(cred, "GET", "/v1/platforms/aurora/status"), previous)

    def test_real_worker_gateway_health_and_browser_origin_rejection(self):
        server = Server(("127.0.0.1", 0), self.worker, gateway=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        url = "http://127.0.0.1:" + str(server.server_port)
        with urllib.request.urlopen(url + "/healthz") as response:
            self.assertEqual(json.load(response)["role"], "source")
        raw = encode({"purpose": "login", "fingerprint": self.fp})
        headers = {"Content-Type": "application/json"}
        req = urllib.request.Request(url + "/client/challenge", data=raw, headers=headers)
        with urllib.request.urlopen(req) as response:
            self.assertEqual(json.loads(json.load(response)["message"])["fingerprint"], self.fp)
        req.add_header("Origin", "http://attacker.example")
        with self.assertRaises(urllib.error.HTTPError) as caught: urllib.request.urlopen(req)
        self.assertEqual(caught.exception.code, 403)

    def test_authority_reopen_preserves_keys_and_challenge_replay(self):
        session = self.login()
        self.edit(session, "add-key", {"owner": "管理员", "public_key": self.admin_key, "node_ids": ["worker-a"], "expires_at": None})
        challenge = self.worker.frontend("/client/challenge", {"purpose": "login", "fingerprint": self.fp})
        proof = self.sign(challenge["message"])
        self.worker.frontend("/client/login", proof)
        reopened = Manager(load(self.manager_root / "runtime.json"))
        try:
            self.assertEqual(reopened.authority.get("canonical")["entries"][0]["fingerprint"], self.fp)
            with self.assertRaises(legacy_console.Failure) as caught:
                reopened.authority.frontend("/client/login", proof)
            self.assertEqual(caught.exception.code, "challenge_expired_or_used")
        finally: reopened.close()




if __name__ == "__main__": unittest.main(verbosity=2)
