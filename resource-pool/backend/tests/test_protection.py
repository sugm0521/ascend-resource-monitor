"""Public operations and direct-file rejection using disposable SSH identities."""
import copy
import contextlib
import json
from pathlib import Path
import sqlite3
import sys
import time
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import test_backend as fixtures
from test_backend import command
from gate import approval, bootstrap, cli
from gate.core import Error, Store, encode, load, save
from gate.runtime import Manager


class Protection(unittest.TestCase):
    setUp = fixtures.Integration.setUp
    sign = fixtures.Integration.sign
    login = fixtures.Integration.login
    edit = fixtures.Integration.edit
    create_platform = fixtures.Integration.create_platform
    body = fixtures.Integration.body

    def args(self, *values):
        return cli.parser().parse_args(["--root", str(self.manager_root), *map(str, values)])

    def envelope(self, args, private="admin"):
        return approval.sign(approval.prepare(self.manager.config, approval.material(args)), self.root / private)

    def apply(self, envelope):
        return approval.apply_envelope(self.manager.config, envelope, cli.execute)

    def test_local_mutations_require_administrator_and_signed_content(self):
        args = self.args("admin", "add", "--id", "second", "--name", "Second", "--public-key", self.root / "viewer.pub")
        with self.assertRaisesRegex(Error, "administrator_approval_required"): cli.execute(args)
        unsigned = self.envelope(args, "viewer")
        with self.assertRaisesRegex(Error, "administrator_approval_required"): self.apply(unsigned)
        valid = self.envelope(args)
        changed = copy.deepcopy(valid); changed["request"]["arguments"]["name"] = "Changed"
        with self.assertRaisesRegex(Error, "administrator_signature_invalid"): self.apply(changed)
        self.assertEqual(self.apply(valid)["status"], "admin_add")
        self.assertEqual(len(bootstrap.read_registry(self.manager_root)["principals"]), 2)
        with self.assertRaises(Error): self.apply(valid)

    def test_policy_replay_expiry_and_wrong_instance(self):
        p = self.root / "policy.json"; save(p, {"mode": "observe"})
        args = self.args("policy", "set", "--file", p)
        valid = self.envelope(args)
        wrong = copy.deepcopy(valid); wrong["request"]["instance_id"] = "another"
        with self.assertRaisesRegex(Error, "approval_context_mismatch"): self.apply(wrong)
        expired = copy.deepcopy(valid); expired["request"]["expires_at"] = int(time.time()) - 1
        with self.assertRaisesRegex(Error, "approval_expired"): self.apply(expired)
        self.apply(valid)
        with self.assertRaisesRegex(Error, "approval_already_used"): self.apply(valid)

    def test_registry_file_edit_and_empty_reinitialization_rejected(self):
        original = bootstrap.read_registry(self.manager_root)
        altered = copy.deepcopy(original)
        altered["principals"][0].update(public_key=self.viewer_key, fingerprint=self.viewer_fp)
        save(self.manager_root / "principals.json", altered)
        with self.assertRaises(Exception): self.login(self.viewer_fp, "viewer")
        self.assertEqual(bootstrap.read_registry(self.manager_root), original)
        save(self.manager_root / "principals.json", {"version": 1, "principals": []})
        proposed = self.root / "admins.json"; save(proposed, altered)
        with self.assertRaisesRegex(Error, "administrators_already_initialized"):
            bootstrap.initialize(self.manager_root, proposed)
        self.assertEqual(bootstrap.read_registry(self.manager_root), original)
        self.login()

    def test_database_edit_restored_before_snapshot_and_restart(self):
        session = self.login()
        self.edit(session, "add-key", {"owner": "u00000001 Test", "public_key": self.viewer_key, "node_ids": ["worker-a"], "expires_at": None})
        expected = self.store.snapshot("worker-a")["snapshot"]["ssh-keys"]
        with contextlib.closing(sqlite3.connect(self.manager_root / "state/backend.sqlite")) as db, db:
            for name in ("ssh-keys", "password-ips"):
                db.execute("UPDATE kv SET value=? WHERE name=?", (encode({"source_revision": 999, "entries": []}).decode(), name))
            db.execute("UPDATE kv SET value=? WHERE name='principals'", (encode({"version": 1, "principals": []}).decode(),))
        reopened = Manager(self.manager.config)
        try:
            self.assertEqual(reopened.store.snapshot("worker-a")["snapshot"]["ssh-keys"], expected)
            self.assertEqual(reopened.authority.principals()[0]["fingerprint"], self.fp)
        finally: reopened.close()
        self.worker.sync_once()
        self.assertEqual(load(self.worker_root / "cache/snapshot.json")["snapshot"]["ssh-keys"], expected)

    def test_legacy_console_database_and_source_cannot_add_user(self):
        with contextlib.closing(sqlite3.connect(self.manager_root / "authority/console.sqlite")) as db, db:
            db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", ("canonical", '{"version":999,"entries":[]}'))
            db.execute("INSERT OR REPLACE INTO state VALUES(?,?)", ("pending", '{"document":{"version":999,"entries":[]},"actor":"forged"}'))
        save(self.manager_root / "source/source.json", {"version": 999, "entries": [], "authorization": {}})
        self.manager.frontend_sync.pull_once()
        self.assertEqual(self.manager.authority.get("canonical")["version"], 0)
        self.assertEqual(self.manager.authority.get("pending"), None)

    def test_frontend_admin_add_disable_and_role_visibility(self):
        session = self.login()
        self.edit(session, "add-key", {"owner": "u00000001 Test", "public_key": self.viewer_key, "node_ids": ["worker-a"], "expires_at": None})
        viewer_session = self.login(self.viewer_fp, "viewer")
        change = {"action": "add", "id": "second", "name": "Second", "public_key": self.viewer_key}
        with self.assertRaises(Exception):
            self.worker.frontend("/client/admin-prepare", {"session": viewer_session, "change": change})
        prepared = self.worker.frontend("/client/admin-prepare", {"session": session, "change": change})
        auth = approval.sign(json.loads(prepared["message"]), self.root / "admin")
        self.worker.frontend("/client/admin-apply", {"session": session, "authorization": auth})
        state = self.worker.frontend("/client/state", {"session": session})
        self.assertEqual(next(p for p in state["identities"] if p["fingerprint"] == self.viewer_fp)["role"], "key_admin")
        second = self.login(self.viewer_fp, "viewer")
        args = self.args("admin", "disable", "--id", "second")
        self.apply(self.envelope(args))
        with self.assertRaises(Exception): self.worker.frontend("/client/state", {"session": second})
        with self.assertRaisesRegex(Error, "last_administrator_is_protected"):
            self.apply(self.envelope(self.args("admin", "disable", "--id", "operator")))

    def test_record_damage_and_single_record_rollback_preserve_latest(self):
        path = self.manager_root / "state/state.current"
        old = path.read_bytes()
        session = self.login()
        self.edit(session, "add-key", {"owner": "u00000001 Test", "public_key": self.viewer_key, "node_ids": ["worker-a"], "expires_at": None})
        path.write_bytes(old)
        reopened = Store(self.manager_root / "state")
        self.assertEqual(len(reopened.snapshot("worker-a")["snapshot"]["ssh-keys"]["entries"]), 1)
        path.write_text("broken", encoding="utf-8")
        self.assertEqual(len(Store(self.manager_root / "state").snapshot("worker-a")["snapshot"]["ssh-keys"]["entries"]), 1)

    def test_prepare_sign_apply_cli_uses_exact_input_and_no_host_changes(self):
        policy = self.root / "policy.json"; save(policy, {"mode": "observe"})
        request_file, signed = self.root / "request.json", self.root / "signed.json"
        cli.execute(self.args("policy", "set", "--file", policy, "--prepare", request_file))
        cli.execute(self.args("approval", "sign", "--request", request_file, "--key", self.root / "admin", "--output", signed))
        save(policy, {"mode": "enforce"})
        with self.assertRaisesRegex(Error, "approval_content_mismatch"):
            cli.execute(self.args("policy", "set", "--file", policy, "--authorization", signed))
        cli.execute(self.args("approval", "apply", "--file", signed))
        self.assertEqual(command(self.manager_root, "policy", "get")["mode"], "observe")
        self.assertFalse((self.worker_root / "enforcement").exists())

    def test_worker_changed_cache_never_reaches_executor(self):
        from gate import cache_guard
        from gate.executor import Executor
        self.worker.sync_once()
        path = self.worker_root / "cache/snapshot.json"
        forged = load(path)
        forged["snapshot"]["policy"]["mode"] = "disabled"
        save(path, forged)
        with self.assertRaisesRegex(Error, "cache_changed"):
            Executor(self.worker_root).reconcile(forged)
        restored = cache_guard.read(self.worker_root)
        self.assertEqual(restored["snapshot"]["policy"]["mode"], "observe")
        for name in ("snapshot.json", "snapshot.previous"):
            save(self.worker_root / "cache" / name, forged)
        self.worker.sync_once()
        self.assertEqual(cache_guard.read(self.worker_root)["snapshot"]["policy"]["mode"], "observe")

    def test_disabled_administrator_cannot_approve(self):
        add = self.args("admin", "add", "--id", "second", "--name", "Second", "--public-key", self.root / "viewer.pub")
        self.apply(self.envelope(add))
        self.apply(self.envelope(self.args("admin", "disable", "--id", "second")))
        p = self.root / "policy.json"; save(p, {"mode": "observe"})
        with self.assertRaisesRegex(Error, "administrator_approval_required"):
            self.apply(self.envelope(self.args("policy", "set", "--file", p), "viewer"))

    def test_empty_install_needs_explicit_initialization(self):
        root = self.root / "empty"
        command(self.root, "install", "--role", "manager", "--prefix", root)
        self.assertEqual(bootstrap.read_registry(root)["principals"], [])
        with self.assertRaisesRegex(Error, "administrators_not_initialized"):
            with fixtures.isolated_machine(self.root / ".machine-empty"):
                Manager(cli.configuration(root))
        document = self.root / "initial.json"
        save(document, {"version": 1, "admins": [{"id": "first", "name": "First", "public_key": self.admin_key}]})
        bootstrap.initialize(root, document)
        self.assertEqual(bootstrap.read_registry(root)["principals"][0]["fingerprint"], self.fp)

    def test_platform_rows_cannot_be_modified_without_update(self):
        self.create_platform()
        before = self.store.snapshot("worker-a")["snapshot"]["platforms"]
        altered = {**before[0], "ips": ["192.0.2.200"], "expires_at": int(time.time()) + 9999}
        with contextlib.closing(sqlite3.connect(self.manager_root / "state/backend.sqlite")) as db, db:
            db.execute("UPDATE platforms SET value=?", (encode(altered).decode(),))
        self.assertEqual(self.store.snapshot("worker-a")["snapshot"]["platforms"], before)

    def test_missing_install_marker_does_not_disable_checks(self):
        marker = self.manager_root / "INSTALLATION.json"
        raw = marker.read_bytes()
        marker.unlink()
        try:
            with contextlib.closing(sqlite3.connect(self.manager_root / "state/backend.sqlite")) as db, db:
                db.execute("UPDATE kv SET value=? WHERE name='principals'", (encode({"version": 1, "principals": []}).decode(),))
            self.assertEqual(bootstrap.read_registry(self.manager_root)["principals"][0]["fingerprint"], self.fp)
        finally: marker.write_bytes(raw)


if __name__ == "__main__": unittest.main(verbosity=2)
