"""A rotated worker credential must retain the installation's bound cluster."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate.core import Error
from gate.runtime import Worker


class WorkerCredentialOwnership(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="worker-credential-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        # These tests start at Worker after CLI/runtime ownership validation.
        # They never install a host or touch the fixed machine registry.
        self.config = {"root": str(self.root), "instance_id": "gate-bound-a", "node_id": "worker-a"}
        self.original = {"protocol_version": 1, "role": "node", "instance_id": "gate-bound-a",
                         "subject": "worker-a", "manager_url": "http://127.0.0.1:18463", "secret": "a" * 64}
        self.foreign = {**self.original, "instance_id": "gate-foreign-b", "secret": "b" * 64}
        (self.root / "cache").mkdir()
        (self.root / "cache" / "snapshot.json").write_bytes(b"existing verified cache fixture\n")
        (self.root / "cache" / "observation.json").write_bytes(b"existing observation fixture\n")
        (self.root / "registry-fixture.json").write_text('{"cluster_id":"gate-bound-a"}\n')

    def state(self):
        return {str(path.relative_to(self.root)): path.read_bytes()
                for path in self.root.rglob("*") if path.is_file() and "credential" not in path.name}

    def credential_path(self, local):
        path = self.root / ("local-node-credential.json" if local else "node-credential.json")
        config = copy.deepcopy(self.config)
        if local:
            config["credential_file"] = str(path)
        return config, path

    def write(self, path, credential):
        path.write_text(json.dumps(credential), encoding="utf-8")

    def test_constructor_rejects_foreign_cluster_before_network_or_cache(self):
        for local in (False, True):
            with self.subTest(local_manager_worker=local):
                config, path = self.credential_path(local)
                self.write(path, self.foreign)
                before = self.state()
                with patch("gate.runtime.request") as request, patch("gate.cache_guard.write") as cache_write:
                    with self.assertRaisesRegex(Error, "worker_credential_cluster_mismatch"):
                        Worker(config)
                    request.assert_not_called()
                    cache_write.assert_not_called()
                self.assertEqual(self.state(), before)

    def test_sync_rejects_hot_replaced_credential_before_network_or_cache(self):
        for local in (False, True):
            with self.subTest(local_manager_worker=local):
                config, path = self.credential_path(local)
                self.write(path, self.original)
                worker = Worker(config)
                self.write(path, self.foreign)
                before = self.state()
                with patch("gate.runtime.request") as request, patch("gate.lease.anchor") as anchor, \
                     patch("gate.cache_guard.read") as cache_read, patch("gate.cache_guard.write") as cache_write, \
                     patch("gate.key_sync.run") as key_sync:
                    with self.assertRaisesRegex(Error, "worker_credential_cluster_mismatch"):
                        worker.sync_once()
                    for operation in (request, anchor, cache_read, cache_write, key_sync):
                        operation.assert_not_called()
                self.assertEqual(worker.credential, self.original)
                self.assertEqual(self.state(), before)

    def test_frontend_rejects_hot_replaced_credential_before_forwarding(self):
        for local in (False, True):
            with self.subTest(local_manager_worker=local):
                config, path = self.credential_path(local)
                self.write(path, self.original)
                worker = Worker(config)
                self.write(path, self.foreign)
                before = self.state()
                with patch("gate.runtime.request") as request:
                    with self.assertRaisesRegex(Error, "worker_credential_cluster_mismatch"):
                        worker.frontend("/client/challenge", {"purpose": "login"})
                    request.assert_not_called()
                self.assertEqual(self.state(), before)

    def test_frontend_allows_same_cluster_credential_rotation(self):
        config, path = self.credential_path(False)
        self.write(path, self.original)
        worker = Worker(config)
        rotated = {**self.original, "secret": "c" * 64}
        self.write(path, rotated)
        expected = {"status": "accepted"}
        data = {"purpose": "login"}
        with patch("gate.runtime.request", return_value=expected) as request:
            self.assertEqual(worker.frontend("/client/challenge", data), expected)
            request.assert_called_once_with(rotated, "POST", "/v1/nodes/worker-a/frontend",
                                            {"path": "/client/challenge", "data": data})


if __name__ == "__main__":
    unittest.main(verbosity=2)
