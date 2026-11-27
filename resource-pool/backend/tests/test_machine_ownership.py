"""Ownership tests run only in an isolated Linux root test environment.

Every mutation is redirected by module injection into a TemporaryDirectory.
Container installation acceptance separately exercises the fixed default paths.
"""
import dataclasses
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate import cli, machine_ownership as ownership
from ownership_fixtures import isolated_machine


def _race(start, output, root, suffix):
    start.wait(10)
    try:
        reservation = ownership.reserve("backend", "gate-race-" + suffix, "install-" + suffix, root / suffix)
        ownership.commit(reservation)
        output.put("installed")
    except ownership.OwnershipError as exc:
        output.put(exc.code)


@unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0, "Linux root isolated test required")
class MachineOwnership(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ownership-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        context = isolated_machine(self.root / "machine")
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)

    def claim(self, role="backend", cluster="gate-a", installation="install-a", root=None):
        reservation = ownership.reserve(role, cluster, installation, root or self.root / role)
        ownership.commit(reservation)
        return reservation

    def install(self, *args):
        return cli.execute(cli.parser().parse_args(["install", *map(str, args)]))

    def test_one_cluster_and_one_installation_per_role(self):
        backend = self.claim()
        frontend = self.claim("frontend", installation="frontend-a")
        self.assertEqual(ownership.validate("frontend", "gate-a", "frontend-a", self.root / "frontend")["state"], "committed")
        for role in ("backend", "frontend"):
            with self.subTest(role=role), self.assertRaisesRegex(ownership.OwnershipError, "another_cluster"):
                ownership.reserve(role, "gate-b", "other", self.root / "elsewhere")
        with self.assertRaisesRegex(ownership.OwnershipError, "already_installed_or_reserved"):
            ownership.reserve("backend", "gate-a", "other", self.root / "another-port-service")
        self.assertFalse(ownership.rollback(backend))
        self.assertFalse(ownership.rollback(frontend))

    def test_failure_rolls_back_only_own_uncommitted_role(self):
        backend = self.claim()
        frontend = ownership.reserve("frontend", "gate-a", "frontend-a", self.root / "frontend")
        forged = dataclasses.replace(frontend, token="wrong")
        self.assertFalse(ownership.rollback(forged))
        self.assertFalse(ownership.rollback(backend))
        self.assertTrue(ownership.rollback(frontend))
        value = json.loads(ownership.REGISTRY_PATH.read_text())
        self.assertEqual(set(value["roles"]), {"backend"})
        self.assertEqual(value["roles"]["backend"]["cluster_id"], "gate-a")

    def test_reservation_blocks_other_cluster_before_commit(self):
        reservation = ownership.reserve("frontend", "gate-a", "front-a", self.root / "frontend")
        with self.assertRaisesRegex(ownership.OwnershipError, "another_cluster"):
            ownership.reserve("backend", "gate-b", "back-b", self.root / "backend")
        with self.assertRaisesRegex(ownership.OwnershipError, "not_committed"):
            ownership.validate("frontend", "gate-a", "front-a", self.root / "frontend")
        self.assertTrue(ownership.rollback(reservation))

    def test_machine_id_and_copied_installation_are_checked(self):
        self.claim()
        with self.assertRaisesRegex(ownership.OwnershipError, "installation_mismatch"):
            ownership.validate("backend", "gate-a", "install-a", self.root / "copied")
        ownership.MACHINE_ID_PATH.write_text("abcdef1234567890abcdef1234567890\n")
        with self.assertRaisesRegex(ownership.OwnershipError, "machine_mismatch"):
            ownership.validate("backend", "gate-a", "install-a", self.root / "backend")

    def test_runtime_exclusion_and_reopen(self):
        self.claim()
        arguments = ("backend", "gate-a", "install-a", self.root / "backend")
        with ownership.runtime_guard(*arguments) as fd:
            with self.assertRaisesRegex(ownership.OwnershipError, "already_running"):
                with ownership.runtime_guard(*arguments):
                    self.fail("second runtime acquired the lock")
            with ownership.runtime_guard(*arguments, inherited_fd=fd):
                pass
            # Closing the inherited reference must not unlock the supervisor.
            with self.assertRaisesRegex(ownership.OwnershipError, "already_running"):
                with ownership.runtime_guard(*arguments):
                    self.fail("inherited close released its parent's flock")
        with ownership.runtime_guard(*arguments):
            pass

    def test_inherited_child_retains_lock_after_parent_closes(self):
        self.claim()
        arguments = ("backend", "gate-a", "install-a", self.root / "backend")
        code = "import os,sys; os.write(1,b'ready\\n'); sys.stdin.read()"
        with ownership.runtime_guard(*arguments) as fd:
            child = subprocess.Popen([sys.executable, "-c", code], pass_fds=(fd,), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.assertEqual(child.stdout.readline(), b"ready\n")
        try:
            with self.assertRaisesRegex(ownership.OwnershipError, "already_running"):
                with ownership.runtime_guard(*arguments):
                    self.fail("service child lost its inherited role lock")
        finally:
            child.communicate(input=b"stop", timeout=10)
        with ownership.runtime_guard(*arguments):
            pass

    def test_metadata_and_lock_are_readable_for_service_user(self):
        self.claim()
        self.assertEqual(ownership.REGISTRY_PATH.stat().st_mode & 0o777, 0o644)
        lock = ownership.REGISTRY_PATH.parent / "backend.runtime.lock"
        self.assertEqual(lock.stat().st_mode & 0o777, 0o644)
        self.assertEqual(ownership.REGISTRY_PATH.parent.stat().st_mode & 0o777, 0o755)
        with patch.object(ownership.os, "geteuid", return_value=65534):
            with ownership.runtime_guard("backend", "gate-a", "install-a", self.root / "backend"):
                pass

    def test_concurrent_installations_only_one_wins(self):
        context = multiprocessing.get_context("fork")
        start, output = context.Event(), context.Queue()
        processes = [context.Process(target=_race, args=(start, output, self.root, str(i))) for i in range(6)]
        for process in processes:
            process.start()
        start.set()
        results = [output.get(timeout=15) for _ in processes]
        for process in processes:
            process.join(10)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(results.count("installed"), 1, results)

    def test_legacy_detection_also_precedes_frontend_reservation(self):
        legacy = self.root / "old-backend"
        legacy.mkdir()
        (legacy / "runtime.json").write_text('{"instance_id":"old-cluster"}')
        with patch.object(ownership, "LEGACY_BACKEND_ROOTS", (legacy,)):
            with self.assertRaisesRegex(ownership.OwnershipError, "explicit_migration"):
                ownership.reserve("frontend", "gate-new", "front-new", self.root / "frontend")
        self.assertEqual((legacy / "runtime.json").read_text(), '{"instance_id":"old-cluster"}')

    def test_backend_installer_role_cannot_be_bypassed(self):
        result = self.install("--role", "manager", "--prefix", self.root / "manager", "--cluster-id", "gate-coordinated")
        self.assertEqual(result["instance_id"], "gate-coordinated")
        self.assertEqual(result["mode"], "observe")
        before = ownership.REGISTRY_PATH.read_bytes()
        with self.assertRaises(ownership.OwnershipError):
            self.install("--role", "manager", "--prefix", self.root / "manager-copy", "--port", 19463)
        credential = self.root / "join.json"
        credential.write_text(json.dumps({"protocol_version": 1, "role": "node", "subject": "worker-a",
                                         "secret": "a" * 64, "manager_url": "http://127.0.0.1:18463", "instance_id": "gate-other"}))
        with self.assertRaisesRegex(ownership.OwnershipError, "another_cluster"):
            self.install("--role", "worker", "--prefix", self.root / "worker", "--join", credential)
        self.assertEqual(ownership.REGISTRY_PATH.read_bytes(), before)
        moved = self.root / "moved"
        shutil.copytree(self.root / "manager", moved)
        config = json.loads((moved / "runtime.json").read_text())
        config["root"] = str(moved)
        (moved / "runtime.json").write_text(json.dumps(config))
        with self.assertRaisesRegex(ownership.OwnershipError, "installation_mismatch"):
            cli.configuration(moved)

    def test_coordinated_frontend_then_backend_and_worker_identity(self):
        frontend = ownership.reserve("frontend", "gate-all", "front-all", self.root / "frontend")
        installed = self.install("--role", "manager", "--prefix", self.root / "manager", "--cluster-id", "gate-all")
        self.assertEqual(installed["instance_id"], "gate-all")
        self.assertTrue(ownership.rollback(frontend))
        self.assertEqual(set(json.loads(ownership.REGISTRY_PATH.read_text())["roles"]), {"backend"})
        # A separate synthetic machine can join this existing cluster as worker.
        with isolated_machine(self.root / "machine-worker", "abcdef1234567890abcdef1234567890"):
            credential = self.root / "worker-join.json"
            credential.write_text(json.dumps({"protocol_version": 1, "role": "node", "subject": "worker-a",
                                             "secret": "b" * 64, "manager_url": "http://127.0.0.1:18463", "instance_id": "gate-all"}))
            result = self.install("--role", "worker", "--prefix", self.root / "worker", "--join", credential)
            self.assertEqual(result["instance_id"], "gate-all")
            with self.assertRaisesRegex(cli.Error, "comes_from_join_file"):
                self.install("--role", "worker", "--prefix", self.root / "worker-copy", "--join", credential,
                             "--cluster-id", "gate-bypass")

    def test_visible_legacy_unit_and_process_are_not_claimed(self):
        units = self.root / "systemd"
        units.mkdir()
        unit = units / "renamed-backend.service"
        unit.write_text("[Service]\nExecStart=/usr/bin/python3 /custom/path/bin/gatectl.py --root /custom/path run\n")
        with patch.object(ownership, "SYSTEMD_DIRECTORIES", (units,)):
            with self.assertRaisesRegex(ownership.OwnershipError, "explicit_migration"):
                ownership.reserve("frontend", "gate-new", "front-new", self.root / "frontend")
        process = self.root / "machine" / "proc" / "123"
        process.mkdir(parents=True)
        (process / "cmdline").write_bytes(b"python3\0/custom/bin/gatectl.py\0--root\0/custom\0_serve\0")
        with self.assertRaisesRegex(ownership.OwnershipError, "explicit_migration"):
            ownership.reserve("backend", "gate-new", "back-new", self.root / "backend")

    def test_installer_failure_rolls_back_reservation(self):
        with self.assertRaises(Exception):
            self.install("--role", "manager", "--prefix", self.root / "failed", "--admin-key", self.root / "absent.pub")
        self.assertEqual(json.loads(ownership.REGISTRY_PATH.read_text())["roles"], {})
        self.assertFalse((self.root / "failed").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
