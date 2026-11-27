"""Pure policy tests and an explicit filesystem/reload model, not Linux acceptance."""
import copy
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate.core import Error, load, save
from gate.executor import Executor, includes, file_hash
from gate import pam_support
from gate.pam_gate import decision
from test_backend import keypair


class PamDecisions(unittest.TestCase):
    def setUp(self):
        self.policy = {"version": 1, "enabled": True, "pam_service": "sshd", "boot_id": "boot-one",
                       "fixed_sources": [{"cidr": "198.51.100.1/32", "expires_at": None, "deadline_boottime": None}],
                       "dynamic_sources": [{"ip": "192.0.2.1", "expires_at": 1200, "deadline_boottime": 300.0}]}

    def allow(self, peer, wall=1100, uptime=200, boot="boot-one", **changes):
        return decision({**self.policy, **changes}, "root", "sshd", peer, boot, uptime, wall)

    def test_fixed_dynamic_and_unknown_sources(self):
        self.assertTrue(self.allow("198.51.100.1")); self.assertTrue(self.allow("192.0.2.1"))
        self.assertFalse(self.allow("192.0.2.99"))

    def test_expiry_needs_no_agent_controller_or_network(self):
        self.assertFalse(self.allow("192.0.2.1", uptime=300))
        self.assertFalse(self.allow("192.0.2.1", wall=1200))
        self.assertFalse(self.allow("192.0.2.1", wall=10, uptime=301))

    def test_reboot_rejects_cached_dynamic_but_keeps_permanent_fixed(self):
        self.assertFalse(self.allow("192.0.2.1", boot="boot-two", uptime=1))
        self.assertTrue(self.allow("198.51.100.1", boot="boot-two", uptime=1))

    def test_bad_policy_context_and_ipv4_mapped_address(self):
        self.assertTrue(self.allow("::ffff:192.0.2.1"))
        self.assertFalse(self.allow("not-an-ip")); self.assertFalse(self.allow("fe80::1%eth0"))
        self.assertFalse(self.allow("192.0.2.1", enabled=False))
        bad = copy.deepcopy(self.policy); bad["dynamic_sources"][0]["deadline_boottime"] = float("nan")
        self.assertFalse(decision(bad, "root", "sshd", "198.51.100.1", "boot-one", 1, 1))
        self.assertFalse(decision(self.policy, "root", "other-service", "192.0.2.1", "boot-one", 1, 1))
        self.assertTrue(decision({}, "unmanaged-user", "sshd", None, "x", 1, 1))


class PamAdapter(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-pam-test-"); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "common-auth").write_text("auth sufficient pam_unix.so\nauth requisite pam_deny.so\n")
        (self.root / "common-account").write_text("account required pam_unix.so\n")
        self.file = self.root / "sshd"
        self.file.write_text("@include common-auth\n@include common-account\nsession optional pam_lastlog.so\n")

    def test_password_stack_is_substack_and_gate_checks_both_sides(self):
        result, hashes = pam_support.wrapper(self.file, self.file.read_bytes(), "gate-original", "/usr/bin/python3", "/safe/gate.py", "/safe/policy.json")
        text = result.decode()
        self.assertEqual(text.count("auth requisite pam_exec.so"), 2)
        self.assertIn("auth substack gate-original", text)
        self.assertIn("@include common-account", text); self.assertIn("session optional pam_lastlog.so", text)
        self.assertNotIn("expose_authtok", text); self.assertEqual(len(hashes), 3)

    def test_mixed_or_recursive_includes_are_rejected(self):
        (self.root / "common-auth").write_text("auth sufficient pam_unix.so\naccount required pam_unix.so\n")
        with self.assertRaises(Error): pam_support.analyze(self.file)
        (self.root / "common-auth").write_text("@include sshd\n")
        with self.assertRaises(Error): pam_support.analyze(self.file)


class ExecutorFilesystemModel(unittest.TestCase):
    """System files live in a temp tree; activate/reload are explicitly modeled."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-exec-model-"); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.executor = Executor(self.root); self.directory = self.root / "enforcement"; self.directory.mkdir()
        self.ssh = self.root / "sshd_config"; self.ssh.write_text("Port 22\nUsePAM yes\nPasswordAuthentication yes\n")
        self.pam = self.root / "sshd"; self.pam.write_text("auth required pam_unix.so\naccount required pam_unix.so\n")
        self.original_ssh, self.original_pam = self.ssh.read_bytes(), self.pam.read_bytes()
        (self.directory / "original-sshd_config").write_bytes(self.original_ssh)
        (self.directory / "original-pam").write_bytes(self.original_pam)
        self.public_key, self.fp = keypair(self.root / "recovery")
        self.arm = {"sshd_config": str(self.ssh), "sshd": "/model/sshd", "systemctl": "/model/systemctl", "reload_unit": "sshd",
                    "ssh_port": 22, "recovery_fingerprint": self.fp, "baseline": includes(self.ssh),
                    "original_sha256": file_hash(self.ssh), "pam_config": str(self.pam), "pam_service": "sshd",
                    "pam_baseline": pam_support.analyze(self.pam)["hashes"], "pam_original_sha256": file_hash(self.pam),
                    "pam_auxiliary": str(self.root / "gate-original"), "helper": "/model/helper.py", "python": "/model/python",
                    "baseline_revision": 0, "installation_id": "test-installation"}
        save(self.root / "INSTALLATION.json", {"installation_id": "test-installation"})
        save(self.directory / "arm.json", self.arm)
        target = {"node_id": "node-a", "kind": "host", "account": "root", "ssh_port": 22}
        self.snapshot = {"revision": 5, "mode_action": {"id": "explicit-action", "mode": "enforce", "revision": 5},
                         "policy": {"mode": "enforce", "ssh_keys_enabled": True, "fixed_password_ips_enabled": True,
                                    "platform_ips_enabled": True, "session_cleanup": "none"},
                         "ssh-keys": {"entries": [{"rule_id": "recovery", "owner": "Test", "public_key": self.public_key,
                             "fingerprint": self.fp, "enabled": True, "expires_at": None, "targets": [target]}]},
                         "password-ips": {"entries": []},
                         "platforms": [{"platform_id": "platform-a", "enabled": True, "ips": ["192.0.2.1"], "expires_at": 1200}]}
        self.cached = {"snapshot": self.snapshot, "lease_clock": {"boot_id": "boot-one", "request_boottime": 100, "server_time": 1000}}
        self.pointer = None
        def deactivate(directory):
            active = Path(directory) / "active"
            if active.exists():
                self.assertEqual(active.resolve().parent, Path(directory).resolve())
                shutil.rmtree(active)
            self.pointer = None
        def activate(directory, generation):
            deactivate(directory); shutil.copytree(generation, Path(directory) / "active"); self.pointer = str(generation)
        for patcher in (patch("gate.pam_executor.activate", side_effect=activate), patch("gate.pam_executor.deactivate", side_effect=deactivate),
                        patch("gate.pam_executor.active_target", side_effect=lambda _: self.pointer), patch("gate.lease.boot_id", return_value="boot-one"),
                        patch("gate.pam_executor.time.time", return_value=1000)):
            patcher.start(); self.addCleanup(patcher.stop)

    def test_observe_with_armed_old_state_never_reads_or_writes_system(self):
        self.snapshot["policy"]["mode"] = "observe"
        save(self.directory / "applied.json", {"applied": True})
        with patch.object(self.executor, "_paths", side_effect=AssertionError("system path reached")), patch.object(self.executor, "run") as command:
            result = self.executor.reconcile(self.cached)
        self.assertEqual(result["status"], "observe_only"); self.assertTrue(result["needs_explicit_disable"])
        command.assert_not_called(); self.assertEqual(self.ssh.read_bytes(), self.original_ssh); self.assertEqual(self.pam.read_bytes(), self.original_pam)

    def test_apply_data_update_without_reload_then_explicit_disable(self):
        with patch.object(self.executor, "_validate_effective"), patch.object(self.executor, "run", return_value="") as command:
            result = self.executor.reconcile(self.cached)
            self.assertTrue(result["pam_gate_applied"])
            self.assertNotEqual(self.ssh.read_bytes(), self.original_ssh)
            self.assertNotEqual(self.pam.read_bytes(), self.original_pam)
            self.snapshot["revision"] = 6; self.snapshot["platforms"][0]["ips"] = ["192.0.2.2"]
            command.reset_mock(); self.executor.reconcile(self.cached)
            self.assertFalse(any("reload" in call.args[0] for call in command.call_args_list))
            self.snapshot["policy"]["mode"] = "disabled"; self.snapshot["mode_action"] = {"id": "disable", "mode": "disabled", "revision": 7}
            self.executor.reconcile(self.cached)
            self.assertEqual(self.ssh.read_bytes(), self.original_ssh); self.assertEqual(self.pam.read_bytes(), self.original_pam)

    def test_explicit_action_and_pinned_recovery_are_required(self):
        self.snapshot["mode_action"] = None
        with self.assertRaises(Error): self.executor.reconcile(self.cached)
        self.snapshot["mode_action"] = {"id": "before-arm", "mode": "enforce", "revision": 0}
        with self.assertRaises(Error): self.executor.reconcile(self.cached)
        self.snapshot["mode_action"]["revision"] = 5; self.snapshot["ssh-keys"]["entries"] = []
        with self.assertRaises(Error): self.executor.reconcile(self.cached)
        self.assertEqual(self.ssh.read_bytes(), self.original_ssh)

    def test_reload_failure_restores_both_system_files(self):
        failures = iter([Error(409, "model_reload_failed"), None])
        def command(argv):
            if "reload" in argv:
                error = next(failures)
                if error: raise error
            return ""
        with patch.object(self.executor, "_validate_effective"), patch.object(self.executor, "run", side_effect=command):
            with self.assertRaises(Error): self.executor.reconcile(self.cached)
        self.assertEqual(self.ssh.read_bytes(), self.original_ssh); self.assertEqual(self.pam.read_bytes(), self.original_pam)
        self.assertFalse((self.directory / "pending.json").exists())

    def test_uncertain_rollback_keeps_active_recovery_and_pending(self):
        def command(argv):
            if "reload" in argv: raise Error(409, "model_reload_failed")
            return ""
        with patch.object(self.executor, "_validate_effective"), patch.object(self.executor, "run", side_effect=command):
            with self.assertRaises(Error) as caught: self.executor.reconcile(self.cached)
        self.assertEqual(caught.exception.code, "sshd_pam_rollback_failed")
        self.assertTrue((self.directory / "pending.json").exists())
        self.assertIn(self.public_key, (self.directory / "active" / "authorized_keys").read_text())

    def test_configuration_drift_never_overwritten(self):
        self.pam.write_text("# operator changed\nauth required pam_unix.so\n")
        before = self.pam.read_bytes()
        with self.assertRaises(Error): self.executor.reconcile(self.cached)
        self.assertEqual(self.pam.read_bytes(), before)

    def test_owned_apply_restore_and_old_action_cannot_reactivate(self):
        with patch.object(self.executor, "_validate_effective"), patch.object(self.executor, "run", return_value=""), \
             patch("gate.pam_executor.require_linux_root"):
            self.executor.reconcile(self.cached)
            self.assertTrue(self.executor.owned_active())
            result = self.executor.restore_owned("agent_exited")
            self.assertEqual(result["status"], "restored_to_baseline")
            self.assertEqual(self.ssh.read_bytes(), self.original_ssh)
            self.assertEqual(self.pam.read_bytes(), self.original_pam)
            self.assertFalse(self.executor.owned_active())
            self.assertEqual(self.executor.reconcile(self.cached)["status"], "awaiting_new_activation_after_restore")
            self.snapshot["mode_action"]["revision"] = 8
            self.snapshot["mode_action"]["id"] = "new-explicit-action"
            self.snapshot["revision"] = 8
            self.assertTrue(self.executor.reconcile(self.cached)["applied"])

    def test_process_death_during_first_apply_is_recoverable(self):
        # BaseException models abrupt process loss outside normal rollback.
        class ProcessDeath(BaseException): pass
        def command(argv):
            if "reload" in argv: raise ProcessDeath()
            return ""
        with patch.object(self.executor, "_validate_effective"), patch.object(self.executor, "run", side_effect=command):
            with self.assertRaises(ProcessDeath): self.executor.reconcile(self.cached)
        self.assertFalse(self.executor.state_file.exists())
        self.assertTrue(self.executor.owned_active())
        self.assertNotEqual(self.ssh.read_bytes(), self.original_ssh)
        with patch.object(self.executor, "run", return_value=""), patch("gate.pam_executor.require_linux_root"):
            result = self.executor.restore_owned("agent_killed_during_apply")
        self.assertEqual(result["restored_action_revision"], 5)
        self.assertEqual(self.ssh.read_bytes(), self.original_ssh)
        self.assertEqual(self.pam.read_bytes(), self.original_pam)
        self.assertFalse((self.directory / "pending.json").exists())

    def test_unowned_or_empty_observer_never_attempts_restore(self):
        save(self.executor.state_file, {"applied": True, "owner_installation_id": "another-installation"})
        with patch.object(self.executor, "recover", side_effect=AssertionError("system recovery reached")):
            self.assertEqual(self.executor.restore_owned("observer_exit")["status"], "no_owned_enforcement")
