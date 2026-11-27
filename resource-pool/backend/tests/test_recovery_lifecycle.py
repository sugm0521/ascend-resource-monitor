"""Local supervisor process tests; system authentication is explicitly modeled."""
import os
from pathlib import Path, PurePosixPath
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate.cli import service_unit
from gate.core import load, save
from gate.supervisor import contact_lost, recover_owned, supervise
from ownership_fixtures import isolated_machine


class RecoveryLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="gate-lifecycle-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "bin").mkdir()

    def test_abrupt_real_child_death_triggers_parent_recovery(self):
        # This child has no exit/finally handler. On Linux it really receives
        # SIGKILL; Windows uses the equivalent abrupt os._exit fixture.
        (self.root / "bin" / "gatectl.py").write_text(
            "import os, signal\n"
            "if os.name == 'posix': os.kill(os.getpid(), signal.SIGKILL)\n"
            "else: os._exit(23)\n", encoding="utf-8")
        with isolated_machine(self.root / ".machine") as ownership, patch("gate.supervisor.Executor") as executor:
            reservation = ownership.reserve("backend", "test-instance", "test-installation", self.root)
            ownership.commit(reservation)
            executor.return_value.owned_active.return_value = False
            executor.return_value.restore_owned.return_value = {"status": "no_owned_enforcement", "system_mutations": 0}
            result = supervise({"root": str(self.root), "role": "worker", "loss_restore_seconds": 60,
                                "instance_id": "test-instance", "installation_id": "test-installation"})
        reasons = [c.args[0] for c in executor.return_value.restore_owned.call_args_list]
        self.assertEqual(reasons, ["previous_instance_interrupted", "agent_exited"])
        self.assertFalse(result["normal_stop"])
        self.assertEqual(result["child_exit_code"], -signal.SIGKILL if os.name == "posix" else 23)
        self.assertEqual(load(self.root / "service-state.json")["status"], "stopped")

    def test_observer_exit_does_not_claim_gate_was_applied(self):
        with patch("gate.supervisor.Executor") as executor:
            executor.return_value.restore_owned.return_value = {"status": "no_owned_enforcement", "system_mutations": 0}
            result = recover_owned(self.root, "agent_stopped")
        self.assertEqual(result["system_mutations"], 0)
        self.assertFalse((self.root / "cache" / "execution-status.json").exists())

    def test_restoration_updates_actual_execution_status(self):
        with patch("gate.supervisor.Executor") as executor:
            executor.return_value.restore_owned.return_value = {"status": "restored_to_baseline", "applied": False}
            recover_owned(self.root, "agent_exited")
        status = load(self.root / "cache" / "execution-status.json")
        self.assertFalse(status["ssh_authorization_applied"])
        self.assertFalse(status["pam_gate_applied"])

    def test_controller_loss_uses_verified_monotonic_contact(self):
        save(self.root / "cache" / "controller-contact.json", {"boot_id": "boot-a", "boottime": 100.0})
        with patch("gate.supervisor.lease.boot_id", return_value="boot-a"), patch("gate.supervisor.lease.boottime", return_value=159.9):
            self.assertFalse(contact_lost(self.root, 60, 50))
        with patch("gate.supervisor.lease.boot_id", return_value="boot-a"), patch("gate.supervisor.lease.boottime", return_value=160.0):
            self.assertTrue(contact_lost(self.root, 60, 50))

    def test_service_stop_hook_is_independent_of_agent(self):
        with patch("gate.cli.sys.executable", "/usr/bin/python3"):
            unit = service_unit(PurePosixPath("/opt/ssh-gate"), "worker", "test-instance")
        self.assertIn("ExecStopPost=", unit)
        self.assertIn(" lifecycle recover-on-exit\n", unit)
        self.assertIn("KillMode=control-group\n", unit)
        self.assertIn("Restart=on-failure\n", unit)


if __name__ == "__main__": unittest.main()
