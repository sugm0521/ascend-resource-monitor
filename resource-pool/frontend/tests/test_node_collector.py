"""Real isolated process collector lifecycle without NPU hardware or systemd."""
import json
import hashlib
import os
from pathlib import Path
import socket
import sys
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'frontend' / 'scripts'))
import node_collector
from node_collector import dispatch


@unittest.skipUnless(sys.platform.startswith('linux'), 'Run lifecycle in the Linux test container')
class CollectorTests(unittest.TestCase):
    def test_recover_existing_owned_process_without_reinstall_or_touching_healthy_service(self):
        sockets = [socket.socket() for _ in range(3)]
        try:
            for sock in sockets: sock.bind(('127.0.0.1', 0))
            ports = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets: sock.close()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'collection'; (root / 'code').mkdir(parents=True)
            spec = {'host': '127.0.0.1', 'provider': 'process-test', 'allow_test_process': True,
                    'process_port': ports[0], 'npu_port': ports[1], 'node_port': ports[2]}
            foreign = None
            try:
                dispatch('install', root, spec)
                first = json.loads((root / 'collector.json').read_text())
                owners = b'{"employee_names":{"s00000001":"Keep"},"containers":{},"services":{}}'
                (root / 'process-owners.json').write_bytes(owners)
                process = node_collector.CHILDREN.pop(first['pid']); process.terminate(); process.wait(timeout=3)
                self.assertFalse(dispatch('health', root, spec)['service_running'])
                # Reused old PID is unrelated: recovery may start our service,
                # but may never signal or terminate that foreign process.
                foreign = subprocess.Popen(['/bin/sleep', '30'])
                first.update(pid=foreign.pid, start_ticks='old-start-time')
                (root / 'collector.json').write_text(json.dumps(first))
                recovered = dispatch('recover', root, spec)
                self.assertTrue(recovered['service_running']); self.assertTrue(recovered['service_recovered'])
                self.assertEqual(recovered['status'], 'unavailable')
                self.assertIn('NPU', recovered['reason'])
                self.assertIsNone(foreign.poll())
                self.assertEqual((root / 'process-owners.json').read_bytes(), owners)
                second = json.loads((root / 'collector.json').read_text())
                self.assertNotEqual(second['pid'], first['pid'])
                again = dispatch('recover', root, spec)
                self.assertTrue(again['service_running']); self.assertFalse(again['service_recovered'])
                self.assertEqual(json.loads((root / 'collector.json').read_text())['pid'], second['pid'])
            finally:
                dispatch('retire', root, spec)
                if foreign is not None: foreign.terminate(); foreign.wait(timeout=3)
            with self.assertRaises(ValueError): dispatch('recover', root, spec)

    def test_real_process_reports_missing_hardware_and_retires_only_owned_process(self):
        sockets = [socket.socket() for _ in range(3)]
        try:
            for sock in sockets: sock.bind(('127.0.0.1', 0))
            ports = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets: sock.close()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'collection'
            # The backend transports code under this directory before dispatch.
            (root / 'code').mkdir(parents=True)
            spec = {'host': '127.0.0.1', 'provider': 'process-test', 'allow_test_process': True,
                    'process_port': ports[0], 'npu_port': ports[1], 'node_port': ports[2]}
            try:
                installed = dispatch('install', root, spec)
                self.assertTrue(installed['installed'])
                self.assertEqual(installed['status'], 'unavailable')
                self.assertFalse(installed['dependencies']['npu'])
                self.assertEqual(set(installed['targets']), {'node','npu','processes'})
                self.assertEqual(installed['targets']['npu'],'127.0.0.1:'+str(ports[1]))
                self.assertIn('NPU', installed['reason'])
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                deadline = time.monotonic() + 5
                status = None
                while time.monotonic() < deadline:
                    try:
                        opener.open('http://127.0.0.1:' + str(ports[0]) + '/healthz', timeout=1)
                    except urllib.error.HTTPError as error:
                        status = error.code; break
                    except OSError: time.sleep(.05)
                self.assertEqual(status, 503)
                self.assertEqual(dispatch('status', root, spec)['status'], 'unavailable')
                with self.assertRaises(ValueError): dispatch('install', root, {**spec, 'process_port': ports[1]})
            finally:
                retired = dispatch('retire', root, spec)
                self.assertEqual(retired['status'], 'retired')
                self.assertIn('retired_at', json.loads((root / 'collector.json').read_text()))

    def test_test_provider_requires_explicit_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'collection'
            with self.assertRaises(ValueError):
                dispatch('install', root, {'host': '127.0.0.1', 'provider': 'process-test'})
            self.assertFalse(root.exists())


class RecoveryContractTests(unittest.TestCase):
    def fixture(self, directory, running=False):
        root = Path(directory) / 'collection'; root.mkdir()
        spec = {'host': '127.0.0.1', 'provider': 'systemd'}
        ports = {'process_port': 18083, 'npu_port': 18082, 'node_port': 18081}
        unit = 'rp-collector-' + hashlib.sha256(str(root).encode()).hexdigest()[:16] + '.service'
        for asset in node_collector.ASSETS: (root / asset).write_text('# retained existing code')
        (root / 'process-owners.json').write_text('{"keep":true}')
        state = {'root': str(root), 'provider': 'systemd', 'ports': ports, 'unit': unit}
        (root / 'collector.json').write_text(json.dumps(state))
        units = Path(directory) / 'units'; units.mkdir()
        command = node_collector.process_command(root, ports)
        text = '# ResourcePool collector ' + str(root) + '\n[Service]\nExecStart=' + ' '.join('"' + x + '"' for x in command) + '\n'
        (units / unit).write_text(text)
        values = {'running': running, 'calls': []}
        def systemctl(argv, **kwargs):
            values['calls'].append(argv)
            self.assertEqual(argv[0], 'systemctl'); self.assertEqual(argv[-1], unit)
            if argv[1] == 'start': values['running'] = True; return subprocess.CompletedProcess(argv, 0)
            self.assertEqual(argv[1], 'is-active')
            return subprocess.CompletedProcess(argv, 0 if values['running'] else 3, 'active\n' if values['running'] else 'inactive\n')
        return root, spec, units, values, systemctl

    def test_systemd_recovery_only_starts_existing_stopped_owned_unit(self):
        with tempfile.TemporaryDirectory() as directory:
            root, spec, units, values, systemctl = self.fixture(directory)
            owners = (root / 'process-owners.json').read_bytes(); marker = (root / 'collector.json').read_bytes()
            with patch.object(node_collector, 'SYSTEMD_UNIT_ROOT', units), patch.object(node_collector, 'get_metrics', return_value=''), patch.object(node_collector.subprocess, 'run', side_effect=systemctl):
                checked = dispatch('health', root, spec); self.assertFalse(checked['service_running'])
                self.assertFalse(any(call[1] == 'start' for call in values['calls']))
                recovered = dispatch('recover', root, spec)
                self.assertTrue(recovered['service_running']); self.assertTrue(recovered['service_recovered'])
                values['calls'].clear()
                healthy = dispatch('recover', root, spec)
                self.assertTrue(healthy['service_running']); self.assertFalse(healthy['service_recovered'])
                self.assertFalse(any(call[1] == 'start' for call in values['calls']))
            self.assertEqual((root / 'process-owners.json').read_bytes(), owners)
            self.assertEqual((root / 'collector.json').read_bytes(), marker)

    def test_recovery_refuses_foreign_or_retired_installation_without_commands(self):
        with tempfile.TemporaryDirectory() as directory:
            root, spec, units, values, systemctl = self.fixture(directory)
            unit = json.loads((root / 'collector.json').read_text())['unit']
            with patch.object(node_collector, 'SYSTEMD_UNIT_ROOT', units), patch.object(node_collector, 'get_metrics', return_value=''), patch.object(node_collector.subprocess, 'run', side_effect=systemctl):
                (units / unit).write_text('Foreign service\n')
                with self.assertRaises(ValueError): dispatch('recover', root, spec)
                self.assertFalse(values['calls'])
                state = json.loads((root / 'collector.json').read_text()); state['retired_at'] = 1
                (root / 'collector.json').write_text(json.dumps(state))
                with self.assertRaises(ValueError): dispatch('recover', root, spec)
                self.assertFalse(values['calls'])

    def test_recovery_missing_marker_never_installs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'collection'
            with self.assertRaises(ValueError):
                dispatch('recover', root, {'host': '127.0.0.1', 'provider': 'process-test', 'allow_test_process': True})
            self.assertFalse(root.exists())


if __name__ == '__main__': unittest.main()
