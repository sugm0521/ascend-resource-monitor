"""Existing-service recovery: signatures, unchanged authority, and liveness."""
import copy
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import test_node_lifecycle as fixture
from gate import node_remote, node_transport
from gate.core import Error, encode, save


class PoolRecovery(unittest.TestCase):
    setUp = fixture.NodeLifecycle.setUp
    prepare_add = fixture.NodeLifecycle.prepare_add
    apply = fixture.NodeLifecycle.apply
    remote = fixture.NodeLifecycle.remote
    active_worker = fixture.NodeLifecycle.active_worker
    retired_worker = fixture.NodeLifecycle.retired_worker

    def prepare_recovery(self, request_id='recover-existing-worker'):
        return self.lifecycle.prepare({'action': 'recover', 'node_id': 'worker-b', 'request_id': request_id}, self.principal)

    def authority_snapshot(self):
        with self.store.tx() as db:
            return {name: [list(row) for row in db.execute('SELECT * FROM ' + name + ' ORDER BY 1')]
                    for name in ('credentials', 'platforms')} | {
                    name: self.store.get(db, name) for name in ('policy', 'node-policies', 'mode-actions', 'ssh-keys', 'password-ips')}

    @staticmethod
    def health(running=True, synchronized=True):
        return {'status': 'checked', 'worker': {'running': running, 'synchronized': synchronized},
                'collection': {'status': 'unavailable', 'reason': 'NPU dependency missing', 'service_running': running, 'service_recovered': False}}

    def test_healthy_worker_skips_without_changing_authority_or_hiding_dependency_gap(self):
        self.active_worker(); self.front_mock.reset_mock()
        original = self.authority_snapshot()
        prepared = self.prepare_recovery(); result, _ = self.apply(prepared)
        with patch.object(node_transport, 'call', return_value=self.health()) as transport, \
             patch.object(self.lifecycle, 'register', side_effect=AssertionError('register forbidden')), \
             patch.object(self.lifecycle, 'grants', side_effect=AssertionError('grants forbidden')), \
             patch.object(self.lifecycle, 'revoke', side_effect=AssertionError('revoke forbidden')):
            self.lifecycle.run(result['operation_id'], {})
        self.assertEqual([c.args[2] for c in transport.call_args_list], ['health'])
        operation = self.lifecycle.state()['operations'][0]
        self.assertEqual((operation['status'], operation['result']['status'], operation['result']['dependency_status']),
                         ('succeeded', 'skipped', 'unavailable'))
        self.assertEqual(self.authority_snapshot(), original); self.front_mock.assert_not_called()

    def test_offline_heartbeat_can_recover_existing_services_without_rotating_keys_or_policy(self):
        self.active_worker()
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0]); value['receipt'] = {'received_at': 1}
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
        original = self.authority_snapshot(); prepared = self.prepare_recovery(); result, _ = self.apply(prepared)
        replies = [self.health(False, False), {'status': 'recovered', 'worker': {'running': True, 'synchronized': True},
                   'worker_recovered': True, 'reconnected': True, 'collection': {'status': 'unavailable', 'service_running': True, 'service_recovered': True},
                   'dependency_status': 'unavailable'}]
        with patch.object(node_transport, 'call', side_effect=replies) as transport: self.lifecycle.run(result['operation_id'], {})
        self.assertEqual([c.args[2] for c in transport.call_args_list], ['health', 'recover-services'])
        self.assertEqual(self.lifecycle.state()['operations'][0]['result']['status'], 'recovered')
        self.assertEqual(self.authority_snapshot(), original)

    def test_ssh_failure_and_partial_retry_recheck_health_in_a_new_attempt(self):
        self.active_worker(); original = self.authority_snapshot()
        result, _ = self.apply(self.prepare_recovery())
        with patch.object(node_transport, 'call', side_effect=[self.health(False, False), Error(503, 'ssh_connection_lost')]):
            self.lifecycle.run(result['operation_id'], {})
        operation = self.lifecycle.state()['operations'][0]
        self.assertEqual((operation['status'], operation['error']), ('partial', 'ssh_connection_lost'))
        retry = self.lifecycle.prepare({'action': 'retry', 'operation_id': result['operation_id'], 'request_id': 'recover-retry-same-operation'}, self.principal)
        self.apply(retry)
        with patch.object(node_transport, 'call', return_value=self.health()) as transport: self.lifecycle.run(result['operation_id'], {})
        operation = self.lifecycle.state()['operations'][0]
        self.assertEqual([c.args[2] for c in transport.call_args_list], ['health'])
        self.assertTrue({'service-health:1', 'service-health:2'} <= set(operation['steps']))
        self.assertEqual(operation['result']['status'], 'skipped')
        self.assertEqual(self.authority_snapshot(), original)

    def test_recovery_rejects_retired_protected_or_changed_credentials(self):
        self.active_worker()
        with self.assertRaisesRegex(Error, 'protected'):
            self.lifecycle.prepare({'action': 'recover', 'node_id': 'manager-a', 'request_id': 'recover-manager-prohibited'}, self.principal)
        prepared = self.prepare_recovery()
        with self.store.tx() as db:
            db.execute("UPDATE credentials SET enabled=0 WHERE role='node' AND subject='worker-b'")
            self.store.issue(db, 'node', 'worker-b', self.config['instance_id'], self.config['node_management']['manager_url'])
        with self.assertRaisesRegex(Error, 'recovery_credential_changed|node_plan_state_changed_prepare_again'): self.apply(prepared)
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0]); value['management']['lifecycle'] = 'retired'
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
        with self.assertRaisesRegex(Error, 'only_managed_active_worker_can_recover'): self.prepare_recovery('recover-retired-prohibited')

    def test_ssh_unreachable_is_failed_and_old_generation_retry_cannot_recover_a_new_worker(self):
        self.active_worker(); prepared = self.prepare_recovery(); result, envelope = self.apply(prepared)
        with patch.object(node_transport, 'call', side_effect=Error(503, 'ssh_authentication_or_bootstrap_failed')):
            self.lifecycle.run(result['operation_id'], {})
        operation = self.lifecycle.state()['operations'][0]
        self.assertEqual((operation['status'], operation['error']), ('failed', 'ssh_authentication_or_bootstrap_failed'))
        retire = self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-after-recovery-failure'}, self.principal)
        retired, _ = self.apply(retire)
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(retired['operation_id'], {'password': 'independent'})
        fresh = self.prepare_add(request_id='reenroll-after-recovery-failure'); self.apply(fresh)
        self.lifecycle.register(fresh['plan'])
        with self.assertRaises(Error):
            self.lifecycle.prepare({'action': 'retry', 'operation_id': result['operation_id'], 'request_id': 'old-recover-new-worker'}, self.principal)
        with patch.object(node_transport, 'call') as transport:
            self.lifecycle.run(result['operation_id'], {}); transport.assert_not_called()
        self.assertEqual(self.lifecycle.apply(envelope, self.principal)['status'], 'failed')


class RemoteRecovery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup); self.root = Path(self.temp.name)
        self.cfg = {'role': 'worker', 'node_id': 'worker-b', 'instance_id': 'cluster', 'installation_id': 'installed'}
        self.receipt = {'provider': 'process-test', 'pid': 11, 'start_time': '100'}
        save(self.root / 'node-service.json', self.receipt)
        save(self.root / 'service-state.json', {'supervisor_pid': 11, 'agent_pid': 12, 'status': 'running'})
        save(self.root / 'cache/sync-status.json', {'status': 'synced_observe_only', 'at': time.time()})

    def test_live_supervisor_with_dead_agent_is_unhealthy_and_owned_process_can_restart(self):
        with patch.object(node_remote, 'owned_process', side_effect=lambda pid, root, token: token == 'run'), \
             patch.object(node_remote, 'process_start_time', return_value='100'):
            health = node_remote.worker_health(self.root, self.cfg, self.receipt)
        self.assertFalse(health['running']); self.assertTrue(health['supervisor_running'])
        with patch.object(node_remote, 'owned_process', side_effect=lambda pid, root, token: token == 'run'), \
             patch.object(node_remote, 'process_start_time', side_effect=['100', None, None]), \
             patch.object(node_remote.os, 'kill') as kill, patch.object(node_remote, 'start') as start:
            recovered = node_remote.recover_worker(self.root, self.cfg, self.receipt, {'allow_test_process': True}, health)
        self.assertTrue(recovered); kill.assert_called_once(); start.assert_called_once()

    def test_healthy_services_never_restart_or_sync_just_for_missing_hardware(self):
        healthy = {'running': True, 'synchronized': True}
        collection = {'status': 'unavailable', 'service_running': True, 'service_recovered': False}
        with patch.object(node_remote, 'recovery_identity', return_value=(self.root, self.cfg, self.receipt)), \
             patch.object(node_remote, 'worker_health', return_value=healthy), patch.object(node_remote, 'collector', return_value=collection), \
             patch.object(node_remote, 'start') as start, patch('gate.runtime.Worker') as worker:
            result = node_remote.recover_services({})
        self.assertEqual((result['status'], result['dependency_status']), ('skipped', 'unavailable'))
        start.assert_not_called(); worker.assert_not_called()

    def test_recovery_binding_rejects_another_installation_credential_and_frontend_machine(self):
        data = {'installation_id': 'installed', 'enrollment_operation_id': 'add-op', 'credential_key_id': 'new-key', 'provider': 'process-test'}
        save(self.root / 'node-install-operation.json', {'operation_id': 'add-op'})
        save(self.root / 'node-credential.json', {'instance_id': 'cluster', 'subject': 'worker-b', 'key_id': 'old-key'})
        with patch.object(node_remote, 'checked', return_value=(self.root, self.cfg)), \
             patch.object(node_remote.machine_ownership, '_read', return_value={'roles': {'backend': {}}}):
            with self.assertRaisesRegex(Error, 'recovery_credential_mismatch'): node_remote.recovery_identity(data)
        with patch.object(node_remote, 'checked', return_value=(self.root, self.cfg)), \
             patch.object(node_remote.machine_ownership, '_read', return_value={'roles': {'backend': {}, 'frontend': {}}}):
            with self.assertRaisesRegex(Error, 'frontend_machine'): node_remote.recovery_identity(data)


if __name__ == '__main__': unittest.main()
