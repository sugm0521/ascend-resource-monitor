"""Signed lifecycle state tests. Transport/provider integration runs on Linux."""
import copy
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate import approval, node_transport, node_remote, machine_ownership as ownership
from gate.core import Error, Store, encode, load, save
from gate.node_lifecycle import Lifecycle
from test_backend import keypair
from ownership_fixtures import isolated_machine


class Authority:
    def __init__(self, root, store):
        self.root, self.store, self.lock = root / 'authority', store, threading.RLock()
        self.root.mkdir()

    def manager(self, method, path, value):
        with self.store.tx() as db:
            self.store.put(db, 'ssh-keys', value)
            self.store.bump(db)


class NodeLifecycle(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='node-lifecycle-'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        key, fp = keypair(self.root / 'admin')
        self.mesh_key, self.mesh_fp = keypair(self.root / 'machine')
        self.principal = {'id': 'operator', 'role': 'key_admin', 'enabled': True, 'name': 'Operator',
                          'public_key': key, 'fingerprint': fp}
        self.config = {'root': str(self.root), 'instance_id': 'gate-test', 'role': 'manager', 'node_id': 'manager-a',
                       'node_management': {'frontend_url': 'http://127.0.0.1:13330/a5-nodes/internal',
                                           'frontend_token': 'x' * 64, 'manager_url': 'http://192.0.2.1:18463',
                                           'service_provider': 'process-test', 'allow_test_process': True}}
        self.store = Store(self.root / 'state')
        self.entry = {'rule_id': 'person-a', 'fingerprint': fp, 'owner': 'person', 'public_key': key,
                      'enabled': True, 'expires_at': None, 'simulation': False,
                      'targets': [{'node_id': 'manager-a', 'kind': 'host', 'account': 'root', 'ssh_port': 22}]}
        with self.store.tx() as db:
            self.store.put(db, 'principals', {'version': 1, 'principals': [self.principal]})
            self.store.put(db, 'console:canonical', {'version': 1, 'entries': [self.entry], 'authorization': None})
            self.store.put(db, 'ssh-keys', {'source_revision': 1, 'entries': [self.entry]})
            db.execute('INSERT INTO nodes VALUES(?,?)', ('manager-a', encode({'frontend_enabled': False, 'receipt': None}).decode()))
        self.authority = Authority(self.root, self.store)
        self.lifecycle = Lifecycle(self.config, self.store, self.authority)
        self.front = patch.object(self.lifecycle, 'frontend', return_value={'status': 'applied', 'revision': 1})
        self.front_mock = self.front.start(); self.addCleanup(self.front.stop)
        self.bundle = patch.object(node_transport, 'bundle', return_value='fixed-code')
        self.bundle.start(); self.addCleanup(self.bundle.stop)
        self.fingerprint = patch.object(ownership, 'machine_fingerprint', return_value='a' * 64)
        self.fingerprint.start(); self.addCleanup(self.fingerprint.stop)
        self.target = {'host': '192.0.2.8', 'ssh_port': 23311, 'host_key_fingerprint': 'SHA256:' + 'A' * 43}

    def prepare_add(self, **changes):
        machine_fingerprint = changes.pop('_machine_fingerprint', 'b' * 64)
        with self.store.tx() as db:
            state = self.lifecycle.read(db)
            state['probes']['test-probe'] = {'target': self.target, 'expires_at': time.time() + 600,
                         'machine': {'machine_fingerprint': machine_fingerprint, 'ownership': {'roles': {}}, 'legacy_backend': False}}
            self.lifecycle.write(db, state)
        return self.lifecycle.prepare({'action': 'add', 'request_id': 'request-add-001', 'node_id': 'worker-b',
                   'name': 'worker_b', 'cards_per_node': 8, 'probe_id': 'test-probe',
                   'all_pool_rule_ids': ['person-a'], **changes}, self.principal)

    def apply(self, prepared, connection=None):
        request = json.loads(prepared['message'])
        envelope = approval.sign(request, self.root / 'admin')
        with patch.object(self.lifecycle, 'run'):
            result = self.lifecycle.apply(envelope, self.principal, connection)
        return result, envelope

    def remote(self, config, target, action, data=None, connection=None):
        if action == 'probe': return {'machine_fingerprint': 'b' * 64, 'ownership': {'roles': {}}}
        if action == 'install':
            return {'status': 'installed', 'installation_id': 'installation-b', 'collection': {'status': 'unavailable'},
                    'mesh': {'public_key': self.mesh_key, 'fingerprint': self.mesh_fp},
                    'sync': {'ssh_key_sync': {'mode':'managed','status':'managed_keys_synced'}}}
        return {'status': 'ready_to_release' if action == 'retire-prepare' else 'released'}

    def test_unconfirmed_host_scan_never_logs_in(self):
        with patch.object(node_transport, 'host_key', return_value={'fingerprint': self.target['host_key_fingerprint']}), \
             patch.object(node_transport, 'call') as remote:
            result = self.lifecycle.probe({'host': '192.0.2.8'}, {'password': 'one-time-secret'})
        self.assertEqual(result['status'], 'host_key_confirmation_required'); remote.assert_not_called()

    def test_missing_or_wildcard_manager_url_rejected(self):
        for value in ('', 'http://0.0.0.0:1234', 'http://[::]:1234'):
            self.config['node_management']['manager_url'] = value
            with self.subTest(value=value), self.assertRaisesRegex(Error, 'explicit_reachable_manager_url_required'):
                self.lifecycle.settings()

    def test_full_signed_add_scopes_directory_and_no_password_persistence(self):
        prepared = self.prepare_add()
        result, _ = self.apply(prepared, {'password': 'one-time-secret'})
        with patch.object(node_transport, 'call', side_effect=self.remote):
            connection = {'password': 'one-time-secret'}
            self.lifecycle.run(result['operation_id'], connection)
        self.assertEqual(connection, {})
        state = self.lifecycle.state()
        operation = state['operations'][0]
        self.assertEqual(operation['status'], 'succeeded')
        node = next(n for n in state['nodes'] if n['node_id'] == 'worker-b')
        self.assertEqual(node['lifecycle'], 'active')
        self.assertEqual(node['collection']['status'], 'unavailable')
        self.assertNotIn('one-time-secret', encode(state).decode())
        self.assertNotIn('authorization', operation)
        with self.store.tx() as db:
            targets = self.store.get(db, 'ssh-keys')['entries'][0]['targets']
            self.assertEqual(targets[-1]['node_id'], 'worker-b')
            self.assertEqual(targets[-1]['ssh_port'], 23311)
        self.assertTrue(any(call.args[0] == 'commit-add' for call in self.front_mock.call_args_list))

    def test_all_current_eligible_keys_inherit_without_client_selection(self):
        with self.store.tx() as db:
            canonical = self.store.get(db, 'console:canonical')
            for name, flags in [('second-person', {}), ('host-root-key-old', {}),
                                ('disabled', {'enabled': False}), ('expired', {'expires_at': 1}), ('simulation', {'simulation': True})]:
                key, fp = keypair(self.root/name)
                canonical['entries'].append({**copy.deepcopy(self.entry), 'rule_id': name, 'fingerprint': fp, 'public_key': key, **flags})
            self.store.put(db, 'console:canonical', canonical)
        for selection in ([], ['person-a']):
            prepared = self.prepare_add(all_pool_rule_ids=selection)
            self.assertEqual(set(prepared['plan']['all_pool_rule_ids']), {'person-a','second-person','host-root-key-old'})
        result, _ = self.apply(prepared)
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(result['operation_id'], {})
        with self.store.tx() as db:
            entries = self.store.get(db,'console:canonical')['entries']
            for e in entries:
                self.assertEqual(any(t['node_id']=='worker-b' for t in e['targets']), e['rule_id'] not in ('disabled','expired','simulation'))

    def test_password_and_dynamic_platform_scope_inherit_and_retire(self):
        fixed = {'rule_id':'ops-ip', 'owner':'ops', 'source_ips':['192.0.2.2/32'], 'enabled':True,
                 'simulation':False, 'expires_at':None, 'targets':copy.deepcopy(self.entry['targets'])}
        platform = {'platform_id':'platform-a','stream_id':'stream-a','enabled':True,'node_ids':['manager-a'],
                    'ips':['192.0.2.3'],'expires_at':time.time()+200,'source_revision':7,'lease_ttl_seconds':300}
        with self.store.tx() as db:
            self.store.put(db,'password-ips',{'source_revision':1,'entries':[fixed]})
            db.execute('INSERT INTO platforms VALUES(?,?)',('platform-a',encode(platform).decode()))
        self.active_worker()
        with self.store.tx() as db:
            added = self.store.get(db,'password-ips')['entries'][0]
            self.assertEqual(added['targets'][-1]['node_id'],'worker-b')
            current = json.loads(db.execute('SELECT value FROM platforms').fetchone()[0])
            self.assertEqual(current, {**platform, 'node_ids':['manager-a','worker-b']})
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            mesh_rule = value['management']['mesh_rule_id']
        prepared = self.lifecycle.prepare({'action':'retire','node_id':'worker-b','request_id':'pool-scope-retire'}, self.principal)
        result, _ = self.apply(prepared)
        with patch.object(node_transport,'call',side_effect=self.remote): self.lifecycle.run(result['operation_id'], {'password':'independent'})
        with self.store.tx() as db:
            self.assertNotIn(mesh_rule,{e['rule_id'] for e in self.store.get(db,'console:canonical')['entries']})
            self.assertEqual(self.store.get(db,'password-ips')['entries'],[fixed])
            self.assertEqual(json.loads(db.execute('SELECT value FROM platforms').fetchone()[0]),platform)

    def test_dynamic_ip_renewal_does_not_stale_plan_but_platform_scope_change_does(self):
        platform = {'platform_id':'platform-a','stream_id':'s-a','enabled':True,'node_ids':['manager-a'],'ips':[], 'source_revision':0, 'expires_at':0}
        with self.store.tx() as db: db.execute('INSERT INTO platforms VALUES(?,?)',('platform-a',encode(platform).decode()))
        prepared = self.prepare_add()
        with self.store.tx() as db:
            platform.update(ips=['192.0.2.9'],source_revision=1,expires_at=time.time()+300)
            db.execute('UPDATE platforms SET value=?',(encode(platform).decode(),)); self.store.bump(db)
        self.apply(prepared)
        prepared = self.prepare_add(request_id='changed-platform-scope')
        with self.store.tx() as db:
            platform['enabled']=False; db.execute('UPDATE platforms SET value=?',(encode(platform).decode(),))
        with self.assertRaisesRegex(Error,'node_plan_state_changed_prepare_again'):self.apply(prepared)

    def test_mesh_registration_rejects_person_key_and_mismatched_fingerprint(self):
        prepared = self.prepare_add();result,_ = self.apply(prepared);self.lifecycle.register(prepared['plan'])
        with self.assertRaisesRegex(Error,'node_mesh_key_already_owned'):
            self.lifecycle.grants(prepared['plan'],mesh={'public_key':self.entry['public_key'],'fingerprint':self.entry['fingerprint']})
        with self.assertRaisesRegex(Error,'node_mesh_fingerprint_mismatch'):
            self.lifecycle.grants(prepared['plan'],mesh={'public_key':self.mesh_key,'fingerprint':self.entry['fingerprint']})

    def test_duplicate_apply_does_not_start_another_operation(self):
        prepared = self.prepare_add(); result, envelope = self.apply(prepared)
        with patch('gate.node_lifecycle.threading.Thread') as thread:
            repeated = self.lifecycle.apply(envelope, self.principal)
        self.assertTrue(repeated['already_accepted']); self.assertEqual(result['operation_id'], repeated['operation_id'])
        thread.assert_not_called()

    def test_even_valid_admin_signature_cannot_bypass_prepared_plan(self):
        prepared = self.prepare_add()
        request = json.loads(prepared['message']); request['arguments']['plan']['node']['node_id'] = 'manager-a'
        with self.assertRaisesRegex(Error, 'node_plan_not_prepared_or_changed'):
            self.lifecycle.apply(approval.sign(request, self.root / 'admin'), self.principal)

    def test_source_change_requires_new_prepare(self):
        prepared = self.prepare_add()
        with patch.object(node_transport, 'bundle', return_value='changed-code'), self.assertRaisesRegex(Error, 'source_changed'):
            self.apply(prepared)

    def test_auth_observation_and_receipt_refresh_do_not_invalidate_approval(self):
        prepared = self.prepare_add()
        with self.store.tx() as db:
            self.store.bump(db)
            row = db.execute("SELECT value FROM nodes WHERE id='manager-a'").fetchone()
            value = json.loads(row[0]); value['receipt'] = {'received_at': time.time()}
            value['execution'] = {'applied': True}
            db.execute("UPDATE nodes SET value=? WHERE id='manager-a'", (encode(value).decode(),))
            db.execute('INSERT INTO auth_observations VALUES(?,?,?,?)',
                       ('manager-a', self.entry['fingerprint'], '192.0.2.9', '{}'))
        result, _ = self.apply(prepared)
        self.assertEqual(result['status'], 'pending')

    def test_relevant_authority_changes_invalidate_approval(self):
        def change_node(db):
            db.execute("UPDATE nodes SET value=? WHERE id='manager-a'",
                       (encode({'frontend_enabled': True}).decode(),))
        changes = {
            'policy': lambda db: self.store.put(db, 'policy', {'mode': 'enforce'}),
            'canonical': lambda db: self.store.put(db, 'console:canonical', {'version': 2, 'entries': [self.entry]}),
            'credentials': lambda db: db.execute('INSERT INTO credentials VALUES(?,?,?,?,?,?,?)',
                                                  ('new-key', 'client', 'node', 'worker', 'secret', 1, None)),
            'membership': change_node,
            'scope': lambda db: self.lifecycle.write(db, {**self.lifecycle.read(db), 'all_pool_rule_ids': ['person-a']})}
        for name, mutate in changes.items():
            with self.subTest(change=name):
                prepared = self.prepare_add(request_id='state-binding-' + name)
                with self.store.tx() as db: mutate(db)
                with self.assertRaisesRegex(Error, 'node_plan_state_changed_prepare_again'):
                    self.apply(prepared)

    def test_legacy_prepared_plan_still_requires_exact_revision(self):
        prepared = self.prepare_add()
        request = json.loads(prepared['message']); request['arguments']['plan'].pop('state_binding')
        from gate.core import sha
        with self.store.tx() as db:
            state = self.lifecycle.read(db)
            state['prepared'][request['nonce']]['request_digest'] = sha(request)
            self.lifecycle.write(db, state); self.store.bump(db)
        with self.assertRaisesRegex(Error, 'node_plan_state_changed_prepare_again'):
            self.lifecycle.apply(approval.sign(request, self.root / 'admin'), self.principal)

    def test_new_node_always_syncs_public_keys_without_inheriting_enforcement(self):
        self.store.set_policy({'mode': 'observe', 'ssh_key_sync': 'managed'})
        prepared = self.prepare_add()
        self.assertEqual(prepared['plan']['initial_policy'], {'mode': 'observe', 'ssh_key_sync': 'managed', 'session_cleanup': 'none'})
        self.lifecycle.register(prepared['plan'])
        with self.store.tx() as db:
            self.assertEqual(self.store.get(db, 'node-policies')['worker-b'], prepared['plan']['initial_policy'])
        self.lifecycle.mark(prepared['plan'], 'retired')
        self.store.set_policy({'mode': 'disabled', 'ssh_key_sync': 'off'})
        self.store.set_policy({'mode': 'enforce', 'ssh_key_sync': 'off', 'session_cleanup': 'idle'})
        other = self.prepare_add(node_id='worker-c', name='worker_c', request_id='request-other-01')
        self.assertEqual(other['plan']['initial_policy'], {'mode': 'observe', 'ssh_key_sync': 'managed', 'session_cleanup': 'none'})
        self.lifecycle.register(other['plan'])
        with self.store.tx() as db:
            self.assertEqual(self.store.get(db, 'node-policies')['worker-c']['mode'], 'observe')

    def test_initial_policy_tampering_and_unconfirmed_managed_sync_are_rejected(self):
        self.store.set_policy({'mode': 'observe', 'ssh_key_sync': 'managed'})
        prepared = self.prepare_add()
        request = json.loads(prepared['message']); request['arguments']['plan']['initial_policy']['mode'] = 'enforce'
        with self.assertRaisesRegex(Error, 'node_plan_not_prepared_or_changed'):
            self.lifecycle.apply(approval.sign(request, self.root / 'admin'), self.principal)
        result, _ = self.apply(prepared)
        def unconfirmed(config,target,action,data=None,connection=None):
            value=self.remote(config,target,action,data,connection)
            if action=='install':value.pop('sync',None)
            return value
        with patch.object(node_transport, 'call', side_effect=unconfirmed): self.lifecycle.run(result['operation_id'], {})
        operation = next(o for o in self.lifecycle.state()['operations'] if o['operation_id'] == result['operation_id'])
        self.assertEqual(operation['status'], 'partial')
        self.assertEqual(operation['error'], 'worker_managed_key_sync_not_confirmed')
        self.assertFalse(any(c.args[0] == 'commit-add' for c in self.front_mock.call_args_list))

    def test_verified_cluster_scope_persists_while_legacy_all_targets_stays_restricted(self):
        import base64
        from gate.runtime import Authority as RealAuthority
        authority = RealAuthority(self.config, self.store); self.addCleanup(authority.close)
        def proof(message):
            path = self.root / ('proof-' + str(time.time_ns()))
            path.write_text(message, encoding='utf-8')
            subprocess.run(['ssh-keygen', '-Y', 'sign', '-n', 'ssh-key-admin@a5.local', '-f', str(self.root / 'admin'), str(path)],
                           check=True, capture_output=True)
            return {'message': message, 'signature': Path(str(path) + '.sig').read_text()}
        challenge = authority.frontend('/client/challenge', {'purpose': 'login', 'fingerprint': self.principal['fingerprint']})
        session = authority.frontend('/client/login', proof(challenge['message']))['session']
        def publish(owner, scope=None):
            key, _ = keypair(self.root / owner)
            intent = {'owner': owner, 'public_key': key, 'node_ids': ['manager-a'], 'expires_at': None}
            if scope: intent['scope'] = scope
            encoded = base64.b64encode(encode(intent)).decode()
            challenge = authority.frontend('/client/challenge', {'purpose': 'add-key', 'session': session, 'intent_b64': encoded})
            previous = authority.get('canonical')
            document = {'version': previous['version'] + 1, 'entries': challenge['candidate_entries'], 'authorization': proof(challenge['message'])}
            authority.accept_source_document(document, 'test-source')
            return next(e['rule_id'] for e in document['entries'] if e['owner'] == owner)
        cluster = publish('cluster-person', 'cluster')
        legacy = publish('legacy-person')
        with self.store.tx() as db:
            scopes = self.lifecycle.read(db)['all_pool_rule_ids']
            self.assertIn(cluster, scopes); self.assertNotIn(legacy, scopes)
            self.assertTrue(all('scope' not in e for e in self.store.get(db, 'console:canonical')['entries']))

    def test_cluster_scope_rejects_explicit_subset_of_current_live_nodes(self):
        from gate.runtime import Authority as RealAuthority
        with self.store.tx() as db:
            db.execute('INSERT INTO nodes VALUES(?,?)', ('worker-other', encode({'frontend_enabled': False}).decode()))
        authority = RealAuthority(self.config, self.store); self.addCleanup(authority.close)
        key, _ = keypair(self.root / 'scoped-person')
        intent = {'owner': 'scoped-person', 'public_key': key, 'node_ids': ['manager-a'], 'expires_at': None, 'scope': 'cluster'}
        with self.assertRaisesRegex(Error, 'cluster_scope_requires_all_live_nodes'):
            authority.apply_intent('add-key', intent, 'a' * 40, authority.get('canonical')['entries'])

    def test_membership_change_between_signature_and_publish_blocks_cluster_scope_only(self):
        import base64
        from gate.runtime import Authority as RealAuthority
        authority = RealAuthority(self.config, self.store); self.addCleanup(authority.close)
        def proof(message):
            path = self.root / ('race-proof-' + str(time.time_ns())); path.write_text(message, encoding='utf-8')
            subprocess.run(['ssh-keygen', '-Y', 'sign', '-n', 'ssh-key-admin@a5.local', '-f', str(self.root / 'admin'), str(path)],
                           check=True, capture_output=True)
            return {'message': message, 'signature': Path(str(path) + '.sig').read_text()}
        login = authority.frontend('/client/challenge', {'purpose': 'login', 'fingerprint': self.principal['fingerprint']})
        session = authority.frontend('/client/login', proof(login['message']))['session']
        key, fp = keypair(self.root / 'race-person')
        intent = {'owner': 'race-person', 'public_key': key, 'node_ids': ['manager-a'], 'expires_at': None, 'scope': 'cluster'}
        challenge = authority.frontend('/client/challenge', {'purpose': 'add-key', 'session': session,
                    'intent_b64': base64.b64encode(encode(intent)).decode()})
        previous = authority.get('canonical')
        document = {'version': previous['version'] + 1, 'entries': challenge['candidate_entries'], 'authorization': proof(challenge['message'])}
        # Exact interleaving: the administrator already signed, then enrollment
        # changes membership before the source document's commit validation.
        with self.store.tx() as db:
            db.execute('INSERT INTO nodes VALUES(?,?)', ('new-worker', encode({'management': {'lifecycle': 'pending'}}).decode()))
        for lifecycle in ('pending', 'draining'):
            with self.store.tx() as db:
                db.execute('UPDATE nodes SET value=? WHERE id=?', (encode({'management': {'lifecycle': lifecycle}}).decode(), 'new-worker'))
            with self.subTest(lifecycle=lifecycle), self.assertRaisesRegex(Error, 'node_membership_change_in_progress_retry'):
                authority.accept_source_document(document, 'test-source')
            self.assertEqual(authority.get('canonical'), previous)
            limited = {k: v for k, v in intent.items() if k != 'scope'}
            entries = authority.apply_intent('add-key', limited, 'b' * 40, previous['entries'])
            added = next(e for e in entries if e['owner'] == 'race-person')
            after = authority.apply_intent('remove-key', {'rule_id': added['rule_id'], 'fingerprint': fp}, 'c' * 40, entries)
            self.assertEqual(after, previous['entries'])

    def test_failed_install_preserves_committed_state_for_signed_retry(self):
        result, _ = self.apply(self.prepare_add())
        def fail_install(config, target, action, data=None, connection=None):
            if action == 'install': raise Error(504, 'ssh_operation_timeout_reconcile_before_retry')
            return self.remote(config, target, action, data, connection)
        with patch.object(node_transport, 'call', side_effect=fail_install): self.lifecycle.run(result['operation_id'], {})
        state = self.lifecycle.state(); self.assertEqual(state['operations'][0]['status'], 'partial')
        prepared = self.lifecycle.prepare({'action': 'retry', 'operation_id': result['operation_id'], 'request_id': 'request-retry-01'}, self.principal)
        self.apply(prepared)
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(result['operation_id'], {})
        with self.store.tx() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM credentials WHERE role='node'").fetchone()[0], 1)
        self.assertEqual(self.lifecycle.state()['operations'][0]['status'], 'succeeded')

    def test_frontend_block_prevents_registration(self):
        result, _ = self.apply(self.prepare_add())
        self.front_mock.side_effect = Error(409, 'uncompleted_reservations_block_retirement')
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(result['operation_id'], {})
        self.assertEqual(self.lifecycle.state()['operations'][0]['status'], 'failed')
        with self.store.tx() as db:
            self.assertFalse(db.execute("SELECT 1 FROM nodes WHERE id='worker-b'").fetchone())

    def test_manager_protected_before_frontend_or_transport(self):
        with self.assertRaisesRegex(Error, 'protected'):
            self.lifecycle.prepare({'action': 'retire', 'node_id': 'manager-a', 'request_id': 'retire-test-01'}, self.principal)
        self.front_mock.assert_not_called()

    def active_worker(self):
        result, _ = self.apply(self.prepare_add())
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(result['operation_id'], {})
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            value['receipt'] = {'received_at': int(time.time())}
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))

    def test_retirement_orders_recovery_before_revoke_directory_and_release(self):
        self.active_worker()
        prepared = self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-worker-01'}, self.principal)
        result, _ = self.apply(prepared)
        calls = []
        def remote(config, target, action, data=None, connection=None):
            calls.append(action)
            if action == 'retire-release':
                with self.store.tx() as db:
                    self.assertEqual(db.execute("SELECT enabled FROM credentials WHERE role='node'").fetchone()[0], 0)
                    self.assertFalse(any(t['node_id'] == 'worker-b' for e in self.store.get(db, 'ssh-keys')['entries'] for t in e['targets']))
            return self.remote(config, target, action, data, connection)
        with patch.object(node_transport, 'call', side_effect=remote): self.lifecycle.run(result['operation_id'], {'password': 'independent'})
        self.assertEqual(calls, ['probe', 'retire-prepare', 'probe', 'retire-release'])
        self.assertEqual(self.lifecycle.state()['operations'][0]['status'], 'succeeded')
        node = next(n for n in self.lifecycle.state()['nodes'] if n['node_id'] == 'worker-b')
        self.assertEqual(node['lifecycle'], 'retired')
        self.assertFalse(node['online'])
        self.assertEqual(node['collection']['status'], 'retired')

    def test_retirement_blocked_by_trusted_frontend_preserves_policy(self):
        self.active_worker()
        prepared = self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-worker-02'}, self.principal)
        result, _ = self.apply(prepared)
        self.front_mock.side_effect = Error(409, 'uncompleted_reservations_block_retirement')
        with patch.object(node_transport, 'call', side_effect=self.remote): self.lifecycle.run(result['operation_id'], {'password': 'independent'})
        with self.store.tx() as db:
            self.assertEqual(self.store.get(db, 'node-policies')['worker-b']['mode'], 'observe')
            self.assertEqual(db.execute("SELECT enabled FROM credentials WHERE role='node'").fetchone()[0], 1)
        self.assertEqual(self.lifecycle.state()['operations'][0]['status'], 'failed')

    def test_offline_retirement_rejected_before_side_effects(self):
        self.active_worker()
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            value['receipt'] = {'received_at': 1}
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
        with self.assertRaisesRegex(Error, 'offline_node'):
            self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-worker-03'}, self.principal)

    def test_remote_frontend_hmac_and_authenticated_response(self):
        self.front.stop()
        import hashlib, hmac
        self.config['node_management']['frontend_url'] = 'http://192.0.2.2:13330/a5-nodes/internal'
        token = self.config['node_management']['frontend_token']
        def opened(request, timeout):
            stamp, nonce = request.get_header('X-rp-timestamp'), request.get_header('X-rp-nonce')
            message = '\n'.join(('rp-node-v1', 'gate-test', stamp, nonce, 'POST', '/a5-nodes/internal', hashlib.sha256(request.data).hexdigest()))
            self.assertEqual(request.get_header('X-rp-signature'), hmac.new(token.encode(), message.encode(), hashlib.sha256).hexdigest())
            self.assertIsNone(request.get_header('X-rp-node-management'))
            raw = encode({'status': 'checked', 'revision': 4})
            response_message = '\n'.join(('rp-node-response-v1', 'gate-test', nonce, '200', hashlib.sha256(raw).hexdigest()))
            response = Mock(status=200, headers={'X-RP-Response-Signature': hmac.new(token.encode(), response_message.encode(), hashlib.sha256).hexdigest()})
            response.read.return_value = raw
            manager = Mock(); manager.__enter__ = Mock(return_value=response); manager.__exit__ = Mock(return_value=False)
            return manager
        with patch('gate.node_lifecycle.urllib.request.build_opener') as opener:
            opener.return_value.open.side_effect = opened
            self.assertEqual(self.lifecycle.frontend('check-add', 'a' * 32, {'node_id': 'b'})['revision'], 4)
        self.front.start()

    def test_frontend_response_forgery_and_redirect_rejected(self):
        self.front.stop()
        response = Mock(status=200, headers={}); response.read.return_value = b'{"status":"checked"}'
        manager = Mock(); manager.__enter__ = Mock(return_value=response); manager.__exit__ = Mock(return_value=False)
        with patch('gate.node_lifecycle.urllib.request.build_opener') as opener:
            opener.return_value.open.return_value = manager
            with self.assertRaisesRegex(Error, 'response_authentication_failed'):
                self.lifecycle.frontend('check-add', 'a' * 32, {})
        from gate.node_lifecycle import NoRedirect
        with self.assertRaisesRegex(Error, 'redirect_rejected'):
            NoRedirect().redirect_request(None, None, 302, '', {}, 'http://other/')
        self.front.start()

    def test_authorization_is_required_for_every_lifecycle_route(self):
        from gate.runtime import Authority as RealAuthority
        authority = object.__new__(RealAuthority); authority.lock = threading.RLock()
        authority.session = Mock(side_effect=Error(403, 'administrator_required'))
        authority.node_management = Mock()
        for path in ('node-state', 'node-probe', 'node-prepare', 'node-apply'):
            with self.subTest(path=path), self.assertRaisesRegex(Error, 'administrator_required'):
                authority.frontend('/client/' + path, {'session': 'forged'})
        authority.node_management.assert_not_called()

    def retired_worker(self):
        self.active_worker()
        with self.store.tx() as db:
            add = copy.deepcopy(next(o for o in self.lifecycle.read(db)['operations'].values() if o['plan']['action'] == 'add'))
        credential = self.lifecycle.credential('worker-b')
        prepared = self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-for-reenroll'}, self.principal)
        result, envelope = self.apply(prepared)
        with patch.object(node_transport, 'call', side_effect=self.remote):
            self.lifecycle.run(result['operation_id'], {'password': 'independent'})
        with self.store.tx() as db:
            retired = copy.deepcopy(self.lifecycle.read(db)['operations'][result['operation_id']])
        self.assertEqual(retired['status'], 'succeeded')
        return add, retired, credential

    def test_same_id_reenrollment_rotates_credentials_and_restores_signed_managed_policy(self):
        add, retired, old_credential = self.retired_worker()
        self.store.set_policy({'mode': 'observe', 'ssh_key_sync': 'managed'})
        prepared = self.prepare_add(request_id='reenroll-same-config')
        self.assertEqual(prepared['plan']['node']['generation'], 2)
        self.assertEqual(prepared['plan']['node']['previous_retirement_operation_id'], retired['operation_id'])
        result, _ = self.apply(prepared)
        def synced(config, target, action, data=None, connection=None):
            reply = self.remote(config, target, action, data, connection)
            if action == 'install':
                reply.update(installation_id='new-installation', sync={'ssh_key_sync': {'mode': 'managed', 'status': 'managed_keys_synced'}})
            return reply
        with patch.object(node_transport, 'call', side_effect=synced): self.lifecycle.run(result['operation_id'], {})
        fresh = self.lifecycle.credential('worker-b', prepared['plan'])
        self.assertNotEqual(fresh['key_id'], old_credential['key_id'])
        self.assertNotEqual(fresh['secret'], old_credential['secret'])
        from gate.core import request_headers
        path = '/v1/nodes/worker-b/snapshot'
        with self.assertRaisesRegex(Error, 'authentication_failed'):
            self.store.authenticate(self.config['instance_id'], 'GET', path, b'', request_headers(old_credential, 'GET', path, b''))
        authenticated = self.store.authenticate(self.config['instance_id'], 'GET', path, b'', request_headers(fresh, 'GET', path, b''))
        self.assertEqual(authenticated['key_id'], fresh['key_id'])
        with self.store.tx() as db:
            meta = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])['management']
            self.assertEqual((meta['generation'], meta['lifecycle'], meta['operation_id']), (2, 'active', result['operation_id']))
            self.assertEqual(self.store.get(db, 'node-policies')['worker-b'], prepared['plan']['initial_policy'])
            self.assertEqual(db.execute('SELECT enabled FROM credentials WHERE key_id=?', (old_credential['key_id'],)).fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM credentials WHERE role='node' AND enabled=1").fetchone()[0], 1)
            self.assertEqual(self.lifecycle.read(db)['operations'][add['operation_id']], add)
            self.assertEqual(self.lifecycle.read(db)['operations'][retired['operation_id']], retired)
            self.assertTrue(db.execute("SELECT 1 FROM audit WHERE event='node_reenrolled'").fetchone())
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            value['receipt'] = {'received_at': int(time.time())}
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
        next_retire = self.lifecycle.prepare({'action': 'retire', 'node_id': 'worker-b', 'request_id': 'retire-generation-two'}, self.principal)
        second_result, _ = self.apply(next_retire)
        with patch.object(node_transport, 'call', side_effect=self.remote):
            self.lifecycle.run(second_result['operation_id'], {'password': 'independent'})
        third = self.prepare_add(request_id='reenroll-generation-three')
        self.assertEqual(third['plan']['node']['generation'], 3)
        self.assertEqual(third['plan']['node']['previous_retirement_operation_id'], second_result['operation_id'])

    def test_reenrollment_rejects_another_machine_incomplete_retirement_or_unsettled_history(self):
        add, retired, _ = self.retired_worker()
        with self.assertRaisesRegex(Error, 'another_machine'):
            self.prepare_add(request_id='reenroll-other-machine', _machine_fingerprint='c' * 64)
        with self.store.tx() as db:
            state = self.lifecycle.read(db); state['operations'][retired['operation_id']]['steps'].pop('release')
            self.lifecycle.write(db, state)
        with self.assertRaisesRegex(Error, 'previous_retirement_not_complete'):
            self.prepare_add(request_id='reenroll-not-released')
        with self.store.tx() as db:
            state = self.lifecycle.read(db); state['operations'][retired['operation_id']] = copy.deepcopy(retired)
            unresolved = copy.deepcopy(add); unresolved['operation_id'] = 'f' * 32
            unresolved['plan']['operation_id'] = unresolved['operation_id']
            state['operations'][unresolved['operation_id']] = unresolved; self.lifecycle.write(db, state)
        for status in ('pending', 'running', 'partial', 'awaiting-input'):
            with self.store.tx() as db:
                state = self.lifecycle.read(db); state['operations']['f' * 32]['status'] = status; self.lifecycle.write(db, state)
            with self.subTest(status=status), self.assertRaisesRegex(Error, 'not_settled'):
                self.prepare_add(request_id='reenroll-unsettled-' + status.replace('-', '_'))

    def test_legacy_retirement_history_resolves_generation_without_rewriting_old_operations(self):
        _, retired, _ = self.retired_worker()
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            for field in ('generation', 'retirement_operation_id', 'retiring_operation_id', 'enrollment_operation_id'):
                value['management'].pop(field, None)
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
        prepared = self.prepare_add(request_id='reenroll-legacy-row')
        self.assertEqual(prepared['plan']['node']['generation'], 2)
        self.assertEqual(prepared['plan']['node']['previous_retirement_operation_id'], retired['operation_id'])

    def test_old_mutations_and_completed_apply_cannot_touch_a_new_enrollment(self):
        add, retired, _ = self.retired_worker()
        fresh = self.prepare_add(request_id='reenroll-guarded-row'); self.apply(fresh)
        self.lifecycle.register(fresh['plan'])
        with self.store.tx() as db:
            before = self.store.get(db, 'ssh-keys'); policy = self.store.get(db, 'node-policies')
            credential = dict(db.execute("SELECT * FROM credentials WHERE role='node' AND enabled=1").fetchone())
        for function in (lambda: self.lifecycle.register(add['plan']), lambda: self.lifecycle.mark(add['plan'], 'active'),
                         lambda: self.lifecycle.grants(add['plan']), lambda: self.lifecycle.revoke(retired['plan']),
                         lambda: self.lifecycle.disable(retired['plan']), lambda: self.lifecycle.credential('worker-b', add['plan']),
                         lambda: self.lifecycle.step(add['operation_id'], 'register', lambda: self.fail('stale step executed'))):
            with self.assertRaises(Error): function()
        for old in (add, retired):
            with patch('gate.node_lifecycle.threading.Thread') as thread:
                result = self.lifecycle.apply(old['authorization'], self.principal)
                self.assertEqual((result['operation_id'], result['status']), (old['operation_id'], 'succeeded'))
                thread.assert_not_called()
        with self.store.tx() as db:
            self.assertEqual(self.store.get(db, 'ssh-keys'), before)
            self.assertEqual(self.store.get(db, 'node-policies'), policy)
            self.assertEqual(dict(db.execute('SELECT * FROM credentials WHERE key_id=?', (credential['key_id'],)).fetchone()), credential)

    def test_two_prepared_reenrollments_claim_only_one_generation(self):
        self.retired_worker()
        first = self.prepare_add(request_id='reenroll-race-first')
        second = self.prepare_add(request_id='reenroll-race-second')
        self.apply(first)
        with self.assertRaises(Error): self.apply(second)
        self.lifecycle.register(first['plan'])
        self.lifecycle.register(first['plan'])
        with self.assertRaises(Error): self.lifecycle.register(second['plan'])
        with self.store.tx() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM credentials WHERE role='node' AND enabled=1").fetchone()[0], 1)

    def test_nonretired_ssh_endpoint_deduplicates_different_fingerprints(self):
        self.active_worker()
        for lifecycle in ('active', 'pending', 'draining'):
            with self.store.tx() as db:
                value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
                value['management']['lifecycle'] = lifecycle
                db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), 'worker-b'))
            with self.subTest(lifecycle=lifecycle), self.assertRaisesRegex(Error, 'ssh_endpoint_already_managed'):
                self.prepare_add(node_id='worker-other', name='different', request_id='endpoint-' + lifecycle,
                                 _machine_fingerprint='c' * 64)

    def test_endpoint_is_rechecked_at_register_after_a_prepared_plan(self):
        prepared = self.prepare_add()
        with self.store.tx() as db:
            meta = {'lifecycle': 'active', 'target': self.target, 'machine_fingerprint': 'c' * 64}
            db.execute('INSERT INTO nodes VALUES(?,?)', ('other-worker', encode({'management': meta}).decode()))
        with self.assertRaisesRegex(Error, 'ssh_endpoint_already_managed'): self.lifecycle.register(prepared['plan'])
        with self.store.tx() as db:
            self.assertFalse(db.execute("SELECT 1 FROM nodes WHERE id='worker-b'").fetchone())

    def test_failed_reenrollment_retry_cannot_claim_another_operations_new_generation(self):
        self.retired_worker()
        failed = self.prepare_add(request_id='reenroll-failed-before-claim')
        result, envelope = self.apply(failed)
        with patch.object(node_transport, 'call', side_effect=Error(503, 'ssh_unavailable')):
            self.lifecycle.run(result['operation_id'], {})
        fresh = self.prepare_add(request_id='reenroll-after-failure'); self.apply(fresh)
        self.lifecycle.register(fresh['plan'])
        credential = self.lifecycle.credential('worker-b', fresh['plan'])
        with self.assertRaises(Error):
            self.lifecycle.prepare({'action': 'retry', 'operation_id': result['operation_id'], 'request_id': 'old-retry-after-new-claim'}, self.principal)
        with patch.object(node_transport, 'call') as transport:
            self.lifecycle.run(result['operation_id'], {})
            transport.assert_not_called()
        repeated = self.lifecycle.apply(envelope, self.principal)
        self.assertEqual((repeated['operation_id'], repeated['status']), (result['operation_id'], 'failed'))
        self.assertEqual(self.lifecycle.credential('worker-b', fresh['plan']), credential)

    def test_reenrollment_rechecks_real_host_ownership_before_registering(self):
        self.retired_worker()
        prepared = self.prepare_add(request_id='reenroll-host-acquired-after-probe')
        result, _ = self.apply(prepared)
        def foreign(config, target, action, data=None, connection=None):
            self.assertEqual(action, 'probe')
            return {'machine_fingerprint': 'b' * 64, 'ownership': {'roles': {'backend': {'cluster_id': 'another-cluster'}}}}
        with patch.object(node_transport, 'call', side_effect=foreign): self.lifecycle.run(result['operation_id'], {})
        operation = next(o for o in self.lifecycle.state()['operations'] if o['operation_id'] == result['operation_id'])
        self.assertEqual(operation['error'], 'target_already_owned_or_requires_migration')
        with self.store.tx() as db:
            value = json.loads(db.execute("SELECT value FROM nodes WHERE id='worker-b'").fetchone()[0])
            self.assertEqual((value['management']['generation'], value['management']['lifecycle']), (1, 'retired'))
            self.assertEqual(db.execute("SELECT count(*) FROM credentials WHERE role='node' AND enabled=1").fetchone()[0], 0)


class TransportValidation(unittest.TestCase):
    def test_bundle_is_deterministic_and_contains_only_code(self):
        self.assertEqual(node_transport.bundle({}), node_transport.bundle({}))
        import base64, io, zipfile
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(node_transport.bundle({})))) as z:
            self.assertTrue(all(n.startswith('gate/') and n.endswith('.py') for n in z.namelist()))

    def test_untrusted_host_never_opens_ssh(self):
        with patch.object(node_transport.subprocess, 'run') as run, self.assertRaisesRegex(Error, 'confirmation_required'):
            node_transport.call({}, {'host': '192.0.2.8'}, 'probe')
        run.assert_not_called()

    def test_invalid_target_rejected(self):
        for value in ({'host': '-oProxyCommand=bad'}, {'host': 'x;id'}, {'host': 'host', 'ssh_port': True},
                      {'host': 'host', 'private_key': 'secret'}):
            with self.subTest(value=value), self.assertRaises(Error): node_transport.target(value)


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0, 'Linux root isolated retirement required')
class AuditedRelease(unittest.TestCase):
    def test_release_requires_complete_evidence_and_stopped_role_and_is_reusable(self):
        with tempfile.TemporaryDirectory() as folder, isolated_machine(Path(folder) / 'machine'):
            root = Path(folder) / 'worker'; root.mkdir()
            reservation = ownership.reserve('backend', 'gate-a', 'install-a', root); ownership.commit(reservation)
            evidence = {'operation_id': 'a' * 32, 'installation_id': 'install-a', 'cluster_id': 'gate-a',
                        'status': 'ready_to_release', 'services_stopped': True, 'gate_recovered': True,
                        'keys': {'status': 'detached'}}
            save(root / 'node-retirement.json', evidence)
            args = ('backend', 'gate-a', 'install-a', root)
            with ownership.runtime_guard(*args), self.assertRaisesRegex(ownership.OwnershipError, 'still_running'):
                ownership.release(*args, operation_id='a' * 32, evidence=evidence)
            result = ownership.release(*args, operation_id='a' * 32, evidence=evidence)
            self.assertEqual(result['status'], 'released')
            self.assertEqual(ownership.release(*args, operation_id='a' * 32, evidence=evidence), result)
            self.assertTrue(ownership.REGISTRY_PATH.exists())
            new = ownership.reserve('backend', 'gate-b', 'install-b', Path(folder) / 'other')
            ownership.rollback(new)

    def test_release_cannot_drop_a_machine_with_another_role(self):
        with tempfile.TemporaryDirectory() as folder, isolated_machine(Path(folder) / 'machine'):
            root = Path(folder) / 'worker'; root.mkdir()
            for role in ('backend', 'frontend'):
                ownership.commit(ownership.reserve(role, 'gate-a', 'install-a', root))
            evidence = {'operation_id': 'a' * 32, 'installation_id': 'install-a', 'cluster_id': 'gate-a',
                        'status': 'ready_to_release', 'services_stopped': True, 'gate_recovered': True, 'keys': {'status': 'detached'}}
            save(root / 'node-retirement.json', evidence)
            with self.assertRaisesRegex(ownership.OwnershipError, 'other_machine_roles'):
                ownership.release('backend', 'gate-a', 'install-a', root, operation_id='a' * 32, evidence=evidence)


if __name__ == '__main__': unittest.main()
