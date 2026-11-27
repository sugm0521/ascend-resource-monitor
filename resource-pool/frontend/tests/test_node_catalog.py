"""Directory/booking races and authenticated service boundaries; run in test container."""
import asyncio
import hashlib
import hmac
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'frontend' / 'scripts'))
from aiohttp import web, ClientSession
from aiohttp.test_utils import TestClient, TestServer
from control_common import ControlError
from node_catalog import NodeCatalog, install
from queue_store import QueueStore
from queue_unified import UnifiedQueue


class Fixture:
    def setup_directory(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.store = QueueStore(self.root / 'queue.db')
        self.queue = UnifiedQueue(self.store, ['A', 'B', 'C'])
        self.config = {'nodes': {'A': {}, 'B': {}, 'C': {}}, 'task_queue': {'database': str(self.store.path)},
                       'node_management': {'frontend_token': 'a'*64, 'cluster_id': 'test-cluster', 'initial_nodes': [{'node_id': n.lower(), 'name': n} for n in ['A', 'B', 'C']], 'prometheus_targets_dir': str(self.root / 'targets')}}
        self.catalog = NodeCatalog(self.store, self.config, self.queue)
        token = self.store.login_without_password('s00000001', 'Test')
        self.user = self.store.user(token)
        self.session_token = token

    def operation(self, action, node_id='c', operation_id='1'*32, **extra):
        return self.catalog.change({'action': action, 'operation_id': operation_id, 'node': {'node_id': node_id, **extra}})

    def managed_node(self, node_id='d', name='D', **extra):
        return {'node_id': node_id, 'name': name, 'cards_per_node': 8,
                'target': {'host': 'node.example', 'ssh_port': 22},
                'machine_fingerprint': 'a'*64, 'generation': 1,
                'previous_retirement_operation_id': None, **extra}

    def change_node(self, action, node, operation_id):
        return self.catalog.change({'action': action, 'operation_id': operation_id, 'node': node})

    def retired_managed_node(self):
        node = self.managed_node()
        self.change_node('commit-add', node, 'a'*32)
        retirement_node = {**node, 'operation_id': 'a'*32}
        self.change_node('drain-retire', retirement_node, 'b'*32)
        self.change_node('commit-retire', retirement_node, 'b'*32)
        return node, retirement_node

    def add_task(self, **overrides):
        value = {'id': 'job', 'state': 'queued', 'fixed_node': '', 'allocations': '{}', 'selected_nodes': '[]', 'node_count': 1, **overrides}
        with self.store.db() as db:
            db.execute('INSERT INTO unified_tasks (id,account,title,state,created,requested_seconds,cards,fixed_node,allocations,selected_nodes,node_count) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                       (value['id'], self.user['id'], '', value['state'], time.time(), 300, 8, value['fixed_node'], value['allocations'], value['selected_nodes'], value['node_count']))


class CatalogTests(Fixture, unittest.TestCase):
    def setUp(self): self.setup_directory()
    def tearDown(self): self.temporary.cleanup()

    def test_drain_restart_and_abort_preserve_identity(self):
        self.operation('drain-retire')
        self.assertEqual(list(self.queue.nodes), ['A', 'B'])
        self.assertIsNotNone(self.store.user(self.session_token))
        self.operation('abort-retire')
        self.assertEqual(list(self.queue.nodes), ['A', 'B', 'C'])
        self.operation('drain-retire')
        other = QueueStore(self.store.path)
        queue = UnifiedQueue(other, ['A', 'B', 'C'])
        NodeCatalog(other, self.config, queue)
        self.assertEqual(list(queue.nodes), ['A', 'B'])

    def test_retirement_blocks_fixed_allocated_and_insufficient_auto_requests(self):
        for value in [{'fixed_node': 'C'}, {'allocations': '{"C":[0]}', 'state': 'active'}, {'node_count': 3}]:
            with self.subTest(value=value):
                self.add_task(**value)
                with self.assertRaises(ControlError) as error: self.operation('drain-retire')
                self.assertEqual(error.exception.status, 409)
                self.assertTrue(error.exception.blockers)
                self.assertIn('C', self.queue.nodes)
                with self.store.db() as db: db.execute('DELETE FROM unified_tasks')

    def test_automatic_queue_replans_and_history_is_retained(self):
        self.add_task()
        self.add_task(id='history', fixed_node='C', state='finished')
        self.operation('drain-retire')
        self.operation('commit-retire')
        self.operation('commit-retire')  # idempotent repair/replay
        with self.store.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM unified_tasks').fetchone()[0], 2)
        self.assertNotIn('C', self.queue.nodes)
        self.assertIsNotNone(self.store.user(self.session_token))
        with self.assertRaises(ControlError): self.operation('drain-retire', 'b', '2'*32)

    def test_failure_after_sync_restores_database_and_memory(self):
        original = self.catalog.sync
        def fail_after_mutation(db):
            original(db)
            if len(self.queue.nodes) == 2: raise RuntimeError('injected commit failure')
        self.store.transaction_hooks.append(fail_after_mutation)
        with self.assertRaises(RuntimeError): self.operation('drain-retire')
        self.store.transaction_hooks.remove(fail_after_mutation)
        self.assertEqual(list(self.queue.nodes), ['A', 'B', 'C'])
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT state FROM pool_nodes WHERE node_id='c'").fetchone()[0], 'active')

    def test_retire_commit_lost_reply_resumes_check_without_reactivation(self):
        self.operation('drain-retire')
        self.operation('commit-retire')  # committed, but the caller lost its HTTP reply
        with self.store.db() as db:
            revision=self.catalog.snapshot(db)['revision']
        checked=self.operation('check-retire')
        self.assertEqual(checked['status'],'checked')
        self.assertEqual(checked['revision'],revision)
        self.assertEqual(next(n for n in checked['nodes'] if n['node_id']=='c')['state'],'retired')
        self.assertEqual(list(self.queue.nodes),['A','B'])
        committed=self.operation('commit-retire')
        self.assertEqual(committed['status'],'applied')
        self.assertEqual(next(n for n in committed['nodes'] if n['node_id']=='c')['state'],'retired')
        self.assertEqual(list(self.queue.nodes),['A','B'])
        for action,operation in [('check-retire','2'*32),('commit-retire','2'*32),('drain-retire','1'*32),('abort-retire','1'*32)]:
            with self.subTest(action=action,operation=operation):
                with self.assertRaises(ControlError):self.operation(action,operation_id=operation)

    def test_retire_then_rejoin_new_id_with_same_name_keeps_history(self):
        self.add_task(id='old-history',fixed_node='C',state='finished')
        self.operation('drain-retire')
        self.operation('commit-retire')
        # This old booking slot has no trusted machine identity, so it cannot
        # claim the same ID; managed rows with matching identity may rejoin.
        with self.assertRaises(ControlError):
            self.operation('check-add','c','4'*32,name='C',cards_per_node=8)
        self.operation('check-add','new-c','4'*32,name='C',cards_per_node=8)
        self.operation('commit-add','new-c','4'*32,name='C',cards_per_node=8)
        self.assertIn('C',self.queue.nodes)
        with self.store.db() as db:
            rows = {r['node_id']:r['state'] for r in db.execute("SELECT node_id,state FROM pool_nodes WHERE name='C'")}
            self.assertEqual(rows,{'c':'retired','new-c':'active'})
            self.assertIsNotNone(db.execute("SELECT id FROM unified_tasks WHERE id='old-history'").fetchone())
        with self.assertRaises(ControlError):
            self.operation('check-add','another-c','5'*32,name='C',cards_per_node=8)

    def test_legacy_name_unique_schema_migrates_without_losing_rows(self):
        # Model the table in an already-installed prior candidate.
        with self.store.db() as db:
            db.execute('DROP INDEX pool_nodes_active_name')
            db.execute('ALTER TABLE pool_nodes RENAME TO pool_nodes_modern')
            db.execute('CREATE TABLE pool_nodes (node_id TEXT PRIMARY KEY,name TEXT UNIQUE NOT NULL,state TEXT NOT NULL,operation_id TEXT NOT NULL,value TEXT NOT NULL)')
            db.execute('INSERT INTO pool_nodes SELECT * FROM pool_nodes_modern')
            db.execute('DROP TABLE pool_nodes_modern')
        restored=NodeCatalog(self.store,self.config,self.queue)
        restored.change({'action':'drain-retire','operation_id':'6'*32,'node':{'node_id':'c'}})
        restored.change({'action':'commit-retire','operation_id':'6'*32,'node':{'node_id':'c'}})
        restored.change({'action':'commit-add','operation_id':'7'*32,'node':{'node_id':'new-c','name':'C','cards_per_node':8}})
        with self.store.db() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM pool_nodes').fetchone()[0],4)
        self.assertIsNotNone(self.store.user(self.session_token))

    def test_same_id_same_machine_rejoins_and_preserves_booking_history(self):
        original, _ = self.retired_managed_node()
        self.add_task(id='historical-d', fixed_node='D', state='finished')
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        self.change_node('check-add', renewed, 'c'*32)
        self.assertNotIn('D', self.queue.nodes)
        self.change_node('commit-add', renewed, 'c'*32)
        self.change_node('check-add', renewed, 'c'*32)
        self.change_node('commit-add', renewed, 'c'*32)  # same-operation repair remains safe
        self.assertIn('D', self.queue.nodes)
        with self.store.db() as db:
            row = db.execute("SELECT * FROM pool_nodes WHERE node_id='d'").fetchone()
            self.assertEqual(row['state'], 'active')
            self.assertEqual(row['operation_id'], 'c'*32)
            value = json.loads(row['value'])
            self.assertEqual(value['generation'], 2)
            self.assertEqual(value['enrollment_operation_id'], 'c'*32)
            self.assertEqual(db.execute("SELECT count(*) FROM pool_nodes WHERE node_id='d'").fetchone()[0], 1)
            self.assertIsNotNone(db.execute("SELECT id FROM unified_tasks WHERE id='historical-d'").fetchone())
        self.assertIsNotNone(self.store.user(self.session_token))

    def test_rejoin_requires_matching_known_machine_identity(self):
        original, _ = self.retired_managed_node()
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        for fingerprint in [None, '', 'b'*64]:
            for action in ('check-add', 'commit-add'):
                with self.subTest(fingerprint=fingerprint, action=action):
                    value = {**renewed, 'machine_fingerprint': fingerprint}
                    with self.assertRaises(ControlError): self.change_node(action, value, 'c'*32)
                    self.assertNotIn('D', self.queue.nodes)
        with self.store.db() as db:
            row = db.execute("SELECT value FROM pool_nodes WHERE node_id='d'").fetchone()
            stored = json.loads(row[0]); stored.pop('machine_fingerprint')
            db.execute("UPDATE pool_nodes SET value=? WHERE node_id='d'", (json.dumps(stored),))
        with self.assertRaises(ControlError): self.change_node('commit-add', renewed, 'c'*32)
        self.assertNotIn('D', self.queue.nodes)

    def test_rejoin_requires_next_generation_and_current_retirement(self):
        original, _ = self.retired_managed_node()
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        for changes in [{'generation': 1}, {'generation': 3}, {'generation': True}, {'generation': 0},
                        {'previous_retirement_operation_id': None}, {'previous_retirement_operation_id': 'f'*32}]:
            for action in ('check-add', 'commit-add'):
                with self.subTest(changes=changes, action=action):
                    with self.assertRaises(ControlError): self.change_node(action, {**renewed, **changes}, 'c'*32)
        self.assertNotIn('D', self.queue.nodes)

    def test_old_retire_and_add_callbacks_cannot_change_new_incarnation(self):
        original, old_retire = self.retired_managed_node()
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        self.change_node('commit-add', renewed, 'c'*32)
        for action in ('check-retire', 'drain-retire', 'commit-retire', 'abort-retire'):
            with self.subTest(action=action):
                with self.assertRaises(ControlError): self.change_node(action, old_retire, 'b'*32)
                self.assertIn('D', self.queue.nodes)
        for action in ('check-add', 'commit-add'):
            with self.assertRaises(ControlError): self.change_node(action, original, 'a'*32)
        current_retire = {**renewed, 'operation_id': 'c'*32}
        self.change_node('drain-retire', current_retire, 'd'*32)
        self.change_node('commit-retire', current_retire, 'd'*32)
        for old_node, operation in [(original, 'a'*32), (renewed, 'c'*32)]:
            for action in ('check-add', 'commit-add'):
                with self.subTest(action=action, operation=operation):
                    with self.assertRaises(ControlError): self.change_node(action, old_node, operation)
        self.assertNotIn('D', self.queue.nodes)

    def test_current_retirement_requires_incarnation_fields_and_stays_idempotent(self):
        original, _ = self.retired_managed_node()
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        self.change_node('commit-add', renewed, 'c'*32)
        current = {**renewed, 'operation_id': 'c'*32}
        for field in ('generation', 'operation_id', 'machine_fingerprint'):
            value = {k: v for k, v in current.items() if k != field}
            with self.subTest(field=field):
                with self.assertRaises(ControlError): self.change_node('drain-retire', value, 'd'*32)
        with self.assertRaises(ControlError):
            self.change_node('drain-retire', {**current, 'operation_id': 'a'*32}, 'd'*32)
        self.change_node('drain-retire', current, 'd'*32)
        self.change_node('commit-retire', current, 'd'*32)
        self.change_node('check-retire', current, 'd'*32)
        self.change_node('commit-retire', current, 'd'*32)
        self.assertNotIn('D', self.queue.nodes)

    def test_rejoin_existing_row_cannot_bypass_capacity_or_active_name(self):
        original, _ = self.retired_managed_node()
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        for i in range(29):
            self.operation('commit-add', 'n'+str(i), ('%032x' % (100+i)), name='N'+str(i), cards_per_node=8)
        self.assertEqual(len(self.queue.nodes), 32)
        for action in ('check-add', 'commit-add'):
            with self.assertRaises(ControlError) as error: self.change_node(action, renewed, 'c'*32)
            self.assertIn('32', error.exception.message)
        self.assertNotIn('D', self.queue.nodes)

    def test_rejoin_name_collision_does_not_change_retired_row(self):
        original, _ = self.retired_managed_node()
        self.operation('commit-add', 'other-d', 'e'*32, name='D', cards_per_node=8)
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        with self.assertRaises(ControlError): self.change_node('commit-add', renewed, 'c'*32)
        with self.store.db() as db:
            self.assertEqual(db.execute("SELECT state FROM pool_nodes WHERE node_id='d'").fetchone()[0], 'retired')

    def test_nonretired_endpoint_is_unique_including_pending_and_draining(self):
        original = self.managed_node(target={'host': 'NODE.EXAMPLE.', 'ssh_port': 22})
        self.change_node('commit-add', original, 'a'*32)
        another = self.managed_node('e', 'E', machine_fingerprint='b'*64)
        for state in ('active', 'pending', 'draining'):
            with self.store.db() as db: db.execute("UPDATE pool_nodes SET state=? WHERE node_id='d'", (state,))
            for action in ('check-add', 'commit-add'):
                with self.subTest(state=state, action=action):
                    with self.assertRaises(ControlError) as error: self.change_node(action, another, 'c'*32)
                    self.assertIn('SSH', error.exception.message)
        self.assertNotIn('E', self.queue.nodes)

    def test_retired_endpoint_may_belong_to_new_machine_without_inheriting_identity(self):
        original, _ = self.retired_managed_node()
        another = self.managed_node('e', 'E', machine_fingerprint='b'*64)
        self.change_node('commit-add', another, 'c'*32)
        with self.store.db() as db:
            values = {r['node_id']: (r['state'], json.loads(r['value'])) for r in db.execute("SELECT * FROM pool_nodes WHERE node_id IN ('d','e')")}
        self.assertEqual(values['d'][0], 'retired')
        self.assertEqual(values['d'][1]['machine_fingerprint'], 'a'*64)
        self.assertEqual(values['e'][1]['machine_fingerprint'], 'b'*64)
        self.assertEqual(values['e'][1]['generation'], 1)
        self.assertIsNone(values['e'][1]['previous_retirement_operation_id'])
        with self.assertRaises(ControlError):
            self.change_node('commit-add', {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}, 'd'*32)

    def test_rejoin_failed_transaction_restores_retired_database_and_memory(self):
        original, _ = self.retired_managed_node()
        def fail_after_sync(db):
            if 'D' in self.queue.nodes: raise RuntimeError('injected rejoin commit failure')
        self.store.transaction_hooks.append(fail_after_sync)
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        with self.assertRaises(RuntimeError): self.change_node('commit-add', renewed, 'c'*32)
        self.store.transaction_hooks.remove(fail_after_sync)
        self.assertNotIn('D', self.queue.nodes)
        with self.store.db() as db:
            row = db.execute("SELECT state,operation_id FROM pool_nodes WHERE node_id='d'").fetchone()
            self.assertEqual(tuple(row), ('retired', 'b'*32))

    def test_stale_form_cannot_enqueue_after_drain(self):
        validated, proceed = threading.Event(), threading.Event()
        original = self.queue.reservation_resources
        count = 0
        def paused(data):
            nonlocal count
            result = original(data); count += 1
            if count == 1:
                validated.set()
                if not proceed.wait(5): raise RuntimeError('race test timed out')
            return result
        self.queue.reservation_resources = paused
        errors = []
        def enqueue():
            try:
                self.queue.enqueue(self.user, {'notifications_ready': True, 'machine': 'C', 'cards': 8, 'requested_seconds': 300, 'purpose': 'race'})
            except Exception as error: errors.append(error)
        thread = threading.Thread(target=enqueue); thread.start()
        self.assertTrue(validated.wait(5))
        self.operation('drain-retire'); proceed.set(); thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ControlError)
        with self.store.db() as db: self.assertEqual(db.execute('SELECT count(*) FROM unified_tasks').fetchone()[0], 0)

    def test_add_updates_existing_dashboard_targets_and_rejects_foreign_metrics(self):
        path = self.root / 'overview.json'
        path.write_text(json.dumps({'panels': [{'title': 'existing','datasource':{'type':'prometheus','uid':'k31-pool-prometheus'},'targets':[{'expr':'original_query'}]},{'title':'custom','datasource':{'type':'prometheus','uid':'custom-source'}}], 'templating': {'list': [{'name': 'node', 'type': 'custom'}]}}))
        self.catalog.settings['dashboard_path'] = str(path)
        node = {'name': 'D', 'cards_per_node': 8, 'target': {'host': 'node.example', 'ssh_port': 22}, 'collection': {'status': 'unavailable', 'reason': 'missing NPU', 'targets': {'processes': 'other.example:18083'}}}
        with self.assertRaises(ControlError): self.operation('commit-add', 'd', **node)
        self.assertNotIn('D', self.queue.nodes)
        node['collection']['targets']['processes'] = 'node.example:18083'
        self.operation('commit-add', 'd', **node)
        self.operation('check-add', 'd', **node)  # resumed backend can reconcile a committed directory
        self.operation('commit-add', 'd', **node)
        self.assertIn('D', self.queue.nodes)
        target = json.loads((self.root / 'targets/processes.json').read_text())[0]
        self.assertEqual(target['labels']['node'], 'D')
        self.assertEqual(json.loads(path.read_text())['panels'][0]['title'], 'existing')
        self.assertEqual(json.loads(path.read_text())['panels'][0]['datasource']['uid'],'prometheus')
        self.assertEqual(json.loads(path.read_text())['panels'][0]['targets'][0]['expr'],'original_query')
        self.assertEqual(json.loads(path.read_text())['panels'][1]['datasource']['uid'],'custom-source')
        self.assertEqual(json.loads(path.read_text())['templating']['list'][0]['query'], 'A,B,C,D')


class BoundaryTests(Fixture, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.setup_directory()
        # install() creates/reuses the same catalog and the app's real transaction objects.
        app = web.Application()
        app['queue_store'] = self.store; app['unified_queue'] = self.queue; app['queue_monitor'] = None
        install(app, self.config)
        self.client = TestClient(TestServer(app)); await self.client.start_server()

    async def asyncTearDown(self):
        await self.client.close(); self.temporary.cleanup()

    async def test_service_mutation_requires_cluster_hmac_and_rejects_replay(self):
        payload = {'action': 'drain-retire', 'operation_id': '1'*32, 'node': {'node_id': 'c'}}
        response = await self.client.post('/a5-nodes/internal', json=payload)
        self.assertEqual(response.status, 403)
        response = await self.client.post('/a5-nodes/internal', json=payload, headers={'X-RP-Node-Management': 'b'*64})
        self.assertEqual(response.status, 403)
        raw = json.dumps(payload,separators=(',',':')).encode()
        stamp, nonce = str(int(time.time())), '2'*32
        message = '\n'.join(('rp-node-v1','test-cluster',stamp,nonce,'POST','/a5-nodes/internal',hashlib.sha256(raw).hexdigest()))
        headers = {'Content-Type':'application/json','X-RP-Cluster':'test-cluster','X-RP-Timestamp':stamp,'X-RP-Nonce':nonce,'X-RP-Signature':hmac.new(('a'*64).encode(),message.encode(),hashlib.sha256).hexdigest()}
        stale_stamp = str(int(stamp)-120)
        stale_message = '\n'.join(('rp-node-v1','test-cluster',stale_stamp,nonce,'POST','/a5-nodes/internal',hashlib.sha256(raw).hexdigest()))
        for changes in [{'X-RP-Cluster':'wrong-cluster'},{'X-RP-Timestamp':stale_stamp,'X-RP-Signature':hmac.new(('a'*64).encode(),stale_message.encode(),hashlib.sha256).hexdigest()},{'X-RP-Signature':'b'*64}]:
            response = await self.client.post('/a5-nodes/internal',data=raw,headers={**headers,**changes})
            self.assertEqual(response.status,403)
        changed = raw.replace(b'"c"',b'"b"')
        response = await self.client.post('/a5-nodes/internal', data=changed, headers=headers)
        self.assertEqual(response.status,403)
        response = await self.client.post('/a5-nodes/internal', data=raw, headers=headers)
        self.assertEqual(response.status, 200)
        response_body = await response.read()
        proof='\n'.join(('rp-node-response-v1','test-cluster',nonce,'200',hashlib.sha256(response_body).hexdigest()))
        self.assertEqual(response.headers['X-RP-Response-Signature'],hmac.new(('a'*64).encode(),proof.encode(),hashlib.sha256).hexdigest())
        self.assertNotIn('C', self.queue.nodes)
        response = await self.client.post('/a5-nodes/internal', data=raw, headers=headers)
        self.assertEqual(response.status,409)
        denied = json.dumps({'action':'check-retire','operation_id':'3'*32,'node':{'node_id':'b'}},separators=(',',':')).encode()
        denied_nonce = '3'*32
        denied_message='\n'.join(('rp-node-v1','test-cluster',stamp,denied_nonce,'POST','/a5-nodes/internal',hashlib.sha256(denied).hexdigest()))
        denied_headers={**headers,'X-RP-Nonce':denied_nonce,'X-RP-Signature':hmac.new(('a'*64).encode(),denied_message.encode(),hashlib.sha256).hexdigest()}
        response = await self.client.post('/a5-nodes/internal',data=denied,headers=denied_headers)
        self.assertEqual(response.status,409)
        denied_body=await response.read()
        denied_proof='\n'.join(('rp-node-response-v1','test-cluster',denied_nonce,'409',hashlib.sha256(denied_body).hexdigest()))
        self.assertEqual(response.headers['X-RP-Response-Signature'],hmac.new(('a'*64).encode(),denied_proof.encode(),hashlib.sha256).hexdigest())

    async def test_status_rechecks_server_role_instead_of_trusting_browser(self):
        backend = web.Application()
        async def identity(request):
            data = await request.json()
            return web.json_response({'profile': {'role': 'key_admin' if data.get('session') == 'admin' else 'viewer'}})
        backend.router.add_post('/client/state', identity)
        server = TestServer(backend); await server.start_server()
        self.config['task_queue']['ssh_key_source_url'] = str(server.make_url('')).rstrip('/')
        self.config['task_queue']['prometheus_url'] = 'http://127.0.0.1:1'
        try:
            async with ClientSession() as session:
                self.client.server.app['http'] = session
                response = await self.client.post('/a5-nodes/status', json={'session': 'viewer'})
                self.assertEqual(response.status, 403)
                response = await self.client.post('/a5-nodes/status', json={'session': 'admin'})
                self.assertEqual(response.status, 200)
                self.assertEqual((await response.json())['monitoring']['status'], 'unavailable')
        finally: await server.close()

    async def test_authenticated_old_incarnation_callback_is_rejected_with_fresh_nonce(self):
        sequence = 0
        async def change(action, operation, node, expected=200):
            nonlocal sequence
            sequence += 1
            payload = {'action': action, 'operation_id': operation, 'node': node}
            raw = json.dumps(payload, separators=(',', ':')).encode()
            stamp, nonce = str(int(time.time())), '%032x' % sequence
            proof = '\n'.join(('rp-node-v1', 'test-cluster', stamp, nonce, 'POST', '/a5-nodes/internal', hashlib.sha256(raw).hexdigest()))
            headers = {'Content-Type': 'application/json', 'X-RP-Cluster': 'test-cluster',
                       'X-RP-Timestamp': stamp, 'X-RP-Nonce': nonce,
                       'X-RP-Signature': hmac.new(('a'*64).encode(), proof.encode(), hashlib.sha256).hexdigest()}
            response = await self.client.post('/a5-nodes/internal', data=raw, headers=headers)
            self.assertEqual(response.status, expected)
            body = await response.read()
            signed_reply = '\n'.join(('rp-node-response-v1', 'test-cluster', nonce, str(expected), hashlib.sha256(body).hexdigest()))
            self.assertEqual(response.headers['X-RP-Response-Signature'], hmac.new(('a'*64).encode(), signed_reply.encode(), hashlib.sha256).hexdigest())
            return json.loads(body)
        original = self.managed_node()
        await change('commit-add', 'a'*32, original)
        retired = {**original, 'operation_id': 'a'*32}
        await change('drain-retire', 'b'*32, retired)
        await change('commit-retire', 'b'*32, retired)
        renewed = {**original, 'generation': 2, 'previous_retirement_operation_id': 'b'*32}
        await change('check-add', 'c'*32, renewed)
        await change('commit-add', 'c'*32, renewed)
        for action in ('check-retire', 'drain-retire', 'commit-retire', 'abort-retire'):
            result = await change(action, 'b'*32, retired, 409)
            self.assertIn('重新纳管', result['error'])
        await change('commit-add', 'a'*32, original, 409)
        with self.store.db() as db:
            row = db.execute("SELECT state,value FROM pool_nodes WHERE node_id='d'").fetchone()
            self.assertEqual(row['state'], 'active')
            self.assertEqual(json.loads(row['value'])['generation'], 2)


if __name__ == '__main__': unittest.main()
