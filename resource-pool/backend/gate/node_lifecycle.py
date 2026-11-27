"""Administrator-approved node deployment and complete, resumable retirement."""
import copy
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
from . import approval, legacy_console, legacy_policy, node_transport
from .core import Error, Store, check, encode, identifier, load, save, sha, url_base

STATE = 'node-lifecycle:v1'
TERMINAL = ('succeeded', 'failed', 'partial', 'awaiting-input')
SETTLED = ('succeeded', 'failed', 'cancelled')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Error(502, 'frontend_contract_redirect_rejected')


class Lifecycle:
    def __init__(self, config, store, authority):
        self.config, self.store, self.authority = config, store, authority
        self.lock = threading.RLock()
        self.threads = {}
        with store.tx() as db:
            state = self.read(db)
            for operation in state['operations'].values():
                if operation['status'] in ('pending', 'running'):
                    operation.update(status='awaiting-input', error='manager_restarted_reconcile_before_retry')
            self.write(db, state)

    def read(self, db):
        value = self.store.get(db, STATE) or {'operations': {}, 'probes': {}, 'all_pool_rule_ids': []}
        value.setdefault('prepared', {})
        return value

    def write(self, db, value):
        self.store.put(db, STATE, value)

    @staticmethod
    def eligible(entry):
        return (entry.get('enabled') and not entry.get('simulation')
                and (entry.get('expires_at') is None or entry['expires_at'] > time.time()))

    def state_binding(self, db):
        """Bind approvals to authority/membership, not renewed SSH observations."""
        fields = ('node_id', 'name', 'cards_per_node', 'target', 'generation',
                  'previous_retirement_operation_id', 'machine_fingerprint',
                  'installation_id', 'install_root', 'key_sync', 'collector_spec',
                  'operation_id', 'retirement_operation_id', 'lifecycle', 'provider',
                  'allow_test_process', 'credential_key_id', 'mesh_rule_id', 'mesh_fingerprint')
        nodes = []
        for row in db.execute('SELECT id,value FROM nodes ORDER BY id'):
            value = json.loads(row[1]); meta = value.get('management') or {}
            nodes.append({'id': row[0], 'frontend_enabled': value.get('frontend_enabled'),
                          'ssh_endpoints': value.get('ssh_endpoints'),
                          'management': {k: meta[k] for k in fields if k in meta}})
        return sha({'version': 1, 'nodes': nodes,
                    'authorization': {k: self.store.get(db, k) for k in
                        ('policy', 'node-policies', 'ssh-keys', 'password-ips', 'principals')},
                    'credentials': [list(row) for row in db.execute('SELECT * FROM credentials ORDER BY key_id')],
                    'all_pool_rule_ids': sorted(self.read(db)['all_pool_rule_ids']),
                    'settings': self.config.get('node_management'),
                    'platform_scopes': [{k: p.get(k) for k in ('platform_id', 'stream_id', 'enabled', 'node_ids')}
                        for p in (json.loads(row[0]) for row in db.execute('SELECT value FROM platforms ORDER BY id'))]})

    @staticmethod
    def generation(node):
        value = node.get('generation', 1)
        check(type(value) is int and value >= 1, 409, 'invalid_node_generation')
        return value

    @staticmethod
    def endpoint(node):
        target = node.get('target') or {}
        host = target.get('host')
        if not host: return None
        try: host = str(ipaddress.ip_address(host))
        except ValueError: host = host.lower().rstrip('.')
        return host, target.get('ssh_port', 22)

    def endpoint_available(self, db, node):
        endpoint = self.endpoint(node)
        for row in db.execute('SELECT id,value FROM nodes'):
            value = json.loads(row[1]); meta = value.get('management', {})
            if row[0] == node['node_id'] or meta.get('lifecycle') == 'retired': continue
            check(not meta.get('machine_fingerprint') or meta['machine_fingerprint'] != node.get('machine_fingerprint'),
                  409, 'machine_already_managed')
            endpoints = [self.endpoint(meta)]
            if not meta.get('target'):
                endpoints += [self.endpoint({'target': {'host': e['address'], 'ssh_port': e['port']}})
                              for e in value.get('ssh_endpoints', [])]
            check(endpoint is None or endpoint not in endpoints, 409, 'ssh_endpoint_already_managed')

    def completed_retirement(self, db, node_id, meta, exclude=None):
        state = self.read(db)
        candidates = []
        for operation in state['operations'].values():
            plan = operation['plan']; previous = plan['node']
            related = previous['node_id'] == node_id or previous.get('machine_fingerprint') == meta.get('machine_fingerprint')
            if related and operation['operation_id'] != exclude:
                check(operation['status'] in SETTLED, 409, 'previous_node_operation_not_settled')
            if (plan['action'] == 'retire' and previous['node_id'] == node_id
                    and previous.get('machine_fingerprint') == meta.get('machine_fingerprint')
                    and previous.get('operation_id') == meta.get('operation_id')
                    and self.generation(previous) == self.generation(meta)
                    and operation['status'] == 'succeeded'
                    and operation.get('steps', {}).get('release', {}).get('status') == 'released'
                    and operation.get('steps', {}).get('retired', {}).get('status') == 'retired'):
                candidates.append(operation)
        check(candidates, 409, 'previous_retirement_not_complete')
        selected = max(candidates, key=lambda op: op['created_at'])
        if meta.get('retirement_operation_id'):
            check(meta['retirement_operation_id'] == selected['operation_id'], 409, 'retirement_generation_mismatch')
        return selected['operation_id']

    def validate_generation(self, db, plan, *, allow_unregistered=False):
        node = plan['node']; expected = self.generation(node)
        row = db.execute('SELECT value FROM nodes WHERE id=?', (node['node_id'],)).fetchone()
        check(node['node_id'] != self.config.get('node_id'), 409, 'management_or_frontend_node_is_protected')
        if not row:
            check(plan['action'] == 'add' and allow_unregistered and expected == 1
                  and node.get('previous_retirement_operation_id') is None, 409, 'node_generation_changed')
            self.endpoint_available(db, node)
            return None
        value = json.loads(row[0]); meta = value.get('management') or {}
        check(not value.get('frontend_enabled'), 409, 'management_or_frontend_node_is_protected')
        same_machine = meta.get('machine_fingerprint') == node.get('machine_fingerprint')
        same_generation = self.generation(meta) == expected
        if plan['action'] == 'add':
            if same_machine and same_generation and meta.get('operation_id') == plan['operation_id']:
                check(meta.get('lifecycle') in ('pending', 'active'), 409, 'node_generation_changed')
                check(node.get('previous_retirement_operation_id') == meta.get('previous_retirement_operation_id'),
                      409, 'node_generation_changed')
            else:
                check(allow_unregistered and meta.get('lifecycle') == 'retired', 409, 'node_id_already_used')
                check(same_machine, 409, 'retired_node_belongs_to_another_machine')
                check(expected == self.generation(meta) + 1, 409, 'node_generation_changed')
                previous = self.completed_retirement(db, node['node_id'], meta, exclude=plan['operation_id'])
                check(node.get('previous_retirement_operation_id') == previous, 409, 'node_generation_changed')
            self.endpoint_available(db, node)
        else:
            check(same_machine and same_generation and node.get('operation_id') == meta.get('operation_id'),
                  409, 'node_generation_changed')
            check(not node.get('installation_id') or node['installation_id'] == meta.get('installation_id'),
                  409, 'node_generation_changed')
            if plan['action'] == 'recover':
                check(meta.get('lifecycle') == 'active' and node.get('installation_id'), 409, 'only_managed_active_worker_can_recover')
                credentials = db.execute("SELECT key_id FROM credentials WHERE role='node' AND subject=? AND enabled=1", (node['node_id'],)).fetchall()
                check(len(credentials) == 1 and credentials[0][0] == node.get('credential_key_id'),
                      409, 'recovery_credential_changed')
                return value
            if meta.get('lifecycle') == 'retired':
                check(meta.get('retirement_operation_id') == plan['operation_id'], 409, 'node_generation_changed')
            if meta.get('retiring_operation_id'):
                check(meta['retiring_operation_id'] == plan['operation_id'], 409, 'node_retirement_operation_changed')
        return value

    def settings(self):
        value = self.config.get('node_management')
        check(isinstance(value, dict) and value.get('frontend_url') and value.get('frontend_token'),
              503, 'node_management_not_configured')
        manager = urllib.parse.urlsplit(value.get('manager_url', ''))
        check(manager.scheme == 'http' and manager.hostname and manager.hostname not in ('0.0.0.0', '::')
              and manager.port and not manager.username and manager.path in ('', '/'), 503, 'explicit_reachable_manager_url_required')
        return value

    def frontend(self, action, operation_id, node):
        settings = self.settings()
        address = urllib.parse.urlsplit(settings['frontend_url'])
        check(address.scheme in ('http', 'https') and address.hostname and address.port
              and address.path == '/a5-nodes/internal' and not address.username and not address.query and not address.fragment,
              503, 'explicit_frontend_contract_url_required')
        token = settings['frontend_token']
        check(isinstance(token, str) and 32 <= len(token) <= 256, 503, 'frontend_contract_token_required')
        raw = encode({'action': action, 'operation_id': operation_id, 'node': node})
        stamp, nonce, cluster = str(int(time.time())), secrets.token_hex(16), self.config['instance_id']
        material = '\n'.join(('rp-node-v1', cluster, stamp, nonce, 'POST', address.path, hashlib.sha256(raw).hexdigest()))
        signature = hmac.new(token.encode(), material.encode(), hashlib.sha256).hexdigest()
        request = urllib.request.Request(settings['frontend_url'], data=raw,
                  headers={'Content-Type': 'application/json', 'X-RP-Cluster': cluster, 'X-RP-Timestamp': stamp,
                           'X-RP-Nonce': nonce, 'X-RP-Signature': signature}, method='POST')
        def authenticated_response(body, status, headers):
            check(len(body) <= 65536, 502, 'frontend_contract_response_too_large')
            material = '\n'.join(('rp-node-response-v1', cluster, nonce, str(status), hashlib.sha256(body).hexdigest()))
            expected = hmac.new(token.encode(), material.encode(), hashlib.sha256).hexdigest()
            check(hmac.compare_digest(expected, headers.get('X-RP-Response-Signature', '')),
                  502, 'frontend_contract_response_authentication_failed')
            return json.loads(body)
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()).open(request, timeout=20) as response:
                response_body = response.read(65537)
                result = authenticated_response(response_body, response.status, response.headers)
        except urllib.error.HTTPError as exc:
            result = authenticated_response(exc.read(65537), exc.code, exc.headers)
            error = result.get('error', 'frontend_node_operation_blocked')
            check(isinstance(error, str) and 1 <= len(error) <= 300, 502, 'invalid_frontend_error')
            failure = Error(exc.code, error)
            if isinstance(result.get('blockers'), list): failure.details = {'blockers': result['blockers'][:100]}
            raise failure
        except (OSError, ValueError, urllib.error.URLError):
            raise Error(503, 'trusted_frontend_contract_unavailable')
        check(isinstance(result, dict) and result.get('status') in ('checked', 'applied', 'draining', 'aborted'),
              502, 'invalid_frontend_contract_reply')
        return result

    def state(self):
        with self.store.tx() as db:
            state = self.read(db)
            rows = []
            for row in db.execute('SELECT id,value FROM nodes ORDER BY id'):
                node = json.loads(row[1])
                meta = node.get('management', {})
                if meta.get('lifecycle') == 'retired':
                    meta['collection'] = {**meta.get('collection', {}), 'status': 'retired',
                                          'reason': '已退管，本池采集器已停止；历史监控数据保留'}
                receipt = node.get('receipt') or {}
                rows.append({'node_id': row[0], 'name': meta.get('name', row[0]),
                             'lifecycle': meta.get('lifecycle', 'existing'),
                             'protected': row[0] == self.config.get('node_id') or bool(node.get('frontend_enabled')),
                             'online': meta.get('lifecycle') != 'retired' and time.time() - receipt.get('received_at', 0) < 30,
                             'receipt': receipt, 'execution': node.get('execution'), **meta})
            operations = []
            for op in sorted(state['operations'].values(), key=lambda o: o['created_at'], reverse=True)[:50]:
                operations.append({k: copy.deepcopy(v) for k, v in op.items() if k != 'authorization'})
            canonical = self.store.get(db, 'console:canonical') or {'entries': []}
            return {'nodes': rows, 'operations': operations, 'all_pool_rule_ids': state['all_pool_rule_ids'],
                    'entries': canonical['entries'], 'revision': self.store.get(db, 'revision')}

    def probe(self, value, connection):
        self.settings()
        value = node_transport.target(value)
        key = node_transport.host_key(value)
        if not value.get('host_key_fingerprint'):
            return {'status': 'host_key_confirmation_required', 'target': value,
                    'host_key_fingerprint': key['fingerprint']}
        result = node_transport.call(self.config, value, 'probe', connection=connection)
        check(re.fullmatch(r'[a-f0-9]{64}', result.get('machine_fingerprint', '')), 502, 'invalid_machine_fingerprint')
        probe_id = secrets.token_hex(16)
        with self.store.tx() as db:
            state = self.read(db)
            state['probes'] = {k: p for k, p in state['probes'].items() if p['expires_at'] > time.time()}
            check(len(state['probes']) < 64, 429, 'too_many_node_probes')
            state['probes'][probe_id] = {'target': value, 'machine': result, 'expires_at': time.time() + 600}
            self.write(db, state)
        return {'status': 'probed', 'probe_id': probe_id, 'target': value, 'machine': result,
                'host_key_fingerprint': key['fingerprint'], 'ownership': result['ownership']}

    def prepare(self, change, principal):
        settings = self.settings()
        check(isinstance(change, dict) and change.get('action') in ('add', 'retire', 'recover', 'retry'), code='invalid_node_change')
        check(set(change) <= {'action', 'request_id', 'node_id', 'name', 'target', 'probe_id',
                              'cards_per_node', 'operation_id', 'all_pool_rule_ids'}, code='invalid_node_change_fields')
        request_id = change.get('request_id')
        check(isinstance(request_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{8,80}', request_id), code='invalid_idempotency_key')
        with self.store.tx() as db:
            state = self.read(db)
            canonical = self.store.get(db, 'console:canonical')
            for existing in state['operations'].values():
                if existing['plan']['request_id'] != request_id: continue
                check(existing['actor'] == principal['id'], 409, 'idempotency_key_owned_by_another_administrator')
                expected_action = existing['plan']['action']
                check(change['action'] == expected_action and change.get('node_id') == existing['plan']['node']['node_id'],
                      409, 'idempotency_key_used_with_different_plan')
                if change['action'] == 'add':
                    for field in ('name', 'cards_per_node', 'target'):
                        if field in change:
                            check(change[field] == existing['plan']['node'][field], 409, 'idempotency_key_used_with_different_plan')
                return {'message': encode(existing['authorization']['request']).decode(),
                        'fingerprint': principal['fingerprint'], 'plan': existing['plan'],
                        'already_accepted': True, 'operation_id': existing['operation_id']}
            if change['action'] == 'retry':
                op = state['operations'].get(change.get('operation_id'))
                check(op and op['status'] in ('failed', 'partial', 'awaiting-input'), 409, 'operation_not_retryable')
                plan = copy.deepcopy(op['plan'])
                self.validate_generation(db, plan, allow_unregistered=True)
                plan.update(request_id=request_id, attempt=op['attempt'] + 1,
                            base_revision=self.store.get(db, 'revision'), canonical_digest=sha(canonical))
            elif change['action'] == 'add':
                node_id = identifier(change.get('node_id', ''))
                old_row = db.execute('SELECT value FROM nodes WHERE id=?', (node_id,)).fetchone()
                p = state['probes'].get(change.get('probe_id'))
                check(p and p['expires_at'] > time.time(), 409, 'node_probe_expired')
                if change.get('target'): check(node_transport.target(change['target']) == p['target'], 409, 'probe_target_changed')
                machine = p['machine']
                check(not machine['ownership']['roles'] and not machine.get('legacy_backend'), 409, 'target_already_owned_or_requires_migration')
                from .machine_ownership import machine_fingerprint
                check(machine['machine_fingerprint'] != machine_fingerprint(), 409, 'manager_machine_cannot_be_worker')
                generation, previous_retirement = 1, None
                if old_row:
                    old_value = json.loads(old_row[0]); old_meta = old_value.get('management') or {}
                    check(node_id != self.config.get('node_id') and not old_value.get('frontend_enabled'),
                          409, 'management_or_frontend_node_is_protected')
                    check(old_meta.get('lifecycle') == 'retired', 409, 'node_id_already_used')
                    check(old_meta.get('machine_fingerprint') == machine['machine_fingerprint'],
                          409, 'retired_node_belongs_to_another_machine')
                    previous_retirement = self.completed_retirement(db, node_id, old_meta)
                    generation = self.generation(old_meta) + 1
                name, cards = change.get('name', node_id), change.get('cards_per_node', 8)
                check(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,40}', name) and cards in (8, 16), code='invalid_node_name_or_cards')
                for row in db.execute('SELECT value FROM nodes'):
                    old = json.loads(row[0]).get('management', {})
                    check(old.get('machine_fingerprint') != machine['machine_fingerprint']
                          or old.get('lifecycle') == 'retired', 409, 'machine_already_managed')
                    check(old.get('name') != name or old.get('lifecycle') == 'retired', 409, 'node_name_already_exists')
                node = {'node_id': node_id, 'name': name, 'cards_per_node': cards, 'target': p['target'],
                        'generation': generation, 'previous_retirement_operation_id': previous_retirement,
                        'machine_fingerprint': machine['machine_fingerprint'],
                        'install_root': settings.get('worker_prefix', '/opt/resource-pool-worker'),
                        'key_sync': copy.deepcopy(settings.get('worker_key_sync', {})),
                        'collector_spec': {'host': p['target']['host'],
                            'process_port': settings.get('process_port', 18083), 'npu_port': settings.get('npu_port', 18082),
                            'node_port': settings.get('node_port', 18081), 'provider': settings.get('service_provider', 'systemd'),
                            'allow_test_process': settings.get('allow_test_process') is True}}
                self.endpoint_available(db, node)
                known = {e['rule_id'] for e in canonical['entries']}
                # Old clients may still send a selection. Scope is determined by
                # the authoritative pool whitelist, never by those checkboxes.
                check(set(change.get('all_pool_rule_ids', [])) <= known, code='unknown_all_pool_rule')
                rules = sorted(e['rule_id'] for e in canonical['entries'] if self.eligible(e))
                plan = {'version': 1, 'operation_id': secrets.token_hex(16), 'request_id': request_id,
                        'action': 'add', 'attempt': 1, 'node': node, 'all_pool_rule_ids': rules,
                        'initial_policy': {'mode': 'observe', 'session_cleanup': 'none', 'ssh_key_sync': 'managed'},
                        'base_revision': self.store.get(db, 'revision'), 'canonical_digest': sha(canonical),
                        'provider': settings.get('service_provider', 'systemd'),
                        'allow_test_process': settings.get('allow_test_process') is True,
                        'bundle_sha256': hashlib.sha256(node_transport.bundle(self.config).encode()).hexdigest()}
                plan.update(pool_whitelist_version=1,
                    password_rule_ids=sorted(e['rule_id'] for e in self.store.get(db, 'password-ips')['entries'] if self.eligible(e)),
                    platform_ids=sorted(row[0] for row in db.execute('SELECT id,value FROM platforms') if json.loads(row[1])['enabled']))
            else:
                row = db.execute('SELECT value FROM nodes WHERE id=?', (change.get('node_id'),)).fetchone()
                check(row, 404, 'node_not_found')
                value = json.loads(row[0]); node = value.get('management')
                check(change['node_id'] != self.config.get('node_id') and not value.get('frontend_enabled'),
                      409, 'management_or_frontend_node_is_protected')
                check(node and node.get('lifecycle') == 'active', 409,
                      'only_managed_active_worker_can_recover' if change['action'] == 'recover' else 'only_managed_active_worker_can_retire')
                if change['action'] == 'retire':
                    check(time.time() - (value.get('receipt') or {}).get('received_at', 0) < 30, 409, 'offline_node_cannot_retire')
                node = {**node, 'generation': self.generation(node)}
                if change['action'] == 'recover':
                    credentials = db.execute("SELECT key_id FROM credentials WHERE role='node' AND subject=? AND enabled=1", (change['node_id'],)).fetchall()
                    check(len(credentials) == 1 and node.get('installation_id'), 409, 'recovery_credential_unavailable')
                    node['credential_key_id'] = credentials[0][0]
                plan = {'version': 1, 'operation_id': secrets.token_hex(16), 'request_id': request_id,
                        'action': change['action'], 'attempt': 1, 'node': copy.deepcopy(node),
                        'all_pool_rule_ids': state['all_pool_rule_ids'], 'base_revision': self.store.get(db, 'revision'),
                        'canonical_digest': sha(canonical), 'provider': node['provider'],
                        'allow_test_process': node.get('allow_test_process', False),
                        'bundle_sha256': hashlib.sha256(node_transport.bundle(self.config).encode()).hexdigest()}
            plan['state_binding'] = self.state_binding(db)
        if plan['action'] != 'recover': self.frontend('check-' + plan['action'], plan['operation_id'], plan['node'])
        req = approval.prepare(self.config, {'arguments': {'command': 'node-lifecycle', 'action': 'apply', 'plan': plan}, 'inputs': {}})
        with self.store.tx() as db:
            state = self.read(db)
            state['prepared'] = {k: v for k, v in state['prepared'].items() if v['expires_at'] > time.time()}
            check(len(state['prepared']) < 64, 429, 'too_many_prepared_node_operations')
            state['prepared'][req['nonce']] = {'request_digest': sha(req), 'expires_at': req['expires_at']}
            self.write(db, state)
        return {'message': encode(req).decode(), 'fingerprint': principal['fingerprint'], 'plan': plan}

    def apply(self, envelope, principal, connection=None):
        check(isinstance(envelope, dict) and envelope.get('fingerprint') == principal['fingerprint'], 403, 'signer_session_mismatch')
        req = envelope.get('request', {})
        args = req.get('arguments', {})
        check(set(args) == {'command', 'action', 'plan'} and args['command'] == 'node-lifecycle'
              and args['action'] == 'apply' and req.get('inputs') == {}, code='invalid_node_authorization')
        plan = args['plan']
        check(isinstance(plan, dict) and plan.get('version') == 1 and plan.get('action') in ('add', 'retire', 'recover')
              and re.fullmatch(r'[a-f0-9]{32}', plan.get('operation_id', '')), code='invalid_node_plan')
        connection = connection or {}
        check(isinstance(connection, dict) and set(connection) <= {'password'}, code='invalid_connection_fields')
        content = {'arguments': args, 'inputs': {}}
        with self.lock, self.store.tx() as db:
            state = self.read(db)
            existing = state['operations'].get(plan['operation_id'])
            if existing and existing.get('request_digest') == sha(req) and existing['actor'] == principal['id']:
                return {'operation_id': existing['operation_id'], 'status': existing['status'], 'already_accepted': True}
            prepared = state['prepared'].get(req.get('nonce'))
            check(prepared and prepared['request_digest'] == sha(req) and prepared['expires_at'] >= time.time(),
                  409, 'node_plan_not_prepared_or_changed')
            binding_matches = (plan['state_binding'] == self.state_binding(db) if 'state_binding' in plan
                               else plan['base_revision'] == self.store.get(db, 'revision'))
            check(binding_matches
                  and plan['canonical_digest'] == sha(self.store.get(db, 'console:canonical')), 409, 'node_plan_state_changed_prepare_again')
            check(plan['bundle_sha256'] == hashlib.sha256(node_transport.bundle(self.config).encode()).hexdigest(),
                  409, 'node_deployment_source_changed_prepare_again')
            self.validate_generation(db, plan, allow_unregistered=True)
            for op in state['operations'].values():
                if op['operation_id'] == plan['operation_id']: continue
                check(op['plan']['node']['machine_fingerprint'] != plan['node']['machine_fingerprint']
                      or op['status'] in TERMINAL, 409, 'node_operation_already_running')
                check(op['plan']['request_id'] != plan['request_id'], 409, 'idempotency_key_used_with_different_plan')
            if existing:
                check(existing['status'] in ('failed', 'partial', 'awaiting-input') and plan['attempt'] == existing['attempt'] + 1,
                      409, 'operation_not_retryable')
                immutable = ('action', 'node', 'all_pool_rule_ids', 'provider', 'allow_test_process', 'bundle_sha256')
                check(all(plan[k] == existing['plan'][k] for k in immutable), 409, 'retry_plan_changed')
                check(all(plan.get(k) == existing['plan'].get(k) for k in
                    ('pool_whitelist_version', 'password_rule_ids', 'platform_ids')), 409, 'retry_plan_changed')
                check(plan.get('initial_policy') == existing['plan'].get('initial_policy'), 409, 'retry_plan_changed')
            else:
                check(plan['attempt'] == 1, code='invalid_operation_attempt')
            approval.consume(self.config, content, envelope)
            state['prepared'].pop(req['nonce'], None)
            op = existing or {'operation_id': plan['operation_id'], 'actor': principal['id'],
                              'created_at': time.time(), 'steps': {}}
            op.update(plan=copy.deepcopy(plan), request_digest=sha(req), authorization=envelope, attempt=plan['attempt'],
                      status='pending', error=None, updated_at=int(time.time()))
            state['operations'][op['operation_id']] = op
            check(len(state['operations']) <= 512, 507, 'node_operation_history_capacity_reached')
            self.write(db, state)
            self.store.event(db, 'node_operation_queued', {'operation_id': op['operation_id'], 'actor': principal['id'], 'plan': plan})
        # Never capture a password in a durable closure/object; this worker owns it only while running.
        thread = threading.Thread(target=self.run, args=(op['operation_id'], connection), daemon=True)
        self.threads[op['operation_id']] = thread; thread.start()
        return {'operation_id': op['operation_id'], 'status': 'pending'}

    def update(self, operation_id, **fields):
        with self.store.tx() as db:
            state = self.read(db); state['operations'][operation_id].update(fields, updated_at=int(time.time()))
            self.write(db, state)

    def step(self, operation_id, name, function):
        with self.store.tx() as db:
            op = self.read(db)['operations'][operation_id]
            self.validate_generation(db, op['plan'], allow_unregistered=True)
            if name in op['steps']: return op['steps'][name]
            registry = self.store.get(db, 'principals')['principals']
            check(any(p['id'] == op['actor'] and p['enabled'] and p['role'] == 'key_admin' for p in registry),
                  403, 'operation_administrator_no_longer_authorized')
        self.update(operation_id, current_step=name)
        result = function()
        with self.store.tx() as db:
            state = self.read(db); state['operations'][operation_id]['steps'][name] = result
            self.write(db, state)
        return result

    def register(self, plan):
        node = plan['node']; node_id = node['node_id']
        settings = self.settings()
        manager_url = url_base(settings['manager_url'])
        policy = plan['initial_policy']
        check(isinstance(policy, dict) and set(policy) == {'mode', 'session_cleanup', 'ssh_key_sync'}
              and policy['mode'] == 'observe' and policy['session_cleanup'] == 'none'
              and policy['ssh_key_sync'] in ('off', 'managed'), 409, 'invalid_worker_initial_policy')
        with self.store.tx() as db:
            self.validate_generation(db, plan, allow_unregistered=True)
            row = db.execute('SELECT value FROM nodes WHERE id=?', (node_id,)).fetchone()
            previous = json.loads(row[0]) if row else None
            if not previous or previous.get('management', {}).get('lifecycle') == 'retired':
                meta = {**node, 'lifecycle': 'pending', 'operation_id': plan['operation_id'],
                        'enrollment_operation_id': plan['operation_id'],
                        'provider': plan['provider'], 'allow_test_process': plan['allow_test_process']}
                from .bootstrap import endpoint
                import socket
                try: ssh_address = str(ipaddress.ip_address(node['target']['host']))
                except ValueError: ssh_address = socket.gethostbyname(node['target']['host'])
                value = {'frontend_enabled': False, 'receipt': None, 'management': meta,
                         'ssh_endpoints': [endpoint(ssh_address, node['target']['ssh_port'])]}
                db.execute("UPDATE credentials SET enabled=0 WHERE role='node' AND subject=?", (node_id,))
                credential = self.store.issue(db, 'node', node_id, self.config['instance_id'], manager_url)
                meta['credential_key_id'] = credential['key_id']
                db.execute('INSERT OR REPLACE INTO nodes VALUES(?,?)', (node_id, encode(value).decode()))
                if previous:
                    self.store.event(db, 'node_reenrolled', {'operation_id': plan['operation_id'],
                        'generation': self.generation(node), 'previous': previous['management']})
                # A brand-new node has never enforced anything. Seed a local
                # disabled override in this same transaction so global enforce
                # cannot become its implicit pre-install state.
                overrides = self.store.get(db, 'node-policies') or {}
                overrides[node_id] = {'mode': 'disabled', 'ssh_key_sync': 'off', 'session_cleanup': 'none'}
                self.store.put(db, 'node-policies', overrides)
                self.store.set_policy(policy, node_id)
                self.store.bump(db)
        return {'status': 'registered'}

    def credential(self, node_id, plan=None):
        with self.store.tx() as db:
            if plan is not None: self.validate_generation(db, plan)
            row = db.execute("SELECT * FROM credentials WHERE role='node' AND subject=? AND enabled=1", (node_id,)).fetchone()
            check(row, 409, 'node_credential_unavailable')
            return {'protocol_version': 1, 'instance_id': self.config['instance_id'],
                    'manager_url': self.settings()['manager_url'], 'client_id': row['client_id'], 'key_id': row['key_id'],
                    'secret': row['secret'], 'role': 'node', 'subject': node_id}

    def grants(self, plan, remove=False, mesh=None):
        with self.authority.lock, self.store.tx() as db:
            self.validate_generation(db, plan)
            canonical = copy.deepcopy(self.store.get(db, 'console:canonical'))
            state = self.read(db)
            row = db.execute('SELECT value FROM nodes WHERE id=?', (plan['node']['node_id'],)).fetchone()
            node_value = json.loads(row[0]); meta = node_value.get('management', {})
            owned_mesh = meta.get('mesh_rule_id')
            legacy_mesh = 'host-root-key-' + plan['node']['node_id'].removeprefix('node-')
            removed_mesh = {owned_mesh, legacy_mesh} if remove else set()
            entries = []
            for entry in canonical['entries']:
                if entry['rule_id'] in removed_mesh: continue
                entry = copy.deepcopy(entry)
                if remove:
                    entry['targets'] = [t for t in entry['targets'] if t['node_id'] != plan['node']['node_id']]
                elif (plan.get('pool_whitelist_version') == 1 or entry['rule_id'] in plan['all_pool_rule_ids']) and self.eligible(entry):
                    if not any(t['node_id'] == plan['node']['node_id'] for t in entry['targets']):
                        entry['targets'].append({'node_id': plan['node']['node_id'], 'kind': 'host', 'account': 'root',
                                                 'ssh_port': plan['node']['target']['ssh_port']})
                if entry['targets']: entries.append(entry)
            if mesh is not None:
                check(plan.get('pool_whitelist_version') == 1 and not remove, 403, 'node_mesh_not_authorized')
                public, fingerprint = legacy_policy.public_key_info(mesh['public_key'])
                check(fingerprint == mesh['fingerprint'], 409, 'node_mesh_fingerprint_mismatch')
                rule_id = 'host-root-key-' + plan['node']['machine_fingerprint'][:32]
                matches = [e for e in entries if e['fingerprint'] == fingerprint]
                check(not matches or all(e['rule_id'] == rule_id for e in matches), 409, 'node_mesh_key_already_owned')
                check(not any(e['rule_id'] == rule_id and e['fingerprint'] != fingerprint for e in entries),
                      409, 'node_mesh_identity_changed')
                targets = []
                for node_id, raw in db.execute('SELECT id,value FROM nodes ORDER BY id'):
                    value = json.loads(raw); management = value.get('management') or {}
                    if management.get('lifecycle') == 'retired': continue
                    endpoints = value.get('ssh_endpoints') or []
                    port = (management.get('target') or {}).get('ssh_port') or next((e['port'] for e in endpoints if e.get('account') == 'root'), 22)
                    targets.append({'node_id': node_id, 'kind': 'host', 'account': 'root', 'ssh_port': port})
                if not matches:
                    entries.append({'rule_id': rule_id, 'fingerprint': fingerprint, 'owner': 'root@' + plan['node']['node_id'],
                        'public_key': public, 'enabled': True, 'expires_at': None, 'simulation': False, 'targets': targets})
                else:
                    matches[0]['targets'] = targets
                meta.update(mesh_rule_id=rule_id, mesh_fingerprint=fingerprint)
                db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(node_value).decode(), plan['node']['node_id']))
            if entries != canonical['entries']:
                if not remove and mesh is None:
                    check(sha(canonical) == plan['canonical_digest'], 409, 'node_grant_scope_changed_prepare_retry')
                op = state['operations'][plan['operation_id']]
                document = {'version': canonical['version'] + 1, 'entries': entries,
                            'authorization': {'message': encode(op['authorization']['request']).decode(),
                                              'signature': op['authorization']['signature']}}
                self.authority.manager('POST', '/v1/admin/ssh-keys',
                    {'source_revision': self.store.get(db, 'ssh-keys')['source_revision'] + 1, 'entries': entries})
                self.store.put(db, 'console:canonical', document)
                save(self.authority.root / 'accepted.json', document)
                source = Path(self.config['root']) / 'source/source.json'
                if source.exists(): save(source, document)
                self.store.event(db, 'node_scope_authorized', {'operation_id': plan['operation_id'], 'version': document['version']})
            if not remove and plan.get('pool_whitelist_version') == 1:
                fixed = self.store.get(db, 'password-ips'); updated = copy.deepcopy(fixed['entries'])
                for entry in updated:
                    if entry['rule_id'] in plan['password_rule_ids'] and self.eligible(entry) and not any(t['node_id'] == plan['node']['node_id'] for t in entry['targets']):
                        entry['targets'].append({'node_id': plan['node']['node_id'], 'kind': 'host', 'account': 'root', 'ssh_port': plan['node']['target']['ssh_port']})
                if updated != fixed['entries']:
                    check(fixed['source_revision'] < 2**53-1, 409, 'fixed_revision_exhausted')
                    self.store.put(db, 'password-ips', {'source_revision': fixed['source_revision']+1, 'entries': updated})
                    self.store.bump(db)
                for platform_id in plan['platform_ids']:
                    row = db.execute('SELECT value FROM platforms WHERE id=?', (platform_id,)).fetchone()
                    if not row: continue
                    platform = json.loads(row[0])
                    if platform['enabled'] and plan['node']['node_id'] not in platform['node_ids']:
                        platform['node_ids'] = sorted(platform['node_ids'] + [plan['node']['node_id']])
                        db.execute('UPDATE platforms SET value=? WHERE id=?', (encode(platform).decode(), platform_id)); self.store.bump(db)
            state['all_pool_rule_ids'] = sorted(e['rule_id'] for e in entries if self.eligible(e))
            self.write(db, state)
            self.store.check_capacity(db)
        return {'status': 'scopes_updated'}

    def remote_data(self, plan):
        node = plan['node']
        return {'operation_id': plan['operation_id'], 'cluster_id': self.config['instance_id'],
                'node_id': node['node_id'], 'machine_fingerprint': node['machine_fingerprint'],
                'install_root': node['install_root'], 'installation_id': node.get('installation_id'),
                'provider': plan['provider'], 'allow_test_process': plan['allow_test_process'],
                'initial_policy': plan.get('initial_policy'), 'key_sync': node.get('key_sync', {}),
                'generation': self.generation(node), 'enrollment_operation_id': node.get('operation_id'),
                'credential_key_id': node.get('credential_key_id'),
                'pool_mesh': plan.get('pool_whitelist_version') == 1,
                'collector': node['collector_spec']}

    def mark(self, plan, lifecycle, **extra):
        with self.store.tx() as db:
            self.validate_generation(db, plan)
            row = db.execute('SELECT value FROM nodes WHERE id=?', (plan['node']['node_id'],)).fetchone()
            check(row, 404, 'node_not_found'); value = json.loads(row[0])
            value['management'].update(lifecycle=lifecycle, **extra)
            if plan['action'] == 'retire':
                value['management']['retiring_operation_id'] = plan['operation_id']
                if lifecycle == 'retired':
                    value['management']['retirement_operation_id'] = plan['operation_id']
            if lifecycle == 'retired':
                value['management']['collection'] = {**value['management'].get('collection', {}),
                    'status': 'retired', 'reason': '已退管，本池采集器已停止；历史监控数据保留'}
            db.execute('UPDATE nodes SET value=? WHERE id=?', (encode(value).decode(), plan['node']['node_id']))
        return {'status': lifecycle}

    def revoke(self, plan):
        self.grants(plan, remove=True)
        node_id = plan['node']['node_id']
        with self.store.tx() as db:
            self.validate_generation(db, plan)
            db.execute("UPDATE credentials SET enabled=0 WHERE role='node' AND subject=?", (node_id,))
            for name in ('node-policies', 'mode-actions'):
                value = self.store.get(db, name) or {}; value.pop(node_id, None); self.store.put(db, name, value)
            fixed = self.store.get(db, 'password-ips')
            entries = []
            for entry in fixed['entries']:
                entry = {**entry, 'targets': [t for t in entry['targets'] if t['node_id'] != node_id]}
                if entry['targets']: entries.append(entry)
            self.store.put(db, 'password-ips', {'source_revision': fixed['source_revision'] + 1, 'entries': entries})
            for row in db.execute('SELECT id,value FROM platforms').fetchall():
                value = json.loads(row[1]); value['node_ids'] = [n for n in value['node_ids'] if n != node_id]
                if not value['node_ids']:
                    value['enabled'] = False
                    db.execute("UPDATE credentials SET enabled=0 WHERE role='platform' AND subject=?", (row[0],))
                db.execute('UPDATE platforms SET value=? WHERE id=?', (encode(value).decode(), row[0]))
            self.store.bump(db)
        return {'status': 'revoked'}

    def disable(self, plan):
        with self.store.tx() as db:
            self.validate_generation(db, plan)
            return self.store.set_policy({'mode': 'disabled', 'ssh_key_sync': 'off', 'session_cleanup': 'none'}, plan['node']['node_id'])

    def run(self, operation_id, connection):
        try:
            with self.store.tx() as db:
                operation = self.read(db)['operations'][operation_id]
                if operation['status'] == 'succeeded': return
                plan = copy.deepcopy(operation['plan'])
                self.validate_generation(db, plan, allow_unregistered=True)
                self.update(operation_id, status='running')
            node = plan['node']; data = self.remote_data(plan)
            def remote(action, payload=data):
                with self.store.tx() as db:
                    self.validate_generation(db, plan, allow_unregistered=True)
                check(plan['bundle_sha256'] == hashlib.sha256(node_transport.bundle(self.config).encode()).hexdigest(),
                      409, 'node_deployment_source_changed_prepare_again')
                return node_transport.call(self.config, node['target'], action, payload, connection)
            if plan['action'] == 'recover':
                suffix = ':' + str(plan['attempt'])
                health = self.step(operation_id, 'service-health' + suffix, lambda: remote('health'))
                worker, collection = health.get('worker', {}), health.get('collection', {})
                if worker.get('running') and worker.get('synchronized') and collection.get('service_running') is True:
                    result = {'status': 'skipped', 'worker': worker, 'worker_recovered': False, 'reconnected': False,
                              'collection': collection, 'dependency_status': 'healthy' if collection.get('status') == 'healthy' else 'unavailable'}
                else:
                    result = self.step(operation_id, 'recover-services' + suffix, lambda: remote('recover-services'))
                    check(result.get('status') in ('recovered', 'skipped') and result.get('worker', {}).get('running')
                          and result.get('worker', {}).get('synchronized') and result.get('collection', {}).get('service_running') is True,
                          409, 'worker_recovery_not_confirmed')
                self.step(operation_id, 'health-recorded' + suffix,
                          lambda: self.mark(plan, 'active', collection=result['collection'], last_recovery={'operation_id': operation_id, 'status': result['status']}))
                self.update(operation_id, status='succeeded', current_step='complete', error=None, result=result)
                return
            # A new verified SSH connection is also the independent recovery check.
            preflight = self.step(operation_id, 'ssh-preflight', lambda: remote('probe', {}))
            check(preflight.get('machine_fingerprint') == node['machine_fingerprint'], 409, 'target_machine_identity_changed')
            if plan['action'] == 'add':
                with self.store.tx() as db:
                    current = self.validate_generation(db, plan, allow_unregistered=True)
                registered = current and current.get('management', {}).get('operation_id') == operation_id
                if not registered:
                    check(not preflight.get('ownership', {}).get('roles'), 409, 'target_already_owned_or_requires_migration')
            if plan['action'] == 'retire':
                check('frontend' not in preflight.get('ownership', {}).get('roles', {}), 409, 'frontend_machine_requires_explicit_retirement')
            if plan['action'] == 'add':
                self.step(operation_id, 'frontend-check', lambda: self.frontend('check-add', operation_id, node))
                self.step(operation_id, 'register', lambda: self.register(plan))
                self.step(operation_id, 'scopes', lambda: self.grants(plan))
                def install_worker():
                    result = remote('install', {**data, 'credential': self.credential(node['node_id'], plan)})
                    if plan['initial_policy']['ssh_key_sync'] == 'managed':
                        sync = (result.get('sync') or {}).get('ssh_key_sync') or {}
                        check(sync.get('mode') == 'managed' and sync.get('status') == 'managed_keys_synced',
                              409, 'worker_managed_key_sync_not_confirmed')
                    return result
                installed = self.step(operation_id, 'install', install_worker)
                if plan.get('pool_whitelist_version') == 1:
                    check(isinstance(installed.get('mesh'), dict), 409, 'node_mesh_identity_not_confirmed')
                    self.step(operation_id, 'machine-whitelist', lambda: self.grants(plan, mesh=installed['mesh']))
                ready_node = {**node, 'installation_id': installed['installation_id'], 'collection': installed['collection']}
                applied = self.step(operation_id, 'frontend-commit', lambda: self.frontend('commit-add', operation_id, ready_node))
                self.step(operation_id, 'active', lambda: self.mark(plan, 'active', installation_id=installed['installation_id'],
                          collection=installed['collection'], directory_revision=applied.get('revision')))
            else:
                # The exact same SSH transport must survive key removal. Configured
                # deploy keys are forbidden if they are among this node's managed keys.
                if not connection.get('password'):
                    identity = self.settings().get('identity_file') or self.settings().get('ssh_identity_file')
                    check(identity and Path(str(identity) + '.pub').is_file(), 409, 'independent_recovery_credential_required')
                    _, fp = legacy_policy.public_key_info(Path(str(identity) + '.pub').read_text().strip())
                    with self.store.tx() as db:
                        entries = self.store.get(db, 'ssh-keys')['entries']
                        check(not any(e['fingerprint'] == fp and any(t['node_id'] == node['node_id'] for t in e['targets']) for e in entries),
                              409, 'deploy_key_is_managed_supply_independent_recovery')
                    data['recovery'] = {'method': 'publickey', 'fingerprint': fp}
                else:
                    data['recovery'] = {'method': 'password'}
                self.step(operation_id, 'frontend-drain', lambda: self.frontend('drain-retire', operation_id, node))
                self.step(operation_id, 'draining', lambda: self.mark(plan, 'draining'))
                self.step(operation_id, 'disable', lambda: self.disable(plan))
                self.step(operation_id, 'retire-prepare', lambda: remote('retire-prepare'))
                # Verify a fresh independent connection after restoring and detaching.
                self.step(operation_id, 'recovery-connection', lambda: remote('probe', {}))
                self.step(operation_id, 'revoke', lambda: self.revoke(plan))
                self.step(operation_id, 'frontend-commit', lambda: self.frontend('commit-retire', operation_id, node))
                self.step(operation_id, 'release', lambda: remote('retire-release'))
                self.step(operation_id, 'retired', lambda: self.mark(plan, 'retired'))
            self.update(operation_id, status='succeeded', current_step='complete', error=None)
        except Exception as exc:
            with self.store.tx() as db:
                op = self.read(db)['operations'][operation_id]
                changed = any(s in op['steps'] for s in ('register', 'frontend-drain', 'disable', 'install'))
                if op['plan']['action'] == 'recover': changed = op.get('current_step', '').startswith('recover-services:')
            self.update(operation_id, status='partial' if changed else 'failed',
                        error=getattr(exc, 'code', type(exc).__name__), error_details=getattr(exc, 'details', None))
        finally:
            connection.clear()
