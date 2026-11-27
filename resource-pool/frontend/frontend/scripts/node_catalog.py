"""Live booking/monitoring directory. Mutations use the booking transaction."""
import asyncio
import hmac
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import time
from urllib.parse import urlsplit
from aiohttp import web, ClientTimeout
from control_common import ControlError
from dashboard_binding import bind_packaged_prometheus


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new')
    with temporary.open('w', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
    os.replace(temporary, path)


class NodeCatalog:
    def __init__(self, store, config, unified, monitor=None):
        self.store, self.config, self.unified, self.monitor = store, config, unified, monitor
        self.agent_configs = dict(config['nodes'])
        self.settings = config['node_management']
        with store.db() as db:
            schema = 'CREATE TABLE pool_nodes (node_id TEXT PRIMARY KEY, name TEXT NOT NULL, state TEXT NOT NULL, operation_id TEXT NOT NULL, value TEXT NOT NULL)'
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='pool_nodes'").fetchone():
                db.execute(schema)
            # Earlier candidates used table-level UNIQUE(name). Keep retired
            # identities/history, but allow a new ID to reuse a retired name.
            legacy_unique = any(index['origin']=='u' and [r['name'] for r in db.execute('PRAGMA index_info('+index['name']+')')]==['name'] for index in db.execute('PRAGMA index_list(pool_nodes)').fetchall())
            if legacy_unique:
                db.execute('ALTER TABLE pool_nodes RENAME TO pool_nodes_name_unique_legacy')
                db.execute(schema)
                db.execute('INSERT INTO pool_nodes(rowid,node_id,name,state,operation_id,value) SELECT rowid,node_id,name,state,operation_id,value FROM pool_nodes_name_unique_legacy')
                db.execute('DROP TABLE pool_nodes_name_unique_legacy')
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS pool_nodes_active_name ON pool_nodes(name) WHERE state<>'retired'")
            db.execute('CREATE TABLE IF NOT EXISTS node_management_nonces (nonce TEXT PRIMARY KEY, received REAL NOT NULL)')
            db.execute("INSERT OR IGNORE INTO queue_meta VALUES ('node_catalog_revision','0')")
            # Seed once, including old/synthetic booking slots; never resurrect retired rows.
            if not db.execute('SELECT 1 FROM pool_nodes').fetchone():
                initial = self.settings.get('initial_nodes') or [{'node_id': n, 'name': n} for n in config['nodes']]
                if {n['name'] for n in initial} != set(config['nodes']):
                    raise ValueError('Initial node directory must match booking nodes')
                for n in initial:
                    value = {**n, 'cards_per_node': unified.capacity, 'collection': n.get('collection', {'status': 'unavailable', 'reason': '尚未配置该节点的采集器'})}
                    db.execute('INSERT INTO pool_nodes VALUES (?,?,?,?,?)', (n['node_id'], n['name'], 'active', '', json.dumps(value)))
        store.transaction_hooks.append(self.sync)
        with store.db() as db:
            self.sync(db)
        self.artifacts()

    def sync(self, db):
        rows = db.execute("SELECT name FROM pool_nodes WHERE state='active' ORDER BY rowid").fetchall()
        names = [r['name'] for r in rows]
        if len(names) < 2:
            raise ControlError(409, '至少保留两台可预约节点')
        previous = tuple(self.config['nodes'])
        # Keep existing agent configuration for unchanged nodes.
        mapping = {n: self.agent_configs.get(n, {}) for n in names}
        if previous != tuple(names):
            self.config['nodes'].clear(); self.config['nodes'].update(mapping)
        if tuple(self.unified.nodes) != tuple(names):
            self.unified.nodes = {n: list(range(self.unified.capacity)) for n in names}
        if self.monitor and previous != tuple(names):
            self.monitor.nodes = names
            self.monitor.valid.intersection_update(names)
            self.monitor.rows = [r for r in self.monitor.rows if r['node'] in names]
            self.monitor.inventory_times = {n: v for n, v in self.monitor.inventory_times.items() if n in names}
            self.monitor.next_poll = 0

    def snapshot(self, db):
        rows = [{**json.loads(r['value']), 'state': r['state'], 'operation_id': r['operation_id']} for r in db.execute('SELECT * FROM pool_nodes ORDER BY rowid')]
        for row in rows:
            if row['state'] == 'retired':
                row['collection'] = {**row.get('collection', {}), 'status': 'retired', 'reason': '已退管，已移除本池采集目标；历史监控数据保留'}
        return {'revision': int(db.execute("SELECT value FROM queue_meta WHERE key='node_catalog_revision'").fetchone()[0]), 'nodes': rows}

    def blockers(self, db, name):
        result = []
        remaining = db.execute("SELECT count(*) FROM pool_nodes WHERE state='active' AND name<>?", (name,)).fetchone()[0]
        for r in db.execute("SELECT id,state,fixed_node,allocations,selected_nodes,node_count FROM unified_tasks WHERE state IN ('queued','ready','active')"):
            selected = json.loads(r['selected_nodes'])
            scope = set(json.loads(r['allocations'])) | set(selected) | ({r['fixed_node']} if r['fixed_node'] else set())
            reason = '预约指定或已分配该节点' if name in scope else '退管后节点数不能满足自动预约' if not scope and r['node_count'] > remaining else ''
            if reason:
                result.append({'id': r['id'], 'state': r['state'], 'reason': reason})
        for r in db.execute("SELECT id,state FROM reservations WHERE node=? AND state IN ('queued','active','cancelling')", (name,)):
            result.append(dict(r))
        return result

    def validate_node(self, node):
        if not isinstance(node, dict) or not re.fullmatch(r'[a-z][a-z0-9-]{0,47}', str(node.get('node_id', ''))):
            raise ControlError(400, '无效节点编号')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}', str(node.get('name', ''))):
            raise ControlError(400, '节点名称只能使用字母、数字、下划线或连字符')
        if node.get('cards_per_node', self.unified.capacity) != self.unified.capacity:
            raise ControlError(409, '新增节点卡数须与当前预约池一致')
        if 'generation' in node and not re.fullmatch(r'[a-f0-9]{64}', str(node.get('machine_fingerprint', ''))):
            raise ControlError(409, '节点纳管代次必须绑定已核实的机器身份')
        host = node.get('target', {}).get('host')
        for endpoint in node.get('collection', {}).get('targets', {}).values():
            try:
                parsed = urlsplit('http://' + endpoint)
                valid = parsed.hostname == host and parsed.port and not (parsed.path or parsed.username or parsed.password or parsed.query or parsed.fragment)
            except (ValueError, TypeError):
                valid = False
            if not valid:
                raise ControlError(400, '采集目标必须属于纳管服务器')

    @staticmethod
    def endpoint_key(node):
        target = node.get('target') or {}
        host, port = target.get('host'), target.get('ssh_port', 22)
        if not isinstance(host, str) or not host or type(port) is not int or not 1 <= port <= 65535:
            return None
        try:
            host = str(ipaddress.ip_address(host))
        except ValueError:
            host = host.lower().rstrip('.')
        return host, port

    @staticmethod
    def generation(node):
        generation = node.get('generation', 1)
        if type(generation) is not int or generation < 1:
            raise ControlError(409, '节点纳管代次无效')
        return generation

    def validate_retire_identity(self, row, stored, node):
        # Old installed rows have no explicit generation. They remain usable,
        # while every new enrollment carries a signed, explicit incarnation.
        generation = self.generation(stored)
        if 'generation' in stored and 'generation' not in node:
            raise ControlError(409, '退管请求缺少当前节点纳管代次')
        if self.generation(node) != generation:
            raise ControlError(409, '节点已重新纳管，旧退管操作不能用于当前节点')
        if 'generation' in stored and node.get('machine_fingerprint') != stored.get('machine_fingerprint'):
            raise ControlError(409, '退管请求的机器身份与当前节点不一致')
        enrollment = stored.get('enrollment_operation_id')
        if not enrollment and row['state'] == 'active':
            enrollment = row['operation_id']
        if 'generation' in stored and not node.get('operation_id'):
            raise ControlError(409, '退管请求缺少当前节点入网操作')
        if node.get('operation_id') and enrollment and node['operation_id'] != enrollment:
            raise ControlError(409, '节点已重新纳管，旧退管操作不能用于当前节点')
        return enrollment

    def change(self, value):
        action, operation, node = value.get('action'), value.get('operation_id'), value.get('node')
        if action not in ('check-add', 'commit-add', 'check-retire', 'drain-retire', 'commit-retire', 'abort-retire'):
            raise ControlError(400, '未知目录操作')
        if not isinstance(operation, str) or not re.fullmatch(r'[a-f0-9]{32}', operation):
            raise ControlError(400, '无效操作编号')
        if not isinstance(node, dict) or not isinstance(node.get('node_id'), str):
            raise ControlError(400, '缺少节点编号')
        with self.store.db() as db:
            row = db.execute('SELECT * FROM pool_nodes WHERE node_id=?', (node['node_id'],)).fetchone()
            if action.endswith('add'):
                self.validate_node(node)
                generation = self.generation(node)
                if row and row['state'] == 'retired':
                    stored = json.loads(row['value'])
                    fingerprint = stored.get('machine_fingerprint')
                    if (not isinstance(fingerprint, str) or not re.fullmatch(r'[a-f0-9]{64}', fingerprint)
                            or node.get('machine_fingerprint') != fingerprint):
                        raise ControlError(409, '重新纳管必须核实为原机器，历史或当前机器身份不匹配')
                    if (generation != self.generation(stored) + 1
                            or node.get('previous_retirement_operation_id') != row['operation_id']):
                        raise ControlError(409, '重新纳管代次或前置退管操作已经变化，请重新预检')
                if row and row['state'] != 'retired':
                    if row['state'] == 'active' and row['operation_id'] == operation:
                        stored = json.loads(row['value'])
                        if any(k in node and node[k] != stored.get(k) for k in ('node_id','name','cards_per_node','target','machine_fingerprint','generation','previous_retirement_operation_id')):
                            raise ControlError(409, '原操作的节点信息已经变化')
                        node = stored
                    else:
                        raise ControlError(409, '节点编号已经登记')
                if not row and (generation != 1 or node.get('previous_retirement_operation_id') is not None):
                    raise ControlError(409, '首次纳管的节点代次或前置操作无效')
                if db.execute("SELECT 1 FROM pool_nodes WHERE name=? AND node_id<>? AND state<>'retired'", (node['name'], node['node_id'])).fetchone():
                    raise ControlError(409, '节点名称已被使用')
                endpoint = self.endpoint_key(node)
                if endpoint and any(self.endpoint_key(json.loads(other['value'])) == endpoint for other in db.execute("SELECT value FROM pool_nodes WHERE node_id<>? AND state<>'retired'", (node['node_id'],))):
                    raise ControlError(409, '该 SSH 入口已被其他纳管节点使用')
                adding = not row or row['state'] == 'retired'
                if adding and db.execute("SELECT count(*) FROM pool_nodes WHERE state<>'retired'").fetchone()[0] >= 32:
                    raise ControlError(409, '资源池最多支持32台预约节点')
                if action == 'commit-add':
                    node = {**node, 'enrollment_operation_id': operation}
                    if row:
                        db.execute("UPDATE pool_nodes SET name=?,state='active',operation_id=?,value=? WHERE node_id=?", (node['name'], operation, json.dumps(node), node['node_id']))
                    else:
                        db.execute('INSERT INTO pool_nodes VALUES (?,?,?,?,?)', (node['node_id'], node['name'], 'active', operation, json.dumps(node)))
            else:
                if not row:
                    raise ControlError(404, '节点未登记到预约目录')
                stored = json.loads(row['value'])
                enrollment = self.validate_retire_identity(row, stored, node)
                already_retired = row['state'] == 'retired' and action in ('check-retire','commit-retire') and row['operation_id'] == operation
                if row['state'] == 'retired' and not already_retired:
                    raise ControlError(409, '节点已经退管')
                if row['state'] == 'draining' and row['operation_id'] != operation:
                    raise ControlError(409, '该节点正在由另一操作退管')
                if action != 'abort-retire' and not already_retired:
                    blockers = self.blockers(db, row['name'])
                    if blockers:
                        error = ControlError(409, '存在未结束预约，不能退管该节点')
                        error.blockers = blockers
                        raise error
                    count = db.execute("SELECT count(*) FROM pool_nodes WHERE state='active' AND node_id<>?", (node['node_id'],)).fetchone()[0]
                    if count < 2:
                        raise ControlError(409, '退管后必须至少保留两台可预约节点')
                if action == 'commit-retire' and row['state'] != 'draining' and not already_retired:
                    raise ControlError(409, '必须先完成退管预占')
                state = {'drain-retire': 'draining', 'commit-retire': 'retired', 'abort-retire': 'active'}.get(action)
                if state:
                    if enrollment:
                        stored['enrollment_operation_id'] = enrollment
                    db.execute('UPDATE pool_nodes SET state=?,operation_id=?,value=? WHERE node_id=?', (state, operation, json.dumps(stored), node['node_id']))
            if not action.startswith('check-'):
                db.execute("UPDATE queue_meta SET value=CAST(value AS INTEGER)+1 WHERE key='node_catalog_revision'")
            self.sync(db)
            result = {'status': 'checked' if action.startswith('check-') else 'applied', **self.snapshot(db), 'blockers': [], 'collection': node.get('collection', {'status': 'unavailable', 'reason': '未收到采集结果'})}
        if not action.startswith('check-'):
            # SQL is authoritative. Reapplying the same operation repairs artifacts after I/O failures.
            self.artifacts()
        return result

    def artifacts(self):
        with self.store.db() as db:
            data = self.snapshot(db)
        active = [n for n in data['nodes'] if n['state'] != 'retired']
        directory = self.settings.get('prometheus_targets_dir')
        if directory:
            for job in ('node', 'npu', 'processes'):
                targets = []
                for n in active:
                    host = n.get('target', {}).get('host')
                    endpoint = n.get('collection', {}).get('targets', {}).get(job)
                    if not endpoint:
                        continue
                    parsed = urlsplit('http://' + endpoint)
                    if parsed.hostname != host or not parsed.port or parsed.path or parsed.username or parsed.password or parsed.query or parsed.fragment:
                        raise ValueError('Collector target must match the enrolled host')
                    targets.append({'targets': [endpoint], 'labels': {'node': n['name'], 'host': n.get('monitor_host', host)}})
                atomic_json(Path(directory) / (job + '.json'), targets)
        path = self.settings.get('dashboard_path')
        if path and Path(path).exists():
            model = json.loads(Path(path).read_text(encoding='utf-8'))
            bind_packaged_prometheus(model,self.settings.get('prometheus_uid','prometheus'))
            for variable in model.get('templating', {}).get('list', []):
                if variable.get('name') == 'node':
                    variable['query'] = ','.join(n['name'] for n in active)
                    variable['options'] = []
            atomic_json(path, model)


def install(app, config):
    settings = config.get('node_management')
    if not settings:
        return
    token = settings.get('frontend_token', '')
    if not re.fullmatch(r'[a-f0-9]{64}', token):
        raise ValueError('Node management requires a local service token')
    cluster = settings.get('cluster_id') or config.get('ownership', {}).get('cluster_id')
    if not isinstance(cluster, str) or not cluster:
        raise ValueError('Node management callback must bind the backend cluster identity')
    catalog = NodeCatalog(app['queue_store'], config, app['unified_queue'], app.get('queue_monitor'))
    app['node_catalog'] = catalog

    async def internal(request):
        authenticated = False
        nonce = ''
        def reply(payload, status=200):
            response = web.json_response(payload,status=status)
            if authenticated:
                proof = '\n'.join(('rp-node-response-v1',cluster,nonce,str(response.status),hashlib.sha256(response.body).hexdigest()))
                response.headers['X-RP-Response-Signature'] = hmac.new(token.encode(),proof.encode(),hashlib.sha256).hexdigest()
            return response
        try:
            if request.content_type != 'application/json' or request.content_length is None or request.content_length > 20000:
                return web.json_response({'error': 'invalid_request'}, status=400)
            raw = await request.content.read(20001)
            if len(raw) > 20000 or request.query_string:
                return web.json_response({'error': 'invalid_request'}, status=400)
            stamp = request.headers.get('X-RP-Timestamp', '')
            nonce = request.headers.get('X-RP-Nonce', '')
            signature = request.headers.get('X-RP-Signature', '')
            if (request.headers.get('X-RP-Cluster') != cluster or not re.fullmatch(r'[0-9]{10,12}', stamp)
                    or abs(time.time()-int(stamp)) > 90 or not re.fullmatch(r'[a-f0-9]{32}', nonce)
                    or not re.fullmatch(r'[a-f0-9]{64}', signature)):
                return web.json_response({'error': 'node_management_auth_required'}, status=403)
            message = '\n'.join(('rp-node-v1',cluster,stamp,nonce,'POST',request.path,hashlib.sha256(raw).hexdigest()))
            expected = hmac.new(token.encode(),message.encode(),hashlib.sha256).hexdigest()
            if not hmac.compare_digest(signature,expected):
                return web.json_response({'error': 'node_management_auth_required'}, status=403)
            authenticated = True
            # Replay prevention persists across portal restarts and is independent of sessions.
            with catalog.store.db() as db:
                db.execute('DELETE FROM node_management_nonces WHERE received<?', (time.time()-180,))
                if db.execute('SELECT 1 FROM node_management_nonces WHERE nonce=?', (nonce,)).fetchone():
                    return reply({'error': 'node_management_replay_rejected'},409)
                db.execute('INSERT INTO node_management_nonces VALUES (?,?)', (nonce,time.time()))
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError()
            return reply(catalog.change(value))
        except ControlError as error:
            return reply({'error': error.message, 'blockers': getattr(error, 'blockers', [])},error.status)
        except (ValueError, KeyError, TypeError):
            return reply({'error': 'invalid_node_catalog_request'},400)

    async def status(request):
        try:
            if request.content_type != 'application/json' or request.content_length is None or request.content_length > 8192:
                raise ControlError(400, '无效请求')
            value = await request.json()
            if not isinstance(value, dict) or set(value) != {'session'}:
                raise ControlError(400, '无效请求')
            base = config['task_queue']['ssh_key_source_url'].rstrip('/')
            async with app['http'].post(base + '/client/state', json=value, auto_decompress=True, timeout=ClientTimeout(total=8)) as response:
                identity = await response.json()
                if response.status != 200 or identity.get('profile', {}).get('role') != 'key_admin':
                    raise ControlError(403, '仅公钥管理员可管理节点')
            with catalog.store.db() as db:
                data = catalog.snapshot(db)
                for n in data['nodes']:
                    n['blockers'] = catalog.blockers(db, n['name']) if n['state'] != 'retired' else []
            # Set-union "or" ignores metric names by default and would hide
            # inventory_success behind up with the same scrape labels.
            query = '{__name__=~"up|ascend_process_inventory_success",job=~"node|npu|processes"}'
            url = config['task_queue']['prometheus_url'].rstrip('/')
            try:
                async with app['http'].get(url + '/api/v1/query', params={'query': query}, auto_decompress=True, timeout=ClientTimeout(total=5)) as response:
                    result = await response.json()
                    if response.status != 200 or result.get('status') != 'success':
                        raise ValueError()
                    data['monitoring'] = {'status': 'available', 'samples': result['data']['result'], 'checked_at': time.time()}
            except Exception:
                data['monitoring'] = {'status': 'unavailable', 'reason': 'Prometheus暂不可用，无法核实实时采集状态'}
            return web.json_response(data, headers={'Cache-Control': 'no-store'})
        except ControlError as error:
            return web.json_response({'error': error.message}, status=error.status)

    app.router.add_post('/a5-nodes/internal', internal)
    app.router.add_post('/a5-nodes/status', status)
