"""Public applications; authenticated review uses the existing signed key publisher."""
import asyncio
import base64
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import logging
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from aiohttp import web, ClientTimeout, ClientError

KEY_FORMAT = '请提交 OpenSSH 单行公钥（.pub）；不要提交私钥。具体支持类型请查看当前服务器返回的格式说明。'
KEY_LABELS = {'ssh-ed25519': 'Ed25519', 'ssh-rsa': 'RSA', 'ecdsa-sha2-nistp256': 'ECDSA P-256',
              'ecdsa-sha2-nistp384': 'ECDSA P-384', 'ecdsa-sha2-nistp521': 'ECDSA P-521',
              'sk-ssh-ed25519@openssh.com': 'SK/FIDO Ed25519', 'sk-ecdsa-sha2-nistp256@openssh.com': 'SK/FIDO ECDSA P-256'}


def public_key_policy(settings):
    # Synthetic public fixtures exercise the installed validator without private keys or FIDO devices.
    probes = json.loads(Path(__file__).with_name('public_key_format_probes.json').read_text())
    fingerprints = {kind: 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(value.split()[1])).digest()).decode().rstrip('=')
                    for kind, value in probes.items()}
    policy = {'format': 'openssh-public-key', 'file_extension': '.pub', 'supported_types': [], 'submission_available': False}
    with tempfile.TemporaryDirectory(prefix='pool-key-capability-') as tmp:
        path = Path(tmp) / 'probes.pub'
        path.write_text('\n'.join(probes.values()) + '\n')
        try:
            checked = subprocess.run(['ssh-keygen', '-l', '-E', 'sha256', '-f', str(path)], capture_output=True, timeout=3)
        except OSError:
            return {**policy, 'code': 'public_key_validator_unavailable', 'message': '服务缺少或无法运行公钥校验组件 ssh-keygen，暂时无法提交申请，请联系部署方修复。'}
        except subprocess.TimeoutExpired:
            return {**policy, 'code': 'public_key_validation_timeout', 'message': '服务校验公钥超时，请稍后重试；持续失败请联系部署方。'}
    available = set(checked.stdout.decode(errors='replace').split())
    if not any(value in available for value in fingerprints.values()):
        return {**policy, 'code': 'public_key_validator_unavailable', 'message': '服务器公钥校验组件无法正常运行，暂时无法确认支持的格式，请联系部署方查看日志。'}
    configured = settings.get('allowed_key_types', list(KEY_LABELS))
    supported = [{'type': kind, 'label': label} for kind, label in KEY_LABELS.items()
                 if kind in configured and fingerprints[kind] in available]
    if not supported:
        return {**policy, 'code': 'public_key_types_disabled', 'message': '当前服务器没有启用可用的公钥类型，暂时无法提交申请，请联系部署方。'}
    return {**policy, 'submission_available': True, 'supported_types': supported,
            'message': '请提交 OpenSSH 单行公钥（.pub）。当前申请服务支持：' + '、'.join(item['label'] for item in supported) + '；不要提交私钥。'}

PUBLIC = {'/', '/a5-join', '/a5-join/', '/a5-join/app.js', '/a5-join/info',
          '/a5-join/submit', '/a5-join/status', '/a5-join/update'}


def loopback(request):
    try:
        address = ipaddress.ip_address(request.remote or '')
        return address.is_loopback or bool(getattr(address, 'ipv4_mapped', None) and address.ipv4_mapped.is_loopback)
    except ValueError:
        return False


def install_join_requests(app, config):
    settings = config.get('join_requests', {})
    if not settings.get('enabled'):
        return
    directory = Path(__file__).resolve().parent
    dbpath = Path(settings.get('database') or Path(config['task_queue']['database']).parent / 'join-requests.sqlite')
    dbpath.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def db():
        conn = sqlite3.connect(dbpath, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    with db() as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS applications (
            id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, employee TEXT NOT NULL,
            name TEXT NOT NULL, public_key TEXT NOT NULL, fingerprint TEXT NOT NULL,
            created INTEGER NOT NULL, status TEXT NOT NULL, reviewed_by TEXT,
            reviewed_at INTEGER, claim TEXT, claim_until INTEGER DEFAULT 0)''')
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS active_application ON applications(fingerprint) WHERE status IN ('pending','approving')")
    dbpath.chmod(0o600)
    limits = {}

    @web.middleware
    async def boundary(request, handler):
        # Never trust X-Forwarded-For to reach the private portal through this listener.
        signed_node_callback = request.path == '/a5-nodes/internal' and request.method == 'POST'
        if not loopback(request) and request.path not in PUBLIC and not signed_node_callback:
            return web.json_response({'error': '此入口仅用于申请加入资源池，请使用客户端登录'}, status=403)
        if request.path.startswith('/a5-join') or (request.path == '/' and not loopback(request)):
            try:
                response = await handler(request)
            except web.HTTPException as exc:
                response = web.json_response({'error': exc.text}, status=exc.status)
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                response = web.json_response({'error': '申请格式无效'}, status=400)
            except Exception:
                logging.getLogger(__name__).exception('Join request failed')
                response = web.json_response({'error': '申请服务内部错误（HTTP 500），请联系部署方查看服务日志。', 'code': 'join_service_error'}, status=500)
            response.headers.update({'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'})
            return response
        return await handler(request)
    app.middlewares.insert(0, boundary)

    async def payload(request):
        if request.content_type != 'application/json':
            raise web.HTTPBadRequest(text='JSON required')
        origin = request.headers.get('Origin')
        if origin and urlsplit(origin).netloc != request.host:
            raise web.HTTPForbidden(text='Origin mismatch')
        raw = await request.content.read(20001)
        if len(raw) > 20000:
            raise web.HTTPRequestEntityTooLarge(max_size=20000, actual_size=len(raw))
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError()
        return value

    async def admin(value):
        token = value.get('session')
        if not isinstance(token, str) or not 1 <= len(token) <= 4096:
            raise web.HTTPForbidden(text='管理员登录已失效')
        url = config['task_queue']['ssh_key_source_url'].rstrip('/') + '/client/state'
        async with app['http'].post(url, json={'session': token}, timeout=ClientTimeout(total=12)) as response:
            state = await response.json()
            if response.status != 200 or state.get('profile', {}).get('role') != 'key_admin':
                raise web.HTTPForbidden(text='仅公钥管理员可审批')
        return state

    async def page(request):
        return web.Response(body=(directory / 'join_request.html').read_bytes(), content_type='text/html',
                            headers={'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"})

    async def script(request):
        return web.Response(body=(directory / 'join_request.js').read_bytes(), content_type='application/javascript')

    async def info(request):
        access = json.loads((directory.parent / 'config/client-access.json').read_text(encoding='utf-8-sig'))
        return web.json_response({'service': 'resource-pool-join', 'version': 1, 'contact': access['contact'],
                                  'public_key_policy': public_key_policy(settings)})

    async def submit(request):
        data = await payload(request)
        now = int(time.time())
        ip = request.remote or ''
        for key, (start, _) in list(limits.items()):
            if start < now - 60:
                del limits[key]
        start, count = limits.get(ip, (now, 0))
        if count >= 10 or len(limits) >= 4096:
            return web.json_response({'error': '提交过于频繁，请稍后再试'}, status=429)
        limits[ip] = (start, count + 1)
        employee = str(data.get('employee', '')).strip().lower()
        name = str(data.get('name', '')).strip()
        key = str(data.get('public_key', '')).strip()
        if not re.fullmatch('[a-z][0-9]{8}', employee) or not 1 <= len(name) <= 60 or any(ord(c) < 32 for c in name):
            raise ValueError()
        fields = key.split()
        if not 2 <= len(fields) or len(key) > 16000 or '\n' in key or '\r' in key or 'PRIVATE KEY' in key:
            return web.json_response({'error': KEY_FORMAT, 'code': 'invalid_public_key'}, status=400)
        policy = public_key_policy(settings)
        if not policy['submission_available']:
            return web.json_response({'error': policy['message'], 'code': policy['code']}, status=503)
        if fields[0] not in [item['type'] for item in policy['supported_types']]:
            return web.json_response({'error': '不支持此公钥格式。' + policy['message'], 'code': 'unsupported_public_key_type'}, status=400)
        canonical = ' '.join(fields[:2])
        with tempfile.TemporaryDirectory(prefix='pool-join-') as tmp:
            pub = Path(tmp) / 'key.pub'
            pub.write_text(canonical + '\n', encoding='utf-8')
            try:
                checked = subprocess.run(['ssh-keygen', '-lf', str(pub)], capture_output=True, timeout=3)
            except OSError:
                logging.getLogger(__name__).exception('SSH public key validator unavailable')
                return web.json_response({'error': '服务缺少或无法运行公钥校验组件 ssh-keygen，暂时无法提交申请，请联系部署方修复。', 'code': 'public_key_validator_unavailable'}, status=503)
            except subprocess.TimeoutExpired:
                return web.json_response({'error': '服务校验公钥超时，请稍后重试；持续失败请联系部署方。', 'code': 'public_key_validation_timeout'}, status=503)
            if checked.returncode:
                return web.json_response({'error': 'SSH 公钥内容无效或不完整。' + KEY_FORMAT, 'code': 'invalid_public_key'}, status=400)
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(fields[1], validate=True)).digest()).decode().rstrip('=')
        if request.path == '/a5-join/update':
            with db() as conn:
                conn.execute('BEGIN IMMEDIATE')
                row = conn.execute('SELECT id,status FROM applications WHERE id=? AND token_hash=?',
                                   (str(data.get('id', '')), hashlib.sha256(str(data.get('token', '')).encode()).hexdigest())).fetchone()
                if not row:
                    raise web.HTTPNotFound(text='申请记录不存在或查询凭据无效')
                if row['status'] != 'pending':
                    raise web.HTTPConflict(text='申请已在处理或已完成，不能修改，请刷新申请状态')
                try:
                    conn.execute('UPDATE applications SET employee=?,name=?,public_key=?,fingerprint=? WHERE id=?',
                                 (employee, name, canonical, fingerprint, row['id']))
                except sqlite3.IntegrityError:
                    raise web.HTTPConflict(text='该公钥已有其他待处理申请，请核对公钥')
            return web.json_response({'id': row['id'], 'status': 'pending', 'fingerprint': fingerprint})
        ident, token = secrets.token_hex(16), secrets.token_hex(32)
        with db() as conn:
            if conn.execute("SELECT count(*) FROM applications WHERE status IN ('pending','approving')").fetchone()[0] >= 2000:
                return web.json_response({'error': '待审批申请已满，请联系部署联系人'}, status=429)
            try:
                conn.execute('INSERT INTO applications(id,token_hash,employee,name,public_key,fingerprint,created,status) VALUES(?,?,?,?,?,?,?,?)',
                             (ident, hashlib.sha256(token.encode()).hexdigest(), employee, name, canonical, fingerprint, now, 'pending'))
            except sqlite3.IntegrityError:
                return web.json_response({'error': '该公钥已有待处理申请，请使用原申请记录查询或联系部署联系人'}, status=409)
        return web.json_response({'id': ident, 'token': token, 'status': 'pending', 'fingerprint': fingerprint})

    async def status(request):
        data = await payload(request)
        with db() as conn:
            row = conn.execute('SELECT status,employee,name,public_key,fingerprint FROM applications WHERE id=? AND token_hash=?',
                               (str(data.get('id', '')), hashlib.sha256(str(data.get('token', '')).encode()).hexdigest())).fetchone()
        if not row:
            raise web.HTTPNotFound(text='申请记录不存在或查询凭据无效')
        result = dict(row)
        fingerprint = result.pop('fingerprint')
        if result['status'] == 'approved':
            url = config['task_queue']['ssh_key_source_url'].rstrip('/') + '/client/key-status'
            try:
                async with app['http'].post(url, json={'fingerprint': fingerprint}, timeout=ClientTimeout(total=5)) as response:
                    current = await response.json()
                    if response.status != 200 or type(current.get('authorized')) is not bool:
                        raise ValueError('invalid authorization status')
                if not current['authorized']:
                    result['status'] = 'revoked'
            except (ClientError, asyncio.TimeoutError, ValueError, AttributeError):
                raise web.HTTPServiceUnavailable(text='暂时无法核实当前权限，请稍后刷新；历史审批通过不代表当前仍有权限')
        return web.json_response(result)

    async def review(request):
        data = await payload(request)
        state = await admin(data)
        actor = state['profile'].get('fingerprint', state['profile'].get('id', ''))
        operation = request.match_info['operation']
        now = int(time.time())
        with db() as conn:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute("UPDATE applications SET status='pending',claim=NULL WHERE status='approving' AND claim_until<?", (now,))
            if operation == 'list':
                page_index = max(0, int(data.get('page', 0)))
                total = conn.execute("SELECT count(*) FROM applications WHERE status IN ('pending','approving')").fetchone()[0]
                rows = conn.execute("SELECT id,employee,name,public_key,fingerprint,created,status FROM applications WHERE status IN ('pending','approving') ORDER BY created,id LIMIT 10 OFFSET ?", (page_index * 10,)).fetchall()
                return web.json_response({'requests': [dict(row) for row in rows], 'total': total, 'page': page_index})
            row = conn.execute('SELECT * FROM applications WHERE id=?', (str(data.get('id', '')),)).fetchone()
            if not row:
                raise web.HTTPNotFound(text='申请不存在')
            if operation in ('prepare', 'reject'):
                expected = data.get('expected')
                if not isinstance(expected, dict) or any(expected.get(field) != row[field] for field in ('fingerprint', 'employee', 'name')):
                    raise web.HTTPConflict(text='申请信息已变化或客户端版本过旧，请刷新列表并使用新版客户端重新审批')
            if operation == 'prepare':
                if row['status'] == 'approved':
                    return web.json_response({'status': 'approved'})
                if row['status'] != 'pending':
                    raise web.HTTPConflict(text='申请正在审批或已拒绝，请刷新')
                claim = secrets.token_hex(32)
                conn.execute("UPDATE applications SET status='approving',claim=?,claim_until=?,reviewed_by=? WHERE id=?", (claim, now + 120, actor, row['id']))
                return web.json_response({'id': row['id'], 'claim': claim, 'owner': row['employee'] + ' ' + row['name'], 'public_key': row['public_key'], 'fingerprint': row['fingerprint'], 'node_ids': state['nodes'], 'state': state})
            if operation == 'reject':
                if row['status'] != 'pending':
                    raise web.HTTPConflict(text='申请正在审批或已处理，请刷新')
                conn.execute("UPDATE applications SET status='rejected',reviewed_by=?,reviewed_at=? WHERE id=?", (actor, now, row['id']))
                return web.json_response({'status': 'rejected'})
            if row['status'] != 'approving' or not secrets.compare_digest(row['claim'] or '', str(data.get('claim', ''))) or row['reviewed_by'] != actor:
                raise web.HTTPConflict(text='审批凭据失效，请刷新后重试')
            if operation == 'release':
                conn.execute("UPDATE applications SET status='pending',claim=NULL WHERE id=?", (row['id'],))
                return web.json_response({'status': 'pending'})
            if operation != 'finish':
                raise web.HTTPNotFound()
            # A browser cannot mark an application approved without a real published rule.
            matches = [e for e in state.get('entries', []) if e['fingerprint'] == row['fingerprint'] and e.get('owner') == row['employee'] + ' ' + row['name']
                       and e.get('enabled') and not e.get('simulation') and not e.get('expires_at')
                       and set(state['nodes']).issubset({t['node_id'] for t in e['targets']})]
            if not matches:
                raise web.HTTPConflict(text='白名单尚未同步，请稍后重试')
            if any(p['fingerprint'] == row['fingerprint'] and p['role'] == 'key_admin' for p in state.get('identities', [])):
                raise web.HTTPConflict(text='该公钥属于管理员，请直接核对人员名单')
            conn.execute("UPDATE applications SET status='approved',claim=NULL,reviewed_at=? WHERE id=?", (now, row['id']))
            return web.json_response({'status': 'approved', 'version': state['version']})

    app.router.add_get('/a5-join', page)
    app.router.add_get('/a5-join/', page)
    app.router.add_get('/a5-join/app.js', script)
    app.router.add_get('/a5-join/info', info)
    app.router.add_post('/a5-join/submit', submit)
    app.router.add_post('/a5-join/update', submit)
    app.router.add_post('/a5-join/status', status)
    app.router.add_post('/a5-join/admin/{operation}', review)
    # Public root redirects to the application, private root keeps the existing portal.
    @web.middleware
    async def public_root(request, handler):
        if request.path == '/' and not loopback(request):
            raise web.HTTPFound('/a5-join')
        return await handler(request)
    app.middlewares.insert(0, public_root)
