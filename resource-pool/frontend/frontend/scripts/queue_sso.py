"""Bind a verified SSH identity to the existing reservation account/session."""
import hashlib
import re
import secrets
import sqlite3
from contextlib import contextmanager
import time
from control_common import ControlError


class QueueSso:
    def __init__(self, store, url='http://127.0.0.1:18444', database=None):
        self.store, self.url = store, url
        self.database = database
        self.cache = {}
        self.legacy_cache = {}
        if not re.fullmatch(r'http://127\.0\.0\.1:[0-9]{2,5}', url):
            raise ValueError('SSH identity source must be loopback')
        with self.db() as database:
            database.execute('CREATE TABLE IF NOT EXISTS ssh_key_sessions(token TEXT PRIMARY KEY, grant TEXT NOT NULL)')
            if not self.database:
                database.execute('DELETE FROM ssh_key_sessions WHERE token NOT IN (SELECT token FROM sessions)')

    @contextmanager
    def db(self):
        if self.database:
            connection = sqlite3.connect(self.database)
            connection.row_factory = sqlite3.Row
            try:
                with connection:
                    yield connection
            finally:
                connection.close()
        else:
            with self.store.db() as database:
                yield database

    @staticmethod
    def origin(request):
        value = request.scheme + '://' + request.host
        if not re.fullmatch(r'http://127\.0\.0\.1:[0-9]{2,5}', value):
            raise ControlError(403, '请通过客户端的本机网页入口进行公钥登录')
        return value

    @staticmethod
    def challenge_cookie(queue_cookie):
        return queue_cookie + '_key_challenge'

    def challenge(self, request, queue_cookie):
        from aiohttp import web
        origin = self.origin(request)
        nonce = secrets.token_hex(16)
        response = web.json_response({'browser_nonce': nonce, 'origin': origin}, headers={'Cache-Control': 'no-store'})
        response.set_cookie(self.challenge_cookie(queue_cookie), nonce, path='/a5-queue', httponly=True,
                            secure=request.secure, samesite='Strict', max_age=60)
        return response

    async def request(self, app, path, body):
        from aiohttp import ClientTimeout
        try:
            async with app['http'].post(self.url + '/client/' + path, json=body, auto_decompress=True,
                                        timeout=ClientTimeout(total=10)) as response:
                value = await response.json()
                if response.status != 200:
                    code = value.get('error', '')
                    if response.status in (401, 403, 409):
                        raise ControlError(401, '公钥登录已失效，请重新登录' if code == 'login_expired' else '公钥登录凭证无效，请重试')
                    raise ControlError(503, '公钥身份服务暂不可用，请稍后重试')
                return value
        except ControlError:
            raise
        except Exception as exc:
            raise ControlError(503, '公钥身份服务暂不可用，请稍后重试') from exc

    async def redeem(self, app, request, data, queue_cookie):
        if set(data) != {'ticket', 'browser_nonce'} or not isinstance(data['browser_nonce'], str):
            raise ControlError(400, '无效公钥登录请求')
        nonce = request.cookies.get(self.challenge_cookie(queue_cookie), '')
        if not re.fullmatch(r'[a-f0-9]{32}', nonce) or nonce != data['browser_nonce']:
            raise ControlError(403, '登录请求与当前浏览器不匹配，请重试')
        value = await self.request(app, 'queue-redeem', {**data, 'origin': self.origin(request)})
        profile = value.get('profile', {})
        if not re.fullmatch(r'[a-z][0-9]{8}', profile.get('employee', '')) or profile.get('role') not in ('viewer', 'key_admin'):
            raise ControlError(403, '公钥尚未绑定有效工号，请联系本资源池部署负责人')
        return value

    def bind(self, token, value):
        hashed = hashlib.sha256(token.encode()).hexdigest()
        with self.db() as database:
            database.execute('INSERT OR REPLACE INTO ssh_key_sessions VALUES(?,?)', (hashed, value['grant']))
        self.cache[hashed] = (time.monotonic() + 1, value['profile'])

    async def requires_key(self, app, employee):
        if not isinstance(employee, str) or not re.fullmatch(r'[a-z][0-9]{8}', employee):
            return False
        cached = self.legacy_cache.get(employee)
        if cached and cached[0] > time.monotonic(): return cached[1]
        value = (await self.request(app, 'queue-legacy-policy', {'employee': employee}))['key_required']
        self.legacy_cache = {k: v for k, v in self.legacy_cache.items() if v[0] > time.monotonic()}
        self.legacy_cache[employee] = (time.monotonic() + 1, bool(value))
        return bool(value)

    def unlink(self, token):
        hashed = hashlib.sha256(token.encode()).hexdigest()
        with self.db() as database:
            database.execute('DELETE FROM ssh_key_sessions WHERE token=?', (hashed,))
        self.cache.pop(hashed, None)

    async def actor(self, app, token, person):
        hashed = hashlib.sha256(token.encode()).hexdigest()
        with self.db() as database:
            row = database.execute('SELECT grant FROM ssh_key_sessions WHERE token=?', (hashed,)).fetchone()
        if not row:
            if person and await self.requires_key(app, person['employee']):
                raise ControlError(401, '该账号已绑定公钥，请使用统一登录版客户端重新登录')
            return None
        if not person:
            raise ControlError(401, '请重新登录')
        cached = self.cache.get(hashed)
        if cached and cached[0] > time.monotonic():
            profile = cached[1]
        else:
            profile = (await self.request(app, 'queue-profile', {'grant': row['grant']}))['profile']
            self.cache[hashed] = (time.monotonic() + 1, profile)
        if person['employee'] != profile['employee'] or person['name'] != profile['name']:
            raise ControlError(403, '账号与公钥身份不一致，请联系管理员')
        return {**person, 'admin': profile['role'] == 'key_admin', 'registered': True,
                'key_authenticated': True, 'key_fingerprint': profile['fingerprint']}
