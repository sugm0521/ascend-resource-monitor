#!/usr/bin/env python3
"""SSH-key-only source (179) and signing authority (183). No SSH/firewall executor."""
import argparse
import base64
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAMESPACE = 'ssh-key-admin@a5.local'
CONTACT = ''
MAX_BODY = 131072


class Failure(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def require(condition, status=400, code='invalid_request'):
    if not condition:
        raise Failure(status, code)


class Service:
    def __init__(self, config):
        self.config = config
        spec = importlib.util.spec_from_file_location('key_console_policy', config['pilot_path'])
        self.pilot = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.pilot)
        self.pilot.MAX_BODY = MAX_BODY
        self.root = Path(config['state_dir'])
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(self.root / 'console.sqlite'), check_same_thread=False)
        self.db.execute('CREATE TABLE IF NOT EXISTS replay(nonce TEXT PRIMARY KEY, expires REAL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS challenges(nonce TEXT PRIMARY KEY, message TEXT, used INTEGER, expires REAL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS state(name TEXT PRIMARY KEY, value TEXT)')
        self.db.commit()
        self.sessions = {}
        self.queue_tickets = {}
        self.queue_grants = {}
        self.last_poll = {'status': 'starting', 'at': 0}

    def encode(self, value):
        return self.pilot.encoded(value)

    def digest(self, value):
        return self.pilot.digest(value)

    def get(self, name):
        row = self.db.execute('SELECT value FROM state WHERE name=?', (name,)).fetchone()
        return json.loads(row[0]) if row else None

    def put(self, name, value):
        self.db.execute('INSERT OR REPLACE INTO state VALUES(?,?)', (name, self.encode(value).decode()))

    def audit(self, event, **values):
        with (self.root / 'audit.jsonl').open('ab') as stream:
            stream.write(self.encode({'at': time.time(), 'event': event, **values}) + b'\n')

    def rpc(self, base, path, value=None):
        require(base.startswith('http://'), 503, 'bridge_url_invalid')
        method = 'GET' if value is None else 'POST'
        raw = b'' if value is None else self.encode(value)
        key = self.config['bridge_key']
        headers = self.pilot.headers(key, 'key-console', method, path, raw)
        req = urllib.request.Request(base + path, data=raw if value is not None else None, headers=headers, method=method)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(req, timeout=8)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            body = response.read(65537)
            require(len(body) <= 65536, 503, 'bridge_response_too_large')
            expected = self.pilot.response_signature(key, 'key-console', headers['X-Nonce'], response.code, body)
            require(hmac.compare_digest(expected, response.headers.get('X-Response-Signature', '')), 503, 'bridge_response_invalid')
            result = json.loads(body)
            if response.code != 200:
                raise Failure(response.code, result.get('error', 'bridge_failure'))
            return result

    def bridge_auth(self, method, path, raw, headers):
        stamp, nonce = headers.get('X-Timestamp', ''), headers.get('X-Nonce', '')
        require(headers.get('X-Client-Id') == 'key-console' and re.fullmatch(r'[a-f0-9]{32}', nonce)
                and re.fullmatch(r'\d{9,12}', stamp), 401, 'bridge_auth_failed')
        require(abs(time.time() - int(stamp)) <= 90, 401, 'bridge_request_expired')
        expected = self.pilot.signature(self.config['bridge_key'], 'key-console', method, path, stamp, nonce, raw)
        require(hmac.compare_digest(expected, headers.get('X-Signature', '')), 401, 'bridge_auth_failed')
        with self.lock:
            self.db.execute('DELETE FROM replay WHERE expires < ?', (time.time(),))
            try:
                self.db.execute('INSERT INTO replay VALUES(?,?)', (nonce, time.time() + 181))
                self.db.commit()
            except sqlite3.IntegrityError:
                self.db.rollback()
                raise Failure(409, 'bridge_replay')

    def close(self):
        self.db.close()


class Authority(Service):
    def __init__(self, config):
        super().__init__(config)
        with self.lock:
            if self.get('canonical') is None:
                entries = self.manager('GET', '/v1/admin/ssh-keys')['entries']
                document = {'version': 0, 'entries': entries, 'baseline': self.digest(entries)}
                self.put('canonical', document)
                self.db.commit()
                self.pilot.atomic_json(self.root / 'accepted.json', document)

    def manager(self, method, path, value=None):
        require(path in ('/v1/admin/ssh-keys', '/v1/admin/static-status'), 403, 'ssh_keys_only')
        return self.pilot.request(self.config['operator'], method, path, value)

    def principals(self):
        registry = self.pilot.read_json(self.config['principals_file'])
        require(registry.get('version') == 1 and isinstance(registry.get('principals'), list), 503, 'identity_registry_invalid')
        return registry['principals']

    def principal(self, fingerprint):
        require(fingerprint not in (self.get('revoked_fingerprints') or []), 403, 'contact_required')
        listed = [e for e in (self.get('canonical') or {}).get('entries', []) if e['fingerprint'] == fingerprint]
        if listed:
            require(any(e['enabled'] and not e['simulation'] and (e['expires_at'] is None or e['expires_at'] > time.time()) for e in listed), 403, 'contact_required')
        registered = [p for p in self.principals() if p.get('fingerprint') == fingerprint]
        matches = [p for p in registered if p.get('enabled') is True]
        if not registered:
            entries = (self.get('canonical') or {}).get('entries', [])
            matches = [{'id': e['rule_id'], 'name': e['owner'], 'role': 'viewer',
                        'fingerprint': fingerprint, 'public_key': e['public_key']}
                       for e in entries if e['fingerprint'] == fingerprint and e['rule_id'].startswith('console-')
                       and e['enabled'] and not e['simulation'] and (e['expires_at'] is None or e['expires_at'] > time.time())]
        require(len(matches) == 1, 403, 'contact_required')
        p = matches[0]
        require(p.get('role') in ('viewer', 'key_admin') and re.fullmatch(r'[A-Za-z0-9_.-]{1,60}', p['id']), 403, 'identity_invalid')
        _, fp = self.pilot.public_key_info(p['public_key'])
        require(fp == fingerprint, 503, 'identity_registry_invalid')
        return p

    def profile(self, p):
        result = {k: p[k] for k in ('id', 'name', 'role', 'fingerprint')}
        employee = p.get('employee', p['id'])
        if re.fullmatch(r'[a-z][0-9]{8}', employee):
            result['employee'] = employee
        elif p['role'] == 'viewer':
            match = re.fullmatch(r'([a-z][0-9]{8})\s+(.{1,60})', p['name'])
            if match:
                result['employee'], result['name'] = match.groups()
        return result

    def queue_session(self, key):
        entry = self.sessions.get(key)
        require(entry and time.monotonic() < entry['idle'] and time.monotonic() < entry['absolute'], 401, 'login_expired')
        p = self.principal(entry['fingerprint'])
        profile = self.profile(p)
        require('employee' in profile, 403, 'employee_mapping_required')
        entry['idle'] = time.monotonic() + 1800
        return profile

    def queue_bridge(self, path, data):
        now = time.monotonic()
        self.queue_tickets = {k: v for k, v in self.queue_tickets.items() if v['expires'] > now}
        self.queue_grants = {k: v for k, v in self.queue_grants.items() if v['expires'] > now}
        if path == '/bridge/queue-legacy-policy':
            require(set(data) == {'employee'} and isinstance(data['employee'], str) and re.fullmatch(r'[a-z][0-9]{8}', data['employee']))
            known = set(self.get('managed_employees') or [])
            known.update(self.profile(p).get('employee') for p in self.principals())
            for entry in (self.get('canonical') or {}).get('entries', []):
                if entry['rule_id'].startswith('console-'):
                    match = re.fullmatch(r'([a-z][0-9]{8})\s+(.{1,60})', entry['owner'])
                    if match: known.add(match[1])
            return {'key_required': data['employee'] in known}
        if path == '/bridge/queue-ticket':
            require(set(data) == {'session', 'browser_nonce', 'origin'})
            require(isinstance(data['browser_nonce'], str) and re.fullmatch(r'[a-f0-9]{32}', data['browser_nonce']))
            require(isinstance(data['origin'], str) and re.fullmatch(r'http://127\.0\.0\.1:[0-9]{2,5}', data['origin']))
            self.session(data['session'])
            key = hashlib.sha256(data['session'].encode()).hexdigest()
            self.queue_session(key)
            require(len(self.queue_tickets) < 256, 429, 'too_many_pending_requests')
            ticket = secrets.token_urlsafe(32)
            self.queue_tickets[hashlib.sha256(ticket.encode()).hexdigest()] = {
                'session': key, 'browser_nonce': data['browser_nonce'], 'origin': data['origin'], 'expires': now + 60}
            return {'ticket': ticket, 'expires_in': 60}
        if path == '/bridge/queue-redeem':
            require(set(data) == {'ticket', 'browser_nonce', 'origin'})
            require(isinstance(data['ticket'], str) and len(data['ticket']) <= 120)
            key = hashlib.sha256(data['ticket'].encode()).hexdigest()
            ticket = self.queue_tickets.get(key)
            require(ticket and ticket['browser_nonce'] == data['browser_nonce'] and ticket['origin'] == data['origin'], 403, 'queue_ticket_invalid_or_used')
            profile = self.queue_session(ticket['session'])
            require(len(self.queue_grants) < 4096, 429, 'too_many_sessions')
            grant = secrets.token_urlsafe(32)
            self.queue_grants[hashlib.sha256(grant.encode()).hexdigest()] = {
                'session': ticket['session'], 'expires': self.sessions[ticket['session']]['absolute']}
            del self.queue_tickets[key]
            self.audit('queue_login', actor=profile['id'], employee=profile['employee'], role=profile['role'])
            return {'grant': grant, 'profile': profile}
        if path == '/bridge/queue-profile':
            require(set(data) == {'grant'} and isinstance(data['grant'], str) and len(data['grant']) <= 120)
            grant = self.queue_grants.get(hashlib.sha256(data['grant'].encode()).hexdigest())
            require(grant, 401, 'login_expired')
            return {'profile': self.queue_session(grant['session'])}
        raise Failure(404, 'ssh_keys_only')

    def session(self, token, admin=False):
        require(isinstance(token, str) and 20 <= len(token) <= 120, 401, 'login_required')
        key = hashlib.sha256(token.encode()).hexdigest()
        entry = self.sessions.get(key)
        require(entry and time.monotonic() < entry['idle'] and time.monotonic() < entry['absolute'], 401, 'login_expired')
        p = self.principal(entry['fingerprint'])
        require(not admin or p['role'] == 'key_admin', 403, 'public_key_admin_required')
        entry['idle'] = time.monotonic() + 1800
        return p

    def add_entry(self, intent, nonce, entries):
        require(isinstance(intent, dict) and set(intent) == {'owner', 'public_key', 'node_ids', 'expires_at'})
        require(isinstance(intent['owner'], str) and not any(ord(c) < 32 for c in intent['owner']))
        require(isinstance(intent['node_ids'], list) and intent['node_ids'] and len(set(intent['node_ids'])) == len(intent['node_ids']))
        require(all(n in self.config['nodes'] for n in intent['node_ids']), 403, 'target_not_allowed')
        expires = intent['expires_at']
        require(expires is None or type(expires) is int and expires > time.time(), 400, 'expiry_must_be_future')
        value = {'rule_id': 'console-' + nonce[:20], 'owner': intent['owner'], 'public_key': intent['public_key'],
                 'targets': [{'node_id': n, 'kind': 'host', 'account': 'root', 'ssh_port': 22} for n in intent['node_ids']],
                 'enabled': True, 'simulation': False, 'expires_at': expires}
        value = self.pilot.normalize_static_entries('ssh-keys', [value], self.config['nodes'])[0]
        require(value['fingerprint'] not in {e['fingerprint'] for e in entries}, 409, 'public_key_already_registered')
        candidate = self.pilot.normalize_static_entries('ssh-keys', entries + [value], self.config['nodes'])
        # Existing nodes retain their current wire cap. Do not silently publish an unreadable policy.
        for node in self.config['nodes']:
            filtered = [{**e, 'targets': [t for t in e['targets'] if t['node_id'] == node]} for e in candidate if any(t['node_id'] == node for t in e['targets'])]
            require(len(self.encode(filtered)) < 14000, 400, 'node_policy_capacity_reached')
        return candidate

    def remove_entry(self, intent, entries):
        require(isinstance(intent, dict) and set(intent) == {'rule_id', 'fingerprint'})
        matches = [e for e in entries if e['rule_id'] == intent['rule_id'] and e['fingerprint'] == intent['fingerprint']]
        require(len(matches) == 1, 409, 'public_key_changed_refresh_first')
        entry = matches[0]
        require(not entry['rule_id'].startswith('host-root-key-'), 403, 'machine_key_is_protected')
        candidate = [e for e in entries if e['rule_id'] != entry['rule_id']]
        admins = {p['fingerprint'] for p in self.principals() if p.get('role') == 'key_admin' and p.get('enabled') is True}
        if entry['fingerprint'] in admins:
            active = {e['fingerprint'] for e in candidate if e['enabled'] and not e['simulation'] and (e['expires_at'] is None or e['expires_at'] > time.time())}
            require(bool(admins & active), 409, 'last_administrator_is_protected')
        return candidate

    def challenge(self, data):
        purpose = data.get('purpose')
        require(purpose in ('login', 'add-key', 'remove-key', 'confirm-current'))
        if purpose == 'login':
            require(set(data) == {'purpose', 'fingerprint'})
            p = self.principal(data['fingerprint'])
            intent_b64 = ''
        else:
            require(set(data) == {'purpose', 'session', 'intent_b64'})
            p = self.session(data['session'], admin=True)
            intent_b64 = data['intent_b64']
            require(isinstance(intent_b64, str) and len(intent_b64) < 20000)
            require(purpose != 'confirm-current' or intent_b64 == '', 400, 'confirmation_has_no_changes')
        nonce = secrets.token_hex(20)
        current = self.get('canonical')
        message = {'namespace': NAMESPACE, 'purpose': purpose, 'fingerprint': p['fingerprint'], 'nonce': nonce,
                   'expires_at': int(time.time()) + 120, 'base_version': current['version'],
                   'base_digest': self.digest(current), 'intent_b64': intent_b64}
        result = {'message': self.encode(message).decode(), 'profile': self.profile(p)}
        if purpose in ('add-key', 'remove-key'):
            try:
                intent = json.loads(base64.b64decode(intent_b64, validate=True))
            except Exception:
                raise Failure(400, 'invalid_public_key_intent')
            result['candidate_entries'] = self.add_entry(intent, nonce, current['entries']) if purpose == 'add-key' else self.remove_entry(intent, current['entries'])
        elif purpose == 'confirm-current':
            result['candidate_entries'] = current['entries']
        self.db.execute('DELETE FROM challenges WHERE expires < ?', (time.time() - 86400,))
        require(self.db.execute('SELECT count(*) FROM challenges WHERE used=0 AND expires>?', (time.time(),)).fetchone()[0] < 256, 429, 'too_many_pending_requests')
        self.db.execute('INSERT INTO challenges VALUES(?,?,0,?)', (nonce, result['message'], message['expires_at']))
        self.db.commit()
        return result

    def verify(self, auth, purpose, consume=False):
        require(isinstance(auth, dict) and set(auth) == {'message', 'signature'})
        text, sig = auth['message'], auth['signature']
        require(isinstance(text, str) and len(text) < 24000 and isinstance(sig, str) and len(sig) < 12000)
        try:
            message = json.loads(text)
        except Exception:
            raise Failure(400, 'invalid_signed_message')
        require(message.get('namespace') == NAMESPACE and message.get('purpose') == purpose, 403, 'signature_context_invalid')
        row = self.db.execute('SELECT message,used,expires FROM challenges WHERE nonce=?', (message.get('nonce', ''),)).fetchone()
        require(row and row[0] == text and not row[1] and row[2] >= time.time(), 409, 'challenge_expired_or_used')
        p = self.principal(message.get('fingerprint'))
        require(purpose == 'login' or p['role'] == 'key_admin', 403, 'public_key_admin_required')
        with tempfile.TemporaryDirectory(prefix='key-signature-', dir=self.root) as folder:
            allowed, signature = Path(folder, 'allowed'), Path(folder, 'message.sig')
            allowed.write_text(p['id'] + ' namespaces="' + NAMESPACE + '" ' + p['public_key'] + '\n', encoding='utf-8')
            signature.write_text(sig, encoding='ascii')
            r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', str(allowed), '-I', p['id'], '-n', NAMESPACE, '-s', str(signature)],
                               input=text.encode(), capture_output=True, timeout=8)
            require(r.returncode == 0, 403, 'signature_invalid')
        if consume:
            self.db.execute('UPDATE challenges SET used=1 WHERE nonce=?', (message['nonce'],))
            self.db.commit()
        return p, message

    def validate_document(self, document):
        require(isinstance(document, dict) and set(document) == {'version', 'entries', 'authorization'}, 400, 'source_document_invalid')
        purpose = json.loads(document['authorization']['message']).get('purpose')
        require(purpose in ('add-key', 'remove-key', 'confirm-current'), 403, 'signature_context_invalid')
        p, message = self.verify(document['authorization'], purpose)
        current = self.get('canonical')
        require(message['base_version'] == current['version'] and message['base_digest'] == self.digest(current)
                and document['version'] == current['version'] + 1, 409, 'source_version_conflict')
        if purpose in ('add-key', 'remove-key'):
            intent = json.loads(base64.b64decode(message['intent_b64'], validate=True))
            expected = self.add_entry(intent, message['nonce'], current['entries']) if purpose == 'add-key' else self.remove_entry(intent, current['entries'])
        else:
            require(message['intent_b64'] == '', 403, 'confirmation_has_no_changes')
            expected = current['entries']
        require(document['entries'] == expected, 403, 'source_content_changed')
        require(len(self.encode(document)) < 40000, 400, 'source_capacity_reached')
        return p, message

    def state_for(self, p):
        result = {'profile': self.profile(p), 'contact': CONTACT, 'mode': 'observe-only', 'gate_enabled': False}
        if p['role'] == 'key_admin':
            current = self.get('canonical')
            status = self.manager('GET', '/v1/admin/static-status')
            result.update({'version': current['version'], 'entries': current['entries'], 'nodes': self.config['nodes'],
                           'identities': [self.profile(identity) for identity in self.principals() if identity.get('enabled')],
                           'pull_status': self.last_poll, 'key_revision': status['key_revision'],
                           'sync': [{'node_id': n['node_id'], 'online': n['online'], 'key_revision': (n.get('receipt') or {}).get('key_revision')} for n in status['nodes']]})
        return result

    def bridge(self, method, path, data):
        with self.lock:
            if method == 'POST' and path in ('/bridge/queue-ticket', '/bridge/queue-redeem', '/bridge/queue-profile', '/bridge/queue-legacy-policy'):
                return self.queue_bridge(path, data)
            if path == '/bridge/challenge' and method == 'POST':
                return self.challenge(data)
            if path == '/bridge/login' and method == 'POST':
                p, _ = self.verify(data, 'login', consume=True)
                token = secrets.token_urlsafe(32)
                self.sessions[hashlib.sha256(token.encode()).hexdigest()] = {'fingerprint': p['fingerprint'], 'idle': time.monotonic() + 1800, 'absolute': time.monotonic() + 28800}
                self.audit('login', actor=p['id'], role=p['role'])
                return {'session': token, 'profile': self.profile(p)}
            if path == '/bridge/state' and method == 'POST':
                return self.state_for(self.session(data.get('session')))
            if path == '/bridge/logout' and method == 'POST':
                token = data.get('session', '')
                self.sessions.pop(hashlib.sha256(token.encode()).hexdigest(), None)
                return {'status': 'logged_out'}
            if path == '/bridge/validate' and method == 'POST':
                p = self.session(data.get('session'), admin=True)
                actor, _ = self.validate_document(data.get('document'))
                require(actor['fingerprint'] == p['fingerprint'], 403, 'signer_session_mismatch')
                return {'status': 'signature_valid'}
        raise Failure(404, 'ssh_keys_only')

    def finish_pending(self):
        pending = self.get('pending')
        if not pending:
            return
        document = pending['document']
        current = self.manager('GET', '/v1/admin/ssh-keys')
        if current['entries'] != document['entries']:
            self.manager('POST', '/v1/admin/ssh-keys', {'request_id': 'console-' + secrets.token_hex(16),
                         'source_revision': current['source_revision'] + 1, 'entries': document['entries']})
        old_fingerprints = {e['fingerprint'] for e in self.get('canonical')['entries']}
        new_fingerprints = {e['fingerprint'] for e in document['entries']}
        revoked = (set(self.get('revoked_fingerprints') or []) | (old_fingerprints - new_fingerprints)) - new_fingerprints
        managed = set(self.get('managed_employees') or [])
        for entry in self.get('canonical')['entries'] + document['entries']:
            if entry['rule_id'].startswith('console-'):
                match = re.fullmatch(r'([a-z][0-9]{8})\s+(.{1,60})', entry['owner'])
                if match: managed.add(match[1])
        self.put('managed_employees', sorted(managed))
        self.put('revoked_fingerprints', sorted(revoked))
        self.put('canonical', document)
        self.db.execute('DELETE FROM state WHERE name=?', ('pending',))
        self.db.commit()
        removed = old_fingerprints - new_fingerprints
        self.sessions = {k: v for k, v in self.sessions.items() if v['fingerprint'] not in removed}
        self.queue_grants = {k: v for k, v in self.queue_grants.items() if v['session'] in self.sessions}
        self.queue_tickets = {k: v for k, v in self.queue_tickets.items() if v['session'] in self.sessions}
        self.pilot.atomic_json(self.root / 'accepted.json', document)
        history = self.root / 'history'
        history.mkdir(exist_ok=True)
        self.pilot.atomic_json(history / ('%08d.json' % document['version']), document)
        self.audit('accepted', actor=pending['actor'], version=document['version'], digest=self.digest(document))

    def poll_once(self):
        with self.lock:
            self.finish_pending()
        # Never hold the authority lock while asking the source for data.
        snapshot = self.rpc(self.config['source_url'], '/bridge/snapshot')
        raw = base64.b64decode(snapshot['raw'], validate=True)
        observed_hash = snapshot['sha256']
        with self.lock:
            current = self.get('canonical')
            if raw == self.encode(current) + b'\n':
                self.last_poll = {'status': 'synchronized', 'version': current['version'], 'at': time.time()}
                return self.last_poll
            try:
                candidate = json.loads(raw)
                actor, message = self.validate_document(candidate)
            except (Failure, self.pilot.Invalid, ValueError, TypeError, KeyError, UnicodeError) as exc:
                self.audit('source_rejected', reason=getattr(exc, 'code', type(exc).__name__), observed_hash=observed_hash)
                try:
                    reply = self.rpc(self.config['source_url'], '/bridge/repair', {'expected_hash': observed_hash, 'document': current})
                    state = 'repaired' if reply['status'] == 'repaired' else 'retry'
                except Exception:
                    state = 'repair_pending_or_concurrent_change'
                self.last_poll = {'status': state, 'version': current['version'], 'at': time.time()}
                return self.last_poll
            self.put('pending', {'document': candidate, 'actor': actor['id']})
            self.db.execute('UPDATE challenges SET used=1 WHERE nonce=?', (message['nonce'],))
            self.db.commit()
            self.finish_pending()
            self.last_poll = {'status': 'accepted', 'version': candidate['version'], 'at': time.time()}
            return self.last_poll

    def poll(self, stop):
        while not stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                self.last_poll = {'status': 'source_or_manager_unavailable', 'error': type(exc).__name__, 'at': time.time()}
            self.pilot.atomic_json(self.root / 'sync-status.json', self.last_poll)
            stop.wait(self.config.get('poll_seconds', 5))


class Source(Service):
    def snapshot(self):
        path = self.root / 'source.json'
        if not path.exists():
            return b'', 'missing'
        digest = hashlib.sha256()
        raw = bytearray()
        with path.open('rb') as stream:
            while True:
                block = stream.read(65536)
                if not block:
                    break
                digest.update(block)
                if len(raw) < 40001:
                    raw.extend(block[:40001 - len(raw)])
        return bytes(raw), digest.hexdigest()

    def bridge(self, method, path, data):
        with self.lock:
            if method == 'GET' and path == '/bridge/snapshot':
                raw, digest = self.snapshot()
                return {'raw': base64.b64encode(raw if len(raw) < 40000 else b'oversized').decode(), 'sha256': digest}
            if method == 'POST' and path == '/bridge/repair':
                require(set(data) == {'expected_hash', 'document'})
                raw, digest = self.snapshot()
                require(digest == data['expected_hash'], 409, 'source_changed_during_repair')
                require(isinstance(data['document'], dict) and len(self.encode(data['document'])) < 40000)
                folder = self.root / 'quarantine'
                folder.mkdir(exist_ok=True)
                name = '%d-%s.json' % (time.time_ns(), digest[:16])
                if digest == 'missing':
                    (folder / name).write_bytes(b'')
                else:
                    shutil.copyfile(self.root / 'source.json', folder / name)
                self.pilot.atomic_json(self.root / 'source.json', data['document'])
                self.audit('source_repaired', previous_hash=digest, backup=name, version=data['document']['version'])
                return {'status': 'repaired'}
        raise Failure(404, 'ssh_keys_only')

    def client(self, path, data):
        route = {'/client/challenge': '/bridge/challenge', '/client/login': '/bridge/login',
                 '/client/state': '/bridge/state', '/client/logout': '/bridge/logout',
                 '/client/queue-ticket': '/bridge/queue-ticket', '/client/queue-redeem': '/bridge/queue-redeem',
                 '/client/queue-profile': '/bridge/queue-profile', '/client/queue-legacy-policy': '/bridge/queue-legacy-policy'}
        if path in route:
            return self.rpc(self.config['authority_url'], route[path], data)
        if path == '/client/publish':
            require(set(data) == {'session', 'document'})
            # Validate outside the source lock; this avoids a source/authority deadlock.
            self.rpc(self.config['authority_url'], '/bridge/validate', data)
            document = data['document']
            with self.lock:
                raw, _ = self.snapshot()
                try:
                    current = json.loads(raw)
                except Exception:
                    raise Failure(409, 'wait_for_source_repair')
                require(document['version'] == current['version'] + 1, 409, 'source_has_pending_update')
                self.pilot.atomic_json(self.root / 'source.json', document)
                self.audit('source_published', version=document['version'])
            return {'status': 'submitted_waiting_for_183', 'version': document['version']}
        raise Failure(404, 'ssh_keys_only')


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, service):
        self.service = service
        self.slots = threading.BoundedSemaphore(12)
        super().__init__(address, Handler)

    def get_request(self):
        conn, address = super().get_request()
        conn.settimeout(8)
        return conn, address

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = 'SSHKeyConsole/1'
    sys_version = ''

    def log_message(self, *_):
        pass

    def answer(self, status, value):
        svc = self.server.service
        body = svc.encode(value)
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        nonce = self.headers.get('X-Nonce', '')
        if re.fullmatch(r'[a-f0-9]{32}', nonce):
            self.send_header('X-Response-Signature', svc.pilot.response_signature(svc.config['bridge_key'], 'key-console', nonce, status, body))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def serve(self):
        svc = self.server.service
        try:
            require(not self.headers.get('Transfer-Encoding') and len(self.headers.get_all('Content-Length', [])) <= 1)
            size = self.headers.get('Content-Length', '0')
            require(re.fullmatch(r'\d{1,6}', size) and int(size) <= MAX_BODY, 413, 'request_too_large')
            if self.command == 'POST':
                require(self.headers.get_content_type() == 'application/json', 415, 'json_required')
            raw = self.rfile.read(int(size))
            require(len(raw) == int(size), 400, 'incomplete_request')
            data = json.loads(raw) if raw else {}
            require(isinstance(data, dict))
            if self.path == '/healthz' and self.command == 'GET':
                value = {'service': 'ssh-key-console', 'role': svc.config['role'], 'contact': CONTACT, 'gate_enabled': False}
            elif self.path.startswith('/bridge/'):
                svc.bridge_auth(self.command, self.path, raw, self.headers)
                value = svc.bridge(self.command, self.path, data)
            elif isinstance(svc, Source) and self.path.startswith('/client/') and self.command == 'POST':
                peer = ipaddress.ip_address(self.client_address[0])
                require(peer.is_loopback or str(peer) in svc.config.get('local_client_addresses', []), 403, 'use_ssh_tunnel')
                require(not self.headers.get('Origin'), 403, 'native_client_required')
                value = svc.client(self.path, data)
            else:
                raise Failure(404, 'ssh_keys_only')
            self.answer(200, value)
        except Failure as exc:
            self.answer(exc.status, {'error': exc.code, 'contact': CONTACT})
        except svc.pilot.Invalid as exc:
            self.answer(exc.status, {'error': exc.code, 'contact': CONTACT})
        except (json.JSONDecodeError, UnicodeError, ValueError, TypeError, KeyError):
            self.answer(400, {'error': 'invalid_request'})
        except (socket.timeout, BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as exc:
            self.answer(503, {'error': 'service_unavailable', 'type': type(exc).__name__})

    do_GET = serve
    do_POST = serve


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--config', required=True)
    args = p.parse_args()
    config = json.loads(Path(args.config).read_text())
    if str(config.get('principals_file', '')).startswith('credential:'):
        config['principals_file'] = str(Path(os.environ['CREDENTIALS_DIRECTORY'], config['principals_file'].split(':', 1)[1]))
    service = Authority(config) if config['role'] == 'authority' else Source(config)
    server = Server((config['bind'], config['port']), service)
    stop = threading.Event()
    if isinstance(service, Authority):
        threading.Thread(target=service.poll, args=(stop,), daemon=True).start()
    print(json.dumps({'event': 'started', 'role': config['role'], 'gate_enabled': False}), flush=True)
    try:
        server.serve_forever()
    finally:
        stop.set()
        server.server_close()
        service.close()


if __name__ == '__main__':
    main()
