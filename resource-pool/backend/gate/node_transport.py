"""Fixed Python worker bootstrap over verified OpenSSH. Passwords stay in memory."""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import zipfile
from .core import Error, check, encode

BOOTSTRAP = """import base64,io,json,sys,tempfile,zipfile
p=json.load(sys.stdin)
with tempfile.TemporaryDirectory(prefix='resource-pool-bootstrap-') as d:
 z=zipfile.ZipFile(io.BytesIO(base64.b64decode(p.pop('bundle'),validate=True)))
 for n in z.namelist():
  if n.startswith('/') or '..' in n.split('/'): raise ValueError('invalid_bundle')
 z.extractall(d);sys.path.insert(0,d)
 from gate.node_remote import dispatch
 try: print(json.dumps(dispatch(p),sort_keys=True))
 except Exception as e: print(json.dumps({'error':getattr(e,'code',type(e).__name__)}));sys.exit(1)
"""


def target(value):
    check(isinstance(value, dict) and set(value) <= {'host', 'ssh_port', 'host_key_fingerprint'} and 'host' in value,
          code='invalid_ssh_target')
    host, port = value['host'], value.get('ssh_port', 22)
    check(isinstance(host, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}', host)
          and type(port) is int and 1 <= port <= 65535, code='invalid_ssh_target')
    fp = value.get('host_key_fingerprint')
    check(fp is None or isinstance(fp, str) and re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', fp), code='invalid_host_key_fingerprint')
    return {'host': host, 'ssh_port': port, **({'host_key_fingerprint': fp} if fp else {})}


def host_key(value):
    value = target(value)
    try:
        r = subprocess.run(['ssh-keyscan', '-T', '5', '-p', str(value['ssh_port']), value['host']],
                           capture_output=True, timeout=12)
    except (OSError, subprocess.TimeoutExpired):
        raise Error(503, 'ssh_host_key_scan_failed')
    keys = []
    for line in r.stdout.decode('ascii', errors='ignore').splitlines():
        if line.startswith('#'): continue
        fields = line.split()
        if len(fields) != 3 or fields[1] not in ('ssh-ed25519', 'ecdsa-sha2-nistp256', 'ssh-rsa'): continue
        try:
            fp = 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(fields[2], validate=True)).digest()).decode().rstrip('=')
        except ValueError: continue
        keys.append({'fingerprint': fp, 'key': fields[1] + ' ' + fields[2]})
    check(keys, 503, 'ssh_host_key_scan_failed')
    expected = value.get('host_key_fingerprint')
    if expected:
        matches = [k for k in keys if k['fingerprint'] == expected]
        check(matches, 409, 'ssh_host_key_changed_or_untrusted')
        return matches[0]
    return next((k for k in keys if k['key'].startswith('ssh-ed25519 ')), keys[0])


@contextlib.contextmanager
def askpass(password, directory):
    """The helper contains a socket address, never the password or a key."""
    if password is None:
        yield {}
        return
    check(os.name == 'posix', 503, 'password_bootstrap_requires_linux_manager')
    check(isinstance(password, str) and 1 <= len(password) <= 1024 and '\0' not in password and '\n' not in password,
          code='invalid_one_time_password')
    address = str(Path(directory) / 'askpass.sock')
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(address); os.chmod(address, 0o600); server.listen(2); server.settimeout(.2)
    stopped = threading.Event()
    def answer():
        while not stopped.is_set():
            try: connection, _ = server.accept()
            except socket.timeout: continue
            except OSError: break
            with connection:
                # The directory and socket are root-only. Never answer host-key prompts.
                prompt = connection.recv(2048).decode(errors='ignore').lower()
                connection.sendall((password if 'password' in prompt else '') .encode() + b'\n')
    helper = Path(directory) / 'askpass'
    helper.write_text('#!/usr/bin/python3\nimport socket,sys\ns=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\ns.connect(' + repr(address) + ')\ns.sendall(sys.argv[1].encode())\ns.shutdown(socket.SHUT_WR)\nsys.stdout.buffer.write(s.recv(8192))\n', encoding='utf-8')
    helper.chmod(0o700)
    thread = threading.Thread(target=answer, daemon=True); thread.start()
    try:
        yield {'SSH_ASKPASS': str(helper), 'SSH_ASKPASS_REQUIRE': 'force', 'DISPLAY': 'resource-pool:0'}
    finally:
        stopped.set(); server.close(); thread.join(timeout=1)


def bundle(config):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        for source in sorted(Path(__file__).parent.glob('*.py')):
                archive.writestr(zipfile.ZipInfo('gate/' + source.name), source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        collector = config.get('node_management', {}).get('collector_source_dir')
        if collector:
            for name in ('node_collector.py', 'process_exporter.py', 'job_origin.py', 'job_evidence.py'):
                p = Path(collector) / name
                check(p.is_file(), 503, 'collector_source_missing')
                archive.writestr(zipfile.ZipInfo('collector/' + name), p.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
    return base64.b64encode(stream.getvalue()).decode()


def call(config, value, action, data=None, connection=None):
    value = target(value)
    check(value.get('host_key_fingerprint'), 409, 'ssh_host_key_confirmation_required')
    key = host_key(value)
    connection = connection or {}
    check(isinstance(connection, dict) and set(connection) <= {'password'}, code='invalid_connection_fields')
    settings = config.get('node_management', {})
    with tempfile.TemporaryDirectory(prefix='resource-pool-ssh-') as folder:
        known = Path(folder) / 'known_hosts'
        address = '[' + value['host'] + ']:' + str(value['ssh_port']) if value['ssh_port'] != 22 else value['host']
        known.write_text(address + ' ' + key['key'] + '\n', encoding='ascii'); known.chmod(0o600)
        argv = ['ssh', '-T', '-p', str(value['ssh_port']), '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(known), '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'ConnectTimeout=8', '-o', 'ConnectionAttempts=1', '-o', 'NumberOfPasswordPrompts=1',
                '-o', 'IdentitiesOnly=yes', '-o', 'KbdInteractiveAuthentication=no']
        identity = settings.get('identity_file') or settings.get('ssh_identity_file')
        if identity: argv += ['-i', str(Path(identity).resolve())]
        if connection.get('password') is not None:
            argv += ['-o', 'PreferredAuthentications=password', '-o', 'PubkeyAuthentication=no']
        argv += ['-o', 'BatchMode=' + ('no' if connection.get('password') is not None else 'yes')]
        import shlex
        argv += ['root@' + value['host'], '/usr/bin/python3 -c ' + shlex.quote(BOOTSTRAP)]
        payload = {'action': action, 'bundle': bundle(config), 'data': data or {}}
        with askpass(connection.get('password'), folder) as extra:
            try:
                result = subprocess.run(argv, input=encode(payload), capture_output=True,
                                        env={**os.environ, **extra}, timeout=150, start_new_session=True)
            except subprocess.TimeoutExpired:
                raise Error(504, 'ssh_operation_timeout_reconcile_before_retry')
            except OSError:
                raise Error(503, 'ssh_client_unavailable')
        # Never return stderr; SSH banners and target exceptions may contain credentials.
        try: reply = json.loads(result.stdout.decode('utf-8').splitlines()[-1])
        except (ValueError, IndexError, UnicodeError): raise Error(503, 'ssh_authentication_or_bootstrap_failed')
        check(isinstance(reply, dict), 502, 'invalid_worker_reply')
        if result.returncode or 'error' in reply:
            code = reply.get('error', 'worker_operation_failed')
            raise Error(409, code if isinstance(code, str) and re.fullmatch(r'[A-Za-z0-9_]{1,100}', code) else 'worker_operation_failed')
        return reply
