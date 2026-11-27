"""Explicit observe-mode managed-key synchronization, independent of admission gates.

Only a fresh authenticated and acknowledged Worker snapshot may call reconcile.
Previously managed fingerprints are retained durably before touching SSH files.
No SSH daemon configuration, PAM, password policy, firewall or sessions are changed.
"""
import base64
import datetime
import hashlib
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import subprocess
import tempfile
import time

from . import cache_guard
from .core import Error, check, load, save, sha
from .executor_support import includes, process_lock, root_owned_path
from .legacy_policy import public_key_info


def fingerprint(line):
    # Read only the first three shell-like fields. Comments need not be valid
    # shell syntax; quoted command/from options can contain spaces and escapes.
    try:
        lexer = shlex.shlex(line.decode('utf-8', errors='surrogateescape'), posix=True)
        lexer.whitespace_split = True
        lexer.commenters = '#'
        fields = []
        for _ in range(3):
            word = lexer.get_token()
            if word == lexer.eof: break
            fields.append(word)
            if len(fields) >= 2 and fields[-2].startswith(('ssh-', 'ecdsa-', 'sk-')):
                return public_key_info(' '.join(fields[-2:]))[1]
    except Exception:
        pass
    return None


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def sync_directory(path):
    if os.name == 'posix':
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)


def durable_save(path, value):
    save(path, value)
    sync_directory(Path(path).parent)


def inspect_file(path):
    path = Path(path)
    check(not path.is_symlink(), 409, 'key_sync_symlink_rejected')
    if not path.exists(): return {'raw': b'', 'stat': None, 'attrs': {}}
    st = path.stat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 409, 'key_sync_regular_single_link_required')
    check(st.st_size <= 1048576, 413, 'authorized_keys_too_large')
    raw = path.read_bytes()
    attrs = {k: os.getxattr(path, k) for k in os.listxattr(path)} if hasattr(os, 'listxattr') else {}
    return {'raw': raw, 'stat': st, 'attrs': attrs}


def unchanged(path, before):
    after = inspect_file(path)
    def identity(st):
        return None if st is None else (st.st_ino, st.st_dev, st.st_mtime_ns, st.st_ctime_ns,
                                        st.st_size, st.st_uid, st.st_gid, st.st_mode)
    return (identity(before['stat']) == identity(after['stat']) and
            before['raw'] == after['raw'] and before['attrs'] == after['attrs'])


def replace_file(path, before, raw):
    """Atomic per file; preserve owner/mode/ACL/SELinux, detect concurrent edits.

    Manual writers must pause synchronization or use key-sync/executor.lock:
    POSIX cannot compare-and-swap a path against noncooperating external writers.
    """
    path = Path(path)
    check(unchanged(path, before), 409, 'authorized_keys_changed_concurrently')
    fd, tmp = tempfile.mkstemp(prefix='.ssh-gate-key-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        st = before['stat']
        if st is not None and hasattr(os, 'chown'): os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, stat.S_IMODE(st.st_mode) if st else 0o600)
        for name, value in before['attrs'].items(): os.setxattr(tmp, name, value)
        # Do not accidentally give a newly created SSH file a temporary-file
        # SELinux type. Existing files retain their exact security context.
        if st is None and Path('/sys/fs/selinux/enforce').exists():
            label = subprocess.run(['matchpathcon', '-n', str(path)], capture_output=True, timeout=10)
            check(label.returncode == 0, 409, 'key_sync_selinux_context_unavailable')
            os.setxattr(tmp, 'security.selinux', label.stdout.strip() + b'\0')
        check(unchanged(path, before), 409, 'authorized_keys_changed_concurrently')
        with open(tmp, 'r+b') as stream: os.fsync(stream.fileno())
        os.replace(tmp, path); sync_directory(path.parent)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def resolve(config, snapshot):
    check(os.name == 'posix' and os.geteuid() == 0, 403, 'linux_root_required')
    import pwd
    opts = config.get('key_sync', {})
    conf = Path(opts.get('sshd_config', '/etc/ssh/sshd_config'))
    sshd = opts.get('sshd', '/usr/sbin/sshd')
    for path in (conf, Path(sshd), Path(config['root'])): root_owned_path(path)
    # Conditional AuthorizedKeysFile/AuthenticationMethods cannot safely be
    # inferred from one test connection. Initial support requires no Match.
    for path in includes(conf): root_owned_path(path)
    result = subprocess.run([sshd, '-T', '-f', str(conf)], capture_output=True, timeout=15)
    check(result.returncode == 0, 409, 'key_sync_sshd_validation_failed')
    values = {}
    for line in result.stdout.decode().splitlines():
        key, _, value = line.partition(' ')
        values.setdefault(key, []).append(value)
    check(values.get('pubkeyauthentication') == ['yes'] and
          values.get('permitrootlogin', ['no'])[0] in ('yes', 'without-password', 'prohibit-password') and
          values.get('authenticationmethods') == ['any'], 409, 'key_sync_unsupported_authentication')
    ports = sorted(int(p) for p in values['port'])
    home = Path(pwd.getpwnam('root').pw_dir)
    files = []
    for item in values.get('authorizedkeysfile', ['none'])[0].split():
        check(item != 'none', 409, 'key_sync_authorized_keys_disabled')
        item = item.replace('%%', '\0').replace('%h', str(home)).replace('%u', 'root').replace('%U', '0')
        check('%' not in item, 409, 'key_sync_unsupported_path_token')
        path = Path(item.replace('\0', '%'))
        if not path.is_absolute(): path = home / path
        check('..' not in path.parts, 409, 'key_sync_unsafe_path')
        for parent in (path, *path.parents):
            check(not parent.is_symlink(), 409, 'key_sync_symlink_rejected')
            if parent.exists(): root_owned_path(parent)
        # No arbitrary tree creation: only the root account's .ssh directory.
        check(path.parent.exists() or path.parent == home / '.ssh', 409, 'key_sync_parent_missing')
        if path not in files: files.append(path)
    check(files, 409, 'key_sync_authorized_keys_disabled')
    version = subprocess.run([sshd, '-V'], capture_output=True, timeout=10)
    found = re.search(rb'OpenSSH_(\d+)\.(\d+)', version.stderr + version.stdout)
    # Require the validated OpenSSH 9+ family for UTC expiry-time syntax,
    # rather than guessing older vendor backports.
    utc_expiry = bool(found and int(found[1]) >= 9)
    return files, ports, utc_expiry


def desired(snapshot, now, ports):
    entries = snapshot['ssh-keys']['entries']
    check(isinstance(entries, list), 409, 'key_sync_invalid_entries')
    active = {}
    for entry in entries:
        if not entry['enabled'] or entry.get('simulation') or (entry.get('expires_at') is not None and entry['expires_at'] <= now):
            continue
        targets = [t for t in entry['targets'] if t['node_id'] == snapshot['node_id']]
        if not targets: continue
        check(all(t['kind'] == 'host' and t['account'] == 'root' and t['ssh_port'] in ports for t in targets),
              409, 'key_sync_only_root_host_supported')
        key, fp = public_key_info(entry['public_key'])
        check(fp == entry['fingerprint'], 409, 'key_sync_fingerprint_mismatch')
        expiry = entry.get('expires_at')
        if fp in active:
            previous = active[fp]['expires_at']
            expiry = None if previous is None or expiry is None else max(previous, expiry)
        active[fp] = {'key': key, 'expires_at': expiry}
    return active


def reconcile(config, cached, dry_run=False):
    root = Path(config['root'])
    snapshot = cached['snapshot']
    policy = snapshot['policy']
    mode = 'managed' if dry_run else policy.get('ssh_key_sync', 'off')
    base = {'mode': mode, 'revision': snapshot['revision'], 'at': int(time.time()),
            'gate_applied': False, 'ssh_authorization_applied': False, 'system_mutations': 0}
    if mode == 'off': return {**base, 'status': 'disabled'}
    check(mode == 'managed' and policy['mode'] == 'observe' and policy['ssh_keys_enabled'],
          409, 'key_sync_requires_observe_keys_enabled')
    check(cache_guard.enabled(root), 409, 'key_sync_authenticated_cache_required')
    cache_guard.verify(root, cached)
    check(sha(snapshot) == cached['sha256'], 409, 'key_sync_snapshot_hash_mismatch')
    check(0 <= time.time() - cached['received_at'] <= 90, 409, 'key_sync_fresh_snapshot_required')
    old_gate = root / 'enforcement' / 'applied.json'
    check(not old_gate.exists() or not load(old_gate).get('applied'), 409, 'key_sync_active_gate_conflict')
    files, ports, utc_expiry = resolve(config, snapshot)
    directory = root / 'key-sync'
    directory.mkdir(mode=0o700, exist_ok=True)
    root_owned_path(directory)
    with process_lock(directory):
        state_file = directory / 'state.json'
        marker = directory / 'initialized.json'
        identity = {'instance_id': snapshot['instance_id'], 'node_id': snapshot['node_id'], 'paths': [str(p) for p in files]}
        if state_file.exists():
            state = load(state_file)
            check(all(state[k] == v for k, v in identity.items()), 409, 'key_sync_identity_or_paths_changed')
            check(snapshot['revision'] >= state['revision'], 409, 'key_sync_revision_rollback')
            check(snapshot['revision'] != state['revision'] or cached['sha256'] == state['sha256'], 409, 'key_sync_revision_content_changed')
            check(cached['server_time'] >= state.get('server_time', 0), 409, 'key_sync_older_response_rejected')
        else:
            check(not marker.exists(), 409, 'key_sync_tracking_state_missing')
            state = {**identity, 'managed': [], 'owned': {}, 'id': secrets.token_hex(8)}
        active = desired(snapshot, time.time() + cached['clock_offset'], ports)
        retired = set(state['managed']) - set(active)
        before = {str(p): inspect_file(p) for p in files}
        lines = {p: b['raw'].splitlines(keepends=True) for p, b in before.items()}
        removed = 0
        for path in lines:
            kept = [line for line in lines[path] if fingerprint(line) not in retired]
            removed += len(lines[path]) - len(kept)
            lines[path] = kept
        present = {fingerprint(line) for rows in lines.values() for line in rows}
        added = 0
        external_expiring = 0
        owned = dict(state['owned'])
        for fp, item in active.items():
            expiry = item['expires_at']
            prefix = ''
            if expiry is not None:
                check(utc_expiry, 409, 'key_sync_temporary_keys_require_openssh9')
                prefix = 'expiry-time="' + datetime.datetime.fromtimestamp(expiry, datetime.timezone.utc).strftime('%Y%m%d%H%M%SZ') + '" '
            line = (prefix + item['key'] + ' ssh-gate-managed:' + state['id'] + '\n').encode()
            old_owned = owned.get(fp, [])
            if fp not in present:
                target = str(files[0])
                # Preserve legacy bytes, including a missing terminal newline.
                if lines[target] and not lines[target][-1].endswith(b'\n'): lines[target].append(b'\n')
                lines[target].append(line); owned[fp] = list(set(old_owned + [line.decode()])); added += 1
            elif old_owned:
                replaced = False
                for path, rows in lines.items():
                    for index, old_line in enumerate(rows):
                        if old_line.decode('utf-8', errors='replace') in old_owned: rows[index] = line; replaced = True
                if replaced: owned[fp] = list(set(old_owned + [line.decode()]))
                elif expiry is not None: external_expiring += 1
            elif expiry is not None:
                external_expiring += 1
        changes = {path: b''.join(rows) for path, rows in lines.items() if b''.join(rows) != before[path]['raw']}
        if dry_run:
            return {**base, 'status': 'managed_keys_plan', 'added_lines': added, 'removed_lines': removed,
                    'active_fingerprints': sorted(active), 'retired_fingerprints': sorted(retired),
                    'changed_files': list(changes), 'account': 'root', 'shared_sshd_ports': ports,
                    'existing_temporary_lines_without_managed_expiry': external_expiring}
        # Adoption precedes file mutations: a crash cannot leave an added key
        # untracked. Ever-managed keys also remain tracked while the switch is off.
        state.update(revision=snapshot['revision'], sha256=cached['sha256'], server_time=cached['server_time'],
                     managed=sorted(set(state['managed']) | set(active)), owned=owned)
        durable_save(state_file, state)
        durable_save(marker, identity)
        txid = str(time.time_ns()) + '-' + secrets.token_hex(3)
        record = {'id': txid, 'revision': snapshot['revision'], 'files': {}, 'completed': []}
        for path, raw in changes.items():
            record['files'][path] = {'before': base64.b64encode(before[path]['raw']).decode(),
                'before_sha256': digest(before[path]['raw']), 'after_sha256': digest(raw),
                'existed': before[path]['stat'] is not None}
        journal = directory / 'transactions' / (txid + '.json')
        if changes: durable_save(journal, record)
        for path, raw in changes.items():
            parent = Path(path).parent
            if not parent.exists(): parent.mkdir(mode=0o700)
            replace_file(path, before[path], raw)
            record['completed'].append(path); durable_save(journal, record)
        return {**base, 'status': 'managed_keys_synced', 'ssh_authorization_applied': True,
                'system_mutations': len(changes), 'added_lines': added, 'removed_lines': removed,
                'active_fingerprints': len(active), 'tracked_fingerprints': len(state['managed']),
                'existing_temporary_lines_without_managed_expiry': external_expiring,
                'account': 'root', 'shared_sshd_ports': ports, 'transaction': txid if changes else None}


def detach(root):
    """Offline retirement: remove ever-managed keys, preserve all other lines.

    The manager must verify an independent SSH recovery connection before this
    is called. No empty policy, off switch, or lost contact invokes detach.
    """
    root = Path(root)
    check(os.name == 'posix' and os.geteuid() == 0, 403, 'linux_root_required')
    directory = root / 'key-sync'
    if not directory.exists(): return {'status': 'detached', 'removed_lines': 0}
    with process_lock(directory):
        state_file = directory / 'state.json'
        if not state_file.exists():
            check(not (directory / 'initialized.json').exists(), 409, 'key_sync_tracking_state_missing')
            return {'status': 'detached', 'removed_lines': 0}
        state = load(state_file)
        cfg = load(root / 'runtime.json')
        check(state['instance_id'] == cfg['instance_id'] and state['node_id'] == cfg['node_id'],
              409, 'key_sync_identity_or_paths_changed')
        retired = set(state['managed'])
        removed = 0
        for value in state['paths']:
            path = Path(value)
            before = inspect_file(path)
            rows = before['raw'].splitlines(keepends=True)
            kept = [line for line in rows if fingerprint(line) not in retired]
            if rows != kept:
                # Durable original bytes are retained before any mutation.
                txid = 'retire-' + secrets.token_hex(12)
                durable_save(directory / 'transactions' / (txid + '.json'),
                             {'status': 'retirement', 'path': str(path), 'before': base64.b64encode(before['raw']).decode(),
                              'after_sha256': digest(b''.join(kept))})
                replace_file(path, before, b''.join(kept))
                removed += len(rows) - len(kept)
        result = {'status': 'detached', 'removed_lines': removed, 'at': int(time.time())}
        durable_save(directory / 'retirement.json', result)
        return result


def run(config, cached):
    """Keep synchronization failures visible without suppressing auth-log collection."""
    try:
        status = reconcile(config, cached)
    except Exception as exc:
        status = {'status': 'key_sync_failed', 'mode': cached['snapshot']['policy'].get('ssh_key_sync', 'off'),
                  'revision': cached['snapshot']['revision'], 'error': getattr(exc, 'code', type(exc).__name__),
                  'at': int(time.time()), 'gate_applied': False, 'ssh_authorization_applied': False,
                  'system_mutations': 'unknown_see_transactions'}
    save(Path(config['root']) / 'cache' / 'ssh-key-sync-status.json', status)
    return status
