"""Explicit arming/preflight helpers. No automatic apply path."""
import datetime
import contextlib
import glob
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from .core import Error, check, encode, load, save, sha

@contextlib.contextmanager
def process_lock(directory):
    with (Path(directory) / 'executor.lock').open('a+b') as stream:
        if os.name == 'posix':
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == 'posix':
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write_bytes(path, raw, mode=384):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix='.ssh-gate-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def root_owned_path(path):
    path = Path(path).absolute()
    for parent in (path, *path.parents):
        st = parent.stat()
        check(st.st_uid == 0 and (not st.st_mode & 18), 409, 'root_owned_nonwritable_path_required')

def includes(config_path, main_raw=None):
    files, visited = ({}, set())

    def scan(path, raw=None):
        path = Path(path).resolve()
        check(path not in visited and len(visited) < 64, 409, 'recursive_or_excessive_includes')
        visited.add(path)
        raw = path.read_bytes() if raw is None else raw
        check(len(raw) <= 262144, 413, 'sshd_config_too_large')
        files[str(path)] = hashlib.sha256(raw).hexdigest()
        for line in raw.decode('utf-8').splitlines():
            line = re.sub('^(\\s*[A-Za-z][A-Za-z0-9]*)\\s*=\\s*', '\\1 ', line)
            words = shlex.split(line, comments=True)
            if not words:
                continue
            check(words[0].lower() != 'match', 409, 'existing_match_requires_manual_integration')
            if words[0].lower() == 'include':
                for pattern in words[1:]:
                    check(os.path.isabs(pattern), 409, 'relative_include_requires_manual_integration')
                    for included in sorted(glob.glob(pattern)):
                        scan(included)
    scan(config_path, main_raw)
    return files

class ExecutorBase:

    def __init__(self, root, runner=subprocess.run):
        self.root = Path(root)
        self.directory = self.root / 'enforcement'
        self.arm_file = self.directory / 'arm.json'
        self.state_file = self.directory / 'applied.json'
        self.runner = runner
        self.lock = threading.RLock()

    def run(self, argv):
        result = self.runner(argv, capture_output=True, timeout=15)
        check(result.returncode == 0, 409, 'sshd_validation_or_reload_failed')
        return result.stdout.decode('utf-8') if isinstance(result.stdout, bytes) else result.stdout

    def arm(self, config_path, sshd, reload_unit, recovery_fingerprint, ssh_port=22):
        check(os.name == 'posix' and os.geteuid() == 0, 403, 'linux_root_required')
        check(not self.arm_file.exists(), 409, 'executor_already_armed')
        config_path = Path(config_path).absolute()
        check(config_path.is_file() and (not config_path.is_symlink()), code='regular_sshd_config_required')
        check(Path(sshd).is_absolute() and Path(sshd).is_file(), code='absolute_sshd_binary_required')
        systemctl = shutil.which('systemctl')
        check(systemctl, 409, 'systemd_required_for_executor')
        for protected in (self.root, config_path, Path(sshd).resolve(), Path(systemctl).resolve()):
            root_owned_path(protected)
        check(re.fullmatch('[A-Za-z0-9_.@-]+', reload_unit), code='invalid_reload_unit')
        check(type(ssh_port) is int and 1 <= ssh_port <= 65535)
        check(re.fullmatch('/[A-Za-z0-9_./-]+', str(self.root)), code='executor_root_path_must_be_simple_absolute')
        cached = load(self.root / 'cache' / 'snapshot.json')
        self._recovery(cached['snapshot'], recovery_fingerprint)
        self.directory.mkdir(mode=448, exist_ok=True)
        root_owned_path(self.directory)
        check(not (self.directory / 'pending.json').exists(), 409, 'interrupted_apply_requires_recovery')
        backup = self.directory / 'original-sshd_config'
        raw = config_path.read_bytes()
        baseline = includes(config_path, raw)
        for included in baseline:
            root_owned_path(included)
        self.run([sshd, '-t', '-f', str(config_path)])
        write_bytes(backup, raw, config_path.stat().st_mode & 511)
        save(self.arm_file, {'sshd_config': str(config_path), 'sshd': sshd, 'reload_unit': reload_unit, 'ssh_port': ssh_port, 'systemctl': systemctl, 'recovery_fingerprint': recovery_fingerprint, 'baseline': baseline, 'original_sha256': file_hash(backup)})
        self.state_file.unlink(missing_ok=True)
        return {'status': 'armed_only', 'applied': False}

    @staticmethod
    def _recovery(snapshot, fingerprint):
        check(any((e['fingerprint'] == fingerprint and e['enabled'] and (not e.get('simulation')) and (e.get('expires_at') is None) and any((t['account'] == 'root' and t['kind'] == 'host' for t in e['targets'])) for e in snapshot['ssh-keys']['entries'])), 409, 'permanent_recovery_key_missing')
