"""Obtain a node's SSH client identity without exporting its private key."""
import os
from pathlib import Path
import subprocess
from .core import check
from .legacy_policy import public_key_info


def identity(directory=Path('/root/.ssh')):
    directory = Path(directory)
    check(not directory.is_symlink(), 409, 'node_mesh_ssh_directory_unsafe')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(directory.stat().st_uid == os.geteuid() and not directory.stat().st_mode & 0o022,
          409, 'node_mesh_ssh_directory_unsafe')
    candidates = [directory / name for name in ('id_ed25519', 'id_rsa')]
    existing = [path for path in candidates if path.exists() or path.is_symlink()]
    created = False
    if not existing:
        path = candidates[0]
        check(not Path(str(path)+'.pub').exists(), 409, 'node_mesh_public_key_without_private_key')
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'resource-pool-node', '-f', str(path)],
                       check=True, capture_output=True, timeout=20)
        existing = [path]; created = True
    for path in existing:
        check(not path.is_symlink() and path.is_file() and path.stat().st_uid == os.geteuid()
              and not path.stat().st_mode & 0o077, 409, 'node_mesh_private_key_unsafe')
        result = subprocess.run(['ssh-keygen', '-y', '-P', '', '-f', str(path)],
                                capture_output=True, text=True, timeout=10)
        if result.returncode: continue
        public, fingerprint = public_key_info(result.stdout.strip())
        return {'public_key': public, 'fingerprint': fingerprint,
                'identity_file': str(path), 'created': created}
    check(False, 409, 'node_mesh_private_key_unusable')
