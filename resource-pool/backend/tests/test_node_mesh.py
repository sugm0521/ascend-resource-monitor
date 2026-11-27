import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gate.node_mesh import identity
from gate.core import Error


class NodeMesh(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='pool-mesh-')
        self.addCleanup(self.temp.cleanup); self.directory = Path(self.temp.name)/'ssh'
        self.directory.mkdir(mode=0o700)

    def test_generated_identity_is_private_local_and_idempotent(self):
        first = identity(self.directory); path = Path(first['identity_file']); before = path.read_bytes()
        second = identity(self.directory)
        self.assertEqual(first['fingerprint'], second['fingerprint'])
        self.assertTrue(first['created']); self.assertFalse(second['created'])
        self.assertEqual(before, path.read_bytes()); self.assertNotIn('PRIVATE', str(first))
        self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_existing_rsa_reused_without_relying_on_pub_file(self):
        path = self.directory/'id_rsa'
        subprocess.run(['ssh-keygen','-q','-t','rsa','-b','2048','-N','','-f',str(path)],check=True,capture_output=True)
        before = path.read_bytes(); Path(str(path)+'.pub').write_text('wrong public file')
        found = identity(self.directory)
        self.assertTrue(found['public_key'].startswith('ssh-rsa ')); self.assertFalse(found['created'])
        self.assertEqual(before, path.read_bytes()); self.assertFalse((self.directory/'id_ed25519').exists())

    def test_encrypted_key_is_not_overwritten_or_replaced_silently(self):
        path = self.directory/'id_ed25519'
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','test-passphrase','-f',str(path)],check=True,capture_output=True)
        before = path.read_bytes()
        with self.assertRaisesRegex(Error,'node_mesh_private_key_unusable'): identity(self.directory)
        self.assertEqual(before,path.read_bytes()); self.assertFalse((self.directory/'id_rsa').exists())

    def test_symlink_private_key_is_rejected(self):
        outside = self.directory.parent/'outside'; outside.write_text('retained')
        (self.directory/'id_ed25519').symlink_to(outside)
        with self.assertRaisesRegex(Error,'node_mesh_private_key_unsafe'): identity(self.directory)
        self.assertEqual(outside.read_text(),'retained')
