"""Temporary authorized_keys model; no host authentication files are touched."""
import copy
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from gate import cache_guard, key_sync
from gate.core import DEFAULT_POLICY, Error, Store, load, save, sha
from test_backend import keypair


class ManagedKeys(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='gate-key-sync-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / 'authorized_keys'
        self.second = self.root / 'authorized_keys2'
        self.key, self.fp = keypair(self.root / 'managed')
        self.other, self.other_fp = keypair(self.root / 'legacy')
        self.original = ('# preserved comment\r\n' + self.other + ' legacy user\r\n').encode()
        self.file.write_bytes(self.original)
        os.chmod(self.file, 0o600)
        save(self.root / 'node-credential.json', {'instance_id': 'test-instance', 'subject': 'node-a', 'secret': '01' * 32})
        self.config = {'root': str(self.root)}
        self.revision = 0
        self.entry = {'rule_id': 'person-a', 'public_key': self.key, 'fingerprint': self.fp, 'enabled': True,
                      'expires_at': None, 'targets': [{'node_id': 'node-a', 'kind': 'host', 'account': 'root', 'ssh_port': 22}]}
        self.resolver = patch.object(key_sync, 'resolve', return_value=([self.file, self.second], [22, 22222], True))
        self.resolver.start(); self.addCleanup(self.resolver.stop)
        # The pure model runs on Windows too. Production owner/root preflight
        # remains enabled and gets separate Linux temporary-file acceptance.
        self.owner = patch.object(key_sync, 'root_owned_path')
        self.owner.start(); self.addCleanup(self.owner.stop)

    def cached(self, entries=None, **policy):
        self.revision += 1
        snap = {'instance_id': 'test-instance', 'node_id': 'node-a', 'revision': self.revision,
                'policy': {**DEFAULT_POLICY, 'ssh_key_sync': 'managed', **policy},
                'ssh-keys': {'source_revision': self.revision, 'entries': copy.deepcopy(entries if entries is not None else [self.entry])}}
        value = {'snapshot': snap, 'sha256': sha(snap), 'received_at': int(time.time()), 'server_time': time.time(), 'clock_offset': 0}
        cache_guard.write(self.root, value)
        return cache_guard.read(self.root)

    def apply(self, entries=None, **policy):
        return key_sync.reconcile(self.config, self.cached(entries, **policy))

    def test_add_repeat_remove_and_never_managed_unchanged(self):
        self.assertEqual(self.apply()['added_lines'], 1)
        first = self.file.read_bytes()
        self.assertTrue(first.startswith(self.original))
        self.assertEqual(self.apply()['system_mutations'], 0)
        self.assertEqual(self.apply([])['removed_lines'], 1)
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(self.apply()['added_lines'], 1)

    @unittest.skipUnless(os.name == 'posix' and hasattr(os, 'geteuid') and os.geteuid() == 0,
                         'Linux root offline retirement model required')
    def test_explicit_retirement_detaches_managed_keys_without_touching_unmanaged(self):
        self.apply()
        self.apply([], ssh_key_sync='off')
        self.assertIn(self.key.encode(), self.file.read_bytes())
        save(self.root / 'runtime.json', {'instance_id': 'test-instance', 'node_id': 'node-a'})
        result = key_sync.detach(self.root)
        self.assertEqual(result['status'], 'detached')
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(key_sync.detach(self.root)['removed_lines'], 0)

    def test_first_empty_baseline_does_not_remove_anything(self):
        self.file.write_bytes(self.original + (self.key + '\n').encode())
        before = self.file.read_bytes()
        self.assertEqual(self.apply([])['system_mutations'], 0)
        self.assertEqual(before, self.file.read_bytes())

    def test_non_utf8_comment_and_second_file_do_not_duplicate_key(self):
        restricted = ('from="192.0.2.8",command="echo a b" ' + self.key).encode() + b' legacy\xff\xfe\r\n'
        self.second.write_bytes(restricted)
        self.assertEqual(self.apply()['added_lines'], 0)
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(self.second.read_bytes(), restricted)
        self.assertEqual(self.apply([])['removed_lines'], 1)

    def test_existing_restricted_duplicates_adopt_then_all_revoke(self):
        restricted = ('command="echo hello world",from="192.0.2.1" ' + self.key + ' comment\r\n').encode()
        self.file.write_bytes(self.original + restricted)
        self.second.write_bytes((self.key + ' existing duplicate\n').encode())
        self.assertEqual(self.apply()['added_lines'], 0)
        self.assertEqual(self.file.read_bytes(), self.original + restricted)
        self.assertEqual(self.apply([])['removed_lines'], 2)
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertEqual(self.second.read_bytes(), b'')

    def test_shared_fingerprint_targets_enabled_simulation_expiry(self):
        second = {**self.entry, 'rule_id': 'person-b'}
        self.apply([self.entry, second])
        self.assertEqual(self.apply([second])['removed_lines'], 0)
        for changes in ({'enabled': False}, {'simulation': True}, {'expires_at': time.time() - 10}, {'targets': []}):
            with self.subTest(changes=changes):
                self.apply([second])
                self.assertEqual(self.apply([{**second, **changes}])['removed_lines'], 1)
                self.assertEqual(self.file.read_bytes(), self.original)

    def test_off_then_on_preserves_tracking_and_revokes(self):
        self.apply()
        with patch.object(key_sync, 'resolve', side_effect=AssertionError('must not resolve')):
            self.assertEqual(self.apply([], ssh_key_sync='off')['status'], 'disabled')
        self.assertIn(self.key.encode(), self.file.read_bytes())
        self.assertEqual(self.apply([])['removed_lines'], 1)

    def test_temporary_own_expiry_update_and_shared_permanent_rule(self):
        entry = {**self.entry, 'expires_at': int(time.time()) + 600}
        self.apply([entry])
        self.assertIn(b'expiry-time="', self.file.read_bytes())
        self.apply([entry, {**self.entry, 'rule_id': 'permanent'}])
        self.assertNotIn(b'expiry-time=', self.file.read_bytes())
        self.apply([entry])
        self.assertIn(b'expiry-time=', self.file.read_bytes())
        self.assertEqual(self.apply([{**entry, 'expires_at': time.time()-1}])['removed_lines'], 1)

    def test_existing_temporary_and_edited_options_are_not_widened(self):
        self.apply()
        raw = self.file.read_bytes().replace(self.key.encode(), ('from="192.0.2.3" ' + self.key).encode())
        self.file.write_bytes(raw)
        result = self.apply([{**self.entry, 'expires_at': time.time() + 600}])
        self.assertEqual(result['existing_temporary_lines_without_managed_expiry'], 1)
        self.assertEqual(raw, self.file.read_bytes())
        self.apply([])
        self.assertEqual(self.original, self.file.read_bytes())

    def test_missing_snapshot_tampered_stale_and_revision_rollback_rejected(self):
        good = self.cached()
        self.apply()
        for value in (good, {**self.cached(), 'received_at': 0}, {**self.cached(), 'sha256': 'bad'}):
            before = self.file.read_bytes()
            with self.assertRaises(Error): key_sync.reconcile(self.config, value)
            self.assertEqual(before, self.file.read_bytes())

    def test_same_revision_content_change_and_unsigned_rejected(self):
        good = self.cached(); key_sync.reconcile(self.config, good)
        altered = copy.deepcopy(good); altered['snapshot']['ssh-keys']['entries'] = []
        altered['sha256'] = sha(altered['snapshot']); altered['local_receipt'] = cache_guard.tag(self.root, altered)
        with self.assertRaisesRegex(Error, 'key_sync_revision_content_changed'): key_sync.reconcile(self.config, altered)
        good.pop('local_receipt')
        with self.assertRaises(Error): key_sync.reconcile(self.config, good)

    def test_crash_after_file_write_still_tracks_and_revokes(self):
        real = key_sync.replace_file
        def crash(*args):
            real(*args)
            raise OSError('simulated interruption after replace')
        with patch.object(key_sync, 'replace_file', side_effect=crash):
            with self.assertRaises(OSError): self.apply()
        self.assertIn(self.fp, load(self.root / 'key-sync/state.json')['managed'])
        self.assertEqual(self.apply([])['removed_lines'], 1)
        self.assertEqual(self.file.read_bytes(), self.original)

    def test_failed_expiry_rewrite_retries_previous_owned_line(self):
        self.apply([{**self.entry, 'expires_at': int(time.time()) + 600}])
        with patch.object(key_sync, 'replace_file', side_effect=OSError('simulated before replace')):
            with self.assertRaises(OSError): self.apply()
        self.apply()
        self.assertNotIn(b'expiry-time=', self.file.read_bytes())

    def test_missing_state_not_silently_rebaselined(self):
        self.apply(); (self.root / 'key-sync/state.json').unlink()
        with self.assertRaisesRegex(Error, 'key_sync_tracking_state_missing'): self.apply([])

    def test_dry_plan_off_policy_does_not_write_keys_or_adopt(self):
        value = self.cached(ssh_key_sync='off')
        result = key_sync.reconcile(self.config, value, dry_run=True)
        self.assertEqual(result['added_lines'], 1)
        self.assertEqual(result['shared_sshd_ports'], [22, 22222])
        self.assertEqual(self.file.read_bytes(), self.original)
        self.assertFalse((self.root / 'key-sync/state.json').exists())

    def test_concurrent_manual_edit_survives(self):
        before = key_sync.inspect_file(self.file)
        manual = self.original + b'# concurrent edit\n'; self.file.write_bytes(manual)
        with self.assertRaisesRegex(Error, 'authorized_keys_changed_concurrently'):
            key_sync.replace_file(self.file, before, b'bad\n')
        self.assertEqual(self.file.read_bytes(), manual)

    def test_owner_mode_xattrs_preserved(self):
        if os.name != 'posix': self.skipTest('POSIX metadata acceptance runs on Linux')
        os.setxattr(self.file, 'user.gate-test', b'preserve')
        before = self.file.stat()
        attrs = {k: os.getxattr(self.file, k) for k in os.listxattr(self.file)}
        self.apply()
        after = self.file.stat()
        self.assertEqual((before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)),
                         (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)))
        self.assertEqual(os.getxattr(self.file, 'user.gate-test'), b'preserve')
        self.assertEqual({k: os.getxattr(self.file, k) for k in os.listxattr(self.file)}, attrs)

    def test_unsupported_target_or_enforcement_rejected(self):
        bad = {**self.entry, 'targets': [{**self.entry['targets'][0], 'account': 'alice'}]}
        with self.assertRaisesRegex(Error, 'key_sync_only_root_host_supported'): self.apply([bad])
        save(self.root / 'enforcement/applied.json', {'applied': True})
        with self.assertRaisesRegex(Error, 'key_sync_active_gate_conflict'): self.apply()


class KeySyncPolicy(unittest.TestCase):
    def test_default_legacy_upgrade_and_mode_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory))
            self.assertEqual(DEFAULT_POLICY['ssh_key_sync'], 'off')
            with store.tx() as db:
                legacy = dict(DEFAULT_POLICY); legacy.pop('ssh_key_sync'); store.put(db, 'policy', legacy)
            self.assertEqual(store.set_policy({'ssh_key_sync': 'managed'})['policy']['mode'], 'observe')
            for invalid in ({'ssh_key_sync': True}, {'mode': 'enforce'}, {'mode': 'disabled'}, {'ssh_keys_enabled': False}):
                with self.assertRaises(Error): store.set_policy(invalid)
            self.assertEqual(store.set_policy({'mode': 'disabled', 'ssh_key_sync': 'off'})['policy']['mode'], 'disabled')


if __name__ == '__main__': unittest.main()
