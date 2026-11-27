"""Mode transitions select cleanup defaults without changing installation mode."""
from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from gate.core import Store,encode,Error


class ModeCleanup(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.store=Store(Path(self.tmp.name))
        with self.store.tx() as db:
            for node in ('node-a','node-b'):
                db.execute('INSERT INTO nodes VALUES(?,?)',(node,encode({'ssh_endpoints':[]}).decode()))

    def policy(self,node='node-a'):
        return self.store.snapshot(node)['snapshot']['policy']

    def test_fresh_store_is_observe_and_cleanup_off(self):
        self.assertEqual(self.policy()['mode'],'observe')
        self.assertEqual(self.policy()['session_cleanup'],'none')

    def test_node_enforce_automatically_enables_idle(self):
        change={'mode':'enforce'}
        self.store.set_policy(change,'node-a')
        self.assertEqual(change,{'mode':'enforce'})
        self.assertEqual(self.policy()['session_cleanup'],'idle')
        self.assertEqual(self.policy('node-b')['session_cleanup'],'none')

    def test_global_enforce_enables_idle_for_inheriting_nodes(self):
        self.store.set_policy({'mode':'enforce'})
        self.assertEqual(self.policy()['session_cleanup'],'idle')
        self.assertEqual(self.policy('node-b')['session_cleanup'],'idle')

    def test_disabled_then_observe_turns_cleanup_off(self):
        self.store.set_policy({'mode':'enforce'},'node-a')
        with self.assertRaises(Error): self.store.set_policy({'mode':'observe'},'node-a')
        self.store.set_policy({'mode':'disabled'},'node-a')
        self.assertEqual(self.policy()['session_cleanup'],'none')
        self.store.set_policy({'mode':'observe'},'node-a')
        self.assertEqual(self.policy()['session_cleanup'],'none')

    def test_explicit_override_and_subsequent_enforce_transition(self):
        self.store.set_policy({'mode':'enforce','session_cleanup':'none'},'node-a')
        self.assertEqual(self.policy()['session_cleanup'],'none')
        self.store.set_policy({'mode':'enforce'},'node-a')
        self.assertEqual(self.policy()['session_cleanup'],'idle')

    def test_other_flags_do_not_enable_cleanup(self):
        self.store.set_policy({'fixed_password_ips_enabled':False},'node-a')
        self.assertEqual(self.policy()['session_cleanup'],'none')

if __name__=='__main__': unittest.main()
