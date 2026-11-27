"""Automatic source grants: scope, revocation, shared egress and log parsing."""
import copy
import datetime
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from gate.core import Store, Error, encode, load
from gate.linked_sources import record, prune
from gate.auth_logs import collect, timestamp
from gate.runtime import observation


class LinkedSources(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.store=Store(self.root/'state')
        self.fp='SHA256:'+'A'*43
        self.target={'node_id':'node-a','kind':'host','account':'root','ssh_port':22}
        self.entry={'rule_id':'person-a','fingerprint':self.fp,'owner':'Test User','enabled':True,'simulation':False,
                    'expires_at':None,'targets':[self.target]}
        with self.store.tx() as db:
            self.store.put(db,'instance_id','test-instance')
            for node in ('node-a','node-b'): db.execute('INSERT INTO nodes VALUES(?,?)',(node,encode({'ssh_endpoints':[]}).decode()))
        self.update([self.entry])

    def update(self,entries):
        with self.store.tx() as db:
            prune(db,entries)
            self.store.put(db,'ssh-keys',{'source_revision':1,'entries':copy.deepcopy(entries)})
            self.store.bump(db)

    def report(self,fp=None,ip='192.0.2.50',node='node-a',event_at=None):
        with self.store.tx() as db:
            record(self.store,db,node,[{'fingerprint':fp or self.fp,'ip':ip,'event_at':int(time.time()) if event_at is None else event_at}])

    def rules(self,node='node-a'):
        return self.store.snapshot(node)['snapshot']['password-ips']['entries']

    def test_automatic_grant_is_scoped_and_observe_stays_observe(self):
        self.report(); rules=self.rules()
        self.assertEqual(rules[0]['source_ips'],['192.0.2.50/32'])
        self.assertEqual(rules[0]['targets'],[self.target]); self.assertEqual(self.rules('node-b'),[])
        snap=self.store.snapshot('node-a')['snapshot']
        self.assertEqual(snap['policy']['mode'],'observe')
        self.assertFalse(observation(snap)['ssh_authorization_applied'])

    def test_deletion_and_readd_do_not_resurrect_binding(self):
        event_at=int(time.time())
        self.report(event_at=event_at); self.update([]); self.assertEqual(self.rules(),[])
        self.update([self.entry]); self.assertEqual(self.rules(),[])
        self.report(event_at=event_at); self.assertEqual(self.rules(),[])  # same old event cannot restore it

    def test_disabled_and_removed_target_revoke(self):
        self.report(); changed={**self.entry,'enabled':False}; self.update([changed]); self.assertEqual(self.rules(),[])
        self.update([self.entry]); self.assertEqual(self.rules(),[])

    def test_shared_ip_keeps_other_key_and_manual_rule(self):
        other={**self.entry,'rule_id':'person-b','fingerprint':'SHA256:'+'B'*43}
        self.update([self.entry,other]); self.report(); self.report(other['fingerprint'])
        self.update([other]); self.assertEqual(len(self.rules()),1)
        manual={'rule_id':'manual','owner':'Test','enabled':True,'simulation':False,'expires_at':None,
                'targets':[self.target],'source_ips':['192.0.2.50/32']}
        with self.store.tx() as db: self.store.put(db,'password-ips',{'source_revision':1,'entries':[manual]})
        self.update([]); self.assertEqual(self.rules(),[manual])

    def test_expiry_follows_key_and_does_not_extend(self):
        expiry=int(time.time())+30; self.update([{**self.entry,'expires_at':expiry}]); self.report()
        self.assertEqual(self.rules()[0]['expires_at'],expiry)
        snap=self.store.snapshot('node-a')['snapshot']
        self.assertEqual(observation(snap,60)['eligible_fixed_password_ips'],[])

    def test_unknown_disabled_machine_key_and_wrong_node_rejected(self):
        with self.assertRaises(Error): self.report('SHA256:'+'Z'*43)
        with self.assertRaises(Error): self.report(node='node-b')
        self.update([{**self.entry,'rule_id':'host-root-key-node-a'}])
        with self.assertRaises(Error): self.report()

    def test_registered_machine_source_is_excluded(self):
        with self.store.tx() as db: db.execute('UPDATE nodes SET value=? WHERE id=?',(encode({'ssh_endpoints':[{'address':'192.0.2.50','port':22}]}).decode(),'node-b'))
        self.report(); self.assertEqual(self.rules(),[])

    def test_log_collect_matches_fingerprint_and_does_not_touch_log(self):
        log=self.root/'auth.log'; now=datetime.datetime.now(datetime.timezone.utc).isoformat()
        line=f'{now} host sshd[123]: Accepted publickey for root from 192.0.2.50 port 54321 ssh2: ED25519 {self.fp}\n'
        log.write_text(line); before=log.read_bytes()
        worker=SimpleNamespace(root=self.root,config={'auth_log':str(log)},credential={'subject':'node-a'})
        with patch('gate.auth_logs.request') as request:
            collect(worker,self.store.snapshot('node-a')['snapshot']); self.assertEqual(request.call_count,1)
            row=request.call_args.args[3]['observations'][0]; self.assertEqual(row['fingerprint'],self.fp)
            collect(worker,self.store.snapshot('node-a')['snapshot']); self.assertEqual(request.call_count,1)
        self.assertEqual(before,log.read_bytes()); self.assertIsNone(timestamp('invalid timestamp'))

    def test_one_node_observation_reaches_all_authorized_nodes_in_both_modes(self):
        b={**self.target,'node_id':'node-b'}
        self.update([{**self.entry,'targets':[self.target,b]}]);self.report()
        for mode in ('observe','enforce'):
            with self.store.tx() as db:
                policy=self.store.get(db,'policy');policy['mode']=mode;self.store.put(db,'policy',policy)
            self.assertEqual(self.rules('node-a')[0]['targets'],[self.target])
            self.assertEqual(self.rules('node-b')[0]['targets'],[b])
        self.update([])
        self.assertEqual(self.rules('node-a'),[]);self.assertEqual(self.rules('node-b'),[])

    def test_reports_from_multiple_nodes_do_not_duplicate_destination_rules(self):
        self.update([{**self.entry,'targets':[self.target,{**self.target,'node_id':'node-b'}]}])
        self.report();self.report(node='node-b')
        for node in ('node-a','node-b'):self.assertEqual(len(self.rules(node)),1)

    def test_scope_follows_live_grant_even_when_observing_node_is_removed(self):
        self.report();b={**self.target,'node_id':'node-b'}
        self.update([{**self.entry,'targets':[b]}])
        self.assertEqual(self.rules('node-a'),[])
        self.assertEqual(self.rules('node-b')[0]['targets'],[b])
        self.update([{**self.entry,'targets':[b],'enabled':False}]);self.assertEqual(self.rules('node-b'),[])
        self.update([{**self.entry,'targets':[b]}]);self.assertEqual(self.rules('node-b'),[])

    def test_old_scoped_link_expands_but_unlinked_history_does_not(self):
        self.report()
        with self.store.tx() as db:
            old=json.loads(db.execute('SELECT value FROM auth_observations').fetchone()[0])
            self.assertEqual(old['links'][0]['targets'],[self.target])
            # Model an existing installation upgrading without rewriting observations.
            self.store.put(db,'ssh-keys',{'source_revision':2,'entries':[{**self.entry,'targets':[self.target,{**self.target,'node_id':'node-b'}]}]})
        self.assertEqual(len(self.rules('node-b')),1)
        with self.store.tx() as db:
            old['links']=[];db.execute('UPDATE auth_observations SET value=?',(encode(old).decode(),))
        self.assertEqual(self.rules('node-b'),[])

    def test_shared_ip_keeps_other_grant_across_nodes_after_deletion(self):
        targets=[self.target,{**self.target,'node_id':'node-b'}]
        a={**self.entry,'targets':targets}
        b={**a,'rule_id':'person-b','fingerprint':'SHA256:'+'B'*43}
        self.update([a,b]);self.report();self.report(b['fingerprint'])
        self.update([b])
        for node in ('node-a','node-b'):
            rules=self.rules(node);self.assertEqual(len(rules),1)
            self.assertEqual(rules[0]['linked_key_rule_id'],'person-b')

if __name__=='__main__': unittest.main()
