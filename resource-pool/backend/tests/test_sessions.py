"""Connection attribution/idle decisions and pidfd checks; no real SSH is killed."""
import copy
import datetime
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from gate.core import save,load
from gate.sessions import Sessions,authorization,identities,signal_connection
from gate.sessions_proc import stat_fields,address


class SessionDecisions(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name); self.now=10000.0
        self.row={'id':'connection-one','pid':401,'start':10,'boot_id':'boot-a','inode':'91',
                  'ip':'192.0.2.5','port':50500,'local_ip':'192.0.2.10','local_port':22,
                  'members':[{'pid':401,'start':10},{'pid':402,'start':11}],
                  'idle_evidence':True,'activity_token':'unchanged','activity_reason':'fixture'}
        self.scanner=Mock(); self.scanner.scan.side_effect=lambda ports:[copy.deepcopy(self.row)]
        self.engine=Sessions(self.root,self.scanner)
        self.executor=SimpleNamespace(arm_file=self.root/'enforcement/arm.json',state_file=self.root/'enforcement/applied.json',
                                      directory=self.root/'enforcement',lock=threading.RLock(),owned_active=lambda:True)
        self.target={'node_id':'node-a','kind':'host','account':'root','ssh_port':22}
        self.snapshot={'node_id':'node-a','revision':5,'policy':{'mode':'enforce','session_cleanup':'idle','ssh_keys_enabled':True,
                       'fixed_password_ips_enabled':True,'platform_ips_enabled':True},'ssh-keys':{'entries':[]},'password-ips':{'entries':[]},'platforms':[]}
        self.cached={'snapshot':self.snapshot,'lease_clock':{'boot_id':'boot-a','request_boottime':10000,'server_time':10000}}
        save(self.root/'runtime.json',{})
        save(self.executor.arm_file,{'ssh_port':22}); save(self.executor.state_file,{'revision':5})
        self.auth={}
        for p in (patch('gate.sessions.lease.boottime',side_effect=lambda:self.now),patch('gate.sessions.lease.boot_id',return_value='boot-a'),
                  patch('gate.sessions.time.time',side_effect=lambda:self.now),patch('gate.sessions.identities',side_effect=lambda *a:copy.deepcopy(self.auth))):
            p.start(); self.addCleanup(p.stop)

    def sweep(self):
        save(self.root/'cache/snapshot.json',self.cached)
        save(self.root/'cache/controller-contact.json',{'boot_id':'boot-a','boottime':self.now})
        return self.engine.sweep(self.cached,self.executor)

    def pass_hour(self):
        report=self.sweep()
        for _ in range(120): self.now+=30; report=self.sweep()
        return report

    def test_unknown_idle_hour_requests_one_connection_only(self):
        with patch('gate.sessions.signal_connection',return_value='termination_requested') as send:
            report=self.pass_hour()
        self.assertEqual(send.call_count,1); self.assertEqual(send.call_args.args[0]['pid'],401)
        self.assertEqual(report['actions'][0]['result'],'termination_requested')
        self.assertEqual(len(load(self.root/'cache/session-cleanup-events.json')),1)

    def test_activity_resets_timer(self):
        with patch('gate.sessions.signal_connection') as send:
            self.sweep()
            for i in range(120):
                self.now+=30
                if i==100: self.row['activity_token']='terminal-input'
                report=self.sweep()
            send.assert_not_called(); self.assertLess(report['connections'][0]['idle_seconds'],600)

    def test_unknown_activity_is_never_eligible_for_signal(self):
        self.row['idle_evidence']=False
        with patch('gate.sessions.signal_connection') as send:
            self.pass_hour(); send.assert_not_called()

    def test_observe_none_disabled_and_restored_never_signal(self):
        with patch('gate.sessions.signal_connection') as send:
            for mode,cleanup in [('observe','idle'),('disabled','idle'),('enforce','none')]:
                self.snapshot['policy'].update(mode=mode,session_cleanup=cleanup)
                self.pass_hour()
            self.snapshot['policy'].update(mode='enforce',session_cleanup='idle')
            self.executor.owned_active=lambda:False
            self.pass_hour(); send.assert_not_called()

    def test_valid_key_and_valid_password_source_are_retained(self):
        entry={'rule_id':'key-a','fingerprint':'SHA256:A','enabled':True,'expires_at':None,'targets':[self.target]}
        self.snapshot['ssh-keys']['entries']=[entry]
        self.auth={'connection-one':{'method':'publickey','fingerprint':'SHA256:A'}}
        with patch('gate.sessions.signal_connection') as send:
            self.pass_hour(); send.assert_not_called()
            self.auth={'connection-one':{'method':'password'}}
            self.snapshot['password-ips']['entries']=[{'rule_id':'ip-a','enabled':True,'expires_at':None,'source_ips':['192.0.2.5/32'],'targets':[self.target]}]
            self.pass_hour(); send.assert_not_called()

    def test_revoked_key_is_not_preserved_by_password_ip(self):
        self.auth={'connection-one':{'method':'publickey','fingerprint':'SHA256:removed'}}
        self.snapshot['password-ips']['entries']=[{'rule_id':'ip-a','enabled':True,'expires_at':None,'source_ips':['192.0.2.5/32'],'targets':[self.target]}]
        with patch('gate.sessions.signal_connection',return_value='termination_requested') as send:
            self.pass_hour(); self.assertEqual(send.call_count,1)

    def test_pid_reuse_restart_or_scan_gap_resets_idle(self):
        with patch('gate.sessions.signal_connection') as send:
            self.sweep(); self.now+=3600; report=self.sweep()
            self.assertEqual(report['connections'][0]['idle_seconds'],0)
            self.row['id']='same-pid-new-start'; self.row['start']=300
            self.now+=30; report=self.sweep(); self.assertEqual(report['connections'][0]['idle_seconds'],0)
            self.engine=Sessions(self.root,self.scanner); self.now+=30; self.sweep(); send.assert_not_called()

    def test_password_platform_expiry_and_key_ip_independence(self):
        row={**self.row,'identity':{'method':'password'}}
        self.snapshot['platforms']=[{'platform_id':'p','enabled':True,'ips':['192.0.2.5'],'expires_at':10010}]
        self.assertEqual(authorization(row,self.cached)['status'],'authorized')
        self.now+=11; self.assertEqual(authorization(row,self.cached)['status'],'revoked')

    def test_recheck_rejects_stale_contact(self):
        def verify(row,scanner,ports,permitted):
            self.now+=61
            self.assertFalse(permitted())
            return 'policy_or_members_changed'
        with patch('gate.sessions.signal_connection',side_effect=verify):
            result=self.pass_hour()
        self.assertEqual(result['actions'][0]['result'],'policy_or_members_changed')


class AttributionAndPidfd(unittest.TestCase):
    def test_log_matches_connection_and_process_lifetime(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'auth.log'
            fp='SHA256:'+'A'*43
            stamp=datetime.datetime.fromtimestamp(1000,datetime.timezone.utc).isoformat()
            path.write_text(f'{stamp} host sshd[401]: Accepted publickey for root from 192.0.2.5 port 50500 ssh2: ED25519 {fp}\n')
            row={'id':'x','ip':'192.0.2.5','port':50500,'members':[{'pid':401,'start':100}]}
            with patch('gate.sessions.os.sysconf',return_value=100,create=True),patch('gate.sessions.time.time',return_value=1010),patch('gate.sessions.lease.boottime',return_value=20):
                self.assertEqual(identities([row],path)['x']['fingerprint'],fp)
                row['port']=50501; self.assertEqual(identities([row],path),{})
                row['port']=50500; row['members'][0]['start']=1900
                self.assertEqual(identities([row],path),{})

    def test_pidfd_revalidation_and_no_numeric_pid_fallback(self):
        row={'id':'a','pid':401,'idle_evidence':True,'activity_token':'x','members':[{'pid':401,'start':1}]}
        scanner=Mock(); scanner.scan.return_value=[dict(row)]
        with patch('gate.sessions.os.name','posix'),patch('gate.sessions.os.geteuid',return_value=0,create=True), \
             patch('gate.sessions.os.pidfd_open',return_value=91,create=True) as opened, \
             patch('gate.sessions.signal.pidfd_send_signal',create=True) as send,patch('gate.sessions.os.close') as close:
            self.assertEqual(signal_connection(row,scanner,{22},lambda:True),'termination_requested')
            opened.assert_called_once_with(401,0); send.assert_called_once(); close.assert_called_once_with(91)
            send.reset_mock(); scanner.scan.return_value=[{**row,'id':'reused-pid'}]
            self.assertEqual(signal_connection(row,scanner,{22},lambda:True),'connection_or_activity_changed'); send.assert_not_called()
            scanner.scan.return_value=[row]
            self.assertEqual(signal_connection(row,scanner,{22},lambda:False),'policy_or_members_changed'); send.assert_not_called()

    def test_proc_fields_with_spaces_in_comm(self):
        fields=['S','10','20','20','34816','20','0','0','0','0','0','11','12','13','14','0','0','1','0','999']
        value=stat_fields('401 (a shell with spaces) '+' '.join(fields))
        self.assertEqual(value['start'],999); self.assertEqual(value['ppid'],10)
        self.assertEqual(value['cpu'],['11','12','13','14'])
        self.assertEqual(address('0100007F:0016'),('127.0.0.1',22))

if __name__=='__main__': unittest.main()
