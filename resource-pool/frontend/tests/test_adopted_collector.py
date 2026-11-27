"""Upgrade receipts must preserve the pre-existing collector and its consumers."""
import hashlib,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'frontend/scripts'))
import node_collector as c

class AdoptedCollectorTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.folder=Path(self.temp.name);self.root=self.folder/'collection';self.root.mkdir()
  self.script=self.folder/'original_exporter.py';self.script.write_text('# original deployed collector\n')
  self.unit=self.folder/'old-process.service';self.unit.write_text('[Service]\nExecStart=/usr/bin/python3 '+str(self.script)+'\n')
  self.spec={'host':'127.0.0.1','provider':'systemd','node_port':19100,'npu_port':19101,'process_port':19102}
  state={'root':str(self.root),'provider':'systemd','ports':{k:v for k,v in self.spec.items() if k.endswith('_port')},'unit':self.unit.name,'adopted_service':{'host':self.spec['host'],'unit_sha256':hashlib.sha256(self.unit.read_bytes()).hexdigest(),'script_path':str(self.script),'script_sha256':hashlib.sha256(self.script.read_bytes()).hexdigest()}}
  (self.root/'collector.json').write_text(json.dumps(state))
  self.commands=[];self.active=True
  def run(command,**kwargs):
   self.commands.append(command)
   if command[1]=='start':self.active=True
   return subprocess.CompletedProcess(command,0 if self.active else 3)
  self.patches=[patch.object(c,'SYSTEMD_UNIT_ROOT',self.folder),patch.object(c.subprocess,'run',run),patch.object(c,'get_metrics',lambda *args:'node_cpu_seconds_total\nnpu_chip_info_process_info_num{\nascend_process_inventory_success 1')]
  for p in self.patches:p.start()
 def tearDown(self):
  for p in reversed(self.patches):p.stop()
  self.temp.cleanup()
 def test_healthy_read_only_and_original_targets(self):
  result=c.dispatch('health',self.root,self.spec)
  self.assertEqual(result['status'],'healthy');self.assertTrue(result['service_running'])
  self.assertEqual(result['targets']['processes'],'127.0.0.1:19102')
  self.assertFalse(any(x[1] in ('start','stop','restart','enable','disable') for x in self.commands))
 def test_recover_stopped_starts_only_exact_unit(self):
  self.active=False;r=c.dispatch('recover',self.root,self.spec)
  self.assertTrue(r['service_recovered']);self.assertIn(['systemctl','start',self.unit.name],self.commands)
  self.assertEqual(self.script.read_text(),'# original deployed collector\n')
 def test_recover_healthy_does_not_restart(self):
  self.assertFalse(c.dispatch('recover',self.root,self.spec)['service_recovered'])
  self.assertFalse(any(x[1] in ('start','restart') for x in self.commands))
 def test_changed_unit_is_rejected_before_commands(self):
  self.unit.write_text('[Service]\nExecStart=/bin/false\n')
  with self.assertRaises(ValueError):c.dispatch('recover',self.root,self.spec)
  self.assertEqual(self.commands,[])
 def test_changed_script_is_rejected_before_commands(self):
  self.script.write_text('# replaced\n')
  with self.assertRaises(ValueError):c.dispatch('recover',self.root,self.spec)
  self.assertEqual(self.commands,[])
 def test_retire_keeps_shared_unit_and_prevents_recovery(self):
  self.assertEqual(c.dispatch('retire',self.root,self.spec)['status'],'retired')
  self.assertTrue(self.unit.exists());self.assertFalse(any(x[1] in ('stop','disable') for x in self.commands))
  with self.assertRaises(ValueError):c.dispatch('recover',self.root,self.spec)
 def test_rebound_endpoint_rejected(self):
  with self.assertRaises(ValueError):c.dispatch('recover',self.root,{**self.spec,'process_port':19103})
  self.assertEqual(self.commands,[])

if __name__=='__main__':unittest.main()
