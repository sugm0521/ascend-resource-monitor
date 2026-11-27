"""Install a NEW independent Linux resource-pool instance from packaged sources."""
import argparse,hashlib,json,os,platform,re,secrets,shutil,socket,subprocess,sys,tarfile,time,urllib.request,urllib.parse,zipfile
from pathlib import Path
import machine_ownership
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'frontend/scripts'))
from dashboard_binding import bind_packaged_prometheus
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def save(p,x):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
def run(cmd,**kw):return subprocess.run([str(x) for x in cmd],check=True,**kw)
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def assert_root(p):
    s=str(p)
    if not p.is_absolute() or not re.fullmatch(r'/[A-Za-z0-9_./-]+',s) or '..' in p.parts or s in ['/','/opt','/home','/usr','/var']:
        raise ValueError('Choose a new absolute installation directory without spaces')
def extract(tar,target):
    target.mkdir(parents=True,exist_ok=False)
    with tarfile.open(tar) as z:
        for m in z.getmembers():
            rel=Path(m.name)
            if rel.is_absolute() or '..' in rel.parts or m.isdev():raise ValueError('Unsafe dependency archive')
            if m.issym() or m.islnk():
                link=Path(m.linkname)
                if link.is_absolute() or '..' in link.parts:raise ValueError('Unsafe dependency link')
        if hasattr(tarfile,'data_filter'):z.extractall(target,filter='data')
        else:z.extractall(target)
    dirs=[p for p in target.iterdir() if p.is_dir()]
    if len(dirs)!=1:raise ValueError('Expected one release directory')
    return dirs[0]
def unit(name,root,argv,user='root',extra=''):
    text='[Unit]\nDescription=Resource Pool '+name+'\nAfter=network.target\n\n[Service]\nType=simple\nUser='+user+'\nUMask=0077\nWorkingDirectory='+str(root)+'\nExecStart='+' '.join('"'+str(x)+'"' for x in argv)+'\n'+extra+'Restart=on-failure\nRestartSec=5\nKillMode=control-group\nTimeoutStopSec=45\n\n[Install]\nWantedBy=multi-user.target\n'
    return text
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',required=True);p.add_argument('--backend-package');p.add_argument('--backend-source');p.add_argument('--dependencies');p.add_argument('--grafana-dir');p.add_argument('--prometheus-dir');p.add_argument('--wheelhouse');p.add_argument('--role',choices=['all','frontend'],default='all');p.add_argument('--prepare-only',action='store_true');a=p.parse_args()
    if os.name!='posix' or os.geteuid()!=0 or sys.version_info<(3,11):raise SystemExit('Linux root and Python 3.11+ required')
    if platform.system()!='Linux':raise SystemExit('Linux required')
    c=read(a.config);root=Path(c['prefix']).resolve();assert_root(root)
    if root.exists():raise SystemExit('Installation directory already exists; will not overwrite: '+str(root))
    ident=c['instance'];
    if not re.fullmatch(r'[a-z][a-z0-9-]{0,15}',ident):raise ValueError('Invalid instance name')
    host=c['management_host'];contact=c['contact']
    if not isinstance(host,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}',host) or 'SET_' in host:raise ValueError('Set management_host')
    if not isinstance(contact,str) or not contact.strip():raise ValueError('Set the public contact')
    ports=c['ports'];required=['web','grafana','prometheus']+(['manager','gateway'] if a.role=='all' else [])
    if len(set(ports[k] for k in required))!=len(required):raise ValueError('Ports must differ')
    for k in required:
        n=ports[k]
        if type(n)!=int or not 1024<=n<=65535:raise ValueError('Invalid port')
        with socket.socket() as s:s.bind(('0.0.0.0',n))
    nodes=c['nodes']
    if not 2<=len(nodes)<=32 or len({n['id'] for n in nodes})!=len(nodes) or len({n['name'] for n in nodes})!=len(nodes):raise ValueError('Provide 2 to 32 unique booking nodes')
    for n in nodes:
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,40}',n['id']) or not re.fullmatch(r'[A-Za-z0-9_-]{1,40}',n['name']):raise ValueError('Node id/name must be portable identifiers')
    admins=c.get('admins',[])
    if a.role=='all' and not admins:raise ValueError('Explicit administrators required')
    normalized=[]
    for x in admins:
        if not re.fullmatch(r'[a-z][0-9]{8}',x['id']):raise ValueError('Frontend employee ID must be a letter plus 8 digits')
        key=Path(x['public_key_file']);key=key if key.is_absolute() else Path(a.config).resolve().parent/key
        normalized.append({'id':x['id'],'name':x['name'],'public_key':key.read_text().strip()})
    for suffix in ['gate','grafana','prometheus','portal']:
        if Path('/etc/systemd/system/rp-'+ident+'-'+suffix+'.service').exists():raise ValueError('Service name already exists')
    arch={'aarch64':'arm64','x86_64':'amd64'}.get(platform.machine())
    if not arch:raise ValueError('Supported architectures: Linux amd64/arm64')
    gateway=c.get('backend_gateway_url') or 'http://127.0.0.1:'+str(ports['gateway'])
    gateway_parts=urllib.parse.urlsplit(gateway)
    if gateway_parts.scheme!='http' or not gateway_parts.hostname or not gateway_parts.port or gateway_parts.username or gateway_parts.path not in ('','/'):
        raise ValueError('backend_gateway_url must be http://host:port')
    if a.role=='frontend':
        cluster_id=c.get('cluster_instance_id')
        if not isinstance(cluster_id,str) or not cluster_id or not c.get('backend_gateway_url'):
            raise ValueError('Frontend-only installation requires backend_gateway_url and explicit cluster_instance_id')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(gateway.rstrip('/')+'/healthz',timeout=5) as response:health=json.load(response)
        if health.get('role')!='source' or health.get('instance_id')!=cluster_id:
            raise ValueError('frontend_backend_cluster_mismatch')
        management = c.get('node_management')
        if management and (not isinstance(management,dict) or not re.fullmatch(r'[a-f0-9]{64}',str(management.get('frontend_token',''))) or management.get('cluster_id',cluster_id)!=cluster_id):
            raise ValueError('Frontend node management requires the actual cluster ID and shared callback secret')
    else:cluster_id='gate-'+secrets.token_hex(16)
    frontend_installation_id=secrets.token_hex(16)
    ownership={'version':1,'cluster_id':cluster_id,'installation_id':frontend_installation_id,'install_root':str(root)}
    deps=Path(a.dependencies).resolve() if a.dependencies else None
    lock=read(HERE/'dependencies.json')
    if deps:
        prepared=read(deps/'prepared.json')
        if prepared['arch']!=arch or str(prepared['python_version'])!=str(sys.version_info.major)+str(sys.version_info.minor):raise ValueError('Dependency architecture/Python version mismatch')
        for name,v in lock.items():
            if sha(deps/(name+'.tar.gz'))!=v[arch]['sha256']:raise ValueError('Dependency SHA256 mismatch: '+name)
        for name,h in prepared['wheels'].items():
            if Path(name).name!=name or sha(deps/'wheels'/name)!=h:raise ValueError('Wheel checksum mismatch')
    elif not (a.grafana_dir and a.prometheus_dir and a.wheelhouse):raise ValueError('Prepare dependencies or supply explicitly installed release dirs and a wheelhouse')
    reservation=machine_ownership.reserve('frontend',cluster_id,frontend_installation_id,root)
    committed=False
    try:
        root.mkdir(parents=True,mode=0o711);root.chmod(0o711)
        front=root/'frontend';shutil.copytree(HERE/'frontend',front);front.chmod(0o755)
        for d in ['data/grafana','data/prometheus','data/queue','data/key-auth','logs','config/provisioning/dashboards','config/provisioning/datasources','opt']:(front/d).mkdir(parents=True,exist_ok=True)
        if deps:
            for name in ['grafana','prometheus']:
                extracted=extract(deps/(name+'.tar.gz'),root/('unpack-'+name));shutil.copytree(extracted,front/'opt'/name)
        else:
            shutil.copytree(a.grafana_dir,front/'opt/grafana');shutil.copytree(a.prometheus_dir,front/'opt/prometheus')
        for name,executable in [('grafana',front/'opt/grafana/bin/grafana'),('prometheus',front/'opt/prometheus/prometheus')]:
            output=subprocess.check_output([str(executable),'--version'],text=True,stderr=subprocess.STDOUT)
            if lock[name]['version'] not in output:raise ValueError('Installed dependency version mismatch: '+name)
        run([sys.executable,'-m','venv',front/'venv'])
        wheels=deps/'wheels' if deps else Path(a.wheelhouse)
        run([front/'venv/bin/python','-m','pip','install','--no-index','--find-links',wheels,'-r',HERE/'requirements.txt'])
        backend=root/'backend'
        if a.role=='all':
            if a.backend_package:
                unpack=root/'backend-package';unpack.mkdir()
                with zipfile.ZipFile(a.backend_package) as z:
                    for name in z.namelist():
                        if Path(name).is_absolute() or '..' in Path(name).parts:raise ValueError('Invalid backend archive')
                    z.extractall(unpack)
                source=next(unpack.glob('*/install.py')).parent
                run([sys.executable,source/'verify_package.py'],cwd=source)
            elif a.backend_source:source=Path(a.backend_source).resolve()
            else:raise ValueError('Provide the backend package')
            private=root/'private';private.mkdir(mode=0o700);save(private/'admins.json',{'version':1,'admins':normalized})
            local=next(n for n in nodes if n['id']==c['local_node_id'])
            run([sys.executable,source/'install.py','--role','manager','--prefix',backend,'--listen-host',c.get('manager_listen','0.0.0.0'),'--port',ports['manager'],'--cluster-id',cluster_id,'--gateway-port',ports['gateway'],'--admins-file',private/'admins.json','--contact',contact,'--manage-local-host','--node-id',local['id'],'--ssh-host',host,'--ssh-port',c.get('ssh_port',22)])
            # Bind generated local-node client to the actual listener.
            cred=read(backend/'local-node-credential.json');listen=c.get('manager_listen','0.0.0.0')
            cred['manager_url']='http://'+('127.0.0.1' if listen=='0.0.0.0' else listen)+':'+str(ports['manager']);save(backend/'local-node-credential.json',cred);(backend/'local-node-credential.json').chmod(0o600)
        settings={'unified_queue':True,'key_only_auth':True,'personnel_whitelist_required':True,'database':str(front/'data/queue/queue.db'),'key_session_database':str(front/'data/key-auth/sessions.sqlite'),'ssh_key_source_url':gateway,'timezone':c.get('timezone','UTC'),'cards_per_node':c.get('cards_per_node',8),'normal_max_seconds':28800,'reservation_buffer_seconds':600,'daily_reset':True,'flexible_scheduling':True,'advance_normal_days':2,'daily_reset_normal_cutoff_hour':0,'night_carryover_cutoff_hour':9,'night_tomorrow_only':True,'background_scheduler':True,'monitor_processes':True,'prometheus_url':'http://127.0.0.1:'+str(ports['prometheus']),'process_metric_prefix':'ascend_process_','strict_nights':True,'night_takeover_enabled':False,'overtime_control':True,'agent_reservations_enabled':True,'admin_preemption_enabled':True,'midnight_separation':True}
        node_management = None
        if a.role == 'all':
            node_token = secrets.token_hex(32)
            node_management = {'frontend_token':node_token,'initial_nodes':[{'node_id':n['id'],'name':n['name'],'cards_per_node':c.get('cards_per_node',8)} for n in nodes], 'prometheus_targets_dir':str(front/'config/node-targets'),'dashboard_path':str(front/'config/dashboards/overview.json')}
            runtime = read(backend/'runtime.json')
            runtime['node_management'] = {'frontend_url':'http://127.0.0.1:'+str(ports['web'])+'/a5-nodes/internal','frontend_token':node_token,'manager_url':'http://'+host+':'+str(ports['manager']),'worker_prefix':'/opt/resource-pool-worker','service_provider':'systemd','allow_test_process':False,'collector_source_dir':str(front/'scripts'),'process_port':18083,'npu_port':18082,'node_port':18081}
            save(backend/'runtime.json',runtime);(backend/'runtime.json').chmod(0o600)
        elif c.get('node_management'):
            node_management = dict(c['node_management'])
            node_management.setdefault('cluster_id',cluster_id)
            node_management.setdefault('initial_nodes',[{'node_id':n['id'],'name':n['name'],'cards_per_node':c.get('cards_per_node',8)} for n in nodes])
            node_management.setdefault('prometheus_targets_dir',str(front/'config/node-targets'))
            node_management.setdefault('dashboard_path',str(front/'config/dashboards/overview.json'))
        proxy = {'title':c.get('title','资源池'),'ownership':ownership,'port':ports['web'],'join_requests':{'enabled':True},'grafana_url':'http://127.0.0.1:'+str(ports['grafana']),'dashboard_uid':'resource-pool','canonical_dashboard_path':'/d/resource-pool/overview','audit_log':str(front/'logs/audit.jsonl'),'nodes':{n['name']:{} for n in nodes},'task_queue':settings}
        if node_management: proxy['node_management'] = node_management
        save(front/'config/proxy.json',proxy)
        (front/'config/proxy.json').chmod(0o600)
        save(front/'config/client-access.json',{'contact':contact})
        # New empty TSDB: no scrape targets and no calls to any previous deployment.
        target_dir=front/'config/node-targets';target_dir.mkdir()
        scrape='global:\n  scrape_interval: 10s\n  scrape_timeout: 8s\nscrape_configs:\n'
        for job in ('node','npu','processes'):
            save(target_dir/(job+'.json'),[])
            scrape+='  - job_name: '+job+'\n    honor_timestamps: false\n    file_sd_configs:\n      - files: ['+json.dumps(str(target_dir/(job+'.json')))+']\n        refresh_interval: 5s\n'
        (front/'config/prometheus.yml').write_text(scrape)
        model=read(front/'config/dashboards/overview.json');model['id']=None;model['uid']='resource-pool';model['title']=c.get('title','资源池');model['version']=1;model['time']={'from':'now-30m','to':'now'};model['refresh']='';model['links']=[]
        bind_packaged_prometheus(model,'prometheus')
        model['templating']['list'][0]['query']=','.join(n['name'] for n in nodes)
        # The existing proxy injects the live booking panel with this deployment's node list.
        for panel in model.get('panels',[]):
            if panel.get('type')=='text' and 'a5-queue' in json.dumps(panel):panel['options']['content']='<div id="a5-queue-home"></div>'
        save(front/'config/dashboards/overview.json',model)
        save(front/'config/provisioning/datasources/monitor.yaml',{'apiVersion':1,'datasources':[{'name':'Prometheus','uid':'prometheus','type':'prometheus','access':'proxy','url':'http://127.0.0.1:'+str(ports['prometheus']),'isDefault':True,'editable':False}]})
        save(front/'config/provisioning/dashboards/monitor.yaml',{'apiVersion':1,'providers':[{'name':'ResourcePool','orgId':1,'type':'file','disableDeletion':False,'editable':False,'options':{'path':str(front/'config/dashboards')}}]})
        cfg='[paths]\ndata = '+str(front/'data/grafana')+'\nlogs = '+str(front/'logs')+'\nprovisioning = '+str(front/'config/provisioning')+'\n[server]\nhttp_addr = 127.0.0.1\nhttp_port = '+str(ports['grafana'])+'\n[auth.anonymous]\nenabled = true\norg_role = Viewer\n[security]\nallow_embedding = true\ndisable_initial_admin_creation = false\n[users]\nallow_sign_up = false\n[analytics]\nreporting_enabled = false\ncheck_for_updates = false\n[panels]\ndisable_sanitize_html = true\n[plugins]\npreinstall_disabled = true\n'
        (front/'config/grafana.ini').write_text(cfg)
        # Generate independent Grafana maintenance credentials, never shipped in an archive.
        (front/'config/grafana.env').write_text('GF_SECURITY_ADMIN_USER=maintenance\nGF_SECURITY_ADMIN_PASSWORD='+secrets.token_urlsafe(32)+'\n');(front/'config/grafana.env').chmod(0o600)
        user='rp-'+ident
        if subprocess.run(['id','-u',user],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:raise ValueError('Service account already exists')
        run(['useradd','--system','--no-create-home','--shell','/sbin/nologin',user]);run(['chown','-R',user+':'+user,front])
        units={}
        for name,args,extra in [('grafana',[front/'opt/grafana/bin/grafana','server','--homepath',front/'opt/grafana','--config',front/'config/grafana.ini'],'EnvironmentFile='+str(front/'config/grafana.env')+'\n'),('prometheus',[front/'opt/prometheus/prometheus','--config.file='+str(front/'config/prometheus.yml'),'--storage.tsdb.path='+str(front/'data/prometheus'),'--web.listen-address=127.0.0.1:'+str(ports['prometheus'])],''),('portal',[front/'venv/bin/python',front/'scripts/standalone_portal.py','--config',front/'config/proxy.json'],'')]:units['rp-'+ident+'-'+name]=unit(name,front,args,user,extra)
        if a.role=='all':units['rp-'+ident+'-gate']=unit('gate',backend,[sys.executable,backend/'bin/gatectl.py','--root',backend,'run'],extra='ExecStopPost='+sys.executable+' '+str(backend/'bin/gatectl.py')+' --root '+str(backend)+' lifecycle recover-on-exit\n')
        (root/'units').mkdir()
        for name,text in units.items():
            (root/'units'/(name+'.service')).write_text(text)
            if not a.prepare_only:Path('/etc/systemd/system/'+name+'.service').write_text(text)
        export=root/'client-export';export.mkdir()
        save(export/'connection.json',{'version':1,'deployment_id':ident,'cluster_instance_id':cluster_id,'title':c.get('title','资源池'),'host':host,'ssh_user':c.get('ssh_user','root'),'ssh_port':c.get('ssh_port',22),'web_port':ports['web'],'key_api_port':gateway_parts.port,'key_target_host':gateway_parts.hostname,'dashboard_uid':'resource-pool','contact':contact})
        hostkeys=list(Path('/etc/ssh').glob('ssh_host_ed25519_key.pub'))
        if hostkeys:
            address=host if c.get('ssh_port',22)==22 else '['+host+']:'+str(c['ssh_port'])
            fields=hostkeys[0].read_text().split();(export/'known_hosts').write_text(address+' '+' '.join(fields[:2])+'\n')
        save(root/'installation.json',{'ownership':ownership,'instance':ident,'role':a.role,'prefix':str(root),'units':list(units),'mode':'observe','source':'packaged','created_at':int(time.time()),'backend_gateway':gateway})
        # copytree preserves source extended attributes. Restore destination labels
        # before systemd executes the new instance on SELinux-enabled hosts.
        if shutil.which('restorecon'):run(['restorecon','-RF',root])
        machine_ownership.commit(reservation);committed=True
        if not a.prepare_only:
            run(['systemctl','daemon-reload'])
            order=sorted(units,key=lambda name:0 if name.endswith('-gate') else 1)
            for name in order:run(['systemctl','enable','--now',name])
            pending={'grafana':(ports['grafana'],'/api/health'),'prometheus':(ports['prometheus'],'/-/ready'),'portal':(ports['web'],'/api/health')}
            if a.role=='all':pending['gateway']=(ports['gateway'],'/healthz')
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}));deadline=time.monotonic()+60
            while pending and time.monotonic()<deadline:
                for name,(port,path) in list(pending.items()):
                    try:
                        with opener.open('http://127.0.0.1:'+str(port)+path,timeout=2) as response:
                            if response.status==200:del pending[name]
                    except (OSError,urllib.error.URLError):pass
                if pending:time.sleep(1)
            if pending:raise SystemExit('Installed but health check failed: '+','.join(pending)+'; inspect this instance systemd journals')
        print(json.dumps({'installed':str(root),'services':list(units),'client_profile':str(export),'mode':'observe','collectors_enabled':False}))
    finally:
        if not committed:machine_ownership.rollback(reservation)
if __name__=='__main__':main()
