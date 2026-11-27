"""Project the current key authority into legacy personnel rosters, without sweeping legacy users."""
import asyncio
import contextlib
import json
import logging
import os
from pathlib import Path
import time
from urllib.parse import urlsplit
from control_common import ControlError
from personnel_roster import personnel


class PersonnelSync:
    def __init__(self, app, config, node_call):
        self.app, self.config, self.node_call = app, config, node_call
        self.url = config['task_queue']['ssh_key_source_url'].rstrip('/')
        parsed = urlsplit(self.url)
        if parsed.scheme != 'http' or parsed.hostname != '127.0.0.1' or not parsed.port:
            raise ValueError('Personnel authority must use the existing loopback gateway')
        self.path = Path(config['task_queue']['database']).parent/'personnel-sync.json'
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {'instance_id':None,'version':-1,'managed':{}}
        if not isinstance(self.state['managed'],dict):raise ValueError('Invalid personnel sync state')
        self.lock = asyncio.Lock()

    def save(self):
        self.path.parent.mkdir(parents=True,exist_ok=True)
        temp=self.path.with_suffix('.tmp')
        with temp.open('w',encoding='utf-8') as stream:
            json.dump(self.state,stream,ensure_ascii=False,indent=2);stream.flush();os.fsync(stream.fileno())
        os.replace(temp,self.path)

    async def snapshot(self):
        from aiohttp import ClientTimeout
        async with self.app['http'].post(self.url+'/client/personnel-snapshot',json={},auto_decompress=True,
                                        timeout=ClientTimeout(total=10)) as response:
            if response.status!=200:raise ControlError(503,'公钥人员名单暂不可用')
            value=await response.json()
        if (not isinstance(value,dict) or not isinstance(value.get('instance_id'),str) or not value['instance_id']
            or type(value.get('version')) is not int or value['version']<0 or not isinstance(value.get('people'),list)):
            raise ValueError('Invalid personnel snapshot')
        people={}
        for row in value['people']:
            employee,name=personnel(row['employee'],row['name'])
            if employee in people:raise ValueError('Duplicate personnel identity')
            people[employee]=name
        if self.state['instance_id'] not in (None,value['instance_id']) or value['version']<self.state['version']:
            raise ValueError('Personnel authority changed or rolled back')
        return value,people

    async def directory(self,node):
        _,people=await self.snapshot()
        return {'node':node,'people':[{'employee':e,'name':n} for e,n in sorted(people.items())]}

    async def once(self):
        async with self.lock:
            value,people=await self.snapshot()
            self.state['instance_id']=value['instance_id'];self.state['version']=value['version']
            for employee,name in people.items():
                names=self.state['managed'].setdefault(employee,[])
                if name not in names:names.append(name)
            # Persist ownership before any remote change; retries/restarts remain idempotent.
            self.save()
            actor={'id':'key-personnel-sync','login':'key-personnel-sync'}
            async def sync_node(node):
                source=await self.node_call(node,'/roster')
                if source.get('node')!=node:raise ValueError('Roster node mismatch')
                existing={row['employee']:row['name'] for row in source['people']}
                changes=[]
                for employee,name in people.items():
                    old=existing.get(employee)
                    if old is not None and old!=name:raise ValueError('Personnel name conflict: '+employee)
                    if old is None:changes.append((False,employee,name))
                for employee,names in self.state['managed'].items():
                    if employee not in people and employee in existing:
                        if existing[employee] not in names:raise ValueError('Revoked personnel name changed: '+employee)
                        changes.append((True,employee,existing[employee]))
                for remove,employee,name in changes:
                    await self.node_call(node,'/roster/remove' if remove else '/roster',
                        {'node':node,'employee':employee,'name':name,'revision':source['revision'],'confirmed':True},actor)
                    source=await self.node_call(node,'/roster')
                return {'changes':len(changes),'status':'synced'}
            nodes=[n for n,c in self.config['nodes'].items() if c.get('url')]
            results=await asyncio.gather(*(sync_node(n) for n in nodes),return_exceptions=True)
            self.state['nodes']={n:({'status':'error','error':str(r)} if isinstance(r,Exception) else r) for n,r in zip(nodes,results)}
            self.state['checked_at']=time.time();self.save()
            if any(isinstance(r,Exception) for r in results):raise ControlError(503,'部分旧人员名单尚未同步')


def install(app,config,node_call):
    if config.get('task_queue',{}).get('key_only_auth') is not True:return
    service=PersonnelSync(app,config,node_call);app['personnel_sync']=service
    async def lifecycle(app):
        async def loop():
            while True:
                try:await service.once()
                except Exception as exc:logging.error('Personnel sync failed: %s',exc)
                await asyncio.sleep(5)
        task=asyncio.create_task(loop())
        yield
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):await task
    app.cleanup_ctx.append(lifecycle)
