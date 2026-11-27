"""Run the existing portal with local booking data and backend key identity."""
import argparse,asyncio,json,signal,sqlite3
from pathlib import Path
from aiohttp import web,ClientSession,ClientTimeout
from control_common import ControlError
from control_proxy import create_app
import machine_ownership

async def run(config):
    ownership=config.get('ownership')
    if not isinstance(ownership,dict):raise machine_ownership.OwnershipError('ownership_migration_required')
    if Path(ownership['install_root']).resolve()!=Path(__file__).resolve().parents[2]:raise machine_ownership.OwnershipError('frontend_installed_directory_moved')
    with machine_ownership.runtime_guard('frontend',ownership['cluster_id'],ownership['installation_id'],ownership['install_root']):
        async with ClientSession(timeout=ClientTimeout(total=5),trust_env=False) as session:
            async with session.get(config['task_queue']['ssh_key_source_url'].rstrip('/')+'/healthz') as response:
                health=await response.json()
                if response.status!=200 or health.get('role')!='source' or health.get('instance_id')!=ownership['cluster_id']:
                    raise machine_ownership.OwnershipError('frontend_backend_cluster_mismatch')
        async def no_control(*args,**kwargs):
            raise ControlError(403,'本资源池仅提供监控与预约，未配置资源控制')
        async def local_directory(node,path,data=None):
            if path!='/roster' or data is not None:
                raise ControlError(503,'未配置该主机的资源采集或控制服务')
            return await app['personnel_sync'].directory(node)
        app=create_app(config,agent_override=no_control,describe_override=no_control,guard_override=no_control,queue_override=local_directory)
        runner=web.AppRunner(app,access_log=None,shutdown_timeout=5)
        await runner.setup()
        stop=asyncio.Event();loop=asyncio.get_running_loop()
        for sig in (signal.SIGINT,signal.SIGTERM):loop.add_signal_handler(sig,stop.set)
        try:
            await web.TCPSite(runner,'0.0.0.0' if config.get('join_requests',{}).get('enabled') else '127.0.0.1',config['port']).start()
            await stop.wait()
        finally:await runner.cleanup()

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--config',required=True);a=p.parse_args()
    with open(a.config,encoding='utf-8') as f:config=json.load(f)
    if config['task_queue'].get('key_only_auth') is not True:raise SystemExit('Standalone portal requires key_only_auth')
    asyncio.run(run(config))
