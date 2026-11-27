"""Static SSH identity controls embedded in the existing monitoring webpage."""
from pathlib import Path
import json
from urllib.parse import urlsplit


def install_key_web(app, home='/d/k31-pool', config=None):
    from aiohttp import web
    from join_requests import install_join_requests
    install_join_requests(app, config or {})
    directory = Path(__file__).resolve().parent
    async def asset(request):
        name = request.match_info['name']
        if name == 'connection.json':
            settings = (config or {}).get('task_queue', {})
            target = urlsplit(settings.get('ssh_key_source_url', ''))
            if target.scheme != 'http' or not target.hostname or not target.port or target.username or target.path not in ('', '/'):
                raise web.HTTPServiceUnavailable(text='Client discovery is not configured')
            access = json.loads((directory.parent / 'config' / 'client-access.json').read_text(encoding='utf-8-sig'))
            # Public connection metadata only; no users, keys or credentials.
            return web.json_response({'version': 1, 'service': 'resource-pool-client',
                'dashboard_uid': (config or {}).get('dashboard_uid', home.split('/')[2]),
                'title': (config or {}).get('title', '资源池客户端'), 'contact': access['contact'],
                'key_target_host': target.hostname, 'key_api_port': target.port},
                headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})
        if name == 'launch.js':
            code = "const p=new URLSearchParams(location.hash.slice(1));if(/^[a-f0-9]{64}$/.test(p.get('a5_bridge')||'')&&/^\\d{4,5}$/.test(p.get('helper')||'')){sessionStorage.setItem('a5-key-bridge',JSON.stringify({secret:p.get('a5_bridge'),port:Number(p.get('helper'))}));}location.replace(" + json.dumps(home) + ");"
            return web.Response(text=code, content_type='application/javascript', headers={'Cache-Control': 'no-store'})
        if name == 'access.json':
            access = json.loads((directory.parent / 'config' / 'client-access.json').read_text(encoding='utf-8-sig'))
            return web.json_response({'contact': access['contact']}, headers={'Cache-Control': 'no-store'})
        if name == 'nodes.js':
            return web.Response(body=(directory / 'node_web_client.js').read_bytes(), content_type='application/javascript', headers={'Cache-Control': 'no-store'})
        if name not in ('client.js', 'client.css'):
            raise web.HTTPNotFound()
        path = directory / ('key_web_' + name)
        return web.Response(body=path.read_bytes(), content_type='application/javascript' if name.endswith('.js') else 'text/css',
                            headers={'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})
    async def launch(request):
        return web.Response(text='<!doctype html><meta charset="utf-8"><title>A5 资源池</title><script src="/a5-key/launch.js" defer></script>', content_type='text/html',
                            headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; base-uri 'none'; frame-ancestors 'self'"})
    app.router.add_get('/a5-key/open', launch)
    app.router.add_get('/a5-key/{name}', asset)
