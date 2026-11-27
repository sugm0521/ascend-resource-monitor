"""Check portable pool sources; run each platform's supported regression suites."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
POOL = ROOT/'resource-pool'


def run(*args):
    subprocess.run(list(map(str, args)), cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--static', action='store_true')
    args = parser.parse_args()
    for path in POOL.rglob('*'):
        if not path.is_file() or any(p in {'__pycache__', 'desktop-build', '.venv'} for p in path.parts):
            continue
        if path.suffix == '.py':
            compile(path.read_bytes(), str(path), 'exec')
        elif path.suffix == '.json':
            json.loads(path.read_text(encoding='utf-8-sig'))
    run(sys.executable, POOL/'backend/verify_package.py')
    config = json.loads((POOL/'frontend/client/client.json').read_text(encoding='utf-8-sig'))
    assert config['host'] == '' and (POOL/'frontend/client/known_hosts').read_bytes() == b''
    if args.static:
        print('Resource-pool static checks passed')
        return
    if os.name == 'posix':
        if importlib.util.find_spec('aiohttp') is None:
            raise SystemExit('Install resource-pool/frontend/requirements.txt to run Linux regressions, or explicitly use --static')
        for part in ('backend', 'frontend'):
            run(sys.executable, '-m', 'unittest', 'discover', '-s', POOL/part/'tests', '-v')
    else:
        print('Linux backend/frontend suites require Linux; not run on this platform', flush=True)
    if os.name == 'nt':
        for name in ('Test-NodeBridge.ps1', 'Test-PoolRecoveryBridge.ps1'):
            run('powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', POOL/'frontend/tests'/name)
        run('powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
            ROOT/'tools/check-powershell.ps1', '-Directory', POOL/'frontend/client')
    if shutil.which('node'):
        run('node', POOL/'frontend/tests/test_notification_web.cjs')
    else:
        print('Node.js is unavailable; browser notification regression not run', flush=True)
    print('Resource-pool checks passed for this platform')


if __name__ == '__main__':
    main()
