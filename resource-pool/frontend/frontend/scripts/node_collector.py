"""Install only this pool's read-only process collector; reuse existing exporters."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
import urllib.request

ASSETS = ('process_exporter.py', 'job_origin.py', 'job_evidence.py')
CHILDREN = {}
SYSTEMD_UNIT_ROOT = Path('/etc/systemd/system')


def get_metrics(port, host='127.0.0.1'):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open('http://' + host + ':' + str(port) + '/metrics', timeout=2) as response:
            return response.read(2_000_000).decode('utf-8', 'replace') if response.status == 200 else ''
    except Exception:
        return ''


def process_identity(pid):
    try:
        stat = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(')', 1)[1].split()
        return None if stat[0] == 'Z' else stat[19]
    except (OSError, IndexError):
        return None


def process_command(root, ports):
    return [sys.executable, str(root / 'process_exporter.py'), '--listen-ip', '0.0.0.0',
            '--port', str(ports['process_port']), '--npu-url',
            'http://127.0.0.1:' + str(ports['npu_port']) + '/metrics',
            '--owners', str(root / 'process-owners.json')]


def service_running(root, state, unitpath, command):
    if not state or state.get('retired_at'):
        return False
    if state['provider'] == 'systemd':
        expected = '# ResourcePool collector ' + str(root) + '\n'
        start = 'ExecStart=' + ' '.join('"' + x + '"' for x in command) + '\n'
        if (unitpath.is_symlink() or not unitpath.is_file()
                or not unitpath.read_text().startswith(expected) or start not in unitpath.read_text()):
            raise ValueError('Collector service ownership changed')
        result = subprocess.run(['systemctl', 'is-active', state['unit']], capture_output=True, text=True, timeout=10)
        return result.returncode == 0 and result.stdout.strip() == 'active'
    ticks = process_identity(state.get('pid', 0))
    if not ticks or ticks != state.get('start_ticks'):
        # A reused PID is not this service and must never be signalled.
        return False
    try:
        cmdline = (Path('/proc') / str(state['pid']) / 'cmdline').read_bytes().split(b'\0')
    except OSError:
        return False
    if [part for part in cmdline if part][1:] != [part.encode() for part in command[1:]]:
        raise ValueError('Collector process ownership changed')
    return True


def adopted_service(action, root, spec, state, marker):
    """Explicit upgrade receipt for an existing read-only collector.

    Keep its command, port, ownership data and any external consumers intact.
    Recovery may only start the exact unit verified during migration. Retirement
    stops using it; it never disables/deletes this pre-existing shared service.
    """
    receipt = state['adopted_service']
    unit = state.get('unit', '')
    if (not re.fullmatch(r'[A-Za-z0-9_.@-]+\.service', unit)
            or state.get('root') != str(root) or spec.get('provider', 'systemd') != 'systemd'
            or state.get('ports') != {k: spec[k] for k in ('node_port', 'npu_port', 'process_port')}
            or receipt.get('host') != spec.get('host')):
        raise ValueError('Adopted collector binding changed')
    path = SYSTEMD_UNIT_ROOT / unit
    script = Path(receipt['script_path'])
    if (path.is_symlink() or not path.is_file() or not script.is_absolute() or not script.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != receipt.get('unit_sha256')
            or hashlib.sha256(script.read_bytes()).hexdigest() != receipt.get('script_sha256')
            or str(script) not in path.read_text()):
        raise ValueError('Adopted collector service ownership changed')
    def running():
        return subprocess.run(['systemctl', 'is-active', '--quiet', unit], capture_output=True, timeout=10).returncode == 0
    if action == 'retire':
        state['retired_at'] = time.time(); marker.write_text(json.dumps(state))
        return {'status': 'retired', 'reason': '已移除本池采集目标，保留原有共享采集服务', 'reused_external_service': True, 'service_running': running(), 'service_recovered': False}
    if state.get('retired_at') or action == 'install':
        raise ValueError('Adopted collector requires explicit active migration receipt')
    recovered = False
    if action == 'recover' and not running():
        subprocess.run(['systemctl', 'start', unit], check=True, capture_output=True, timeout=30)
        if not running():raise RuntimeError('Adopted collector recovery was not confirmed')
        recovered = True
    host = receipt['host'];ports = state['ports']
    samples = {job:get_metrics(ports[key], host) for job,key in [('node','node_port'),('npu','npu_port'),('processes','process_port')]}
    dependencies = {'node':'node_cpu_seconds_total' in samples['node'], 'npu':'npu_chip_info_process_info_num{' in samples['npu'], 'processes':'ascend_process_inventory_success 1' in samples['processes']}
    targets = {job:host+':'+str(ports[key]) for job,key in [('node','node_port'),('npu','npu_port'),('processes','process_port')]}
    return {'status':'healthy' if all(dependencies.values()) else 'unavailable', 'reason':'复用原有采集服务' if all(dependencies.values()) else '原有采集依赖暂不可用', 'targets':targets, 'metrics_url':'http://'+targets['processes']+'/metrics', 'dependencies':dependencies, 'checked_at':time.time(), 'installed':True, 'provider':'systemd', 'service_running':running(), 'service_recovered':recovered, 'reused_external_service':True}


def dispatch(action, root, spec):
    root = Path(root).resolve()
    if root.name != 'collection' or not root.is_absolute() or any(x in str(root) for x in ('\n', '\r', ' ', '"', '%')):
        raise ValueError('Collector root must be the worker collection directory')
    if action not in ('install', 'status', 'retire', 'health', 'recover'):
        raise ValueError('Unknown collector action')
    provider = spec.get('provider', 'systemd')
    if provider not in ('systemd', 'process-test') or (provider == 'process-test' and spec.get('allow_test_process') is not True):
        raise ValueError('Unsupported collector provider')
    host = spec.get('host', '')
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', host):
        raise ValueError('Invalid collector host')
    ports = {key: spec.get(key, default) for key, default in [('process_port', 18083), ('npu_port', 18082), ('node_port', 18081)]}
    if any(type(p) is not int or not 1024 <= p <= 65535 for p in ports.values()) or len(set(ports.values())) != 3:
        raise ValueError('Collector ports must be distinct unprivileged ports')
    marker = root / 'collector.json'
    unit = 'rp-collector-' + hashlib.sha256(str(root).encode()).hexdigest()[:16] + '.service'
    unitpath = SYSTEMD_UNIT_ROOT / unit
    state = json.loads(marker.read_text()) if marker.exists() else None
    if state and state.get('adopted_service'):
        return adopted_service(action, root, {**spec, **ports}, state, marker)
    if state and (state['root'] != str(root) or state['provider'] != provider or state['ports'] != ports or state.get('unit') != unit):
        raise ValueError('Existing collector configuration differs; refusing to replace it')
    command = process_command(root, ports)
    recovered = False
    if action == 'install' and not state:
        if root.exists() and any(p.name != 'code' for p in root.iterdir()):
            raise ValueError('Collector directory is not empty')
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in ASSETS:
            shutil.copyfile(Path(__file__).with_name(name), root / name)
        (root / 'process-owners.json').write_text(json.dumps({'employee_names': {}, 'containers': {}, 'services': {}}))
        state = {'root': str(root), 'provider': provider, 'ports': ports, 'unit': unit, 'installed_at': time.time()}
        if provider == 'systemd':
            if not Path('/run/systemd/system').exists():
                raise ValueError('systemd is unavailable; normal collector deployment requires systemd')
            if unitpath.exists():
                raise ValueError('Collector unit already exists; refusing to overwrite it')
            unitpath.write_text('# ResourcePool collector ' + str(root) + '\n[Unit]\nDescription=Resource Pool process inventory\nAfter=network.target\n[Service]\nType=simple\nUMask=0077\nExecStart=' + ' '.join('"' + x + '"' for x in command) + '\nRestart=on-failure\nRestartSec=5\nKillMode=control-group\n[Install]\nWantedBy=multi-user.target\n')
            # Persist ownership before starting a service so a failed start remains recoverable.
            marker.write_text(json.dumps(state)); marker.chmod(0o600)
            subprocess.run(['systemctl', 'daemon-reload'], check=True, capture_output=True)
            subprocess.run(['systemctl', 'enable', '--now', unit], check=True, capture_output=True)
        else:
            with (root / 'collector.log').open('ab') as log:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
            CHILDREN[process.pid] = process
            state.update(pid=process.pid, start_ticks=process_identity(process.pid))
            if not state['start_ticks']:
                process.terminate();process.wait(timeout=3);CHILDREN.pop(process.pid,None)
                raise RuntimeError('Collector process did not start')
            marker.write_text(json.dumps(state)); marker.chmod(0o600)
        time.sleep(0.2)
    if action == 'recover':
        if not state or state.get('retired_at'):
            raise ValueError('Existing active collector installation is required for recovery')
        if not all((root / name).is_file() for name in ASSETS) or not (root / 'process-owners.json').is_file():
            raise ValueError('Collector installation files are missing; recovery will not reinstall them')
        if not service_running(root, state, unitpath, command):
            if provider == 'systemd':
                # The checked unit already belongs to this installation. Do not
                # enable, replace or reinstall it, and never restart a healthy unit.
                subprocess.run(['systemctl', 'start', unit], check=True, capture_output=True, timeout=30)
            else:
                with (root / 'collector.log').open('ab') as log:
                    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
                CHILDREN[process.pid] = process
                time.sleep(.2)
                ticks = process_identity(process.pid)
                if process.poll() is not None or not ticks:
                    if process.poll() is None: process.terminate()
                    process.wait(timeout=3); CHILDREN.pop(process.pid, None)
                    raise RuntimeError('Collector process recovery did not start')
                state.update(pid=process.pid, start_ticks=ticks)
                marker.write_text(json.dumps(state)); marker.chmod(0o600)
            if not service_running(root, state, unitpath, command):
                raise RuntimeError('Collector service recovery was not confirmed')
            recovered = True
    if action == 'retire':
        if not state:
            return {'status': 'retired', 'reason': '未安装本资源池采集器'}
        if provider == 'systemd':
            if not unitpath.exists() or not unitpath.read_text().startswith('# ResourcePool collector ' + str(root) + '\n'):
                raise ValueError('Collector service ownership changed')
            subprocess.run(['systemctl', 'disable', '--now', unit], check=True, capture_output=True)
            unitpath.unlink()
            subprocess.run(['systemctl', 'daemon-reload'], check=True, capture_output=True)
        elif process_identity(state.get('pid', 0)) == state.get('start_ticks') and state.get('start_ticks'):
            cmd = (Path('/proc') / str(state['pid']) / 'cmdline').read_bytes().split(b'\0')
            if str(root / 'process_exporter.py').encode() not in cmd:
                raise ValueError('Collector process ownership changed')
            os.kill(state['pid'], signal.SIGTERM)
            deadline = time.monotonic() + 3
            while process_identity(state['pid']) == state['start_ticks'] and time.monotonic() < deadline:
                time.sleep(.05)
            if process_identity(state['pid']) == state['start_ticks']:
                # Only the verified, owned collector is terminated; never a user job.
                os.kill(state['pid'],signal.SIGKILL)
            child = CHILDREN.pop(state['pid'],None)
            if child: child.wait(timeout=3)
            if process_identity(state['pid']) == state['start_ticks']:
                raise RuntimeError('Collector stop not confirmed')
        elif provider == 'process-test':
            child = CHILDREN.pop(state.get('pid'),None)
            if child: child.wait(timeout=3)
        state['retired_at'] = time.time(); marker.write_text(json.dumps(state))
        return {'status': 'retired', 'reason': '已停止本资源池采集器，未修改已有NPU或系统采集服务',
                'service_running': False, 'service_recovered': False}
    npu = get_metrics(ports['npu_port'])
    node = get_metrics(ports['node_port'])
    processes = get_metrics(ports['process_port'])
    dependencies = {'npu': 'npu_chip_info_process_info_num{' in npu, 'node': 'node_cpu_seconds_total' in node, 'processes': 'ascend_process_inventory_success 1' in processes}
    # Keep configured targets even while dependencies are absent. Prometheus
    # reports up=0, then discovers their real recovery without reinstalling.
    targets = {job:host+':'+str(ports[key]) for job,key in [('processes','process_port'),('npu','npu_port'),('node','node_port')]}
    missing = [label for key, label in [('npu', 'NPU Exporter或真实NPU进程指标'), ('node', 'Node Exporter系统指标'), ('processes', '进程采集尚未就绪')] if not dependencies[key]]
    return {'status': 'healthy' if all(dependencies.values()) else 'unavailable', 'reason': '采集正常' if not missing else '缺少：' + '、'.join(missing), 'targets': targets, 'metrics_url': 'http://' + targets['processes'] + '/metrics', 'dependencies': dependencies, 'checked_at': time.time(), 'installed': bool(state), 'provider': provider,
            'service_running': service_running(root, state, unitpath, command), 'service_recovered': recovered}


if __name__ == '__main__':
    value = json.load(sys.stdin)
    print(json.dumps(dispatch(value['action'], value['root'], value['spec']), ensure_ascii=False))
