"""Worker-only fixed operations invoked by the authenticated SSH bootstrap."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time
from . import machine_ownership
from .core import Error, check, load, save


def probe():
    check(os.name == 'posix' and os.geteuid() == 0, 403, 'linux_root_required')
    import platform
    owned = machine_ownership._read(allow_new=True)
    legacy = False
    if not owned['roles']:
        try: machine_ownership._reject_legacy_backend()
        except machine_ownership.OwnershipError: legacy = True
    return {'machine_fingerprint': machine_ownership.machine_fingerprint(), 'ownership': owned,
            'legacy_backend': legacy, 'architecture': platform.machine(), 'python': list(sys.version_info[:3]),
            'systemd': Path('/run/systemd/system').is_dir(), 'collector': Path('/usr/local/Ascend').exists()}


def checked(data, require_installation=True, allow_released=False):
    check(machine_ownership.machine_fingerprint() == data['machine_fingerprint'], 409, 'target_machine_identity_changed')
    root = Path(data['install_root'])
    check(root.is_absolute() and not root.is_symlink() and root != Path('/') and len(root.parts) >= 3,
          code='invalid_worker_install_root')
    if require_installation:
        cfg = load(root / 'runtime.json')
        check(cfg['role'] == 'worker' and cfg['instance_id'] == data['cluster_id']
              and cfg['node_id'] == data['node_id'], 409, 'worker_installation_identity_mismatch')
        if data.get('installation_id'):
            check(cfg['installation_id'] == data['installation_id'], 409, 'worker_installation_identity_mismatch')
        if not allow_released:
            machine_ownership.validate('backend', cfg['instance_id'], cfg['installation_id'], root)
        return root, cfg
    return root, None


def collector(action, root, data):
    folder = root / 'collection' / 'code'
    # Recovery helpers come from the verified transient bundle. They inspect
    # and start the installed collector without replacing its files/config.
    candidate = Path(__file__).resolve().parent.parent / 'collector'
    if action in ('health', 'recover') and (candidate / 'node_collector.py').is_file(): folder = candidate
    if action == 'install':
        source = Path(__file__).resolve().parent.parent / 'collector'
        check((source / 'node_collector.py').is_file(), 503, 'collector_source_missing')
        folder.mkdir(parents=True, exist_ok=True)
        for name in ('node_collector.py', 'process_exporter.py', 'job_origin.py', 'job_evidence.py'):
            shutil.copyfile(source / name, folder / name)
    if not (folder / 'node_collector.py').is_file():
        return {'status': 'unavailable', 'reason': 'collector_not_installed'}
    sys.path.insert(0, str(folder))
    try:
        spec = importlib.util.spec_from_file_location('resource_pool_node_collector', folder / 'node_collector.py')
        module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
        return module.dispatch(action, root / 'collection', data['collector'])
    finally:
        sys.path.remove(str(folder))


def process_start_time(pid):
    try:
        fields = Path('/proc/' + str(pid) + '/stat').read_text().rsplit(')', 1)[1].split()
        return None if fields[0] == 'Z' else fields[19]
    except (OSError, IndexError): return None


def unit_name(cfg):
    return 'resource-pool-worker-' + cfg['installation_id'] + '.service'


def owned_process(pid, root, token):
    tick = process_start_time(pid)
    if not tick: return False
    try: command = Path('/proc/' + str(pid) + '/cmdline').read_bytes().split(b'\0')
    except OSError: return False
    return (str(root / 'bin/gatectl.py').encode() in command and str(root).encode() in command
            and token.encode() in command and process_start_time(pid) == tick)


def recovery_identity(data):
    check(data.get('installation_id') and data.get('enrollment_operation_id') and data.get('credential_key_id'),
          409, 'recovery_installation_binding_required')
    root, cfg = checked(data)
    check(set(machine_ownership._read()['roles']) == {'backend'}, 409, 'frontend_machine_requires_explicit_recovery')
    check(load(root / 'node-install-operation.json')['operation_id'] == data['enrollment_operation_id'],
          409, 'recovery_enrollment_mismatch')
    credential = load(root / 'node-credential.json')
    check(credential.get('instance_id') == cfg['instance_id'] and credential.get('subject') == cfg['node_id']
          and credential.get('key_id') == data['credential_key_id'], 409, 'recovery_credential_mismatch')
    receipt = load(root / 'node-service.json')
    check(receipt.get('provider') == data['provider'], 409, 'recovery_service_provider_changed')
    check(not (root / 'node-retirement.json').exists(), 409, 'retiring_worker_cannot_recover')
    return root, cfg, receipt


def worker_health(root, cfg, receipt):
    state = load(root / 'service-state.json') if (root / 'service-state.json').exists() else {}
    supervisor = state.get('supervisor_pid')
    supervisor_running = owned_process(supervisor, root, 'run')
    agent_running = owned_process(state.get('agent_pid'), root, '_serve')
    provider = receipt['provider']
    active = True
    if provider == 'process-test':
        check(receipt.get('pid') == supervisor or not supervisor_running, 409, 'recovery_supervisor_identity_changed')
        supervisor_running = bool(supervisor_running and process_start_time(supervisor) == receipt.get('start_time'))
    else:
        check(provider == 'systemd' and receipt.get('unit') == unit_name(cfg), 409, 'recovery_service_not_owned')
        unit = Path('/etc/systemd/system') / receipt['unit']
        check(not unit.is_symlink() and unit.is_file() and unit.read_bytes() == (root / 'ssh-gate.service').read_bytes(),
              409, 'recovery_service_not_owned')
        active = subprocess.run(['systemctl', 'is-active', '--quiet', receipt['unit']], capture_output=True, timeout=10).returncode == 0
    sync = load(root / 'cache/sync-status.json') if (root / 'cache/sync-status.json').exists() else {}
    synced = sync.get('status') == 'synced_observe_only' and 0 <= time.time() - sync.get('at', 0) < 30
    return {'running': bool(active and supervisor_running and agent_running), 'supervisor_running': supervisor_running,
            'agent_running': agent_running, 'synchronized': bool(synced), 'provider': provider}


def recover_worker(root, cfg, receipt, data, health):
    if health['running']: return False
    if receipt['provider'] == 'systemd':
        # The unit was verified above. Never enable/install/rewrite it here.
        command = 'restart' if health['supervisor_running'] else 'start'
        subprocess.run(['systemctl', command, receipt['unit']], check=True, capture_output=True, timeout=30)
        return True
    check(data.get('allow_test_process') is True and not Path('/run/systemd/system').is_dir(),
          409, 'test_process_provider_not_explicitly_allowed')
    state = load(root / 'service-state.json') if (root / 'service-state.json').exists() else {}
    # An owned supervisor with a dead agent is unhealthy too; merely testing
    # its PID (the old installer behavior) cannot recover it.
    for pid, token in ((state.get('supervisor_pid'), 'run'), (state.get('agent_pid'), '_serve')):
        if not owned_process(pid, root, token): continue
        tick = process_start_time(pid)
        try: os.kill(pid, signal.SIGTERM)
        except ProcessLookupError: continue
        deadline = time.monotonic() + 10
        while process_start_time(pid) == tick and time.monotonic() < deadline: time.sleep(.1)
        check(process_start_time(pid) != tick, 409, 'owned_worker_process_did_not_stop')
    start(root, cfg, data)
    return True


def service_health(data):
    root, cfg, receipt = recovery_identity(data)
    try: collection = collector('health', root, data)
    except (ValueError, OSError, KeyError): raise Error(409, 'collector_health_unavailable')
    return {'status': 'checked', 'installation_id': cfg['installation_id'],
            'worker': worker_health(root, cfg, receipt), 'collection': collection}


def recover_services(data):
    root, cfg, receipt = recovery_identity(data)
    before = worker_health(root, cfg, receipt)
    worker_recovered = recover_worker(root, cfg, receipt, data, before)
    try: collection = collector('recover', root, data)
    except (ValueError, OSError, KeyError): raise Error(409, 'collector_recovery_failed')
    # Normal synchronization uses the existing credentials and desired policy;
    # it does not rotate credentials or issue a gate-recovery command.
    synchronized = False
    if worker_recovered or not before['synchronized']:
        from .runtime import Worker
        Worker(cfg).sync_once(); synchronized = True
    deadline = time.monotonic() + 8
    while True:
        latest_receipt = load(root / 'node-service.json')
        after = worker_health(root, cfg, latest_receipt)
        if after['running'] and after['synchronized']: break
        check(time.monotonic() < deadline, 504, 'worker_recovery_not_confirmed')
        time.sleep(.2)
    check(collection.get('service_running') is True, 409, 'collector_recovery_not_confirmed')
    changed = worker_recovered or synchronized or collection.get('service_recovered') is True
    return {'status': 'recovered' if changed else 'skipped', 'worker': after,
            'worker_recovered': worker_recovered, 'reconnected': synchronized, 'collection': collection,
            'dependency_status': 'healthy' if collection.get('status') == 'healthy' else 'unavailable'}


def start(root, cfg, data):
    provider = data['provider']
    if provider == 'systemd':
        check(Path('/run/systemd/system').is_dir(), 409, 'systemd_not_running')
        unit = Path('/etc/systemd/system') / unit_name(cfg)
        text = (root / 'ssh-gate.service').read_text()
        check(not unit.is_symlink() and (not unit.exists() or unit.read_text() == text), 409, 'worker_service_not_owned')
        unit.write_text(text); unit.chmod(0o600)
        for argv in (['systemctl', 'daemon-reload'], ['systemctl', 'enable', '--now', unit.name]):
            subprocess.run(argv, check=True, capture_output=True, timeout=30)
        save(root / 'node-service.json', {'provider': provider, 'unit': unit.name})
    else:
        check(provider == 'process-test' and data.get('allow_test_process') is True
              and not Path('/run/systemd/system').is_dir(), 409, 'test_process_provider_not_explicitly_allowed')
        state = load(root / 'node-service.json') if (root / 'node-service.json').exists() else {}
        if process_start_time(state.get('pid')) == state.get('start_time') and state.get('start_time'): return
        with (root / 'worker-test.log').open('ab') as log:
            p = subprocess.Popen([sys.executable, str(root / 'bin/gatectl.py'), '--root', str(root), 'run'],
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        save(root / 'node-service.json', {'provider': provider, 'pid': p.pid, 'start_time': process_start_time(p.pid)})
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            check(p.poll() is None, 409, 'worker_service_exited_during_start')
            state_file = root / 'service-state.json'
            state = load(state_file) if state_file.exists() else {}
            if state.get('supervisor_pid') == p.pid and state.get('status') == 'running' and process_start_time(state.get('agent_pid')):
                break
            time.sleep(.2)
        else: raise Error(504, 'worker_service_start_not_confirmed')


def stop(root, cfg):
    path = root / 'node-service.json'
    check(path.is_file(), 409, 'worker_service_receipt_missing')
    state = load(path)
    if state['provider'] == 'systemd':
        name = unit_name(cfg)
        check(state['unit'] == name, 409, 'worker_service_not_owned')
        unit = Path('/etc/systemd/system') / name
        check(not unit.is_symlink() and (not unit.exists() or str(root) in unit.read_text()), 409, 'worker_service_not_owned')
        if unit.exists():
            subprocess.run(['systemctl', 'disable', '--now', name], check=True, capture_output=True, timeout=45)
        if unit.exists(): unit.unlink()
        subprocess.run(['systemctl', 'daemon-reload'], check=True, capture_output=True, timeout=30)
    else:
        check(state['provider'] == 'process-test', code='unknown_service_provider')
        pid = state['pid']
        if process_start_time(pid) == state['start_time']:
            try:
                check(os.getpgid(pid) == pid, 409, 'worker_process_group_changed')
                os.killpg(pid, signal.SIGTERM)
            except ProcessLookupError: pass
            deadline = time.monotonic() + 35
            while process_start_time(pid) == state['start_time'] and time.monotonic() < deadline:
                try:
                    if Path('/proc/' + str(pid) + '/stat').read_text().rsplit(')', 1)[1].split()[0] == 'Z': break
                except OSError: break
                time.sleep(.2)
            # Lock verification below is authoritative even for a zombie process.
    save(root / 'node-service-stopped.json', {'installation_id': cfg['installation_id'], 'stopped_at': int(time.time())})


def install(data):
    root, _ = checked(data, False)
    if not root.exists():
        from . import cli
        join = root.parent / ('.resource-pool-join-' + data['operation_id'] + '.json')
        try:
            save(join, data['credential'], exclusive=True)
            args = cli.parser().parse_args(['install', '--role', 'worker', '--prefix', str(root), '--join', str(join)])
            cli.install(args)
        finally:
            join.unlink(missing_ok=True)
        save(root / 'node-install-operation.json', {'operation_id': data['operation_id'], 'cluster_id': data['cluster_id']})
    root, cfg = checked(data)
    key_sync = data.get('key_sync', {})
    check(isinstance(key_sync, dict) and set(key_sync) <= {'sshd', 'sshd_config'}, code='invalid_worker_key_sync_configuration')
    if key_sync:
        check(all(isinstance(v, str) and Path(v).is_absolute() for v in key_sync.values()), code='invalid_worker_key_sync_configuration')
        cfg['key_sync'] = key_sync
        save(root / 'runtime.json', cfg)
    if not (root / 'node-install-operation.json').exists():
        check(load(root / 'node-credential.json')['key_id'] == data['credential']['key_id'],
              409, 'worker_installation_credential_mismatch')
        save(root / 'node-install-operation.json', {'operation_id': data['operation_id'], 'cluster_id': data['cluster_id']})
    receipt = load(root / 'node-install-operation.json')
    check(receipt['operation_id'] == data['operation_id'], 409, 'worker_installation_belongs_to_another_operation')
    mesh = None
    if data.get('pool_mesh') is True:
        from .node_mesh import identity
        mesh = identity()
    save(root / 'node-management-spec.json', {k: v for k, v in data.items() if k not in ('credential',)})
    start(root, cfg, data)
    collection = collector('install', root, data)
    from .runtime import Worker
    Worker(cfg).sync_once()
    return {'status': 'installed', 'installation_id': cfg['installation_id'], 'collection': collection,
            'sync': load(root / 'cache/sync-status.json'), 'mesh': mesh}


def dispatch(payload):
    action, data = payload['action'], payload['data']
    check(action in ('probe', 'install', 'status', 'retire-prepare', 'retire-release', 'health', 'recover-services'), code='remote_operation_not_allowed')
    if action == 'probe': return probe()
    if action == 'install': return install(data)
    if action == 'health': return service_health(data)
    if action == 'recover-services': return recover_services(data)
    # A lost reply after successful release must be safely repeatable.
    if action == 'retire-release':
        archive = Path(data['install_root'] + '.retired-' + data['operation_id'])
        if not Path(data['install_root']).exists() and (archive / 'node-release.json').is_file():
            result = load(archive / 'node-release.json')
            check(result['operation_id'] == data['operation_id'] and result['cluster_id'] == data['cluster_id'], 409, 'retirement_receipt_mismatch')
            return result
    root, cfg = checked(data, allow_released=(action == 'retire-release'))
    if action == 'status':
        return {'status': 'installed', 'installation_id': cfg['installation_id'],
                'sync': load(root / 'cache/sync-status.json') if (root / 'cache/sync-status.json').exists() else None,
                'collection': collector('status', root, data)}
    if action == 'retire-prepare':
        if (root / 'node-retirement.json').is_file():
            previous = load(root / 'node-retirement.json')
            check(previous['operation_id'] == data['operation_id'], 409, 'worker_retirement_belongs_to_another_operation')
            if previous['status'] == 'ready_to_release': return previous
        ownership = machine_ownership._read()
        check(set(ownership['roles']) == {'backend'}, 409, 'frontend_machine_requires_explicit_retirement')
        recovery = data.get('recovery', {})
        check(recovery.get('method') in ('password', 'publickey'), 409, 'independent_recovery_credential_required')
        tracking = root / 'key-sync/state.json'
        if recovery['method'] == 'publickey' and tracking.exists():
            check(recovery.get('fingerprint') not in load(tracking)['managed'],
                  409, 'recovery_key_was_previously_managed_supply_independent_credential')
        # No new gate may be applied while detaching. Manager has first set disabled/off.
        from .runtime import Worker
        Worker(cfg).sync_once()
        from .cache_guard import read
        policy = read(root)['snapshot']['policy']
        check(policy['mode'] == 'disabled' and policy.get('ssh_key_sync') == 'off', 409, 'disable_node_before_retirement')
        stop(root, cfg)
        from .executor import Executor
        executor = Executor(root)
        if executor.arm_file.exists(): executor.recover()
        check(not executor.owned_active(), 409, 'worker_gate_recovery_incomplete')
        from .key_sync import detach
        keys = detach(root)
        collection = collector('retire', root, data)
        check(collection.get('status') == 'retired', 409, 'collector_retirement_incomplete')
        result = {'status': 'ready_to_release', 'operation_id': data['operation_id'], 'cluster_id': cfg['instance_id'],
                  'installation_id': cfg['installation_id'], 'keys': keys, 'collection': collection,
                  'services_stopped': True, 'gate_recovered': True}
        save(root / 'node-retirement.json', result)
        return result
    retirement = load(root / 'node-retirement.json')
    check(retirement['operation_id'] == data['operation_id'] and retirement['status'] == 'ready_to_release', 409, 'retirement_not_prepared')
    result = machine_ownership.release('backend', cfg['instance_id'], cfg['installation_id'], root,
                                       operation_id=data['operation_id'], evidence=retirement)
    result.update(operation_id=data['operation_id'], cluster_id=cfg['instance_id'])
    save(root / 'node-release.json', result)
    archive = Path(str(root) + '.retired-' + data['operation_id'])
    check(not archive.exists(), 409, 'retirement_archive_already_exists')
    os.rename(root, archive)
    return result
