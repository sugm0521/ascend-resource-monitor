import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import signal
import sys
import tempfile
import threading
import time

from . import __version__, legacy_policy, machine_ownership
from .core import (DEFAULT_POLICY, Error, Store, check, encode, identifier, load, save, url_base)


def configuration(root, role=None):
    config = load(Path(root) / "runtime.json")
    check(str(Path(root).resolve()) == config["root"], 409, "installed_directory_moved")
    if role:
        check(config["role"] == role, 409, role + "_role_required")
    check(config.get("installation_id"), 409, "ownership_migration_required")
    machine_ownership.validate("backend", config["instance_id"], config["installation_id"], root)
    return config


def service_unit(prefix, role, instance):
    def quote(v):
        check(not any(c in str(v) for c in '\n\r%"\\'), code="unsupported_systemd_path")
        return '"' + str(v) + '"'
    argv = [sys.executable, str(prefix / "bin" / "gatectl.py"), "--root", str(prefix)]
    executable = " ".join(quote(v) for v in argv)
    return ("[Unit]\nDescription=Independent SSH Gate %s %s\nAfter=network.target\n\n[Service]\n"
            "Type=simple\nUMask=0077\nWorkingDirectory=%s\nExecStart=%s run\n%s"
            "KillMode=control-group\nRestart=on-failure\nRestartSec=5\nTimeoutStopSec=45\n\n[Install]\nWantedBy=multi-user.target\n") % (
                role, instance, quote(prefix), executable,
                "ExecStopPost=" + executable + " lifecycle recover-on-exit\n")


def install(args):
    role = args.role
    if not role:
        value = input("节点角色：1 管理节点 / 2 从节点 [1]: ").strip() or "1"
        check(value in ("1", "2"), code="invalid_role")
        role = "manager" if value == "1" else "worker"
    prefix = Path(args.prefix or input("独立安装目录 [/opt/ssh-gate-%s]: " % role).strip() or "/opt/ssh-gate-" + role).expanduser().resolve()
    check(not prefix.exists() and not prefix.is_symlink(), 409, "install_directory_already_exists")
    check(not any(c in str(prefix) for c in '\n\r%"'), code="invalid_install_path")
    installation_id = secrets.token_hex(16)
    if role == "manager":
        instance_id = getattr(args, "cluster_id", None) or "gate-" + secrets.token_hex(16)
    else:
        check(not getattr(args, "cluster_id", None), code="worker_cluster_id_comes_from_join_file")
        join_path = args.join or input("管理节点导出的从节点接入文件: ").strip()
        cred = load(join_path)
        check(cred.get("protocol_version") == 1 and cred.get("role") == "node", code="node_join_file_required")
        identifier(cred["subject"])
        check(re.fullmatch(r"[a-f0-9]{64}", cred["secret"]), code="invalid_join_secret")
        url_base(cred["manager_url"])
        instance_id = cred["instance_id"]
    reservation = machine_ownership.reserve("backend", instance_id, installation_id, prefix)
    temporary = None
    try:
        prefix.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".ssh-gate-install-", dir=prefix.parent))
        os.chmod(temporary, 0o700)
        (temporary / "bin").mkdir()
        shutil.copytree(Path(__file__).parent, temporary / "bin" / "gate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (temporary / "bin" / "gatectl.py").write_text("from gate.cli import main\nif __name__ == '__main__': main()\n", encoding="utf-8")
        config = {"version": __version__, "role": role, "root": str(prefix), "poll_seconds": 5,
                  "gateway_port": args.gateway_port, "contact": args.contact, "auth_log": args.auth_log,
                  "installation_id": installation_id, "loss_restore_seconds": 60}
        if role == "manager":
            from . import bootstrap
            config.update(instance_id=instance_id, listen_host=args.listen_host, listen_port=args.port)
            store = Store(temporary / "state")
            with store.tx() as db:
                store.put(db, "instance_id", config["instance_id"])
                store.event(db, "installed", {"role": role, "mode": "observe"})
            check(not (args.admin_key and args.admins_file), code="choose_one_explicit_admin_input")
            registry = {"version": 1, "principals": []}
            if args.admins_file:
                registry = bootstrap.administrators(args.admins_file)
            elif args.admin_key:
                check(args.admin_id and args.admin_name, code="explicit_admin_id_and_name_required")
                bootstrap.identity(args.admin_id)
                public_key, fingerprint = legacy_policy.public_key_info(Path(args.admin_key).read_text(encoding="utf-8").strip())
                registry["principals"] = [{"id": args.admin_id, "name": args.admin_name, "role": "key_admin",
                                           "public_key": public_key, "fingerprint": fingerprint, "enabled": True}]
            save(temporary / "principals.json", registry)
            with store.tx() as db:
                store.put(db, "principals", registry)
                store.put(db, "initial-principals", registry)
            config["manage_local_host"] = args.manage_local_host
            if args.manage_local_host:
                check(args.node_id, code="explicit_local_node_id_required")
                node_id = identifier(args.node_id)
                local = {"frontend_enabled": False, "receipt": None, "ssh_endpoints":
                         [bootstrap.endpoint(args.ssh_host, args.ssh_port)] if args.ssh_host else []}
                with store.tx() as db:
                    db.execute("INSERT INTO nodes VALUES(?,?)", (node_id, encode(local).decode()))
                    cred = store.issue(db, "node", node_id, config["instance_id"], "http://127.0.0.1:" + str(args.port))
                    store.bump(db)
                save(temporary / "local-node-credential.json", cred)
                (temporary / "cache").mkdir(mode=0o700)
                config["node_id"] = node_id
        else:
            config.update(instance_id=cred["instance_id"], node_id=cred["subject"])
            config["gateway_port"] = args.gateway_port if cred.get("frontend_enabled") else None
            save(temporary / "node-credential.json", cred)
            (temporary / "cache").mkdir(mode=0o700)
        save(temporary / "runtime.json", config)
        if role == "manager":
            from .state_guard import Guard
            with store.tx() as db:
                Guard.provision(temporary / "state", db)
        marker = {"product": "ssh-gate-backend", "version": __version__, "instance_id": config["instance_id"],
                  "installation_id": config["installation_id"], "state_format": 1}
        save(temporary / "INSTALLATION.json", marker)
        if os.name == "posix":
            wrapper = "#!/bin/sh\nexec %s %s --root %s \"$@\"\n" % tuple(shlex.quote(v) for v in (sys.executable, str(prefix / "bin" / "gatectl.py"), str(prefix)))
            (temporary / "gatectl").write_text(wrapper, encoding="utf-8")
            os.chmod(temporary / "gatectl", 0o700)
            (temporary / "ssh-gate.service").write_text(service_unit(prefix, role, config["instance_id"]), encoding="utf-8")
        source = Path(__file__).parent.parent
        for name in ("README.md", "PROTOCOL.md", "FRONTEND.md", "PROVENANCE.json"):
            if (source / name).exists():
                shutil.copyfile(source / name, temporary / name)
        # Windows indexers/virus scanners can briefly hold newly copied files.
        # Retry only this new staging directory, never an existing installation.
        for attempt in range(6):
            check(not prefix.exists(), 409, "install_directory_already_exists")
            try:
                os.rename(temporary, prefix)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 5:
                    raise
                time.sleep(0.1 * 2**attempt)
        machine_ownership.commit(reservation)
        return {"status": "installed_not_started", "role": role, "root": str(prefix), "instance_id": config["instance_id"],
                "mode": "observe", "executor_armed": False,
                "administrators_initialized": bool(registry["principals"]) if role == "manager" else None}
    finally:
        # Only this newly created staging directory; never remove an existing installation.
        if temporary is not None and temporary.exists() and temporary.parent.resolve() == prefix.parent.resolve() and temporary.name.startswith(".ssh-gate-install-"):
            shutil.rmtree(temporary)
        machine_ownership.rollback(reservation)


def manager_store(args):
    config = configuration(args.root, "manager")
    check((Path(args.root) / "state" / "backend.sqlite").is_file(), 409, "manager_state_missing_restore_required")
    return config, Store(Path(args.root) / "state")


def enroll(args):
    config, store = manager_store(args)
    subject = identifier(args.id)
    check(not Path(args.export).exists(), 409, "export_file_already_exists")
    with store.tx() as db:
        check(not db.execute("SELECT 1 FROM nodes WHERE id=?", (subject,)).fetchone(), 409, "node_already_exists")
        from .bootstrap import endpoint
        db.execute("INSERT INTO nodes VALUES(?,?)", (subject, encode({"frontend_enabled": args.frontend, "receipt": None,
                   "ssh_endpoints": [endpoint(args.ssh_host, args.ssh_port)] if args.ssh_host else []}).decode()))
        cred = store.issue(db, "node", subject, config["instance_id"], args.manager_url)
        cred["frontend_enabled"] = args.frontend
        store.bump(db)
        store.check_capacity(db)
        save(args.export, cred, exclusive=True)
    return {"status": "node_enrolled", "node_id": subject, "key_id": cred["key_id"], "export": str(Path(args.export).absolute())}


def platform(args):
    config, store = manager_store(args)
    if args.action == "list":
        with store.tx() as db:
            return {"platforms":[json.loads(r[0]) for r in db.execute("SELECT value FROM platforms ORDER BY id")],
                    "credentials_included":False}
    platform_id = identifier(args.id)
    with store.tx() as db:
        row = db.execute("SELECT value FROM platforms WHERE id=?", (platform_id,)).fetchone()
        if args.action == "create":
            check(1 <= args.lease_ttl <= 86400, code="invalid_lease_ttl")
            check(not row, 409, "platform_already_exists")
            check(args.node and len(set(args.node)) == len(args.node), code="explicit_target_nodes_required")
            nodes = {r[0] for r in db.execute("SELECT id FROM nodes")}
            check(set(args.node) <= nodes, code="unknown_target_node")
            state = {"platform_id": platform_id, "stream_id": "s-" + secrets.token_hex(16), "source_revision": 0,
                     "lease_ttl_seconds": args.lease_ttl, "renew_interval_seconds": min(60, max(1, args.lease_ttl // 3)),
                     "enabled": True, "node_ids": sorted(args.node), "ips": [], "expires_at": 0}
            db.execute("INSERT INTO platforms VALUES(?,?)", (platform_id, encode(state).decode()))
        else:
            check(row, 404, "platform_not_found")
            state = json.loads(row[0])
        if args.action == "revoke":
            state.update(enabled=False, ips=[], expires_at=0)
            db.execute("UPDATE credentials SET enabled=0 WHERE role='platform' AND subject=?", (platform_id,))
        else:
            check(args.export and args.manager_url and not Path(args.export).exists(), 409, "new_export_file_and_manager_url_required")
            check(state["enabled"], 409, "platform_disabled_create_new_identity")
            if args.action == "rotate":
                until = int(time.time()) + args.grace_seconds
                check(0 <= args.grace_seconds <= 86400, code="invalid_grace_period")
                db.execute("UPDATE credentials SET valid_until=CASE WHEN valid_until IS NULL OR valid_until>? THEN ? ELSE valid_until END WHERE role='platform' AND subject=? AND enabled=1", (until, until, platform_id))
            if args.action == "reset-stream":
                db.execute("UPDATE credentials SET enabled=0 WHERE role='platform' AND subject=?", (platform_id,))
                state.update(stream_id="s-" + secrets.token_hex(16), source_revision=0, ips=[], expires_at=0)
            cred = store.issue(db, "platform", platform_id, config["instance_id"], args.manager_url)
            cred.update(platform_id=platform_id, stream_id=state["stream_id"], max_source_revision=2**53 - 1)
            save(args.export, cred, exclusive=True)
        db.execute("UPDATE platforms SET value=? WHERE id=?", (encode(state).decode(), platform_id))
        store.bump(db)
        store.check_capacity(db)
        store.event(db, "platform_" + args.action, {"platform_id": platform_id, "stream_id": state["stream_id"]})
    return {"status": "platform_" + args.action, "platform_id": platform_id, "stream_id": state["stream_id"],
            "source_revision": state["source_revision"], "export": args.export if args.action != "revoke" else None}


def frontend_export(args):
    config, store = manager_store(args)
    with store.tx() as db:
        row = db.execute("SELECT value FROM nodes WHERE id=?", (args.node,)).fetchone()
        check(row and json.loads(row[0])["frontend_enabled"], 409, "frontend_node_required")
    check(re.fullmatch(r"[A-Za-z0-9.:-]+", args.ssh_host), code="invalid_ssh_host")
    key, fp = legacy_policy.public_key_info(Path(args.ssh_host_key).read_text(encoding="utf-8").strip())
    check(1 <= args.ssh_port <= 65535 and 1 <= args.gateway_port <= 65535 and 1 <= args.portal_port <= 65535)
    out = Path(args.export_dir)
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    base = load(args.base_client) if args.base_client else {"id": "gate-client", "title": "资源管理客户端", "anonymous_viewer": True}
    base.update(host=args.ssh_host, ssh_user="root", ssh_port=args.ssh_port,
                remote_port=args.portal_port, local_port=13179, key_remote_port=args.gateway_port,
                key_local_port=15179, bridge_port=14179)
    save(out / "client.json", base)
    host = args.ssh_host if args.ssh_port == 22 else "[" + args.ssh_host + "]:" + str(args.ssh_port)
    (out / "known_hosts").write_text(host + " " + key + "\n", encoding="ascii")
    save(out / "frontend-binding.json", {"protocol_version": 1, "instance_id": config["instance_id"],
         "node_id": args.node, "ssh_host_key_fingerprint": fp, "api": "ssh-key-console-v1",
         "transport": "ssh-forward-to-loopback-http", "private_credentials_included": False})
    return {"status": "frontend_binding_exported", "directory": str(out.absolute()), "instance_id": config["instance_id"]}


def parser():
    p = argparse.ArgumentParser(description="Independent SSH gate backend; default observe, no online auto-deployment")
    p.add_argument("--root", default=str(Path(sys.argv[0]).resolve().parent.parent))
    s = p.add_subparsers(dest="command", required=True)
    approval = s.add_parser("approval").add_subparsers(dest="action", required=True)
    signer = approval.add_parser("sign")
    signer.add_argument("--request", required=True)
    signer.add_argument("--key", required=True)
    signer.add_argument("--output", required=True)
    approval.add_parser("apply").add_argument("--file", required=True)
    i = s.add_parser("install")
    i.add_argument("--role", choices=("manager", "worker")); i.add_argument("--prefix")
    i.add_argument("--cluster-id", help="Manager cluster identity for a coordinated frontend/backend installation")
    i.add_argument("--admin-key"); i.add_argument("--admin-id")
    i.add_argument("--admin-name"); i.add_argument("--join"); i.add_argument("--admins-file")
    i.add_argument("--contact", default=""); i.add_argument("--auth-log")
    i.add_argument("--manage-local-host", action="store_true"); i.add_argument("--node-id")
    i.add_argument("--ssh-host"); i.add_argument("--ssh-port", type=int, default=22)
    i.add_argument("--listen-host", default="127.0.0.1"); i.add_argument("--port", type=int, default=18463)
    i.add_argument("--gateway-port", type=int, default=18464)
    s.add_parser("run").add_argument("--admins-file")
    internal = s.add_parser("_serve", help=argparse.SUPPRESS)
    internal.add_argument("--ownership-lock-fd", type=int, help=argparse.SUPPRESS)
    s.add_parser("sync-once"); s.add_parser("status")
    s.add_parser("sessions", help="Read this node's last connection scan and cleanup events")
    s.add_parser("lifecycle").add_subparsers(dest="action", required=True).add_parser("recover-on-exit")
    n = s.add_parser("node").add_subparsers(dest="action", required=True)
    a = n.add_parser("add")
    for flag in ("--id", "--export", "--manager-url"): a.add_argument(flag, required=True)
    a.add_argument("--frontend", action="store_true")
    a.add_argument("--ssh-host"); a.add_argument("--ssh-port", type=int, default=22)
    a = n.add_parser("endpoints"); a.add_argument("--id", required=True); a.add_argument("--file", required=True)
    a = n.add_parser("frontend")
    a.add_argument("--id", required=True); a.add_argument("--enabled", choices=("true", "false"), required=True)
    lifecycle = s.add_parser('node-management', help='Use the same authenticated node gateway as the administrator UI').add_subparsers(dest='action', required=True)
    for action in ('state', 'probe', 'prepare', 'apply'):
        item = lifecycle.add_parser(action)
        item.add_argument('--session-file', required=True, help='Local file containing the existing administrator session token')
        if action != 'state': item.add_argument('--file', required=True, help='JSON fields for this exact node gateway operation')
        if action in ('probe', 'apply'):
            item.add_argument('--password-stdin', action='store_true', help='Read one-time root SSH password from stdin; never argv or JSON files')
    ps = s.add_parser("platform").add_subparsers(dest="action", required=True)
    ps.add_parser("list")
    for action in ("create", "rotate", "reset-stream", "revoke"):
        a = ps.add_parser(action); a.add_argument("--id", required=True)
        a.add_argument("--export"); a.add_argument("--manager-url")
        a.add_argument("--node", action="append"); a.add_argument("--grace-seconds", type=int, default=300)
        a.add_argument("--lease-ttl", type=int, default=300)
    c = s.add_parser("credential").add_subparsers(dest="action", required=True)
    a = c.add_parser("revoke"); a.add_argument("--key-id", required=True)
    a = c.add_parser("list")
    a = s.add_parser("policy").add_subparsers(dest="action", required=True)
    a.add_parser("get").add_argument("--node")
    a = a.add_parser("set"); a.add_argument("--file", required=True); a.add_argument("--node")
    a = s.add_parser("admin").add_subparsers(dest="action", required=True)
    init = a.add_parser("init"); init.add_argument("--file", required=True)
    for action in ("add", "disable"):
        a2 = a.add_parser(action); a2.add_argument("--id", required=True)
        if action == "add": a2.add_argument("--public-key", required=True); a2.add_argument("--name", required=True)
    a = s.add_parser("password-ips").add_subparsers(dest="action", required=True).add_parser("import")
    a.add_argument("--file", required=True)
    fs = s.add_parser("frontend").add_subparsers(dest="action", required=True)
    fs.add_parser("status")
    b = fs.add_parser("bind")
    for flag in ("--id", "--source-url", "--manager-url", "--export"): b.add_argument(flag, required=True)
    b.add_argument("--protocol", choices=("gate-source-v1", "legacy-console-v1"), default="gate-source-v1")
    fs.add_parser("disable").add_argument("--id", required=True)
    a = fs.add_parser("export")
    for flag in ("--node", "--ssh-host", "--ssh-host-key", "--export-dir"): a.add_argument(flag, required=True)
    a.add_argument("--base-client"); a.add_argument("--ssh-port", type=int, default=22)
    a.add_argument("--gateway-port", type=int, default=18444); a.add_argument("--portal-port", type=int, default=3000)
    sp = s.add_parser("source-ip").add_subparsers(dest="action", required=True)
    sp.add_parser("candidates")
    a = sp.add_parser("approve")
    for flag in ("--node", "--fingerprint", "--ip", "--owner", "--rule-id"): a.add_argument(flag, required=True)
    es = s.add_parser("executor").add_subparsers(dest="action", required=True)
    a = es.add_parser("arm")
    a.add_argument("--sshd-config", default="/etc/ssh/sshd_config"); a.add_argument("--sshd", default="/usr/sbin/sshd")
    a.add_argument("--reload-unit", default="sshd"); a.add_argument("--ssh-port", type=int, default=22)
    a.add_argument("--recovery-key", required=True)
    a.add_argument("--pam-config", default="/etc/pam.d/sshd")
    es.add_parser("status"); es.add_parser("recover")
    from .approval import MUTATIONS
    for command, actions in MUTATIONS.items():
        child = s.choices[command]
        sub = next(a for a in child._actions if isinstance(a, argparse._SubParsersAction))
        for action in actions:
            sub.choices[action].add_argument("--prepare", help="Export a request for administrator approval")
            sub.choices[action].add_argument("--authorization", help="Apply with an approved request")
    return p


def execute(args):
    if args.command == "install": return install(args)
    if args.command == "approval" and args.action == "sign":
        from .approval import sign
        save(args.output, sign(load(args.request), args.key), exclusive=True)
        return {"status": "approved", "output": args.output}
    config = configuration(args.root)
    if args.command == 'node-management':
        # No local root bypass or second task runner. Both CLI and GUI use the
        # live manager gateway and the same signature, plan, and nonce checks.
        check(config['role'] == 'manager' and config.get('gateway_port'), code='manager_gateway_required')
        import urllib.request
        session = Path(args.session_file).read_text(encoding='utf-8').strip()
        data = load(args.file) if args.action != 'state' else {}
        check(isinstance(data, dict) and not set(data) & {'session', 'connection'}, code='invalid_node_request')
        if getattr(args, 'password_stdin', False):
            password = sys.stdin.readline(1026).rstrip('\r\n')
            check(1 <= len(password) <= 1024, code='invalid_one_time_password')
            data['connection'] = {'password': password}
        request = urllib.request.Request('http://127.0.0.1:' + str(config['gateway_port']) + '/client/node-' + args.action,
                                         data=encode({**data, 'session': session}), headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=180) as response:
                return json.loads(response.read(131073))
        except urllib.error.HTTPError as exc:
            try: message = json.loads(exc.read(4096)).get('error', 'node_gateway_rejected')
            except ValueError: message = 'node_gateway_rejected'
            raise Error(exc.code, message)
    from . import approval
    if args.command == "approval" and args.action == "apply":
        check(config["role"] == "manager", code="manager_role_required")
        return approval.apply_envelope(config, load(args.file), execute)
    if config["role"] == "manager" and approval.sensitive(args) and not getattr(args, "_authorized", False):
        return approval.run(config, args, execute)
    from .commands import handle, NOT_HANDLED
    extra = handle(args, config, manager_store)
    if extra is not NOT_HANDLED: return extra
    if args.command == "run":
        if args.admins_file:
            check(config["role"] == "manager", code="manager_role_required")
            from .bootstrap import initialize
            initialize(args.root, args.admins_file)
        if config["role"] == "manager":
            from .bootstrap import validate_registry
            validate_registry(args.root)
        from .supervisor import supervise
        result = supervise(config)
        if not result["normal_stop"] and result["child_exit_code"]:
            raise Error(500, "agent_exited_recovery_attempted")
        return result
    if args.command == "lifecycle":
        from .supervisor import recover_owned
        return recover_owned(args.root, "service_stop_hook")
    if args.command == "_serve":
        from .runtime import running
        stopped = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stopped.set())
        with running(config, ownership_lock_fd=args.ownership_lock_fd):
            print(json.dumps({"status": "running", "role": config["role"], "mode": "configured_at_runtime"}), flush=True)
            while not stopped.wait(1): pass
        return {"status": "stopped"}
    if args.command == "sync-once":
        check(config["role"] == "worker", code="worker_role_required")
        from .runtime import Worker
        return Worker(config).sync_once()
    if args.command == "sessions":
        check(config["role"] == "worker" or config.get("manage_local_host"), code="agent_role_required")
        return {name:load(Path(args.root)/"cache"/(name+".json")) if (Path(args.root)/"cache"/(name+".json")).exists() else None
                for name in ("sessions","session-cleanup-events")}
    if args.command == "executor":
        check(config["role"] == "worker" or config.get("manage_local_host"), code="agent_role_required")
        from .executor import Executor
        executor = Executor(args.root)
        if args.action == "arm":
            _, fp = legacy_policy.public_key_info(Path(args.recovery_key).read_text(encoding="utf-8").strip())
            return executor.arm(args.sshd_config, args.sshd, args.reload_unit, fp, args.ssh_port, args.pam_config)
        if args.action == "recover": return executor.recover()
        return {"armed": executor.arm_file.exists(), "last_execution": load(executor.state_file) if executor.state_file.exists() else None,
                "system_mutations": 0}
    if args.command == "status" and config["role"] == "worker":
        return {name: load(Path(args.root) / "cache" / (name + ".json")) if (Path(args.root) / "cache" / (name + ".json")).exists() else None
                for name in ("sync-status", "execution-status", "ssh-key-sync-status", "observation")}
    if args.command == "node" and args.action == "add": return enroll(args)
    if args.command == "platform": return platform(args)
    if args.command == "frontend": return frontend_export(args)
    config, store = manager_store(args)
    if args.command == "policy" and args.action == "set": return store.set_policy(load(args.file), args.node)
    with store.tx() as db:
        if args.command == "status":
            return {"instance_id": config["instance_id"], "revision": store.get(db, "revision"), "policy": store.get(db, "policy"),
                    "nodes": [{"node_id": r[0], **json.loads(r[1])} for r in db.execute("SELECT id,value FROM nodes ORDER BY id")],
                    "platforms": [json.loads(r[0]) for r in db.execute("SELECT value FROM platforms ORDER BY id")]}
        if args.command == "policy":
            return {**DEFAULT_POLICY, **store.get(db, "policy"), **((store.get(db, "node-policies") or {}).get(args.node, {}) if args.node else {})}
        if args.command == "node":
            row = db.execute("SELECT value FROM nodes WHERE id=?", (args.id,)).fetchone(); check(row, 404, "node_not_found")
            state = json.loads(row[0]); state["frontend_enabled"] = args.enabled == "true"
            db.execute("UPDATE nodes SET value=? WHERE id=?", (encode(state).decode(), args.id)); store.bump(db)
            return {"status": "frontend_permission_updated", "restart_worker_required_if_gateway_not_installed": state["frontend_enabled"]}
        if args.command == "credential":
            if args.action == "list": return [dict(r) for r in db.execute("SELECT key_id,client_id,role,subject,enabled,valid_until FROM credentials")]
            check(db.execute("UPDATE credentials SET enabled=0 WHERE key_id=?", (args.key_id,)).rowcount, 404, "credential_not_found")
            store.event(db, "credential_revoked", {"key_id": args.key_id}); return {"status": "revoked"}
        if args.command == "password-ips":
            nodes = [r[0] for r in db.execute("SELECT id FROM nodes")]
            entries = legacy_policy.normalize_static_entries("password-ips", load(args.file), nodes)
            check(all(t["kind"] == "host" for e in entries for t in e["targets"]), code="containers_not_managed")
            revision = store.get(db, "password-ips")["source_revision"] + 1
            check(revision <= 2**53 - 1, 409, "fixed_revision_exhausted")
            store.put(db, "password-ips", {"source_revision": revision, "entries": entries}); store.bump(db)
            store.check_capacity(db)
            store.event(db, "password_ips_imported", {"revision": revision}); return {"status": "updated", "revision": revision}
        if args.command == "admin":
            registry_path = Path(args.root) / "principals.json"
            registry = store.get(db, "principals")
            principals = registry["principals"]
            if args.action == "add":
                from .bootstrap import identity
                identity(args.id)
                check(isinstance(args.name, str) and 1 <= len(args.name) <= 60 and not any(ord(c) < 32 for c in args.name), code="invalid_admin_name")
                public_key, fp = legacy_policy.public_key_info(Path(args.public_key).read_text(encoding="utf-8").strip())
                check(not any(p["id"] == args.id or p["fingerprint"] == fp for p in principals), 409, "administrator_already_exists")
                principals.append({"id": args.id, "name": args.name, "role": "key_admin", "public_key": public_key, "fingerprint": fp, "enabled": True})
            else:
                matches = [p for p in principals if p["id"] == args.id and p["enabled"] and p["role"] == "key_admin"]
                check(len(matches) == 1, 404, "administrator_not_found")
                check(sum(p["enabled"] and p["role"] == "key_admin" for p in principals) > 1, 409, "last_administrator_is_protected")
                matches[0]["enabled"] = False
            store.put(db, "principals", registry)
            save(registry_path, registry)
            store.event(db, "admin_" + args.action, {"id": args.id})
            return {"status": "admin_" + args.action}
    raise Error(400, "unsupported_command")


def main(argv=None):
    if os.name == "posix": os.umask(0o077)
    try:
        result = execute(parser().parse_args(argv))
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (Error, legacy_policy.Invalid, machine_ownership.OwnershipError) as exc:
        print(json.dumps({"error": exc.code, "status": exc.status}), file=sys.stderr)
        raise SystemExit(1)
    except (OSError, ValueError, KeyError) as exc:
        print(json.dumps({"error": type(exc).__name__}), file=sys.stderr)
        raise SystemExit(1)
