"""Independent process supervision and owned-policy recovery.

The child provides APIs/sync. This parent survives child SIGKILL, and systemd
ExecStopPost invokes the same idempotent recovery if the parent is killed too.
No recovery function enters system paths unless this installation applied a gate.
"""
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from .core import Error, check, encode, load, save
from .executor import Executor
from . import lease, machine_ownership


@contextlib.contextmanager
def service_lock(root):
    path = Path(root) / "service.lock"
    with path.open("a+b") as stream:
        try:
            if os.name == "posix":
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            else:
                import msvcrt
                if path.stat().st_size == 0: stream.write(b"0"); stream.flush()
                stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            raise Error(409, "service_already_running_or_offline_operation_required")
        try:
            yield
        finally:
            if os.name == "posix": fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
            else: stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def recover_owned(root, reason):
    result = Executor(root).restore_owned(reason)
    save(Path(root) / "cache" / "recovery-status.json", {**result, "at": int(time.time())})
    if result.get("status") == "restored_to_baseline":
        save(Path(root) / "cache" / "execution-status.json", {**result, "at": int(time.time()),
             "ssh_authorization_applied": False, "pam_gate_applied": False})
    return result


def contact_lost(root, timeout, started):
    try:
        contact = load(Path(root) / "cache" / "controller-contact.json")
        if contact["boot_id"] != lease.boot_id(): return lease.boottime() - started >= timeout
        if contact["boottime"] > lease.boottime() + 1: return lease.boottime() - started >= timeout
        return lease.boottime() - contact["boottime"] >= timeout
    except (OSError, ValueError, KeyError, TypeError):
        return lease.boottime() - started >= timeout


def supervise(config):
    root = Path(config["root"])
    timeout = config.get("loss_restore_seconds", 60)
    check(type(timeout) is int and 1 <= timeout <= 3600, code="invalid_loss_restore_timeout")
    state_path = root / "service-state.json"
    with machine_ownership.runtime_guard("backend", config["instance_id"], config["installation_id"], root) as ownership_fd, service_lock(root):
        # A prior service may have been forcibly killed before its stop hook.
        # Ownership distinguishes this from arbitrary residual observer files.
        recover_owned(root, "previous_instance_interrupted")
        child = subprocess.Popen([sys.executable, str(root / "bin" / "gatectl.py"), "--root", str(root), "_serve",
                                  "--ownership-lock-fd", str(ownership_fd)],
                                 stdin=subprocess.DEVNULL, pass_fds=(ownership_fd,))
        started, stopping, last_retry = lease.boottime(), False, 0.0
        handlers = {}
        def stop(*_):
            nonlocal stopping
            stopping = True
            if child.poll() is None:
                try: child.terminate()
                except ProcessLookupError: pass
        for sig in (signal.SIGINT, signal.SIGTERM):
            handlers[sig] = signal.signal(sig, stop)
        save(state_path, {"supervisor_pid": os.getpid(), "agent_pid": child.pid, "status": "running", "role": config["role"]})
        try:
            while child.poll() is None:
                if stopping:
                    try: child.wait(timeout=20)
                    except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=10)
                    break
                if Executor(root).owned_active() and contact_lost(root, timeout, started) and lease.boottime() - last_retry >= 10:
                    last_retry = lease.boottime()
                    try:
                        result = recover_owned(root, "controller_lost_%d_seconds" % timeout)
                        print(json.dumps({"event": "automatic_recovery", "result": result}), flush=True)
                    except Exception as exc:
                        save(root / "cache" / "recovery-status.json", {"status": "recovery_failed", "error": getattr(exc, "code", type(exc).__name__), "at": int(time.time())})
                time.sleep(0.2)
        finally:
            if child.poll() is None:
                child.terminate()
                try: child.wait(timeout=20)
                except subprocess.TimeoutExpired: child.kill(); child.wait(timeout=10)
            try:
                recover_owned(root, "agent_stopped" if stopping else "agent_exited")
            finally:
                save(state_path, {"supervisor_pid": os.getpid(), "agent_pid": child.pid, "status": "stopped", "child_exit_code": child.returncode})
                for sig, handler in handlers.items(): signal.signal(sig, handler)
        return {"status": "stopped", "child_exit_code": child.returncode, "normal_stop": stopping}
