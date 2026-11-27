"""Linux machine ownership shared by the backend and frontend installers.

The registry location is deliberately not configurable through a CLI or an
environment variable. Tests may patch module constants in an isolated process.
No credentials are stored here; service users may read metadata and lock files.
"""
import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

REGISTRY_PATH = Path("/var/lib/resource-pool/host-ownership.json")
MACHINE_ID_PATH = Path("/etc/machine-id")
ROLES = frozenset(("backend", "frontend"))
LEGACY_BACKEND_ROOTS = tuple(Path(p) for p in ("/opt/ssh-gate-manager", "/opt/ssh-gate-worker"))
SYSTEMD_DIRECTORIES = tuple(Path(p) for p in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"))
PROC_ROOT = Path("/proc")


class OwnershipError(Exception):
    def __init__(self, code, status=409):
        self.code, self.status = code, status
        super().__init__(code)


def _check(condition, code):
    if not condition:
        raise OwnershipError(code)


def _linux():
    _check(os.name == "posix" and Path("/proc/sys/kernel").is_dir(), "linux_machine_required")


def _require_root():
    _linux()
    _check(os.geteuid() == 0, "ownership_install_requires_root")


def machine_fingerprint():
    _linux()
    try:
        machine_id = MACHINE_ID_PATH.read_text(encoding="ascii").strip().lower()
    except (OSError, UnicodeError) as exc:
        raise OwnershipError("stable_machine_id_required") from exc
    _check(re.fullmatch(r"[0-9a-f]{32}", machine_id) and machine_id != "0" * 32,
           "stable_machine_id_required")
    return hashlib.sha256(("resource-pool-machine-v1:" + machine_id).encode("ascii")).hexdigest()


def _identity(value):
    _check(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value), "invalid_ownership_identity")
    return value


def canonical_root(value):
    _check(isinstance(value, (str, os.PathLike)), "invalid_ownership_install_root")
    path = Path(value).expanduser()
    _check(path.is_absolute() and not any(c in str(path) for c in "\r\n\0"), "invalid_ownership_install_root")
    return str(path.resolve())


def _expected(role, cluster_id, installation_id, install_root):
    _check(role in ROLES, "invalid_ownership_role")
    return {"cluster_id": _identity(cluster_id), "installation_id": _identity(installation_id),
            "install_root": canonical_root(install_root)}


def _directory(create=False):
    parent = REGISTRY_PATH.parent
    if create:
        parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    else:
        _check(parent.exists(), "ownership_migration_required")
    _check(parent.is_dir() and not parent.is_symlink(), "ownership_registry_missing_or_unsafe")
    info = parent.stat()
    _check(info.st_uid == 0 and not (info.st_mode & 0o022), "ownership_registry_permissions_unsafe")
    # An installer may run under umask 077; allow an unprivileged frontend to read.
    if create:
        os.chmod(parent, 0o755)
    return parent


def _open_safe(path, *, create=False):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if create:
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, 0o644)
    except OSError as exc:
        raise OwnershipError("ownership_registry_missing_or_unsafe") from exc
    try:
        info = os.fstat(fd)
        _check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not (info.st_mode & 0o022),
               "ownership_registry_permissions_unsafe")
        if create:
            os.fchmod(fd, 0o644)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _lock_path(role):
    return REGISTRY_PATH.parent / (role + ".runtime.lock")


@contextlib.contextmanager
def _transaction():
    _require_root()
    parent = _directory(create=True)
    fd = _open_safe(parent / "host-ownership.lock", create=True)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _read(*, allow_new=False):
    fingerprint = machine_fingerprint()
    _check(not REGISTRY_PATH.is_symlink(), "ownership_registry_missing_or_unsafe")
    if not REGISTRY_PATH.exists():
        _check(allow_new, "ownership_migration_required")
        return {"version": 1, "machine_fingerprint": fingerprint, "roles": {}}
    fd = _open_safe(REGISTRY_PATH)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            value = json.load(stream)
    except (OSError, ValueError, UnicodeError) as exc:
        raise OwnershipError("ownership_registry_invalid") from exc
    _check(isinstance(value, dict) and value.get("version") == 1 and
           isinstance(value.get("roles"), dict) and set(value["roles"]) <= ROLES,
           "ownership_registry_invalid")
    _check(value.get("machine_fingerprint") == fingerprint, "ownership_machine_mismatch")
    clusters = set()
    for role, entry in value["roles"].items():
        _check(isinstance(entry, dict), "ownership_registry_invalid")
        expected = _expected(role, entry.get("cluster_id"), entry.get("installation_id"), entry.get("install_root", ""))
        _check(all(entry.get(k) == v for k, v in expected.items()) and
               entry.get("state") in ("reserved", "committed"), "ownership_registry_invalid")
        if entry["state"] == "reserved":
            _identity(entry.get("reservation_token"))
        clusters.add(entry["cluster_id"])
    _check(len(clusters) <= 1, "ownership_registry_invalid")
    return value


def _write(value):
    temporary = REGISTRY_PATH.with_name(".host-ownership-" + secrets.token_hex(16) + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o644)
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, REGISTRY_PATH)
        directory_fd = os.open(REGISTRY_PATH.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()


@dataclass(frozen=True)
class Reservation:
    role: str
    cluster_id: str
    installation_id: str
    install_root: str
    token: str


def _reject_legacy_backend():
    """Refuse visible unregistered installations; never stop or adopt them.

    Arbitrary offline old installations outside known roots/systemd cannot be
    discovered without a disk inventory, so migration remains an explicit task.
    """
    for root in LEGACY_BACKEND_ROOTS:
        _check(not any((root / name).exists() for name in ("INSTALLATION.json", "runtime.json", "bin/gatectl.py")),
               "legacy_installation_requires_explicit_migration")
    for directory in SYSTEMD_DIRECTORIES:
        for path in directory.glob("*.service"):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            _check(not any("gatectl.py" in line and re.search(r"\b(run|_serve)\b", line)
                           for line in text.splitlines() if line.lstrip().startswith("ExecStart=")),
                   "legacy_installation_requires_explicit_migration")
    for path in PROC_ROOT.glob("[0-9]*/cmdline"):
        try:
            args = path.read_bytes().split(b"\0")
        except (OSError, ProcessLookupError):
            continue
        _check(not (any(arg.endswith(b"/gatectl.py") for arg in args) and
                    any(arg in (b"run", b"_serve") for arg in args)),
               "legacy_installation_requires_explicit_migration")


def reserve(role, cluster_id, installation_id, install_root):
    expected = _expected(role, cluster_id, installation_id, install_root)
    reservation = Reservation(role, **expected, token=secrets.token_hex(24))
    with _transaction():
        value = _read(allow_new=True)
        _check(all(e["cluster_id"] == cluster_id for e in value["roles"].values()), "machine_owned_by_another_cluster")
        _check(role not in value["roles"], "machine_role_already_installed_or_reserved")
        if "backend" not in value["roles"]:
            _reject_legacy_backend()
        fd = _open_safe(_lock_path(role), create=True)
        os.close(fd)
        value["roles"][role] = {**expected, "state": "reserved", "reservation_token": reservation.token}
        _write(value)
    return reservation


def _matching(entry, reservation):
    return isinstance(entry, dict) and all(entry.get(k) == getattr(reservation, k)
                                         for k in ("cluster_id", "installation_id", "install_root"))


def commit(reservation):
    with _transaction():
        value = _read()
        entry = value["roles"].get(reservation.role)
        _check(_matching(entry, reservation), "ownership_reservation_changed")
        if entry["state"] == "committed":
            return dict(entry)
        _check(entry.get("reservation_token") == reservation.token, "ownership_reservation_changed")
        entry["state"] = "committed"
        entry.pop("reservation_token", None)
        _write(value)
        return dict(entry)


def rollback(reservation):
    with _transaction():
        value = _read()
        entry = value["roles"].get(reservation.role)
        if not (_matching(entry, reservation) and entry.get("state") == "reserved" and
                entry.get("reservation_token") == reservation.token):
            return False
        del value["roles"][reservation.role]
        _write(value)
        return True


def validate(role, cluster_id, installation_id, install_root):
    expected = _expected(role, cluster_id, installation_id, install_root)
    _directory()
    value = _read()
    _check(all(e["cluster_id"] == cluster_id for e in value["roles"].values()), "machine_owned_by_another_cluster")
    entry = value["roles"].get(role)
    _check(entry is not None, "ownership_migration_required")
    _check(all(entry.get(k) == v for k, v in expected.items()), "machine_role_installation_mismatch")
    _check(entry["state"] == "committed", "ownership_installation_not_committed")
    return dict(entry)


def release(role, cluster_id, installation_id, install_root, *, operation_id, evidence):
    """Release only this stopped installation after an audited complete retirement.

    Root is the host authority. Callers must first restore gates and detach keys;
    this API checks durable retirement evidence and the live role lock as well.
    It never deletes the machine registry or lock inode.
    """
    _require_root()
    import fcntl
    expected = _expected(role, cluster_id, installation_id, install_root)
    _check(re.fullmatch(r'[a-f0-9]{32}', operation_id), 'invalid_retirement_operation')
    _check(isinstance(evidence, dict) and evidence.get('operation_id') == operation_id
           and evidence.get('installation_id') == installation_id
           and evidence.get('cluster_id') == cluster_id
           and evidence.get('status') == 'ready_to_release'
           and evidence.get('services_stopped') is True and evidence.get('gate_recovered') is True
           and evidence.get('keys', {}).get('status') == 'detached', 'retirement_evidence_incomplete')
    root = Path(expected['install_root'])
    try:
        durable = json.loads((root / 'node-retirement.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise OwnershipError('retirement_evidence_missing')
    _check(durable == evidence, 'retirement_evidence_mismatch')
    with _transaction():
        value = _read()
        entry = value['roles'].get(role)
        audit = REGISTRY_PATH.parent / 'retirements' / (operation_id + '.json')
        if entry is None:
            _check(audit.is_file(), 'ownership_retirement_not_recorded')
            result = json.loads(audit.read_text(encoding='utf-8'))
            _check(all(result.get(k) == v for k, v in expected.items()), 'ownership_retirement_identity_mismatch')
            return result
        _check(all(entry.get(k) == v for k, v in expected.items()) and entry['state'] == 'committed',
               'machine_role_installation_mismatch')
        _check(not any(r != role for r in value['roles']), 'other_machine_roles_require_explicit_retirement')
        fd = _open_safe(_lock_path(role))
        try:
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError: raise OwnershipError('machine_role_still_running')
            result = {**expected, 'status': 'released', 'operation_id': operation_id,
                      'machine_fingerprint': value['machine_fingerprint'],
                      'evidence_sha256': hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()}
            audit.parent.mkdir(mode=0o700, exist_ok=True)
            if not audit.exists():
                with audit.open('x', encoding='utf-8') as stream:
                    json.dump(result, stream, sort_keys=True); stream.flush(); os.fsync(stream.fileno())
                audit.chmod(0o600)
            else:
                _check(json.loads(audit.read_text()) == result, 'ownership_retirement_audit_conflict')
            del value['roles'][role]
            _write(value)
            return result
        finally:
            os.close(fd)


@contextlib.contextmanager
def runtime_guard(role, cluster_id, installation_id, install_root, *, inherited_fd=None):
    """Hold the role's one process lock; a supervisor may pass this fd to its child.

    Inherited descriptors share the original flock. Closing, rather than explicitly
    unlocking, keeps it held until both supervisor and service child have exited.
    """
    _linux()
    validate(role, cluster_id, installation_id, install_root)
    lock_path = _lock_path(role)
    fd = _open_safe(lock_path) if inherited_fd is None else os.dup(inherited_fd)
    try:
        info, current = os.fstat(fd), lock_path.stat()
        _check(info.st_dev == current.st_dev and info.st_ino == current.st_ino,
               "ownership_runtime_lock_descriptor_mismatch")
        import fcntl
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise OwnershipError("machine_role_already_running") from exc
        validate(role, cluster_id, installation_id, install_root)
        yield fd
    finally:
        os.close(fd)
