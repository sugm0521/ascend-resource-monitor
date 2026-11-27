"""One-time administrator bootstrap and explicit host registration."""
import ipaddress
import re
from pathlib import Path
from .core import Store, check, identifier, load, save
from . import legacy_policy


def identity(value):
    check(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", value), code="invalid_identity_id")
    return value


def administrators(path):
    path = Path(path).resolve()
    value = load(path)
    if isinstance(value, dict) and set(value) == {"version", "principals"} and value["version"] == 1:
        check(isinstance(value["principals"], list) and 1 <= len(value["principals"]) <= 64, code="invalid_identity_registry")
        ids, fps, result = set(), set(), []
        for p in value["principals"]:
            check(isinstance(p, dict) and {"id", "name", "role", "public_key", "enabled"} <= set(p)
                  and set(p) <= {"id", "name", "role", "public_key", "enabled", "employee", "fingerprint"}, code="invalid_identity_fields")
            identity(p["id"])
            check(p["role"] in ("key_admin", "viewer") and type(p["enabled"]) is bool, code="invalid_identity_role")
            check(isinstance(p["name"], str) and 1 <= len(p["name"]) <= 60, code="invalid_identity_name")
            key, fp = legacy_policy.public_key_info(p["public_key"])
            check(p.get("fingerprint", fp) == fp and p["id"] not in ids and fp not in fps, code="duplicate_or_mismatched_identity")
            if "employee" in p:
                check(isinstance(p["employee"], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", p["employee"]), code="invalid_employee")
            ids.add(p["id"]); fps.add(fp)
            result.append({**p, "public_key": key, "fingerprint": fp})
        check(any(p["role"] == "key_admin" and p["enabled"] for p in result), code="at_least_one_admin_required")
        return {"version": 1, "principals": result}
    check(isinstance(value, dict) and set(value) == {"version", "admins"} and value["version"] == 1,
          code="invalid_admins_document")
    check(isinstance(value["admins"], list) and 1 <= len(value["admins"]) <= 32, code="at_least_one_admin_required")
    result, ids, fingerprints = [], set(), set()
    for entry in value["admins"]:
        check(isinstance(entry, dict) and {"id", "name"} <= set(entry) and set(entry) <= {"id", "name", "public_key_file", "public_key", "employee"}
              and (("public_key_file" in entry) != ("public_key" in entry)),
              code="invalid_admin_fields")
        identity_id = identity(entry["id"])
        name = entry["name"]
        check(isinstance(name, str) and 1 <= len(name) <= 60 and not any(ord(c) < 32 for c in name), code="invalid_admin_name")
        if "public_key_file" in entry:
            key_file = Path(entry["public_key_file"])
            if not key_file.is_absolute(): key_file = path.parent / key_file
            text = key_file.read_text(encoding="utf-8").strip()
        else:
            text = entry["public_key"]
        public_key, fingerprint = legacy_policy.public_key_info(text)
        check(identity_id not in ids and fingerprint not in fingerprints, code="duplicate_administrator")
        ids.add(identity_id); fingerprints.add(fingerprint)
        result.append({"id": identity_id, "name": name, "public_key": public_key, "fingerprint": fingerprint,
                       "role": "key_admin", "enabled": True})
        if "employee" in entry:
            identity(entry["employee"])
            result[-1]["employee"] = entry["employee"]
    return {"version": 1, "principals": result}


def initialize(root, path):
    registry = administrators(path)
    target = Path(root) / "principals.json"
    # Reusing an unchanged bootstrap is harmless; an older file cannot re-enable
    # a disabled admin or overwrite later administrative changes.
    store = Store(Path(root) / "state")
    with store.tx() as db:
        current = store.get(db, "principals")
        check(current is not None, 409, "state_unavailable_restore_required")
        if current.get("principals"):
            check(current == registry, 409, "administrators_already_initialized_use_admin_commands")
            return {"status": "administrators_unchanged"}
        store.put(db, "principals", registry)
        store.put(db, "initial-principals", registry)
    save(target, registry)
    return {"status": "administrators_initialized", "count": len(registry["principals"])}


def validate_registry(root):
    path = Path(root) / "principals.json"
    registry = read_registry(root)
    check(registry.get("version") == 1 and isinstance(registry.get("principals"), list), code="invalid_identity_registry")
    enabled = [p for p in registry["principals"] if p.get("enabled") is True and p.get("role") == "key_admin"]
    check(enabled, 409, "administrators_not_initialized")
    ids, fps = set(), set()
    for p in registry["principals"]:
        identity(p["id"])
        _, fingerprint = legacy_policy.public_key_info(p["public_key"])
        check(fingerprint == p["fingerprint"] and p["id"] not in ids and fingerprint not in fps, code="invalid_identity_registry")
        ids.add(p["id"]); fps.add(fingerprint)


def read_registry(root, store=None):
    store = store or Store(Path(root) / "state")
    with store.tx() as db:
        registry = store.get(db, "principals")
        check(registry is not None, 503, "state_unavailable_restore_required")
        target = Path(root) / "principals.json"
        try:
            unchanged = load(target) == registry
        except (OSError, ValueError):
            unchanged = False
        if not unchanged:
            if store.guard: store.guard.alert("identity_file_changed")
            save(target, registry)
        return registry


def endpoint(address, port=22):
    check(type(port) is int and 1 <= port <= 65535, code="invalid_ssh_port")
    check(isinstance(address, str) and "%" not in address, code="invalid_ssh_address")
    ip = ipaddress.ip_address(address)
    check(not (ip.is_multicast or ip.is_unspecified), code="invalid_ssh_address")
    return {"address": str(ip), "port": port, "account": "root", "kind": "host"}
