"""Explicit administrator approval for local management operations."""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from .core import Store, check, encode, load, save, sha
from .legacy_console import NAMESPACE
from .legacy_policy import public_key_info

MUTATIONS = {
    "admin": {"add", "disable"}, "node": {"add", "endpoints", "frontend"},
    "platform": {"create", "rotate", "reset-stream", "revoke"},
    "policy": {"set"}, "password-ips": {"import"}, "credential": {"revoke"},
    "frontend": {"bind", "disable"}, "source-ip": {"approve"},
}
INPUTS = {("admin", "add"): ("public_key",), ("node", "endpoints"): ("file",),
          ("password-ips", "import"): ("file",), ("policy", "set"): ("file",)}


def sensitive(args):
    return getattr(args, "action", None) in MUTATIONS.get(args.command, set())


def material(args):
    fields = {k: v for k, v in vars(args).items() if k not in ("root", "authorization", "prepare", "_authorized")}
    inputs = {}
    for field in INPUTS.get((args.command, args.action), ()):
        inputs[field] = Path(fields.pop(field)).read_text(encoding="utf-8")
        check(len(inputs[field]) <= 65536, 413, "input_too_large")
    return {"arguments": fields, "inputs": inputs}


def prepare(config, content):
    store = Store(Path(config["root"]) / "state")
    with store.tx() as db:
        registry = store.get(db, "principals")
        check(any(p["enabled"] and p["role"] == "key_admin" for p in registry["principals"]), 409, "administrators_not_initialized")
    return {"version": 1, "namespace": NAMESPACE, "purpose": "backend-command",
            "instance_id": config["instance_id"], "registry_digest": sha(registry),
            "nonce": secrets.token_hex(20), "expires_at": int(time.time()) + 300, **content}


def sign(request, key):
    key = Path(key).expanduser().resolve()
    # Public-key paths may refer to keys held by ssh-agent; no private key is
    # copied into the installation or returned in the result.
    with tempfile.TemporaryDirectory(prefix="gate-approval-") as folder:
        message = Path(folder) / "request"
        message.write_bytes(encode(request))
        result = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", NAMESPACE, "-f", str(key), str(message)],
                                capture_output=True, timeout=60)
        check(result.returncode == 0, 400, "administrator_signing_failed")
        pub = Path(str(key) + ".pub")
        if pub.exists():
            public_key = pub.read_text(encoding="utf-8").strip()
        else:
            public_key = key.read_text(encoding="utf-8").strip()
        _, fp = public_key_info(public_key)
        return {"request": request, "fingerprint": fp, "signature": Path(str(message) + ".sig").read_text(encoding="ascii")}


def consume(config, content, envelope):
    check(isinstance(envelope, dict) and set(envelope) == {"request", "fingerprint", "signature"}, code="invalid_approval")
    req = envelope["request"]
    check(isinstance(req, dict) and set(req) == {"version", "namespace", "purpose", "instance_id", "registry_digest", "nonce", "expires_at", "arguments", "inputs"}, code="invalid_approval")
    check(req["version"] == 1 and req["namespace"] == NAMESPACE and req["purpose"] == "backend-command"
          and req["instance_id"] == config["instance_id"], 403, "approval_context_mismatch")
    check({k: req[k] for k in ("arguments", "inputs")} == content, 403, "approval_content_mismatch")
    check(type(req["expires_at"]) is int and time.time() <= req["expires_at"] <= time.time() + 301, 409, "approval_expired")
    check(isinstance(req["nonce"], str) and len(req["nonce"]) == 40, code="invalid_approval")
    check(isinstance(envelope["signature"], str) and len(envelope["signature"]) < 12000, code="invalid_approval")
    store = Store(Path(config["root"]) / "state")
    with store.tx() as db:
        registry = store.get(db, "principals")
        check(req["registry_digest"] == sha(registry), 409, "administrator_list_changed_prepare_again")
        principals = [p for p in registry["principals"] if p["fingerprint"] == envelope["fingerprint"] and p["enabled"] and p["role"] == "key_admin"]
        check(len(principals) == 1, 403, "administrator_approval_required")
        principal = principals[0]
        used = store.get(db, "used-approvals") or {}
        check(req["nonce"] not in used, 409, "approval_already_used")
        with tempfile.TemporaryDirectory(prefix="gate-verify-") as folder:
            allowed, signature = Path(folder) / "allowed", Path(folder) / "signature"
            allowed.write_text(principal["id"] + ' namespaces="' + NAMESPACE + '" ' + principal["public_key"] + "\n", encoding="utf-8")
            signature.write_text(envelope["signature"], encoding="ascii")
            verified = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(allowed), "-I", principal["id"], "-n", NAMESPACE, "-s", str(signature)],
                                      input=encode(req), capture_output=True, timeout=10)
            check(verified.returncode == 0, 403, "administrator_signature_invalid")
        used = {k: v for k, v in used.items() if v >= time.time()}
        check(len(used) < 1024, 429, "too_many_approvals")
        used[req["nonce"]] = req["expires_at"]
        store.put(db, "used-approvals", used)
        store.event(db, "administrator_approved", {"actor": principal["id"], "request": req, "signature": envelope["signature"]})
    return principal


def run(config, args, execute):
    content = material(args)
    if args.prepare:
        check(not args.authorization, code="choose_prepare_or_apply")
        save(args.prepare, prepare(config, content), exclusive=True)
        return {"status": "awaiting_administrator_approval", "request": str(Path(args.prepare).absolute()), "valid_seconds": 300}
    check(args.authorization, 403, "administrator_approval_required")
    store = Store(Path(config["root"]) / "state")
    # Verify, consume, and apply under the same transaction. An administrator
    # revoked concurrently cannot retain permission through an earlier check.
    with store.tx(), tempfile.TemporaryDirectory(prefix="gate-input-") as folder:
        consume(config, content, load(args.authorization))
        copied = argparse.Namespace(**vars(args))
        copied._authorized = True
        for name, text in content["inputs"].items():
            path = Path(folder) / name
            path.write_text(text, encoding="utf-8")
            setattr(copied, name, str(path))
        return execute(copied)


def apply_envelope(config, envelope, execute):
    check(isinstance(envelope, dict) and isinstance(envelope.get("request"), dict), code="invalid_approval")
    req = envelope["request"]
    fields = req.get("arguments")
    check(isinstance(fields, dict) and not set(fields) & {"root", "_authorized", "prepare", "authorization"}, code="invalid_approval")
    args = argparse.Namespace(**fields)
    check(hasattr(args, "command") and sensitive(args), code="invalid_approval_operation")
    check(isinstance(req.get("inputs"), dict) and set(req["inputs"]) == set(INPUTS.get((args.command, args.action), ())), code="invalid_approval_inputs")
    with tempfile.TemporaryDirectory(prefix="gate-apply-") as folder:
        args.root, args.prepare = config["root"], None
        args.authorization = str(Path(folder) / "approval.json")
        save(args.authorization, envelope)
        for name, value in req["inputs"].items():
            check(isinstance(value, str) and len(value) <= 65536, code="invalid_approval_input")
            path = Path(folder) / name
            path.write_text(value, encoding="utf-8")
            setattr(args, name, str(path))
        return execute(args)
