"""Use only snapshots received through the authenticated manager transport."""
import hashlib
import hmac
import functools
import threading
import time
from pathlib import Path
from .core import Error, check, encode, load, save

_lock = threading.RLock()


def serialized(fn):
    @functools.wraps(fn)
    def wrapped(root, *args):
        from .executor_support import process_lock
        directory = Path(root) / "cache"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with _lock, process_lock(directory):
            return fn(root, *args)
    return wrapped


def enabled(root):
    if any((Path(root) / name).exists() for name in ("node-credential.json", "local-node-credential.json")):
        return True
    marker = Path(root) / "INSTALLATION.json"
    return marker.exists() and load(marker).get("state_format") == 1


def tag(root, cached):
    root = Path(root)
    credential = root / "node-credential.json"
    if not credential.exists(): credential = root / "local-node-credential.json"
    cred = load(credential)
    check(cached["snapshot"]["instance_id"] == cred["instance_id"] and cached["snapshot"]["node_id"] == cred["subject"], 503, "cache_identity_mismatch")
    value = {k: v for k, v in cached.items() if k != "local_receipt"}
    return hmac.new(bytes.fromhex(cred["secret"]), b"gate-cache-v1\0" + encode(value), hashlib.sha256).hexdigest()


def verify(root, cached):
    if enabled(root):
        check(isinstance(cached.get("local_receipt"), str) and hmac.compare_digest(tag(root, cached), cached["local_receipt"]),
              503, "cache_changed")
    return cached


@serialized
def write(root, cached):
    for name in ("snapshot.json", "snapshot.previous"):
        try: old = verify(root, load(Path(root) / "cache" / name))
        except (Error, OSError, ValueError, KeyError, TypeError): continue
        check(cached["snapshot"]["revision"] >= old["snapshot"]["revision"], 409, "manager_revision_rollback")
        if cached["snapshot"]["revision"] == old["snapshot"]["revision"]:
            check(cached["sha256"] == old["sha256"], 409, "same_revision_content_changed")
            check(cached["server_time"] >= old["server_time"], 409, "older_response_rejected")
    cached = {**cached, "local_receipt": tag(root, cached)}
    for name in ("snapshot.json", "snapshot.previous"):
        save(Path(root) / "cache" / name, cached)


@serialized
def read(root):
    root = Path(root)
    if not enabled(root): return load(root / "cache/snapshot.json")
    valid = []
    for name in ("snapshot.json", "snapshot.previous"):
        try:
            valid.append(verify(root, load(root / "cache" / name)))
        except (Error, ValueError, KeyError, TypeError, OSError):
            pass
    check(valid, 503, "verified_cache_unavailable")
    best = max(valid, key=lambda d: (d["snapshot"]["revision"], d["server_time"]))
    for name in ("snapshot.json", "snapshot.previous"):
        path = root / "cache" / name
        try: same = load(path) == best
        except (OSError, ValueError): same = False
        if not same:
            save(root / "cache/integrity-status.json", {"status": "change_rejected", "at": int(time.time())})
            save(path, best)
    return best
