"""Mode dispatcher. Observe and shutdown never enter system mutation paths."""
from pathlib import Path
import time
from .core import load, save
from .pam_executor import Executor
from .executor_support import includes, file_hash
from .cache_guard import read


def watch(root, stop):
    executor = Executor(root)
    from .sessions import Sessions, SCAN_SECONDS
    sessions = Sessions(root)
    last_scan = -float("inf")
    cached = Path(root) / "cache" / "snapshot.json"
    while not stop.is_set():
        if cached.exists():
            try:
                document = read(root)
                result = executor.reconcile(document)
                save(Path(root) / "cache" / "execution-status.json", {**result, "at": int(time.time())})
            except Exception as exc:
                # Last valid local PAM lease deadlines continue to be enforced.
                # Do not call restore, disable, reload or a fallback executor.
                previous = load(executor.state_file) if executor.state_file.exists() else {}
                save(Path(root) / "cache" / "execution-status.json", {"status": "apply_failed", "applied": False,
                     "error": getattr(exc, "code", type(exc).__name__), "previous_applied": previous.get("applied", False),
                     "previous_revision": previous.get("revision"), "active_state_unknown": True, "at": int(time.time())})
        if cached.exists() and time.monotonic() - last_scan >= SCAN_SECONDS:
            last_scan = time.monotonic()
            try:
                sessions.sweep(read(root), executor)
            except Exception as exc:
                sessions.previous.clear()
                save(Path(root) / "cache/sessions.json", {"status":"scan_unavailable", "at":int(time.time()),
                     "error":getattr(exc,"code",type(exc).__name__),"cleanup_enabled":False,"actions":[]})
        stop.wait(1)
