"""Pull signed user documents from a bound frontend. Never trust its roles."""
import base64
import json
import time
from pathlib import Path
from .core import Error, check, encode, request, save, sha


class FrontendSync:
    def __init__(self, manager):
        self.manager = manager

    def source(self):
        with self.manager.store.tx() as db:
            rows = [json.loads(r[0]) for r in db.execute("SELECT value FROM frontend_sources ORDER BY id")]
        enabled = [v for v in rows if v["enabled"]]
        check(len(enabled) <= 1, 409, "one_authoritative_frontend_supported")
        return enabled[0] if enabled else {"id": "embedded", "protocol": "embedded"}

    def pull_once(self):
        source = self.source()
        authority = self.manager.authority
        try:
            if source["protocol"] == "embedded":
                path = Path(self.manager.config["root"]) / "source" / "source.json"
                check(not path.is_symlink(), 409, "source_symlink_rejected")
                check(path.stat().st_size < 40000, 413, "frontend_document_too_large")
                raw = path.read_bytes()
                document = json.loads(raw)
            elif source["protocol"] == "legacy-console-v1":
                authority.config["bridge_key"] = source["credential"]["secret"]
                result = authority.rpc(source["source_url"], "/bridge/snapshot")
                raw = base64.b64decode(result["raw"], validate=True)
                check(len(raw) < 40000, 413, "frontend_document_too_large")
                import hashlib
                check(hashlib.sha256(raw).hexdigest() == result["sha256"], 502, "frontend_hash_mismatch")
                document = json.loads(raw) if raw else None
            else:
                cred = {**source["credential"], "manager_url": source["source_url"]}
                result = request(cred, "GET", "/v1/source/snapshot")
                check(isinstance(result, dict) and set(result) == {"source_id", "document", "sha256"}
                      and result["source_id"] == source["id"], code="invalid_frontend_snapshot")
                document = result["document"]
                check(result["sha256"] == sha(document), 502, "frontend_hash_mismatch")
            if document is None:
                status = {"status": "waiting_for_signed_frontend_document"}
            else:
                status = authority.accept_source_document(document, source["id"])
                status["accepted_status"] = status["status"]
                status["status"] = "synchronized"
            status.update(at=int(time.time()), source_id=source["id"])
            # Data ownership stays with the frontend. Receipts never repair or
            # overwrite its user database or replace pending legitimate changes.
            if source["protocol"] == "gate-source-v1":
                try:
                    request(cred, "POST", "/v1/source/receipt", status)
                    status["receipt_delivered"] = True
                except Exception:
                    status["receipt_delivered"] = False
        except Exception as exc:
            status = {"status": "frontend_rejected_or_unreachable", "source_id": source["id"],
                      "error": getattr(exc, "code", type(exc).__name__), "at": int(time.time()), "whitelist_preserved": True}
            if source["protocol"] == "embedded" and "raw" in locals():
                with authority.lock:
                    if path.exists() and not path.is_symlink() and path.read_bytes() == raw:
                        from hashlib import sha256
                        evidence = Path(self.manager.config["root"]) / "source" / "quarantine" / (sha256(raw).hexdigest() + ".json")
                        if not evidence.exists(): save(evidence, {"raw_b64": base64.b64encode(raw).decode(), "error": status["error"]})
                        save(path, authority.get("canonical"))
                        status["source_repaired"] = True
        authority.last_poll = status
        save(Path(self.manager.config["root"]) / "frontend-sync-status.json", status)
        return status

    def poll(self, stop):
        while not stop.is_set():
            self.pull_once()
            stop.wait(5)
