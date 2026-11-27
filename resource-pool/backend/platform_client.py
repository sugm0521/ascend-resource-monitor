#!/usr/bin/env python3
"""Platform-side client. Credentials and pending requests never go to stdout."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import sys
from gate.core import Error, check, load, request, save


@contextlib.contextmanager
def locked(path):
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt
            if path.stat().st_size == 0:
                stream.write(b"0"); stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            if os.name == "nt":
                stream.seek(0); msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def submit(credential_file, pending_file, ips=None, ttl=None, retry=False):
    cred = load(credential_file)
    check(cred.get("role") == "platform", code="platform_credential_required")
    base = "/v1/platforms/" + cred["subject"]
    pending_file = Path(pending_file)
    with locked(str(pending_file) + ".lock"):
        if retry:
            pending = load(pending_file)
            check(pending["instance_id"] == cred["instance_id"] and pending["client_id"] == cred["client_id"], code="pending_belongs_to_other_platform")
        else:
            check(not pending_file.exists(), 409, "pending_request_exists_use_retry")
            status = request(cred, "GET", base + "/status")
            check(status["stream_id"] == cred["stream_id"], 409, "credential_stream_outdated")
            check(status["next_source_revision"] is not None, 409, "revision_exhausted_contact_administrator")
            ttl = status["lease_ttl_seconds"] if ttl is None else ttl
            check(type(ttl) is int and 1 <= ttl <= status["lease_ttl_seconds"], code="invalid_or_excessive_ttl")
            pending = {"instance_id": cred["instance_id"], "client_id": cred["client_id"], "body": {
                "stream_id": status["stream_id"], "request_id": "req-" + secrets.token_hex(16),
                "source_revision": status["next_source_revision"], "ips": ips, "ttl_seconds": ttl}}
            save(pending_file, pending, exclusive=True)
        result = request(cred, "POST", base + "/whitelist", pending["body"])
        pending_file.unlink()
        return result


def main():
    if os.name == "posix": os.umask(0o077)
    p = argparse.ArgumentParser(description="Submit the complete SSH egress IP set, including lease renewal")
    p.add_argument("--credentials", required=True)
    p.add_argument("--pending-file", required=True)
    s = p.add_subparsers(dest="command", required=True)
    a = s.add_parser("set"); a.add_argument("--ip", action="append", default=[]); a.add_argument("--ttl", type=int)
    s.add_parser("retry"); s.add_parser("status")
    args = p.parse_args()
    try:
        if args.command == "status":
            cred = load(args.credentials)
            result = request(cred, "GET", "/v1/platforms/" + cred["subject"] + "/status")
        else:
            result = submit(args.credentials, args.pending_file, getattr(args, "ip", None), getattr(args, "ttl", 3600), args.command == "retry")
        print(json.dumps(result, indent=2))
    except (Error, OSError, ValueError, KeyError) as exc:
        print(json.dumps({"error": getattr(exc, "code", type(exc).__name__)}), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__": main()
