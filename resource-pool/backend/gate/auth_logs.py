"""Read-only successful SSH observations; the manager derives scoped IP grants."""
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time
from .core import load, request, save

PATTERN = re.compile(r"Accepted publickey for root from (\S+) port [0-9]+ ssh2: \S+ (SHA256:[A-Za-z0-9+/]{43})(?:\s|$)")


def timestamp(line):
    try:
        if re.match(r"\d{4}-\d\d-\d\d[T ]", line):
            match = re.match(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?", line)
            return int(datetime.datetime.fromisoformat(match[0].replace("Z", "+00:00")).timestamp())
        prefix = re.match(r"[A-Za-z]{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d", line)
        parsed = datetime.datetime.strptime(str(datetime.datetime.now().year) + " " + prefix[0], "%Y %b %d %H:%M:%S")
        if parsed.timestamp() > time.time() + 300: parsed = parsed.replace(year=parsed.year - 1)
        return int(parsed.timestamp())
    except (ValueError, TypeError, AttributeError):
        return None


def journal_lines(cursor):
    """Read successful SSH events even when rsyslog omits them from auth files."""
    command = ["journalctl", "--no-pager", "--quiet", "-o", "json",
               "--output-fields=__REALTIME_TIMESTAMP,__CURSOR,MESSAGE", "_COMM=sshd", "+", "SYSLOG_IDENTIFIER=sshd",
               "+", "_SYSTEMD_UNIT=ssh.service", "+", "_SYSTEMD_UNIT=sshd.service"]
    def read(after):
        args = ["-n", "+512", "--after-cursor=" + after] if after else ["-n", "512", "--since=-24 hours"]
        return subprocess.run(command + args, capture_output=True, text=True, timeout=5,
                              env={**os.environ, "LC_ALL": "C"})
    after = cursor.get("journal_cursor")
    result = read(after)
    if result.returncode and after and "cursor" in result.stderr.lower():
        result = read(None)  # A rotated/vacuumed cursor is not a permanent failure.
    if result.returncode:
        raise RuntimeError("journal_read_failed")
    lines = []
    for raw in result.stdout.splitlines():
        row = json.loads(raw)
        if not isinstance(row.get("MESSAGE"), str): continue
        date = datetime.datetime.fromtimestamp(int(row["__REALTIME_TIMESTAMP"]) / 1000000, datetime.timezone.utc)
        lines.append(date.isoformat() + " " + row["MESSAGE"])
        after = row.get("__CURSOR", after)
    return lines, after


def collect(worker, snapshot):
    path = worker.config.get("auth_log")
    if not path:
        path = next((p for p in ("/var/log/auth.log", "/var/log/secure") if Path(p).is_file()), None)
    cursor_file = worker.root / "cache" / "auth-log-cursor.json"
    cursor = load(cursor_file) if cursor_file.exists() else {}
    next_cursor = dict(cursor)
    lines, sources, errors = [], [], []
    if path:
        path = Path(path)
        try:
            st = path.stat()
            if cursor.get("mtime_ns") != st.st_mtime_ns or cursor.get("size") != st.st_size:
                with path.open("rb") as stream:
                    stream.seek(max(0, st.st_size - 131072))
                    lines.extend(stream.read(131072).decode("utf-8", errors="replace").splitlines())
                next_cursor.update(mtime_ns=st.st_mtime_ns, size=st.st_size)
            sources.append(str(path))
        except OSError:
            errors.append("log_file_unavailable")
    if not worker.config.get("auth_log"):
        try:
            journal, after = journal_lines(cursor)
            lines.extend(journal)
            next_cursor["journal_cursor"] = after
            sources.append("journal")
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.TimeoutExpired):
            errors.append("journal_unavailable")
    from .linked_sources import eligible
    offset = getattr(worker, "offset", 0)  # Verified snapshot's manager time minus this node's clock.
    known = {e["fingerprint"] for e in snapshot["ssh-keys"]["entries"] if eligible(e,time.time() + offset)}
    seen = set(cursor.get("seen", []))
    observations, new_seen = [], list(cursor.get("seen", []))
    for line in lines:
        digest = hashlib.sha256(line.encode()).hexdigest()
        if digest in seen: continue
        new_seen.append(digest)
        seen.add(digest)
        match = PATTERN.search(line)
        if not match or match[2] not in known: continue
        try: ip = ipaddress.ip_address(match[1])
        except ValueError: continue
        event_at = timestamp(line)
        if event_at is None or not 0 <= time.time() - event_at <= 86400: continue
        observations.append({"fingerprint": match[2], "ip": str(ip), "event_at": int(event_at + offset)})
    for start in range(0, len(observations), 64):
        request(worker.credential, "POST", "/v1/nodes/" + worker.credential["subject"] + "/auth-observations",
                {"observations": observations[start:start + 64]})
    next_cursor["seen"] = new_seen[-2048:]
    save(cursor_file, next_cursor)
    save(worker.root / "cache" / "auth-log-status.json", {"status":"scanned" if sources else "unavailable",
         "path":str(path) if path else None, "sources":sources, "errors":errors,
         "observations":len(observations), "at":int(time.time())})
