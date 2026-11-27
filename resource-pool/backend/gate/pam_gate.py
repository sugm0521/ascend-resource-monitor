#!/usr/bin/env python3
"""Standalone PAM auth helper; stdlib only, never receives a password.

Invoked with an absolute policy file under a trusted installation using
python -I. Linux-PAM supplies PAM_* context. Non-root accounts retain their
original PAM auth substack; this helper only adds root source restrictions.
"""
import ipaddress
import json
import math
import os
from pathlib import Path
import sys
import time


def decision(policy, user, service, peer, current_boot, current_uptime, current_wall):
    if user and user != "root": return True
    if not isinstance(policy, dict) or policy.get("version") != 1 or policy.get("enabled") is not True:
        return False
    if service != policy.get("pam_service") or not user:
        return False
    try:
        if not isinstance(policy.get("fixed_sources"), list) or not isinstance(policy.get("dynamic_sources"), list): return False
        for e in policy["fixed_sources"]:
            ipaddress.ip_network(e["cidr"], strict=True)
            if e["expires_at"] is not None:
                if type(e["expires_at"]) is not int or type(e["deadline_boottime"]) not in (int, float) or not math.isfinite(e["deadline_boottime"]): return False
        for e in policy["dynamic_sources"]:
            ipaddress.ip_address(e["ip"])
            if type(e["expires_at"]) is not int or type(e["deadline_boottime"]) not in (int, float) or not math.isfinite(e["deadline_boottime"]): return False
        if not isinstance(peer, str) or "%" in peer: return False
        ip = ipaddress.ip_address(peer)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped: ip = ip.ipv4_mapped
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local: return False
        for entry in policy["fixed_sources"]:
            network = ipaddress.ip_network(entry["cidr"], strict=True)
            if ip.version != network.version or ip not in network: continue
            expiry = entry["expires_at"]
            if expiry is None: return True
            if policy["boot_id"] != current_boot: continue
            deadline = entry["deadline_boottime"]
            if type(deadline) in (int, float) and math.isfinite(deadline) and current_uptime < deadline and current_wall < expiry:
                return True
        if policy["boot_id"] != current_boot or current_boot in ("unavailable", "unverified-non-linux"):
            return False
        for entry in policy["dynamic_sources"]:
            if ip != ipaddress.ip_address(entry["ip"]): continue
            deadline = entry["deadline_boottime"]
            if type(deadline) in (int, float) and math.isfinite(deadline) and current_uptime < deadline and current_wall < entry["expires_at"]:
                return True
    except (KeyError, TypeError, ValueError):
        return False
    return False


def load_policy(path):
    path = Path(path)
    if not path.is_absolute() or os.name != "posix" or os.geteuid() != 0:
        raise ValueError("trusted Linux root context required")
    # Resolve the active-generation symlink exactly once, then open that
    # immutable generation, so a concurrent switch cannot mix file versions.
    path = path.resolve(strict=True)
    for protected in (path, *path.parents):
        st = protected.stat()
        if st.st_uid != 0 or st.st_mode & 0o022: raise ValueError("untrusted policy path")
    if path.stat().st_size > 131072: raise ValueError("policy too large")
    value = json.loads(path.read_bytes())
    if value.get("version") != 1: raise ValueError("unsupported policy")
    return value


def main():
    try:
        if "--check" not in sys.argv:
            if os.environ.get("PAM_TYPE") != "auth" or not os.environ.get("PAM_USER"): return 1
            if os.environ["PAM_USER"] != "root": return 0
        policy = load_policy(sys.argv[1])
        if len(sys.argv) == 3 and sys.argv[2] == "--check":
            if policy.get("enabled") is not True or not isinstance(policy.get("fixed_sources"), list) or not isinstance(policy.get("dynamic_sources"), list):
                return 1
            return 0
        if os.environ.get("PAM_TYPE") != "auth": return 1
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        uptime = time.clock_gettime(time.CLOCK_BOOTTIME)
        return 0 if decision(policy, os.environ.get("PAM_USER"), os.environ.get("PAM_SERVICE"),
                             os.environ.get("PAM_RHOST"), boot, uptime, time.time()) else 1
    except Exception:
        return 1  # Never turn parse, permission or runtime failures into allow.


if __name__ == "__main__": sys.exit(main())
