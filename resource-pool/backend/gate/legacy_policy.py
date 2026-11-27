#!/usr/bin/env python3
"""Authenticated whitelist distribution pilot. No firewall/SSH execution code."""
import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MODE = "observe-only"
MAX_BODY = 131072
WINDOW = 90


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".pending-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded(value) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name == "posix":
            parent = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def read_json(path):
    return json.loads(Path(path).read_text())


def signature(key, client, method, path, stamp, nonce, body):
    message = "\n".join([client, method, path, stamp, nonce, hashlib.sha256(body).hexdigest()])
    return hmac.new(bytes.fromhex(key), message.encode(), hashlib.sha256).hexdigest()


def response_signature(key, client, nonce, status, body):
    message = "\n".join(["WHITELIST-RESPONSE-V1", client, nonce, str(status), hashlib.sha256(body).hexdigest()])
    return hmac.new(bytes.fromhex(key), message.encode(), hashlib.sha256).hexdigest()


def headers(key, client, method, path, body, stamp=None, nonce=None):
    stamp = str(int(time.time())) if stamp is None else str(stamp)
    nonce = uuid.uuid4().hex if nonce is None else nonce
    return {"Content-Type": "application/json", "X-Client-Id": client,
            "X-Timestamp": stamp, "X-Nonce": nonce,
            "X-Signature": signature(key, client, method, path, stamp, nonce, body)}


def request(config, method, path, payload=None, extra=None):
    body = b"" if payload is None else encoded(payload)
    signed = headers(config["key"], config["client_id"], method, path, body)
    signed.update(extra or {})
    if not config["url"].startswith("http://"):
        raise ValueError("pilot requires the configured HTTP endpoint")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(config["url"] + path,
                                 data=body if method != "GET" else None,
                                 headers=signed, method=method)
    with opener.open(req, timeout=8) as response:
        raw = response.read(65537)
        if len(raw) > 65536:
            raise ValueError("response too large")
        expected = response_signature(config["key"], config["client_id"], signed["X-Nonce"], response.status, raw)
        actual = response.headers.get("X-Response-Signature", "")
        if not re.fullmatch(r"[a-f0-9]{64}", actual) or not hmac.compare_digest(expected, actual):
            raise ValueError("response signature invalid")
        return json.loads(raw)


class Invalid(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def public_key_info(text):
    if not isinstance(text, str) or len(text) > 12000 or any(c in text for c in "\r\n"):
        raise Invalid(400, "invalid_public_key")
    fields = text.strip().split()
    if len(fields) < 2:
        raise Invalid(400, "invalid_public_key")
    algorithm, value = fields[:2]
    try:
        blob = base64.b64decode(value, validate=True)
        cursor = 0
        def part():
            nonlocal cursor
            size = int.from_bytes(blob[cursor:cursor+4], "big")
            cursor += 4
            if size <= 0 or cursor + size > len(blob):
                raise ValueError("invalid key field")
            result = blob[cursor:cursor+size]
            cursor += size
            return result
        if part().decode("ascii") != algorithm:
            raise ValueError("key type mismatch")
        if algorithm in ("ssh-ed25519", "sk-ssh-ed25519@openssh.com"):
            if len(part()) != 32:
                raise ValueError("invalid Ed25519 key length")
            if algorithm.startswith("sk-"):
                part()
        elif algorithm == "ssh-rsa":
            exponent, modulus = part(), part()
            if exponent[0] & 128 or modulus[0] & 128 or int.from_bytes(exponent,"big") < 3 or int.from_bytes(modulus,"big").bit_length() < 2048:
                raise ValueError("invalid RSA public key")
        elif algorithm in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com"):
            curve, point = part(), part()
            expected = {b"nistp256":65,b"nistp384":97,b"nistp521":133}
            if curve not in expected or curve.decode() not in algorithm or len(point) != expected[curve] or point[0] != 4:
                raise ValueError("invalid ECDSA public key")
            if algorithm.startswith("sk-"):
                part()
        else:
            raise ValueError("unsupported public key type")
        if cursor != len(blob):
            raise ValueError("trailing key data")
    except (ValueError, UnicodeError, IndexError):
        raise Invalid(400, "invalid_public_key")
    canonical = algorithm + " " + base64.b64encode(blob).decode()
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return canonical, fingerprint


def normalize_static_entries(kind, entries, nodes):
    if not isinstance(entries, list) or len(entries) > 64:
        raise Invalid(400, "invalid_entries")
    result, ids = [], set()
    for item in entries:
        required = {"rule_id", "owner", "targets", "enabled", "public_key" if kind == "ssh-keys" else "source_ips"}
        optional = {"expires_at", "simulation", "description", "fingerprint"} if kind == "ssh-keys" else {"expires_at", "simulation", "description"}
        if not isinstance(item, dict) or not required <= set(item) or not set(item) <= required | optional:
            raise Invalid(400, "invalid_entry_fields")
        rid = item["rule_id"]
        if not isinstance(rid,str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,80}",rid) or rid in ids:
            raise Invalid(400, "invalid_or_duplicate_rule_id")
        ids.add(rid)
        if not isinstance(item["owner"],str) or not 1 <= len(item["owner"]) <= 100 or type(item["enabled"]) is not bool or type(item.get("simulation",False)) is not bool:
            raise Invalid(400, "invalid_entry_metadata")
        expires = item.get("expires_at")
        if expires is not None and (type(expires) is not int or not 0 < expires < 1000000000000):
            raise Invalid(400, "invalid_expiry")
        targets = item["targets"]
        if not isinstance(targets,list) or not 1 <= len(targets) <= 64:
            raise Invalid(400, "invalid_targets")
        clean_targets, target_ids = [], set()
        for target in targets:
            fields = {"node_id", "account", "ssh_port", "kind"}
            if not isinstance(target,dict) or not fields <= set(target) or not set(target) <= fields | {"container_id"}:
                raise Invalid(400, "invalid_target_fields")
            if target["node_id"] not in nodes or not isinstance(target["account"],str) or not re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}",target["account"]) or type(target["ssh_port"]) is not int or not 1 <= target["ssh_port"] <= 65535:
                raise Invalid(400, "invalid_target")
            if target["kind"] == "container":
                if not isinstance(target.get("container_id"),str) or not re.fullmatch(r"[a-f0-9]{64}",target["container_id"]):
                    raise Invalid(400, "full_container_id_required")
            elif target["kind"] != "host" or "container_id" in target:
                raise Invalid(400, "invalid_target_kind")
            identity = digest(target)
            if identity in target_ids:
                raise Invalid(400, "duplicate_target")
            target_ids.add(identity)
            clean_targets.append(dict(target))
        clean = {"rule_id":rid, "owner":item["owner"], "enabled":item["enabled"],
            "targets":sorted(clean_targets,key=digest), "expires_at":expires,
            "simulation":item.get("simulation",False)}
        if "description" in item:
            if not isinstance(item["description"],str) or len(item["description"]) > 300:
                raise Invalid(400,"invalid_description")
            clean["description"] = item["description"]
        if kind == "ssh-keys":
            clean["public_key"], clean["fingerprint"] = public_key_info(item["public_key"])
            if "fingerprint" in item and item["fingerprint"] != clean["fingerprint"]:
                raise Invalid(400,"fingerprint_mismatch")
        else:
            sources = item["source_ips"]
            if not isinstance(sources,list) or not 1 <= len(sources) <= 64:
                raise Invalid(400,"invalid_source_ips")
            ips = []
            for value in sources:
                try:
                    if not isinstance(value,str) or len(value)>49 or "%" in value:
                        raise ValueError()
                    net = ipaddress.ip_network(value,strict=True)
                    if net.prefixlen == 0 or net.network_address.is_multicast or net.network_address.is_unspecified or net.network_address.is_loopback or net.network_address.is_link_local:
                        raise ValueError()
                    ips.append(str(net))
                except ValueError:
                    raise Invalid(400,"invalid_source_ip")
            if len(set(ips)) != len(ips):
                raise Invalid(400,"duplicate_source_ip")
            clean["source_ips"] = sorted(ips)
        result.append(clean)
    return sorted(result,key=lambda x:x["rule_id"])
