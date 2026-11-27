"""Password sources derived from authenticated node observations and live grants."""
import ipaddress
import json
import time
from .core import check, encode, sha


def eligible(entry, now):
    return (entry.get("enabled") is True and not entry.get("simulation") and
            not entry["rule_id"].startswith("host-root-key-") and
            (entry.get("expires_at") is None or entry["expires_at"] > now))


def managed_addresses(db):
    return {str(ipaddress.ip_address(e["address"])) for row in db.execute("SELECT value FROM nodes")
            for e in json.loads(row[0]).get("ssh_endpoints", [])}


def record(store, db, node, rows):
    check(isinstance(rows, list) and len(rows) <= 64, code="invalid_observations")
    entries = store.get(db, "ssh-keys")["entries"]
    now = time.time()
    for row in rows:
        check(isinstance(row, dict) and set(row) == {"fingerprint", "ip", "event_at"}, code="invalid_observation")
        fp, raw, stamp = row["fingerprint"], row["ip"], row["event_at"]
        matching = [e for e in entries if e["fingerprint"] == fp and eligible(e, now)]
        links = [{"rule_id":e["rule_id"], "targets":[t for t in e["targets"] if t["node_id"] == node and t["kind"] == "host" and t["account"] == "root"]} for e in matching]
        links = [link for link in links if link["targets"]]
        check(links, 403, "observation_key_not_active_on_node")
        check(isinstance(raw, str) and "%" not in raw, code="invalid_ip")
        ip = ipaddress.ip_address(raw)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped: ip = ip.ipv4_mapped
        check(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local), code="invalid_ip")
        check(type(stamp) is int and 0 <= now - stamp <= 86400, code="observation_not_recent")
        previous = db.execute("SELECT value FROM auth_observations WHERE node=? AND fingerprint=? AND ip=?", (node,fp,str(ip))).fetchone()
        if previous and json.loads(previous[0])["event_at"] >= stamp: continue
        value = {"node_id":node,"fingerprint":fp,"ip":str(ip),"event_at":stamp,"received_at":int(now),
                 "owner":matching[0]["owner"],"links":links}
        db.execute("INSERT OR REPLACE INTO auth_observations VALUES(?,?,?,?)", (node,fp,str(ip),encode(value).decode()))
    store.bump(db)
    store.check_capacity(db)
    store.event(db, "key_source_observed", {"node_id":node,"count":len(rows)})


def derived(store, db, node):
    current = {e["rule_id"]:e for e in store.get(db,"ssh-keys")["entries"]}
    excluded = managed_addresses(db)
    result = {}
    # The observing node authenticates the evidence; the live key grant defines
    # its destination scope. Keep legacy links as evidence, without requiring
    # another login on every destination or migrating/deleting stored people.
    for row in db.execute("SELECT value FROM auth_observations ORDER BY node,fingerprint,ip"):
        observation = json.loads(row[0])
        if observation["ip"] in excluded: continue
        for link in observation.get("links", []):
            entry = current.get(link["rule_id"])
            # Preserve expiry in the snapshot: local PAM expires it without a
            # live manager and snapshot hashes do not vary with wall time.
            if not entry or not eligible(entry, float('-inf')) or entry["fingerprint"] != observation["fingerprint"]: continue
            targets = [t for t in entry["targets"] if t["node_id"] == node and t["kind"] == "host" and t["account"] == "root"]
            if not targets: continue
            ip = ipaddress.ip_address(observation["ip"])
            rule_id = "key-source-"+sha([node,entry["rule_id"],str(ip)])[:24]
            result[rule_id] = {"rule_id":rule_id,
                           "owner":entry["owner"],"enabled":True,"simulation":False,"expires_at":entry.get("expires_at"),
                           "source_ips":[str(ip)+("/32" if ip.version==4 else "/128")],"targets":targets,
                           "linked_key_rule_id":entry["rule_id"],"linked_fingerprint":entry["fingerprint"],"origin":"successful_publickey_login"}
    check(len(result) <= 256, 507, "linked_source_capacity_exceeded")
    return [result[k] for k in sorted(result)]


def prune(db, entries):
    """Dropping/disabling a grant permanently drops its learned bindings."""
    current = {e["rule_id"]:e for e in entries if eligible(e,time.time())}
    for row in db.execute("SELECT node,fingerprint,ip,value FROM auth_observations").fetchall():
        observation=json.loads(row[3]); links=[]
        for link in observation.get("links",[]):
            entry=current.get(link["rule_id"])
            if not entry or entry["fingerprint"] != row[1]: continue
            targets=[t for t in entry["targets"] if t["kind"] == "host" and t["account"] == "root"]
            if targets: links.append({"rule_id":link["rule_id"],"targets":targets})
        observation["links"]=links
        db.execute("UPDATE auth_observations SET value=? WHERE node=? AND fingerprint=? AND ip=?", (encode(observation).decode(),row[0],row[1],row[2]))
