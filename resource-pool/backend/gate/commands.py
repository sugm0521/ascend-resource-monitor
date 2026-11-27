"""Backend-only configuration commands; none call SSH, PAM or firewall tools."""
import ipaddress
import json
from pathlib import Path
import time
from . import bootstrap, legacy_policy
from .core import check, encode, identifier, load, save, url_base

NOT_HANDLED = object()


def handle(args, config, store_factory):
    if args.command == "admin" and args.action == "init":
        check(config["role"] == "manager", code="manager_role_required")
        return bootstrap.initialize(args.root, args.file)
    if args.command == "frontend" and args.action in ("bind", "status", "disable"):
        _, store = store_factory(args)
        if args.action == "status":
            with store.tx() as db:
                sources = [json.loads(r[0]) for r in db.execute("SELECT value FROM frontend_sources ORDER BY id")]
            status_file = Path(args.root) / "frontend-sync-status.json"
            return {"sources": [{k: v[k] for k in ("id", "source_url", "protocol", "enabled")} for v in sources],
                    "last_pull": load(status_file) if status_file.exists() else {"status": "not_polled"}}
        source_id = identifier(args.id)
        with store.tx() as db:
            if args.action == "disable":
                row = db.execute("SELECT value FROM frontend_sources WHERE id=?", (source_id,)).fetchone()
                check(row, 404, "frontend_not_found")
                value = json.loads(row[0]); value["enabled"] = False
                db.execute("UPDATE frontend_sources SET value=? WHERE id=?", (encode(value).decode(), source_id))
                db.execute("UPDATE credentials SET enabled=0 WHERE role='frontend' AND subject=?", (source_id,))
                store.event(db, "frontend_disabled", {"id": source_id})
                return {"status": "frontend_disabled"}
            check(not Path(args.export).exists(), 409, "export_file_already_exists")
            for row in db.execute("SELECT value FROM frontend_sources"):
                other = json.loads(row[0])
                check(not other["enabled"], 409, "disable_previous_frontend_before_rebinding")
            cred = store.issue(db, "frontend", source_id, config["instance_id"], args.manager_url)
            value = {"id": source_id, "source_url": url_base(args.source_url), "protocol": args.protocol,
                     "enabled": True, "credential": cred}
            db.execute("INSERT OR REPLACE INTO frontend_sources VALUES(?,?)", (source_id, encode(value).decode()))
            store.event(db, "frontend_bound", {"id": source_id, "protocol": args.protocol, "source_url": value["source_url"]})
            export = {**cred, "source_id": source_id, "source_url": value["source_url"], "source_protocol": args.protocol,
                      "poll_seconds": 5, "authority_url": "http://127.0.0.1:" + str(config["gateway_port"]),
                      "bridge_key": cred["secret"] if args.protocol == "legacy-console-v1" else None}
            save(args.export, export, exclusive=True)
        return {"status": "frontend_bound_waiting_handshake", "id": source_id, "export": str(Path(args.export).absolute()),
                "private_service_credential": True, "ordinary_client_distribution_allowed": False}
    if args.command == "node" and args.action == "endpoints":
        _, store = store_factory(args)
        value = load(args.file)
        check(isinstance(value, list) and 1 <= len(value) <= 8, code="invalid_endpoints")
        endpoints = []
        for e in value:
            check(isinstance(e, dict) and set(e) == {"address", "port"}, code="invalid_endpoint_fields")
            endpoints.append(bootstrap.endpoint(e["address"], e["port"]))
        with store.tx() as db:
            row = db.execute("SELECT value FROM nodes WHERE id=?", (args.id,)).fetchone(); check(row, 404, "node_not_found")
            node = json.loads(row[0]); node["ssh_endpoints"] = endpoints
            db.execute("UPDATE nodes SET value=? WHERE id=?", (encode(node).decode(), args.id)); store.bump(db)
            store.event(db, "ssh_endpoints_updated", {"node_id": args.id})
        return {"status": "updated", "node_id": args.id}
    if args.command == "source-ip":
        _, store = store_factory(args)
        with store.tx() as db:
            rows = [json.loads(r[0]) for r in db.execute("SELECT value FROM auth_observations ORDER BY node,fingerprint,ip")]
            managed_ips = {e["address"] for r in db.execute("SELECT value FROM nodes") for e in json.loads(r[0]).get("ssh_endpoints", [])}
            candidates = [{**r, "managed_machine_source": r["ip"] in managed_ips} for r in rows]
            from .linked_sources import derived
            automatic = [e for row in db.execute("SELECT id FROM nodes").fetchall() for e in derived(store,db,row[0])]
            if args.action == "candidates":
                return {"candidates": candidates, "auto_authorized": True, "automatic_password_sources": automatic,
                        "applied": False}
            check(not any(e["linked_fingerprint"] == args.fingerprint and args.ip in [s.split('/')[0] for s in e["source_ips"]]
                          and any(t["node_id"] == args.node for t in e["targets"]) for e in automatic),
                  409, "source_already_automatically_linked")
            matches = [r for r in candidates if r["node_id"] == args.node and r["fingerprint"] == args.fingerprint and r["ip"] == args.ip]
            check(len(matches) == 1, 404, "candidate_not_found")
            check(not matches[0]["managed_machine_source"], 409, "managed_machine_source_excluded")
            check(time.time() - matches[0]["received_at"] <= 86400, 409, "candidate_too_old_login_again")
            key_state = store.get(db, "ssh-keys")
            check(any(e["fingerprint"] == args.fingerprint and e["enabled"] and not e.get("simulation")
                      and (e["expires_at"] is None or e["expires_at"] > time.time())
                      and any(t["node_id"] == args.node and t["account"] == "root" for t in e["targets"]) for e in key_state["entries"]),
                  409, "candidate_key_not_currently_authorized")
            ip = ipaddress.ip_address(args.ip)
            targets = [{"node_id": args.node, "kind": "host", "account": "root", "ssh_port": 22}]
            value = {"rule_id": args.rule_id, "owner": args.owner, "enabled": True, "expires_at": None,
                     "source_ips": [str(ip) + ("/32" if ip.version == 4 else "/128")], "targets": targets}
            state = store.get(db, "password-ips")
            check(args.rule_id not in {e["rule_id"] for e in state["entries"]}, 409, "rule_id_exists")
            nodes = [r[0] for r in db.execute("SELECT id FROM nodes")]
            entries = legacy_policy.normalize_static_entries("password-ips", state["entries"] + [value], nodes)
            store.put(db, "password-ips", {"source_revision": state["source_revision"] + 1, "entries": entries})
            store.bump(db); store.check_capacity(db)
            store.event(db, "source_ip_explicitly_approved", {"node_id": args.node, "fingerprint": args.fingerprint, "ip": args.ip})
        return {"status": "password_source_approved", "rule_id": args.rule_id, "applied": False}
    return NOT_HANDLED
