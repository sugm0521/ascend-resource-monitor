"""Connection-scoped, opt-in idle cleanup. Never signals by IP or numeric PID."""
import ipaddress
import os
from pathlib import Path
import re
import signal
import time
from .core import load, save, sha
from . import lease
from .auth_logs import timestamp
from .sessions_proc import LinuxScanner

IDLE_SECONDS=3600
SCAN_SECONDS=30
AUTH=re.compile(r"sshd(?:-session)?\[(\d+)\]: Accepted (publickey|password) for root from (\S+) port (\d+)(?: ssh2: \S+ (SHA256:[A-Za-z0-9+/]{43}))?")


def identities(rows,log_path):
    """Only a log PID belonging to this live connection can establish identity."""
    path=Path(log_path) if log_path else next((Path(p) for p in ("/var/log/auth.log","/var/log/secure") if Path(p).is_file()),None)
    if path is None: return {}
    with path.open("rb") as stream:
        stream.seek(max(0,path.stat().st_size-1048576)); lines=stream.read(1048576).decode("utf-8",errors="replace").splitlines()
    hz=os.sysconf("SC_CLK_TCK"); boot_wall=time.time()-lease.boottime(); result={}
    for line in lines:
        match=AUTH.search(line)
        if not match: continue
        stamp=timestamp(line)
        if stamp is None or stamp>time.time()+1: continue
        try:
            ip=ipaddress.ip_address(match[3]); ip=ip.ipv4_mapped if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped else ip
        except ValueError: continue
        for row in rows:
            members={m["pid"]:m["start"] for m in row["members"]}
            pid=int(match[1])
            if pid not in members or row["ip"]!=str(ip) or row["port"]!=int(match[4]): continue
            if stamp < boot_wall+members[pid]/hz-1: continue
            if match[2]=="publickey" and not match[5]: continue
            value={"method":match[2],"fingerprint":match[5],"authenticated_at":stamp,"log_pid":pid}
            old=result.get(row["id"])
            if old and (old["method"],old["fingerprint"])!=(value["method"],value["fingerprint"]):
                result[row["id"]]={"method":"unknown","reason":"conflicting_authentication_evidence"}
            elif not old: result[row["id"]]=value
    return result


def authorization(row,cached):
    snapshot=cached["snapshot"]; policy=snapshot["policy"]; identity=row.get("identity",{})
    now=time.time()+cached.get("clock_offset",0)
    def current(entry):
        return entry.get("enabled") and not entry.get("simulation") and (entry.get("expires_at") is None or entry["expires_at"]>now)
    def target(entry):
        return any(t["node_id"]==snapshot["node_id"] and t["kind"]=="host" and t["account"]=="root" and t["ssh_port"]==row["local_port"] for t in entry["targets"])
    if identity.get("method")=="publickey":
        rules=[e["rule_id"] for e in snapshot["ssh-keys"]["entries"] if policy["ssh_keys_enabled"] and current(e) and target(e) and e["fingerprint"]==identity["fingerprint"]]
        return {"status":"authorized" if rules else "revoked", "rule_ids":rules}
    if identity.get("method")=="password":
        ip=ipaddress.ip_address(row["ip"]); rules=[]; clock=cached.get("lease_clock",{})
        def lease_valid(expiry):
            if expiry is None: return True
            return (clock.get("boot_id")==lease.boot_id() and expiry>now and lease.boottime()<lease.deadline(clock,expiry))
        for entry in snapshot["password-ips"]["entries"]:
            if policy["fixed_password_ips_enabled"] and current(entry) and target(entry) and lease_valid(entry.get("expires_at")) and any(ip in ipaddress.ip_network(s) for s in entry["source_ips"]): rules.append(entry["rule_id"])
        for platform in snapshot["platforms"]:
            if policy["platform_ips_enabled"] and platform["enabled"] and lease_valid(platform["expires_at"]) and str(ip) in platform["ips"]: rules.append("platform:"+platform["platform_id"])
        return {"status":"authorized" if rules else "revoked", "rule_ids":rules}
    return {"status":"unknown","rule_ids":[]}


def signal_connection(row,scanner,ports,still_permitted):
    """Hold a stable pidfd, re-scan identity AND activity, then send SIGTERM."""
    if os.name!="posix" or os.geteuid()!=0 or not hasattr(os,"pidfd_open") or not hasattr(signal,"pidfd_send_signal"):
        return "unsupported_pidfd_or_privilege"
    descriptor=os.pidfd_open(row["pid"],0)
    try:
        fresh=next((r for r in scanner.scan(ports) if r["id"]==row["id"]),None)
        if not fresh or not fresh["idle_evidence"] or fresh["activity_token"]!=row["activity_token"]:
            return "connection_or_activity_changed"
        if fresh["members"]!=row["members"] or not still_permitted(): return "policy_or_members_changed"
        signal.pidfd_send_signal(descriptor,signal.SIGTERM,None,0)
        return "termination_requested"
    finally: os.close(descriptor)


class Sessions:
    def __init__(self,root,scanner=None):
        self.root=Path(root); self.scanner=scanner or LinuxScanner(); self.previous={}
        # Never resume an idle timer from a previous process or boot.

    def sweep(self,cached,executor):
        from .cache_guard import verify
        verify(self.root,cached)
        snapshot=cached["snapshot"]; policy=snapshot["policy"]
        ports={t["ssh_port"] for kind in ("ssh-keys","password-ips") for e in snapshot[kind]["entries"] for t in e["targets"] if t["kind"]=="host" and t["account"]=="root"}
        if executor.arm_file.exists(): ports={load(executor.arm_file)["ssh_port"]}
        ports=ports or {22}; rows=self.scanner.scan(ports)
        config=load(self.root/"runtime.json")
        try: authenticated=identities(rows,config.get("auth_log"))
        except (OSError,ValueError): authenticated={}
        now=lease.boottime(); current={}; actions=[]
        enabled=policy["mode"]=="enforce" and policy["session_cleanup"]=="idle" and executor.owned_active()
        def permitted():
            from .cache_guard import read
            live=read(self.root)
            if sha(live["snapshot"])!=sha(snapshot) or not executor.owned_active(): return False
            state=load(executor.state_file)
            contact=load(self.root/"cache/controller-contact.json")
            return (state.get("revision")==snapshot["revision"] and contact.get("boot_id")==lease.boot_id() and
                    0<=lease.boottime()-contact["boottime"]<60)
        for row in rows:
            prior=self.previous.get(row["id"],{})
            row["identity"]=authenticated.get(row["id"],prior.get("identity",{"method":"unknown"}))
            row["authorization"]=authorization(row,cached)
            eligible=row["authorization"]["status"] in ("revoked","unknown")
            uninterrupted=(prior.get("activity_token")==row["activity_token"] and prior.get("eligible") and
                           row["idle_evidence"] and eligible and prior.get("enabled")==enabled and
                           0<=now-prior.get("observed_at",-1000)<=SCAN_SECONDS*3)
            since=prior.get("idle_since",now) if uninterrupted else now
            row.update(idle_seconds=max(0,int(now-since)) if row["idle_evidence"] and eligible else 0,
                       eligible=eligible,idle_since=since,observed_at=now,enabled=enabled)
            if enabled and eligible and row["idle_evidence"] and now-since>=IDLE_SECONDS:
                from .executor_support import process_lock
                with executor.lock,process_lock(executor.directory):
                    if permitted():
                        try: result=signal_connection(row,self.scanner,ports,permitted)
                        except (OSError,ValueError,KeyError): result="termination_not_confirmed"
                        actions.append({"connection_id":row["id"],"pid":row["pid"],"result":result,"at":int(time.time())})
                        # Failure or request starts a fresh full observation period.
                        row["idle_since"]=now; row["idle_seconds"]=0
            current[row["id"]]=row
        self.previous=current
        report={"status":"scanned","at":int(time.time()),"mode":policy["mode"],"cleanup_enabled":enabled,
                "idle_threshold_seconds":IDLE_SECONDS,"connections":rows,"actions":actions,
                "note":"SIGTERM request is not proof of disconnect; no SIGKILL escalation"}
        save(self.root/"cache/sessions.json",report)
        if actions:
            history=self.root/"cache/session-cleanup-events.json"
            old=load(history) if history.exists() else []
            save(history,(old+actions)[-256:])
        return report
