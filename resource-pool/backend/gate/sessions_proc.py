"""Read-only Linux SSH connection inventory; conservative activity evidence."""
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import socket
from .core import encode
from .lease import boot_id

SSH_NAMES = {"sshd", "sshd-session"}
SHELLS = {"/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh", "/bin/dash", "/usr/bin/dash"}


def stat_fields(text):
    fields = text[text.rindex(")") + 2:].split()
    return {"state":fields[0],"ppid":int(fields[1]),"pgrp":int(fields[2]),"tty":int(fields[4]),
            "tpgid":int(fields[5]),"start":int(fields[19]),"cpu":fields[11:15]}


def address(raw):
    host, port = raw.split(":")
    data = bytes.fromhex(host)
    data = b"".join(data[i:i+4][::-1] for i in range(0,len(data),4)) if os.sys.byteorder == "little" else data
    ip = ipaddress.ip_address(socket.inet_ntop(socket.AF_INET if len(data)==4 else socket.AF_INET6,data))
    if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped: ip=ip.ipv4_mapped
    return str(ip),int(port,16)


class LinuxScanner:
    def __init__(self, proc="/proc"):
        self.proc=Path(proc)

    def process(self,pid):
        base=self.proc/str(pid)
        result=stat_fields((base/"stat").read_text())
        result.update(pid=pid,exe=os.readlink(base/"exe"),uid=base.stat().st_uid)
        return result

    def sockets(self):
        result={}
        for name in ("tcp","tcp6"):
            path=self.proc/"net"/name
            if not path.exists(): continue
            for line in path.read_text().splitlines()[1:]:
                fields=line.split()
                if len(fields)<10: raise ValueError("incomplete_socket_table")
                local,remote=address(fields[1]),address(fields[2])
                result[fields[9]]={"local_ip":local[0],"local_port":local[1],"ip":remote[0],"port":remote[1],"state":fields[3]}
        return result

    def fds(self,pid):
        return [os.readlink(p) for p in (self.proc/str(pid)/"fd").iterdir()]

    def scan(self,ports):
        if os.name != "posix" or not (self.proc/"net/tcp").exists():
            raise RuntimeError("linux_proc_required")
        boot=boot_id(); sockets=self.sockets(); processes={}; fdmap={}
        paths=[p for p in self.proc.iterdir() if p.name.isdecimal()]
        if len(paths)>32768: raise RuntimeError("process_inventory_capacity")
        for path in paths:
            try: processes[int(path.name)]=self.process(int(path.name))
            except (OSError,ValueError,IndexError): continue
        owners={}
        for pid,p in processes.items():
            if Path(p["exe"]).name not in SSH_NAMES: continue
            try:
                # Never inspect a connection in another network namespace.
                if os.readlink(self.proc/str(pid)/"ns/net") != os.readlink(self.proc/"self/ns/net"): continue
                fds=self.fds(pid); fdmap[pid]=fds
            except OSError: continue
            for fd in fds:
                match=re.fullmatch(r"socket:\[(\d+)\]",fd)
                if match and match[1] in sockets:
                    connection=sockets[match[1]]
                    if connection["state"]=="01" and connection["local_port"] in ports:
                        owners.setdefault(match[1],set()).add(pid)
        unix={}
        for line in (self.proc/"net/unix").read_text().splitlines()[1:]:
            f=line.split(); unix[f[6]]=len(f)>7 or bool(int(f[3],16)&0x10000)
        inventory=[]
        for inode,pids in owners.items():
            roots=[pid for pid in pids if processes[pid]["ppid"] not in pids]
            if len(roots)!=1: continue
            pid=roots[0]; parent=processes[pid]
            if parent["uid"]!=0: continue
            try:
                from .executor_support import root_owned_path
                root_owned_path(Path(parent["exe"]))
            except Exception: continue
            # A master owns a listening socket; never choose it as a target.
            if any(fd=="socket:[%s]"%i and s["state"]=="0A" for fd in fdmap[pid] for i,s in sockets.items()): continue
            group={pid}
            while True:
                expanded=group|{n for n,p in processes.items() if p["ppid"] in group}
                if expanded==group: break
                group=expanded
            item={**sockets[inode],"pid":pid,"start":parent["start"],"inode":inode,"boot_id":boot,
                  "members":[{"pid":n,"start":processes[n]["start"]} for n in sorted(group)],
                  "idle_evidence":False,"activity_reason":"unsupported_or_busy_connection","activity_token":None}
            item["id"]=hashlib.sha256(encode([boot,pid,parent["start"],inode,item["ip"],item["port"]])).hexdigest()
            try:
                shells=[n for n in group if processes[n]["exe"] in SHELLS]
                if len(shells)!=1: raise ValueError("no_single_interactive_shell")
                shell=processes[shells[0]]
                if shell["uid"]!=0 or not shell["tty"] or shell["pgrp"]!=shell["tpgid"] or shell["state"]!="S":
                    raise ValueError("shell_not_waiting_in_foreground")
                tty=os.readlink(self.proc/str(shell["pid"])/"fd/0")
                if not re.fullmatch(r"/dev/pts/\d+",tty): raise ValueError("unsupported_terminal")
                argv=(self.proc/str(shell["pid"])/"cmdline").read_bytes().split(b"\0")
                argv=[a for a in argv if a]
                if not argv or not (argv[0].startswith(b"-") or b"-i" in argv): raise ValueError("not_interactive_shell")
                if any(a not in (b"-i",b"--noprofile",b"--norc",b"-l") for a in argv[1:]): raise ValueError("shell_arguments_not_verified")
                if any(fd!=tty for fd in self.fds(shell["pid"])): raise ValueError("shell_has_nonterminal_io")
                tty_stat=os.stat(tty)
                samples=[]
                for n in sorted(group):
                    p=processes[n]; base=self.proc/str(n)
                    if n!=shell["pid"] and Path(p["exe"]).name not in SSH_NAMES: raise ValueError("running_task")
                    # Bash/readline may select() the terminal instead of directly
                    # blocking in tty_read. Only terminal-only interactive shells
                    # reach this check; arbitrary select() workloads are excluded.
                    if n==shell["pid"] and (base/"wchan").read_text().strip() not in ("wait_woken","n_tty_read","tty_read","do_select","poll_schedule_timeout"):
                        raise ValueError("shell_wait_not_terminal")
                    for fd in self.fds(n):
                        match=re.fullmatch(r"socket:\[(\d+)\]",fd)
                        if match and match[1]!=inode and (match[1] not in unix or unix[match[1]]):
                            raise ValueError("forwarding_or_unclassified_socket")
                    io=dict(line.split(":",1) for line in (base/"io").read_text().splitlines())
                    samples.append([n,p["start"],p["cpu"],[int(io[k]) for k in ("rchar","wchar","syscr","syscw")]])
                    if self.process(n)["start"]!=p["start"]: raise ValueError("process_changed")
                item.update(idle_evidence=True,activity_reason="single_shell_waiting_for_terminal_input",
                            activity_token=hashlib.sha256(encode([samples,tty,tty_stat.st_atime_ns,tty_stat.st_mtime_ns])).hexdigest())
            except (OSError,ValueError,KeyError) as exc:
                item["activity_reason"]=str(exc) if isinstance(exc,ValueError) else type(exc).__name__
            inventory.append(item)
        if len(inventory)>1024: raise RuntimeError("connection_inventory_capacity")
        return inventory
