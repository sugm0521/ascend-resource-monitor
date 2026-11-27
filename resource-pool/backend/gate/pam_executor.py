"""Opt-in root SSH/PAM execution. Observe never opens a system target."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import time
from .core import Error, check, encode, load, save, sha
from . import lease, legacy_policy, pam_support
from .executor_support import ExecutorBase, file_hash, includes, process_lock, root_owned_path, write_bytes


def require_linux_root():
    check(os.name == "posix" and os.geteuid() == 0, 403, "linux_root_required")


def activate(directory, generation):
    """Atomically select an immutable generation (Linux production path)."""
    active = Path(directory) / "active"
    temporary = Path(directory) / (".active-" + str(time.time_ns()))
    try:
        os.symlink(str(generation), temporary, target_is_directory=True)
        os.replace(temporary, active)
    finally:
        if temporary.is_symlink(): temporary.unlink()


def active_target(directory):
    path = Path(directory) / "active"
    return os.readlink(path) if path.is_symlink() else None


def deactivate(directory):
    path = Path(directory) / "active"
    if path.is_symlink(): path.unlink()
    elif path.exists(): raise Error(409, "active_path_is_not_managed_symlink")


class Executor(ExecutorBase):
    def observe(self, cached):
        previous = load(self.state_file) if self.state_file.exists() else {}
        return {"status": "observe_only", "applied": False, "revision": cached["snapshot"]["revision"],
                "previous_applied": bool(previous.get("applied")), "needs_explicit_disable": bool(previous.get("applied")),
                "system_mutations": 0, "ssh_authorization_applied": False, "pam_gate_applied": False}

    def arm(self, config_path, sshd, reload_unit, recovery_fingerprint, ssh_port=22, pam_config="/etc/pam.d/sshd"):
        check(os.name == "posix" and os.geteuid() == 0 and hasattr(time, "CLOCK_BOOTTIME"), 403, "linux_root_required")
        check(not self.arm_file.exists(), 409, "executor_already_armed")
        path = Path(pam_config).absolute()
        check(path.is_file() and not path.is_symlink() and re.fullmatch(r"[A-Za-z0-9_.-]+", path.name), code="regular_pam_service_required")
        root_owned_path(path)
        info = pam_support.analyze(path)
        for dependency in info["hashes"]: root_owned_path(dependency)
        effective = self.run([sshd, "-T", "-f", str(config_path)])
        fields = dict(line.split(None, 1) for line in effective.splitlines() if " " in line)
        check(fields.get("usepam") == "yes", 409, "pam_must_already_be_enabled")
        check(fields.get("pamservicename", "sshd") == path.name, 409, "pam_service_does_not_match_sshd")
        helper = Path(__file__).with_name("pam_gate.py").resolve()
        python = Path(sys.executable).resolve()
        root_owned_path(helper); root_owned_path(python)
        auxiliary = path.parent / ("ssh-gate-" + hashlib.sha256(str(self.root).encode()).hexdigest()[:16])
        check(not auxiliary.exists(), 409, "pam_auxiliary_path_exists")
        raw = path.read_bytes()
        result = super().arm(config_path, sshd, reload_unit, recovery_fingerprint, ssh_port)
        write_bytes(self.directory / "original-pam", raw)
        arm = load(self.arm_file)
        cached = load(self.root / "cache" / "snapshot.json")
        arm.update(pam_config=str(path), pam_service=path.name, pam_baseline=info["hashes"],
                   pam_original_sha256=hashlib.sha256(raw).hexdigest(), pam_auxiliary=str(auxiliary),
                   helper=str(helper), python=str(python), baseline_revision=cached["snapshot"]["revision"],
                   installation_id=load(self.root / "INSTALLATION.json")["installation_id"])
        save(self.arm_file, arm)
        return {**result, "pam_armed": True, "baseline_revision": arm["baseline_revision"], "system_mutations": 0}

    def compile(self, cached, arm):
        snapshot = cached["snapshot"]
        policy = snapshot["policy"]
        self._recovery(snapshot, arm["recovery_fingerprint"])
        check(policy["ssh_keys_enabled"], 409, "recovery_public_key_method_must_remain_enabled")
        check(policy["session_cleanup"] in ("none", "idle"), 409, "session_cleanup_all_not_enabled")
        check(all(t["kind"] == "host" and t["account"] == "root" and t["ssh_port"] == arm["ssh_port"]
                  for kind in ("ssh-keys", "password-ips") for entry in snapshot[kind]["entries"] for t in entry["targets"]),
              409, "executor_supports_root_on_one_host_port_only")
        now = time.time() + cached.get("clock_offset", 0)
        keys = []
        for entry in snapshot["ssh-keys"]["entries"]:
            if not entry["enabled"] or entry.get("simulation") or (entry["expires_at"] is not None and entry["expires_at"] <= now): continue
            key, fp = legacy_policy.public_key_info(entry["public_key"])
            check(fp == entry["fingerprint"], code="fingerprint_mismatch")
            prefix = ""
            if entry["expires_at"] is not None:
                timestamp = datetime.datetime.fromtimestamp(entry["expires_at"], datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ")
                prefix = 'expiry-time="' + timestamp + '" '
            keys.append(prefix + key)
        clock = cached.get("lease_clock") or {}
        same_boot = clock.get("boot_id") == lease.boot_id() and clock.get("boot_id") not in (None, "unavailable", "unverified-non-linux")
        auth = {"version": 1, "enabled": True, "pam_service": arm["pam_service"], "boot_id": clock.get("boot_id", "unavailable"),
                "revision": snapshot["revision"], "fixed_sources": [], "dynamic_sources": []}
        if policy["fixed_password_ips_enabled"]:
            for entry in snapshot["password-ips"]["entries"]:
                if not entry["enabled"] or entry.get("simulation"): continue
                expiry = entry["expires_at"]
                if expiry is not None and (expiry <= now or not same_boot): continue
                for cidr in entry["source_ips"]:
                    auth["fixed_sources"].append({"cidr": cidr, "expires_at": expiry,
                                                   "deadline_boottime": lease.deadline(clock, expiry) if expiry is not None else None})
        if policy["platform_ips_enabled"] and same_boot:
            for platform in snapshot["platforms"]:
                if not platform["enabled"] or platform["expires_at"] <= now: continue
                for ip in platform["ips"]:
                    auth["dynamic_sources"].append({"platform_id": platform["platform_id"], "ip": ip,
                        "expires_at": platform["expires_at"], "deadline_boottime": lease.deadline(clock, platform["expires_at"])})
        previous_auth = self.directory / "active" / "auth-policy.json"
        if previous_auth.exists():
            previous = load(previous_auth)
            if previous.get("boot_id") == auth["boot_id"]:
                old = {(e["platform_id"], e["ip"], e["expires_at"]): e["deadline_boottime"] for e in previous["dynamic_sources"]}
                for e in auth["dynamic_sources"]:
                    key = (e["platform_id"], e["ip"], e["expires_at"])
                    if key in old: e["deadline_boottime"] = min(e["deadline_boottime"], old[key])
        key_path = self.directory / "active" / "authorized_keys"
        lines = ["", "# SSH Gate managed host-root policy", "Match User root LocalPort %d" % arm["ssh_port"],
                 "    AuthorizedKeysFile " + str(key_path), "    AuthorizedKeysCommand none", "    TrustedUserCAKeys none",
                 "    AuthorizedPrincipalsFile none", "    AuthorizedPrincipalsCommand none", "    PubkeyAuthentication yes",
                 "    PasswordAuthentication yes", "    KbdInteractiveAuthentication no", "    AuthenticationMethods any",
                 "    HostbasedAuthentication no", "    GSSAPIAuthentication no", "    KerberosAuthentication no",
                 "    PermitEmptyPasswords no", "    PermitRootLogin yes", ""]
        check(len(encode(auth)) <= 131072, 409, "auth_policy_capacity_exceeded")
        return "\n".join(lines).encode(), ("\n".join(keys) + "\n").encode(), auth

    def _validate_effective(self, candidate, arm):
        self.run([arm["sshd"], "-t", "-f", str(candidate)])
        for ip in ("192.0.2.1", "2001:db8::1"):
            context = "user=root,host=probe,addr=%s,laddr=127.0.0.1,lport=%d" % (ip, arm["ssh_port"])
            text = self.run([arm["sshd"], "-T", "-f", str(candidate), "-C", context])
            fields = dict(line.split(None, 1) for line in text.splitlines() if " " in line)
            expected = {"authorizedkeysfile": str(self.directory / "active" / "authorized_keys"),
                        "authorizedkeyscommand": "none", "trustedusercakeys": "none", "pubkeyauthentication": "yes",
                        "passwordauthentication": "yes", "kbdinteractiveauthentication": "no", "usepam": "yes",
                        "authenticationmethods": "any", "hostbasedauthentication": "no", "gssapiauthentication": "no",
                        "kerberosauthentication": "no", "permitemptypasswords": "no", "permitrootlogin": "yes"}
            check(all(fields.get(k) == v for k, v in expected.items()), 409, "sshd_effective_policy_mismatch")

    def _paths(self, arm):
        check({"pam_config", "pam_baseline", "pam_original_sha256", "pam_auxiliary", "helper", "python", "baseline_revision"} <= set(arm),
              409, "legacy_arm_requires_explicit_rearm")
        ssh, pam = Path(arm["sshd_config"]), Path(arm["pam_config"])
        original_ssh = (self.directory / "original-sshd_config").read_bytes()
        original_pam = (self.directory / "original-pam").read_bytes()
        check(hashlib.sha256(original_ssh).hexdigest() == arm["original_sha256"] and hashlib.sha256(original_pam).hexdigest() == arm["pam_original_sha256"],
              409, "baseline_backup_changed")
        check(includes(ssh, original_ssh) == arm["baseline"], 409, "sshd_include_drift")
        check(pam_support.analyze(pam, original_pam)["hashes"] == arm["pam_baseline"], 409, "pam_include_drift")
        return ssh, pam, original_ssh, original_pam

    def reconcile(self, cached):
        from .cache_guard import verify
        verify(self.root, cached)
        mode = cached["snapshot"]["policy"]["mode"]
        check(mode in ("observe", "enforce", "disabled"), code="invalid_mode")
        if mode == "observe": return self.observe(cached)
        if not self.arm_file.exists(): return {"status": "not_armed", "applied": False, "system_mutations": 0}
        action = cached["snapshot"].get("mode_action") or {}
        check(action.get("mode") == mode, 409, "explicit_mode_change_required")
        with self.lock, process_lock(self.directory):
            arm = load(self.arm_file)
            state = load(self.state_file) if self.state_file.exists() else {}
            if mode == "enforce" and action.get("revision", -1) <= state.get("restored_action_revision", -1):
                return {"status": "awaiting_new_activation_after_restore", "applied": False,
                        "revision": cached["snapshot"]["revision"], "restored_action_revision": state["restored_action_revision"],
                        "reason": state.get("restore_reason"), "system_mutations": 0}
            ssh, pam, original_ssh, original_pam = self._paths(arm)
            check(not (self.directory / "pending.json").exists(), 409, "interrupted_apply_requires_recovery")
            check(file_hash(ssh) == state.get("config_sha256", arm["original_sha256"]), 409, "sshd_config_drift")
            check(file_hash(pam) == state.get("pam_sha256", arm["pam_original_sha256"]), 409, "pam_config_drift")
            if mode == "disabled":
                if state.get("applied"): self._restore(arm, state, original_ssh, original_pam)
                result = {"status": "disabled", "applied": False, "revision": cached["snapshot"]["revision"],
                          "action_id": action["id"], "config_sha256": file_hash(ssh), "pam_sha256": file_hash(pam)}
                save(self.state_file, result); return result
            check(action.get("revision", -1) > arm["baseline_revision"], 409, "change_mode_after_arming")
            block, keys, auth = self.compile(cached, arm)
            original_mode = ssh.stat().st_mode & 0o777
            desired_ssh = original_ssh.rstrip() + b"\n" + block
            desired_pam, _ = pam_support.wrapper(pam, original_pam, Path(arm["pam_auxiliary"]).name,
                                               arm["python"], arm["helper"], self.directory / "active" / "auth-policy.json")
            generation_id = "%d-%s" % (cached["snapshot"]["revision"], sha({"keys": keys.decode(), "auth": auth})[:20])
            generation = self.directory / "generations" / generation_id
            active = self.directory / "active"
            old_ssh, old_pam = ssh.read_bytes(), pam.read_bytes()
            auxiliary = Path(arm["pam_auxiliary"])
            if auxiliary.exists(): check(auxiliary.read_bytes() == original_pam, 409, "pam_auxiliary_drift")
            if state.get("applied") and active_target(self.directory) == str(generation) and old_ssh == desired_ssh and old_pam == desired_pam:
                if (generation / "authorized_keys").read_bytes() == keys and load(generation / "auth-policy.json") == auth:
                    return state
            candidate = self.directory / "candidate-sshd_config"
            write_bytes(candidate, desired_ssh)
            self._validate_effective(candidate, arm)
            generation.mkdir(parents=True, exist_ok=True, mode=0o700)
            write_bytes(generation / "authorized_keys", keys)
            save(generation / "auth-policy.json", auth)
            self.run([arm["python"], "-I", arm["helper"], str(generation / "auth-policy.json"), "--check"])
            previous_target = active_target(self.directory)
            pending = self.directory / "pending.json"
            save(pending, {"old_ssh_sha256": file_hash(ssh), "old_pam_sha256": file_hash(pam),
                           "new_ssh_sha256": hashlib.sha256(desired_ssh).hexdigest(), "new_pam_sha256": hashlib.sha256(desired_pam).hexdigest(),
                           "previous_active": previous_target, "new_active": str(generation),
                           "owner_installation_id": arm.get("installation_id"), "action_revision": action["revision"]})
            changed = old_ssh != desired_ssh or old_pam != desired_pam
            try:
                activate(self.directory, generation)
                if not auxiliary.exists(): write_bytes(auxiliary, original_pam)
                if changed:
                    write_bytes(pam, desired_pam, pam.stat().st_mode & 0o777)
                    write_bytes(ssh, desired_ssh, original_mode)
                    self.run([arm["systemctl"], "reload", arm["reload_unit"]])
                result = {"status": "applied", "applied": True, "revision": cached["snapshot"]["revision"],
                          "action_id": action["id"], "action_revision": action["revision"],
                          "owner_installation_id": arm.get("installation_id"),
                          "config_sha256": file_hash(ssh), "pam_sha256": file_hash(pam),
                          "generation": generation_id, "ssh_authorization_applied": True, "pam_gate_applied": True,
                          "firewall_applied": False, "sessions_terminated": 0}
                save(self.state_file, result); pending.unlink()
                try: self._prune_generations({str(generation), previous_target})
                except OSError: pass  # A retention failure must not roll back an already committed policy.
                return result
            except Exception as original_error:
                check(ssh.read_bytes() in (old_ssh, desired_ssh) and pam.read_bytes() in (old_pam, desired_pam), 409, "rollback_blocked_by_config_drift")
                write_bytes(ssh, old_ssh, original_mode)
                write_bytes(pam, old_pam, pam.stat().st_mode & 0o777)
                try:
                    if changed: self.run([arm["systemctl"], "reload", arm["reload_unit"]])
                except Exception:
                    raise Error(500, "sshd_pam_rollback_failed")
                if previous_target: activate(self.directory, Path(previous_target))
                else: deactivate(self.directory)
                if not state.get("applied") and auxiliary.exists() and auxiliary.read_bytes() == original_pam: auxiliary.unlink()
                pending.unlink(missing_ok=True)
                raise original_error

    def _prune_generations(self, keep):
        base = self.directory / "generations"
        candidates = sorted(base.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        for path in candidates[3:]:
            if str(path) in keep or path.is_symlink() or path.resolve().parent != base.resolve(): continue
            if path.is_dir(): shutil.rmtree(path)

    def _restore(self, arm, state, original_ssh, original_pam):
        ssh, pam = Path(arm["sshd_config"]), Path(arm["pam_config"])
        old_ssh, old_pam = ssh.read_bytes(), pam.read_bytes()
        self.run([arm["sshd"], "-t", "-f", str(self.directory / "original-sshd_config")])
        try:
            write_bytes(ssh, original_ssh, ssh.stat().st_mode & 0o777)
            write_bytes(pam, original_pam, pam.stat().st_mode & 0o777)
            self.run([arm["systemctl"], "reload", arm["reload_unit"]])
        except Exception:
            check(ssh.read_bytes() in (old_ssh, original_ssh) and pam.read_bytes() in (old_pam, original_pam), 409, "rollback_blocked_by_config_drift")
            write_bytes(ssh, old_ssh, ssh.stat().st_mode & 0o777)
            write_bytes(pam, old_pam, pam.stat().st_mode & 0o777)
            self.run([arm["systemctl"], "reload", arm["reload_unit"]])
            raise
        auxiliary = Path(arm["pam_auxiliary"])
        if auxiliary.exists() and auxiliary.read_bytes() == original_pam: auxiliary.unlink()

    def owned_active(self):
        try:
            arm = load(self.arm_file)
            owner = load(self.root / "INSTALLATION.json")["installation_id"]
            if not owner or arm.get("installation_id") != owner: return False
            # A process can die after replacing SSH/PAM but before committing
            # applied.json. The durable transaction is an owned recovery claim.
            pending = self.directory / "pending.json"
            if pending.exists() and load(pending).get("owner_installation_id") == owner: return True
            state = load(self.state_file) if self.state_file.exists() else {}
            return bool(state.get("applied") is True and state.get("owner_installation_id") == owner)
        except (OSError, ValueError, KeyError, TypeError):
            return False

    def restore_owned(self, reason):
        if not self.owned_active(): return {"status": "no_owned_enforcement", "applied": False, "system_mutations": 0}
        return self.recover(disarm=False, reason=reason)

    def recover(self, disarm=True, reason="explicit_recovery"):
        require_linux_root()
        check(self.arm_file.exists(), 409, "executor_not_armed")
        with self.lock, process_lock(self.directory):
            arm = load(self.arm_file)
            ssh, pam, original_ssh, original_pam = self._paths(arm)
            state = load(self.state_file) if self.state_file.exists() else {}
            allowed_ssh = {arm["original_sha256"], state.get("config_sha256")}
            allowed_pam = {arm["pam_original_sha256"], state.get("pam_sha256")}
            pending = self.directory / "pending.json"
            if pending.exists():
                transaction = load(pending)
                allowed_ssh |= {transaction["old_ssh_sha256"], transaction["new_ssh_sha256"]}
                allowed_pam |= {transaction["old_pam_sha256"], transaction["new_pam_sha256"]}
            else:
                transaction = {}
            check(file_hash(ssh) in allowed_ssh and file_hash(pam) in allowed_pam, 409, "recovery_blocked_by_config_drift")
            self._restore(arm, state, original_ssh, original_pam)
            result = {"status": "recovered_and_disarmed" if disarm else "restored_to_baseline", "applied": False,
                      "config_sha256": file_hash(ssh), "pam_sha256": file_hash(pam), "restore_reason": reason,
                      "restored_action_revision": max(state.get("action_revision", arm["baseline_revision"]),
                                                       transaction.get("action_revision", arm["baseline_revision"])),
                      "owner_installation_id": arm.get("installation_id"), "restored_at": int(time.time())}
            save(self.state_file, result)
            if disarm: os.replace(self.arm_file, self.directory / ("disarmed-" + str(time.time_ns()) + ".json"))
            pending.unlink(missing_ok=True)
            return result
