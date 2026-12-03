#!/usr/bin/env python3
# Managed by SuRelay.
"""Idempotent clean-room hardening and validation for carpool landing hosts."""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple


SCRIPT_DIR = Path(__file__).resolve().parent

_policy_spec = importlib.util.spec_from_file_location("surelay_source_policy", SCRIPT_DIR / "source_policy.py")
assert _policy_spec is not None and _policy_spec.loader is not None
SOURCE_POLICY = importlib.util.module_from_spec(_policy_spec)
_policy_spec.loader.exec_module(SOURCE_POLICY)

_gen_spec = importlib.util.spec_from_file_location("surelay_generator", SCRIPT_DIR / "08-generate-singbox-config.py")
assert _gen_spec is not None and _gen_spec.loader is not None
GEN = importlib.util.module_from_spec(_gen_spec)
_gen_spec.loader.exec_module(GEN)


LLMNR_DROPIN_REL = Path("etc/systemd/resolved.conf.d/99-surelay-no-llmnr.conf")
LLMNR_DROPIN_CONTENT = (
    "# Managed by SuRelay.\n"
    "[Resolve]\n"
    "LLMNR=no\n"
    "MulticastDNS=no\n"
)

IPV6_SYSCTL_REL = Path("etc/sysctl.d/99-surelay-disable-ipv6.conf")
IPV6_SYSCTL_CONTENT = (
    "# Managed by SuRelay.\n"
    "net.ipv6.conf.all.disable_ipv6 = 1\n"
    "net.ipv6.conf.default.disable_ipv6 = 1\n"
)


class CarpoolHardeningError(RuntimeError):
    pass


def default_runner(args: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(a) for a in args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, "LC_ALL": "C"},
    )
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise CarpoolHardeningError(f"命令执行失败：{shlex.join(str(a) for a in args)}\n{detail}")
    return proc


def ensure_public_dir(path: Path, *, dry_run: bool = False) -> bool:
    """Ensure a system config directory is world-readable/traversable (0755) even under umask 077."""
    if path.is_symlink():
        raise CarpoolHardeningError(f"拒绝修改符号链接目录权限：{path}")
    if not path.exists():
        if not dry_run:
            missing: List[Path] = []
            cur = path
            while not cur.exists() and cur != cur.parent:
                if cur.is_symlink():
                    raise CarpoolHardeningError(f"拒绝在符号链接父目录创建配置：{cur}")
                missing.append(cur)
                cur = cur.parent
            path.mkdir(parents=True, exist_ok=True, mode=0o755)
            for item in reversed(missing):
                os.chmod(item, 0o755)
        return True
    if not path.is_dir():
        raise CarpoolHardeningError(f"目标父路径不是目录：{path}")
    current_mode = path.stat().st_mode & 0o777
    if (current_mode & 0o755) != 0o755:
        if not dry_run:
            os.chmod(path, 0o755)
        return True
    return False


def atomic_write(path: Path, content: str, mode: int = 0o644) -> None:
    if path.is_symlink():
        raise CarpoolHardeningError(f"拒绝覆盖符号链接：{path}")
    if (mode & 0o044) == 0o044:
        ensure_public_dir(path.parent)
    else:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp_name = tempfile.mkstemp(prefix=".surelay-carpool-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            os.chmod(tmp_name, mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def parse_ssh_client_ip(ssh_connection: str = "") -> str:
    parts = (ssh_connection or "").split()
    if len(parts) != 4:
        return ""
    raw = parts[0].strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def parse_ssh_allowlist(raw: str, *, ipv4_only: bool = False) -> List[str]:
    try:
        networks = SOURCE_POLICY.parse_allowlist(raw or "", "SSH_SOURCE_ALLOWLIST")
    except SOURCE_POLICY.SourcePolicyError as exc:
        raise CarpoolHardeningError(str(exc)) from exc
    if ipv4_only and any(ipaddress.ip_network(item, strict=False).version == 6 for item in networks):
        raise CarpoolHardeningError("拼车纯净底座模式已全局禁用 IPv6，SSH_SOURCE_ALLOWLIST 只允许填写 IPv4 地址或网段。")
    return networks


def check_ssh_session_covered(
    networks: Sequence[str],
    ssh_connection: str = "",
    *,
    force: bool = False,
) -> Optional[str]:
    if not networks or force:
        return None
    client_ip = parse_ssh_client_ip(ssh_connection)
    if not client_ip:
        return None
    addr = ipaddress.ip_address(client_ip)
    if addr.is_loopback:
        return client_ip
    parsed = [ipaddress.ip_network(item, strict=False) for item in networks]
    if not any(n.version == addr.version and addr in n for n in parsed):
        raise CarpoolHardeningError(
            f"当前 SSH 会话来源 {client_ip} 不在 SSH_SOURCE_ALLOWLIST ({', '.join(networks)}) 中；"
            f"为防止锁死当前连接，已拒绝收紧 SSH 防火墙规则。请先经由目标跳板机 IP 登录，或将 {client_ip}/32 一并加入白名单。"
        )
    return client_ip


def ufw_from_arg(cidr: str) -> str:
    net = ipaddress.ip_network(cidr, strict=False)
    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        return str(net.network_address)
    return str(net)


def parse_ufw_numbered(text: str) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    action_re = re.compile(
        r"^(.*?)\s+(ALLOW IN|DENY IN|REJECT IN|LIMIT IN|ALLOW OUT|DENY OUT|REJECT OUT|LIMIT OUT|"
        r"ALLOW FWD|DENY FWD|REJECT FWD|LIMIT FWD|ALLOW|DENY|REJECT|LIMIT)\s+(.*)$"
    )
    for raw_line in (text or "").splitlines():
        m_num = re.match(r"^\[\s*(\d+)\]\s+(.*)$", raw_line)
        if not m_num:
            continue
        num = int(m_num.group(1))
        body = m_num.group(2).strip()
        comment = ""
        m_comment = re.search(r"\s+#\s*(.*)$", body)
        if m_comment:
            comment = m_comment.group(1).strip()
            body = body[: m_comment.start()].strip()
        m_act = action_re.match(body)
        if not m_act:
            continue
        to_raw, action, from_raw = m_act.group(1).strip(), m_act.group(2).strip(), m_act.group(3).strip()
        v6 = ("(v6)" in to_raw) or ("(v6)" in from_raw)
        to_clean = re.sub(r"\s*\(v6\)", "", to_raw).strip()
        to_port_proto = re.split(r"\s+on\s+", to_clean, maxsplit=1)[0].strip().lower()
        from_clean = re.sub(r"\s*\(v6\)", "", from_raw).strip()
        from_token = re.split(r"\s+on\s+", from_clean, maxsplit=1)[0].strip()
        is_anywhere = from_token.lower() == "anywhere"
        from_net = None
        if not is_anywhere:
            try:
                net = ipaddress.ip_network(from_token, strict=False)
                from_net = str(net)
                if net.prefixlen == 0:
                    is_anywhere = True
            except ValueError:
                from_net = None
        entries.append(
            {
                "num": num,
                "to_port_proto": to_port_proto,
                "action": action,
                "from_net": from_net,
                "is_anywhere": is_anywhere,
                "v6": v6,
                "comment": comment,
                "raw": raw_line,
            }
        )
    return entries


class CarpoolHardener:
    def __init__(
        self,
        env: Dict[str, str],
        *,
        root: Path = Path("/"),
        runner: Callable[..., subprocess.CompletedProcess[str]] = default_runner,
        dry_run: bool = False,
        ssh_connection: Optional[str] = None,
        preserve_install_session: Optional[bool] = None,
        force_ssh_allowlist: bool = False,
    ) -> None:
        self.env = GEN.defaults(env)
        self.root = Path(root).resolve()
        self.runner = runner
        self.dry_run = dry_run
        self.ssh_connection = os.environ.get("SSH_CONNECTION", "") if ssh_connection is None else ssh_connection
        self.preserve_install_session = (
            os.environ.get("RRB_INSTALL_FLOW") == "true"
            if preserve_install_session is None
            else preserve_install_session
        )
        self.force_ssh_allowlist = force_ssh_allowlist

    def host_path(self, rel: str | Path) -> Path:
        return self.root / str(rel).lstrip("/")

    def is_alpine(self) -> bool:
        os_release = self.host_path("etc/os-release")
        if not os_release.is_file():
            return False
        return bool(re.search(r"(?m)^ID=['\"]?alpine['\"]?$", os_release.read_text(encoding="utf-8", errors="replace")))

    def service_active(self, name: str) -> bool:
        cmd = ["rc-service", name, "status"] if self.is_alpine() else ["systemctl", "is-active", "--quiet", name]
        return self.runner(cmd, check=False).returncode == 0

    def service_disable_now(self, name: str) -> bool:
        if self.is_alpine():
            was_active = self.service_active(name)
            init_script = self.host_path(f"etc/init.d/{name}")
            if not was_active and not init_script.exists():
                return False
            if not self.dry_run:
                if was_active:
                    self.runner(["rc-service", name, "stop"], check=False)
                self.runner(["rc-update", "del", name, "default"], check=False)
            return True
        load_state = self.runner(["systemctl", "show", name, "--property=LoadState", "--value"], check=False).stdout.strip()
        active = self.service_active(name)
        enabled = self.runner(["systemctl", "is-enabled", "--quiet", name], check=False).returncode == 0
        if load_state in {"", "not-found"} and not active and not enabled:
            return False
        if not self.dry_run:
            self.runner(["systemctl", "disable", "--now", name], check=False)
        return True

    def ensure_ufw_ipv6_setting(self, enable_ipv6: bool) -> bool:
        defaults_path = self.host_path("etc/default/ufw")
        if not defaults_path.is_file():
            return False
        target_val = "yes" if enable_ipv6 else "no"
        current = defaults_path.read_text(encoding="utf-8", errors="replace")
        if re.search(rf"(?m)^[ \t]*IPV6={target_val}[ \t]*$", current):
            return False
        if re.search(r"(?m)^[ \t]*IPV6=", current):
            updated = re.sub(r"(?m)^[ \t]*IPV6=.*$", f"IPV6={target_val}", current)
        else:
            updated = current.rstrip("\n") + f"\nIPV6={target_val}\n"
        if not self.dry_run:
            atomic_write(defaults_path, updated, 0o644)
        return True

    def sync_ssh_ufw_rules(self, *, clean_proxy_rules: bool = False) -> Dict[str, Any]:
        ssh_port = int(self.env["SSH_PORT"])
        carpool = self.env.get("SURELAY_CARPOOL_ONLY", "false") == "true"
        networks = parse_ssh_allowlist(self.env.get("SSH_SOURCE_ALLOWLIST", ""), ipv4_only=carpool)
        check_ssh_session_covered(networks, self.ssh_connection, force=self.force_ssh_allowlist or self.dry_run)

        status_proc = self.runner(["ufw", "status", "numbered"], check=False)
        existing = parse_ufw_numbered(status_proc.stdout if status_proc.returncode == 0 else "")
        target_port_proto = f"{ssh_port}/tcp"

        added: List[str] = []
        if networks:
            existing_allowed = {
                r["from_net"]
                for r in existing
                if r["to_port_proto"] == target_port_proto
                and r["action"].startswith("ALLOW")
                and not r["is_anywhere"]
                and r["from_net"]
            }
            for net in networks:
                if net in existing_allowed:
                    continue
                from_arg = ufw_from_arg(net)
                added.append(net)
                if not self.dry_run:
                    self.runner(
                        [
                            "ufw",
                            "allow",
                            "proto",
                            "tcp",
                            "from",
                            from_arg,
                            "to",
                            "any",
                            "port",
                            str(ssh_port),
                            "comment",
                            "surelay SSH allowlist",
                        ]
                    )
        else:
            has_anywhere = any(
                r["to_port_proto"] == target_port_proto
                and r["action"].startswith("ALLOW")
                and r["is_anywhere"]
                and not r["v6"]
                for r in existing
            )
            if not has_anywhere:
                added.append("Anywhere")
                if not self.dry_run:
                    self.runner(["ufw", "allow", f"{ssh_port}/tcp", "comment", "surelay SSH current port"])

        # Re-read numbered list after additions so deletion numbers are exact.
        after_add_proc = self.runner(["ufw", "status", "numbered"], check=False)
        current_rules = parse_ufw_numbered(after_add_proc.stdout if after_add_proc.returncode == 0 else "")
        allowed_set = set(networks)
        delete_nums: List[int] = []

        for r in current_rules:
            comment = r["comment"]
            if self.preserve_install_session and "surelay SSH install session" in comment:
                continue
            # Never touch MMWX relay rules or SuRelay custom user rules.
            if comment.startswith(("mmw-relay:", "mmw-relay-", "SuRelay custom ")):
                continue
            is_owned_ssh = any(
                tag in comment
                for tag in ("surelay SSH current port", "surelay SSH allowlist", "reality-relay-bootstrap SSH")
            )
            is_owned_proxy = any(
                tag in comment
                for tag in (
                    "surelay sing-box",
                    "surelay subscription",
                    "reality-relay-bootstrap sing-box",
                    "reality-relay-bootstrap subscription",
                )
            )
            if clean_proxy_rules and is_owned_proxy:
                delete_nums.append(r["num"])
                continue
            if networks and r["to_port_proto"] == target_port_proto and r["action"].startswith("ALLOW"):
                if r["is_anywhere"] or r["v6"] or (r["from_net"] not in allowed_set):
                    delete_nums.append(r["num"])
                continue
            if not is_owned_ssh:
                continue
            if r["to_port_proto"] != target_port_proto:
                delete_nums.append(r["num"])
                continue
            if carpool and r["v6"]:
                delete_nums.append(r["num"])
                continue
            if not networks and "surelay SSH allowlist" in comment and not r["is_anywhere"]:
                delete_nums.append(r["num"])

        for num in sorted(set(delete_nums), reverse=True):
            if not self.dry_run:
                self.runner(["ufw", "--force", "delete", str(num)])

        return {
            "ssh_port": ssh_port,
            "ssh_allowlist": networks,
            "added": added,
            "deleted_rule_numbers": sorted(set(delete_nums), reverse=True),
        }

    def cleanup_default_nginx_80(self) -> Dict[str, Any]:
        removed_sites: List[str] = []
        backup_dir: Optional[str] = None
        candidates: List[Path] = []

        default_enabled = self.host_path("etc/nginx/sites-enabled/default")
        if default_enabled.exists() or default_enabled.is_symlink():
            is_stock_default = False
            if default_enabled.is_symlink():
                target_str = os.readlink(default_enabled)
                if target_str.endswith("sites-available/default") or target_str == "default":
                    is_stock_default = True
            if not is_stock_default and default_enabled.is_file():
                body = default_enabled.read_text(encoding="utf-8", errors="replace")
                if "default_server" in body and re.search(r"\blisten\s+(?:\[::\]:)?80\b", body):
                    is_stock_default = True
            if is_stock_default:
                candidates.append(default_enabled)

        if self.env.get("ENABLE_CUSTOM_DOMAIN", "false") != "true":
            for folder in ("sites-enabled", "http.d"):
                for name in ("surelay.conf", "reality-relay-bootstrap.conf"):
                    site = self.host_path(f"etc/nginx/{folder}/{name}")
                    if site.is_symlink():
                        candidates.append(site)
                    elif site.is_file() and "Managed by surelay" in site.read_text(encoding="utf-8", errors="replace"):
                        candidates.append(site)

        if candidates and not self.dry_run:
            broot = self.host_path("root/surelay-backups")
            broot.mkdir(parents=True, exist_ok=True, mode=0o700)
            bdir = broot / f"carpool-nginx-{time.strftime('%Y%m%d-%H%M%S')}"
            bdir.mkdir(parents=True, exist_ok=True, mode=0o700)
            backup_dir = str(bdir)
            for idx, item in enumerate(candidates):
                meta = {"path": str(item), "is_symlink": item.is_symlink()}
                if item.is_symlink():
                    meta["link_target"] = os.readlink(item)
                elif item.is_file():
                    shutil.copy2(item, bdir / f"file-{idx}.bak")
                atomic_write(bdir / f"meta-{idx}.json", json.dumps(meta, ensure_ascii=False) + "\n", 0o600)
                item.unlink()
                removed_sites.append(str(item))
        elif candidates:
            removed_sites = [str(item) for item in candidates]

        nginx_restarted = False
        if removed_sites and self.service_active("nginx"):
            if not self.dry_run:
                test_res = self.runner(["nginx", "-t"], check=False)
                if test_res.returncode == 0:
                    # Must use restart (not reload) so Nginx master releases removed :80 sockets.
                    cmd = ["rc-service", "nginx", "restart"] if self.is_alpine() else ["systemctl", "restart", "nginx"]
                    self.runner(cmd, check=False)
                    nginx_restarted = True
        return {"removed_sites": removed_sites, "nginx_restarted": nginx_restarted, "backup_dir": backup_dir}

    def _port_5355_listening(self) -> Optional[str]:
        ss_out = self.runner(["ss", "-H", "-lntup"], check=False).stdout
        for line in ss_out.splitlines():
            cols = line.split()
            local = cols[4] if len(cols) > 4 else (cols[3] if len(cols) > 3 else "")
            if local.rsplit(":", 1)[-1] == "5355":
                return local
        return None

    def disable_llmnr_5355(self) -> bool:
        changed = False
        if not self.is_alpine() and self.host_path("etc/systemd").is_dir():
            dropin = self.host_path(LLMNR_DROPIN_REL)
            dir_changed = ensure_public_dir(dropin.parent, dry_run=self.dry_run)
            file_changed = (not dropin.is_file()) or (
                dropin.read_text(encoding="utf-8", errors="replace") != LLMNR_DROPIN_CONTENT
            )
            if not self.dry_run:
                if file_changed:
                    atomic_write(dropin, LLMNR_DROPIN_CONTENT, 0o644)
                elif dropin.is_file() and not dropin.is_symlink() and (dropin.stat().st_mode & 0o644) != 0o644:
                    os.chmod(dropin, 0o644)
                    file_changed = True
                if self.service_active("systemd-resolved") or self._port_5355_listening():
                    self.runner(["systemctl", "restart", "systemd-resolved"], check=False)
            changed = dir_changed or file_changed
        for svc in ("llmnrd", "wsdd", "wsdd2"):
            if self.service_disable_now(svc):
                changed = True
        if not self.dry_run:
            for _ in range(12):
                if not self._port_5355_listening():
                    break
                time.sleep(0.25)
        return changed

    def disable_ipv6_system(self) -> Dict[str, Any]:
        sysctl_file = self.host_path(IPV6_SYSCTL_REL)
        dir_changed = ensure_public_dir(sysctl_file.parent, dry_run=self.dry_run)
        file_changed = (not sysctl_file.is_file()) or (
            sysctl_file.read_text(encoding="utf-8", errors="replace") != IPV6_SYSCTL_CONTENT
        )
        sysctl_applied = True
        if not self.dry_run:
            if file_changed:
                atomic_write(sysctl_file, IPV6_SYSCTL_CONTENT, 0o644)
            elif sysctl_file.is_file() and not sysctl_file.is_symlink() and (sysctl_file.stat().st_mode & 0o644) != 0o644:
                os.chmod(sysctl_file, 0o644)
                file_changed = True
            res = self.runner(
                ["sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv6.conf.default.disable_ipv6=1"],
                check=False,
            )
            sysctl_applied = res.returncode == 0
        ufw_changed = self.ensure_ufw_ipv6_setting(False)
        return {
            "sysctl_file_updated": dir_changed or file_changed,
            "sysctl_applied": sysctl_applied,
            "ufw_ipv6_disabled": ufw_changed,
        }

    def apply(self, *, ssh_only: bool = False) -> Dict[str, Any]:
        carpool = (self.env.get("SURELAY_CARPOOL_ONLY", "false") == "true") and not ssh_only
        ssh_res = self.sync_ssh_ufw_rules(clean_proxy_rules=carpool)
        if not carpool:
            return {"mode": "ssh-allowlist-only", "ssh": ssh_res}

        stopped: List[str] = []
        for svc in ("sing-box", self.env.get("SUBSCRIPTION_SERVICE", "surelay-subscription"), "reality-relay-subscription"):
            if svc not in stopped and self.service_disable_now(svc):
                stopped.append(svc)

        # Remove stale source-firewall persistence when switching an existing proxy host to carpool-only.
        state_dir = self.host_path(self.env.get("RRB_STATE_DIR", "/etc/surelay"))
        source_plan = state_dir / "source-firewall.json"
        if source_plan.is_file() and not self.dry_run:
            self.runner(
                [sys.executable, str(SCRIPT_DIR / "source_firewall.py"), "--remove-persistence", str(source_plan)],
                check=False,
            )
            source_plan.unlink(missing_ok=True)
            (state_dir / "source-guard.json").unlink(missing_ok=True)

        nginx_res = self.cleanup_default_nginx_80()
        llmnr_updated = self.disable_llmnr_5355()
        ipv6_res = self.disable_ipv6_system()
        if not self.dry_run:
            ufw_stat = self.runner(["ufw", "status", "numbered"], check=False).stdout
            if "Status: active" in ufw_stat and (ipv6_res["ufw_ipv6_disabled"] or "(v6)" in ufw_stat):
                self.runner(["ufw", "reload"], check=False)

        qga_active = self.service_active("qemu-guest-agent")
        mmw_active = self.service_active("mmw-agent")
        return {
            "mode": "carpool-only",
            "stopped_services": stopped,
            "ssh": ssh_res,
            "nginx": nginx_res,
            "llmnr_dropin_updated": llmnr_updated,
            "ipv6": ipv6_res,
            "preserved": {
                "qemu_guest_agent_active": qga_active,
                "mmw_agent_active": mmw_active,
            },
        }

    def validate(self) -> Dict[str, Any]:
        carpool = self.env.get("SURELAY_CARPOOL_ONLY", "false") == "true"
        ssh_port = int(self.env["SSH_PORT"])
        networks = parse_ssh_allowlist(self.env.get("SSH_SOURCE_ALLOWLIST", ""), ipv4_only=carpool)
        failures: List[str] = []

        if self.env.get("ENABLE_UFW", "true") == "true" and not self.dry_run:
            ufw_proc = self.runner(["ufw", "status", "numbered"], check=False)
            rules = parse_ufw_numbered(ufw_proc.stdout if ufw_proc.returncode == 0 else "")
            target_pp = f"{ssh_port}/tcp"
            if networks:
                anywhere_ssh = [
                    r
                    for r in rules
                    if r["to_port_proto"] == target_pp
                    and r["action"].startswith("ALLOW")
                    and r["is_anywhere"]
                    and "surelay SSH install session" not in r["comment"]
                ]
                if anywhere_ssh:
                    failures.append(f"已配置 SSH_SOURCE_ALLOWLIST，但 UFW 仍存在 {ssh_port}/tcp Anywhere 放行规则")
                present_nets = {
                    r["from_net"]
                    for r in rules
                    if r["to_port_proto"] == target_pp and r["action"].startswith("ALLOW") and r["from_net"]
                }
                missing_nets = [n for n in networks if n not in present_nets]
                if missing_nets:
                    failures.append(f"UFW 缺少 SSH_SOURCE_ALLOWLIST 放行规则：{', '.join(missing_nets)}")

        if carpool and not self.dry_run:
            if self.service_active("sing-box"):
                failures.append("拼车纯净底座模式下 sing-box 仍在运行")
            sub_svc = self.env.get("SUBSCRIPTION_SERVICE", "surelay-subscription")
            if self.service_active(sub_svc):
                failures.append(f"拼车纯净底座模式下订阅服务 {sub_svc} 仍在运行")

            if not self.is_alpine() and self.host_path("etc/systemd").is_dir():
                resolved_dir = self.host_path(LLMNR_DROPIN_REL).parent
                if resolved_dir.is_dir() and (resolved_dir.stat().st_mode & 0o755) != 0o755:
                    cur_perm = oct(resolved_dir.stat().st_mode & 0o777)
                    failures.append(
                        f"/{LLMNR_DROPIN_REL.parent.as_posix()} 目录权限不足（当前 {cur_perm}），systemd-resolved 无法读取 LLMNR 禁用配置"
                    )

            ss_out = self.runner(["ss", "-H", "-lntup"], check=False).stdout
            for line in ss_out.splitlines():
                cols = line.split()
                local = cols[4] if len(cols) > 4 else (cols[3] if len(cols) > 3 else "")
                if local.rsplit(":", 1)[-1] == "5355":
                    failures.append(f"检测到 5355 (LLMNR) 仍在监听：{local}")
                    break

            ufw_defaults = self.host_path("etc/default/ufw")
            if ufw_defaults.is_file():
                body = ufw_defaults.read_text(encoding="utf-8", errors="replace")
                if not re.search(r"(?m)^[ \t]*IPV6=no[ \t]*$", body):
                    failures.append("/etc/default/ufw 未设置 IPV6=no")

            if not self.host_path(IPV6_SYSCTL_REL).is_file():
                failures.append(f"缺少 IPv6 禁用配置文件：/{IPV6_SYSCTL_REL}")

        if failures:
            raise CarpoolHardeningError("；".join(failures))
        return {
            "ok": True,
            "carpool_only": carpool,
            "ssh_port": ssh_port,
            "ssh_allowlist": networks,
        }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SuRelay 拼车落地机纯净底座硬化与校验")
    parser.add_argument("--config-env", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--apply", action="store_true")
    group.add_argument("--ssh-only", action="store_true")
    group.add_argument("--validate", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--force-ssh-allowlist", action="store_true")
    args = parser.parse_args(argv)

    try:
        env = GEN.defaults(GEN.parse_env_file(args.config_env))
        hardener = CarpoolHardener(
            env,
            dry_run=args.dry_run,
            force_ssh_allowlist=args.force_ssh_allowlist,
        )
        if args.apply or args.ssh_only:
            out = hardener.apply(ssh_only=args.ssh_only)
        else:
            out = hardener.validate()
        print(json.dumps(out, ensure_ascii=False))
        return 0
    except (CarpoolHardeningError, GEN.ConfigError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
