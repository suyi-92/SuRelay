"""Explicit, reversible VPS security actions used by the SuRelay terminal menu."""
from __future__ import annotations
import glob
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import tempfile
from pathlib import Path

from surelay_core import Error, GEN, Snapshot, atomic, port, run
from surelay_terminal import notice
from carpool_hardening import (
    CarpoolHardener,
    CarpoolHardeningError,
    check_ssh_session_covered,
    parse_ssh_allowlist,
    ufw_from_arg,
)

SSH_BEGIN = "# BEGIN SuRelay SSH settings"
SSH_END = "# END SuRelay SSH settings"


def ssh_block(text, values, *, preserve_position=False):
    pattern = re.compile(r"(?ms)^# BEGIN SuRelay SSH settings\n(.*?)^# END SuRelay SSH settings\n?")
    matches = list(pattern.finditer(text))
    if len(matches) > 1 or (SSH_BEGIN in text and not matches):
        raise Error("SuRelay SSH 设置块损坏，请先检查 sshd_config。")
    settings = {}
    if matches:
        for line in matches[0][1].splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, _, value = line.partition(" ")
            settings.setdefault(key, []).append(value)
    settings.update(values)
    body = pattern.sub("", text)
    lines = [SSH_BEGIN]
    for key, entries in settings.items():
        lines.extend(f"{key} {entry}" for entry in entries)
    block = "\n".join([*lines, SSH_END, ""])
    if preserve_position and matches:
        # Port changes must not promote older authentication overrides above
        # the final bootstrap policy which was just validated by ssh-final.
        match = matches[0]
        return text[:match.start()] + block + text[match.end():]
    return block + body


def ssh_files(path, seen=None):
    """Follow actual Include directives; refuse cycles and non-global Includes."""
    seen = set() if seen is None else seen
    path = Path(path)
    if path in seen:
        return []
    seen.add(path)
    files = [path]
    matched = False
    for line in path.read_text().splitlines():
        parts = shlex.split(line, comments=True)
        if not parts:
            continue
        if parts[0].lower() == "match":
            matched = True
        if parts[0].lower() == "include":
            if matched:
                raise Error("SSH 的 Match 块内有 Include，请先手工整理再修改端口。")
            for name in parts[1:]:
                pattern = name if name.startswith("/") else str(Path("/etc/ssh") / name)
                for included in sorted(glob.glob(pattern)):
                    files.extend(ssh_files(Path(included), seen))
    return files


def firewall_rule(ports, protocol, source, family, note):
    pieces = ports.replace("-", ":").split(":")
    if len(pieces) not in {1, 2}:
        raise Error("端口格式为 8080 或 8000:8100。")
    normalized = [port(p) for p in pieces]
    if len(normalized) == 2 and int(normalized[0]) > int(normalized[1]):
        raise Error("端口范围起点不能大于终点。")
    if protocol not in {"tcp", "udp", "both"} or family not in {"4", "6", "both"}:
        raise Error("协议或地址族无效。")
    if not re.fullmatch(r"[\w .-]{1,40}", note):
        raise Error("备注限 1–40 个字母、数字、汉字、空格、点、横线或下划线。")
    sources = []
    if source in {"", "any"}:
        sources = ["0.0.0.0/0", "::/0"] if family == "both" else ["0.0.0.0/0" if family == "4" else "::/0"]
    else:
        network = ipaddress.ip_network(source, strict=False)
        if family != "both" and str(network.version) != family:
            raise Error("来源地址与地址族不匹配。")
        sources = [str(network)]
    return {"port": ":".join(normalized), "protocol": protocol, "sources": sources, "note": note}


def rule_args(rule):
    protocols = ["tcp", "udp"] if rule["protocol"] == "both" else [rule["protocol"]]
    return [["allow", "proto", proto, "from", source, "to", "any", "port", rule["port"],
             "comment", "SuRelay custom " + rule["note"]] for source in rule["sources"] for proto in protocols]


class Security:
    def __init__(self, manager):
        self.m = manager
        self.ssh_config = Path("/etc/ssh/sshd_config")
        self.socket_conf = Path("/etc/systemd/system/ssh.socket.d/surelay.conf")
        legacy_socket = self.socket_conf.with_name("reality-relay-bootstrap.conf")
        if legacy_socket.exists() and not self.socket_conf.exists():
            self.socket_conf = legacy_socket

    def sshd(self):
        return shutil.which("sshd") or "/usr/sbin/sshd"

    def effective(self, *, local_port=None):
        connection = os.environ.get("SSH_CONNECTION", "").split()
        address = local_address = "127.0.0.1"
        current_port = self.m.env["SSH_PORT"]
        if len(connection) == 4:
            try:
                ipaddress.ip_address(connection[0])
                ipaddress.ip_address(connection[2])
                port(connection[1])
                current_port = port(connection[3])
                address, local_address = connection[0], connection[2]
            except (ValueError, Error):
                pass
        selected_port = port(str(local_port)) if local_port is not None else port(str(current_port))
        context = f"user=root,host=localhost,addr={address},laddr={local_address},lport={selected_port}"
        return run([self.sshd(), "-T", "-C", context], capture=True)

    def ssh_service(self):
        if self.m.alpine():
            return "sshd"
        return "ssh" if run(["systemctl", "show", "ssh", "-p", "LoadState", "--value"], capture=True) == "loaded" else "sshd"

    def reload_ssh(self):
        run([self.sshd(), "-t"], capture=True)
        self.m.service(self.ssh_service(), "reload")

    def key_path(self, *, redeploy_handoff=None):
        import pwd
        home = Path(pwd.getpwnam("root").pw_dir)
        expected = {".ssh/authorized_keys", str(home / ".ssh/authorized_keys"), "%h/.ssh/authorized_keys"}
        line = next((s for s in self.effective().splitlines() if s.startswith("authorizedkeysfile ")), "")
        configured = line.split()[1:] if line else []
        if configured and configured[0] in expected:
            return home / ".ssh/authorized_keys"
        # Redeployer supplies a read_handoff()-validated record. A resumed
        # connection on the new port sees its temporary verification file;
        # key maintenance must still address the original persistent file.
        managed_verification = (redeploy_handoff is not None
                                and configured == [str(Path(self.m.env["RRB_STATE_DIR"]) / "redeploy-authorized-keys")]
                                and redeploy_handoff.get("status") == "removed"
                                and Path(redeploy_handoff["project"]).resolve() == self.m.root.resolve()
                                and Path(redeploy_handoff["authorized_keys_path"]).resolve() == (home / ".ssh/authorized_keys").resolve())
        if not managed_verification:
            raise Error("root 使用了自定义 AuthorizedKeysFile；请先检查有效 SSH 配置。")
        return home / ".ssh/authorized_keys"

    def validate_key(self, text):
        if "\n" in text or "\r" in text or not text.strip():
            raise Error("每把公钥必须是一整行。")
        with tempfile.TemporaryDirectory(prefix="surelay-key-") as folder:
            path = Path(folder) / "key"
            atomic(path, text + "\n")
            return run(["ssh-keygen", "-l", "-f", path], capture=True)

    def keys(self):
        path = self.key_path()
        lines = path.read_text().splitlines() if path.exists() else []
        return path, lines, [i for i, line in enumerate(lines) if line.strip() and not line.lstrip().startswith("#")]

    def write_keys(self, lines):
        from surelay_redeploy import ledger_path, record_managed_keys
        path = self.key_path()
        before = path.read_text().splitlines() if path.exists() else []
        active = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
        # Keep at least one valid key even when password access is enabled.
        if not active:
            raise Error("不能删除最后一把 SSH 公钥。")
        for line in active:
            self.validate_key(line)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path.parent, 0o700)
        backup = Snapshot([path, self.m.config, ledger_path(self.m)])
        try:
            atomic(path, "\n".join(lines) + "\n")
            # Existing install falls back to authorized_keys. Removed keys cannot reappear.
            self.m.update({"ADMIN_PUBKEY": "", "ADMIN_PUBKEYS": ""})
            record_managed_keys(self.m, before, lines)
        except BaseException:
            backup.restore()
            self.m.reload()
            raise
        print(f"公钥已保存；备份：{backup.directory}")

    def password(self, enabled, confirm_login):
        if not enabled:
            self.keys()
            if not self.keys()[2]:
                raise Error("没有可用 SSH 公钥。")
            confirm_login()
        backup = Snapshot([self.ssh_config])
        try:
            values = {
                "PermitRootLogin": ["yes" if enabled else "prohibit-password"],
                "PubkeyAuthentication": ["yes"], "PasswordAuthentication": ["yes" if enabled else "no"],
                "AuthenticationMethods": ["any" if enabled else "publickey"],
                "PermitEmptyPasswords": ["no"],
            }
            atomic(self.ssh_config, ssh_block(self.ssh_config.read_text(), values), 0o600)
            self.reload_ssh()
            effective = self.effective()
            if f"passwordauthentication {'yes' if enabled else 'no'}" not in effective:
                raise Error("有效 SSH 策略未达到目标状态。")
        except BaseException:
            backup.restore()
            self.reload_ssh()
            raise
        print("SSH 策略已应用。开启密码认证不会创建密码或解锁 root；重跑完整加固会再次关闭密码认证。")

    def proxy_ports(self):
        return {value for value, _network in self.proxy_transports()}

    def proxy_transports(self):
        # Security-only installs deliberately have no proxy input files or services.
        if self.m.env.get("SURELAY_SECURITY_ONLY") == "true":
            return set()
        ports = set(GEN.transport_ports(self.m.env, self.m.rows()))
        if self.m.env.get("ENABLE_SUBSCRIPTION_SERVER") == "true" and self.m.env.get("SUBSCRIPTION_LISTEN_PORT"):
            ports.add((int(self.m.env["SUBSCRIPTION_LISTEN_PORT"]), "tcp"))
        if self.m.env.get("ENABLE_CUSTOM_DOMAIN") == "true":
            ports.add((int(self.m.env["NGINX_FALLBACK_PORT"]), "tcp"))
        return ports

    def _allow_ssh_port_in_ufw(self, target_port):
        carpool = self.m.env.get("SURELAY_CARPOOL_ONLY", "false") == "true"
        try:
            networks = parse_ssh_allowlist(self.m.env.get("SSH_SOURCE_ALLOWLIST", ""), ipv4_only=carpool)
            check_ssh_session_covered(networks, os.environ.get("SSH_CONNECTION", ""))
        except CarpoolHardeningError as exc:
            raise Error(str(exc)) from exc
        if networks:
            for net in networks:
                run(["ufw", "allow", "proto", "tcp", "from", ufw_from_arg(net), "to", "any",
                     "port", str(target_port), "comment", "surelay SSH allowlist"])
        else:
            run(["ufw", "allow", f"{target_port}/tcp", "comment", "surelay SSH current port"])

    def set_ssh_allowlist(self, raw_value):
        if self.m.env.get("ENABLE_UFW", "true") != "true" or not shutil.which("ufw"):
            raise Error("设置 SSH 来源白名单需要先启用 UFW 防火墙。")
        carpool = self.m.env.get("SURELAY_CARPOOL_ONLY", "false") == "true"
        try:
            networks = parse_ssh_allowlist(raw_value or "", ipv4_only=carpool)
            check_ssh_session_covered(networks, os.environ.get("SSH_CONNECTION", ""))
        except CarpoolHardeningError as exc:
            raise Error(str(exc)) from exc
        normalized = " ".join(networks)
        backup = Snapshot([self.m.config, Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules")])
        try:
            self.m.update({"SSH_SOURCE_ALLOWLIST": normalized})
            CarpoolHardener(self.m.env).apply(ssh_only=True)
            CarpoolHardener(self.m.env).validate()
        except BaseException as exc:
            backup.restore()
            self.m.reload()
            run(["ufw", "reload"], check=False)
            if isinstance(exc, CarpoolHardeningError):
                raise Error(str(exc)) from exc
            raise
        return normalized

    def enable_carpool_only(self, raw_ssh_allowlist=None):
        raw_val = self.m.env.get("SSH_SOURCE_ALLOWLIST", "") if raw_ssh_allowlist is None else raw_ssh_allowlist
        try:
            networks = parse_ssh_allowlist(raw_val or "", ipv4_only=True)
            check_ssh_session_covered(networks, os.environ.get("SSH_CONNECTION", ""))
        except CarpoolHardeningError as exc:
            raise Error(str(exc)) from exc
        normalized = " ".join(networks)
        backup = Snapshot([
            self.m.config,
            Path("/etc/ufw/user.rules"),
            Path("/etc/ufw/user6.rules"),
            Path("/etc/default/ufw"),
        ])
        try:
            self.m.update({
                "SURELAY_CARPOOL_ONLY": "true",
                "SURELAY_SECURITY_ONLY": "true",
                "ENABLE_IPV6_LISTEN": "false",
                "ENABLE_CUSTOM_DOMAIN": "false",
                "ENABLE_SUBSCRIPTION_SERVER": "false",
                "SSH_SOURCE_ALLOWLIST": normalized,
            })
            summary = CarpoolHardener(self.m.env).apply()
            CarpoolHardener(self.m.env).validate()
        except BaseException as exc:
            backup.restore()
            self.m.reload()
            run(["ufw", "reload"], check=False)
            if isinstance(exc, CarpoolHardeningError):
                raise Error(str(exc)) from exc
            raise
        return summary

    def change_ssh_port(self, new, confirm_login, *, stage=False):
        new = port(new)
        current = self.effective()
        old_ports = [port(line.split()[1]) for line in current.splitlines() if line.startswith("port ")]
        socket_active = not self.m.alpine() and self.m.active("ssh.socket")
        if socket_active:
            # Socket activation can listen on a port absent from sshd -T.
            # Read its own metadata before any file/rule mutation or restart.
            old_ports = list(dict.fromkeys([*old_ports, *self.socket_listener_ports()]))
        if new in old_ports and len(old_ports) == 1:
            configured = str(self.m.env["SSH_PORT"])
            if configured == new:
                print("SSH 已使用该端口。")
                return
            self._sync_existing_ssh_port(new, configured)
            return
        if int(new) in self.proxy_ports():
            raise Error("新 SSH 端口与代理或订阅端口冲突。")
        listeners = run(["ss", "-H", "-ltn", "sport", "=", new], capture=True)
        if listeners and new not in old_ports:
            raise Error("新 SSH 端口已被占用。")
        files = ssh_files(self.ssh_config)
        for path in files:
            for line in path.read_text().splitlines():
                # ListenAddress with an explicit port overrides the Port list.
                match = re.match(r"^\s*ListenAddress\s+(\S+)", line, re.I)
                if match and (re.search(r"\]:[0-9]+$", match[1]) or re.match(r"[^:]+:[0-9]+$", match[1])):
                    raise Error("ListenAddress 固定了独立端口，请先整理该配置再迁移 SSH 端口。")
        paths = [*files, self.m.config, self.socket_conf,
                 Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"),
                 Path("/etc/fail2ban/jail.d/zz-surelay.local")]
        backup = Snapshot(paths)
        print(f"SSH 迁移备份：{backup.directory}。验证前保留旧端口。")
        try:
            # Port is multi-valued in OpenSSH; neutralize global provider definitions.
            for path in files:
                lines, in_match = [], False
                for line in path.read_text().splitlines(keepends=True):
                    if re.match(r"^\s*Match\s", line, re.I):
                        in_match = True
                    if not in_match and re.match(r"^\s*Port\s", line, re.I):
                        line = "# SuRelay saved port: " + line
                    lines.append(line)
                atomic(path, "".join(lines), path.stat().st_mode & 0o777)
            both = list(dict.fromkeys([*old_ports, new]))
            if self.m.env.get("ENABLE_UFW", "true") == "true" and shutil.which("ufw"):
                self._allow_ssh_port_in_ufw(new)
            self.set_ssh_ports(both, socket_active)
            effective_ports = {line.split()[1] for line in self.effective().splitlines() if line.startswith("port ")}
            if set(both) != effective_ports:
                raise Error("存在额外端口配置，已停止迁移。")
            self.verify_ssh_listener(new)
            if stage:
                print(f"SSH 验证端口 {new} 已监听；旧端口保留到新窗口公钥登录确认后。")
                return
            confirm_login(new)
            self.set_ssh_ports([new], socket_active)
            self.verify_ssh_listener(new)
            self.m.update({"SSH_PORT": new})
            if (self.m.env["ENABLE_FAIL2BAN"] == "true"
                    and shutil.which("fail2ban-client")
                    and self.m.active("fail2ban")):
                self.fail2ban_settings({"port": new})
        except BaseException:
            backup.restore()
            self.m.reload()
            if socket_active:
                run(["systemctl", "daemon-reload"], check=False)
                self.m.service("ssh.socket", "restart", check=False)
                self.m.service(self.ssh_service(), "restart", check=False)
            self.reload_ssh()
            if shutil.which("fail2ban-client"):
                run(["fail2ban-client", "reload"], check=False)
            if self.m.env.get("ENABLE_UFW", "true") == "true" and shutil.which("ufw"):
                run(["ufw", "reload"], check=False)
            notice("SSH 迁移未完成，已恢复原配置。")
            raise
        # Delete only owned rules for obsolete SSH ports after the new login was verified.
        self._cleanup_owned_ssh_rules(old_ports, new)
        print(f"SSH 端口已改为 {new}；其他软件或手工配置的旧规则未删除。")

    def _sync_existing_ssh_port(self, new, configured):
        """Adopt a port already used by sshd and repair SuRelay metadata."""
        paths = [self.m.config, Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"),
                 Path("/etc/fail2ban/jail.d/zz-surelay.local")]
        backup = Snapshot(paths)
        try:
            if self.m.env.get("ENABLE_UFW", "true") == "true" and shutil.which("ufw"):
                self._allow_ssh_port_in_ufw(new)
            self.m.update({"SSH_PORT": new})
            if (self.m.env["ENABLE_FAIL2BAN"] == "true"
                    and shutil.which("fail2ban-client")
                    and self.m.active("fail2ban")):
                self.fail2ban_settings({"port": new})
        except BaseException:
            backup.restore()
            self.m.reload()
            if shutil.which("fail2ban-client"):
                run(["fail2ban-client", "reload"], check=False)
            if self.m.env.get("ENABLE_UFW", "true") == "true" and shutil.which("ufw"):
                run(["ufw", "reload"], check=False)
            notice("SSH 端口配置同步未完成，已恢复原配置。")
            raise
        self._cleanup_owned_ssh_rules([configured], new)
        print(f"SSH 已在 {new} 监听；已同步 SuRelay 配置和安全规则。")

    def _cleanup_owned_ssh_rules(self, old_ports, new):
        if self.m.env.get("ENABLE_UFW", "true") != "true" or not shutil.which("ufw"):
            return
        old_ports = {str(value) for value in old_ports}
        if os.environ.get("RRB_INSTALL_FLOW") == "true":
            connection = os.environ.get("SSH_CONNECTION", "").split()
            if len(connection) == 4:
                try:
                    client_ip = str(ipaddress.ip_address(connection[0]))
                    connected_port = port(connection[3])
                except (ValueError, Error):
                    client_ip, connected_port = "", ""
                if client_ip and connected_port in old_ports and connected_port != str(new):
                    run(["ufw", "allow", "proto", "tcp", "from", client_ip, "to", "any",
                         "port", connected_port, "comment", "surelay SSH install session"])
        status = run(["ufw", "status", "numbered"], capture=True)
        numbers = []
        for line in status.splitlines():
            if "surelay SSH install session" in line:
                continue
            match = re.match(r"\[\s*(\d+)\]\s+(\d+)/tcp", line)
            if match and match[2] in old_ports and match[2] != new and any(
                    name in line for name in ("surelay SSH", "reality-relay-bootstrap SSH")):
                numbers.append(int(match[1]))
        for number in sorted(numbers, reverse=True):
            run(["ufw", "--force", "delete", str(number)])

    def socket_listener_ports(self):
        value = run(["systemctl", "show", "ssh.socket", "--property=Listen", "--value"], capture=True)
        pattern = r"(\S+)\s+\(Stream\)"
        addresses = re.findall(pattern, value)
        if not addresses or re.sub(pattern, "", value).strip():
            raise Error("无法可靠解析 ssh.socket 当前监听，未修改 SSH。请先检查 systemctl show ssh.socket --property=Listen。")
        result = []
        for address in addresses:
            match = re.fullmatch(r"(?:\[[0-9A-Fa-f:.%]+\]:|[0-9.]+:|\*:)?([0-9]{1,5})", address)
            if not match:
                raise Error("ssh.socket 使用了未支持的监听地址，未修改 SSH。请先整理 socket 配置。")
            result.append(port(match[1]))
        return list(dict.fromkeys(result))

    def set_ssh_ports(self, ports, socket_active):
        atomic(self.ssh_config, ssh_block(self.ssh_config.read_text(), {"Port": ports}, preserve_position=True), 0o600)
        run([self.sshd(), "-t"], capture=True)
        if socket_active:
            atomic(self.socket_conf, "[Socket]\nListenStream=\n" + "".join(f"ListenStream={p}\n" for p in ports), 0o644)
            run(["systemctl", "daemon-reload"])
            self.m.service("ssh.socket", "restart")
            self.m.service(self.ssh_service(), "restart")
        else:
            self.reload_ssh()

    def verify_ssh_listener(self, value):
        import time
        for attempt in range(10):
            result = run(["ss", "-H", "-ltn", "sport", "=", value], capture=True)
            if result:
                return
            time.sleep(1)
        raise Error(f"新 SSH 端口 {value} 没有监听。")

    def custom_rules(self):
        path = Path(self.m.env["RRB_STATE_DIR"]) / "surelay-firewall.json"
        return path, json.loads(path.read_text()) if path.exists() else []

    def edit_rule(self, rule=None, index=None):
        path, rules = self.custom_rules()
        old = rules[index] if index is not None else None
        required = {(int(self.m.env["SSH_PORT"]), "tcp"), *self.proxy_transports()}
        connection = os.environ.get("SSH_CONNECTION", "").split()
        if len(connection) == 4:
            required.add((int(port(connection[3])), "tcp"))
        for selected in (rule, old):
            if not selected:
                continue
            numbers = [int(n) for n in selected["port"].split(":")]
            if any(numbers[0] <= value <= numbers[-1] and selected["protocol"] in {"both", network}
                   for value, network in required):
                transport = "TCP/UDP" if selected["protocol"] == "both" else selected["protocol"].upper()
                raise Error(f"规则覆盖 SSH、代理或订阅所需 {transport} 端口，请通过对应设置调整。")
        if rule:
            if any(r["note"] == rule["note"] for i, r in enumerate(rules) if i != index):
                raise Error("请使用未重复的自定义规则备注。")
            # UFW replaces the comment of an existing equivalent rule. Refuse
            # overlap rather than accidentally taking ownership of another app's rule.
            status = run(["ufw", "status", "numbered"], capture=True)
            # status hides rules when UFW is inactive; show added still lists them.
            added = run(["ufw", "show", "added"], capture=True)
            for line in added.splitlines():
                fields = shlex.split(line)
                if not fields or fields[0] != "ufw":
                    continue
                candidate = fields[fields.index("port") + 1] if "port" in fields else next(
                    (field for field in fields[2:] if re.fullmatch(r"\d+(?::\d+)?(?:/(?:tcp|udp))?", field)), "")
                if not candidate:
                    continue
                if "/" not in candidate and "proto" in fields:
                    candidate += "/" + fields[fields.index("proto") + 1]
                comment = fields[fields.index("comment") + 1] if "comment" in fields else ""
                status += f"\n[0] {candidate} ALLOW IN Anywhere # {comment}"
            lower, *upper = [int(n) for n in rule["port"].split(":")]
            upper = upper[0] if upper else lower
            for line in status.splitlines():
                match = re.match(r"\[\s*\d+\]\s+(\d+)(?::(\d+))?(?:/(tcp|udp))?\b", line)
                if not match:
                    continue
                if old and line.rstrip().endswith("# SuRelay custom " + old["note"]):
                    continue
                lo, hi = int(match[1]), int(match[2] or match[1])
                if lo <= upper and lower <= hi and (not match[3] or rule["protocol"] in {"both", match[3]}):
                    raise Error("已有规则覆盖该端口；为保留其归属，请查看规则或修改对应的自定义规则。")
        backup = Snapshot([path, Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules")])
        try:
            if rule:
                if any(":" in source for source in rule["sources"]):
                    defaults = Path("/etc/default/ufw").read_text()
                    if not re.search(r"(?m)^IPV6=yes\s*$", defaults):
                        raise Error("UFW 尚未启用 IPv6 规则支持，请先启用 IPv6 支持或选择 IPv4。")
                for args in rule_args(rule):
                    run(["ufw", *args])
            if index is not None:
                # Add replacement first; shared rules are never removed.
                others = [r for i, r in enumerate(rules) if i != index] + ([rule] if rule else [])
                for args in rule_args(old):
                    if not any(args[:-2] == other_args[:-2] for other in others for other_args in rule_args(other)):
                        run(["ufw", "--force", "delete", *args])
                del rules[index]
            if rule:
                rules.append(rule)
            atomic(path, json.dumps(rules, ensure_ascii=False, indent=2))
        except BaseException:
            backup.restore()
            run(["ufw", "reload"], check=False)
            raise
        print("本机防火墙规则已更新；云安全组和服务监听请分别检查。")

    def enable_firewall(self):
        # Existing installer opens configured SSH; additionally preserve actual session port.
        connection = os.environ.get("SSH_CONNECTION", "").split()
        if len(connection) == 4 and connection[3] != self.m.env["SSH_PORT"]:
            raise Error("当前 SSH 会话端口与配置不同，请先同步 SSH 端口设置再启用防火墙。")
        effective_ports = {line.split()[1] for line in self.effective().splitlines() if line.startswith("port ")}
        if self.m.env["SSH_PORT"] not in effective_ports:
            raise Error("配置中的 SSH 端口尚未生效，请先核对有效 SSH 配置。")
        backup = Snapshot([self.m.config])
        try:
            self.m.update({"ENABLE_UFW": "true"})
            self.m.phase("firewall", RRB_SKIP_PACKAGE_INSTALL="false")
        except BaseException:
            backup.restore()
            self.m.reload()
            raise

    def fail2ban_settings(self, values):
        allowed = {"enabled", "ignoreip", "bantime", "findtime", "maxretry", "port"}
        if set(values) - allowed:
            raise Error("不支持的 fail2ban 参数。")
        for key, value in values.items():
            if key == "enabled" and value not in {"true", "false"}:
                raise Error("enabled 值无效。")
            if key in {"bantime", "findtime", "maxretry"} and (not str(value).isdigit() or int(value) < 1):
                raise Error("封禁时间、窗口和次数必须为正整数（时间单位为秒）。")
            if key == "port":
                port(value)
            if key == "ignoreip":
                for network in value.split():
                    ipaddress.ip_network(network, strict=False)
        path = Path("/etc/fail2ban/jail.d/zz-surelay.local")
        settings = {}
        if path.exists():
            for line in path.read_text().splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    settings[key.strip()] = value.strip()
        settings.update(values)
        backup = Snapshot([path, self.m.config])
        try:
            atomic(path, "# Managed by SuRelay.\n[sshd]\n" +
                   "".join(f"{key} = {value}\n" for key, value in settings.items()), 0o600)
            run(["fail2ban-client", "-t"], capture=True)
            run(["fail2ban-client", "reload"], capture=True)
            if "enabled" in values:
                self.m.update({"ENABLE_FAIL2BAN": values["enabled"]})
        except BaseException:
            backup.restore()
            self.m.reload()
            run(["fail2ban-client", "reload"], check=False)
            raise
        print("SSH 登录防护设置已保存。")
