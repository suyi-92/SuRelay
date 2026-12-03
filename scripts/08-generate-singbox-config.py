#!/usr/bin/env python3
"""
Generate /etc/sing-box/config.json from config.env and home-proxies.csv.

Security notes:
- VLESS + Reality remains available alongside optional authenticated protocols.
- This script never prints VLESS UUID, Reality private key, or home proxy passwords.
- CSV is parsed with Python's csv module, so quoted commas are supported.
"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import hmac
import ipaddress
import inspect
import importlib.util
import json
import os
import re
import shlex
import socket
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

TAG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
CUSTOM_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SHORT_ID_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")
REQUIRED_COLUMNS = {
    "tag",
    "listen_port",
    "type",
    "server",
    "server_port",
    "username",
    "password",
    "network",
}
REQUIRED_UPSTREAM_COLUMNS = {
    "tag",
    "listen_port",
    "node_url",
}
HOME_PROXY_TYPES = {"socks5", "socks", "http"}
UPSTREAM_SCHEMES = {"vless"}

SUBSCRIPTION_TARGETS = {"ClashMeta"}
EXTRA_PROTOCOLS = (
    ("hysteria2", "ENABLE_HY2", "HY2_PORT", ("udp",)),
    ("socks5", "ENABLE_SOCKS5", "SOCKS5_PORT", ("tcp",)),
    ("ss", "ENABLE_SHADOWSOCKS", "SHADOWSOCKS_PORT", ("tcp", "udp")),
    ("http", "ENABLE_HTTP", "HTTP_PORT", ("tcp",)),
)
SHADOWSOCKS_METHODS = {"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}

_policy_spec = importlib.util.spec_from_file_location("surelay_source_policy", Path(__file__).with_name("source_policy.py"))
SOURCE_POLICY = importlib.util.module_from_spec(_policy_spec)
_policy_spec.loader.exec_module(SOURCE_POLICY)

# Cloudflare's published HTTP proxy networks, verified 2026-11-25.
# https://www.cloudflare.com/ips/ (ips-v4 and ips-v6)
# Inspect every DNS answer and pin the selected address: checking a hostname
# alone would let aliases or a later DNS change restore the open fallback.
CLOUDFLARE_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32",
    "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
))


class ConfigError(SystemExit):
    pass


def project_dir() -> Path:
    return Path(__file__).resolve().parents[1]


def parse_env_file(path: Path) -> Dict[str, str]:
    if not path.exists():
        raise ConfigError(f"找不到配置文件：{path}")
    env: Dict[str, str] = {}
    lines = iter(path.read_text(encoding="utf-8").splitlines())
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        if value:
            while True:
                try:
                    if key in {"ADMIN_PUBKEY", "ADMIN_PUBKEYS"} and value.startswith("$'"):
                        quoted = re.match(r"\$'((?:\\.|[^'])*)'", value, re.S)
                        if quoted is None:
                            raise ValueError("Unclosed legacy key quote")
                        # Legacy printf %q uses ANSI quoting for multiline keys.
                        decoded = re.sub(r"\\([nrt\\'])", lambda match: {
                            "n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'"}[match[1]], quoted[1])
                    else:
                        # Read only the assignment's value: a trailing comment
                        # may contain unmatched quotes, and # inside a bare
                        # password is literal shell data rather than a comment.
                        lexer = shlex.shlex(value, posix=True)
                        lexer.whitespace_split = True
                        lexer.commenters = ""
                        token = lexer.get_token()
                        decoded = "" if value.startswith("#") or token is None else token
                    break
                except ValueError as exc:
                    continuation = next(lines, None)
                    if continuation is None:
                        raise ConfigError(f"{key} 存在未闭合引号；停止读取不完整配置。") from exc
                    value += "\n" + continuation
            env[key] = decoded
        else:
            env[key] = ""
    return env


def defaults(env: Dict[str, str]) -> Dict[str, str]:
    merged = dict(env)
    legacy_state = "/etc/reality-relay-bootstrap"
    state_dir = merged.get("RRB_STATE_DIR") or (
        legacy_state if Path(legacy_state).is_dir() and not Path("/etc/surelay").exists() else "/etc/surelay")
    d = {
        "SERVER_ALIAS": "my-vps",
        "SERVER_IP": "",
        "SERVER_IP_IPV4": "",
        "SERVER_IP_IPV6": "",
        "SSH_PORT": "22",
        "INITIAL_USER": "root",
        "ADMIN_USER": "root",
        "ADMIN_PUBKEY": "",
        "ADMIN_PUBKEYS": "",
        "ENABLE_SFTP_USER": "false",
        "SFTP_USER": "sftpuser",
        "USE_233BOY_INSTALLER": "false",
        "INSTALL_SINGBOX_METHOD": "auto",
        "PROXY_PROTOCOL": "vless-reality",
        "PROXY_IP_VERSION": "ipv4",
        "MODE_443": "direct",
        "DIRECT_PORT": "443",
        "HOME_PORT_START": "51043",
        "HOME_PORT_END": "65535",
        "ENABLE_UFW": "true",
        "ENABLE_FAIL2BAN": "true",
        "ENABLE_IPV6_LISTEN": "false",
        "SURELAY_SECURITY_ONLY": "true" if merged.get("SURELAY_CARPOOL_ONLY", "").lower() == "true" else "false",
        "SURELAY_CARPOOL_ONLY": "false",
        "SSH_SOURCE_ALLOWLIST": "",
        "CSV_PATH": "./home-proxies.csv",
        "UPSTREAM_NODES_PATH": "./upstream-nodes.txt",
        "RRB_STATE_DIR": state_dir,
        "ENABLE_CUSTOM_DOMAIN": "false",
        "CUSTOM_DOMAIN": "",
        "CUSTOM_DOMAIN_PROVIDER": "cloudflare",
        "LE_EMAIL": "",
        "LE_STAGING": "false",
        "CLOUDFLARE_API_TOKEN": "",
        "CLOUDFLARE_API_TOKEN_FILE": f"{state_dir}/cloudflare.ini",
        "CLOUDFLARE_ZONE_NAME": "",
        "CLOUDFLARE_ACCOUNT_ID": "",
        "CLOUDFLARE_CREATE_ZONE": "false",
        "CLOUDFLARE_ENSURE_DNS_RECORDS": "true",
        "CLOUDFLARE_DNS_OVERWRITE_EXISTING": "true",
        "CLOUDFLARE_REQUIRE_ACTIVE_ZONE": "true",
        "CLOUDFLARE_DNS_TTL": "1",
        "CLOUDFLARE_DNS_PROPAGATION_SECONDS": "20",
        "NGINX_FALLBACK_HOST": "127.0.0.1",
        "NGINX_FALLBACK_PORT": "8443",
        "NGINX_FALLBACK_ROOT": "/var/www/reality-fallback" if Path("/var/www/reality-fallback").is_dir() and not Path("/var/www/surelay-fallback").exists() else "/var/www/surelay-fallback",
        "NGINX_FALLBACK_CONF": "auto",
        "SINGBOX_CONFIG_PATH": "/etc/sing-box/config.json",
        "VLESS_UUID_PATH": f"{state_dir}/vless-uuid.txt",
        "VLESS_FLOW": "xtls-rprx-vision",
        "REALITY_PRIVATE_KEY_PATH": f"{state_dir}/reality-private.key",
        "REALITY_PUBLIC_KEY_PATH": f"{state_dir}/reality-public.key",
        "REALITY_SHORT_ID_PATH": f"{state_dir}/reality-short-id.txt",
        "REALITY_SERVER_NAME": "www.microsoft.com",
        "REALITY_HANDSHAKE_SERVER": "www.microsoft.com",
        "REALITY_HANDSHAKE_PORT": "443",
        "REALITY_MAX_TIME_DIFFERENCE": "1m",
        "CLIENT_FINGERPRINT": "chrome",
        "CLIENT_UDP": "true",
        "CLIENT_ALPN": "h2,http/1.1",
        "ENABLE_HY2": "false",
        "HY2_PORT": "54443",
        "HY2_PASSWORD": "",
        "HY2_CERT_PATH": "",
        "HY2_KEY_PATH": "",
        "HY2_SERVER_NAME": "",
        "HY2_INSECURE": "false",
        "ENABLE_SOCKS5": "false",
        "SOCKS5_PORT": "51080",
        "ENABLE_HTTP": "false",
        "HTTP_PORT": "58080",
        "PROXY_USERNAME": "surelay",
        "PROXY_PASSWORD": "",
        "PROXY_SOURCE_ALLOWLIST": "",
        "WEB_SOURCE_ALLOWLIST": "",
        "TCP_PUBLIC_PORT_MAP": "",
        "ENABLE_SHADOWSOCKS": "false",
        "SHADOWSOCKS_PORT": "58388",
        "SHADOWSOCKS_METHOD": "aes-128-gcm",
        "SHADOWSOCKS_PASSWORD": "",
        "CLASH_MIXED_PORT": "7890",
        "ENABLE_SUBSCRIPTION_SERVER": "true",
        "SUBSCRIPTION_PORT": "",
        "SUBSCRIPTION_INTERNAL_PORT": "51040",
        "SUBSCRIPTION_LISTEN_PORT": "",
        "SUBSCRIPTION_DIR": f"{state_dir}/subscription",
        "RESET_PROXY_KEYS": "false",
        "SUBSCRIPTION_TARGET": "ClashMeta",
        "SUBSCRIPTION_BASE_URL": "",
    }
    for k, v in d.items():
        merged.setdefault(k, v)
    if merged.get("MODE_443", "direct") != "direct":
        print(f"WARN: MODE_443={merged.get('MODE_443')} 已废弃；当前固定按 direct 处理。", file=sys.stderr)
        merged["MODE_443"] = "direct"
    server_ip = merged.get("SERVER_IP", "")
    if server_ip and ":" in server_ip and not merged.get("SERVER_IP_IPV6"):
        merged["SERVER_IP_IPV6"] = server_ip
    elif server_ip and ":" not in server_ip and not merged.get("SERVER_IP_IPV4"):
        merged["SERVER_IP_IPV4"] = server_ip
    if not merged.get("SERVER_IP"):
        merged["SERVER_IP"] = merged.get("SERVER_IP_IPV4") or merged.get("SERVER_IP_IPV6") or ""
    if merged.get("ADMIN_USER", "root") != "root":
        print(f"WARN: ADMIN_USER={merged.get('ADMIN_USER')} 已废弃；当前统一使用 root。", file=sys.stderr)
        merged["ADMIN_USER"] = "root"

    merged["SUBSCRIPTION_TARGET"] = normalize_subscription_target(merged.get("SUBSCRIPTION_TARGET", "ClashMeta"))
    apply_custom_domain_defaults(merged)
    apply_subscription_defaults(merged)
    if custom_domain_enabled(merged) and merged.get("CUSTOM_DOMAIN", ""):
        domain = merged["CUSTOM_DOMAIN"]
        for key, value in {
            "HY2_SERVER_NAME": domain,
            "HY2_CERT_PATH": f"/etc/letsencrypt/live/{domain}/fullchain.pem",
            "HY2_KEY_PATH": f"/etc/letsencrypt/live/{domain}/privkey.pem",
        }.items():
            if not merged.get(key):
                merged[key] = value

    for default_state_dir in ("/etc/surelay", legacy_state):
        default_paths = {
            "VLESS_UUID_PATH": "vless-uuid.txt",
            "REALITY_PRIVATE_KEY_PATH": "reality-private.key",
            "REALITY_PUBLIC_KEY_PATH": "reality-public.key",
            "REALITY_SHORT_ID_PATH": "reality-short-id.txt",
            "CLOUDFLARE_API_TOKEN_FILE": "cloudflare.ini",
        }
        for key, filename in default_paths.items():
            if merged.get(key) == f"{default_state_dir}/{filename}":
                merged[key] = f"{merged['RRB_STATE_DIR']}/{filename}"
    legacy_service = "reality-relay-subscription"
    merged["SUBSCRIPTION_SERVICE"] = "surelay-subscription"
    if any(Path(p.format(legacy_service)).exists() for p in (
            "/etc/systemd/system/{}.service", "/etc/init.d/{}")):
        merged["SUBSCRIPTION_SERVICE"] = legacy_service
    return merged


def custom_domain_enabled(env: Dict[str, str]) -> bool:
    return env.get("ENABLE_CUSTOM_DOMAIN", "false").lower() == "true"


def validate_source_policy(env: Dict[str, str], rows=None) -> None:
    try:
        SOURCE_POLICY.validate_source_policy(env, rows)
    except SOURCE_POLICY.SourcePolicyError as exc:
        raise ConfigError(str(exc)) from exc


def check_source_firewall(env: Dict[str, str], config=None, *, subscription_only=False) -> None:
    try:
        plan = SOURCE_POLICY.source_policy_plan(env, config={"inbounds": []} if subscription_only else config)
        if not plan["entries"] and not subscription_only:
            return
        # Installed metadata records the entire kernel chain; a single service
        # may need only a subset, but must not start against a stale whitelist.
        sys.path.insert(0, str(Path(__file__).parent))
        import source_guard
        payload = json.loads((Path(env["RRB_STATE_DIR"]) / "source-guard.json").read_text(encoding="utf-8"))
        source_guard.check(payload, "subscription" if subscription_only else "sing-box", config=config, env=env)
    except (ValueError, OSError, RuntimeError, KeyError, TypeError, AttributeError) as exc:
        raise ConfigError(f"来源防火墙尚未生效，拒绝启动公网入口：{exc}") from exc


def checked_handshake_address(value: str):
    address = ipaddress.ip_address(value)
    candidates = [address]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            address = address.ipv4_mapped
            candidates.append(address)
        elif address in ipaddress.ip_network("64:ff9b::/96"):
            # DNS64 can synthesize a CF IPv4 destination on IPv6-only hosts.
            candidates.append(ipaddress.IPv4Address(int(address) & 0xffffffff))
        elif address in ipaddress.ip_network("64:ff9b:1::/48"):
            raise ConfigError("Reality 握手目标使用本地 NAT64 前缀，无法确认实际 IPv4 目标；请使用本机 Nginx 或直接 IP 地址。")
        if isinstance(address, ipaddress.IPv6Address):
            if address.sixtofour is not None:
                candidates.append(address.sixtofour)
            if address.teredo is not None:
                candidates.extend(address.teredo)
    if any(candidate in network for candidate in candidates for network in CLOUDFLARE_NETWORKS):
        raise ConfigError(f"Reality 握手目标 {value} 属于 Cloudflare 网段；拒绝生成可能被借用的开放回落。请使用本机 Nginx 或非 Cloudflare 目标。")
    return address


def validate_reality_handshake(env: Dict[str, str]) -> None:
    if custom_domain_enabled(env):
        if env["NGINX_FALLBACK_HOST"] != "127.0.0.1":
            raise ConfigError("启用自有域名时 NGINX_FALLBACK_HOST 必须为 127.0.0.1，禁止外部地址、域名和通配监听。")
        if env["REALITY_HANDSHAKE_SERVER"] != "127.0.0.1":
            raise ConfigError("启用自有域名时 REALITY_HANDSHAKE_SERVER 必须为 127.0.0.1。")
        if env["REALITY_HANDSHAKE_PORT"] != env["NGINX_FALLBACK_PORT"]:
            raise ConfigError("启用自有域名时 REALITY_HANDSHAKE_PORT 必须等于 NGINX_FALLBACK_PORT")
    server = env["REALITY_HANDSHAKE_SERVER"]
    try:
        ipaddress.ip_address(server)
    except ValueError:
        if not DOMAIN_RE.fullmatch(server):
            raise ConfigError(f"REALITY_HANDSHAKE_SERVER 不合法：{server}")
    else:
        checked_handshake_address(server)


def resolve_reality_handshake_server(env: Dict[str, str]) -> str:
    """Return a checked numeric endpoint, never a hostname resolved at runtime."""
    validate_reality_handshake(env)
    server = env["REALITY_HANDSHAKE_SERVER"]
    try:
        ipaddress.ip_address(server)
    except ValueError:
        pass
    else:
        return str(checked_handshake_address(server))
    try:
        answers = socket.getaddrinfo(server, as_port(env, "REALITY_HANDSHAKE_PORT"), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConfigError(f"无法解析 Reality 握手目标 {server}；未完成 Cloudflare 检查，停止生成配置：{exc}") from exc
    addresses = []
    for family, _, _, _, endpoint in answers:
        if family not in {socket.AF_INET, socket.AF_INET6}:
            continue
        try:
            address = checked_handshake_address(endpoint[0])
        except ValueError as exc:
            raise ConfigError(f"Reality 握手目标 {server} 返回了无效 IP 地址；停止生成配置。") from exc
        if address not in addresses:
            addresses.append(address)
    # Check all answers before selecting a family, including answers that the
    # current IP policy would not use. No unchecked DNS name reaches sing-box.
    policy = env["PROXY_IP_VERSION"]
    versions = {"ipv4": (4,), "ipv6": (6,), "dual": (4, 6)}[policy]
    for version in versions:
        for address in addresses:
            if address.version == version:
                return str(address)
    raise ConfigError(f"Reality 握手目标 {server} 没有符合 PROXY_IP_VERSION={policy} 的地址；停止生成配置。")


def check_generated_reality_handshakes(config: Dict[str, Any], env: Dict[str, str]) -> None:
    """Check the actual JSON before starting a service, without resolving DNS."""
    for inbound in config.get("inbounds", []):
        reality = inbound.get("tls", {}).get("reality", {})
        if not reality.get("enabled"):
            continue
        handshake = reality.get("handshake", {})
        server = handshake.get("server", "")
        try:
            ipaddress.ip_address(server)
        except ValueError as exc:
            raise ConfigError("现有 Reality 握手目标尚未固定为经过检查的 IP；请重新生成并应用 sing-box 配置后再启动。") from exc
        checked_handshake_address(server)
        if custom_domain_enabled(env) and (
                server != "127.0.0.1" or handshake.get("server_port") != as_port(env, "NGINX_FALLBACK_PORT")):
            raise ConfigError("现有 Reality 配置未回落到本机 Nginx；请重新生成并应用 sing-box 配置后再启动。")


def export_reality_auditor() -> str:
    """Embed the same numeric-IP policy in renewal hooks, without checkout paths."""
    networks = tuple(str(network) for network in CLOUDFLARE_NETWORKS)
    return "\n".join((
        "from __future__ import annotations",
        "import ipaddress, json, sys",
        "from pathlib import Path",
        "class ConfigError(SystemExit): pass",
        f"CLOUDFLARE_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in {networks!r})",
        inspect.getsource(custom_domain_enabled),
        inspect.getsource(as_port),
        inspect.getsource(checked_handshake_address),
        inspect.getsource(check_generated_reality_handshakes),
        "try:",
        "    check_generated_reality_handshakes(json.loads(Path(sys.argv[1]).read_text(encoding='utf-8')), {})",
        "except (OSError, ValueError, TypeError, AttributeError, ConfigError) as exc:",
        "    raise SystemExit(f'Reality 回落检查失败，未重启 sing-box：{exc}')",
    ))


def apply_custom_domain_defaults(env: Dict[str, str]) -> None:
    if not custom_domain_enabled(env):
        return
    domain = env.get("CUSTOM_DOMAIN", "").strip()
    if not domain:
        return
    if env.get("REALITY_SERVER_NAME", "") in {"", "www.microsoft.com"}:
        env["REALITY_SERVER_NAME"] = domain
    if env.get("REALITY_HANDSHAKE_SERVER", "") in {"", "www.microsoft.com"}:
        env["REALITY_HANDSHAKE_SERVER"] = env.get("NGINX_FALLBACK_HOST", "127.0.0.1")
    if env.get("REALITY_HANDSHAKE_PORT", "") in {"", "443"}:
        env["REALITY_HANDSHAKE_PORT"] = env.get("NGINX_FALLBACK_PORT", "8443")
    if env.get("ENABLE_SUBSCRIPTION_SERVER", "true").lower() == "true" and not env.get("SUBSCRIPTION_BASE_URL", ""):
        env["SUBSCRIPTION_BASE_URL"] = f"https://{domain}"
        if env["DIRECT_PORT"] != "443":
            env["SUBSCRIPTION_BASE_URL"] += f":{env['DIRECT_PORT']}"
    if not env.get("CLOUDFLARE_ZONE_NAME", "").strip():
        env["CLOUDFLARE_ZONE_NAME"] = infer_cloudflare_zone_name(domain)


def apply_subscription_defaults(env: Dict[str, str]) -> None:
    if env.get("ENABLE_SUBSCRIPTION_SERVER", "true").lower() != "true":
        return

    if custom_domain_enabled(env):
        env["SUBSCRIPTION_LISTEN_PORT"] = env.get("SUBSCRIPTION_PORT", "").strip() or env["SUBSCRIPTION_INTERNAL_PORT"]
    else:
        if not env.get("SUBSCRIPTION_PORT", "").strip():
            env["SUBSCRIPTION_PORT"] = env["SUBSCRIPTION_INTERNAL_PORT"]
        env["SUBSCRIPTION_LISTEN_PORT"] = env["SUBSCRIPTION_PORT"]


def infer_cloudflare_zone_name(domain: str) -> str:
    labels = [part for part in domain.strip(".").split(".") if part]
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return domain


def normalize_subscription_target(value: str) -> str:
    compact = re.sub(r"[\s_-]+", "", (value or "ClashMeta").lower())
    aliases = {
        "mihomo": "ClashMeta",
        "clash": "ClashMeta",
        "clashmeta": "ClashMeta",
        "vless": "ClashMeta",
        "vlessreality": "ClashMeta",
        "reality": "ClashMeta",
        "v2ray": "ClashMeta",
        "v2rayn": "ClashMeta",
        "v2rayng": "ClashMeta",
        "qx": "ClashMeta",
        "quanx": "ClashMeta",
        "quantumult": "ClashMeta",
        "quantumultx": "ClashMeta",
        "shadowrocket": "ClashMeta",
    }
    target = aliases.get(compact, compact)
    if target not in SUBSCRIPTION_TARGETS:
        raise ConfigError(f"SUBSCRIPTION_TARGET 不支持：{value}")
    if compact not in {"", "mihomo", "clash", "clashmeta"}:
        print(f"WARN: SUBSCRIPTION_TARGET={value} 已废弃；当前只生成 ClashMeta/Mihomo 订阅。", file=sys.stderr)
    return target


def as_bool(env: Dict[str, str], key: str) -> bool:
    value = env.get(key, "").lower()
    if value not in {"true", "false"}:
        raise ConfigError(f"{key} 必须是 true 或 false，当前：{env.get(key)}")
    return value == "true"


def as_port(env: Dict[str, str], key: str) -> int:
    value = env.get(key, "")
    if not value.isdigit():
        raise ConfigError(f"{key} 必须是数字端口，当前：{value}")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ConfigError(f"{key} 超出端口范围 1-65535：{port}")
    return port


def as_nonnegative_int(env: Dict[str, str], key: str) -> int:
    value = env.get(key, "")
    if not value.isdigit():
        raise ConfigError(f"{key} 必须是非负整数，当前：{value}")
    return int(value)


def resolve_path(env: Dict[str, str], key: str, base: Path) -> Path:
    value = env[key]
    p = Path(value)
    if not p.is_absolute():
        p = base / value.lstrip("./")
    return p


def is_posix_absolute(value: str) -> bool:
    return value.startswith("/")


def validate_env(env: Dict[str, str]) -> None:
    as_port(env, "SSH_PORT")
    direct_port = as_port(env, "DIRECT_PORT")
    if env.get("SURELAY_SECURITY_ONLY", "false") not in {"true", "false"}:
        raise ConfigError("SURELAY_SECURITY_ONLY 必须是 true 或 false")
    if env.get("SURELAY_CARPOOL_ONLY", "false") not in {"true", "false"}:
        raise ConfigError("SURELAY_CARPOOL_ONLY 必须是 true 或 false")
    if env.get("SURELAY_CARPOOL_ONLY") == "true":
        if env.get("SURELAY_SECURITY_ONLY") != "true":
            raise ConfigError("SURELAY_CARPOOL_ONLY=true 时必须同时保持 SURELAY_SECURITY_ONLY=true")
        if env.get("ENABLE_IPV6_LISTEN") == "true":
            raise ConfigError("SURELAY_CARPOOL_ONLY=true 时必须保持 ENABLE_IPV6_LISTEN=false")
    if direct_port == as_port(env, "SSH_PORT") and env.get("SURELAY_SECURITY_ONLY") != "true":
        raise ConfigError("DIRECT_PORT 不能与 SSH_PORT 相同")
    start = as_port(env, "HOME_PORT_START")
    end = as_port(env, "HOME_PORT_END")
    as_port(env, "REALITY_HANDSHAKE_PORT")
    as_port(env, "SUBSCRIPTION_INTERNAL_PORT")
    if env.get("SUBSCRIPTION_PORT", "").strip():
        as_port(env, "SUBSCRIPTION_PORT")
    subscription_listen_port = None
    if env.get("ENABLE_SUBSCRIPTION_SERVER", "true") == "true":
        subscription_listen_port = as_port(env, "SUBSCRIPTION_LISTEN_PORT")
    fallback_port = as_port(env, "NGINX_FALLBACK_PORT")
    dns_ttl = as_nonnegative_int(env, "CLOUDFLARE_DNS_TTL")
    as_nonnegative_int(env, "CLOUDFLARE_DNS_PROPAGATION_SECONDS")
    if start > end:
        raise ConfigError("HOME_PORT_START 不能大于 HOME_PORT_END")
    if env["PROXY_PROTOCOL"] != "vless-reality":
        raise ConfigError("PROXY_PROTOCOL 当前只支持 vless-reality")
    if env["PROXY_IP_VERSION"] not in {"ipv4", "ipv6", "dual"}:
        raise ConfigError("PROXY_IP_VERSION 只能是 ipv4、ipv6 或 dual")
    if env["MODE_443"] != "direct":
        raise ConfigError("MODE_443 当前只支持 direct")
    if not env["SERVER_ALIAS"].strip():
        raise ConfigError("SERVER_ALIAS 不能为空；它会作为 443 节点名称")
    if env["INSTALL_SINGBOX_METHOD"] not in {"auto", "apt", "release", "233boy"}:
        raise ConfigError("INSTALL_SINGBOX_METHOD 只能是 auto、apt、release 或 233boy")
    if env.get("VLESS_FLOW", "") not in {"", "xtls-rprx-vision"}:
        raise ConfigError("VLESS_FLOW 目前建议为空或 xtls-rprx-vision")
    if not DOMAIN_RE.fullmatch(env["REALITY_SERVER_NAME"]):
        raise ConfigError(f"REALITY_SERVER_NAME 不合法：{env['REALITY_SERVER_NAME']}")
    validate_reality_handshake(env)
    for key in [
        "ENABLE_SFTP_USER",
        "USE_233BOY_INSTALLER",
        "ENABLE_UFW",
        "ENABLE_FAIL2BAN",
        "ENABLE_IPV6_LISTEN",
        "ENABLE_CUSTOM_DOMAIN",
        "LE_STAGING",
        "CLOUDFLARE_CREATE_ZONE",
        "CLOUDFLARE_ENSURE_DNS_RECORDS",
        "CLOUDFLARE_DNS_OVERWRITE_EXISTING",
        "CLOUDFLARE_REQUIRE_ACTIVE_ZONE",
        "CLIENT_UDP",
        "ENABLE_SUBSCRIPTION_SERVER",
        "RESET_PROXY_KEYS",
    ]:
        as_bool(env, key)
    normalize_subscription_target(env.get("SUBSCRIPTION_TARGET", "ClashMeta"))
    if env["CUSTOM_DOMAIN_PROVIDER"] != "cloudflare":
        raise ConfigError("CUSTOM_DOMAIN_PROVIDER 当前只支持 cloudflare")
    for key in ["CLOUDFLARE_API_TOKEN_FILE", "NGINX_FALLBACK_ROOT", "NGINX_FALLBACK_CONF"]:
        if key == "NGINX_FALLBACK_CONF" and env[key] == "auto":
            continue
        if not is_posix_absolute(env[key]):
            raise ConfigError(f"{key} 必须是绝对路径")
    if env["ENABLE_SUBSCRIPTION_SERVER"] == "true":
        assert subscription_listen_port is not None
        if subscription_listen_port in {as_port(env, "SSH_PORT"), direct_port}:
            raise ConfigError("SUBSCRIPTION_LISTEN_PORT 不能与 SSH_PORT 或 DIRECT_PORT 相同")
    if custom_domain_enabled(env):
        domain = env.get("CUSTOM_DOMAIN", "").strip()
        if not domain:
            raise ConfigError("ENABLE_CUSTOM_DOMAIN=true 时 CUSTOM_DOMAIN 不能为空")
        if not CUSTOM_DOMAIN_RE.match(domain) or "." not in domain or ".." in domain:
            raise ConfigError(f"CUSTOM_DOMAIN 不合法：{domain}")
        zone_name = env.get("CLOUDFLARE_ZONE_NAME", "").strip()
        if not zone_name:
            raise ConfigError("ENABLE_CUSTOM_DOMAIN=true 时 CLOUDFLARE_ZONE_NAME 不能为空")
        if not CUSTOM_DOMAIN_RE.match(zone_name) or "." not in zone_name or ".." in zone_name:
            raise ConfigError(f"CLOUDFLARE_ZONE_NAME 不合法：{zone_name}")
        if dns_ttl not in {1} and dns_ttl < 60:
            raise ConfigError("CLOUDFLARE_DNS_TTL 必须为 1（自动）或 >=60")
        if env["CLOUDFLARE_CREATE_ZONE"] == "true" and not env.get("CLOUDFLARE_ACCOUNT_ID", "").strip():
            raise ConfigError("CLOUDFLARE_CREATE_ZONE=true 时 CLOUDFLARE_ACCOUNT_ID 不能为空")
        if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", env.get("LE_EMAIL", "")):
            raise ConfigError("ENABLE_CUSTOM_DOMAIN=true 时 LE_EMAIL 必须是有效邮箱")
        occupied_ports = {direct_port, as_port(env, "SSH_PORT")}
        if subscription_listen_port is not None:
            occupied_ports.add(subscription_listen_port)
        if fallback_port in occupied_ports:
            raise ConfigError("NGINX_FALLBACK_PORT 不能与 DIRECT_PORT、SSH_PORT 或 SUBSCRIPTION_LISTEN_PORT 相同")
        if env["REALITY_SERVER_NAME"] != domain:
            raise ConfigError("启用自有域名时 REALITY_SERVER_NAME 必须等于 CUSTOM_DOMAIN")
        if env["REALITY_HANDSHAKE_SERVER"] != env["NGINX_FALLBACK_HOST"]:
            raise ConfigError("启用自有域名时 REALITY_HANDSHAKE_SERVER 必须等于 NGINX_FALLBACK_HOST")
        if env["REALITY_HANDSHAKE_PORT"] != env["NGINX_FALLBACK_PORT"]:
            raise ConfigError("启用自有域名时 REALITY_HANDSHAKE_PORT 必须等于 NGINX_FALLBACK_PORT")
    validate_protocols(env)
    validate_source_policy(env)


def protocol_endpoints(env: Dict[str, str]) -> List[Dict[str, Any]]:
    """Static listener transports; SOCKS5 UDP uses dynamic association ports."""
    endpoints = []
    for protocol, enabled, port_key, networks in EXTRA_PROTOCOLS:
        if env.get(enabled, "false").lower() == "true":
            if protocol == "ss" and env.get("CLIENT_UDP", "true") != "true":
                networks = ("tcp",)
            endpoints.append({"type": protocol, "port": as_port(env, port_key), "networks": list(networks)})
    return endpoints


def validate_protocols(env: Dict[str, str]) -> None:
    for _, enabled, _, _ in EXTRA_PROTOCOLS:
        as_bool(env, enabled)
    as_bool(env, "HY2_INSECURE")
    occupied = {as_port(env, "SSH_PORT"), as_port(env, "DIRECT_PORT")}
    if env.get("ENABLE_SUBSCRIPTION_SERVER") == "true":
        occupied.add(as_port(env, "SUBSCRIPTION_LISTEN_PORT"))
    if custom_domain_enabled(env):
        occupied.add(as_port(env, "NGINX_FALLBACK_PORT"))
    for endpoint in protocol_endpoints(env):
        if endpoint["port"] in occupied:
            raise ConfigError(f"{endpoint['type']} 入口端口与其他服务冲突：{endpoint['port']}")
        occupied.add(endpoint["port"])
    if as_bool(env, "ENABLE_SOCKS5") or as_bool(env, "ENABLE_HTTP"):
        if not env.get("PROXY_USERNAME", "").strip():
            raise ConfigError("启用 SOCKS5/HTTP 时 PROXY_USERNAME 不能为空；不允许无认证公网代理。")
        if ":" in env["PROXY_USERNAME"]:
            raise ConfigError("PROXY_USERNAME 不能包含冒号。")
    if as_bool(env, "ENABLE_SHADOWSOCKS") and env.get("SHADOWSOCKS_METHOD") not in SHADOWSOCKS_METHODS:
        raise ConfigError("SHADOWSOCKS_METHOD 只支持 aes-128-gcm、aes-256-gcm、chacha20-ietf-poly1305。")
    if as_bool(env, "ENABLE_HY2"):
        for key in ("HY2_CERT_PATH", "HY2_KEY_PATH"):
            if not is_posix_absolute(env.get(key, "")):
                raise ConfigError(f"启用 HY2 必须提供 {key} 绝对路径；CF 域名模式自动复用证书。")
        if not DOMAIN_RE.fullmatch(env.get("HY2_SERVER_NAME", "")):
            raise ConfigError("启用 HY2 必须填写与证书匹配的 HY2_SERVER_NAME。")
        if as_bool(env, "HY2_INSECURE"):
            print("WARN: HY2_INSECURE=true，HY2 客户端将跳过证书校验（仅用于明确选择的自签证书）。", file=sys.stderr)


def protocol_password(env: Dict[str, str], protocol: str, uuid: str = "") -> str:
    """Keep credentials stable across apply/update; reset follows the node identity."""
    key = {"hysteria2": "HY2_PASSWORD", "ss": "SHADOWSOCKS_PASSWORD",
           "socks5": "PROXY_PASSWORD", "http": "PROXY_PASSWORD"}[protocol]
    if env.get(key):
        return env[key]
    identity = uuid or read_vless_uuid(env)
    scope = "proxy" if protocol in {"http", "socks5"} else protocol
    return hmac.new(identity.encode(), f"surelay/{scope}/v1".encode(), hashlib.sha256).hexdigest()


def build_protocol_inbound(endpoint: Dict[str, Any], env: Dict[str, str], uuid: str) -> Dict[str, Any]:
    protocol = endpoint["type"]
    inbound = {"type": {"socks5": "socks", "ss": "shadowsocks"}.get(protocol, protocol),
               "tag": f"{protocol}-direct", "listen": "::" if as_bool(env, "ENABLE_IPV6_LISTEN") else "0.0.0.0",
               "listen_port": endpoint["port"]}
    password = protocol_password(env, protocol, uuid)
    if protocol == "ss":
        inbound.update(method=env["SHADOWSOCKS_METHOD"], password=password)
        if endpoint["networks"] == ["tcp"]:
            inbound["network"] = "tcp"
    elif protocol == "hysteria2":
        inbound["users"] = [{"name": "surelay", "password": password}]
        inbound["tls"] = {"enabled": True, "server_name": env["HY2_SERVER_NAME"],
                          "alpn": ["h3"], "certificate_path": env["HY2_CERT_PATH"], "key_path": env["HY2_KEY_PATH"]}
    else:
        inbound["users"] = [{"username": env["PROXY_USERNAME"], "password": password}]
    return inbound


def iter_csv_lines(path: Path) -> Iterable[str]:
    for line in path.read_text(encoding="utf-8-sig").splitlines(True):
        if line.strip() and not line.lstrip().startswith("#"):
            yield line


def check_tag_and_port(
    *,
    tag: str,
    listen_port: int,
    direct_port: int,
    start: int,
    end: int,
    used_tags: set[str],
    used_ports: set[int],
    label: str,
    lineno: int,
) -> None:
    if not TAG_RE.match(tag):
        raise ConfigError(f"{label} 第 {lineno} 行 tag 不合法：{tag}；只能用英文、数字、下划线、短横线")
    if tag in used_tags:
        raise ConfigError(f"{label} 第 {lineno} 行 tag 重复：{tag}")
    if not (1 <= listen_port <= 65535):
        raise ConfigError(f"{label} 第 {lineno} 行 listen_port 超出范围 1-65535：{listen_port}")
    if listen_port == direct_port:
        raise ConfigError(f"{label} 第 {lineno} 行 listen_port 不能使用 {direct_port}；该端口保留给 443 入口")
    if listen_port in used_ports:
        raise ConfigError(f"{label} 第 {lineno} 行 listen_port 重复：{listen_port}")
    if not (start <= listen_port <= end):
        raise ConfigError(f"{label} 第 {lineno} 行 listen_port={listen_port} 不在 HOME_PORT_START/HOME_PORT_END 范围 {start}-{end}")
    used_tags.add(tag)
    used_ports.add(listen_port)


def next_available_port(start: int, end: int, used_ports: set[int]) -> int:
    for port in range(start, end + 1):
        if port not in used_ports:
            return port
    raise ConfigError(f"没有可用上游节点入口端口；请调大 HOME_PORT_END 或移除未使用端口。")


def safe_tag(value: str, fallback: str, used_tags: set[str]) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", unquote(value or "")).strip("-_")
    if not cleaned or not TAG_RE.match(cleaned):
        cleaned = fallback
    candidate = cleaned
    index = 2
    while candidate in used_tags:
        candidate = f"{cleaned}-{index:02d}"
        index += 1
    return candidate


def normalize_home_csv_row(row: Dict[str, Any]) -> Dict[str, str]:
    normalized = {k: (row.get(k) or "").strip() for k in REQUIRED_COLUMNS}

    # Installer bulk mode has historically accepted old rows in this order:
    # tag,listen_port,type,server,server_port,username,password,network
    # If such a row is saved below the new header, remap it before validation.
    if (
        normalized["server"].lower() in HOME_PROXY_TYPES
        and (not normalized["type"] or normalized["type"].isdigit())
        and normalized["username"].isdigit()
    ):
        return {
            "tag": normalized["tag"],
            "listen_port": normalized["type"],
            "type": normalized["server"],
            "server": normalized["server_port"],
            "server_port": normalized["username"],
            "username": normalized["password"],
            "password": normalized["network"],
            "network": normalized["listen_port"] or "tcp",
        }

    return normalized


def looks_like_upstream_url(value: str) -> bool:
    return urlsplit((value or "").strip().replace("&amp;", "&")).scheme.lower() in UPSTREAM_SCHEMES


def normalize_upstream_csv_row(row: Dict[str, Any]) -> Dict[str, str]:
    normalized = {k: (row.get(k) or "").strip() for k in REQUIRED_UPSTREAM_COLUMNS}

    # Compatibility for old rows in this order: tag,listen_port,node_url.
    if looks_like_upstream_url(normalized["listen_port"]) and (
        not normalized["node_url"] or normalized["node_url"].isdigit()
    ):
        normalized["node_url"], normalized["listen_port"] = normalized["listen_port"], normalized["node_url"]

    return normalized


def first_query_value(params: Dict[str, List[str]], *names: str) -> str:
    compact = {re.sub(r"[\s_-]+", "", key).lower(): values for key, values in params.items()}
    for name in names:
        values = compact.get(re.sub(r"[\s_-]+", "", name).lower())
        if values:
            return unquote(values[0])
    return ""


def query_bool(params: Dict[str, List[str]], *names: str) -> bool:
    value = first_query_value(params, *names).lower()
    return value in {"1", "true", "yes", "y"}


def split_csv_items(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def split_host_port(url: str, scheme: str, lineno: int) -> Tuple[Any, str, int, Dict[str, List[str]]]:
    split = urlsplit(url.replace("&amp;", "&"))
    if split.scheme.lower() != scheme:
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行协议应为 {scheme}://")
    host = split.hostname
    try:
        port = split.port
    except ValueError as exc:
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 server_port 不合法：{url}") from exc
    if not host or port is None:
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行缺少 server 或 server_port：{url}")
    return split, host, port, parse_qs(split.query, keep_blank_values=True)


def userinfo_password(split: Any) -> str:
    if "@" not in split.netloc:
        return ""
    return unquote(split.netloc.rsplit("@", 1)[0])


def parse_vless_upstream(tag: str, listen_port: int, node_url: str, lineno: int) -> Dict[str, Any]:
    split, host, port, params = split_host_port(node_url, "vless", lineno)
    uuid = userinfo_password(split)
    if not UUID_RE.match(uuid):
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 VLESS UUID 不合法。")
    security = (first_query_value(params, "security") or "none").lower()
    if security not in {"none", "reality"}:
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 VLESS 上游目前只支持 security=none 或 security=reality。")
    transport = first_query_value(params, "type", "transport") or "tcp"
    if transport != "tcp":
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 VLESS 上游目前只支持 type=tcp。")
    encryption = first_query_value(params, "encryption") or "none"
    if encryption != "none":
        raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 VLESS encryption 目前只支持 none。")

    # type=tcp describes the VLESS transport, not the destination network.
    # Omit outbound.network so sing-box can relay both TCP and UDP payloads.
    outbound: Dict[str, Any] = {
        "type": "vless",
        "tag": f"out-{tag}",
        "server": host,
        "server_port": port,
        "uuid": uuid,
        "domain_resolver": "dns-cloudflare",
    }
    flow = first_query_value(params, "flow")
    if flow:
        outbound["flow"] = flow

    if security == "reality":
        public_key = first_query_value(params, "pbk", "public_key", "public-key", "reality-public-key")
        if not public_key:
            raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 VLESS Reality 缺少 pbk。")
        tls: Dict[str, Any] = {
            "enabled": True,
            "reality": {
                "enabled": True,
                "public_key": public_key,
            },
        }
        server_name = first_query_value(params, "sni", "server_name", "servername")
        if server_name:
            tls["server_name"] = server_name
        short_id = first_query_value(params, "sid", "short_id", "short-id")
        if short_id:
            tls["reality"]["short_id"] = short_id
        fingerprint = first_query_value(params, "fp", "fingerprint")
        if fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
        alpn = split_csv_items(first_query_value(params, "alpn"))
        if alpn:
            tls["alpn"] = alpn
        if query_bool(params, "insecure", "allowInsecure"):
            tls["insecure"] = True
        outbound["tls"] = tls

    return {
        "tag": tag,
        "listen_port": listen_port,
        "type": "vless-reality" if security == "reality" else "vless",
        "server": host,
        "server_port": port,
        "source": "upstream",
        "outbound": outbound,
    }


def parse_upstream_node(tag: str, listen_port: int, node_url: str, lineno: int) -> Dict[str, Any]:
    scheme = urlsplit(node_url.strip().replace("&amp;", "&")).scheme.lower()
    if scheme == "vless":
        return parse_vless_upstream(tag, listen_port, node_url, lineno)
    raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行暂不支持协议：{scheme or '空'}；当前只支持 vless:// 上游。")


def load_home_rows(
    env: Dict[str, str],
    base: Path,
    used_tags: set[str],
    used_ports: set[int],
    allow_empty: bool,
) -> List[Dict[str, Any]]:
    csv_path = resolve_path(env, "CSV_PATH", base)
    if not csv_path.exists():
        state_csv = Path(env["RRB_STATE_DIR"]) / "home-proxies.csv"
        if state_csv.exists():
            csv_path = state_csv
        else:
            raise ConfigError(f"找不到 CSV：{csv_path}")

    try:
        reader = csv.DictReader(iter_csv_lines(csv_path))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"CSV 必须是 UTF-8：{exc}") from exc

    if not reader.fieldnames:
        if allow_empty:
            return []
        raise ConfigError("CSV 没有表头")

    missing = REQUIRED_COLUMNS - set(reader.fieldnames)
    if missing:
        raise ConfigError("CSV 表头缺少字段：" + ", ".join(sorted(missing)))

    direct_port = as_port(env, "DIRECT_PORT")
    start = as_port(env, "HOME_PORT_START")
    end = as_port(env, "HOME_PORT_END")
    rows: List[Dict[str, Any]] = []

    for lineno, row in enumerate(reader, start=2):
        normalized = normalize_home_csv_row(row)
        if not any(normalized.values()):
            continue

        tag = normalized["tag"]
        proto = normalized["type"].lower()
        network = (normalized.get("network") or "tcp").lower()

        try:
            listen_port = int(normalized["listen_port"]) if normalized["listen_port"] else next_available_port(start, end, used_ports)
            server_port = int(normalized["server_port"])
        except ValueError as exc:
            raise ConfigError(f"第 {lineno} 行 listen_port/server_port 必须是数字；listen_port 可留空自动分配") from exc

        if not (1 <= server_port <= 65535):
            raise ConfigError(f"第 {lineno} 行 server_port 超出范围 1-65535：{server_port}")
        check_tag_and_port(
            tag=tag,
            listen_port=listen_port,
            direct_port=direct_port,
            start=start,
            end=end,
            used_tags=used_tags,
            used_ports=used_ports,
            label="home-proxies.csv",
            lineno=lineno,
        )

        if proto not in {"socks5", "socks", "http"}:
            raise ConfigError(f"第 {lineno} 行 type 只支持 socks5 或 http")
        if network not in {"tcp", "udp"}:
            raise ConfigError(f"第 {lineno} 行 network 只支持 tcp 或 udp")
        if proto == "http" and network == "udp":
            print(f"WARN: 第 {lineno} 行 {tag} 是 HTTP 代理，通常只支持 TCP；生成配置将不为 HTTP 出站设置 UDP。", file=sys.stderr)
        if not normalized["server"]:
            raise ConfigError(f"第 {lineno} 行 server 不能为空")

        rows.append(
            {
                "tag": tag,
                "listen_port": listen_port,
                "type": "socks5" if proto == "socks" else proto,
                "server": normalized["server"],
                "server_port": server_port,
                "username": normalized["username"],
                "password": normalized["password"],
                "network": network,
                "source": "home",
            }
        )

    if not rows and not allow_empty:
        raise ConfigError("home-proxies.csv 没有任何家宽代理行。")
    return rows


def load_upstream_rows(env: Dict[str, str], base: Path, used_tags: set[str], used_ports: set[int]) -> List[Dict[str, Any]]:
    path = resolve_path(env, "UPSTREAM_NODES_PATH", base)
    if not path.exists():
        state_path = Path(env["RRB_STATE_DIR"]) / "upstream-nodes.txt"
        if state_path.exists():
            path = state_path
        else:
            return []

    try:
        lines = list(iter_csv_lines(path))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"upstream-nodes.txt 必须是 UTF-8：{exc}") from exc
    if not lines:
        return []

    direct_port = as_port(env, "DIRECT_PORT")
    start = as_port(env, "HOME_PORT_START")
    end = as_port(env, "HOME_PORT_END")
    rows: List[Dict[str, Any]] = []
    first = lines[0].strip()

    first_fields = [item.strip().lower() for item in next(csv.reader([first]))]
    if REQUIRED_UPSTREAM_COLUMNS <= set(first_fields):
        reader = csv.DictReader(lines)
        missing = REQUIRED_UPSTREAM_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ConfigError("upstream-nodes.txt 表头缺少字段：" + ", ".join(sorted(missing)))
        iterable = []
        local_seen_ports: set[int] = set()
        for lineno, row in enumerate(reader, start=2):
            normalized = normalize_upstream_csv_row(row)
            if not any(normalized.values()):
                continue
            try:
                listen_port = int(normalized["listen_port"]) if normalized["listen_port"] else next_available_port(start, end, used_ports | local_seen_ports)
            except ValueError as exc:
                raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 listen_port 必须是数字；也可以留空自动分配") from exc
            local_seen_ports.add(listen_port)
            iterable.append((lineno, normalized["tag"], listen_port, normalized["node_url"]))
    else:
        iterable = []
        local_seen_tags: set[str] = set()
        local_seen_ports: set[int] = set()
        for index, raw in enumerate(lines, start=1):
            node_url = raw.strip()
            if not node_url:
                continue
            split = urlsplit(node_url.replace("&amp;", "&"))
            fragment_tag = safe_tag(split.fragment, f"upstream-{index:02d}", used_tags | local_seen_tags)
            listen_port = next_available_port(start, end, used_ports | local_seen_ports)
            local_seen_tags.add(fragment_tag)
            local_seen_ports.add(listen_port)
            iterable.append((index, fragment_tag, listen_port, node_url))

    for lineno, tag, listen_port, node_url in iterable:
        if not node_url:
            raise ConfigError(f"upstream-nodes.txt 第 {lineno} 行 node_url 不能为空")
        check_tag_and_port(
            tag=tag,
            listen_port=listen_port,
            direct_port=direct_port,
            start=start,
            end=end,
            used_tags=used_tags,
            used_ports=used_ports,
            label="upstream-nodes.txt",
            lineno=lineno,
        )
        rows.append(parse_upstream_node(tag, listen_port, node_url, lineno))
    return rows


def load_rows(env: Dict[str, str], base: Path, allow_empty: bool = True) -> List[Dict[str, Any]]:
    direct_port = as_port(env, "DIRECT_PORT")
    used_tags: set[str] = set()
    used_ports: set[int] = {direct_port}
    used_ports.update(endpoint["port"] for endpoint in protocol_endpoints(env))
    used_ports.add(as_port(env, "SSH_PORT"))
    if env.get("ENABLE_SUBSCRIPTION_SERVER") == "true":
        used_ports.add(as_port(env, "SUBSCRIPTION_LISTEN_PORT"))
    if custom_domain_enabled(env):
        used_ports.add(as_port(env, "NGINX_FALLBACK_PORT"))
    rows = load_home_rows(env, base, used_tags, used_ports, allow_empty=True)
    rows.extend(load_upstream_rows(env, base, used_tags, used_ports))
    if not rows and not allow_empty:
        raise ConfigError("没有任何家宽代理或上游节点行。")
    validate_source_policy(env, rows)
    return rows


def read_secret_file(path: str, label: str) -> str:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"找不到 {label} 文件：{p}；请先运行 sudo bash bootstrap.sh --phase singbox")
    value = p.read_text(encoding="utf-8").strip()
    if not value:
        raise ConfigError(f"{label} 文件为空：{p}")
    return value


def read_vless_uuid(env: Dict[str, str]) -> str:
    value = read_secret_file(env["VLESS_UUID_PATH"], "VLESS UUID")
    if not UUID_RE.match(value):
        raise ConfigError(f"VLESS UUID 格式不合法：{env['VLESS_UUID_PATH']}")
    return value


def read_reality_private_key(env: Dict[str, str]) -> str:
    return read_secret_file(env["REALITY_PRIVATE_KEY_PATH"], "Reality private key")


def read_reality_public_key(env: Dict[str, str]) -> str:
    return read_secret_file(env["REALITY_PUBLIC_KEY_PATH"], "Reality public key")


def read_reality_short_id(env: Dict[str, str]) -> str:
    value = read_secret_file(env["REALITY_SHORT_ID_PATH"], "Reality short-id")
    if not SHORT_ID_RE.match(value) or len(value) % 2 != 0:
        raise ConfigError("Reality short-id 必须是 0-16 位、偶数长度的十六进制字符串")
    return value.lower()


def build_vless_reality_inbound(tag: str, port: int, uuid: str, private_key: str, short_id: str, env: Dict[str, str]) -> Dict[str, Any]:
    listen = "::" if as_bool(env, "ENABLE_IPV6_LISTEN") else "0.0.0.0"
    user: Dict[str, Any] = {"name": env["ADMIN_USER"], "uuid": uuid}
    if env.get("VLESS_FLOW", ""):
        user["flow"] = env["VLESS_FLOW"]

    reality: Dict[str, Any] = {
        "enabled": True,
        "handshake": {
            "server": resolve_reality_handshake_server(env),
            "server_port": as_port(env, "REALITY_HANDSHAKE_PORT"),
        },
        "private_key": private_key,
        "short_id": [short_id],
    }
    if env.get("REALITY_MAX_TIME_DIFFERENCE", ""):
        reality["max_time_difference"] = env["REALITY_MAX_TIME_DIFFERENCE"]

    return {
        "type": "vless",
        "tag": tag,
        "listen": listen,
        "listen_port": port,
        "users": [user],
        "tls": {
            "enabled": True,
            "server_name": env["REALITY_SERVER_NAME"],
            "reality": reality,
        },
    }


def build_home_outbound(row: Dict[str, Any]) -> Dict[str, Any]:
    tag = f"out-{row['tag']}"
    if row.get("source") == "upstream":
        outbound = dict(row["outbound"])
        outbound["tag"] = tag
        return outbound
    if row["type"] in {"socks", "socks5"}:
        outbound: Dict[str, Any] = {
            "type": "socks",
            "tag": tag,
            "server": row["server"],
            "server_port": row["server_port"],
            "version": "5",
            "network": row["network"],
            "domain_resolver": "dns-cloudflare",
        }
        if row["username"]:
            outbound["username"] = row["username"]
        if row["password"]:
            outbound["password"] = row["password"]
        return outbound

    outbound = {
        "type": "http",
        "tag": tag,
        "server": row["server"],
        "server_port": row["server_port"],
        "domain_resolver": "dns-cloudflare",
    }
    if row["username"]:
        outbound["username"] = row["username"]
    if row["password"]:
        outbound["password"] = row["password"]
    return outbound


def dns_strategy(env: Dict[str, str]) -> str:
    strategies = {
        "ipv4": "ipv4_only",
        "ipv6": "ipv6_only",
        "dual": "prefer_ipv4",
    }
    return strategies[env["PROXY_IP_VERSION"]]


def connection_families(env: Dict[str, str]) -> List[str]:
    return ["ipv4", "ipv6"] if as_bool(env, "ENABLE_IPV6_LISTEN") else ["ipv4"]


def dns_server_tag(family: str) -> str:
    return "dns-cloudflare-ipv6" if family == "ipv6" else "dns-cloudflare"


def default_domain_resolver(env: Dict[str, str]) -> Dict[str, str]:
    return {"server": dns_server_tag(env["PROXY_IP_VERSION"]), "strategy": dns_strategy(env)}


def build_dns_config(env: Dict[str, str], cache_capacity: int = 4096) -> Dict[str, Any]:
    servers = []
    for tag, address, server_name in (
        ("dns-cloudflare", "1.1.1.1", "cloudflare-dns.com"),
        ("dns-google", "8.8.8.8", "dns.google"),
        ("dns-cloudflare-ipv6", "2606:4700:4700::1111", "cloudflare-dns.com"),
        ("dns-google-ipv6", "2001:4860:4860::8888", "dns.google"),
    ):
        servers.append({
            "type": "https", "tag": tag, "server": address, "server_port": 443,
            "path": "/dns-query", "tls": {"enabled": True, "server_name": server_name},
        })
    return {
        "servers": servers,
        "final": dns_server_tag(env["PROXY_IP_VERSION"]),
        "strategy": dns_strategy(env),
        "independent_cache": True,
        "cache_capacity": cache_capacity,
    }


def family_outbound(outbound: Dict[str, Any], family: str) -> Dict[str, Any]:
    outbound = copy.deepcopy(outbound)
    if family == "ipv6":
        # '/' cannot occur in user exit tags, so a legacy exit cannot collide.
        outbound["tag"] += "/ipv6"
    outbound["domain_resolver"] = {"server": dns_server_tag(family), "strategy": f"prefer_{family}"}
    return outbound


def resolve_rule(inbound: Any, family: str) -> Dict[str, Any]:
    # Source is the outer connection address, normalized by sing-box's listener.
    # The ip_version matcher describes the requested destination.
    return {
        "inbound": inbound,
        "source_ip_cidr": ["::/0" if family == "ipv6" else "0.0.0.0/0"],
        "action": "resolve",
        "server": dns_server_tag(family),
        "strategy": f"prefer_{family}",
    }


def build_config(env: Dict[str, str], rows: List[Dict[str, Any]], uuid: str, private_key: str, short_id: str) -> Dict[str, Any]:
    validate_source_policy(env, rows)
    # Resolve once for every inbound, preserving the caller's domain/SNI and env.
    env = {**env, "REALITY_HANDSHAKE_SERVER": resolve_reality_handshake_server(env)}
    direct_port = as_port(env, "DIRECT_PORT")
    direct_inbound_tag = "vless-direct-443"

    inbounds = [build_vless_reality_inbound(direct_inbound_tag, direct_port, uuid, private_key, short_id, env)]
    for row in rows:
        inbounds.append(build_vless_reality_inbound(f"vless-{row['tag']}", row["listen_port"], uuid, private_key, short_id, env))
    inbounds.extend(build_protocol_inbound(endpoint, env, uuid) for endpoint in protocol_endpoints(env))

    families = connection_families(env)
    base_outbounds = [{"type": "direct", "tag": "direct"}]
    base_outbounds.extend(build_home_outbound(row) for row in rows)
    outbounds = [family_outbound(outbound, family) for family in families for outbound in base_outbounds]
    outbounds.append({"type": "block", "tag": "block"})

    mappings = {direct_inbound_tag: "direct"}
    for row in rows:
        mappings[f"vless-{row['tag']}"] = f"out-{row['tag']}"
    for endpoint in protocol_endpoints(env):
        mappings[f"{endpoint['type']}-direct"] = "direct"

    # Resolve destination domains here so chained proxies receive the selected
    # address family too. Literal IP destinations continue to work as supplied.
    route_rules = [resolve_rule(list(mappings), family) for family in families]
    for inbound, outbound in mappings.items():
        for family in reversed(families):
            route_rules.append({
                "inbound": inbound,
                "source_ip_cidr": ["::/0" if family == "ipv6" else "0.0.0.0/0"],
                "action": "route",
                "outbound": outbound + ("/ipv6" if family == "ipv6" else ""),
            })

    return {
        "log": {"level": "info", "timestamp": True},
        "dns": build_dns_config(env),
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": default_domain_resolver(env),
            "rules": route_rules,
            "final": "block",
        },
        "experimental": {"cache_file": {"enabled": True}},
    }


def port_list(env: Dict[str, str], rows: List[Dict[str, Any]]) -> List[int]:
    ports = [as_port(env, "DIRECT_PORT")]
    ports.extend(int(r["listen_port"]) for r in rows)
    ports.extend(endpoint["port"] for endpoint in protocol_endpoints(env))
    return sorted(set(ports))


def transport_ports(env: Dict[str, str], rows: List[Dict[str, Any]]) -> List[Tuple[int, str]]:
    ports = {(as_port(env, "DIRECT_PORT"), "tcp")}
    ports.update((int(row["listen_port"]), "tcp") for row in rows)
    for endpoint in protocol_endpoints(env):
        ports.update((endpoint["port"], network) for network in endpoint["networks"])
    return sorted(ports)


def node_list(env: Dict[str, str], rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    direct_port = as_port(env, "DIRECT_PORT")
    direct_name = env["SERVER_ALIAS"]
    nodes = [{"name": direct_name, "port": direct_port, "kind": "direct"}]
    for row in rows:
        nodes.append(
            {
                "name": row["tag"],
                "port": row["listen_port"],
                "kind": row.get("source", "home"),
                "home_tag": row["tag"],
            }
        )
    for endpoint in protocol_endpoints(env):
        nodes.append({"name": f"{direct_name}-{endpoint['type'].upper()}", "port": endpoint["port"],
                      "kind": "direct", "type": endpoint["type"]})
    return nodes


def print_summary(env: Dict[str, str], rows: List[Dict[str, Any]]) -> None:
    print("配置检查通过。")
    print("入站协议：VLESS + Reality" + "".join(f"、{item['type'].upper()}" for item in protocol_endpoints(env)))
    print(f"辅助连接默认解析：{env['PROXY_IP_VERSION']}（{dns_strategy(env)}）")
    print("节点 DNS 与目标解析：按实际入口地址族选择，同族优先。")
    print(f"直连出口：direct，端口：{env['DIRECT_PORT']}")
    print(f"Reality server_name：{env['REALITY_SERVER_NAME']}")
    print(f"Reality handshake：{env['REALITY_HANDSHAKE_SERVER']}:{env['REALITY_HANDSHAKE_PORT']}")
    if custom_domain_enabled(env):
        print(f"自有域名：{env['CUSTOM_DOMAIN']}（Cloudflare zone: {env['CLOUDFLARE_ZONE_NAME']}；DNS 灰云；Nginx fallback {env['NGINX_FALLBACK_HOST']}:{env['NGINX_FALLBACK_PORT']}）")
    print("将开放端口：" + ", ".join(f"{port}/{network}" for port, network in transport_ports(env, rows)))
    home_rows = [row for row in rows if row.get("source") == "home"]
    upstream_rows = [row for row in rows if row.get("source") == "upstream"]
    if home_rows:
        print("家宽映射：")
        for row in home_rows:
            print(f"  {row['tag']} {row['listen_port']} -> {row['type']}://{row['server']}:{row['server_port']}")
    if upstream_rows:
        print("上游节点映射：")
        for row in upstream_rows:
            print(f"  {row['tag']} {row['listen_port']} -> {row['type']}://{row['server']}:{row['server_port']}")
    if not home_rows and not upstream_rows:
        print("没有家宽代理或上游节点行；各入口均使用 direct 出口。")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config-env", default=str(project_dir() / "config.env"))
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--audit-config", type=Path, help="check Reality fallback safety in an existing sing-box JSON")
    ap.add_argument("--export-reality-auditor", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--print-source-policy", action="store_true")
    ap.add_argument("--print-source-guard", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--check-subscription-source", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--print-ports", action="store_true")
    ap.add_argument("--print-transport-ports", action="store_true")
    ap.add_argument("--print-nodes-json", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="only validate/write without printing the human summary")
    args = ap.parse_args()

    if args.export_reality_auditor:
        print(export_reality_auditor())
        return 0

    env_path = Path(args.config_env).resolve()
    base = env_path.parent if env_path.exists() else project_dir()
    env = defaults(parse_env_file(env_path))
    validate_env(env)
    if args.audit_config is not None:
        try:
            config = json.loads(args.audit_config.read_text(encoding="utf-8"))
            check_generated_reality_handshakes(config, env)
            check_source_firewall(env, config)
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            raise ConfigError(f"无法检查现有 sing-box 配置的 Reality 回落：{exc}") from exc
        return 0
    if args.check_subscription_source:
        check_source_firewall(env, subscription_only=True)
        return 0
    rows = load_rows(env, base, allow_empty=True)

    if args.print_source_policy:
        print(json.dumps(SOURCE_POLICY.source_policy_plan(env, rows), ensure_ascii=False))
        return 0
    if args.print_source_guard:
        print(json.dumps(SOURCE_POLICY.guard_payload(env, rows), ensure_ascii=False))
        return 0

    if args.print_ports:
        for p in port_list(env, rows):
            print(p)
        return 0

    if args.print_transport_ports:
        for port, network in transport_ports(env, rows):
            print(f"{port}/{network}")
        return 0

    if args.print_nodes_json:
        print(json.dumps(node_list(env, rows), ensure_ascii=False))
        return 0

    if args.check_only:
        resolve_reality_handshake_server(env)
        if not args.quiet:
            print_summary(env, rows)
        return 0

    if args.summary:
        print_summary(env, rows)
        return 0

    if args.write:
        if os.environ.get("RRB_DRY_RUN") == "true":
            print("DRY-RUN: 将生成 sing-box 多协议配置，但不会写入文件。")
            print_summary(env, rows)
            return 0
        uuid = read_vless_uuid(env)
        private_key = read_reality_private_key(env)
        short_id = read_reality_short_id(env)
        config = build_config(env, rows, uuid, private_key, short_id)
        config_path = Path(env["SINGBOX_CONFIG_PATH"])
        config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = config_path.with_name(config_path.name + ".tmp")
        tmp.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(config_path)
        os.chmod(config_path, 0o600)
        if not args.quiet:
            print(f"已生成 {config_path}")
            print_summary(env, rows)
        return 0

    ap.error("请指定 --check-only、--write、--print-ports、--print-transport-ports、--print-nodes-json 或 --summary")
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
