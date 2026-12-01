#!/usr/bin/env python3
"""Probe outbound IPv6 health or run a Python entrypoint with IPv4-first Happy Eyeballs."""
from __future__ import annotations

import os
from pathlib import Path
import runpy
import shlex
import shutil
import socket
import sys


IPV6_PROBES = (
    ("2606:4700:4700::1111", 443),
    ("2001:4860:4860::8888", 443),
)
IPV4_PROBES = (
    ("1.1.1.1", 443),
    ("8.8.8.8", 443),
)


def _has_global_ipv6_route() -> bool:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as probe:
            probe.connect(("2606:4700:4700::1111", 443))
            local_ip = probe.getsockname()[0]
            return bool(local_ip) and not local_ip.startswith(("fe80:", "::1"))
    except OSError:
        return False


def _tcp_reachable(candidates, family: int, timeout: float = 1.5) -> bool:
    for host, port in candidates:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            return True
        except OSError:
            continue
        finally:
            sock.close()
    return False


def should_prefer_ipv4_egress() -> bool:
    if not _has_global_ipv6_route():
        return False
    if _tcp_reachable(IPV6_PROBES, socket.AF_INET6, timeout=1.5):
        return False
    return _tcp_reachable(IPV4_PROBES, socket.AF_INET, timeout=1.5)


def install_ipv4_first_socket_patches(connect_timeout: float = 3.5) -> None:
    original_getaddrinfo = socket.getaddrinfo
    original_create_connection = socket.create_connection

    def ipv4_first_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        results = original_getaddrinfo(host, port, family, type, proto, flags)
        if family == 0:
            v4 = [item for item in results if item[0] == socket.AF_INET]
            other = [item for item in results if item[0] != socket.AF_INET]
            if v4 and other:
                return v4 + other
        return results

    def fast_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None, **kwargs):
        host, port = address
        errors = []
        for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
            af, socktype, proto, _, sa = res
            sock = None
            try:
                sock = socket.socket(af, socktype, proto)
                effective_connect_timeout = connect_timeout
                if isinstance(timeout, (int, float)) and timeout > 0:
                    effective_connect_timeout = min(float(timeout), connect_timeout)
                sock.settimeout(effective_connect_timeout)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sa)
                sock.settimeout(None if timeout is socket._GLOBAL_DEFAULT_TIMEOUT else timeout)
                return sock
            except OSError as exc:
                errors.append(exc)
                if sock is not None:
                    sock.close()
        if errors:
            raise errors[-1]
        return original_create_connection(address, timeout=timeout, source_address=source_address, **kwargs)

    socket.getaddrinfo = ipv4_first_getaddrinfo
    socket.create_connection = fast_create_connection

    try:
        import urllib3.util.connection as urllib3_conn  # type: ignore[import-not-found]
    except Exception:
        urllib3_conn = None

    if urllib3_conn is not None and hasattr(urllib3_conn, "create_connection"):
        original_urllib3_create = urllib3_conn.create_connection

        def fast_urllib3_create_connection(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, *args, **kwargs):
            effective_timeout = timeout
            if timeout is socket._GLOBAL_DEFAULT_TIMEOUT or timeout is None:
                effective_timeout = connect_timeout
            elif isinstance(timeout, (int, float)) and timeout > 0:
                effective_timeout = min(float(timeout), max(connect_timeout, 10.0))
            sock = original_urllib3_create(address, timeout=effective_timeout, *args, **kwargs)
            if timeout is socket._GLOBAL_DEFAULT_TIMEOUT or timeout is None:
                sock.settimeout(30.0)
            else:
                sock.settimeout(timeout)
            return sock

        urllib3_conn.create_connection = fast_urllib3_create_connection


def _resolve_script_and_shebang(raw_target: str) -> tuple[Path, str | None]:
    candidate = Path(raw_target)
    if not candidate.is_file():
        resolved = shutil.which(raw_target)
        if not resolved:
            raise FileNotFoundError(f"找不到可执行脚本：{raw_target}")
        candidate = Path(resolved)
    with candidate.open("rb") as handle:
        first_line = handle.readline(256)
    if not first_line.startswith(b"#!"):
        return candidate, None
    tokens = shlex.split(first_line[2:].decode("utf-8", errors="replace").strip())
    if not tokens:
        return candidate, None
    interpreter = tokens[0]
    if Path(interpreter).name == "env" and len(tokens) >= 2:
        interpreter = shutil.which(tokens[1]) or ""
    return candidate, interpreter or None


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--probe":
        print("prefer-ipv4" if should_prefer_ipv4_egress() else "native")
        return 0
    if len(sys.argv) < 2:
        print("用法：run_prefer_ipv4.py [--probe | <script> [args...]]", file=sys.stderr)
        return 2

    script_path, shebang_python = _resolve_script_and_shebang(sys.argv[1])
    if (
        shebang_python
        and os.environ.get("_RRB_IPV4_REEXEC") != "1"
        and Path(shebang_python).exists()
        and Path(shebang_python).resolve() != Path(sys.executable).resolve()
    ):
        env = {**os.environ, "_RRB_IPV4_REEXEC": "1"}
        os.execve(shebang_python, [shebang_python, str(Path(__file__).resolve()), str(script_path), *sys.argv[2:]], env)

    install_ipv4_first_socket_patches()
    sys.argv = [str(script_path), *sys.argv[2:]]
    runpy.run_path(str(script_path), run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
