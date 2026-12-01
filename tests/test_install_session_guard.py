"""Regression tests for keeping the active installer SSH session alive during node setup."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Requires POSIX Bash")
class InstallSessionGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_ufw_install_stages_scoped_rule_only_when_install_session_port_differs(self):
        config = self.root / "config.env"
        config.write_text(
            'SERVER_IP_IPV4="75.31.25.9"\nSSH_PORT="65332"\nDIRECT_PORT="54443"\n'
            'ENABLE_UFW="true"\nENABLE_SUBSCRIPTION_SERVER="false"\n',
            encoding="utf-8",
        )
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        ufw_calls = self.root / "ufw-calls"
        ufw_stub = bin_dir / "ufw"
        ufw_stub.write_text(
            f'#!/usr/bin/env bash\nprintf "%s\\n" "$*" >>"{ufw_calls}"\n',
            encoding="utf-8",
        )
        ufw_stub.chmod(0o755)
        os_release = self.root / "os-release"
        os_release.write_text('ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n', encoding="utf-8")

        script = f"""
export PATH="{bin_dir}:$PATH"
export RRB_PROJECT_DIR="{ROOT}"
export RRB_CONFIG_FILE="{config}"
export RRB_OS_RELEASE_FILE="{os_release}"
export RRB_SKIP_PACKAGE_INSTALL=true
export RRB_INSTALL_FLOW=true
export SSH_CONNECTION="203.0.113.9 54321 75.31.25.9 22"
source "{ROOT}/scripts/00-lib.sh"
require_root() {{ :; }}
backup_path() {{ :; }}
LOG_FILE="{self.root}/surelay.log"
load_config
eval "$(sed '1,8d' "{ROOT}/scripts/06-install-ufw.sh")"
"""
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", script],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = ufw_calls.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls, [
            "allow 65332/tcp comment surelay SSH current port",
            "allow proto tcp from 203.0.113.9 to any port 22 comment surelay SSH install session",
        ])

    def test_cleanup_install_session_firewall_removes_only_temporary_install_rules(self):
        functions = (ROOT / "install.sh").read_text(encoding="utf-8").rsplit('\nmain "$@"', 1)[0]
        functions = functions.replace("${EUID:-$(id -u)}", "0")
        body = r"""
INSTALL_SESSION_UFW_GUARD_ACTIVE=true
ufw() {
  if [[ "$1 $2" == "status numbered" ]]; then
    cat <<'EOF'
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 65332/tcp                  ALLOW IN    Anywhere                   # surelay SSH current port
[ 2] 22/tcp                     ALLOW IN    203.0.113.9                # surelay SSH install session
[ 3] 54443/tcp                  ALLOW IN    Anywhere                   # surelay sing-box 54443/tcp
[ 4] 22/tcp (v6)                ALLOW IN    2001:db8::9                # surelay SSH install session
EOF
    return 0
  fi
  printf '%s\n' "$*" >>"$TEST_ROOT/deleted"
}
cleanup_install_session_firewall
"""
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", functions + "\n" + body],
            capture_output=True, text=True, timeout=10,
            env={
                **os.environ,
                "TEST_ROOT": str(self.root),
                "RRB_INSTALL_LOG_FILE": str(self.root / "install.log"),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.root / "deleted").read_text(encoding="utf-8").splitlines(),
            ["--force delete 4", "--force delete 2"],
        )

    def test_run_logged_emits_keepalive_heartbeat_during_silent_commands(self):
        functions = (ROOT / "install.sh").read_text(encoding="utf-8").rsplit('\nmain "$@"', 1)[0]
        surelay_log = self.root / "surelay.log"
        surelay_log.write_text("[old] INFO: 历史步骤\n", encoding="utf-8")
        body = f"""
RRB_KEEPALIVE_INTERVAL=1
export RRB_LOG_FILE={str(surelay_log)!r}
SSH_CONNECTION="203.0.113.9 54321 75.31.25.9 22"
run_logged bash -c 'echo "[now] INFO: 正在申请 TLS 证书" >> "$RRB_LOG_FILE"; sleep 1.4'
"""
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", functions + "\n" + body],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, "RRB_INSTALL_LOG_FILE": str(self.root / "install.log")},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("仍在执行当前步骤", result.stderr)
        self.assertIn("正在申请 TLS 证书", result.stderr)

    def test_cloudflare_fast_eyeballs_falls_back_from_blackholed_ipv6_to_ipv4(self):
        probe_script = f"""
import importlib.util, socket
spec = importlib.util.spec_from_file_location("cf_dns", {str(ROOT / "scripts/14-setup-cloudflare-dns.py")!r})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

attempts = []

class FakeSocket:
    def __init__(self, af, socktype, proto):
        self.af = af
        self.timeout = None
    def settimeout(self, value):
        self.timeout = value
    def connect(self, sa):
        attempts.append((self.af, sa[0], self.timeout))
        if self.af == socket.AF_INET6:
            raise TimeoutError("IPv6 SYN blackhole")
    def close(self):
        pass

class DummyContext:
    def wrap_socket(self, sock, server_hostname=None):
        return sock

mod.socket.getaddrinfo = lambda host, port, family=0, type=0, proto=0, flags=0: [
    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0)),
    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.16.132.229", 443)),
]
mod.socket.socket = FakeSocket
mod._WORKING_FAMILY = None
conn = mod._FastEyeballsHTTPSConnection("api.cloudflare.com", 443, timeout=30.0, context=DummyContext())
conn.connect()
assert conn.sock.af == socket.AF_INET
assert mod._WORKING_FAMILY == socket.AF_INET
assert attempts[0][0] == socket.AF_INET6 and attempts[0][2] == conn.connect_timeout
assert attempts[1][0] == socket.AF_INET
print("CF_FALLBACK_OK")
"""
        res = subprocess.run(["python3", "-c", probe_script], capture_output=True, text=True, timeout=10)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("CF_FALLBACK_OK", res.stdout)

    def test_run_prefer_ipv4_orders_ipv4_before_ipv6_and_executes_target_script(self):
        target = self.root / "mock-certbot.py"
        target.write_text(
            f"#!{shutil.which('python3')}\n"
            "import json, socket, sys\n"
            "orig = socket.getaddrinfo\n"
            "# Verify patched getaddrinfo puts AF_INET ahead of AF_INET6 when both exist.\n"
            "import run_prefer_ipv4\n"
            "print(json.dumps({'argv': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        target.chmod(0o755)
        probe_script = f"""
import socket, sys
sys.path.insert(0, {str(ROOT / 'scripts')!r})
import run_prefer_ipv4

def fake_gai(host, port, family=0, type=0, proto=0, flags=0):
    return [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('2606:4700::1', 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('104.16.132.229', 443)),
    ]

socket.getaddrinfo = fake_gai
run_prefer_ipv4.install_ipv4_first_socket_patches(connect_timeout=0.2)
ordered = [item[0] for item in socket.getaddrinfo('api.cloudflare.com', 443)]
assert ordered == [socket.AF_INET, socket.AF_INET6], ordered
print('ORDER_OK')
"""
        order_res = subprocess.run(["python3", "-c", probe_script], capture_output=True, text=True, timeout=10)
        self.assertEqual(order_res.returncode, 0, order_res.stderr)
        self.assertIn("ORDER_OK", order_res.stdout)

        exec_res = subprocess.run(
            ["python3", str(ROOT / "scripts/run_prefer_ipv4.py"), str(target), "certonly", "--non-interactive"],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, "PYTHONPATH": str(ROOT / "scripts")},
        )
        self.assertEqual(exec_res.returncode, 0, exec_res.stderr)
        self.assertIn('"argv": ["certonly", "--non-interactive"]', exec_res.stdout)


if __name__ == "__main__":
    unittest.main()
