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
        body = """
RRB_KEEPALIVE_INTERVAL=1
SSH_CONNECTION="203.0.113.9 54321 75.31.25.9 22"
run_logged sleep 1.4
"""
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", functions + "\n" + body],
            capture_output=True, text=True, timeout=10,
            env={**os.environ, "RRB_INSTALL_LOG_FILE": str(self.root / "install.log")},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("仍在执行当前步骤", result.stderr)


if __name__ == "__main__":
    unittest.main()
