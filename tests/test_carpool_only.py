from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import carpool_hardening as CH  # noqa: E402

GEN_SPEC = spec_from_file_location("surelay_generator_carpool", SCRIPTS / "08-generate-singbox-config.py")
assert GEN_SPEC is not None and GEN_SPEC.loader is not None
GEN = module_from_spec(GEN_SPEC)
GEN_SPEC.loader.exec_module(GEN)


class FakeRunner:
    def __init__(self, *, active_services=None, ufw_rules=None, ss_lines=None):
        self.active_services = set(active_services or ())
        self.ufw_rules = list(ufw_rules or [])
        self.ss_lines = list(ss_lines or [])
        self.calls = []

    def _render_ufw_numbered(self) -> str:
        lines = ["Status: active", "", "     To                         Action      From", "     --                         ------      ----"]
        for idx, item in enumerate(self.ufw_rules, 1):
            comment = f" # {item['comment']}" if item.get("comment") else ""
            lines.append(f"[{idx:2d}] {item['to']:<26} {item['action']:<11} {item['from']}{comment}")
        return "\n".join(lines) + "\n"

    def __call__(self, args, *, check=True):
        args = [str(a) for a in args]
        self.calls.append(args)
        if args[:2] == ["systemctl", "is-active"]:
            svc = args[-1]
            return subprocess.CompletedProcess(args, 0 if svc in self.active_services else 3, "", "")
        if args[:2] == ["systemctl", "show"]:
            svc = args[2]
            state = "loaded" if svc in self.active_services or svc in {"sing-box", "surelay-subscription"} else "not-found"
            return subprocess.CompletedProcess(args, 0, f"{state}\n", "")
        if args[:2] == ["systemctl", "is-enabled"]:
            svc = args[-1]
            return subprocess.CompletedProcess(args, 0 if svc in self.active_services else 1, "", "")
        if args[:3] == ["systemctl", "disable", "--now"]:
            self.active_services.discard(args[3])
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ["systemctl", "restart"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:2] == ["nginx", "-t"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[:1] == ["sysctl"]:
            return subprocess.CompletedProcess(args, 0, "", "")
        if args == ["ufw", "status"]:
            return subprocess.CompletedProcess(args, 0, "Status: active\n", "")
        if args == ["ufw", "status", "numbered"]:
            return subprocess.CompletedProcess(args, 0, self._render_ufw_numbered(), "")
        if args[:2] == ["ufw", "allow"]:
            comment = args[args.index("comment") + 1] if "comment" in args else ""
            if "from" in args:
                src = args[args.index("from") + 1]
                port = args[args.index("port") + 1]
                proto = args[args.index("proto") + 1]
                to_spec = f"{port}/{proto}"
            else:
                to_spec = args[2]
                src = "Anywhere"
            if not any(r["to"] == to_spec and r["from"] == src for r in self.ufw_rules):
                self.ufw_rules.append({"to": to_spec, "action": "ALLOW IN", "from": src, "comment": comment})
            return subprocess.CompletedProcess(args, 0, "Rule added\n", "")
        if args[:3] == ["ufw", "--force", "delete"]:
            idx = int(args[3]) - 1
            if 0 <= idx < len(self.ufw_rules):
                self.ufw_rules.pop(idx)
            return subprocess.CompletedProcess(args, 0, "Rule deleted\n", "")
        if args == ["ufw", "reload"]:
            return subprocess.CompletedProcess(args, 0, "Firewall reloaded\n", "")
        if args[:2] == ["ss", "-H"]:
            return subprocess.CompletedProcess(args, 0, "\n".join(self.ss_lines) + ("\n" if self.ss_lines else ""), "")
        return subprocess.CompletedProcess(args, 0, "", "")


class CarpoolHardeningUnitTest(unittest.TestCase):
    def test_parse_ssh_allowlist_and_ipv4_enforcement(self):
        nets = CH.parse_ssh_allowlist("203.0.113.24, 198.51.100.0/24", ipv4_only=True)
        self.assertEqual(nets, ["198.51.100.0/24", "203.0.113.24/32"])
        with self.assertRaises(CH.CarpoolHardeningError):
            CH.parse_ssh_allowlist("0.0.0.0/0", ipv4_only=True)
        with self.assertRaises(CH.CarpoolHardeningError):
            CH.parse_ssh_allowlist("2001:db8::1/128", ipv4_only=True)

    def test_anti_lockout_blocks_unlisted_active_ssh_session(self):
        with self.assertRaises(CH.CarpoolHardeningError):
            CH.check_ssh_session_covered(
                ["203.0.113.10/32"],
                "198.51.100.99 54120 10.0.0.5 52322",
            )
        matched = CH.check_ssh_session_covered(
            ["198.51.100.99/32", "203.0.113.10/32"],
            "198.51.100.99 54120 10.0.0.5 52322",
        )
        self.assertEqual(matched, "198.51.100.99")

    def test_carpool_apply_three_closes_one_keep_and_preserves_mmw_relay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/os-release").parent.mkdir(parents=True, exist_ok=True)
            (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n', encoding="utf-8")
            (root / "etc/systemd").mkdir(parents=True, exist_ok=True)
            (root / "etc/default").mkdir(parents=True, exist_ok=True)
            (root / "etc/default/ufw").write_text("IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n", encoding="utf-8")
            (root / "etc/nginx/sites-available").mkdir(parents=True, exist_ok=True)
            (root / "etc/nginx/sites-enabled").mkdir(parents=True, exist_ok=True)
            stock_default = root / "etc/nginx/sites-available/default"
            stock_default.write_text("server {\n\tlisten 80 default_server;\n}\n", encoding="utf-8")
            enabled_default = root / "etc/nginx/sites-enabled/default"
            try:
                enabled_default.symlink_to("../sites-available/default")
            except OSError:
                # Windows without symlink privilege falls back to a regular stock file.
                enabled_default.write_text(stock_default.read_text(encoding="utf-8"), encoding="utf-8")

            runner = FakeRunner(
                active_services={"sing-box", "surelay-subscription", "systemd-resolved", "nginx", "qemu-guest-agent", "mmw-agent"},
                ufw_rules=[
                    {"to": "52322/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "surelay SSH current port"},
                    {"to": "55443/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "surelay sing-box 55443/tcp"},
                    {"to": "51040/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": "surelay subscription 51040"},
                    {"to": "39433/tcp", "action": "ALLOW IN", "from": "198.51.100.11", "comment": "mmw-relay:alice:tcp"},
                    {"to": "52322/tcp (v6)", "action": "ALLOW IN", "from": "Anywhere (v6)", "comment": "surelay SSH current port"},
                ],
                ss_lines=[
                    "tcp LISTEN 0 4096 0.0.0.0:52322 0.0.0.0:*",
                    "tcp LISTEN 0 4096 0.0.0.0:39433 0.0.0.0:*",
                ],
            )
            env = {
                "SSH_PORT": "52322",
                "SURELAY_CARPOOL_ONLY": "true",
                "SURELAY_SECURITY_ONLY": "true",
                "ENABLE_IPV6_LISTEN": "false",
                "ENABLE_CUSTOM_DOMAIN": "false",
                "ENABLE_SUBSCRIPTION_SERVER": "false",
                "SSH_SOURCE_ALLOWLIST": "203.0.113.24/32",
            }
            hardener = CH.CarpoolHardener(
                env,
                root=root,
                runner=runner,
                ssh_connection="203.0.113.24 25900 10.0.0.8 52322",
            )
            summary = hardener.apply()
            self.assertEqual(summary["mode"], "carpool-only")
            self.assertIn("sing-box", summary["stopped_services"])
            self.assertIn("surelay-subscription", summary["stopped_services"])
            self.assertTrue(summary["preserved"]["qemu_guest_agent_active"])
            self.assertTrue(summary["preserved"]["mmw_agent_active"])
            self.assertFalse(enabled_default.exists())
            self.assertTrue(summary["nginx"]["nginx_restarted"])

            # Verify UFW state: only SSH allowlist and mmw-relay remain!
            remaining = {(r["to"], r["from"], r["comment"]) for r in runner.ufw_rules}
            self.assertEqual(
                remaining,
                {
                    ("52322/tcp", "203.0.113.24", "surelay SSH allowlist"),
                    ("39433/tcp", "198.51.100.11", "mmw-relay:alice:tcp"),
                },
            )
            self.assertIn("IPV6=no", (root / "etc/default/ufw").read_text(encoding="utf-8"))
            self.assertIn("LLMNR=no", (root / CH.LLMNR_DROPIN_REL).read_text(encoding="utf-8"))
            self.assertIn("disable_ipv6 = 1", (root / CH.IPV6_SYSCTL_REL).read_text(encoding="utf-8"))

            # Validation must pass cleanly now
            val = hardener.validate()
            self.assertTrue(val["ok"])

            # And fail if 5355 reappears
            runner.ss_lines.append("tcp LISTEN 0 4096 0.0.0.0:5355 0.0.0.0:*")
            with self.assertRaises(CH.CarpoolHardeningError):
                hardener.validate()

    def test_generator_defaults_and_validation_for_carpool_only(self):
        env = GEN.defaults({
            "SURELAY_CARPOOL_ONLY": "true",
            "SSH_PORT": "52322",
            "SSH_SOURCE_ALLOWLIST": "203.0.113.24/32",
            "ENABLE_CUSTOM_DOMAIN": "false",
            "ENABLE_SUBSCRIPTION_SERVER": "false",
        })
        self.assertEqual(env["SURELAY_SECURITY_ONLY"], "true")
        GEN.validate_env(env)

        bad_v6 = dict(env, ENABLE_IPV6_LISTEN="true")
        with self.assertRaises(GEN.ConfigError):
            GEN.validate_env(bad_v6)

        bad_ssh_v6 = dict(env, SSH_SOURCE_ALLOWLIST="2001:db8::1/128")
        with self.assertRaises(GEN.ConfigError):
            GEN.validate_env(bad_ssh_v6)

    def test_install_wizard_carpool_only_draft_and_summary(self):
        import surelay_install as SI
        draft = SI.initial_values("192.0.2.55", carpool_only=True)
        self.assertEqual(draft["SURELAY_CARPOOL_ONLY"], "true")
        self.assertEqual(draft["SURELAY_SECURITY_ONLY"], "true")
        self.assertEqual(draft["ENABLE_CUSTOM_DOMAIN"], "false")
        self.assertEqual(draft["ENABLE_SUBSCRIPTION_SERVER"], "false")
        wizard = SI.Wizard(draft, carpool_only=True)
        wizard.keys_confirmed = True
        wizard.values["SSH_SOURCE_ALLOWLIST"] = "203.0.113.24"
        os.environ.pop("SSH_CONNECTION", None)
        validated = wizard.validate()
        self.assertEqual(validated["SSH_SOURCE_ALLOWLIST"], "203.0.113.24/32")
        self.assertIn("拼车落地机纯净底座", wizard.summary())

    def test_carpool_apply_removes_uncommented_ssh_anywhere_rule_and_reloads_stale_v6_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/os-release").parent.mkdir(parents=True, exist_ok=True)
            (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n', encoding="utf-8")
            (root / "etc/systemd").mkdir(parents=True, exist_ok=True)
            (root / "etc/default").mkdir(parents=True, exist_ok=True)
            # Simulate 06-install-ufw.sh having already written IPV6=no before carpool_hardening.py runs
            (root / "etc/default/ufw").write_text("IPV6=no\n", encoding="utf-8")
            runner = FakeRunner(
                active_services={"qemu-guest-agent"},
                ufw_rules=[
                    {"to": "22/tcp", "action": "ALLOW IN", "from": "Anywhere", "comment": ""},
                    {"to": "22/tcp (v6)", "action": "ALLOW IN", "from": "Anywhere (v6)", "comment": ""},
                ],
                ss_lines=["tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*"],
            )
            env = {
                "SSH_PORT": "22",
                "SURELAY_CARPOOL_ONLY": "true",
                "SURELAY_SECURITY_ONLY": "true",
                "ENABLE_IPV6_LISTEN": "false",
                "ENABLE_CUSTOM_DOMAIN": "false",
                "ENABLE_SUBSCRIPTION_SERVER": "false",
                "SSH_SOURCE_ALLOWLIST": "203.0.113.24/32",
            }
            hardener = CH.CarpoolHardener(
                env,
                root=root,
                runner=runner,
                ssh_connection="203.0.113.24 25900 10.0.0.8 22",
            )
            hardener.apply()
            self.assertEqual(
                {(r["to"], r["from"], r["comment"]) for r in runner.ufw_rules},
                {("22/tcp", "203.0.113.24", "surelay SSH allowlist")},
            )
            self.assertTrue(hardener.validate()["ok"])

    def test_llmnr_dropin_repairs_restrictive_0700_resolved_conf_d_and_restarts(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/os-release").parent.mkdir(parents=True, exist_ok=True)
            (root / "etc/os-release").write_text('ID=debian\nVERSION_ID="12"\n', encoding="utf-8")
            dropin = root / CH.LLMNR_DROPIN_REL
            dropin.parent.mkdir(parents=True, exist_ok=True)
            # Simulate prior run under umask 077: file already written, but resolved.conf.d is 0700!
            dropin.write_text(CH.LLMNR_DROPIN_CONTENT, encoding="utf-8")
            (root / "etc/default").mkdir(parents=True, exist_ok=True)
            (root / "etc/default/ufw").write_text("IPV6=no\n", encoding="utf-8")
            (root / CH.IPV6_SYSCTL_REL).parent.mkdir(parents=True, exist_ok=True)
            (root / CH.IPV6_SYSCTL_REL).write_text(CH.IPV6_SYSCTL_CONTENT, encoding="utf-8")

            chmod_calls = []
            real_chmod = os.chmod
            real_stat = Path.stat
            mode_overrides = {dropin.parent.resolve(): 0o040700}

            def fake_chmod(target, mode, *args, **kwargs):
                p = Path(target).resolve()
                chmod_calls.append((p, mode))
                if p in mode_overrides:
                    mode_overrides[p] = 0o040000 | (mode & 0o777)
                return real_chmod(target, mode, *args, **kwargs)

            def fake_stat(path_obj: Path, *args, **kwargs):
                st = real_stat(path_obj, *args, **kwargs)
                resolved = path_obj.resolve()
                if resolved in mode_overrides:
                    vals = list(st)
                    vals[0] = mode_overrides[resolved]
                    return os.stat_result(vals)
                return st

            runner = FakeRunner(
                active_services={"systemd-resolved", "qemu-guest-agent"},
                ufw_rules=[{"to": "58679/tcp", "action": "ALLOW IN", "from": "203.0.113.24", "comment": "surelay SSH allowlist"}],
                ss_lines=["tcp LISTEN 0 4096 0.0.0.0:58679 0.0.0.0:*"],
            )
            env = {
                "SSH_PORT": "58679",
                "SURELAY_CARPOOL_ONLY": "true",
                "SURELAY_SECURITY_ONLY": "true",
                "ENABLE_IPV6_LISTEN": "false",
                "ENABLE_CUSTOM_DOMAIN": "false",
                "ENABLE_SUBSCRIPTION_SERVER": "false",
                "SSH_SOURCE_ALLOWLIST": "203.0.113.24/32",
            }
            hardener = CH.CarpoolHardener(
                env,
                root=root,
                runner=runner,
                ssh_connection="203.0.113.24 25900 10.0.0.8 58679",
            )
            with mock.patch("os.chmod", side_effect=fake_chmod), mock.patch.object(Path, "stat", autospec=True, side_effect=fake_stat):
                with self.assertRaises(CH.CarpoolHardeningError) as ctx:
                    hardener.validate()
                self.assertIn("resolved.conf.d", str(ctx.exception))

                summary = hardener.apply()
                self.assertTrue(summary["llmnr_dropin_updated"])
                self.assertIn((dropin.parent.resolve(), 0o755), chmod_calls)
                self.assertIn(["systemctl", "restart", "systemd-resolved"], runner.calls)
                self.assertTrue(hardener.validate()["ok"])

    def test_atomic_write_enforces_0755_on_public_parent_under_umask_077_only(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            public_target = root / "etc/systemd/resolved.conf.d/99-surelay-no-llmnr.conf"
            private_target = root / "root/surelay-backups/meta-0.json"
            chmod_calls = []
            real_chmod = os.chmod

            def spy_chmod(target, mode, *args, **kwargs):
                chmod_calls.append((Path(target).resolve(), mode))
                return real_chmod(target, mode, *args, **kwargs)

            old_umask = os.umask(0o077)
            try:
                with mock.patch("os.chmod", side_effect=spy_chmod):
                    CH.atomic_write(public_target, "test=1\n", 0o644)
                    CH.atomic_write(private_target, "{}\n", 0o600)
            finally:
                os.umask(old_umask)

            self.assertIn((public_target.parent.resolve(), 0o755), chmod_calls)
            self.assertNotIn((private_target.parent.resolve(), 0o755), chmod_calls)


if __name__ == "__main__":
    unittest.main()
