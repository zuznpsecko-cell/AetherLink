#!/usr/bin/env python3
"""Offline regression tests for the two-node installer (no root, SSH or VPS)."""
import importlib.util
import io
import json
import os
import pathlib
from contextlib import redirect_stdout
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cascade_node", ROOT / "deploy/linux/cascade-node.py")
node = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(node)
CONTROLLER_SPEC = importlib.util.spec_from_file_location("cascade_deploy_common", ROOT / "deploy/linux/cascade_deploy_common.py")
controller = importlib.util.module_from_spec(CONTROLLER_SPEC)
CONTROLLER_SPEC.loader.exec_module(controller)


def config(psk="inbound-secret-1234567890", cascade=None):
    server = {
        "listen": "0.0.0.0:443", "psk": psk, "tls_cert": "/opt/aetherlink/certs/cert.pem",
        "tls_key": "/opt/aetherlink/certs/key.pem", "local_static_root": "/opt/aetherlink/server/fallback",
        "egress": {"deny_private": True, "allow": [], "deny": []},
        "dns_upstream": ["1.1.1.1:53"],
    }
    if cascade is not None:
        server["cascade"] = cascade
    return {"server": server}


class CascadeConfigTests(unittest.TestCase):
    def setUp(self):
        self.b = {"server_addr": "203.0.113.20:443", "outer_sni": "b.example.org",
                  "psk": "outbound-secret-1234567890", "ca_pem": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"}

    def test_a_config_preserves_fields_and_generates_independent_tls_psk(self):
        doc = config()
        result = node.with_cascade(doc, self.b, managed=False)
        self.assertNotIn("cascade", doc["server"])
        self.assertEqual(result["server"]["psk"], doc["server"]["psk"])
        self.assertEqual(result["server"]["dns_upstream"], ["1.1.1.1:53"])
        self.assertEqual(result["server"]["cascade"], {
            "mode": "ru_direct_other_upstream", "upstream": self.b,
            "direct_cidrs": [], "upstream_cidrs": [],
            "direct_domains": [], "upstream_domains": [],
        })
        self.assertEqual(yaml.safe_load(yaml.safe_dump(result)), result)

    def test_rejects_unmanaged_existing_cascade_and_insecure_egress(self):
        with self.assertRaisesRegex(ValueError, "unmanaged"):
            node.with_cascade(config(cascade={"mode": "other"}), self.b, managed=False)
        doc = config()
        doc["server"]["egress"]["deny_private"] = False
        with self.assertRaisesRegex(ValueError, "deny_private"):
            node.with_cascade(doc, self.b, managed=False)

    def test_idempotent_managed_update_and_secret_separation(self):
        first = node.with_cascade(config(), self.b, managed=False)
        self.assertEqual(node.with_cascade(first, self.b, managed=True), first)
        first["server"]["cascade"]["direct_domains"] = ["internal.ru"]
        other = dict(self.b, server_addr="203.0.113.21:443")
        rotated = node.with_cascade(first, other, managed=True)["server"]["cascade"]
        self.assertEqual(rotated["upstream"]["server_addr"], other["server_addr"])
        self.assertEqual(rotated["direct_domains"], ["internal.ru"])
        with self.assertRaisesRegex(ValueError, "distinct"):
            node.with_cascade(config(psk=self.b["psk"]), self.b, managed=False)

    def test_refuses_bad_b_input_and_self_hop(self):
        for bad in [dict(self.b, psk="short"), dict(self.b, server_addr="127.0.0.1:443"),
                    dict(self.b, ca_pem=""), dict(self.b, surprise="ignored")]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                node.with_cascade(config(), bad, managed=False)
        with self.assertRaisesRegex(ValueError, "same address"):
            node.validate_addresses("203.0.113.20", "203.0.113.20")
        def alias(_name, *_args, **_kwargs):
            return [(2, 1, 6, "", ("203.0.113.10", 443))]
        with mock.patch.object(node.socket, "getaddrinfo", side_effect=alias):
            with self.assertRaisesRegex(ValueError, "resolves to A"):
                node.check_no_self_hop("a.example.org", "b.example.org")


class ControllerTests(unittest.TestCase):
    def test_interactive_b_collects_every_field_then_confirmation(self):
        answers = iter(["2", "ubuntu@203.0.113.20", "203.0.113.20", "", "", "yes"])
        args = SimpleNamespace(b_ssh=None, b_address=None, b_sni=None, bundle=None,
                               configure_only=None, yes=False)
        prompts = []
        def ask(text):
            prompts.append(text)
            return next(answers)
        controller.collect_inputs(args, "b", interactive=True, ask=ask)
        self.assertTrue(args.configure_only)
        self.assertEqual(args.b_sni, "203.0.113.20")
        self.assertEqual(args.bundle, "~/b.cascade-b.json")
        self.assertEqual(len(prompts), 5)
        self.assertTrue(controller.confirm_plan(args, "b", interactive=True, ask=ask))

    def test_interactive_a_plan_shows_b_endpoint_but_hides_psk(self):
        answers = iter(["1", "ubuntu@203.0.113.10", "203.0.113.10", "", "", "no"])
        args = SimpleNamespace(a_ssh=None, a_address=None, a_sni=None, bundle=None,
                               configure_only=None, yes=False)
        with redirect_stdout(io.StringIO()) as output:
            controller.collect_inputs(args, "a", interactive=True, ask=lambda _: next(answers))
            allowed = controller.confirm_plan(args, "a", interactive=True,
                                              ask=lambda _: next(answers), b_target="203.0.113.20:443")
        self.assertFalse(allowed)
        self.assertFalse(args.configure_only)
        self.assertIn("next hop B: 203.0.113.20:443", output.getvalue())
        self.assertNotIn("outbound-secret-1234567890", output.getvalue())

    def test_no_tty_requires_flags_and_yes_without_side_effects(self):
        args = SimpleNamespace(a_ssh=None, a_address=None, a_sni=None, bundle=None,
                               configure_only=None, yes=False)
        with self.assertRaisesRegex(ValueError, "--a-ssh"):
            controller.collect_inputs(args, "a", interactive=False)
        args.a_ssh, args.a_address, args.bundle = "ubuntu@203.0.113.10", "203.0.113.10", "~/b.cascade-b.json"
        controller.collect_inputs(args, "a", interactive=False)
        with self.assertRaisesRegex(ValueError, "--yes"):
            controller.confirm_plan(args, "a", interactive=False)
        args.yes = True
        self.assertTrue(controller.confirm_plan(args, "a", interactive=False))

    def test_noninteractive_main_refuses_install_without_yes(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            spec = importlib.util.spec_from_file_location("install_b_headless", ROOT / "deploy/linux/install-cascade-b.py")
            installer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(installer)
        with tempfile.TemporaryDirectory() as temp, \
             mock.patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: False)), \
             mock.patch.object(sys, "argv", ["install-cascade-b.py", "--b-ssh", "ubuntu@203.0.113.20",
                                              "--b-address", "203.0.113.20", "--bundle", str(pathlib.Path(temp) / "b.cascade-b.json")]), \
             mock.patch.object(controller, "install") as install:
            with self.assertRaises(SystemExit) as error:
                installer.main()
            self.assertEqual(error.exception.code, 1)
            install.assert_not_called()

    def test_cancel_does_not_run_remote_installer(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            spec = importlib.util.spec_from_file_location("install_b_cancel", ROOT / "deploy/linux/install-cascade-b.py")
            installer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(installer)
        with mock.patch.object(sys, "argv", ["install-cascade-b.py", "--b-ssh", "ubuntu@203.0.113.20",
                                              "--b-address", "203.0.113.20", "--bundle", "~/b.cascade-b.json", "--auth", "key"]), \
             mock.patch.object(controller, "confirm_plan", return_value=False), \
             mock.patch.object(installer, "deploy") as deploy:
            installer.main()
            deploy.assert_not_called()

    def test_rejects_shell_injection_and_colliding_targets(self):
        for bad in ["ubuntu@x;id", "-oProxyCommand=evil", "user@host with spaces", "user@host/../other"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                controller.ssh_target(bad)
        self.assertEqual(controller.ssh_target("ubuntu@203.0.113.20"), "ubuntu@203.0.113.20")
        with self.assertRaisesRegex(ValueError, "same address"):
            node.validate_addresses("203.0.113.20", "203.0.113.20")

    def test_source_must_match_published_branch(self):
        responses = ["arena/example", "f" * 40, "tracked files", "e" * 40 + "\trefs/heads/arena/example"]
        with mock.patch.object(controller, "git", side_effect=responses), \
             mock.patch.object(controller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(ValueError, "origin branch"):
                controller.pinned_source()

    def test_a_refuses_mismatched_b_commit_before_installing(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            spec = importlib.util.spec_from_file_location("install_a", ROOT / "deploy/linux/install-cascade-a.py")
            installer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(installer)
        args = SimpleNamespace(a_address="203.0.113.10", a_sni=None,
                               a_ssh="ubuntu@203.0.113.10", bundle="secret.json", configure_only=False)
        upstream = {"server_addr": "203.0.113.20:443", "outer_sni": "203.0.113.20",
                    "psk": "outbound-secret-1234567890"}
        with mock.patch.object(controller, "read_bundle", return_value={"source_commit": "b" * 40, "upstream": upstream}), \
             mock.patch.object(controller, "pinned_source", return_value=("arena/example", "a" * 40)), \
             mock.patch.object(controller, "install") as install:
            with self.assertRaisesRegex(ValueError, "same checkout"):
                installer.deploy(args)
            install.assert_not_called()

    def test_separate_b_then_a_use_ip_sni_without_exposing_psk_in_command(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            def load(filename, name):
                spec = importlib.util.spec_from_file_location(name, ROOT / "deploy/linux" / filename)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                return module
            install_b = load("install-cascade-b.py", "install_b")
            install_a = load("install-cascade-a.py", "install_a")
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "handoff.cascade-b.json"
            upstream = {"server_addr": "203.0.113.20:443", "outer_sni": "203.0.113.20",
                        "psk": "outbound-secret-1234567890", "ca_pem": "-----BEGIN CERTIFICATE-----\nabc\n"}
            with mock.patch.object(controller, "pinned_source", return_value=("arena/example", "a" * 40)), \
                 mock.patch.object(controller, "install"), \
                 mock.patch.object(controller, "upload", return_value="/tmp/helper"), \
                 mock.patch.object(controller, "cleanup"), \
                 mock.patch.object(controller, "remote", return_value=json.dumps(upstream)) as b_remote:
                install_b.deploy(SimpleNamespace(b_address="203.0.113.20", b_sni=None,
                    b_ssh="ubuntu@203.0.113.20", bundle=str(path), configure_only=False))
                self.assertIn("--sni 203.0.113.20", b_remote.call_args.args[1])
            self.assertEqual(controller.read_bundle(path)["source_commit"], "a" * 40)
            with mock.patch.object(controller, "pinned_source", return_value=("arena/example", "a" * 40)), \
                 mock.patch.object(controller, "install"), \
                 mock.patch.object(controller, "upload", return_value="/tmp/helper"), \
                 mock.patch.object(controller, "cleanup"), \
                 mock.patch.object(controller, "remote", return_value="configured") as a_remote:
                install_a.deploy(SimpleNamespace(a_address="203.0.113.10", a_sni=None,
                    a_ssh="ubuntu@203.0.113.10", bundle=str(path), configure_only=False))
                command = a_remote.call_args.args[1]
                self.assertIn("--a-sni 203.0.113.10", command)
                self.assertNotIn(upstream["psk"], command)
                self.assertEqual(json.loads(a_remote.call_args.kwargs["payload"]), upstream)

    def test_private_handoff_file_refuses_overwrite_and_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "b.cascade-b.json"
            b = {"server_addr": "203.0.113.20:443", "outer_sni": "203.0.113.20",
                 "psk": "a-random-outbound-secret-123456789"}
            controller.write_bundle(path, b, "a" * 40)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(controller.read_bundle(path)["upstream"], b)
            with self.assertRaisesRegex(ValueError, "already exists"):
                controller.write_bundle(path, b, "a" * 40)
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                controller.read_bundle(path)
            link = pathlib.Path(temp) / "linked.cascade-b.json"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                controller.read_bundle(link)

    def test_password_mode_rejects_yes_even_with_tty(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            spec = importlib.util.spec_from_file_location("install_b_password_yes", ROOT / "deploy/linux/install-cascade-b.py")
            installer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(installer)
        with mock.patch.object(sys, "argv", ["install-cascade-b.py", "--yes"]), \
             mock.patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)), \
             mock.patch.object(controller.getpass, "getpass") as secret, \
             mock.patch.object(installer, "deploy") as deploy:
            with self.assertRaises(SystemExit):
                installer.main()
            secret.assert_not_called()
            deploy.assert_not_called()

    def test_password_mode_cancellation_never_uses_ssh(self):
        with mock.patch.dict(sys.modules, {"cascade_deploy_common": controller}):
            spec = importlib.util.spec_from_file_location("install_b_password_cancel", ROOT / "deploy/linux/install-cascade-b.py")
            installer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(installer)
        with tempfile.TemporaryDirectory() as temp, \
             mock.patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)), \
             mock.patch.object(sys, "argv", ["install-cascade-b.py", "--b-ssh", "ubuntu@203.0.113.20",
                                              "--b-address", "203.0.113.20", "--bundle", str(pathlib.Path(temp) / "b.cascade-b.json")]), \
             mock.patch.object(controller, "confirm_plan", return_value=False), \
             mock.patch.object(controller.getpass, "getpass", side_effect=["ssh-secret", "sudo-secret"]) as hidden, \
             mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"), \
             mock.patch.object(installer, "deploy") as deploy, \
             mock.patch.object(controller, "prepare_auth") as probe:
            with mock.patch("builtins.input", side_effect=["1", ""]):
                installer.main()
            self.assertEqual(hidden.call_count, 2)
            deploy.assert_not_called()
            probe.assert_not_called()

    def test_passwords_collected_hidden_and_never_required_on_key_mode(self):
        args = SimpleNamespace(auth="password", b_ssh="ubuntu@203.0.113.20")
        answers = iter(["ssh-only-secret", "sudo-only-secret"])
        with redirect_stdout(io.StringIO()) as out, \
             mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"):
            credentials = controller.collect_credentials(args, "b", interactive=True,
                secret_ask=lambda _: next(answers))
        self.assertEqual(credentials.ssh_password, "ssh-only-secret")
        self.assertEqual(credentials.sudo_password, "sudo-only-secret")
        self.assertNotIn("secret", out.getvalue())
        with mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"):
            with self.assertRaisesRegex(ValueError, "терминал"):
                controller.collect_credentials(args, "b", interactive=False)
        args.auth = "key"
        self.assertIsNone(controller.collect_credentials(args, "b", interactive=False))

    def test_sshpass_reads_password_from_fd_not_argv_or_environment(self):
        credentials = controller.PasswordCredentials("ssh-only-secret", "sudo-only-secret")
        def fake_run(cmd, **kwargs):
            fd = kwargs["pass_fds"][0]
            self.assertEqual(__import__("os").read(fd, 100), b"ssh-only-secret\n")
            self.assertNotIn("ssh-only-secret", repr(cmd))
            self.assertIn("StrictHostKeyChecking=yes", cmd)
            self.assertIn("BatchMode=no", cmd)
            self.assertEqual(kwargs["input"], "ordinary payload")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        with mock.patch.object(controller.subprocess, "run", side_effect=fake_run):
            controller.set_credentials(credentials)
            try:
                self.assertEqual(controller.remote("ubuntu@203.0.113.20", "echo test", "ordinary payload"), "ok")
            finally:
                controller.set_credentials(None)

    def test_password_fd_reaches_real_child_process_without_argv_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = pathlib.Path(directory) / "sshpass"
            fake.write_text("#!/usr/bin/python3\nimport os, sys\n"
                            "assert sys.argv[1] == '-d'\n"
                            "password = os.read(int(sys.argv[2]), 100).decode()\n"
                            "assert password == 'ssh-only-secret\\n'\n"
                            "assert 'ssh-only-secret' not in repr(sys.argv)\n"
                            "assert sys.stdin.read() == 'payload'\n"
                            "print('child-ok')\n")
            fake.chmod(0o700)
            credentials = controller.PasswordCredentials("ssh-only-secret", "sudo-only-secret")
            with mock.patch.dict(os.environ, {"PATH": directory + os.pathsep + os.environ["PATH"]}):
                controller.set_credentials(credentials)
                try:
                    self.assertEqual(controller.remote("ubuntu@203.0.113.20", "true", "payload").strip(), "child-ok")
                finally:
                    controller.set_credentials(None)

    def test_sudo_password_only_on_stdin_before_json(self):
        credentials = controller.PasswordCredentials("ssh-only-secret", "sudo-only-secret")
        credentials.sudo_required = True
        def fake_run(cmd, **kwargs):
            self.assertNotIn("sudo-only-secret", repr(cmd))
            self.assertIn("sudo -k -S -p '' python3", cmd[-1])
            self.assertEqual(kwargs["input"], "sudo-only-secret\n{\"test\": true}")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        with mock.patch.object(controller.subprocess, "run", side_effect=fake_run):
            controller.set_credentials(credentials)
            try:
                controller.remote("ubuntu@203.0.113.20", "sudo -n python3 helper", '{"test": true}')
            finally:
                controller.set_credentials(None)

    def test_sudo_probe_checks_password_before_install_and_redacts_failure(self):
        credentials = controller.PasswordCredentials("ssh-only-secret", "sudo-only-secret")
        outcomes = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0),
                    subprocess.CompletedProcess([], 0)]
        with mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"), \
             mock.patch.object(controller, "_ssh_result", side_effect=outcomes) as probe:
            controller.set_credentials(credentials)
            try:
                controller.prepare_auth("ubuntu@203.0.113.20")
                self.assertEqual(probe.call_args_list[0].args[1], "sudo -k -n true")
                self.assertTrue(credentials.sudo_required)
                self.assertEqual(probe.call_args.args[1], "sudo -n -v")
            finally:
                controller.set_credentials(None)
        bad = controller.PasswordCredentials("ssh-only-secret", "sudo-only-secret")
        with mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"), \
             mock.patch.object(controller, "_ssh_result", return_value=subprocess.CompletedProcess([], 5)):
            controller.set_credentials(bad)
            try:
                with self.assertRaisesRegex(RuntimeError, "SSH-пароль") as error:
                    controller.prepare_auth("ubuntu@203.0.113.20")
                self.assertNotIn(bad.ssh_password, str(error.exception))
            finally:
                controller.set_credentials(None)

    def test_root_login_uses_password_without_sudo_binary(self):
        credentials = controller.PasswordCredentials("root-ssh-secret", "root-ssh-secret")
        with mock.patch.object(controller.shutil, "which", return_value="/usr/bin/sshpass"), \
             mock.patch.object(controller.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout="ok")) as run:
            controller.set_credentials(credentials)
            try:
                controller.prepare_auth("root@203.0.113.20")
                controller.remote("root@203.0.113.20", "sudo -n python3 helper", '{"test": true}')
                command = run.call_args.args[0][-1]
                self.assertEqual(command, "python3 helper")
                self.assertEqual(run.call_args.kwargs["input"], '{"test": true}')
            finally:
                controller.set_credentials(None)

    def test_ssh_never_exposes_remote_secret_errors(self):
        failure = subprocess.CompletedProcess([], 1, stdout="psk: SUPERSECRET", stderr="SUPERSECRET")
        with mock.patch.object(controller.subprocess, "run", return_value=failure) as call:
            with self.assertRaises(RuntimeError) as error:
                controller.remote("ubuntu@b.example.org", "sudo -n export-b")
        self.assertNotIn("SUPERSECRET", str(error.exception))
        cmd = call.call_args.args[0]
        self.assertIn("StrictHostKeyChecking=yes", cmd)
        self.assertIn("BatchMode=yes", cmd)


class HostSideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.conf = root / "server.yaml"
        self.conf.write_text(yaml.safe_dump(config(), sort_keys=False), encoding="utf-8")
        self.conf.chmod(0o640)
        self.patch_config = mock.patch.object(node, "CONFIG", self.conf)
        self.patch_lock = mock.patch.object(node, "LOCK", root / "lock")
        self.patch_config.start()
        self.patch_lock.start()
        self.addCleanup(self.patch_config.stop)
        self.addCleanup(self.patch_lock.stop)
        self.b = {"server_addr": "203.0.113.20:443", "outer_sni": "b.example.org",
                  "psk": "outbound-secret-1234567890"}

    def test_export_b_checks_san_and_direct_only_and_pins_private_leaf(self):
        root = pathlib.Path(self.tmp.name)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=b.example.org",
                        "-addext", "basicConstraints=critical,CA:FALSE",
                        "-addext", "extendedKeyUsage=serverAuth",
                        "-addext", "subjectAltName=DNS:b.example.org,IP:203.0.113.20"],
                       check=True, capture_output=True)
        doc = config(psk=self.b["psk"])
        doc["server"]["tls_cert"] = str(cert)
        self.conf.write_text(yaml.safe_dump(doc), encoding="utf-8")
        exported = node.export_b("203.0.113.20", "b.example.org")
        self.assertEqual(exported["psk"], self.b["psk"])
        self.assertEqual(exported["ca_pem"], cert.read_text())
        self.assertEqual(node.export_b("203.0.113.20", "203.0.113.20")["outer_sni"], "203.0.113.20")
        with self.assertRaisesRegex(ValueError, "does not cover"):
            node.export_b("203.0.113.20", "different.example.org")
        doc["server"]["cascade"] = {"mode": "ru_direct_other_upstream"}
        self.conf.write_text(yaml.safe_dump(doc), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "direct-only"):
            node.export_b("203.0.113.20", "b.example.org")

    def test_a_config_rollback_and_idempotence(self):
        old = self.conf.read_text()
        with mock.patch.object(node, "probe_b") as probe, mock.patch.object(node, "service") as service, \
             mock.patch.object(node, "check_certificate"), mock.patch.object(node.time, "sleep"):
            service.side_effect = [RuntimeError("failed"), None]
            with self.assertRaisesRegex(RuntimeError, "restored"):
                node.configure_a(self.b, "203.0.113.10", "a.example.org")
            self.assertEqual(self.conf.read_text(), old)
            self.assertEqual(self.conf.stat().st_mode & 0o777, 0o640)
            self.assertEqual(probe.call_count, 1)
            service.reset_mock(side_effect=True)
            self.assertEqual(node.configure_a(self.b, "203.0.113.10", "a.example.org"), "configured")
            self.assertEqual(node.configure_a(self.b, "203.0.113.10", "a.example.org"), "unchanged")
            self.assertTrue(self.conf.read_text().startswith(node.MARKER))
            self.assertEqual(self.conf.stat().st_mode & 0o777, 0o640)


if __name__ == "__main__":
    unittest.main()
