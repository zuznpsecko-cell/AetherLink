#!/usr/bin/env python3
"""Offline regression tests for the two-node installer (no root, SSH or VPS)."""
import importlib.util
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("cascade_node", ROOT / "deploy/linux/cascade-node.py")
node = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(node)
CONTROLLER_SPEC = importlib.util.spec_from_file_location("cascade_pair", ROOT / "deploy/linux/install-cascade-pair.py")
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
