"""On-host A/B setup contract; offline, without SSH, root, or VPS."""
import importlib.util
import io
import json
import os
import pathlib
import pty
import subprocess
import tempfile
import yaml
import sys
from contextlib import redirect_stdout
from unittest import TestCase, mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
LINUX = ROOT / "deploy/linux"


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, LINUX / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(LINUX))
import cascade_deploy_common as common
b_script = load("local_install_b", "install-cascade-b.py")
a_script = load("local_install_a", "install-cascade-a.py")

COMMIT = "a" * 40
UPSTREAM = {"server_addr": "8.8.4.4:443", "outer_sni": "8.8.4.4",
            "psk": "unique-B-secret-abcdefghi", "ca_pem": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"}


class LocalInstallTests(TestCase):
    def test_sni_accepts_plain_host_or_pasted_link_but_never_an_http_url_as_sni(self):
        self.assertEqual(common.ask_sni("212.193.0.103", "cdn2.selmedia.ru"), "cdn2.selmedia.ru")
        self.assertEqual(common.ask_sni("212.193.0.103", "[cdn2.selmedia.ru](http://cdn2.selmedia.ru)"), "cdn2.selmedia.ru")
        self.assertEqual(common.ask_sni("212.193.0.103", "https://cdn2.selmedia.ru/"), "cdn2.selmedia.ru")
        for invalid in ("[cdn2.selmedia.ru](http://other.example)",
                        "https://cdn2.selmedia.ru/path", "https://user@cdn2.selmedia.ru",
                        "[cdn2.selmedia.ru](javascript:alert(1))"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                common.ask_sni("212.193.0.103", invalid)

    def test_b_pasted_markdown_sni_reaches_plan_without_remote_install(self):
        with mock.patch.object(sys, "argv", ["install-cascade-b.py"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["212.193.0.103",
                 "[cdn2.selmedia.ru](http://cdn2.selmedia.ru)", "no", "no"]), \
             mock.patch.object(common, "pinned_source") as source, \
             mock.patch.object(common, "local_install") as install, \
             redirect_stdout(io.StringIO()) as output:
            b_script.main()
        self.assertIn("TLS SNI: cdn2.selmedia.ru", output.getvalue())
        self.assertNotIn("http://", output.getvalue())
        source.assert_not_called()
        install.assert_not_called()

    def test_bad_pasted_sni_reprompts_instead_of_aborting_install(self):
        with mock.patch("builtins.input", side_effect=["https://cdn2.selmedia.ru/path", "cdn2.selmedia.ru"]) as read, \
             redirect_stdout(io.StringIO()) as output:
            self.assertEqual(common.ask_sni("212.193.0.103"), "cdn2.selmedia.ru")
        self.assertEqual(read.call_count, 2)
        self.assertIn("только имя хоста", output.getvalue())

    def test_tls_choice_requires_dns_and_prompts_token_hidden(self):
        with mock.patch("builtins.input", return_value="yes"), \
             mock.patch.object(common.getpass, "getpass", return_value="cf-secret-token") as hidden:
            self.assertEqual(common.ask_tls("b.example.org"), "cf-secret-token")
            hidden.assert_called_once()
        with mock.patch("builtins.input") as read, mock.patch.object(common.getpass, "getpass") as hidden:
            self.assertIsNone(common.ask_tls("8.8.4.4"))
            read.assert_not_called()
            hidden.assert_not_called()
        with self.assertRaisesRegex(ValueError, "домен"):
            common.ask_tls("8.8.4.4", mode="letsencrypt")
        with self.assertRaisesRegex(ValueError, "configure-only"):
            common.ask_tls("b.example.org", mode="letsencrypt", configure_only=True)

    def test_remote_installer_reads_cloudflare_token_from_pipe_without_export(self):
        # Exercise the actual installer preamble without running apt/systemctl.
        script = (LINUX / "install-remote.sh").read_text().split("if [ -n \"$SOURCE_BRANCH\" ]", 1)[0]
        assert 'CLOUDFLARE_TOKEN_STDIN' in script
        env = dict(os.environ, CLOUDFLARE_TOKEN_STDIN="1", CLOUDFLARE_API_TOKEN="")
        result = subprocess.run(["bash", "-c", script + "\n[ \"$CF_TOKEN\" = cf-secret-token ] && ! env | grep -q '^CF_TOKEN='"],
                                input="cf-secret-token\n", text=True, capture_output=True, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("cf-secret-token", result.stdout + result.stderr)
        missing = subprocess.run(["bash", "-c", script], input="", text=True, capture_output=True, env=env)
        self.assertNotEqual(missing.returncode, 0)

    def test_cascade_installer_transports_cloudflare_token_only_by_stdin(self):
        with mock.patch.object(common.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run, \
             mock.patch.object(common, "node", return_value="configured\n") as migrate:
            common.local_install("b.example.org", "branch", COMMIT, cloudflare_token="cf-secret-token")
        migrate.assert_called_once_with(["use-le-cert", "--sni", "b.example.org"])
        self.assertEqual(run.call_args.kwargs["input"], "cf-secret-token\n")
        self.assertNotIn("cf-secret-token", repr(run.call_args.args[0]))
        self.assertNotIn("cf-secret-token", repr(run.call_args.kwargs["env"]))
        self.assertEqual(run.call_args.kwargs["env"]["CLOUDFLARE_TOKEN_STDIN"], "1")
        self.assertEqual(run.call_args.kwargs["env"]["PRINT_CLIENT_CONFIG"], "0")

    def test_b_le_mode_prompts_secret_before_plan_and_handoff_uses_system_trust(self):
        le_upstream = {key: value for key, value in UPSTREAM.items() if key != "ca_pem"}
        le_upstream["outer_sni"] = "b.example.org"
        with mock.patch.object(sys, "argv", ["install-cascade-b.py"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["8.8.4.4", "b.example.org", "yes", "yes"]), \
             mock.patch.object(common.getpass, "getpass", return_value="cf-secret-token") as hidden, \
             mock.patch.object(common, "pinned_source", return_value=("branch", COMMIT)), \
             mock.patch.object(common, "local_install") as install, \
             mock.patch.object(common, "require_active"), \
             mock.patch.object(common, "node", return_value=json.dumps(le_upstream)):
            with redirect_stdout(io.StringIO()) as out:
                b_script.main()
        hidden.assert_called_once()
        self.assertNotIn("cf-secret-token", out.getvalue())
        self.assertEqual(install.call_args.kwargs["cloudflare_token"], "cf-secret-token")
        self.assertEqual(common.decode_handoff(out.getvalue().splitlines()[-2])[0], le_upstream)

    def test_curl_bootstrap_invokes_local_installer_without_ssh_or_checkout_steps(self):
        wrapper = LINUX / "install-cascade.sh"
        with tempfile.TemporaryDirectory() as temp:
            directory = pathlib.Path(temp)
            log = directory / "calls"
            for name, content in {
                "git": "#!/bin/sh\nprintf 'git %s\\n' \"$*\" >> \"$LOG\"\nfor last; do :; done\nmkdir -p \"$last\"\n",
                "sudo": "#!/bin/sh\nprintf 'sudo %s\\n' \"$*\" >> \"$LOG\"\n",
                "python3": "#!/bin/sh\nprintf 'python3 %s\\n' \"$*\" >> \"$LOG\"\n",
            }.items():
                path = directory / name
                path.write_text(content)
                path.chmod(0o755)
            env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ["PATH"], LOG=str(log))
            for role in ("a", "b"):
                master, slave = pty.openpty()
                try:
                    result = subprocess.run(["bash", str(wrapper), role], input=None, stdin=slave,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            text=True, env=env, timeout=10)
                finally:
                    os.close(master)
                    os.close(slave)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = log.read_text()
                self.assertIn("git clone --quiet --depth 1 --branch arena/9e20ca62-aetherlink", calls)
                self.assertIn("https://github.com/zuznpsecko-cell/AetherLink.git", calls)
                self.assertIn("install-cascade-" + role + ".py", calls)
            self.assertNotIn("sshpass", log.read_text())
        result = subprocess.run(["bash", str(wrapper), "b"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("терминал", result.stderr)

    def test_public_addresses_only_for_on_host_setup(self):
        for address in ("127.0.0.1", "10.0.0.1", "169.254.1.1", "0.0.0.0"):
            with self.subTest(address=address), self.assertRaises(ValueError):
                common.valid_host(address)
        self.assertEqual(common.valid_host("8.8.8.8"), "8.8.8.8")

    def test_handoff_is_one_line_and_roundtrips_cert_and_psk(self):
        token = common.encode_handoff(UPSTREAM, COMMIT)
        self.assertTrue(token.startswith("ALB1."))
        self.assertNotIn("\n", token)
        self.assertNotIn(UPSTREAM["psk"], token)
        self.assertEqual(common.decode_handoff(token), (UPSTREAM, COMMIT))
        for invalid in ("bad", token[:-1] + "!", token + "x", "ALB1." + "a" * 100000):
            with self.assertRaises(ValueError):
                common.decode_handoff(invalid)

    def test_source_pinning_refuses_unpublished_or_modified_checkout(self):
        with mock.patch.object(common, "git", side_effect=["branch", COMMIT, "b" * 40]), \
             mock.patch.object(common.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaisesRegex(ValueError, "origin"):
                common.pinned_source()
        with mock.patch.object(common, "git", side_effect=["branch", COMMIT]), \
             mock.patch.object(common.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)):
            with self.assertRaisesRegex(ValueError, "изменения"):
                common.pinned_source()
        with mock.patch.object(common.subprocess, "check_output", return_value="branch\n") as git:
            self.assertEqual(common.git("branch", "--show-current"), "branch")
            self.assertIn(f"safe.directory={common.REPO}", git.call_args.args[0])

    def test_b_confirms_before_install_and_prints_pasteable_secret(self):
        with mock.patch.object(sys, "argv", ["install-cascade-b.py"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["8.8.4.4", "", "yes"]), \
             mock.patch.object(common, "pinned_source", return_value=("arena/9e20ca62-aetherlink", COMMIT)), \
             mock.patch.object(common, "local_install") as install, \
             mock.patch.object(common, "require_active"), \
             mock.patch.object(common, "node", return_value=json.dumps(UPSTREAM)) as node:
            with redirect_stdout(io.StringIO()) as output:
                b_script.main()
        self.assertIn("ALB1.", output.getvalue())
        self.assertNotIn(UPSTREAM["psk"], output.getvalue())
        install.assert_called_once()
        self.assertIn("export-b", node.call_args.args[0])
        self.assertNotIn("sudo", repr(node.call_args))
        self.assertNotIn("ssh", repr(node.call_args))

    def test_a_pastes_token_hidden_and_configures_after_install(self):
        token = common.encode_handoff(UPSTREAM, COMMIT)
        with mock.patch.object(sys, "argv", ["install-cascade-a.py"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["1.0.0.1", "", "yes"]), \
             mock.patch.object(a_script.getpass, "getpass", return_value=token) as secret, \
             mock.patch.object(common, "pinned_source", return_value=("arena/9e20ca62-aetherlink", COMMIT)), \
             mock.patch.object(common, "local_install") as install, \
             mock.patch.object(common, "node", return_value="configured\n") as node:
            with redirect_stdout(io.StringIO()) as output:
                a_script.main()
        self.assertEqual(secret.call_count, 1)
        self.assertNotIn(token, output.getvalue())
        self.assertNotIn(UPSTREAM["psk"], output.getvalue())
        install.assert_called_once()
        self.assertIn("configure-a", node.call_args.args[0])
        self.assertEqual(json.loads(node.call_args.kwargs["payload"]), UPSTREAM)

    def test_a_le_choice_uses_own_cloudflare_token_not_b_handoff(self):
        token = common.encode_handoff(UPSTREAM, COMMIT)
        with mock.patch.object(sys, "argv", ["install-cascade-a.py"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["1.0.0.1", "a.example.org", "yes", "yes"]), \
             mock.patch.object(a_script.getpass, "getpass", side_effect=[token, "a-cf-secret"]) as hidden, \
             mock.patch.object(common, "pinned_source", return_value=("branch", COMMIT)), \
             mock.patch.object(common, "local_install") as install, \
             mock.patch.object(common, "node", return_value="configured\n") as configure:
            with redirect_stdout(io.StringIO()) as out:
                a_script.main()
        self.assertEqual(hidden.call_count, 2)
        self.assertNotIn("a-cf-secret", out.getvalue())
        self.assertEqual(install.call_args.kwargs["cloudflare_token"], "a-cf-secret")
        self.assertEqual(json.loads(configure.call_args.kwargs["payload"]), UPSTREAM)

    def test_cancel_or_wrong_commit_never_installs_or_contacts_b(self):
        token = common.encode_handoff(UPSTREAM, COMMIT)
        for reply, commit in (("no", COMMIT), ("yes", "b" * 40)):
            with self.subTest(reply=reply, commit=commit), \
                 mock.patch.object(sys, "argv", ["install-cascade-a.py"]), \
                 mock.patch.object(common.os, "geteuid", return_value=0), \
                 mock.patch("builtins.input", side_effect=["1.0.0.1", "", reply]), \
                 mock.patch.object(a_script.getpass, "getpass", return_value=token), \
                 mock.patch.object(common, "pinned_source", return_value=("branch", commit)), \
                 mock.patch.object(common, "local_install") as install, \
                 mock.patch.object(common, "node") as node:
                with redirect_stdout(io.StringIO()):
                    if reply == "no":
                        a_script.main()
                    else:
                        with self.assertRaises(SystemExit):
                            a_script.main()
                install.assert_not_called()
                node.assert_not_called()

    def test_b_configure_only_refuses_inactive_server_before_handoff(self):
        with mock.patch.object(sys, "argv", ["install-cascade-b.py", "--configure-only"]), \
             mock.patch.object(common.os, "geteuid", return_value=0), \
             mock.patch("builtins.input", side_effect=["8.8.4.4", "", "yes"]), \
             mock.patch.object(common, "pinned_source", return_value=("branch", COMMIT)), \
             mock.patch.object(common, "require_active", side_effect=RuntimeError("inactive")) as active, \
             mock.patch.object(common, "local_install") as install, \
             mock.patch.object(common, "node") as node:
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                b_script.main()
            active.assert_called_once()
            install.assert_not_called()
            node.assert_not_called()

    def test_helper_failure_redacts_secret_stdout_and_stderr(self):
        failure = subprocess.CompletedProcess([], 1, stdout=UPSTREAM["psk"], stderr=UPSTREAM["psk"])
        with mock.patch.object(common.subprocess, "run", return_value=failure):
            with self.assertRaises(RuntimeError) as error:
                common.node(["configure-a"], payload=json.dumps(UPSTREAM))
        self.assertNotIn(UPSTREAM["psk"], str(error.exception))

    def test_fresh_config_generation_keeps_psk_off_command_line(self):
        script = (LINUX / "install-remote.sh").read_text()
        code = script.split("<<'PYCONFIG' > \"$PREFIX/server.yaml\"\n", 1)[1].split("\nPYCONFIG", 1)[0]
        config = subprocess.run([sys.executable, "-", "/cert.pem", "/key.pem", "/fallback"],
                                cwd=ROOT, input=code, text=True, capture_output=True, check=True).stdout
        doc = yaml.safe_load(config)["server"]
        self.assertEqual(doc["listen"], "0.0.0.0:443")
        self.assertEqual(doc["tls_cert"], "/cert.pem")
        self.assertEqual(doc["local_static_root"], "/fallback")
        self.assertGreaterEqual(len(doc["psk"]), 32)
        self.assertNotIn(doc["psk"], script)

    def test_installer_has_no_password_transport_and_no_secret_in_command_or_env(self):
        with mock.patch.object(common.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            common.local_install("8.8.4.4", "branch", COMMIT)
        command = run.call_args.args[0]
        self.assertEqual(command[:1], ["bash"])
        self.assertNotIn("ssh", repr(command))
        self.assertEqual(run.call_args.kwargs["env"]["DOMAIN"], "8.8.4.4")
        self.assertEqual(run.call_args.kwargs["env"]["PRINT_CLIENT_CONFIG"], "0")
        self.assertNotIn(UPSTREAM["psk"], repr(run.call_args))
