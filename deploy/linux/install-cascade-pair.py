#!/usr/bin/env python3
"""Provision two Ubuntu servers as client -> A (RU) -> B (other traffic).

Run on an admin machine with verified SSH host keys and passwordless sudo. No
VPS credentials or PSKs are accepted on the command line. New installs use
self-signed identities; A adds B's cert as a trust anchor, and clients must
trust A's certificate.
"""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
SSH_FLAGS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", "ConnectTimeout=10"]
HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def valid_host(value):
    if not HOST_RE.fullmatch(value) or ".." in value:
        raise ValueError("expected an IPv4 address or ASCII hostname")
    return value


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def ssh_target(value):
    if not re.fullmatch(r"(?:[a-z_][a-z0-9_-]*@)?[A-Za-z0-9][A-Za-z0-9.-]*", value):
        raise ValueError("use an SSH target like ubuntu@203.0.113.10")
    valid_host(value.rsplit("@", 1)[-1])
    return value


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def pinned_source():
    branch = git("branch", "--show-current")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch):
        raise ValueError("checkout a named branch before installing")
    head = git("rev-parse", "HEAD")
    # Untracked test caches or notes do not affect the deployed commit; edits
    # to tracked code must be committed before pinning a version.
    if subprocess.run(["git", "-C", str(REPO), "diff", "--quiet", "HEAD"]).returncode:
        raise ValueError("commit and push tracked changes before deployment")
    git("ls-files", "--error-unmatch", "deploy/linux/install-cascade-pair.py", "deploy/linux/cascade-node.py")
    remote = git("ls-remote", "origin", "refs/heads/" + branch).split()
    if not remote or remote[0] != head:
        raise ValueError("origin branch must point at the local HEAD before deployment")
    return branch, head


def remote(host, command, payload=None):
    cmd = ["ssh", *SSH_FLAGS, "-T", host, command]
    result = subprocess.run(cmd, input=payload, text=True, capture_output=True, check=False)
    if result.returncode:
        # Remote output can contain credentials or PEM even on failure.
        raise RuntimeError(f"{host}: remote step failed; check SSH/sudo and service logs on host")
    return result.stdout


def upload(host, local, name):
    dest = "/tmp/aetherlink-cascade-" + name + "-" + secrets.token_hex(12)
    result = subprocess.run(["scp", *SSH_FLAGS, "-q", str(local), f"{host}:{dest}"],
                            text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{host}: could not upload helper (check SSH host key and permissions)")
    return dest


def q(value):
    return shlex.quote(value)


def cleanup(host, path):
    try:
        remote(host, "rm -f " + q(path))
    except RuntimeError:
        print(f"Warning: could not remove temporary helper on {host}: {path}", file=sys.stderr)


def install(host, sni, branch, commit):
    path = upload(host, HERE / "install-remote.sh", "installer")
    try:
        env = " ".join(f"{key}={q(value)}" for key, value in {
            "DOMAIN": sni, "SOURCE_BRANCH": branch, "SOURCE_COMMIT": commit,
            "PRINT_CLIENT_CONFIG": "0", "CLOUDFLARE_API_TOKEN": "", "WORK": "/tmp/aetherlink-install",
        }.items())
        # No passwords in argv or env. This install uses a self-signed cert;
        # existing configs and certs are retained on rerun.
        output = remote(host, f"sudo -n env {env} bash {q(path)} --yes")
        print(f"{host}: server installed and started ({len(output.splitlines())} installer log lines)")
    finally:
        cleanup(host, path)


def deploy(args):
    a_addr, b_addr = valid_host(args.a_address), valid_host(args.b_address)
    a_sni, b_sni = valid_host(args.a_sni), valid_host(args.b_sni)
    a_host, b_host = ssh_target(args.a_ssh), ssh_target(args.b_ssh)
    if not args.configure_only and (is_ip(a_sni) or is_ip(b_sni)):
        raise ValueError("fresh install requires DNS SNI names (certificate SANs); use --configure-only for existing IP certificates")
    if a_addr == b_addr or a_host == b_host:
        raise ValueError("A and B must be different hosts and public addresses")
    if b_addr in ("127.0.0.1", "0.0.0.0", "localhost"):
        raise ValueError("B must have a routable address")
    if not args.configure_only:
        branch, commit = pinned_source()
        print(f"Deploying {commit[:12]} from {branch} (B first).", flush=True)
        install(b_host, b_sni, branch, commit)
        install(a_host, a_sni, branch, commit)
    else:
        print("Using existing installations (ensure A and B run the same cascade-capable version).", flush=True)

    # Transfer only the helper code by scp; B's credential and optional PEM
    # travel over two SSH pipes, never in argv, logs, temp files or stdout.
    helper_b = upload(b_host, HERE / "cascade-node.py", "node")
    helper_a = None
    try:
        b_json = remote(b_host, f"sudo -n python3 {q(helper_b)} export-b --address {q(b_addr)} --sni {q(b_sni)}")
        b = json.loads(b_json)
        helper_a = upload(a_host, HERE / "cascade-node.py", "node")
        result = remote(a_host, f"sudo -n python3 {q(helper_a)} configure-a --a-address {q(a_addr)} --a-sni {q(a_sni)}",
                        payload=json.dumps(b)).strip()
        if result not in ("configured", "unchanged"):
            raise RuntimeError("unexpected reply from A")
        print(f"A: {result}; A client endpoint {a_addr}:443 (SNI {a_sni}).")
        print("B is direct-only; A uses B's TLS certificate and PSK for foreign flows.")
        print("Client must use A's own PSK (on A at /opt/aetherlink/server.yaml), trust A's TLS cert,")
        print("and disable routing.presets [ru] and action: direct. Live egress/fail-closed checks remain PENDING.")
    finally:
        # The helpers contain no secrets, but clean up even when preflight fails.
        cleanup(b_host, helper_b)
        if helper_a:
            cleanup(a_host, helper_a)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for node in ("a", "b"):
        parser.add_argument(f"--{node}-ssh", required=True, help="SSH target, e.g. ubuntu@203.0.113.10")
        parser.add_argument(f"--{node}-address", required=True, help="public IPv4/DNS address reachable on TCP 443")
        parser.add_argument(f"--{node}-sni", required=True, help="TLS certificate SAN (DNS hostname or IPv4)")
    parser.add_argument("--configure-only", action="store_true", help="skip build/install on already provisioned nodes")
    args = parser.parse_args()
    try:
        deploy(args)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        # Known local validation messages contain no secrets; all remote
        # errors are redacted by remote().
        parser.exit(1, f"cascade pair: {exc}\n")


if __name__ == "__main__":
    main()
