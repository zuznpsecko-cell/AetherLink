#!/usr/bin/env python3
"""Step 1: install direct server B and save its A->B handoff bundle (0600).

Run from the checkout on an admin Linux machine, not on B. SSH host keys must
already be verified; SSH/sudo passwords are entered with hidden input. On the
admin machine, install sshpass. No DNS name is required:
by default B uses its public IPv4 address as TLS SNI and certificate IP SAN.
With a TTY, run without flags to answer all questions before installation.
"""
import argparse
import json
from pathlib import Path
import subprocess

import cascade_deploy_common as common


def deploy(args):
    address = common.valid_host(args.b_address)
    sni = common.valid_host(args.b_sni or address)
    host = common.ssh_target(args.b_ssh)
    bundle = Path(args.bundle).expanduser()
    if bundle.exists() or bundle.is_symlink():
        raise ValueError("bundle already exists; choose a new path (do not overwrite secrets)")
    commit = None
    if not args.configure_only:
        branch, commit = common.pinned_source()
        common.install(host, sni, branch, commit)
    helper = common.upload(host, common.HERE / "cascade-node.py", "node")
    try:
        data = common.remote(host, f"sudo -n python3 {common.q(helper)} export-b "
                                   f"--address {common.q(address)} --sni {common.q(sni)}")
        upstream = json.loads(data)
        path = common.write_bundle(bundle, upstream, commit)
        print(f"B ready at {address}:443 (SNI {sni}). Secret handoff saved: {path}")
        print("Copy this 0600 file securely to the machine that will run install-cascade-a.py; do not commit/share it.")
    finally:
        common.cleanup(host, helper)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--b-ssh", help="SSH user@host for B (prompted on TTY)")
    parser.add_argument("--b-address", help="B public IPv4 or DNS address used by A")
    parser.add_argument("--b-sni", help="certificate SAN (default: B address; IP is supported)")
    parser.add_argument("--bundle", help="new local secret handoff file (0600)")
    parser.add_argument("--configure-only", action="store_true", default=None, help="use an existing direct-only B; skip install")
    parser.add_argument("--auth", choices=("password", "key"), default="password", help="SSH login method (default: password)")
    parser.add_argument("--yes", action="store_true", help="skip confirmation (non-interactive only with --auth key)")
    args = parser.parse_args()
    try:
        if args.auth == "password" and args.yes:
            raise ValueError("--yes недоступен с SSH-паролем: подтвердите план интерактивно")
        common.collect_inputs(args, "b")
        bundle = Path(args.bundle).expanduser()
        if bundle.exists() or bundle.is_symlink():
            raise ValueError("bundle already exists; choose a new path (do not overwrite secrets)")
        credentials = common.collect_credentials(args, "b")
        if not common.confirm_plan(args, "b"):
            print("Отменено: установка B не запускалась.")
            return
        common.set_credentials(credentials)
        try:
            common.prepare_auth(common.ssh_target(args.b_ssh))
            deploy(args)
        finally:
            common.set_credentials(None)
    except (EOFError, KeyboardInterrupt):
        parser.exit(130, "Отменено: установка B не запускалась.\n")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        # Remote errors are redacted by the common SSH transport.
        parser.exit(1, f"B install: {exc}\n")


if __name__ == "__main__":
    main()
