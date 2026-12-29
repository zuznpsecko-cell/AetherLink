#!/usr/bin/env python3
"""Step 2: install A and enable RU-direct / other-via-B cascade.

Run from the checkout on an admin Linux machine with the 0600 B handoff file
created by install-cascade-b.py. Install sshpass on the admin machine;
SSH/sudo passwords are entered with hidden input. B's credentials never
appear in argv or logs. No DNS name is needed: A and B may use public IPv4
addresses and IP SANs.
With a TTY, run without flags to answer all questions before installation.
"""
import argparse
import json
import subprocess

import cascade_deploy_common as common


def deploy(args):
    address = common.valid_host(args.a_address)
    sni = common.valid_host(args.a_sni or address)
    host = common.ssh_target(args.a_ssh)
    bundle = common.read_bundle(args.bundle)
    b = bundle["upstream"]
    if address == b["server_addr"][:-4]:
        raise ValueError("A and B must use different addresses")
    if not args.configure_only:
        branch, commit = common.pinned_source()
        if bundle["source_commit"] != commit:
            raise ValueError("B was not deployed from this commit; use the same checkout for both steps")
        common.install(host, sni, branch, commit)
    helper = common.upload(host, common.HERE / "cascade-node.py", "node")
    try:
        result = common.remote(host, f"sudo -n python3 {common.q(helper)} configure-a "
                                     f"--a-address {common.q(address)} --a-sni {common.q(sni)}",
                               payload=json.dumps(b)).strip()
        if result not in ("configured", "unchanged"):
            raise RuntimeError("unexpected response from A")
        print(f"A: {result}; client endpoint {address}:443 (SNI {sni}).")
        print("Client uses only A's PSK and TLS certificate; disable client-side [ru] and direct rules.")
        print("B AUTH/traffic routing still needs a live client test; two-VPS L3 remains PENDING.")
    finally:
        common.cleanup(host, helper)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--a-ssh", help="SSH user@host for A (prompted on TTY)")
    parser.add_argument("--a-address", help="A public IPv4 or DNS address used by the client")
    parser.add_argument("--a-sni", help="certificate SAN (default: A address; IP is supported)")
    parser.add_argument("--bundle", help="0600 secret handoff file from B")
    parser.add_argument("--configure-only", action="store_true", default=None, help="use an existing cascade-capable A; skip install")
    parser.add_argument("--auth", choices=("password", "key"), default="password", help="SSH login method (default: password)")
    parser.add_argument("--yes", action="store_true", help="skip confirmation (non-interactive only with --auth key)")
    args = parser.parse_args()
    try:
        if args.auth == "password" and args.yes:
            raise ValueError("--yes недоступен с SSH-паролем: подтвердите план интерактивно")
        common.collect_inputs(args, "a")
        # Reading the local bundle is safe before confirmation; show only the
        # public B endpoint in the plan, never its PSK or certificate bytes.
        bundle = common.read_bundle(args.bundle)
        if args.a_address == bundle["upstream"]["server_addr"][:-4]:
            raise ValueError("A and B must use different addresses")
        credentials = common.collect_credentials(args, "a")
        if not common.confirm_plan(args, "a", b_target=bundle["upstream"]["server_addr"]):
            print("Отменено: установка A не запускалась.")
            return
        common.set_credentials(credentials)
        try:
            common.prepare_auth(common.ssh_target(args.a_ssh))
            deploy(args)
        finally:
            common.set_credentials(None)
    except (EOFError, KeyboardInterrupt):
        parser.exit(130, "Отменено: установка A не запускалась.\n")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        # Remote errors are redacted by the common SSH transport.
        parser.exit(1, f"A install: {exc}\n")


if __name__ == "__main__":
    main()
