#!/usr/bin/env python3
"""Run ON B as root: install direct server and print one secret handoff for A."""
import argparse
import json
import subprocess

import cascade_deploy_common as common


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", help="public IPv4 or DNS address of this VPS (prompted by default)")
    parser.add_argument("--sni", help="TLS name/IP SAN (default: same as address)")
    parser.add_argument("--configure-only", action="store_true", help="existing direct-only server; skip binary install")
    parser.add_argument("--tls", choices=("selfsigned", "letsencrypt"), help="TLS mode (prompted for DNS name)")
    args = parser.parse_args()
    try:
        common.require_root()
        address = common.ask_address("B", args.address)
        sni = common.ask_sni(address, args.sni)
        cloudflare_token = common.ask_tls(sni, mode=args.tls, configure_only=args.configure_only)
        if not common.confirm("B", address, sni, configure_only=args.configure_only, cloudflare_token=cloudflare_token):
            print("Отменено: сервер B не изменён.")
            return
        branch, commit = common.pinned_source()
        if not args.configure_only:
            common.local_install(sni, branch, commit, cloudflare_token=cloudflare_token)
        common.require_active()
        upstream = json.loads(common.node(["export-b", "--address", address, "--sni", sni]))
        token = common.encode_handoff(upstream, commit)
        print("\nB готов. Скопируйте ОДНУ строку ниже и вставьте её по скрытому запросу на A:")
        print(token)
        print("Это секрет B (PSK и сертификат), а не шифрование. Не публикуйте, не сохраняйте в истории команд и не отправляйте в чат.")
    except (EOFError, KeyboardInterrupt):
        parser.exit(130, "Отменено.\n")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        parser.exit(1, f"B install: {exc}\n")


if __name__ == "__main__":
    main()
