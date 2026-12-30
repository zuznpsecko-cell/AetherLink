#!/usr/bin/env python3
"""Run ON A as root: install server and enable RU-direct / other-via-B."""
import argparse
import getpass
import json
import subprocess

import cascade_deploy_common as common


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--address", help="public IPv4 or DNS address of this VPS (prompted by default)")
    parser.add_argument("--sni", help="TLS name/IP SAN (default: same as address)")
    parser.add_argument("--configure-only", action="store_true", help="existing cascade-capable server; skip binary install")
    parser.add_argument("--tls", choices=("selfsigned", "letsencrypt"), help="TLS mode (prompted for DNS name)")
    args = parser.parse_args()
    try:
        common.require_root()
        address = common.ask_address("A", args.address)
        sni = common.ask_sni(address, args.sni)
        upstream, b_commit = common.decode_handoff(getpass.getpass("Вставьте секретную строку с B (ввод скрыт): ").strip())
        cloudflare_token = common.ask_tls(sni, mode=args.tls, configure_only=args.configure_only)
        if address == upstream["server_addr"][:-4]:
            raise ValueError("A и B должны иметь разные адреса")
        if not common.confirm("A", address, sni, upstream=upstream, configure_only=args.configure_only, cloudflare_token=cloudflare_token):
            print("Отменено: сервер A не изменён.")
            return
        branch, commit = common.pinned_source()
        if b_commit != commit:
            raise ValueError("A и B должны запускаться из одного опубликованного коммита; обновите checkout")
        if not args.configure_only:
            common.local_install(sni, branch, commit, cloudflare_token=cloudflare_token)
        result = common.node(["configure-a", "--a-address", address, "--a-sni", sni],
                             payload=json.dumps(upstream)).strip()
        if result not in ("configured", "unchanged"):
            raise RuntimeError("неожиданный ответ настройщика A")
        print(f"A: {result}. Клиент подключается только к A: {address}:443 (SNI {sni}).")
        print("Используйте отдельные PSK и сертификат A для клиента; отключите его [ru]/direct правила.")
        print("Живая проверка маршрутизации и AUTH A→B на двух VPS всё ещё необходима.")
    except (EOFError, KeyboardInterrupt):
        parser.exit(130, "Отменено.\n")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        parser.exit(1, f"A install: {exc}\n")


if __name__ == "__main__":
    main()
