#!/usr/bin/env python3
"""On-host A/B setup: one copy-and-paste handoff, no SSH transport."""
import base64
import binascii
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


def valid_host(value):
    if not isinstance(value, str) or not HOST_RE.fullmatch(value) or ".." in value:
        raise ValueError("ожидается публичный IPv4-адрес или ASCII-имя")
    if value.lower() == "localhost":
        raise ValueError("нужен публичный адрес сервера")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return value  # DNS hostname; TLS SAN and connectivity are checked later.
    if not ip.is_global:
        raise ValueError("нужен публичный IP сервера")
    return value


def ask_address(label, provided=None):
    value = provided or input(f"Публичный IPv4/DNS сервера {label}: ").strip()
    return valid_host(value)


def _sni_host(value):
    """Treat a pasted browser link as a hostname, never as a TLS URL."""
    value = value.strip()
    if value.startswith("["):
        match = re.fullmatch(r"\[([^\]\s]+)\]\((https?://[^\s()]+)\)", value)
        if not match:
            raise ValueError("введите только имя хоста (без ссылки, пути и скобок)")
        label, link = match.groups()
    elif value.startswith(("http://", "https://")):
        label, link = None, value
    else:
        return valid_host(value)
    try:
        parsed = urlsplit(link)
        hostname = parsed.hostname
        if (parsed.scheme not in ("http", "https") or not hostname or
                parsed.username is not None or parsed.password is not None or
                parsed.port is not None or parsed.path not in ("", "/") or
                parsed.query or parsed.fragment or
                (label is not None and label.lower() != hostname.lower())):
            raise ValueError()
        return valid_host(hostname)
    except ValueError:
        raise ValueError("введите только имя хоста (без ссылки, пути и скобок)") from None


def ask_sni(address, provided=None):
    """Bad interactive input is recoverable; explicit invalid CLI input fails."""
    while True:
        value = provided or input(f"Имя TLS/SNI [Enter = {address}]: ").strip() or address
        try:
            return _sni_host(value)
        except ValueError as exc:
            if provided:
                raise
            print(f"Неверное TLS/SNI: {exc}. Введите только имя хоста без http:// и пути.")


def ask_tls(sni, *, mode=None, configure_only=False):
    """Cloudflare DNS-01 is optional; passwords are never accepted on argv/env."""
    if mode is None:
        if configure_only:
            mode = "selfsigned"  # Existing certificate; no issuance in this mode.
        else:
            try:
                ipaddress.ip_address(sni)
            except ValueError:
                choice = input("Let's Encrypt через Cloudflare DNS API? [y/N]: ").strip().lower()
                mode = "letsencrypt" if choice in ("y", "yes", "да") else "selfsigned"
            else:
                mode = "selfsigned"
    if mode == "selfsigned":
        return None
    if mode != "letsencrypt":
        raise ValueError("неизвестный TLS-режим")
    try:
        ipaddress.ip_address(sni)
    except ValueError:
        if "." not in sni:
            raise ValueError("для Let's Encrypt нужен домен (DNS-имя)")
    else:
        raise ValueError("для Let's Encrypt нужен домен (DNS-имя), не IP")
    if configure_only:
        raise ValueError("Let's Encrypt недоступен с --configure-only; запустите полную установку")
    token = getpass.getpass("Cloudflare API token (Zone:DNS:Edit, ввод скрыт): ")
    if not token or len(token) > 4096 or any(ord(ch) < 33 or ord(ch) > 126 for ch in token):
        raise ValueError("Cloudflare API token должен быть непустым, без пробелов и управляющих символов")
    return token


def confirm(role, address, sni, *, upstream=None, configure_only=False, cloudflare_token=None):
    print(f"\nПлан {role}: {'настроить существующий сервер' if configure_only else 'установить/обновить сервер'} локально")
    print("  TLS: " + ("Let's Encrypt (Cloudflare DNS-01, автоматическое продление)" if cloudflare_token else "self-signed / существующий сертификат"))
    print(f"  endpoint: {address}:443; TLS SNI: {sni}")
    if upstream:
        print(f"  B: {upstream['server_addr']}; RU через A, остальное через B (fail-closed)")
    return input("Начать? Введите yes: ").strip().lower() == "yes"


def git(*args):
    return subprocess.check_output(["git", "-c", f"safe.directory={REPO}", "-C", str(REPO), *args],
                                   text=True, stderr=subprocess.DEVNULL).strip()


def pinned_source():
    """Both VPS must deploy exactly the published checkout running this script."""
    branch = git("branch", "--show-current")
    commit = git("rev-parse", "HEAD")
    if not BRANCH_RE.fullmatch(branch) or not COMMIT_RE.fullmatch(commit):
        raise ValueError("запустите скрипт из опубликованной ветки Git")
    if subprocess.run(["git", "-c", f"safe.directory={REPO}", "-C", str(REPO),
                       "diff", "--quiet", "HEAD"], stderr=subprocess.DEVNULL).returncode:
        raise ValueError("в checkout есть изменения: сначала получите опубликованный коммит")
    remote = git("ls-remote", "origin", "refs/heads/" + branch).split()
    if not remote or remote[0] != commit:
        raise ValueError("checkout должен совпадать с опубликованной веткой origin")
    return branch, commit


def validate_upstream(upstream):
    if not isinstance(upstream, dict) or set(upstream) not in (
        {"server_addr", "outer_sni", "psk"},
        {"server_addr", "outer_sni", "psk", "ca_pem"},
    ):
        raise ValueError("неверные поля B")
    if (not isinstance(upstream.get("server_addr"), str) or
            not upstream["server_addr"].endswith(":443")):
        raise ValueError("неверный адрес B")
    valid_host(upstream["server_addr"][:-4])
    valid_host(upstream.get("outer_sni"))
    if not isinstance(upstream.get("psk"), str) or len(upstream["psk"]) < 16:
        raise ValueError("неверный PSK B")
    if "ca_pem" in upstream and (not isinstance(upstream["ca_pem"], str) or
                                  "-----BEGIN CERTIFICATE-----" not in upstream["ca_pem"]):
        raise ValueError("неверный сертификат B")


def encode_handoff(upstream, commit):
    validate_upstream(upstream)
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise ValueError("неверный коммит")
    data = json.dumps({"format": 1, "source_commit": commit, "upstream": upstream},
                      separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return "ALB1." + base64.urlsafe_b64encode(data).decode("ascii")


def decode_handoff(token):
    """Base64 is transport encoding, NOT encryption: the token contains B's PSK."""
    if not isinstance(token, str) or not token.startswith("ALB1.") or len(token) > 32768:
        raise ValueError("неверный handoff B")
    try:
        body = token[5:]
        data = base64.b64decode(body, altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(data).decode("ascii") != body:
            raise ValueError("неверный handoff B")
        doc = json.loads(data)
        if not isinstance(doc, dict) or set(doc) != {"format", "source_commit", "upstream"} or doc["format"] != 1:
            raise ValueError("неверный handoff B")
        validate_upstream(doc["upstream"])
        if not isinstance(doc["source_commit"], str) or not COMMIT_RE.fullmatch(doc["source_commit"]):
            raise ValueError("неверный коммит B")
        return doc["upstream"], doc["source_commit"]
    except (ValueError, UnicodeError, binascii.Error, TypeError, KeyError) as exc:
        raise ValueError("неверный handoff B (проверьте копирование целой строки)") from None


def require_root():
    if os.geteuid() != 0:
        raise ValueError("запустите скрипт на самом VPS через sudo python3 ... (или от root)")


def local_install(sni, branch, commit, *, cloudflare_token=None):
    """Install locally; token is sent through stdin, never argv or environment."""
    env = os.environ.copy()
    env.update({"DOMAIN": sni, "SOURCE_BRANCH": branch, "SOURCE_COMMIT": commit,
                "PRINT_CLIENT_CONFIG": "0", "CLOUDFLARE_API_TOKEN": "", "WORK": "/tmp/aetherlink-install",
                "CLOUDFLARE_TOKEN_STDIN": "1" if cloudflare_token else "0"})
    command = ["bash", str(HERE / "install-remote.sh"), "--yes"]
    if cloudflare_token:
        result = subprocess.run(command, cwd=REPO, env=env, input=cloudflare_token + "\n",
                                text=True, check=False)
    else:
        result = subprocess.run(command, cwd=REPO, env=env, stdin=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise RuntimeError("локальный установщик не завершился: проверьте сообщения выше")
    if cloudflare_token:
        # install-remote.sh preserves server.yaml on reruns. Switch a known
        # self-signed installation to the issued LE lineage; node rolls back
        # if the restarted service fails. A custom TLS path is never overwritten.
        status = node(["use-le-cert", "--sni", sni]).strip()
        if status not in ("configured", "unchanged"):
            raise RuntimeError("неожиданный ответ при включении сертификата Let's Encrypt")


def require_active():
    result = subprocess.run(["systemctl", "is-active", "--quiet", "aetherlink-server"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if result.returncode:
        raise RuntimeError("B не запущен; сначала установите/запустите direct-сервер")


def node(args, *, payload=None):
    command = [sys.executable, str(HERE / "cascade-node.py"), *args]
    result = subprocess.run(command, input=payload, text=True, capture_output=True, check=False)
    if result.returncode:
        # The helper may output config or PSK on unexpected failures. Fail redacted.
        raise RuntimeError("ошибка проверки/настройки сервера; проверьте конфигурацию и журнал на VPS")
    return result.stdout
