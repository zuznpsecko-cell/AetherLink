#!/usr/bin/env python3
"""Local root-side provisioning helper for the separate on-host A/B installers.

Secrets use local stdin/stdout pipes, never argv or the journal. Requires
python3-yaml on both servers (installed by the fresh installer).
"""
import argparse
import copy
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import yaml

CONFIG = Path("/opt/aetherlink/server.yaml")
LOCK = Path("/run/lock/aetherlink-cascade.lock")
# Keep the original marker for configs managed by the earlier pair installer.
MARKER = "# Managed cascade by deploy/linux/install-cascade-pair.py; rerun to update.\n"
HOST_RE = re.compile(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")


def host(value):
    if not isinstance(value, str) or not HOST_RE.fullmatch(value) or ".." in value or ":" in value:
        raise ValueError("expected an IPv4 address or ASCII DNS hostname")
    return value.lower()


def validate_addresses(a, b):
    if host(a) == host(b):
        raise ValueError("A and B cannot use the same address")
    if (ipaddress.ip_address(b).is_loopback if _is_ip(b) else b == "localhost"):
        raise ValueError("B must not be loopback")


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def read_config():
    text = CONFIG.read_text(encoding="utf-8")
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("server"), dict):
        raise ValueError("expected a server: mapping in server.yaml")
    return text, doc


def safe_egress(server):
    if not isinstance(server.get("egress"), dict) or server["egress"].get("deny_private") is not True:
        raise ValueError("server.egress.deny_private must be true on A and B")
    if not isinstance(server.get("psk"), str) or len(server["psk"]) < 16:
        raise ValueError("server.psk is missing or too short")


def validate_upstream(b):
    if not isinstance(b, dict) or set(b) not in ({"server_addr", "outer_sni", "psk"},
                                                {"server_addr", "outer_sni", "psk", "ca_pem"}):
        raise ValueError("B identity has unexpected fields")
    if not isinstance(b.get("server_addr"), str) or not b["server_addr"].endswith(":443"):
        raise ValueError("B address must end in :443")
    address = b["server_addr"][:-4]
    host(address)
    if address in ("localhost", "127.0.0.1", "0.0.0.0"):
        raise ValueError("B must be publicly reachable")
    host(b.get("outer_sni"))
    if not isinstance(b.get("psk"), str) or len(b["psk"]) < 16:
        raise ValueError("B PSK is too short")
    if "ca_pem" in b and (not isinstance(b["ca_pem"], str) or
                          "-----BEGIN CERTIFICATE-----" not in b["ca_pem"]):
        raise ValueError("B CA PEM invalid")


def with_cascade(doc, b, managed):
    validate_upstream(b)
    out = copy.deepcopy(doc)
    if not isinstance(out, dict) or not isinstance(out.get("server"), dict):
        raise ValueError("expected server: mapping")
    server = out["server"]
    safe_egress(server)
    if "cascade" in server and not managed:
        raise ValueError("unmanaged cascade exists on A; refusing to overwrite")
    if server["psk"] == b["psk"]:
        raise ValueError("A client PSK and B next-hop PSK must be distinct")
    previous = server.get("cascade", {})
    if managed and previous.get("mode") != "ru_direct_other_upstream":
        raise ValueError("managed cascade mode changed; refusing overwrite")
    # Reruns rotate B credentials/cert without discarding operator exceptions.
    overrides = {}
    for name in ("direct_cidrs", "upstream_cidrs", "direct_domains", "upstream_domains"):
        value = previous.get(name, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise ValueError("managed cascade exceptions invalid")
        overrides[name] = value
    server["cascade"] = {
        "mode": "ru_direct_other_upstream", "upstream": b.copy(), **overrides,
    }
    return out


def check_certificate(path, sni):
    """Validate the configured certificate's SAN before shipping it to A."""
    flag = "-checkip" if _is_ip(sni) else "-checkhost"
    result = subprocess.run(["openssl", "x509", "-in", str(path), "-noout", flag, sni],
                            check=True, text=True, capture_output=True)
    if "does match certificate" not in result.stdout:
        raise ValueError("B certificate does not cover requested SNI")


def export_b(address, sni):
    address, sni = host(address), host(sni)
    _, doc = read_config()
    server = doc["server"]
    safe_egress(server)
    if "cascade" in server:
        raise ValueError("B must be a direct-only server (no cascade)")
    if not str(server.get("listen", "")).endswith(":443"):
        raise ValueError("B must listen on port 443")
    cert_path = Path(server["tls_cert"])
    if not cert_path.is_absolute():
        raise ValueError("B tls_cert must be an absolute path")
    check_certificate(cert_path, sni)
    b = {"server_addr": address + ":443", "outer_sni": sni, "psk": server["psk"]}
    # Private leaf: add B as a trust anchor on A. Public LE lineage: use system
    # roots so automatic certificate renewal cannot strand the cascade.
    if not str(cert_path).startswith("/etc/letsencrypt/"):
        b["ca_pem"] = cert_path.read_text(encoding="ascii")
    validate_upstream(b)
    return b


def check_no_self_hop(a_address, b_address):
    """Catch DNS aliases resolving B back to A before making the next hop."""
    def addresses(name):
        return {entry[4][0] for entry in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}

    a_ips, b_ips = addresses(a_address), addresses(b_address)
    if not b_ips or a_ips & b_ips or any(ipaddress.ip_address(ip).is_loopback for ip in b_ips):
        raise ValueError("B resolves to A or a loopback address")


def probe_b(b):
    """From A: refuse to enable the bridge unless B TLS identity is reachable."""
    validate_upstream(b)
    context = ssl.create_default_context()
    if "ca_pem" in b:
        context.load_verify_locations(cadata=b["ca_pem"])
    address = b["server_addr"][:-4]
    with socket.create_connection((address, 443), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=b["outer_sni"]) as tls_sock:
            tls_sock.settimeout(8)
            if not tls_sock.version():
                raise ValueError("B TLS handshake incomplete")
    # AUTH needs a real client flow; TLS alone cannot prove B PSK.


def atomic_config(data, old_stat):
    fd, name = tempfile.mkstemp(prefix=".cascade-config-", dir=CONFIG.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.fchown(stream.fileno(), old_stat.st_uid, old_stat.st_gid)
            os.fchmod(stream.fileno(), old_stat.st_mode & 0o777)
        os.replace(name, CONFIG)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def service(*args):
    subprocess.run(["systemctl", *args, "aetherlink-server"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=30)


def use_le_cert(sni):
    """Opt in to the freshly issued certificate without rotating the server PSK.

    Only replace the installer's known self-signed paths; refuse custom TLS
    configurations. Preserve the managed cascade marker and rollback on failure.
    """
    host(sni)
    if _is_ip(sni):
        raise ValueError("Let's Encrypt requires a DNS name")
    expected_cert = f"/etc/letsencrypt/live/{sni}-wildcard/fullchain.pem"
    expected_key = f"/etc/letsencrypt/live/{sni}-wildcard/privkey.pem"
    check_certificate(Path(expected_cert), sni)
    lock_fd = os.open(LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        old, doc = read_config()
        server = doc["server"]
        current = (server.get("tls_cert"), server.get("tls_key"))
        target = (expected_cert, expected_key)
        if current == target:
            return "unchanged"
        if current != ("/opt/aetherlink/certs/cert.pem", "/opt/aetherlink/certs/key.pem"):
            raise ValueError("refusing to replace custom TLS paths")
        old_stat = CONFIG.stat()
        if old_stat.st_mode & 0o007:
            raise ValueError("server.yaml must not be world-readable")
        server["tls_cert"], server["tls_key"] = target
        marker = MARKER if old.startswith(MARKER) else ""
        new = marker + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)
        atomic_config(new, old_stat)
        try:
            service("restart")
            time.sleep(2)
            service("is-active", "--quiet")
        except Exception:
            atomic_config(old, old_stat)
            try:
                service("restart")
            except Exception:
                pass
            raise RuntimeError("LE certificate migration failed; original config restored") from None
        return "configured"
    finally:
        os.close(lock_fd)


def configure_a(b, a_address, a_sni):
    validate_upstream(b)
    host(a_sni)
    validate_addresses(a_address, b["server_addr"][:-4])
    check_no_self_hop(a_address, b["server_addr"][:-4])
    # Preflight does not mutate a working A when B DNS, TLS, CA or SNI fails.
    probe_b(b)
    lock_fd = os.open(LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        old, doc = read_config()
        a_cert = Path(doc["server"]["tls_cert"])
        if not a_cert.is_absolute():
            raise ValueError("A tls_cert must be an absolute path")
        check_certificate(a_cert, a_sni)
        managed = old.startswith(MARKER)
        new_doc = with_cascade(doc, b, managed=managed)
        new = MARKER + yaml.safe_dump(new_doc, sort_keys=False, allow_unicode=True, width=1000)
        if new == old:
            service("is-active", "--quiet")
            return "unchanged"
        stat = CONFIG.stat()
        if stat.st_mode & 0o007:
            raise ValueError("server.yaml must not be world-readable")
        atomic_config(new, stat)
        try:
            service("restart")
            # Catch fast post-start parse/bind failures, not just systemd's
            # transient active state immediately after it launched the host.
            time.sleep(2)
            service("is-active", "--quiet")
        except Exception:
            atomic_config(old, stat)
            try:
                service("restart")
            except Exception:
                pass
            raise RuntimeError("A rejected the cascade config; original config restored (check service logs)") from None
        return "configured"
    finally:
        os.close(lock_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    b = sub.add_parser("export-b")
    b.add_argument("--address", required=True)
    b.add_argument("--sni", required=True)
    a = sub.add_parser("configure-a")
    a.add_argument("--a-address", required=True)
    a.add_argument("--a-sni", required=True)
    le = sub.add_parser("use-le-cert")
    le.add_argument("--sni", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run with sudo -n/root")
    try:
        if args.action == "export-b":
            print(json.dumps(export_b(args.address, args.sni)))
        elif args.action == "use-le-cert":
            print(use_le_cert(args.sni))
        else:
            payload = json.load(sys.stdin)
            print(configure_a(payload, args.a_address, args.a_sni))
    except (ValueError, OSError, KeyError, TypeError, RuntimeError,
            subprocess.SubprocessError, yaml.YAMLError):
        # Never print exception text from TLS/PEM/config parser: it could
        # include secret material. A fixed diagnostic avoids leaking PSKs.
        print(f"cascade {args.action} failed; check B address/SNI/cert, egress and service logs", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
