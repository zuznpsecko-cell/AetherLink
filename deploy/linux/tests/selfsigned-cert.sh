#!/usr/bin/env bash
# The self-signed certificate the installer generates must be usable by a
# modern TLS client (rustls): an end-entity leaf, not a CA. An `openssl req
# -x509` line that only sets CN + DNS SAN defaults basicConstraints to
# CA:TRUE, which rustls rejects with `CaUsedAsEndEntity` -- so the printed
# client config could never connect. The client also connects by the printed
# IP, which needs an IP SAN of its own.
#
# The flag set is asserted against the installer AND exercised for real: the
# same command line produces a certificate here, then openssl must read back
# CA:FALSE, serverAuth and both SANs.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
fail=0
inst="$root/deploy/linux/install-remote.sh"

[ -f "$inst" ] || { echo "missing install-remote.sh" >&2; exit 1; }
bash -n "$inst" || { echo "install-remote.sh: syntax error" >&2; exit 1; }

grep -q 'basicConstraints=critical,CA:FALSE' "$inst" \
  || { echo "installer cert lacks basicConstraints CA:FALSE" >&2; fail=1; }
grep -q 'keyUsage=critical,digitalSignature,keyEncipherment' "$inst" \
  || { echo "installer cert lacks keyUsage" >&2; fail=1; }
grep -q 'extendedKeyUsage=serverAuth' "$inst" \
  || { echo "installer cert lacks extendedKeyUsage serverAuth" >&2; fail=1; }
grep -q 'subjectAltName=DNS:' "$inst" \
  || { echo "installer cert lacks a DNS SAN" >&2; fail=1; }
grep -q 'subjectAltName=.*IP:' "$inst" \
  || { echo "installer cert lacks an IP SAN (client prints outer_sni=IP)" >&2; fail=1; }
grep -q 'CN="${DOMAIN:-aetherlink.local}"' "$inst" \
  || { echo "installer CN default changed" >&2; fail=1; }
# DOMAIN=<literal IP> must produce a *matching* IP SAN even when the
# external-IP detector returns another address (NAT/IPv6/offline).
grep -Fq '${IP_CN:+,IP:$IP_CN}' "$inst" \
  || { echo "installer lacks the configured IP SNI in SAN" >&2; fail=1; }

command -v openssl >/dev/null 2>&1 || { echo "openssl missing" >&2; exit 1; }
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Real run with the installer's flags (DOMAIN unset, the IP the installer
# would print fixed here).
CN="aetherlink.local"
IP="203.0.113.7"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/key.pem" -out "$tmp/cert.pem" \
  -days 825 -subj "/CN=$CN" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:$CN,IP:$IP" 2>/dev/null

text="$(openssl x509 -in "$tmp/cert.pem" -noout -text)"
if ! printf '%s\n' "$text" | grep -q 'CA:FALSE'; then
  echo "generated cert is not CA:FALSE" >&2; fail=1
fi
if printf '%s\n' "$text" | grep -q 'CA:TRUE'; then
  echo "generated cert is a CA (rustls refuses it as a leaf)" >&2; fail=1
fi
# openssl versions differ in capitalisation ("Web Server" vs "Web server").
if ! printf '%s\n' "$text" | grep -qi 'tls web server authentication'; then
  echo "generated cert lacks serverAuth" >&2; fail=1
fi
if ! printf '%s\n' "$text" | grep -q 'DNS:aetherlink.local'; then
  echo "generated cert lacks the DNS SAN" >&2; fail=1
fi
if ! printf '%s\n' "$text" | grep -q 'IP Address:203.0.113.7'; then
  echo "generated cert lacks the IP SAN" >&2; fail=1
fi

# A/B split installer uses an IP as outer_sni when no DNS name exists.
CN="203.0.113.20"
IP_CN="$CN"
IP="198.51.100.77" # Deliberately different public-IP detector result.
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$tmp/ip-key.pem" -out "$tmp/ip-cert.pem" \
  -days 1 -subj "/CN=$CN" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:$CN${IP:+,IP:$IP}${IP_CN:+,IP:$IP_CN}" 2>/dev/null
if ! openssl x509 -in "$tmp/ip-cert.pem" -noout -checkip "$CN" | grep -q 'does match certificate'; then
  echo "self-signed IP SNI does not match certificate" >&2; fail=1
fi

[ "$fail" -eq 0 ] || exit 1
echo 'self-signed cert tests passed'
