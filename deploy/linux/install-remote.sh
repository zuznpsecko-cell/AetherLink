#!/usr/bin/env bash
# AetherLink one-command installer for fresh Ubuntu (22.04/24.04), à la 3x-ui:
#   bash <(curl -Ls https://raw.githubusercontent.com/zuznpsecko-cell/AetherLink/main/deploy/linux/install-remote.sh)
#
# Asks for the domain and (optionally) a Cloudflare DNS token up front, then
# does everything from zero: dependencies (Rust, .NET SDK, build tools),
# repo checkout, release build + publish, TLS identity (LE wildcard via
# Cloudflare, or self-signed), random PSK, install to /opt/aetherlink,
# systemd unit, firewall, start.
# Non-interactive mirror of the prompts: DOMAIN=.. CLOUDFLARE_API_TOKEN=..
# in env, plus --yes to skip the final confirmation.
# Re-running is safe: binaries refresh, existing server.yaml (PSK!) is kept.
set -euo pipefail

REPO="https://github.com/zuznpsecko-cell/AetherLink.git"
WORK="${WORK:-/tmp/aetherlink-install}"
PREFIX="/opt/aetherlink"
STATE_DIR="/var/lib/aetherlink"
DOMAIN="${DOMAIN:-}"
CF_TOKEN="${CLOUDFLARE_API_TOKEN:-}"
# Keep the token out of child processes (apt, git, certbot, service, ...).
unset CLOUDFLARE_API_TOKEN
export -n CF_TOKEN
# The pair orchestrator pins the exact deployed version on both nodes. Unset
# variables preserve the historic origin/main behaviour for standalone installs.
SOURCE_BRANCH="${SOURCE_BRANCH:-}"
SOURCE_COMMIT="${SOURCE_COMMIT:-}"
PRINT_CLIENT_CONFIG="${PRINT_CLIENT_CONFIG:-1}"
# Cascade's on-host Python wrapper passes a Cloudflare token through stdin,
# never argv/env. The ordinary interactive installer still prompts as before.
if [ "${CLOUDFLARE_TOKEN_STDIN:-0}" = 1 ]; then
  [ -z "$CF_TOKEN" ] || { echo "Token supplied twice." >&2; exit 2; }
  IFS= read -r CF_TOKEN || { echo "Missing Cloudflare token on stdin." >&2; exit 2; }
  [ -n "$CF_TOKEN" ] || { echo "Empty Cloudflare token." >&2; exit 2; }
fi
if [ -n "$SOURCE_BRANCH" ] || [ -n "$SOURCE_COMMIT" ]; then
  [[ "$SOURCE_BRANCH" =~ ^[a-zA-Z0-9][a-zA-Z0-9._/-]*$ &&
     "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || {
    echo "Set both SOURCE_BRANCH and full 40-hex SOURCE_COMMIT." >&2; exit 2;
  }
fi
ASSUME_YES=0
if [ "${1:-}" = "--yes" ] || [ "${1:-}" = "-y" ]; then
  ASSUME_YES=1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (sudo)." >&2
  exit 2
fi
export DEBIAN_FRONTEND=noninteractive

# --- Interactive setup: domain + token asked BEFORE anything is installed.
# (stdin stays a TTY with the bash <(...) form, so read works here.)
if [ ! -t 0 ]; then
  if [ -z "$DOMAIN" ]; then
    echo "No TTY and DOMAIN is empty: rerun with DOMAIN=<domain> in env." >&2
    exit 2
  fi
else
  if [ -z "$DOMAIN" ]; then
    read -rp "Domain for the server (empty = self-signed cert): " DOMAIN || true
  fi
  if [ -z "$CF_TOKEN" ]; then
    read -rsp "Cloudflare API token, Zone:DNS:Edit (empty = self-signed cert): " CF_TOKEN || true
    echo
  fi
  if [ -n "$CF_TOKEN" ] && [ -z "$DOMAIN" ]; then
    echo "A token without a domain is useless: set DOMAIN too." >&2
    exit 2
  fi
  if [ "$ASSUME_YES" -ne 1 ]; then
    if [ -n "$CF_TOKEN" ]; then
      echo "Will install for domain '$DOMAIN' with a Let's Encrypt wildcard."
    elif [ -n "$DOMAIN" ]; then
      echo "Will install for domain '$DOMAIN' with a self-signed cert."
    else
      echo "Will install with a self-signed cert (CN aetherlink.local)."
    fi
    read -rp "Proceed? [Y/n] " CONFIRM || true
    case "${CONFIRM:-Y}" in
      [Yy]*|"") ;;
      *) echo "Aborted."; exit 0 ;;
    esac
  fi
fi

echo "==> [1/8] Base dependencies..."
apt update
apt install -y --no-install-recommends git curl build-essential openssl ca-certificates \
  lsb-release wget ufw python3-yaml

echo "==> [2/8] Rust toolchain..."
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi
export PATH="$HOME/.cargo/bin:$PATH"

echo "==> [3/8] .NET SDK 10 (Microsoft repo)..."
if ! command -v dotnet >/dev/null 2>&1; then
  UBUNTU_VERSION="$(lsb_release -rs)"
  wget -q "https://packages.microsoft.com/config/ubuntu/${UBUNTU_VERSION}/packages-microsoft-prod.deb" \
    -O /tmp/packages-microsoft-prod.deb
  dpkg -i /tmp/packages-microsoft-prod.deb
  apt update
  apt install -y dotnet-sdk-10.0
fi

echo "==> [4/8] Sources..."
if [ -d "$WORK/.git" ]; then
  [ "$(git -C "$WORK" remote get-url origin)" = "$REPO" ] || {
    echo "Existing WORK has a different origin; choose another WORK directory." >&2; exit 2;
  }
  if [ -n "$SOURCE_BRANCH" ]; then
    git -C "$WORK" fetch --quiet --depth 1 origin "refs/heads/$SOURCE_BRANCH"
    [ "$(git -C "$WORK" rev-parse FETCH_HEAD)" = "$SOURCE_COMMIT" ] || {
      echo "Remote branch moved: requested commit unavailable at its tip." >&2; exit 2;
    }
    git -C "$WORK" reset --quiet --hard FETCH_HEAD
  else
    git -C "$WORK" fetch --quiet origin
    git -C "$WORK" reset --quiet --hard origin/main
  fi
else
  [ ! -e "$WORK" ] || {
    echo "WORK exists but is not a checkout; choose another WORK directory." >&2; exit 2;
  }
  if [ -n "$SOURCE_BRANCH" ]; then
    git clone --quiet --depth 1 --branch "$SOURCE_BRANCH" "$REPO" "$WORK"
    [ "$(git -C "$WORK" rev-parse HEAD)" = "$SOURCE_COMMIT" ] || {
      echo "Remote branch moved: requested commit unavailable at its tip." >&2; exit 2;
    }
  else
    git clone --quiet --depth 1 "$REPO" "$WORK"
  fi
fi
cd "$WORK"

echo "==> [5/8] Release build (Rust core + self-contained server)..."
cargo build --release -p aetherlink-ffi
dotnet publish dotnet/AetherLink.Server/AetherLink.Server.csproj \
  -c Release -r linux-x64 --self-contained -o dist/ubuntu-server
cp -f target/release/libaetherlink_ffi.so dist/ubuntu-server/libaetherlink_core.so

echo "==> [6/8] Install to $PREFIX..."
install -d "$PREFIX/server" "$STATE_DIR"
# Stop the running server first: overwriting a live binary fails ETXTBSY.
# (enable --now below restarts it after install.)
systemctl stop aetherlink-server 2>/dev/null || true
# Full publish dir (see install.sh): the apphost exe alone won't run.
cp -a dist/ubuntu-server/. "$PREFIX/server/"
chmod 0755 "$PREFIX/server/AetherLink.Server"
mkdir -p "$PREFIX/server/fallback"
# Neutral video-production decoy (never advertise the tunnel here: active
# probing must see an innocent multi-page site). Always refreshed from the
# checkout so a re-run updates the pages; operator extras survive.
cp -a "$WORK/deploy/linux/fallback/." "$PREFIX/server/fallback/"
chmod -R a+rX "$PREFIX/server/fallback"

echo "==> [7/9] TLS identity (Cloudflare wildcard or self-signed)..."

# Detected before the certificate: the printed client config uses
# outer_sni=$IP when DOMAIN is unset, and the self-signed SAN must cover
# exactly that name (best-effort, same fallback as the summary at the end).
IP="$(curl -s --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')"

issue_letsencrypt() {
  # $1 = domain. Assumes certbot + plugin installed, CLOUDFLARE_API_TOKEN set.
  apt install -y --no-install-recommends certbot python3-certbot-dns-cloudflare
  install -d -m 0700 /etc/letsencrypt
  umask 077
  printf 'dns_cloudflare_api_token = %s\n' "$CF_TOKEN" > /etc/letsencrypt/cloudflare.ini
  chmod 600 /etc/letsencrypt/cloudflare.ini
  certbot certonly --dns-cloudflare \
    --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
    --dns-cloudflare-propagation-seconds 30 \
    --cert-name "$1-wildcard" --keep-until-expiring \
    --non-interactive --agree-tos --register-unsafely-without-email \
    -d "$1" -d "*.$1"
  # Restart the server after each renewal. A directory hook, not certbot's
  # --deploy-hook: certbot saves that flag only when it issues a certificate,
  # so re-running this script while the current one is fresh would skip it.
  install -D -m 0755 "$WORK/deploy/linux/certbot-deploy-hook.sh" \
    /etc/letsencrypt/renewal-hooks/deploy/aetherlink-server
}

CERT_PEM=""
KEY_PEM=""
CERT_NOTE=""
if [ -n "$CF_TOKEN" ]; then
  if [ -z "$DOMAIN" ]; then
    echo "CLOUDFLARE_API_TOKEN is set but DOMAIN is empty." >&2
    exit 2
  fi
  issue_letsencrypt "$DOMAIN"
  CERT_PEM="/etc/letsencrypt/live/$DOMAIN-wildcard/fullchain.pem"
  KEY_PEM="/etc/letsencrypt/live/$DOMAIN-wildcard/privkey.pem"
  CERT_NOTE="public-trust Let's Encrypt wildcard (the certbot timer renews it and restarts the service)"
else
  CN="${DOMAIN:-aetherlink.local}"
  # If DOMAIN is a literal IPv4 address, SNI is an IP address: a DNS SAN
  # spelling of that IP is insufficient for rustls/OpenSSL hostname checks.
  # Include that address as an IP SAN even if the public-IP detector differs.
  IP_CN=""
  if [[ "$CN" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IP_CN="$CN"
  fi
  install -d -m 0700 "$PREFIX/certs"
  if [ ! -f "$PREFIX/certs/cert.pem" ]; then
    # An end-entity leaf, not a CA: rustls rejects a CA:TRUE certificate used
    # as a leaf (CaUsedAsEndEntity), which made the printed client config
    # unusable. keyUsage/EKU pin the cert to TLS server auth, and the SAN
    # covers both the configured name and the IP the client is printed.
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "$PREFIX/certs/key.pem" -out "$PREFIX/certs/cert.pem" \
      -days 825 -subj "/CN=$CN" \
      -addext "basicConstraints=critical,CA:FALSE" \
      -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
      -addext "extendedKeyUsage=serverAuth" \
      -addext "subjectAltName=DNS:$CN${IP:+,IP:$IP}${IP_CN:+,IP:$IP_CN}" 2>/dev/null
    chmod 600 "$PREFIX/certs/key.pem"
  fi
  CERT_PEM="$PREFIX/certs/cert.pem"
  KEY_PEM="$PREFIX/certs/key.pem"
  CERT_NOTE="self-signed (client must pin/trust it, or rerun with CLOUDFLARE_API_TOKEN)"
fi

echo "==> [8/9] Server config..."
if [ ! -f "$PREFIX/server.yaml" ]; then
  # Generate the secret inside Python, not in shell expansion / sed argv.
  # The redirection itself must create server.yaml as private, not chmod it
  # only after temporarily exposing it to other users on the VPS.
  umask 077
  python3 - "$CERT_PEM" "$KEY_PEM" "$PREFIX/server/fallback" <<'PYCONFIG' > "$PREFIX/server.yaml"
import json
from pathlib import Path
import re
import secrets
import sys

source = Path("configs/server.example.yaml").read_text(encoding="utf-8")
values = {"listen": "0.0.0.0:443", "psk": secrets.token_urlsafe(32),
          "tls_cert": sys.argv[1], "tls_key": sys.argv[2],
          "local_static_root": sys.argv[3]}
for name, value in values.items():
    source, count = re.subn(r"^([ \t]*" + name + r":).*", lambda match: match[1] + " " + json.dumps(value),
                            source, count=1, flags=re.MULTILINE)
    if count != 1:
        raise SystemExit(f"missing server field: {name}")
sys.stdout.write(source)
PYCONFIG
  chmod 600 "$PREFIX/server.yaml"
  echo "Generated fresh PSK (saved only in $PREFIX/server.yaml)."
else
  echo "Keeping existing $PREFIX/server.yaml (PSK preserved)."
fi
echo "==> [8b/9] Ad blocklist (best-effort; seed covers offline)..."
BL="$PREFIX/blocklist-ads.txt"
if bash "$WORK/scripts/fetch-blocklist.sh" "$BL" >/dev/null 2>&1; then
  if grep -qE '^[[:space:]]*#?[[:space:]]*blocked_domains_file:' "$PREFIX/server.yaml"; then
    sed -i -E "s|^[[:space:]]*#?[[:space:]]*blocked_domains_file:.*|  blocked_domains_file: \"$BL\"|" "$PREFIX/server.yaml"
  else
    printf '\n  blocked_domains_file: "%s"\n' "$BL" >> "$PREFIX/server.yaml"
  fi
  chmod 600 "$PREFIX/server.yaml"
  echo "Blocklist ready ($BL)."
else
  echo "Blocklist fetch failed (offline?); continuing with the built-in seed."
fi
echo "==> [9/9] Service + firewall + start..."
install -m 0644 deploy/linux/aetherlink-server.service /etc/systemd/system/
# Service account for the unit (never root): created before the first
# start below, and the install root plus any LE lineage are handed to the
# group so the 0600 config and the certificate keys stay readable by the
# service user (root keeps write; the renew hook re-applies the group).
if ! id -u aetherlink >/dev/null 2>&1; then
  useradd --system --home /nonexistent --shell /usr/sbin/nologin aetherlink
fi
chgrp -R aetherlink "$PREFIX"
chmod -R g+rX "$PREFIX"
if [ -d /etc/letsencrypt ]; then
  chgrp -R aetherlink /etc/letsencrypt || true
  # Skip the DNS credential file altogether: the server must never read it.
  find /etc/letsencrypt -path /etc/letsencrypt/cloudflare.ini -prune -o -exec chmod g+rX {} + || true
  chmod 600 /etc/letsencrypt/cloudflare.ini 2>/dev/null || true
fi
systemctl daemon-reload
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 443/tcp comment 'AetherLink' || true
fi
systemctl enable --now aetherlink-server
sleep 3
systemctl is-active --quiet aetherlink-server || {
  echo "Service failed to start, recent logs:" >&2
  journalctl -u aetherlink-server -n 30 --no-pager >&2 || true
  exit 1
}

if [ "$PRINT_CLIENT_CONFIG" = 1 ]; then
  STORED_PSK="$(sed -n 's/^\s*psk:\s*"\(.*\)"/\1/p' "$PREFIX/server.yaml" | head -n 1)"
  SNI="${DOMAIN:-$IP}"
  cat <<EOF

================ AetherLink installed ================
Server : $IP:443 (systemd: aetherlink-server, active)
Config : $PREFIX/server.yaml | TLS: $CERT_PEM
Client config (client.yaml):
  server_addr: "$IP:443"
  outer_sni: "$SNI"
  psk: "$STORED_PSK"
NOTE: $CERT_NOTE
======================================================
EOF
else
  echo "Server active; client PSK kept on the host in $PREFIX/server.yaml."
fi
