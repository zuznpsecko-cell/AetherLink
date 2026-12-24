#!/usr/bin/env bash
# Provision a public-trust wildcard cert via Let's Encrypt DNS-01 + Cloudflare API.
# Idempotent: skips issuance while fresh.
#
# Prerequisites (one time, Cloudflare dashboard):
#   My Profile -> API Tokens -> Create Token -> "Edit zone DNS" template
#   for the zone. Save the token, it is shown only once.
#
# Usage: sudo ./scripts/provision_cert_ubuntu.sh [domain]
#    or: sudo DOMAIN=example.com ./scripts/provision_cert_ubuntu.sh
# Result: /etc/letsencrypt/live/<domain>-wildcard/{fullchain,privkey}.pem
set -euo pipefail

DOMAIN="${1:-${DOMAIN:-selmedia.ru}}"
LINEAGE="$DOMAIN-wildcard"
CRED="/etc/letsencrypt/cloudflare.ini"
EMAIL="${EMAIL:-}"
HOOK="$(dirname "${BASH_SOURCE[0]}")/../deploy/linux/certbot-deploy-hook.sh"

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-run with sudo: certbot writes to /etc/letsencrypt." >&2
  exit 2
fi

if ! command -v certbot >/dev/null 2>&1; then
  echo "==> Installing certbot + Cloudflare DNS plugin..."
  apt update
  apt install -y certbot python3-certbot-dns-cloudflare
fi

if [ ! -f "$CRED" ]; then
  echo "Missing $CRED with a single line:" >&2
  echo "  dns_cloudflare_api_token = <token with Zone:DNS:Edit on $DOMAIN>" >&2
  exit 2
fi
chmod 600 "$CRED"

ARGS=(certonly --dns-cloudflare --dns-cloudflare-credentials "$CRED"
  --dns-cloudflare-propagation-seconds 30
  --cert-name "$LINEAGE" --keep-until-expiring
  --non-interactive --agree-tos
  -d "$DOMAIN" -d "*.$DOMAIN")
if [ -n "$EMAIL" ]; then
  ARGS+=(--email "$EMAIL")
else
  ARGS+=(--register-unsafely-without-email)
fi

echo "==> Issuing/renewing wildcard for $DOMAIN ..."
certbot "${ARGS[@]}"

# certbot leaves live/archive root-only; the service runs as `aetherlink`
# and must read the fresh files (the renew hook re-applies this later).
if getent group aetherlink >/dev/null 2>&1; then
  chgrp -R aetherlink /etc/letsencrypt || true
  chmod -R g+rX /etc/letsencrypt || true
fi

echo "Cert:  /etc/letsencrypt/live/$LINEAGE/fullchain.pem"
echo "Key:   /etc/letsencrypt/live/$LINEAGE/privkey.pem"
echo "Point the server at them:"
echo "  TLS_CERT=/etc/letsencrypt/live/$LINEAGE/fullchain.pem \\"
echo "  TLS_KEY=/etc/letsencrypt/live/$LINEAGE/privkey.pem \\"
echo "  ./scripts/run_server_ubuntu.sh"
if [ -f "$HOOK" ]; then
  # Installed on every run, also when the certificate is still fresh.
  install -D -m 0755 "$HOOK" /etc/letsencrypt/renewal-hooks/deploy/aetherlink-server
  echo "NOTE: the certbot timer renews the certificate and restarts the aetherlink-server"
  echo "      service. Restart a server you started by hand after each renewal yourself."
else
  echo "NOTE: after each auto-renewal (certbot timer), restart the server process."
fi
