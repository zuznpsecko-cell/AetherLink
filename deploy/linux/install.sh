#!/usr/bin/env bash
# AetherLink Linux deploy (personal, from scratch).
# Installs the PUBLISHED hosts from dist/ (see scripts/run_*_ubuntu.sh),
# snapshots DNS before first up, and leaves idempotent cleanup behind.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PREFIX="${PREFIX:-/opt/aetherlink}"
STATE_DIR="/var/lib/aetherlink"
STATE_FILE="$STATE_DIR/state.json"
SERVER_CONFIG="${1:-}"
if [ "$#" -gt 1 ]; then
  echo "Usage: install.sh [prepared-server.yaml]" >&2
  exit 2
fi
# Install a prepared config first; never silently stage the example PSK.
install -d "$PREFIX"
"$ROOT/deploy/linux/install-server-config.sh" "$SERVER_CONFIG" "$PREFIX/server.yaml"

install -d "$PREFIX/server" "$PREFIX/client" "$STATE_DIR"
# Self-contained publish is a whole directory (runtime + dlls next to the
# apphost exe); copying just the exe yields "application does not exist".
cp -a "$ROOT/dist/ubuntu-server/." "$PREFIX/server/"
cp -a "$ROOT/dist/ubuntu-client/." "$PREFIX/client/"
chmod 0755 "$PREFIX/server/AetherLink.Server" "$PREFIX/client/AetherLink.Client"
# G2 fallback site (multi-page decoy). Always refreshed: it is content, not
# state, and an outdated page is what a prober notices. Anything else the
# operator keeps in local_static_root (extra pages, images) is left alone.
install -d "$PREFIX/server/fallback"
cp -a "$ROOT/deploy/linux/fallback/." "$PREFIX/server/fallback/"
chmod -R a+rX "$PREFIX/server/fallback"
for cfg in client.example.yaml server.example.yaml; do
  [ -f "$PREFIX/$cfg" ] || cp -f "$ROOT/configs/$cfg" "$PREFIX/$cfg"
done
# The example config keeps the relative "./fallback"; the installed site is a
# different directory, so a freshly staged config must be pointed at it (the
# operator's own config is never rewritten).
if [ ! -s "$PREFIX/server.yaml" ]; then
  cp -f "$PREFIX/server.example.yaml" "$PREFIX/server.yaml"
fi
sed -i -E "s|^([[:space:]]*local_static_root:).*|\1 \"$PREFIX/server/fallback\"|" "$PREFIX/server.yaml"
# High-throughput WAN TCP auto-tuning (16 MiB buffers + fq + BBR).
cat >/etc/sysctl.d/99-aetherlink.conf <<'EOF'
net.ipv4.ip_forward = 1
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
modprobe tcp_bbr >/dev/null 2>&1 || true
sysctl -p /etc/sysctl.d/99-aetherlink.conf >/dev/null 2>&1 || true

# systemd unit (installed + reloaded, not started: review server.yaml first).
install -m 0644 "$ROOT/deploy/linux/aetherlink-server.service" /etc/systemd/system/
systemctl daemon-reload || true

# Service account for the unit (never root): created before anything can
# start the service, and the install root is handed to the group so the
# 0600 server.yaml stays readable by the service user (root keeps write).
if ! id -u aetherlink >/dev/null 2>&1; then
  useradd --system --home /nonexistent --shell /usr/sbin/nologin aetherlink
fi
chgrp -R aetherlink "$PREFIX"
chmod -R g+rX "$PREFIX"
# Certificates the config may point at (LE lineage is root-only until now;
# the renew hook re-applies the group after every certbot run).
if [ -d /etc/letsencrypt ]; then
  chgrp -R aetherlink /etc/letsencrypt || true
  chmod -R g+rX /etc/letsencrypt || true
fi

# systemd-resolved / resolv.conf safety: snapshot current DNS before first up,
# so force_cleanup can restore it even after a crash or reboot.
if [ ! -f "$STATE_DIR/dns.snapshot" ]; then
  if command -v resolvectl >/dev/null 2>&1; then
    resolvectl status > "$STATE_DIR/dns.snapshot" 2>/dev/null || true
  else
    cp /etc/resolv.conf "$STATE_DIR/dns.snapshot" 2>/dev/null || true
  fi
fi

# Idempotent cleanup: restores routes + DNS from $STATE_FILE (tolerates absence).
if [ -x "$PREFIX/client/AetherLink.Client" ]; then
  "$PREFIX/client/AetherLink.Client" "$PREFIX/client.example.yaml" cleanup || true
fi

cat <<EOF
AetherLink installed to $PREFIX (server/ + client/).
DNS snapshot: $STATE_DIR/dns.snapshot (restored by force_cleanup from $STATE_FILE).
Config: $PREFIX/server.yaml (permissions 0600). Review it, then:
  sudo systemctl enable --now aetherlink-server
Uninstall: ./deploy/linux/uninstall.sh
EOF
