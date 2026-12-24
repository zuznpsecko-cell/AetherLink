#!/usr/bin/env bash
# AetherLink server updater: refresh binaries + ad-blocklist on an
# installed VPS. Run ON the VPS as root. Kept as-is: server.yaml (PSK),
# certs, firewall and the systemd unit. The blocklist refresh is
# best-effort (old file/seed on failure) and needs a service restart
# below to take effect (included).
#
#   sudo bash deploy/linux/update-server.sh
#
# Repo is re-cloned fresh (or set REPO_DIR to reuse a checkout).
set -euo pipefail

REPO="https://github.com/zuznpsecko-cell/AetherLink.git"
WORK="${WORK:-/tmp/aetherlink-update}"
PREFIX="/opt/aetherlink"
UNIT="aetherlink-server.service"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root (sudo)." >&2
  exit 2
fi
export DEBIAN_FRONTEND=noninteractive

# Toolchains are often user-local (rustup) while we run under sudo:
# probe the usual spots before failing with "command not found".
for d in "$HOME/.cargo/bin" /root/.cargo/bin /usr/local/cargo/bin /opt/cargo/bin; do
  [ -x "$d/cargo" ] && export PATH="$d:$PATH" && break
done
for d in "$HOME/.dotnet" /usr/share/dotnet /usr/lib/dotnet; do
  [ -x "$d/dotnet" ] && export PATH="$d:$PATH" && break
done
command -v cargo >/dev/null || { echo "cargo not found (tried ~/.cargo/bin, /root/.cargo/bin, /usr/local/cargo/bin). Install rustup first." >&2; exit 3; }
command -v dotnet >/dev/null || { echo "dotnet not found. Install .NET SDK 8+ first." >&2; exit 3; }

echo "==> [1/4] Fetch latest main..."
rm -rf "$WORK"
git clone --quiet --depth 1 "$REPO" "$WORK"
cd "$WORK"
git rev-parse --short HEAD

echo "==> [2/4] Release build (Rust core + self-contained server)..."
cargo build --release -p aetherlink-ffi
dotnet publish dotnet/AetherLink.Server/AetherLink.Server.csproj \
  -c Release -r linux-x64 --self-contained -o dist/ubuntu-server
cp -f target/release/libaetherlink_ffi.so dist/ubuntu-server/libaetherlink_core.so

echo "==> [3/5] Ad blocklist refresh (best-effort; old file kept on failure)..."
BL="$PREFIX/blocklist-ads.txt"
if bash "$WORK/scripts/fetch-blocklist.sh" "$BL" >/dev/null 2>&1; then
  if grep -qE '^[[:space:]]*#?[[:space:]]*blocked_domains_file:' "$PREFIX/server.yaml"; then
    sed -i -E "s|^[[:space:]]*#?[[:space:]]*blocked_domains_file:.*|  blocked_domains_file: \"$BL\"|" "$PREFIX/server.yaml"
  else
    printf '\n  blocked_domains_file: "%s"\n' "$BL" >> "$PREFIX/server.yaml"
  fi
  echo "Blocklist refreshed ($BL)."
else
  echo "Blocklist refresh failed (offline?); keeping the old file/seed."
fi

echo "==> [4/5] Restage $PREFIX/server + WAN kernel tuning (stop first: ETXTBSY)..."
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
systemctl stop "$UNIT" 2>/dev/null || true
cp -a dist/ubuntu-server/. "$PREFIX/server/"
chmod 0755 "$PREFIX/server/AetherLink.Server"
# The decoy site is content, not state: an update that leaves the old pages
# behind keeps serving a stale site (the one thing a prober notices). Operator
# extras in local_static_root are not touched, only the shipped files replaced.
install -d "$PREFIX/server/fallback"
cp -a deploy/linux/fallback/. "$PREFIX/server/fallback/"
chmod -R a+rX "$PREFIX/server/fallback"
# certbot renews a Let's Encrypt certificate behind the server's back; the hook
# restarts the server so that it loads the new one. Servers installed before
# the hook existed get it here.
if grep -qE '^[[:space:]]*tls_cert:.*/etc/letsencrypt/live/' "$PREFIX/server.yaml" 2>/dev/null; then
  install -D -m 0755 deploy/linux/certbot-deploy-hook.sh \
    /etc/letsencrypt/renewal-hooks/deploy/aetherlink-server
fi

echo "==> [5/5] Start + verify..."
systemctl start "$UNIT"
sleep 2
systemctl is-active "$UNIT"
echo "OK: $(git rev-parse --short HEAD) live."
