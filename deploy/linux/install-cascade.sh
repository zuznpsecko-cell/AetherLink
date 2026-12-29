#!/usr/bin/env bash
# On-host entrypoint for: bash <(curl -fLsS https://raw.githubusercontent.com/.../install-cascade.sh) b|a
# This script is fetched, then clones the published branch and runs the local
# Python installer. No automated SSH connection or handoff file is involved.
set -euo pipefail

ROLE="${1:-}"
if [[ "$ROLE" != b && "$ROLE" != a ]]; then
  echo "Укажите роль b или a: .../install-cascade.sh) b|a" >&2
  exit 2
fi
shift
if [ ! -t 0 ]; then
  echo "Нужен интерактивный терминал на самом VPS (адрес, подтверждение и секрет B)." >&2
  exit 2
fi

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

if ! command -v git >/dev/null 2>&1; then
  echo "Git не найден: устанавливаю из пакетов Ubuntu..."
  as_root apt-get update
  as_root apt-get install -y git
fi

# Never overwrite an operator checkout. mktemp gives a private 0700 directory;
# the installed server and /tmp/aetherlink-install survive this cleanup.
SETUP_DIR="$(mktemp -d /tmp/aetherlink-cascade-setup.XXXXXXXX)"
trap 'rm -rf -- "$SETUP_DIR"' EXIT
GIT_TERMINAL_PROMPT=0 git clone --quiet --depth 1 --branch arena/9e20ca62-aetherlink \
  https://github.com/zuznpsecko-cell/AetherLink.git "$SETUP_DIR/repo"
as_root python3 "$SETUP_DIR/repo/deploy/linux/install-cascade-$ROLE.py" "$@"
