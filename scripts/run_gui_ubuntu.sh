#!/usr/bin/env bash
# Quickstart: AetherLink GUI client on Ubuntu. Needs root/CAP_NET_ADMIN:
#   sudo ./scripts/run_gui_ubuntu.sh [config]
# Builds core, publishes the Avalonia GUI host (linux-x64, self-contained),
# stages the core .so and a client.local.yaml next to it, then starts the
# GUI. Teardown runs inside the app (window close / Quit bring the tunnel
# down and restore routes/DNS; a killed process is recovered by the
# stale-state auto-restore on the next Connect).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
CONFIG="${1:-configs/client.example.yaml}"
OUT_DIR="${OUT_DIR:-dist/ubuntu-gui}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-run with sudo: TUN + default-route changes require root." >&2
  exit 2
fi

echo "==> Building Rust core (aetherlink-ffi cdylib, release)..."
cargo build --release -p aetherlink-ffi

echo "==> Publishing Avalonia GUI host (linux-x64, net10.0, self-contained)..."
dotnet publish dotnet/AetherLink.Gui/AetherLink.Gui.csproj -f net10.0 -c Release -r linux-x64 -o "$OUT_DIR"

echo "==> Staging core .so..."
cp -f target/release/libaetherlink_ffi.so "$OUT_DIR/libaetherlink_core.so"

if [ ! -f "$CONFIG" ]; then
  cp -f configs/client.example.yaml "$CONFIG"
fi
# Same rule as stage_gui_config.ps1: keep an existing staged profile file.
if [ ! -f "$OUT_DIR/client.local.yaml" ]; then
  cp -f "$CONFIG" "$OUT_DIR/client.local.yaml"
fi

echo "==> Starting GUI (staged in $OUT_DIR)..."
exec "$OUT_DIR/AetherLink.Gui"
