#!/usr/bin/env bash
# Build and launch the AetherLink Avalonia GUI on Ubuntu / Debian Linux (x64).
#
# Stages self-contained `AetherLink.Gui`, `libaetherlink_core.so`, and
# `hotspot_linux.sh` into `dist/ubuntu-gui/`, preserves any existing
# `dist/ubuntu-gui/client.local.yaml`, and launches the GUI with root privileges
# (required for `/dev/net/tun`, routes, DNS, and Wi-Fi Hotspot control) while
# preserving X11 / Wayland display environment variables.
#
# Usage:
#   ./scripts/run_gui_ubuntu.sh [--build-only] [--minimized]

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${REPO}/dist/ubuntu-gui"
BUILD_ONLY="false"
GUI_ARGS=()

for arg in "$@"; do
    if [[ "$arg" == "--build-only" ]]; then
        BUILD_ONLY="true"
    elif [[ "$arg" != -* && -f "$arg" ]]; then
        GUI_ARGS+=("$(realpath "$arg")")
    else
        GUI_ARGS+=("$arg")
    fi
done

echo "==> [1/3] Building Rust core (aetherlink-ffi)..."
(cd "$REPO" && cargo build --locked --release -p aetherlink-ffi)

echo "==> [2/3] Publishing AetherLink.Gui (linux-x64)..."
dotnet publish "${REPO}/dotnet/AetherLink.Gui/AetherLink.Gui.csproj" \
    -c Release -r linux-x64 -o "$DIST" >/dev/null

cp "${REPO}/target/release/libaetherlink_ffi.so" "${DIST}/libaetherlink_core.so"
cp "${REPO}/scripts/hotspot_linux.sh" "${DIST}/hotspot_linux.sh"
chmod +x "${DIST}/AetherLink.Gui" "${DIST}/hotspot_linux.sh"
mkdir -p /var/lib/aetherlink 2>/dev/null || sudo mkdir -p /var/lib/aetherlink

if [[ ! -f "${DIST}/client.local.yaml" ]]; then
    if [[ -f "${REPO}/configs/client.local.yaml" ]]; then
        cp "${REPO}/configs/client.local.yaml" "${DIST}/client.local.yaml"
    else
        cp "${REPO}/configs/client.example.yaml" "${DIST}/client.local.yaml"
    fi
    echo "    Seeded ${DIST}/client.local.yaml (edit endpoints & Hotspot in GUI)"
fi

if [[ "$BUILD_ONLY" == "true" ]]; then
    echo "==> Build complete in ${DIST}"
    exit 0
fi

echo "==> [3/3] Launching AetherLink.Gui (sudo required for TUN / routes / Hotspot)..."
XAUTH="${XAUTHORITY:-${HOME}/.Xauthority}"

if [[ $EUID -eq 0 ]]; then
    exec "${DIST}/AetherLink.Gui" "${GUI_ARGS[@]}"
else
    exec sudo \
        DISPLAY="${DISPLAY:-}" \
        WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
        XAUTHORITY="${XAUTH}" \
        XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" \
        DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}" \
        AETHERLINK_DEBUG="${AETHERLINK_DEBUG:-}" \
        "${DIST}/AetherLink.Gui" "${GUI_ARGS[@]}"
fi
