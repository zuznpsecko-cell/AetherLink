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
#   ./scripts/run_gui_ubuntu.sh [--build-only | --no-build] [client.yaml] [--minimized]

set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$(realpath -m "${OUT_DIR:-${REPO}/dist/ubuntu-gui}")"
BUILD_ONLY="false"
NO_BUILD="false"
GUI_ARGS=()

for arg in "$@"; do
    if [[ "$arg" == "--build-only" ]]; then
        BUILD_ONLY="true"
    elif [[ "$arg" == "--no-build" ]]; then
        NO_BUILD="true"
    elif [[ "$arg" == "--help" || "$arg" == "-h" ]]; then
        echo "Usage: $0 [--build-only | --no-build] [client.yaml] [--minimized]"
        exit 0
    elif [[ "$arg" != -* ]]; then
        [[ -f "$arg" ]] || { echo "Config not found: $arg" >&2; exit 2; }
        GUI_ARGS+=("$(realpath "$arg")")
    else
        GUI_ARGS+=("$arg")
    fi
done

[[ "$BUILD_ONLY" != true || "$NO_BUILD" != true ]] || { echo "Conflicting build options." >&2; exit 2; }
if [[ "$NO_BUILD" != true ]]; then
    command -v cargo >/dev/null || { echo "Install Rust stable (cargo) first; build without sudo." >&2; exit 3; }
    command -v dotnet >/dev/null || { echo "Install .NET SDK 10 first; build without sudo." >&2; exit 3; }

    echo "==> [1/3] Building Rust core (aetherlink-ffi)..."
    (cd "$REPO" && cargo build --locked --release -p aetherlink-ffi)

    echo "==> [2/3] Publishing AetherLink.Gui (linux-x64)..."
    dotnet publish "${REPO}/dotnet/AetherLink.Gui/AetherLink.Gui.csproj" \
        -c Release -r linux-x64 --self-contained true -o "$DIST"

    TARGET_DIR="${CARGO_TARGET_DIR:-${REPO}/target}"
    [[ "$TARGET_DIR" = /* ]] || TARGET_DIR="$REPO/$TARGET_DIR"
    cp "$TARGET_DIR/release/libaetherlink_ffi.so" "${DIST}/libaetherlink_core.so"
    cp "${REPO}/scripts/hotspot_linux.sh" "${DIST}/hotspot_linux.sh"
    chmod +x "${DIST}/AetherLink.Gui" "${DIST}/hotspot_linux.sh"
fi

[[ -x "${DIST}/AetherLink.Gui" && -f "${DIST}/libaetherlink_core.so" ]] || {
    echo "Missing GUI/core in $DIST; run --build-only first." >&2; exit 3;
}

if [[ ! -f "${DIST}/client.local.yaml" ]]; then
    if [[ -f "${REPO}/configs/client.local.yaml" ]]; then
        install -m 600 "${REPO}/configs/client.local.yaml" "${DIST}/client.local.yaml"
    else
        install -m 600 "${REPO}/configs/client.example.yaml" "${DIST}/client.local.yaml"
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
