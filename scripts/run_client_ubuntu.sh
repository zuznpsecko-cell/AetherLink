#!/usr/bin/env bash
# Build as the login user; elevate only the thin host (TUN/routes/DNS).
# The host handles SIGINT/SIGTERM/SIGHUP and restores the network in finally.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-$ROOT/dist/ubuntu-client}"
OUT_DIR="$(realpath -m "$OUT_DIR")"
BUILD_ONLY=false
NO_BUILD=false
CONFIG=""
for arg in "$@"; do
  case "$arg" in
    --build-only) BUILD_ONLY=true ;;
    --no-build) NO_BUILD=true ;;
    --help|-h)
      echo "Usage: $0 [--build-only | --no-build] [client.yaml]"
      exit 0 ;;
    -*) echo "Unknown option: $arg" >&2; exit 2 ;;
    *)
      [[ -z "$CONFIG" ]] || { echo "Only one config path is allowed." >&2; exit 2; }
      CONFIG="$(realpath -m "$arg")" ;;
  esac
done
[[ "$BUILD_ONLY" != true || "$NO_BUILD" != true ]] || { echo "Conflicting build options." >&2; exit 2; }

if [[ "$NO_BUILD" != true ]]; then
  command -v cargo >/dev/null || { echo "Install Rust stable (cargo) first; build without sudo." >&2; exit 3; }
  command -v dotnet >/dev/null || { echo "Install .NET SDK 10 first; build without sudo." >&2; exit 3; }
  echo "==> Building Rust core..."
  (cd "$ROOT" && cargo build --locked --release -p aetherlink-ffi)
  echo "==> Publishing self-contained Linux x64 client..."
  dotnet publish "$ROOT/dotnet/AetherLink.Client/AetherLink.Client.csproj" \
    -c Release -r linux-x64 --self-contained true -o "$OUT_DIR"
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  [[ "$TARGET_DIR" = /* ]] || TARGET_DIR="$ROOT/$TARGET_DIR"
  cp -f "$TARGET_DIR/release/libaetherlink_ffi.so" "$OUT_DIR/libaetherlink_core.so"
  cp -f "$ROOT/scripts/hotspot_linux.sh" "$OUT_DIR/hotspot_linux.sh"
  chmod +x "$OUT_DIR/AetherLink.Client" "$OUT_DIR/hotspot_linux.sh"
fi

[[ -x "$OUT_DIR/AetherLink.Client" && -f "$OUT_DIR/libaetherlink_core.so" ]] || {
  echo "Missing client/core in $OUT_DIR; run --build-only first." >&2; exit 3;
}
if [[ -z "$CONFIG" ]]; then
  CONFIG="$ROOT/configs/client.local.yaml"
fi
if [[ "$BUILD_ONLY" == true ]]; then
  echo "Build complete: $OUT_DIR"
  echo "Launch: $0 --no-build /path/to/client.yaml"
  exit 0
fi
[[ -f "$CONFIG" ]] || {
  echo "Config not found: $CONFIG" >&2
  echo "Copy configs/client.example.yaml to configs/client.local.yaml and set server_addr, outer_sni and PSK." >&2
  exit 2
}

echo "==> Tunnel up (Ctrl+C restores routes/DNS)..."
# exec keeps systemd/terminal signals attached to the actual host. No shell
# EXIT trap running cleanup while a still-live host is using the same journal.
if [[ $EUID -eq 0 ]]; then
  exec "$OUT_DIR/AetherLink.Client" "$CONFIG" up
else
  exec sudo AETHERLINK_DEBUG="${AETHERLINK_DEBUG:-}" \
    "$OUT_DIR/AetherLink.Client" "$CONFIG" up
fi
