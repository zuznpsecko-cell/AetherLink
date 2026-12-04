#!/usr/bin/env bash
# No SDK, root, display, network or TUN required: test the launch contracts.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"
export TEST_LOG="$TMP/calls" CARGO_TARGET_DIR="$TMP/cargo target"
export PATH="$TMP/bin:$PATH"
cat > "$TMP/bin/cargo" <<'SH'
#!/usr/bin/env bash
set -eu
[[ "$*" == 'build --locked --release -p aetherlink-ffi' ]]
echo cargo >> "$TEST_LOG"
mkdir -p "$CARGO_TARGET_DIR/release"
printf 'native core' > "$CARGO_TARGET_DIR/release/libaetherlink_ffi.so"
SH
cat > "$TMP/bin/dotnet" <<'SH'
#!/usr/bin/env bash
set -eu
[[ "$*" == *'--self-contained true'* ]]
[[ "$*" == *'-r linux-x64'* ]]
echo dotnet >> "$TEST_LOG"
project="$2"
while [[ "$1" != '-o' ]]; do shift; done
mkdir -p "$2"
case "$project" in
  *AetherLink.Client.csproj) host=AetherLink.Client ;;
  *AetherLink.Gui.csproj) host=AetherLink.Gui ;;
  *) exit 1 ;;
esac
cat > "$2/$host" <<'HOST'
#!/usr/bin/env bash
printf 'host:' >> "$TEST_LOG"
printf '<%s>' "$@" >> "$TEST_LOG"
printf '\n' >> "$TEST_LOG"
exit "${TEST_EXIT:-0}"
HOST
chmod +x "$2/$host"
SH
cat > "$TMP/bin/sudo" <<'SH'
#!/usr/bin/env bash
set -eu
echo sudo >> "$TEST_LOG"
# Do not actually elevate in this test; forward environment assignments.
exec env "$@"
SH
chmod +x "$TMP/bin/"*
cd "$TMP" # Paths must work even when invoked outside the checkout.

for kind in client gui; do
  export OUT_DIR="$TMP/$kind output"
  script="$ROOT/scripts/run_${kind}_ubuntu.sh"
  : > "$TEST_LOG"
  "$script" --help >/dev/null
  [[ ! -s "$TEST_LOG" ]]
  "$script" --build-only
  grep -qx cargo "$TEST_LOG"
  grep -qx dotnet "$TEST_LOG"
  ! grep -qE 'sudo|host:' "$TEST_LOG"
  cmp "$CARGO_TARGET_DIR/release/libaetherlink_ffi.so" "$OUT_DIR/libaetherlink_core.so"
  [[ -x "$OUT_DIR/hotspot_linux.sh" ]]
  if [[ "$kind" == gui ]]; then
    [[ "$(stat -c %a "$OUT_DIR/client.local.yaml")" == 600 ]]
    printf 'preserve-local-settings' > "$OUT_DIR/client.local.yaml"
    "$script" --build-only
    grep -qx preserve-local-settings "$OUT_DIR/client.local.yaml"
  fi
  : > "$TEST_LOG"
  if "$script" --no-build "$TMP/missing.yaml"; then echo 'missing config accepted' >&2; exit 1; fi
  [[ ! -s "$TEST_LOG" ]] # No elevation/launch with an invalid config path.
  printf 'client: {}' > "$TMP/custom config.yaml"
  "$script" --no-build "$TMP/custom config.yaml"
  ! grep -qE 'cargo|dotnet' "$TEST_LOG"
  if [[ "$kind" == client ]]; then
    grep -Fqx "host:<$TMP/custom config.yaml><up>" "$TEST_LOG"
  else
    grep -Fqx "host:<$TMP/custom config.yaml>" "$TEST_LOG"
  fi
  set +e
  TEST_EXIT=7 "$script" --no-build "$TMP/custom config.yaml"
  code=$?
  set -e
  [[ "$code" == 7 ]] # Do not hide a failing host from systemd/the caller.
  if "$script" --build-only --no-build; then echo 'conflicting flags accepted' >&2; exit 1; fi
  rm "$OUT_DIR/libaetherlink_core.so"
  if "$script" --no-build; then echo 'missing native core accepted' >&2; exit 1; fi
  echo "PASS $kind launcher"
done
