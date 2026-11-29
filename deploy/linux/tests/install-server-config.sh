#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
helper="$root/deploy/linux/install-server-config.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
src="$tmp/prepared.yaml"
dst="$tmp/server.yaml"
printf 'server:\n  psk: "a-unique-test-key-12345"\n  tls_cert: "/cert.pem"\n' > "$src"
if "$helper" '' "$dst" 2>/dev/null; then echo 'missing config accepted' >&2; exit 1; fi
if "$helper" "$root/configs/server.example.yaml" "$dst" 2>/dev/null; then echo 'example accepted' >&2; exit 1; fi
"$helper" "$src" "$dst"
cmp "$src" "$dst"
[ "$(stat -c %a "$dst")" = 600 ]
"$helper" "$src" "$dst"
printf 'server:\n  psk: "different-secret-value"\n' > "$src"
if "$helper" "$src" "$dst" 2>/dev/null; then echo 'overwrite accepted' >&2; exit 1; fi
grep -q 'a-unique-test-key-12345' "$dst"
"$helper" '' "$dst"
echo 'server config install tests passed'
