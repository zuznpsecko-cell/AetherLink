#!/usr/bin/env bash
# Stage a prepared server config without replacing an existing installation.
# This helper has no system-wide side effects and can be tested unprivileged.
set -euo pipefail
source_config="${1:-}"
destination="${2:?destination required}"

if [ -n "$source_config" ]; then
  [ -f "$source_config" ] && [ -r "$source_config" ] || {
    echo "Cannot read server config: $source_config" >&2; exit 2;
  }
  if [ -e "$destination" ] && ! cmp -s "$source_config" "$destination"; then
    echo "Existing $destination differs; update it explicitly, then rerun." >&2
    exit 2
  fi
elif [ ! -f "$destination" ]; then
  echo "Provide a prepared server config: install.sh /path/to/server.yaml" >&2
  exit 2
fi

candidate="${source_config:-$destination}"
# Never deploy the public example credential. This is deliberately conservative:
# even a commented copy requires removing the example from the live document.
if grep -Fq 'change-me-high-entropy' "$candidate"; then
  echo "Refusing the example PSK; generate a unique secret in $candidate." >&2
  exit 2
fi
if [ ! -e "$destination" ]; then
  install -m 0600 "$candidate" "$destination"
else
  chmod 0600 "$destination"
fi
