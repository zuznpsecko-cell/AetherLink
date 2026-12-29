#!/usr/bin/env bash
# Fresh install must never place generated B PSK in process argv/env or create
# a temporarily world-readable config. No VPS/network required.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
script="$root/deploy/linux/install-remote.sh"
if grep -q 'PSK="$(openssl rand' "$script"; then
  echo 'PSK is generated in the shell and interpolated into an external command' >&2
  exit 1
fi
if ! grep -q 'umask 077' "$script"; then
  echo 'missing restrictive umask before server.yaml creation' >&2
  exit 1
fi
echo 'secret config generation source checks passed'
