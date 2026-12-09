#!/usr/bin/env bash
# Every installer/updater must ship the decoy site, not just the binaries.
# A missing `cp -a deploy/linux/fallback/.` is silent at install time (the
# server starts on an old or empty root) and is exactly the kind of drift a
# prober notices, so it is checked here instead of in a Rust test.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
fail=0

for script in install.sh install-remote.sh update-server.sh update-server-cached.sh; do
  path="$root/deploy/linux/$script"
  [ -f "$path" ] || { echo "missing $script" >&2; exit 1; }
  bash -n "$path" || { echo "$script: syntax error" >&2; fail=1; }
  # Whole-directory copy into the served root, from the checkout.
  if ! grep -qE '^(cp|install)[^#]*deploy/linux/fallback/\.' "$path"; then
    echo "$script does not copy deploy/linux/fallback/. (site would go stale)" >&2
    fail=1
  fi
  if ! grep -qE 'fallback' "$path"; then
    echo "$script never mentions the fallback root" >&2
    fail=1
  fi
  # Only index.html is not enough: the other pages and assets would be missing.
  if grep -qE 'cp[^#]*fallback/index\.html' "$path"; then
    echo "$script copies only index.html" >&2
    fail=1
  fi
done

# The generated server config must point at the directory the scripts fill.
grep -q 'local_static_root' "$root/configs/server.example.yaml" ||
  { echo "server.example.yaml has no local_static_root" >&2; fail=1; }

# The shipped site must contain everything the router needs to answer `/`.
[ -f "$root/deploy/linux/fallback/index.html" ] ||
  { echo "no fallback index.html" >&2; fail=1; }

[ "$fail" -eq 0 ] || exit 1
echo 'fallback shipping tests passed'
