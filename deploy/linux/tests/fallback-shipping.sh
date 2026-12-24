#!/usr/bin/env bash
# Every installer/updater must ship the decoy site, not just the binaries.
# A missing `cp -a deploy/linux/fallback/.` is silent at install time (the
# server starts on an old or empty root) and is exactly the kind of drift a
# prober notices, so it is checked here instead of in a Rust test.
# The certbot hook at the end is the same kind of drift: nobody notices that it
# is missing until the certificate expires.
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

# A unit without WorkingDirectory runs with cwd=/ , so the relative
# `./fallback` an operator copies straight from the example would look for
# `/fallback` and the server would not start. Pin it, don't document it.
unit="$root/deploy/linux/aetherlink-server.service"
grep -q '^WorkingDirectory=' "$unit" || {
  echo "aetherlink-server.service has no WorkingDirectory (relative local_static_root breaks)" >&2
  fail=1
}

# install.sh stages server.yaml from the example, which points at ./fallback;
# it must rewrite that to the directory it actually fills.
grep -qE '^[^#]*local_static_root.*PREFIX/server/fallback' "$root/deploy/linux/install.sh" || {
  echo "install.sh does not point server.yaml at \$PREFIX/server/fallback" >&2
  fail=1
}

# The shipped site must contain everything the router needs to answer `/`.
[ -f "$root/deploy/linux/fallback/index.html" ] ||
  { echo "no fallback index.html" >&2; fail=1; }

# Every script that issues a Let's Encrypt certificate, or updates a server
# that has one, must install the hook that restarts the server on renewal.
hook="$root/deploy/linux/certbot-deploy-hook.sh"
for script in deploy/linux/install-remote.sh deploy/linux/update-server.sh \
  deploy/linux/update-server-cached.sh scripts/provision_cert_ubuntu.sh; do
  bash -n "$root/$script" || { echo "$script: syntax error" >&2; fail=1; }
  if ! grep -qE '^[^#]*certbot-deploy-hook\.sh' "$root/$script" ||
    ! grep -qE '^[^#]*/etc/letsencrypt/renewal-hooks/deploy/aetherlink-server' "$root/$script"; then
    echo "$script does not install the certbot deploy hook (outage after 90 days)" >&2
    fail=1
  fi
done

# The hook itself, against a systemctl that only records how it was called.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat >"$tmp/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >>"$SYSTEMCTL_LOG"
[ "$1" != cat ] || [ -n "${UNIT_INSTALLED:-}" ]
EOF
chmod +x "$tmp/systemctl"
SYSTEMCTL_LOG="$tmp/with-unit" UNIT_INSTALLED=1 PATH="$tmp:$PATH" sh "$hook"
grep -qx 'try-restart aetherlink-server.service' "$tmp/with-unit" ||
  { echo "certbot hook does not restart the server" >&2; fail=1; }
SYSTEMCTL_LOG="$tmp/no-unit" PATH="$tmp:$PATH" sh "$hook" ||
  { echo "certbot hook fails on a host without the unit" >&2; fail=1; }
if grep -q restart "$tmp/no-unit"; then
  echo "certbot hook restarts a unit that does not exist" >&2
  fail=1
fi

[ "$fail" -eq 0 ] || exit 1
echo 'fallback shipping tests passed'
