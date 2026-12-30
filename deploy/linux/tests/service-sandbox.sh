#!/usr/bin/env bash
# The server must not run as root. The unit drops to a dedicated account with
# only CAP_NET_BIND_SERVICE (port 443 needs it), the sandbox keys keep systemd
# from handing the process the whole machine, and both installers create the
# account before anything can start the service -- a missing user makes
# systemd refuse the unit outright. The renew hook re-applies the group,
# because certbot rewrites its files root:root on every renewal.
#
# MemoryDenyWriteExecute is deliberately absent: the .NET runtime JITs at
# runtime and would be killed by it.
set -euo pipefail
root="$(cd "$(dirname "$0")/../../.." && pwd)"
fail=0

unit="$root/deploy/linux/aetherlink-server.service"
[ -f "$unit" ] || { echo "missing aetherlink-server.service" >&2; exit 1; }

# Unprivileged account, not root.
if ! grep -qE '^User=aetherlink$' "$unit"; then
  echo "unit must run as User=aetherlink" >&2; fail=1
fi
if grep -qE '^User=root$' "$unit"; then
  echo "unit still runs as root" >&2; fail=1
fi
if ! grep -qE '^Group=aetherlink$' "$unit"; then
  echo "unit must set Group=aetherlink" >&2; fail=1
fi

# Port 443 without root: ambient so the capability survives exec, bounded so
# nothing else is inheritable.
if ! grep -qE '^AmbientCapabilities=CAP_NET_BIND_SERVICE$' "$unit"; then
  echo "unit needs AmbientCapabilities=CAP_NET_BIND_SERVICE" >&2; fail=1
fi
if ! grep -qE '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$unit"; then
  echo "unit needs CapabilityBoundingSet=CAP_NET_BIND_SERVICE" >&2; fail=1
fi

# Sandbox: no privilege regain, read-only system, private /tmp and /home.
if ! grep -qE '^NoNewPrivileges=yes$' "$unit"; then
  echo "unit needs NoNewPrivileges=yes" >&2; fail=1
fi
if ! grep -qE '^ProtectSystem=strict$' "$unit"; then
  echo "unit needs ProtectSystem=strict" >&2; fail=1
fi
if ! grep -qE '^ProtectHome=yes$' "$unit"; then
  echo "unit needs ProtectHome=yes" >&2; fail=1
fi
if ! grep -qE '^PrivateTmp=yes$' "$unit"; then
  echo "unit needs PrivateTmp=yes" >&2; fail=1
fi

# The .NET runtime JIT compiles code at runtime: denying write+execute memory
# would kill the process, so this key must stay off.
if grep -qE '^MemoryDenyWriteExecute=' "$unit"; then
  echo "MemoryDenyWriteExecute breaks the dotnet JIT" >&2; fail=1
fi

# Both installers create the account before the unit can be started, and hand
# /opt to the service group (server.yaml is 0600 root-only until then).
for script in install.sh install-remote.sh; do
  path="$root/deploy/linux/$script"
  [ -f "$path" ] || { echo "missing $script" >&2; exit 1; }
  bash -n "$path" || { echo "$script: syntax error" >&2; fail=1; }
  if ! grep -qE 'useradd .*aetherlink' "$path"; then
    echo "$script must create the aetherlink user" >&2; fail=1
  fi
  if ! grep -qE 'chgrp -R aetherlink' "$path"; then
    echo "$script must chgrp the install root to aetherlink" >&2; fail=1
  fi
done

# certbot rewrites live/archive as root on renewal; the hook re-applies the
# group before restarting the service.
hook="$root/deploy/linux/certbot-deploy-hook.sh"
[ -f "$hook" ] || { echo "missing certbot-deploy-hook.sh" >&2; exit 1; }
sh -n "$hook" || { echo "certbot-deploy-hook.sh: syntax error" >&2; fail=1; }
if ! grep -q 'chgrp -R aetherlink' "$hook"; then
  echo "certbot-deploy-hook.sh must re-apply the group after renewal" >&2; fail=1
fi
if ! grep -q 'chmod 600 /etc/letsencrypt/cloudflare.ini' "$hook"; then
  echo "certbot deploy hook must keep Cloudflare API token private" >&2; fail=1
fi
if ! grep -q 'chgrp -R aetherlink' "$root/scripts/provision_cert_ubuntu.sh"; then
  echo "provision_cert_ubuntu.sh must re-apply the group after issuing" >&2; fail=1
fi

# Uninstall removes the account it created.
if ! grep -q 'userdel' "$root/deploy/linux/uninstall.sh"; then
  echo "uninstall.sh must remove the aetherlink user" >&2; fail=1
fi

[ "$fail" -eq 0 ] || exit 1
echo 'service sandbox tests passed'
