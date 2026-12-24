#!/bin/sh
# Installed as /etc/letsencrypt/renewal-hooks/deploy/aetherlink-server, where
# certbot runs it after every successful renewal.
#
# The server reads its certificate once, at start. Without a restart it keeps
# serving the old one from memory, and a month after the renewal every new
# connection fails on an expired certificate.
set -eu

# No unit: a certificate-only host, or a server started by hand.
systemctl cat aetherlink-server.service >/dev/null 2>&1 || exit 0

# certbot rewrites live/archive as root:root on renewal; the service runs
# as `aetherlink` and must still read the renewed files after the restart.
if getent group aetherlink >/dev/null 2>&1; then
  chgrp -R aetherlink /etc/letsencrypt || true
  chmod -R g+rX /etc/letsencrypt || true
fi

# try-restart: a server the operator has stopped stays stopped.
exec systemctl try-restart aetherlink-server.service
