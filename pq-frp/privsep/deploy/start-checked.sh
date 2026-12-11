#!/bin/sh
# Explicit diagnostic start; never enable at boot.
set -eu
if [ "$(id -u)" != 0 ]; then
    echo "Run start-checked on the disposable host as root" >&2
    exit 1
fi
ok=no
trap '[ "$ok" = yes ] || systemctl stop pqc-frp.target' EXIT
systemctl start pqc-frp.target
/usr/local/libexec/pqc-frp/accept.py
ok=yes
