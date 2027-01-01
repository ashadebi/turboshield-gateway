#!/bin/sh
# Pasang config logrotate TurboShield ke /etc/logrotate.d/turboshield.
# Direktori deployment dideteksi dari lokasi script ini (tanpa hardcode).
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$(readlink -f "$0")")" && pwd)
TS_DIR=$(dirname -- "$SCRIPT_DIR")
if [ ! -f "$SCRIPT_DIR/logrotate-turboshield" ]; then
    echo "Template logrotate-turboshield tidak ditemukan di $SCRIPT_DIR" >&2
    exit 1
fi
sed "s|__TS_DIR__|$TS_DIR|g" "$SCRIPT_DIR/logrotate-turboshield" \
    > /etc/logrotate.d/turboshield
chmod 644 /etc/logrotate.d/turboshield
echo "Terpasang: /etc/logrotate.d/turboshield (TS_DIR=$TS_DIR)"
echo "Uji kering: logrotate -d /etc/logrotate.d/turboshield"
