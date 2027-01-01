#!/usr/bin/env bash
# TurboShield — renewal sertifikat Let's Encrypt otomatis.
# Perbaikan audit WAF 2 Jan 2027: cert tuntun kedaluwarsa 27 hari
# karena renewal tidak pernah terjadwal.
#
# Jalan via systemd timer turboshield-cert-renew.timer (harian).
# Alur: certbot renew (webroot HTTP-01 lewat WAF) -> bila ada cert
# baru, salin ke waf/certs/<domain>/ (privkey 0600) -> nginx -t
# di container ts-waf -> reload hanya bila test lolos.
# Alert: bila cert tersisa < 14 hari, kirim Telegram bila file
# /opt/turboshield/.telegram-alert.env ada (TG_TOKEN, TG_CHAT_ID),
# selain itu tulis ke log + file status.
set -u
BASE="${TS_BASE:-/opt/turboshield}"
LOG="$BASE/waf/logs/cert-renew.log"
STATUS="$BASE/waf/logs/cert-status.txt"
mkdir -p "$BASE/waf/logs"
ts() { date '+%Y-%m-%d %H:%M:%S %Z'; }
log() { echo "[$(ts)] $*" | tee -a "$LOG"; }

alert() {
    log "ALERT: $1"
    if [ -f "$BASE/.telegram-alert.env" ]; then
        # shellcheck disable=SC1091
        . "$BASE/.telegram-alert.env"
        if [ -n "${TG_TOKEN:-}" ] && [ -n "${TG_CHAT_ID:-}" ]; then
            curl -s -m 15 "https://api.telegram.org/bot${TG_TOKEN}/sendMessage" \
                -d "chat_id=${TG_CHAT_ID}" \
                --data-urlencode "text=TurboShield cert: $1" >/dev/null || true
        fi
    fi
}

# 1) Renew semua cert yang due (tanpa random sleep; timer yang mengatur ritme)
docker run --rm --name ts-certbot-renew \
    -v "$BASE/waf/letsencrypt:/etc/letsencrypt" \
    -v "$BASE/waf/acme:/var/www/acme" \
    certbot/certbot:latest renew --non-interactive --no-random-sleep-on-renew \
    >>"$LOG" 2>&1
rc=$?
[ $rc -ne 0 ] && alert "certbot renew gagal rc=$rc, cek $LOG"

# 2) Pasang cert hasil renewal ke direktori yang dibaca nginx
changed=0
for live in "$BASE"/waf/letsencrypt/live/*/; do
    dom="$(basename "$live")"
    [ -f "$live/fullchain.pem" ] || continue
    dest="$BASE/waf/certs/$dom"
    mkdir -p "$dest"
    if ! cmp -s "$live/fullchain.pem" "$dest/fullchain.pem" 2>/dev/null; then
        cp "$live/fullchain.pem" "$dest/fullchain.pem"
        cp "$live/privkey.pem" "$dest/privkey.pem"
        chmod 644 "$dest/fullchain.pem"
        chown 101:101 "$dest/privkey.pem"; chmod 600 "$dest/privkey.pem"
        log "cert $dom diperbarui -> $dest"
        changed=1
    fi
    # privkey tidak boleh world-readable, apa pun jalurnya
    [ -f "$dest/privkey.pem" ] && chown 101:101 "$dest/privkey.pem"; chmod 600 "$dest/privkey.pem"
done
[ -f "$BASE/waf/certs/server.key" ] && { chown 101:101 "$BASE/waf/certs/server.key"; chmod 600 "$BASE/waf/certs/server.key"; }

# 3) Reload nginx hanya bila config valid
if [ "$changed" = 1 ]; then
    if docker exec ts-waf nginx -t >>"$LOG" 2>&1; then
        docker exec ts-waf nginx -s reload >>"$LOG" 2>&1 \
            && log "ts-waf reload OK" || alert "ts-waf reload gagal"
    else
        alert "nginx -t gagal sesudah pasang cert baru; reload dibatalkan"
    fi
fi

# 4) Cek sisa masa berlaku, alert bila < 14 hari
: >"$STATUS"
for cert in "$BASE"/waf/certs/*/fullchain.pem; do
    [ -f "$cert" ] || continue
    dom="$(basename "$(dirname "$cert")")"
    end="$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | cut -d= -f2)"
    end_epoch="$(date -d "$end" +%s 2>/dev/null || echo 0)"
    days=$(( (end_epoch - $(date +%s)) / 86400 ))
    echo "$dom expires=$end days_left=$days checked=$(ts)" >>"$STATUS"
    if [ "$days" -lt 14 ]; then
        alert "sertifikat $dom tersisa $days hari (kedaluwarsa $end)"
    fi
done
log "selesai rc=$rc changed=$changed"
exit 0
