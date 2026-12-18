# TurboShield Dashboard — backend Rust

Pengganti backend Python/FastAPI (`dashboard/app.py` dkk.) dengan
single binary Rust (axum + tokio + rusqlite bundled). Kontrak API,
cookie, CSRF, format file data, dan skema `threats.db` sama persis —
frontend static lama jalan tanpa diubah, admin existing login dengan
password yang sama, sesi Python yang masih valid tetap valid.

## Build & jalan

```sh
cargo build --release
TS_DATA_DIR=/app/data TS_STATIC_DIR=/app/static \
TS_AUDIT_LOG=/waf/logs/modsec_audit.log \
TS_MANAGED_RULE=/waf/rules/aaa-turboshield-managed.conf \
TS_CUSTOM_RULE=/waf/rules/turboshield-custom.conf \
./target/release/turboshield-dashboard   # listen 0.0.0.0:8181 (TS_BIND)
```

Reset password admin dari host (pengganti `reset_admin.py`):

```sh
turboshield-dashboard reset-admin [email@baru.id]
```

## Env var

Sama seperti backend Python: `TS_DATA_DIR`, `TS_AUDIT_LOG`,
`TS_MANAGED_RULE`, `TS_CUSTOM_RULE`, `TS_WAF_CONTAINER`,
`TS_STREAM_CONTAINER`, `TS_TRUST_XFF`, `TS_COOKIE_SECURE`,
`TS_BACKGROUND_WORKER`, `TS_TV_MODE`, `TS_TV_TOKEN`,
`TS_THREAT_RETENTION_DAYS`, `TS_AUDIT_LOG_MAX_MB`, `TS_AUDIT_LOG_KEEP`,
`TS_HOST_ACME`, `TS_HOST_LE`, `TS_LE_LIVE`.
Baru (opsional): `TS_BIND` (default `0.0.0.0:8181`), `TS_STATIC_DIR`
(default `/app/static`), `TS_WAF_DIR` (default `/waf`), `TS_DOCKER_SOCK`
(default `/var/run/docker.sock`).

## Beda perilaku yang disengaja

1. Docker lewat Engine API unix socket, bukan CLI — tidak perlu
   install docker-cli saat boot (start.sh Python melakukannya).
2. CrowdSec enable = start container existing; tidak menjalankan
   `docker compose up` dari dalam container.
3. Perbandingan hash password constant-time; hash selalu dihitung
   (anti timing enumeration).
4. Tulis file data atomik (tmp+rename), format isi sama.
5. System health dari /proc + /sys + statvfs (bukan psutil).

Detail paritas per route: dokumen `rust-backend-parity-20261218.md`
di folder goal TurboShield.

## Cutover yang diusulkan (belum dieksekusi)

1. Build image dari `Dockerfile` di folder ini (context = root repo,
   static diambil dari `dashboard/static`).
2. Di compose, service dashboard: ganti image + command ke binary
   Rust; volume `./dashboard:/app` diganti mount data saja
   (`./dashboard/data:/app/data`, `./waf:/waf`, docker.sock tetap).
   Env tidak berubah; bind `${TS_BIND_IP}:8181:8181` tetap.
3. Backup data dir dulu, recreate hanya service dashboard, verifikasi
   health + login admin existing + overview/threats.
4. Rollback: kembalikan image/command Python lama — format data sama,
   tidak ada migrasi yang perlu dibalik.
