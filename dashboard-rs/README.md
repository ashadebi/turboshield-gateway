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

Fitur OPNsense (18 Des 2026, lihat laporan
`opnsense-features-impl-20261218.md` di folder goal):

- `TS_ACCESS_LOG` (default sejajar `TS_AUDIT_LOG`, `access.log`):
  access log nginx format `ts_access` untuk analitik trafik.
  `TS_ACCESS_LOG_MAX_MB` (50) / `TS_ACCESS_LOG_KEEP` (14): rotasi
  copytruncate+gzip oleh worker.
- `TS_AUTH_BACKEND` (default `http://ts-dashboard:8181`): alamat
  dashboard dari container WAF untuk `auth_request` basic auth.

Data baru (0600, format existing tidak berubah): `aliases.json`
(alias + ACL), `features.json` (CRS exclusion, schedules, basic
auth hash, token auth_request), `analytics.db` (rollup trafik +
health history).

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

## Fitur OPNsense (aliases/analitik/exclusion/live/paket proxy host)

1. **Aliases & IP ACL** — menu *Aliases & ACL*: grup CIDR v4/v6
   manual, URL-table threat feed (preset Spamhaus DROP/EDROP,
   bogon Team Cymru, refresh worker + tombol manual, fetch
   anti-SSRF resolve+pin IP publik), exclusion `!CIDR`, nesting
   `@alias`, ACL allow-only/blocklist per host/path (render
   allow/deny nginx), quick-block IP dari Threat Log, cek IP
   masuk alias/kena ACL apa. API: `/api/aliases*`, `/api/acl*`.
2. **Analitik trafik** — menu *Analitik Trafik*: ingest access log
   (`log_format ts_access` dirender ke zones file + `access_log`
   per proxy host; parser juga menerima combined format), rollup
   menit (7 hari)/jam (90 hari)/hari (400 hari) + top talker/URI
   di `analytics.db`, grafik status per rentang, rotasi access
   log cap ukuran. API: `/api/analytics*`.
3. **CRS exclusion + DetectionOnly per host** — panel di menu
   *WAF & Security*: exclusion rule-id per host/path
   (`SecRuleRemoveById` / `ctl:ruleRemoveById`), klik rule-id di
   Threat Log mengisi form, mode WAF per host. API:
   `/api/crs-exclusions*`.
4. **Live view** — panel di *Threat Log*: SSE `/api/threats/live`
   (wajib sesi, filter kategori/IP/host, pause/resume, maks 100
   baris DOM), klik rule-id ke exclusion, tombol blokir IP.
5. **Paket proxy host** — form host: preset security headers
   (off/basic/strict), upstream multi-server + weight +
   `max_fails`/`fail_timeout`, verifikasi TLS upstream + SNI.
   Panel di *Proxy & Routing*: basic auth per host/path
   (`auth_request` ke `/api/internal/basic-auth`, hash PBKDF2,
   token internal di conf 0600), mTLS per host (upload CA,
   `ssl_verify_client`, DN ke upstream), schedules WIB
   (mode WAF/ACL/TV, worker evaluasi + reload), health history
   + quality latency/loss (probe TCP worker 5 menit). API:
   `/api/proxy-extras`, `/api/schedules*`, `/api/basic-auth*`,
   `/api/mtls`, `/api/health-history*`.

Semua perubahan config: snapshot -> render -> `nginx -t` ->
gagal = rollback persis, sukses = reload. Di preview tanpa
docker.sock, perubahan yang menyentuh host akan ditolak
fail-closed dengan pesan eksplisit (bukan config invalid).
