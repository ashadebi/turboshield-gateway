# Paritas Backend TurboShield: Python/FastAPI → Rust — 18 Desember 2026

Perintah kawan Agoes 18 Des 2026 ~06:37 WIB: migrasi code backend ke
Rust/Go. Dipilih **Rust** (SOP Rust-first; cocok untuk single-binary
dashboard). Sumber paritas: branch `fix/turboshield-20261129` @
`692851da` (`dashboard/app.py` 1397 baris, `threat_store.py`,
`proxy_ai.py`, `ratelimit.py`, `botprotect.py`, `stream_proxy.py`,
`reset_admin.py`). Frontend static TIDAK diubah; kontrak `/api/*`,
cookie `ts_session`/`ts_csrf`, header `X-CSRF-Token` sama persis.
Data existing dibaca apa adanya (tidak ada migrasi format, tidak ada
reset admin).

Status: ✅ selesai+teruji · ⚠️ selesai dengan beda perilaku tercatat ·
⬜ antrean.

## Route (48)

| Route | Status | Catatan |
|---|---|---|
| GET `/` (setup/login/dashboard/tv host) | ✅ | host `tv.teelee.my.id` → tv.html + guard |
| GET `/assets/*` | ✅ | statis publik, anti path-traversal |
| POST `/api/setup` | ✅ | password acak sekali tampil, Telegram bila aktif |
| POST `/api/login` | ✅ | backoff 429, cookie sesi, `csrf_token` di body |
| POST `/api/account/password` | ✅ | min 12, sesi lain dicabut |
| POST `/api/logout` | ✅ | |
| GET `/api/csrf` | ✅ | token terikat sesi |
| GET `/api/overview` | ✅ | health, waf, stats, trend, top, log_status, worker, recent |
| GET `/api/threats` | ✅ | filter category/ip/q/since/until, pagination, total rows/events |
| GET `/api/threats/export` | ✅ | CSV/JSON maks 5000, anti formula-injection |
| GET `/api/logs/status` | ✅ | + worker |
| GET `/api/logs/audit` | ✅ | viewer teredaksi, limit/q |
| POST `/api/logs/rotate` | ✅ | copytruncate+gzip |
| GET `/api/admin-audit` | ✅ | |
| GET/POST `/api/waf` | ✅ | nginx -t + rollback + reload |
| GET/POST `/api/custom-rules` | ✅ | nginx -t + rollback + reload |
| GET `/api/health` | ✅ | publik, heartbeat worker, audit_log_bytes |
| GET/POST `/api/proxy-hosts`, POST `/delete` | ✅ | render server-block sama, cert_info, upstream check |
| POST `/api/proxy-hosts/ssl-letsencrypt` | ⚠️ | certbot via Docker API (bukan CLI); alur sama |
| POST `/api/proxy-hosts/ssl-upload` | ✅ | |
| GET/POST `/api/rate-limits`, POST `/delete` | ✅ | zones file + location render sama |
| GET `/api/bot-protection`, POST toggle/mode/custom | ✅ | rule file ModSecurity sama (ID 90401+) |
| GET/POST `/api/ai-config`, POST `/test` | ✅ | masking secret sama |
| POST `/api/integration/librenms` + `/test` | ✅ | |
| POST `/api/integration/telegram` + `/test` | ✅ | clamp threshold/cooldown sama |
| GET/POST `/api/streams`, POST `/delete` | ✅ | validasi + render + nginx -t/reload ts-stream |
| GET `/api/tv/channels` | ✅ | 51 channel sama |
| GET `/api/tv/playlist/{cid}` | ✅ | rewrite HLS/DASH, anti-SSRF |
| GET `/api/tv/proxy/{cid}` | ✅ | streaming segmen, redirect divalidasi |
| GET `/tv` | ✅ | guard TS_TV_MODE |
| GET/POST `/api/security-engines` | ⚠️ | start/stop container ts-crowdsec via Docker API; Python memakai `docker compose --profile crowdsec up` (membuat container bila belum ada) — Rust hanya men-start container existing, error jelas bila belum ada |
| POST `/api/security-engines/crowdsec/reload` | ⚠️ | start container + `systemctl restart` bouncer (subprocess, sama seperti Python; di container biasanya gagal dan dilaporkan apa adanya) |

## Perilaku inti

| Item | Status | Catatan |
|---|---|---|
| admin.json PBKDF2-HMAC-SHA256 200k, salt hex | ✅ | admin existing login password sama |
| sessions.json token ter-hash SHA-256, 24 jam | ✅ | format sama; sesi Python tetap valid di Rust |
| CSRF per sesi + double-submit login/setup, 403/401 | ✅ | tanpa sesi → 401 (tidak bocor 403) |
| Login backoff per IP+email persisten (5→30dtk×2 maks 15mnt, 429) | ✅ | login_attempts.json sama |
| Security headers + CSP persis | ✅ | termasuk `unsafe-inline` (JS inline frontend) |
| Cookie Secure kondisional (env/XFP/https) | ✅ | |
| Audit trail admin JSONL chmod 600 | ✅ | aksi sama |
| threats.db skema existing (threats/threat_events/alert_log/meta, WAL) | ✅ | DB Python dibaca/ditulis Rust tanpa migrasi |
| Sync audit log idempoten (unique_id dedup, seed mode) | ✅ | |
| Timezone: naive = WIB → simpan ISO UTC, tampil WIB | ✅ | |
| Severity dari kategori | ✅ | |
| should_alert jendela event nyata, rce/sqli perlu 2, cooldown | ✅ | |
| Alert Telegram: tanpa query string, cap global 20/10mnt | ✅ | |
| Worker latar 60 dtk: sync+alert+rotasi+retensi+heartbeat | ✅ | TS_BACKGROUND_WORKER=0 mematikan |
| Rotasi audit log copytruncate+gzip, keep 14, chmod 600 | ✅ | |
| Retensi threats 90 hari prune harian | ✅ | |
| Viewer log redaksi (auth/cookie/token/password/body) | ✅ | |
| nginx -t + rollback (waf mode, custom rules, proxy host, rate limit, bot, stream) | ✅ | via Docker API unix socket, tanpa docker CLI |
| Docker status/inspect (waf, crowdsec, bouncer, cscli metrics) | ✅ | via Docker API |
| TV anti-SSRF: hanya IP global, tolak kredensial, redirect divalidasi | ✅ | |
| TS_TV_MODE off/public/token + TS_TV_TOKEN | ✅ | |
| System health (cpu/mem/disk/temp/boot) | ⚠️ | dari /proc+/sys+statvfs (bukan psutil); field sama, temp bisa null |
| reset_admin CLI | ✅ | `turboshield-dashboard reset-admin [email]` |
| Masking secret ai_config (4...4) | ✅ | |
| check_upstream TCP 2 dtk | ✅ | |

## File data (format tidak berubah)

admin.json · sessions.json · login_attempts.json · proxy_hosts.json ·
rate_limits.json · bot_protection.json · streams.json ·
security_engines.json · ai_config.json (llm/n8n/librenms/telegram) ·
threats.db · admin_audit.log — semua ✅ dibaca/ditulis format sama,
chmod 600 (bot_protection.json 644 seperti Python).

## Env var

TS_DATA_DIR · TS_AUDIT_LOG · TS_MANAGED_RULE · TS_CUSTOM_RULE ·
TS_WAF_CONTAINER · TS_STREAM_CONTAINER · TS_TRUST_XFF ·
TS_COOKIE_SECURE · TS_BACKGROUND_WORKER · TS_TV_MODE · TS_TV_TOKEN ·
TS_THREAT_RETENTION_DAYS · TS_AUDIT_LOG_MAX_MB · TS_AUDIT_LOG_KEEP ·
TS_HOST_ACME · TS_HOST_LE · TS_LE_LIVE — semua ✅.
Baru (opsional, default = perilaku lama): TS_BIND (default
`0.0.0.0:8181`, sama seperti uvicorn; bind publik diatur compose
`${TS_BIND_IP}:8181:8181`), TS_STATIC_DIR (default `/app/static`),
TS_WAF_DIR (default `/waf`; Python meng-hardcode path turunan /waf —
Rust menurunkannya dari env ini agar preview/test bisa diarahkan),
TS_DOCKER_SOCK (default `/var/run/docker.sock`).

## Beda perilaku yang disengaja (tercatat)

1. Docker lewat Engine API unix socket, bukan CLI `docker` — binary
   tidak butuh docker-cli terpasang (start.sh Python meng-install-nya
   saat boot). Pesan error reload bisa beda redaksi, status sama.
2. CrowdSec "enable" men-start container existing; tidak menjalankan
   `docker compose up` (tidak bisa dari dalam container tanpa compose
   file). Bila container belum pernah dibuat, error eksplisit.
3. Perbandingan hash password constant-time (Python `!=` biasa) —
   perbaikan kecil dari addendum audit 17 Des.
4. Tulis file data atomik (tmp+rename) — Python tulis langsung.
   Format isi sama.
5. Health cpu dihitung dari /proc/stat selisih 300 ms (psutil
   interval=0.3) — nilai setara, bukan identik digit.


## SOP visibilitas frontend (18 Des 2026)

Perintah user: pekerjaan backend apa pun hasilnya wajib terlihat dan
bisa dikelola dari dashboard/frontend — tidak ada konfigurasi/fitur
backend-only yang tidak tampak di UI. Untuk migrasi ini: seluruh
permukaan UI existing (10 menu + login/setup/TV) berfungsi penuh
terhadap backend Rust tanpa perubahan frontend. Untuk antrean fitur
OPNsense sesudah paritas (aliases, IP ACL, CRS exclusion, analitik,
live view, paket proxy host): tiap fitur rilis sepaket dengan tampilan
+ pengelolaan di dashboard.

## Audit keamanan kode Rust (gerbang sebelum push, 18 Des 2026)

Diperiksa manual: verify PBKDF2 + compare konstan + hash selalu
dihitung (anti timing enumeration), sesi ter-hash + cookie
HttpOnly/SameSite/Secure kondisional + expiry 24 jam, CSRF per sesi +
double-submit, backoff persisten, SSRF guard TV (resolve DNS, tolak
privat/loopback/link-local/metadata/CGNAT, kredensial URL ditolak,
redirect divalidasi ulang), SQL semua parameter binding (format string
hanya untuk nama kolom internal konstan di stats), command execution
tanpa shell (Docker API array Cmd; openssl/systemctl argumen tetap),
redaksi secret viewer log + alert tanpa query string, tulis atomik +
0600 admin/sessions/login_attempts/ai_config, error tidak membocorkan
URL ber-token (reqwest `without_url`).

Temuan yang diperbaiki di run ini:
1. `slug()` domain/stream/cert bisa menghasilkan `..` → path
   traversal saat menulis cert/config. Sekarang titik di awal dibuang
   dan `..` dinetralkan (+ uji).
2. `/assets/*` hanya cek substring `..`; sekarang tolak komponen
   ParentDir/RootDir + verifikasi kanonik di bawah direktori assets.
3. Domain/upstream proxy host dan path_prefix rate-limit masuk ke
   config nginx; sekarang charset dibatasi (tolak whitespace/control/
   `;{}`) anti injeksi config. UA pattern bot protection: control
   char dibuang.
4. Pesan error HTTP keluar (Telegram/AI/LibreNMS) bisa memuat URL
   berisi token/API key; sekarang `without_url`.

Tooling: `cargo clippy --all-targets` — 7 warning non-keamanan
(dead code dibersihkan, sisanya gaya). `unsafe` hanya satu blok
`statvfs` untuk disk usage (justifikasi: tidak ada API std; buffer
zeroed, path CString valid). `cargo audit` tidak terpasang dan
instalasi gagal (jaringan lambat, transfer timeout) — dependensi
utama diperiksa manual dari Cargo.lock: axum 0.8.9, tokio 1.54,
reqwest 0.12.28 (rustls), rusqlite 0.32.1/libsqlite3-sys 0.30.1,
serde_json 1.0.157, sha2 0.10.9, hmac 0.12.1, chrono 0.4.46,
flate2 1.1.11, rand 0.8.8 — semua rilis terkini per Des 2026;
audit RustSec formal masih antrean sebelum cutover produksi.

Residual yang diketahui:
- SSRF guard masih TOCTOU DNS-rebinding (resolve untuk validasi,
  reqwest resolve lagi) — sama seperti Python; pinning IP belum.
- Sesi file JSON read-modify-write tanpa lock antar-request —
  race bisa menghilangkan sesi (sama seperti Python; SQLite sesi = P1).
- CSP `unsafe-inline` dipertahankan demi frontend existing
  (eksternalisasi JS + nonce = P1 lama).
- Docker socket tetap akses penuh (gap #19 lama; docker-proxy
  allowlist belum).
- Endpoint AI/LibreNMS/check_upstream memang menghubungi alamat yang
  dikonfigurasi admin (fitur, bukan SSRF tak terautentikasi).
