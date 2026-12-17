# Log Audit: Rotasi, Retensi, dan Viewer (Audit 17 Des 2026)

## Masalah yang diperbaiki

1. **Count menggelembung.** Versi lama membaca ulang seluruh
   `modsec_audit.log` dan menaikkan `count` setiap kali sync dipanggil
   (tiap refresh dashboard). Sekarang setiap event unik dicatat di
   tabel `threat_events` (kunci `unique_id` ModSecurity, fallback hash
   isi event); sync berulang adalah no-op.
2. **Zona waktu.** `time_stamp` tanpa offset kini ditafsirkan sebagai
   WIB (TZ container) lalu disimpan ISO UTC. Jendela alert 10 menit
   akurat; UI menampilkan WIB.
3. **Logrotate tidak pernah jalan di container.** Image CRS tidak
   menjalankan cron. Sekarang worker latar dashboard merotasi log
   sendiri, dan tersedia template logrotate host sebagai lapisan kedua.
4. **Alert hanya saat dashboard dibuka.** Worker latar (thread daemon,
   `TS_BACKGROUND_WORKER=1`) menjalankan sync + alert + rotasi +
   retensi tiap 60 detik. Heartbeat terlihat di `/api/health`
   (`worker_last_run`) dan panel Threat Log → Log Audit & Rotasi.

## Rotasi audit log

- Ambang: `TS_AUDIT_LOG_MAX_MB` (default 50 MB), arsip disimpan
  `TS_AUDIT_LOG_KEEP` (default 14) berkas `modsec_audit.log.<stamp>.gz`
  (chmod 600) di direktori log yang sama.
- Mekanisme copytruncate: sync ke SQLite → salin+gzip → truncate di
  tempat (fd ModSecurity tetap valid) → sync lagi → prune arsip lama.
- Rotasi manual: tombol **Rotasi Log Sekarang** di Threat Log, atau
  `POST /api/logs/rotate` (auth + CSRF).
- Lapisan host (opsional, bila cron tersedia):
  `sudo sh scripts/setup-logrotate.sh` memasang
  `/etc/logrotate.d/turboshield` dari template
  `scripts/logrotate-turboshield`.
- `docker logs` (stdout/stderr container) dirotasi Docker sendiri:
  `logging: json-file, max-size 10m, max-file 3` di semua service.

## Retensi threats.db

- `TS_THREAT_RETENTION_DAYS` (default 90): baris `threats`,
  `threat_events`, dan `alert_log` lebih tua dari itu dihapus worker
  sekali sehari. SQLite memakai WAL + `busy_timeout` 5 detik.

## Membaca log (viewer)

Threat Log → panel **Log Audit & Rotasi**:

- Status: ukuran audit log, jumlah arsip, rotasi terakhir, ukuran
  `threats.db`, jumlah event, retensi, heartbeat worker.
- **Baca Log**: event audit terakhir dalam tabel manusiawi (waktu WIB,
  IP, method, host/URI, kategori, severity, status) dengan detail
  JSON pretty-print yang **teredaksi** (Authorization, Cookie, token,
  password, dan body disembunyikan).
- API: `GET /api/logs/status`, `GET /api/logs/audit?limit=&q=`
  (auth), `POST /api/logs/rotate` (auth + CSRF).

## Ekspor & penyajian

- Threat Log: filter rentang waktu (1 jam–30 hari), pagination,
  severity badge (Kritis/Tinggi/Sedang/Rendah), waktu WIB, ekspor
  CSV/JSON sesuai filter (`GET /api/threats/export?format=csv|json`,
  maks 5000 baris, anti CSV-formula-injection).
- Overview: serangan 24 jam + delta vs kemarin, IP unik 24 jam,
  tren per jam, Top IP (klik untuk filter) / Top URI / Top Host,
  grafik kategori bar terurut berwarna severity.

## Keamanan terkait (audit yang sama)

- Login backoff eksponensial per IP+email (5 gagal → jeda 30 dtk ×2,
  maks 15 menit, HTTP 429), state persisten.
- Ganti password: Integrasi → Keamanan Akun Admin, atau
  `POST /api/account/password`. Reset dari host:
  `docker exec -it ts-dashboard python3 /app/reset_admin.py`.
- Token sesi disimpan ter-hash di `sessions.json`; cookie `Secure`
  otomatis di HTTPS (`TS_COOKIE_SECURE=1` untuk memaksa).
- Audit trail admin append-only `dashboard/data/admin_audit.log`
  (login, ganti password, mode WAF, custom rules, proxy host,
  Telegram, rotasi log) — `GET /api/admin-audit`.
- `nginx -t` + rollback sebelum reload mode WAF/custom rules.
- TV portal anti-SSRF: URL proxy hanya ke IP publik global (DNS
  di-resolve, alamat privat/loopback/metadata ditolak, redirect
  divalidasi). Sakelar `TS_TV_MODE=off|public|token`.
- Image WAF di-pin `owasp/modsecurity-crs:4.30.0-nginx-alpine-202611190211`
  (nginx 1.30.7). Alert Telegram: URI tanpa query string (redaksi),
  batas global 20 alert/10 menit.
