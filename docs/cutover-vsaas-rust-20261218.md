# Cutover Dashboard TurboShield vsaas: Python → Rust — 18 Desember 2026

Disetujui kawan Agoes 18 Des 2026 ~15:13 WIB sesudah validasi backend
Rust di stack WAF asli vsaas **39/39 PASS**
(`validasi-vsaas-rust-20261218.md`). Merge ke `main` tidak termasuk —
menyusul sesudah cek browser kawan Agoes.

## Backup sebelum cutover

- `/root/backups/turboshield-pre-rust-cutover-20261218-151355.tar.gz`
  (22 MB, sha256
  `237ba14443a0a0dca7e25a4c100baae7006e9a609715a5f9584c3c2ff3cadc38`)
  berisi compose + `.env`, `dashboard/` (termasuk data produksi),
  `waf/` (config/rules/proxy-hosts/certs/logs), testapp, scripts,
  docs, assets, crowdsec.
- `/root/backups/docker-compose.yml.pre-rust-cutover-20261218-151355`
  — compose lama (dashboard Python) untuk rollback satu langkah.
- `/root/backups/turboshield-pre-rust-cutover-20261218-151355.sha256list`
  — sha256 proxy-hosts/rules/data sebelum cutover.
- Status awal: ts-waf healthy nginx 1.30.7, dashboard Python
  `10.1.1.62:8181` health 200, validasi Rust `10.1.1.62:8182`
  health 200; matriks WAF normal 200 HTTP/2, SQLi 403, XSS 403,
  HTTP 80 200, tuntun 302.

## Cara cutover

Binary tervalidasi yang sama persis dengan validasi (sha256
`3ca803c9…`, branch `feat/turboshield-rust-backend` @ `4758eedf`)
dipasang sebagai aset produksi:

- `/opt/turboshield/dashboard-rs/bin/turboshield-dashboard` (0755)
- `/opt/turboshield/dashboard-rs/static/` (dashboard.html terbaru
  sha256 `00bceee3…`, menu Aliases & Analitik)

Service `dashboard` di `/opt/turboshield/docker-compose.yml` diganti
ke Rust dengan cara deploy tervalidasi (image `python:3.12-slim`
sebagai runtime shell, binary + static bind-mount read-only):

- volume `./dashboard-rs/bin:/app/bin:ro`,
  `./dashboard-rs/static:/app/static:ro`,
  `./dashboard/data:/app/data` (**data produksi yang sama** —
  admin.json PBKDF2, sessions ter-hash, threats.db, JSON config,
  admin_audit.log; tidak ada migrasi data),
  `./waf:/waf`, docker.sock tetap;
- env sama seperti validasi + `TS_LE_LIVE`, `TS_AUTH_BACKEND=
  http://ts-dashboard:8181`, worker/rotasi/retensi aktif,
  `TS_TV_MODE=public`, `TZ=Asia/Jakarta`;
- bind tetap `${TS_BIND_IP}:8181:8181` = `10.1.1.62:8181`;
- healthcheck + logging json-file 10m×3 ditambahkan.

Compose repo (`docker-compose.yml`) diperbarui setara untuk
instalasi baru: service dashboard build dari
`dashboard-rs/Dockerfile`, volume data saja. Perbedaan disengaja:
vsaas memakai binary bind-mount tervalidasi, repo build image dari
source yang sama.

Cutover = `docker compose up -d --no-deps dashboard` (recreate hanya
dashboard; ts-waf/ts-stream/ts-testapp tidak disentuh). Sesudah
verifikasi lolos, container validasi `ts-dashboard-rs-validate`
(8182) dimatikan dan `/opt/turboshield-rs-validate` (data salinan)
dihapus supaya tidak ada dua dashboard membingungkan.

## Bukti verifikasi produksi (dari dalam host)

- `GET http://10.1.1.62:8181/api/health` 200 healthy,
  `worker_last_run` maju antar siklus 60 detik (08:14:24 →
  08:15:25 UTC), `worker_error` null; `analytics.db` terbentuk di
  data produksi; audit log ter-sync worker.
- Root 200 + 4 security header (CSP, nosniff, X-Frame-Options DENY,
  Referrer-Policy no-referrer) + cookie `ts_csrf`; halaman login 200.
- Overview/threats/aliases/analytics/logs-status/proxy-hosts tanpa
  sesi → 401 (route ada, wajib sesi); login tanpa CSRF → 403;
  login kredensial salah dengan CSRF valid → 401 "Email atau
  password salah" (admin.json produksi terbaca, verify PBKDF2 jalan,
  password admin tidak diubah); setup ulang → 400 "Setup sudah
  pernah dilakukan". Login admin existing dengan password benar
  belum diuji dari sini (kredensial di tangan kawan Agoes) — format
  sama dan terbukti di validasi data salinan; cek browser kawan
  Agoes adalah gerbang merge.
- `ss`: hanya `10.1.1.62:8181` LISTEN (8182 sudah bersih).
- Matriks WAF sesudah cutover: normal 200 HTTP/2, SQLi 403,
  XSS 403, HTTP 80 200, `tuntun.visiolytics.id` 302.
- Diff `waf/proxy-hosts/` + `waf/rules/` terhadap sha256list backup:
  semua OK — proxy host pelanggan tidak berubah.
- Container akhir: `ts-dashboard` Up (healthy) Rust di 8181,
  `ts-waf` Up (healthy), `ts-stream`/`ts-testapp` Up seperti semula.

## Rollback manual satu langkah

```sh
cd /opt/turboshield
cp /root/backups/docker-compose.yml.pre-rust-cutover-20261218-151355 docker-compose.yml
docker compose up -d --no-deps dashboard
curl -s http://10.1.1.62:8181/api/health
```

Format data sama, tidak ada migrasi yang perlu dibalik; data baru
Rust (`aliases.json`, `features.json`, `analytics.db`) diabaikan
backend Python. Backup penuh tersedia di
`/root/backups/turboshield-pre-rust-cutover-20261218-151355.tar.gz`.

## Sisa gerbang

- Merge `feat/turboshield-rust-backend` → `main`: sesudah login
  browser + klik menu kawan Agoes di dashboard Rust produksi.
- Deploy host `nginx-turboshield` (103.50.128.9): menunggu key
  dikirim ulang; dashboard di sana masih versi 2 Des, bind LAN.
- Keputusan `TS_TV_MODE` (tetap `public` untuk kompatibilitas).
- ClamAV antivirus: belum diputuskan.
- Residual dikenal: docker socket dashboard penuh (gap #19),
  CSP `unsafe-inline`, chrono unmaintained.
