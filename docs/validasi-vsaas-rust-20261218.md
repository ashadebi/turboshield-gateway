# Validasi Backend Rust TurboShield di vsaas — 18 Desember 2026

Validasi lanjutan sesudah tahap sebelumnya menemukan bug bind-mount.
Backend Rust jalan sebagai container validasi terpisah
(`ts-dashboard-rs-validate`, `10.1.1.62:8182`, data salinan) berdampingan
dengan dashboard Python produksi (`10.1.1.62:8181`, tidak disentuh) dan
stack WAF asli (`ts-waf`, nginx 1.30.7). Backup sebelum validasi:
`/root/backups/turboshield-pre-rust-validate-20261218-143316.tar.gz`
+ daftar sha256; backup tambahan sebelum recreate WAF:
`/root/backups/turboshield-waf-pre-recreate-20261218-1443.tar.gz`
(sha256 `6f280765…`) dan salinan compose lama.

**Hasil akhir: validasi penuh 39/39 PASS** dengan host uji dummy
`validate-rust.example.test` (upstream `ts-testapp`), sesudah tiga bug
nyata ditemukan dan diperbaiki di bawah. Artefak uji dibersihkan;
diff config produksi terhadap backup hanya tiga perubahan disengaja
(lihat akhir).

## Bug 1 — single-file bind mount putus oleh rename (tahap sebelumnya)

- **Akar masalah:** `ratelimit-zones.conf` di-bind-mount sebagai file
  tunggal ke ts-waf. Tulis atomik via rename mengganti inode di host,
  container tetap memegang inode lama — isi host dan container
  terpisah diam-diam (host inode 5790337 berisi `log_format
  ts_access`, container inode 5768529 isi lama 1 baris).
- **Perbaikan kode (tahap sebelumnya):** `write_text_bind_mount`
  menulis in-place mempertahankan inode + menolak symlink; test
  `bind_mount_write_preserves_inode_and_rejects_symlink`,
  cargo test 32/32.
- **Rekonsiliasi live:** binary perbaikan dipasang ke container
  validasi (sha256 lokal = host), lalu recreate terkontrol **ts-waf
  saja** (`docker compose up -d --force-recreate --no-deps waf`,
  backup config dulu). Sesudahnya inode host = container
  (5790337), isi sama, `nginx -t` lolos, WAF healthy. Layanan vsaas
  lain tidak diganggu.

## Bug 2 — urutan include zones vs proxy-hosts (ditemukan validasi ini)

- **Gejala:** buat proxy host baru gagal, nginx emerg
  `unknown log format "ts_access"`.
- **Akar masalah:** nginx memuat `conf.d/*.conf` alfabetis;
  `00-proxy-include.conf` (memuat `proxy-hosts/*.conf`, yang memakai
  `access_log … ts_access`) diproses **sebelum**
  `00-ratelimit-zones.conf` (mendefinisikan `log_format ts_access`
  dan `limit_req_zone`). Definisi harus mendahului pemakaian.
- **Perbaikan:** destination mount di `docker-compose.yml` diganti
  menjadi `/etc/nginx/conf.d/00-00-ratelimit-zones.conf` (terurut
  sebelum `00-proxy-include.conf`), dengan komentar alasannya di
  compose. Diterapkan di vsaas + recreate ts-waf saja; sesudahnya
  buat host uji lolos `nginx -t` + reload.

## Bug 3 — conf basic-auth 0600 tidak terbaca nginx (ditemukan validasi ini)

- **Gejala:** simpan basic-auth gagal, nginx emerg
  `open() "…/proxy-hosts/<host>.conf" failed (13: Permission denied)`.
- **Akar masalah:** conf berisi token `X-TS-Auth-Token` ditulis mode
  0600 milik root dengan asumsi master nginx root; master image CRS
  berjalan sebagai user nginx (uid/gid 101).
- **Perbaikan kode:** conf bertoken ditulis **0640 + group nginx**
  (`TS_NGINX_GID`, default 101, chown best-effort) di
  `proxy::write_host_conf`, dan jalur restore snapshot/rollback di
  `features_api::restore_files` melakukan hal yang sama (sebelumnya
  rollback menulis ulang 0644 = token world-readable).
  cargo test 32/32, clippy hanya 4 warning gaya lama, release build
  baru sha256 `3ca803c9…` dipasang ke container validasi
  (sha256 lokal = host, health 200).

Catatan perilaku, bukan bug: sesudah reload, request pertama bisa
masih dilayani worker lama (ACL/DetectionOnly/basic-auth tampak
belum berlaku ±1 detik); polling menunjukkan konfigurasi baru
berlaku sesudahnya. Sumber request dari host adalah IP bridge
Docker, bukan 127.0.0.1.

## Bukti validasi (39/39)

- Login admin validasi (data salinan) + CSRF; buat host uji dengan
  preset security headers strict + upstream multi-server berbobot:
  render memuat `access_log … ts_access`, header preset,
  `weight=2`; via WAF normal 200, SQLi 403.
- Alias manual + ACL block path `/blocked`: render `deny`, request
  403, path `/` tetap 200, lookup IP kena alias.
- CRS exclusion 942100 ter-render `SecRuleRemoveById 942100` di conf
  host; DetectionOnly per host: XSS lolos 200; kembali On: XSS 403.
- Basic auth `/private`: tanpa kredensial 401, kredensial benar
  lolos ke upstream (404 dari testapp, bukan 401).
- Threat feed end-to-end dari vsaas: Spamhaus DROP **1.762 entri**,
  bogon Team Cymru **2.985 entri**, status ok.
- Jalur gagal: custom config rusak ditolak 400, conf rollback persis
  (sha256 sama), `nginx -t` tetap lolos, host tetap 200, inode zones
  host = container sesudah semua render.
- Analitik dari access log asli: `access.log` terbentuk di
  `/opt/turboshield/waf/logs/`, ingest 16–18 baris per putaran,
  host uji muncul di `/api/analytics`.
- Sync audit log tidak double-count: `threat_total` overview stabil
  antar refresh (75.030 = 75.030 pada putaran terakhir).
- TV: 51 channel, playlist channel nyata 200, SSRF loopback 502.
- Matriks WAF produksi dari dalam host (`--resolve` 127.0.0.1):
  normal 200 HTTP/2, SQLi 403, XSS 403, HTTP 80 200,
  `tuntun.visiolytics.id` 302. Dashboard Python 8181 health 200;
  Rust 8182 health 200 + 4 security header + root 200 + login tanpa
  CSRF 403 + overview tanpa sesi 401.

## Cleanup + diff produksi

Host uji, ACL, exclusion, basic-auth, dan alias uji (termasuk sisa
`validate_block` tahap sebelumnya) dihapus via API; `proxy-hosts/`
kembali hanya host produksi. Diff terhadap daftar sha256 backup
14:33 hanya:

- `dashboard/data/threats.db` — sync live, wajar berubah.
- `docker-compose.yml` — urutan mount zones (Bug 2, disengaja).
- `waf/ratelimit-zones.conf` — kini memuat `log_format ts_access`
  (disengaja, fondasi analitik).

Baru: `waf/logs/access.log` (analitik; rotasi oleh worker).
Container validasi **ditinggal jalan** di `10.1.1.62:8182` (bind LAN
saja) dengan binary `3ca803c9…` untuk dicek kawan Agoes; data di
sana salinan, admin validasi terpisah dari admin produksi.

## Vonis

**Layak cutover** dari sisi fungsi dan keamanan yang teruji di stack
asli: paritas + fitur OPNsense 1–5 bekerja terhadap ts-waf nyata,
rollback config terbukti, feed/analitik/TV terbukti end-to-end,
cargo audit bersih kecuali warning chrono unmaintained.
Cutover dan merge ke `main` **tidak** dilakukan di validasi ini —
keputusan kawan Agoes, idealnya sesudah login browser sendiri di
8182. Residual yang sudah diketahui: docker socket dashboard penuh
(gap #19), CSP `unsafe-inline`, chrono unmaintained, keputusan
`TS_TV_MODE`, ClamAV belum diputuskan.
