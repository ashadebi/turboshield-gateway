# Audit Keamanan Independen Backend Rust TurboShield — 18 Desember 2026

Auditor independen (bukan penulis migrasi). Klaim audit mandiri di
`rust-backend-parity-20261218.md` diverifikasi ulang, tidak dipercaya.
Kode: `turboshield-fix-20261129/dashboard-rs/` (main/proxy/threats/
docker/util.rs) + `dashboard.html`. Perintah user: temuan kritis/tinggi
beres sebelum fitur OPNsense/cutover.

## Metodologi

1. Baca penuh 5 file Rust (5.543 baris awal) + dashboard.html (escaping)
   + docker-compose/Dockerfile (env, bind, docker.sock, user).
2. Build release lokal, jalankan dengan data dir sementara + admin uji
   buatan sendiri (127.0.0.1:18181), server "internal" jahat di
   127.0.0.1:18099. Uji serangan nyata: setup/login/CSRF, backoff
   sekuensial+paralel 30, rotasi XFF (default & `TS_TRUST_XFF=1`),
   19 varian SSRF TV, traversal assets, injeksi config
   (scheme/stream/bot/rate-limit/SSL), body 3 MB, mode file, redaksi
   log viewer/DB/export dengan secret tanam, SQLi + LIKE wildcard,
   ganti password + pencabutan sesi, admin.json korup, reset-admin CLI.
3. `cargo test`, `cargo clippy --all-targets`, percobaan `cargo audit`.
4. Perbaiki temuan kritis/tinggi + sedang yang murah, tambah uji
   regresi, jalankan ulang matriks serangan yang sama.
   Preview host 84 tidak disentuh (uji lokal lebih dalam); tidak ada
   deploy/push/SSH oleh auditor.

Hasil awal yang **terbukti aman** (tidak diubah): PBKDF2-HMAC-SHA256
200k + compare konstan + hash selalu dihitung (timing email dikenal
0,086 dtk vs tak dikenal 0,083 dtk — setara); sesi token 32B ter-hash
SHA-256, cookie HttpOnly/SameSite=Lax, expiry 24 jam, login selalu
token baru (anti-fixation), ganti password mencabut sesi lain
(terbukti 401); CSRF semua POST `/api/*` terdaftar di middleware,
double-submit login/setup tidak bisa dibypass cookie kosong, token
cookie tidak diterima sebagai token sesi, Content-Type text/plain →
415; traversal assets 6 varian → 404; SQLi `' OR 1=1--` → 0 baris
(semua query parameter binding, limit/offset di-clamp); command
execution tanpa shell (openssl/systemctl argumen tetap, Docker API
array Cmd); body limit axum 2 MB → 413; `unsafe` hanya `statvfs`
(buffer zeroed, path konstan) — wajar.

## Temuan & status

### Tinggi

**H1. TV proxy meneruskan Content-Type upstream → XSS di origin
dashboard (DIPERBAIKI).** `api_tv_proxy` meneruskan ctype apa adanya;
URL publik mana pun yang mengembalikan `text/html`+script dieksekusi
di origin dashboard saat admin membuka
`/api/tv/proxy/<cid>?u=<b64>` (TV mode public default, tanpa auth
untuk membuat tautan; CSP `unsafe-inline` mengizinkan script inline;
script bisa mengambil `/api/csrf` lalu bertindak sebagai admin).
Perbaikan: `safe_media_ctype` (main.rs:2450) allowlist tipe media,
sisanya `application/octet-stream`, + header `CSP: sandbox` pada
respons playlist/segmen/DASH (middleware tidak menimpa CSP handler).
Bukti: uji unit `tv_ctype_sanitized`; ctype html/svg → octet-stream.

**H2. SSRF TV: TOCTOU DNS-rebinding + IPv6 mapped lolos klasifikasi
(DIPERBAIKI).** Versi lama resolve untuk validasi, reqwest resolve
lagi — jawaban DNS kedua bisa menunjuk privat. `is_global_ip` v6
tidak mengenal `::ffff:127.0.0.1`/6to4/Teredo/dokumentasi; literal
IPv6 malah selalu gagal DNS karena `host_str` berkurung siku
(kebetulan fail-closed, tapi hostname ber-AAAA mapped tetap lolos).
Perbaikan (main.rs:2293–2448): resolve **sekali** di thread blocking,
validasi semua alamat, **pin** alamat tervalidasi ke reqwest
(`resolve_to_addrs`) per hop redirect; TLS tetap verifikasi hostname;
`no_proxy()`; error generik + `without_url` (sebelumnya IP privat
hasil resolve dan URL ber-token bocor di pesan error). `is_global_ip`
menilai mapped/compatible/6to4 dari IPv4 tertanam, v6 hanya
2000::/3 minus Teredo/benchmarking/ORCHID/dokumentasi.
Bukti matriks ulang: 19/19 varian (127.0.0.1, [::1],
[::ffff:127.0.0.1], [::ffff:7f00:1], 2130706433, 0x7f000001,
0177.0.0.1, 127.1, 0.0.0.0, [::], CGNAT, metadata, fe80, fd00,
userinfo, file/gopher) → 502 "alamat non-publik ditolak" tanpa IP.
Catatan: HLS CDN anycast tetap jalan (semua alamat hasil resolve
di-pin, bukan satu IP); wajib uji channel nyata di preview sebelum
cutover.

**H3. Login backoff bisa dibypass (DIPERBAIKI).** Tiga jalur:
(a) `TS_TRUST_XFF=1` mengambil entri XFF **pertama** (dikendalikan
klien) — terbukti 8/8 tebakan lolos dengan rotasi XFF, tidak pernah
429. Sekarang entri **terakhir** (yang ditambah proxy tepercaya) +
validasi IP (main.rs:98); uji ulang rantai spoof `1.1.1.x, 9.9.9.9`
→ blokir di tebakan ke-5. Default tetap tidak percaya XFF (compose
tidak menyetelnya; terbukti rotasi XFF default → tetap 429).
(b) Burst paralel: 30 tebakan serentak → 8 lolos sebelum blokir
(sekuensial 5) dan PBKDF2 jalan di worker async (~85 ms/hash
release) menyumbat runtime. Sekarang semaphore maks 4 hash auth
serentak + cek ulang backoff setelah dapat permit + hash di
`spawn_blocking` (main.rs:120). Matriks ulang: 4×401 + 26×429.
(c) Ganti password tanpa backoff sama sekali (7/7 tebakan lolos) —
sekarang memakai backoff login yang sama; tebakan ke-6 → 429.

**H4. Injeksi config nginx/ModSecurity dari field yang tak
divalidasi (DIPERBAIKI).** Admin-auth + CSRF, tapi keluar dari
konteks yang dimaksud fitur: `scheme` proxy host **tidak divalidasi
sama sekali** (`scheme="http; } server { listen 9999; …"` masuk
`proxy_pass`), nama stream newline → blok `server{}` stream baru,
domain SSL-LE masuk `le_live.join(domain)` (traversal baca pasangan
cert/key di luar direktori LE) + argumen certbot, UA bot backslash
di akhir pola meng-escape quote penutup SecRule, rate/burst tanpa
batas atas (burst 1,99e18 tersimpan), rule rate-limit tetap
persisten walau host tidak ditemukan (400 tapi tersimpan).
Perbaikan: `valid_domain`/`valid_upstream`/`valid_email`
(proxy.rs:608–680), scheme whitelist http/https di handler **dan**
render, nama stream charset+64, `pm_pattern` membuang `\ " '`
(proxy.rs:781), key bot disanitasi saat render, rate/burst
1–1.000.000, path_prefix menolak `$#"'\\``, cek host sebelum simpan
rule, rollback conf lama (host/stream/bot toggle/mode/rate-limit)
alih-alih menghapus/meninggalkan config rusak.
Bukti matriks ulang: scheme injeksi → 400 "Scheme harus http/https",
nama stream newline → 400, rate raksasa → 400, domain
`../../tmp/evil` ssl-upload/LE → 400, tidak ada direktori cert
terbuat. Batas yang disengaja: `custom_config` (konteks server) dan
custom ModSecurity rules memang fitur admin = setara akses config
nginx/WAF; siapa pun dengan sesi admin + CSRF memang selevel itu.
Itu diterima sebagai batas kepercayaan, bukan temuan.

### Sedang

**M1. Secret bocor lewat URI query & header custom (DIPERBAIKI).**
Tanam `?token=…&api_key=…`, header `X-Custom-Secret`, Referer
ber-password: semuanya tampil apa adanya di log viewer, threats DB,
overview, dan export CSV (Cookie memang teredaksi). Perbaikan:
`scrub_uri_secrets` saat ingest + di `redact()` (threats.rs:885),
redaksi key mengandung secret/session/cookie/auth/credential/jwt/
api-key. Uji ulang: 0 secret di semua endpoint. Catatan: URI lama di
DB existing tidak ikut tersamarkan; fingerprint event baru berubah
untuk URI ber-query sensitif (format tidak berubah).

**M2. Private key TLS 0644 (DIPERBAIKI, verifikasi saat cutover).**
`privkey.pem` upload & salinan LE di-chmod 644. Sekarang 600
(proxy.rs:328,364). Master nginx resmi jalan sebagai root sehingga
tetap bisa membaca; **verifikasi di preview** bahwa reload TLS
tetap jalan sebelum cutover.

**M3. Race file state JSON (DIPERBAIKI dalam proses).**
Read-modify-write sesi/login tanpa lock: sesi tercabut bisa bangkit
lagi oleh request paralel, hitungan gagal login hilang. Sekarang
lock proses di util (util.rs:18) untuk sesi/login/setup, helper
atomik `remove_session`/`retain_only_session`/`session_csrf`.
Residual: reset-admin CLI adalah proses lain — jalankan saat
dashboard berhenti atau terima race sesaat.

**M4. Setup terbuka lagi bila admin.json korup (DIPERBAIKI).**
`load_admin` None pada JSON rusak → setup tanpa auth = ambil alih.
Sekarang setup hanya bila file benar-benar belum ada, atomik
(`save_admin_if_absent`, util.rs:331), root menampilkan login;
pemulihan via reset-admin CLI (terbukti). Password setup diperkuat
token 12→18 byte.

**M5. File secret & DoS disk/memori (DIPERBAIKI).** Tmp tulis
mengikuti umask (jendela 0644 + sisa crash) → create_new 0600 +
fsync, fallback tulis-langsung pengikut symlink dibuang
(util.rs:235). `admin_audit.log`: audit per request login-terblokir
(vektor disk-fill tanpa auth) dihapus, rotasi 10 MB, viewer baca
ekor 2 MB. `login_attempts.json` cap 10.000 entri. `threats.db`
0640→0600 (+wal/shm). Arsip rotasi audit log `create_new` 0600
(anti symlink tanam di direktori log bersama WAF). Playlist TV
`text()` tanpa batas → cap 4 MB. Respons Docker API cap 32 MB,
segmen path Docker API di-percent-encode (docker.rs:283).
Sync audit log membaca+parse **seluruh** log tiap
overview/threats/export/worker → cache tanda tangan (ukuran+mtime)
di ThreatStore; sync ulang file tak berubah = no-op (return
`duplicates` jadi 0, tidak terekspos API).

**M6. Header cache/HSTS (DIPERBAIKI).** Sebelumnya tanpa
Cache-Control sama sekali. Sekarang `no-store` untuk `/`, `/tv`,
`/api/*` non-TV; HSTS saat koneksi secure; Permissions-Policy.
CSP/XFO/nosniff/referrer sudah ada dan benar.

**M7. LIKE wildcard (DIPERBAIKI).** `q=%`/`category=%` cocok semua
baris. Sekarang escape `%_\\` + `ESCAPE '\\'` (threats.rs:878);
uji ulang `q=%` → 0 baris, SQLi tetap 0.

**M8. Frontend: `esc()` konteks HTML dipakai di konteks JS
(DIPERBAIKI).** `onclick="filterByIp('${esc(k)}')"` — entity HTML
di-decode browser sebelum JS jalan, jadi `'` dari kunci top-IP
(berasal dari client_ip log) bisa keluar string. Sekarang
`data-ip` + addEventListener (dashboard.html:591). Escaping lain di
dashboard.html sudah konsisten (threats/hosts/streams/log raw).

**M9. Panggilan keluar ber-token bisa dibelokkan env proxy
(DIPERBAIKI).** Client Telegram/AI/LibreNMS + TV sekarang
`no_proxy()`, redirect dibatasi 5. Endpoint AI custom/LibreNMS/
check_upstream memang menghubungi alamat konfigurasi admin (fitur);
kunci tersimpan hanya terkirim ke endpoint yang admin isi sendiri.

### Rendah / Info (residual, diterima dengan alasan)

- **Docker socket penuh** = root host bila dashboard jebol. Residual
  terbesar yang tersisa; mitigasi jangka menengah docker-socket-proxy
  allowlist (inspect/exec nginx/certbot run) — di luar scope audit
  ini, jangan blokir fitur, tapi wajib sebelum eksposur lebih luas.
- **CSP `unsafe-inline` + script cdn.jsdelivr.net**: frontend inline
  existing; eksternalisasi JS + nonce = pekerjaan frontend terpisah.
  H1 ditutup tanpa bergantung CSP ini.
- **Blocking I/O di handler async** (docker exec s.d. 120 dtk
  certbot, systemctl, openssl, system_health sleep 300 ms,
  check_upstream): admin-auth saja, tapi overview serentak bisa
  menyumbat worker. Rekomendasi spawn_blocking bertahap saat fitur
  OPNsense menyentuh handler ini.
- **Slowloris/timeout header**: axum/hyper tanpa timeout baca header
  eksplisit; andalkan bind LAN/Tailscale + proxy depan. Tambah
  timeout layer bila dashboard diekspos lebih luas.
- **Sesi 24 jam absolut, tanpa idle timeout, CSRF tidak dirotasi**
  saat ganti password (sesi berjalan dipertahankan — paritas).
  Cookie Secure bergantung `X-Forwarded-Proto` (spoof hanya
  merugikan penyerang sendiri) atau `TS_COOKIE_SECURE=1` — set env
  itu di produksi HTTPS.
- **Password setup dikirim ke Telegram** bila terkonfigurasi
  (fitur existing, pesan menyuruh hapus). Masking ai_config tidak
  menyamarkan URL webhook n8n/endpoint ber-userinfo (tampil ke admin
  terautentikasi saja; menyamarkan akan merusak refill form).
- **Backoff per IP+email**: serangan terdistribusi multi-IP tetap
  bisa menebak perlahan (PBKDF2 200k + semaphore 4 membatasi laju
  global ~47 tebakan/dtk maks, praktiknya jauh di bawah itu per IP).
  Lockout global per-email ditolak: jadi vektor lockout admin.
- DASH playlist diteruskan mentah (BaseURL bisa menunjuk internal,
  tapi yang fetch browser klien, bukan server — bukan SSRF server).

## Dependensi

`cargo audit` **tidak berhasil dipasang** dalam batas waktu 100 dtk
(unduhan crates lambat, sama seperti audit mandiri sebelumnya) —
jujur: audit RustSec formal **belum** jalan, wajib sebelum cutover
produksi. Pemeriksaan manual Cargo.lock: axum 0.8.9, tokio 1.54.2
terkini), hyper 1.13.1, reqwest 0.12.28/rustls 0.23.49/
rustls-webpki 0.103.17, rusqlite 0.32.1/libsqlite3-sys 0.30.1,
serde_json 1.0.157, sha2 0.10.9, hmac 0.12.1, chrono 0.4.46,
flate2 1.1.11, rand 0.8.8 — tidak ada versi tua yang dikenal
bermasalah dari ingatan auditor, tapi itu bukan pengganti RustSec.
`cargo clippy --all-targets`: 4 warning gaya lama (loop, too many
args, sort_by_key, split_once), nol warning keamanan.
`cargo test`: **21/21 lulus** (sebelumnya 16; +5 uji regresi:
session revoke/CSRF/setup atomik, validators injeksi, SSRF
IPv6/mapped, ctype TV, redaksi URI/header, enc_seg Docker — sebagian
di dalam test yang diperluas).

## Perubahan perilaku yang perlu diketahui koordinator

Format data & kontrak API tidak berubah. Yang berubah: password
setup 24 karakter; URI ber-query sensitif tersamarkan di DB;
validasi domain/upstream/scheme/nama-stream/rate lebih ketat
(**cek proxy_hosts.json existing**: upstream ber-path atau scheme
selain http/https akan ditolak saat disimpan ulang); privkey 0600;
Cache-Control no-store API; XFF diambil entri terakhir; sync
duplikat return 0. File diubah: `dashboard-rs/src/main.rs`,
`proxy.rs`, `threats.rs`, `docker.rs`, `util.rs`, `dashboard.html`.
Tidak ada fitur OPNsense diimplementasikan.

## Vonis

**Boleh lanjut fitur OPNsense** setelah perbaikan ini ter-push ke
branch — tidak ada temuan kritis/tinggi yang tersisa terbuka.
**Cutover produksi** tunggu: (1) `cargo audit` formal bersih,
(2) uji preview channel TV nyata (pinning DNS) + reload TLS dengan
privkey 0600 + login/setup/ganti-password di browser kawan Agoes,
(3) cek upstream existing lolos validasi baru. Docker socket penuh
tetap residual yang diterima sadar, bukan penghalang fitur.
