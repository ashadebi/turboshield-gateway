# P0.3 — Hardening Panel (2 Des 2026)

Branch: `fix/turboshield-20261129` (belum merge ke `main`).
Uji: preview host 84 (`10.1.1.230:8181`, Tailscale/LAN saja).

## 1. Escaping output log — stored XSS diperbaiki

Temuan (terkonfirmasi ke kode, 1 Des): `dashboard.html` menempelkan
`t.uri`, `t.messages`, `t.ip`, `t.method` langsung ke `innerHTML` tanpa
escape — payload dari log serangan (URI / pesan rule ModSecurity) bisa
menjadi script di browser admin.

Perbaikan:
- `esc()` di `dashboard.html` — escape `& < > " ' /` — dipakai di
  **semua** interpolasi data server/log ke `innerHTML`: threat feed
  (recent + tabel lengkap), health table, proxy hosts, streams,
  rate-limit rules, provider AI, dan Bot Protection (label + UA).
- `badge()`: kategori tak dikenal ikut di-escape.
- Handler `onclick` yang dulu menyisipkan nilai (`openSSL('domain')`,
  `delHost('domain')`, `delStream('nama')`, `delRl('id')`) diganti
  berbasis **index** (`openSSL(idx)` dst.) — nilai tidak pernah lagi
  masuk ke dalam string JS di atribut HTML. Bot Protection memakai
  `data-sec`/`data-key` + `toggleBot(this)`.

Uji: audit log berisi `uri="/?q=<script>alert(1)</script>"` dan pesan
`"<img src=x onerror=alert(2)>"` — baris hasil render mengandung
`&lt;script&gt;` / `&lt;img`, nol tag aktif.

## 2. CSP + security header

Middleware di `app.py` (`SecurityHeadersMiddleware`) menambahkan ke
**semua** respons:
- `Content-Security-Policy: default-src 'self'; script-src 'self'
  https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self'
  'unsafe-inline' https://fonts.googleapis.com; font-src 'self'
  https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self';
  object-src 'none'; base-uri 'self'; form-action 'self';
  frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`

Catatan jujur: `'unsafe-inline'` pada `script-src` **terpaksa** — seluruh
JS dashboard inline + 37 handler `onclick` + Chart.js dari CDN. CSP
tanpa itu mematikan dashboard total. Yang tetap diblokir: resource
eksternal di luar jsdelivr/fonts, plugin/object, framing, dan form ke
luar origin. Follow-up P1: eksternalisasi JS + `addEventListener` ->
CSP berbasis nonce, baru `'unsafe-inline'` bisa dicabut.

## 3. Token CSRF eksplisit

Sebelumnya: tidak ada token CSRF, hanya cookie `ts_session`
(`SameSite=Lax`).

Sekarang:
- Login berhasil -> server membuat token CSRF per sesi
  (`sessions.json`, field `csrf`), dikembalikan di respons login dan
  bisa diambil ulang via `GET /api/csrf` (butuh auth).
- Semua `fetch` POST di `dashboard.html` lewat helper `post()` yang
  mengirim header `X-CSRF-Token`.
- `POST /api/login` & `/api/setup` (belum ada sesi): pola
  double-submit — server men-set cookie `ts_csrf` di setiap respons
  GET, frontend (`login.html`, `setup.html`) membaca cookie itu dan
  mengirimnya sebagai header.
- Server menolak POST tanpa token valid dengan **403**
  (`{"detail": "csrf token tidak valid"}`); POST tanpa sesi valid
  tetap 401 dari `require_auth`.
- Alur setup satu-kali tidak berubah: password auto-generate tetap
  tampil sekali.

Uji (curl, server lokal): setup/login tanpa token -> 403; login
password salah + token -> 401; login benar + token -> 200 beserta
`csrf_token`; `POST /api/waf` tanpa token -> 403, dengan token sesi
-> 200; logout tanpa token -> 403, dengan token -> 200. Total
20/20 cek lolos di lingkungan uji lokal.

## 4. Bind 8181 ke Tailscale/LAN saja

`docker-compose.yml` (service `dashboard`):
`- "${TS_BIND_IP:-127.0.0.1}:8181:8181"` — default `127.0.0.1`,
bukan `0.0.0.0`. Isi `TS_BIND_IP` dengan IP Tailscale/LAN host:
vsaas `10.1.1.62`, host 84 `10.1.1.230`. Tidak ada IP host yang
di-hardcode di compose.

Preview host 84: container di-recreate dengan `-p
10.1.1.230:8181:8181`; `ss -tlnp` memastikan port tidak lagi listen
di `0.0.0.0`. Catatan: akses publik 8181 memang sudah tidak
diteruskan NAT upstream — ini defense-in-depth, bukan satu-satunya
pelindung.

## File yang berubah (P0.3)

- `dashboard/app.py` — middleware header + CSRF
- `dashboard/static/dashboard.html` — `esc()`, helper `post()`,
  handler berbasis index
- `dashboard/static/login.html`, `dashboard/static/setup.html` —
  header `X-CSRF-Token` (double-submit)
- `docker-compose.yml` — bind `${TS_BIND_IP:-127.0.0.1}`
- `docs/SECURITY-P0.3.md` — dokumen ini

Tidak berubah: `waf/rules`, `ts-waf`/`ts-stream`/CrowdSec, image tag,
dashboard vsaas (masih versi lama).
