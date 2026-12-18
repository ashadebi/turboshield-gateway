# Pisah Service Frontend/Backend + Audit CVE Frontend — 18 Desember 2026

Perintah kawan Agoes 18 Des 2026 ~22:24 WIB: frontend pakai apa
(React kah), pastikan tidak ada CVE, backend tetap jalan bila
frontend down, pastikan berbeda service.

## Frontend pakai apa

Bukan React. HTML/CSS/vanilla JS statis (`index.html` shell
bootstrap, `dashboard.html`, `login.html`, `setup.html`, `tv.html`),
tanpa build step dan tanpa pohon dependensi npm. Library pihak
ketiga di-vendor ter-pin di `dashboard/static/assets/` (lihat
`ASSETS.md` untuk versi + sha256).

## Audit CVE frontend

| Komponen | Sebelum | Temuan | Tindak lanjut |
|---|---|---|---|
| Chart.js | 4.4.1 dari CDN jsDelivr, tanpa SRI | Advisory prototype pollution GHSA-h68q-55jf-x68w (fix merged 26 Nov 2026) mengenai versi sebelum fix | Upgrade + self-host **4.6.3** (stabil terbaru, tanpa advisory dikenal), hash diverifikasi jsDelivr = unpkg |
| Font Inter | Google Fonts CDN | Ketergantungan CDN luar (privasi/ketersediaan), bukan CVE | Self-host embed base64 di `assets/fonts.css` |
| hls.js (TV) | file lama di host, versi tak tercatat | Advisory MAL-2026-3019 hanya dua canary build Apr 2026 | Upgrade + self-host stabil **1.7.5** (bukan canary), hash dua CDN cocok |
| dash.js (TV) | file lama di host (~4.7.4) | 0 advisory langsung dikenal | Upgrade + self-host **5.3.0** legacy UMD, hash dua CDN cocok |
| nginx frontend | — | — | Image ter-pin `nginx:1.30.7-alpine` |
| Backend Rust | axum | cargo audit ulang: 0 vulnerability | Warning chrono unmaintained tetap (residual lama) |

CSP diperketat: tidak ada lagi `cdn.jsdelivr.net` /
`fonts.googleapis.com` / `fonts.gstatic.com`; `script-src 'self'
'unsafe-inline'`, `font-src 'self' data:`. `'unsafe-inline'` masih
perlu karena JS/CSS dashboard inline — eksternalisasi + nonce
adalah P1 terpisah (residual jujur).

## Arsitektur service baru

- **`frontend` (`ts-frontend`, nginx 1.30.7-alpine)**: satu-satunya
  pintu masuk user, bind `${TS_BIND_IP}:8181`. Menyajikan shell
  `index.html` + halaman statis + `/assets/*`, mem-proxy `/api/*`
  (SSE live view tanpa buffering) ke backend. Resolver docker +
  variabel upstream: frontend tetap start walau backend mati.
- **`dashboard` (`ts-dashboard`, Rust)**: API saja, **tidak
  dipublish ke LAN** (hanya jaringan internal compose `tsnet`),
  tetap pegang data dir, waf dir, docker socket, worker latar.
- Shell bootstrap menanyakan `GET /api/bootstrap`
  (`setup_required`, `authenticated`) lalu mengarahkan ke
  setup/login/dashboard; cookie CSRF double-submit tetap ter-set
  dari respons bootstrap. Backend mati → shell menampilkan error
  jelas dwibahasa + tombol coba lagi, bukan blank.
- WAF `ts-waf` memang sudah service terpisah sejak awal.

## Bukti isolasi kegagalan (vsaas, 18 Des 2026 malam)

Backup dulu: `/root/backups/turboshield-pre-frontend-split-20261218-223222.tar.gz`.

1. **Stop frontend**: 8181 unreachable; API backend dari jaringan
   internal (`ts-testapp` → `ts-dashboard:8181/api/health`) **200**;
   WAF normal 200 / SQLi 403 / XSS 403. Start lagi → 200.
2. **Stop backend**: shell `/` **200**, `login.html` 200, aset
   Chart.js 200, `/api/bootstrap` 502 (shell menampilkan error
   jelas); WAF normal 200 / SQLi 403 / XSS 403. Start lagi →
   bootstrap + health normal.
3. Sesudah pulih: login POST tanpa CSRF 403, SSE tanpa sesi 401,
   TV channels 200, `ss` hanya `10.1.1.62:8181` (frontend),
   backend `8181/tcp` internal saja.

## Uji regresi

cargo test 34/34, cargo audit 0 vulnerability (warning chrono),
node --check semua script inline + aset JS, 12 halaman DOM utuh,
0 referensi eksternal di static, uji lokal shell→setup→bootstrap,
screenshot login + shell backend-down. Deploy vsaas terverifikasi
dari dalam host (health, header CSP baru, bootstrap, 401, bind).
