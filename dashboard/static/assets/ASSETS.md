# Aset frontend self-host (audit CVE frontend 18 Des 2026)

Frontend TurboShield: HTML/CSS/vanilla JS statis (bukan React),
disajikan service `frontend` (nginx). Tidak ada dependensi CDN
eksternal dan tidak ada pohon dependensi npm. Library pihak ketiga
di-vendor ter-pin di folder ini; hash diverifikasi dari dua CDN
(jsDelivr + unpkg) saat pengunduhan.

| File | Library | Versi | sha256 |
|---|---|---|---|
| chart.umd.min.js | Chart.js | 4.6.3 | aa7281a46b2bee72d57d87f710ff7d4e085b6c44681b0eb79556dd2513c96ea8 |
| hls.min.js | hls.js | 1.7.5 | 99a4302fc2142d36c221ab34a88a0804efe1f4670b4420da8e2a712f4f77d85a |
| dash.all.min.js | dash.js (legacy UMD) | 5.3.0 | 1b422435792369cee692cbe12224be971165973eb959f862f4487bf4340d6806 |
| fonts.css (embed base64) | Inter variable (latin, OFL) | v21 | woff2 sha256 7607354f1c7c3affaa83d5efbc70b35528d5f4a9d2976f5537c21a5ffc9caa90 |

Catatan audit:
- Chart.js 4.4.1 (CDN lama, tanpa SRI) terkena advisory prototype
  pollution GHSA-h68q-55jf-x68w (fix merged 26 Nov 2026); 4.6.3
  adalah rilis stabil terbaru tanpa advisory dikenal saat audit.
- hls.js: advisory MAL-2026-3019 hanya mengenai dua canary build
  April 2026; 1.7.5 adalah rilis stabil, bukan canary.
- dashjs 5.3.0: 0 advisory langsung dikenal saat audit.
- Logo PNG/SVG ada di host produksi (dashboard-rs/static/assets),
  tidak ikut repo karena push snapshot hanya file UTF-8.

Aset milik sendiri (eksternalisasi CSP, 2 Jan 2027): `dashboard.js`,
`dashboard.css`, `login.js`, `setup.js`, `auth.css`, `setup.css`,
`index.js`, `index.css`, `tv.js`, `tv.css`, dan `csp-helpers.js`
(delegasi event `data-ts-click/change` + gaya dinamis
`data-ts-style` via CSSOM). Dengan ini CSP dashboard bisa
`script-src 'self'; style-src 'self'` tanpa `'unsafe-inline'`.
