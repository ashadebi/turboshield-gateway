# CSP ketat + chrono→time + pastel glass + form setting WAF (2 Jan 2027)

## 1. CSP tanpa 'unsafe-inline'
- Semua JS/CSS inline dieksternalisasi ke `dashboard/static/assets/`
  (`dashboard.js/css`, `login.js`, `setup.js`, `auth.css`, `setup.css`,
  `index.js/css`, `tv.js/css`).
- Handler inline (`onclick`/`onchange`) → delegasi `data-ts-click` /
  `data-ts-change` di `assets/csp-helpers.js`; gaya dinamis template
  `data-ts-style` diterapkan via CSSOM; gaya statis → class `ts-s*`.
- CSP final (frontend `security-headers.conf` = konstanta backend):
  `default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self' data:; img-src 'self' data:; media-src 'self' blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  (`media-src`/`worker-src` blob: untuk MSE hls.js/dash.js halaman TV.)
- Playwright: nol pelanggaran CSP di console (setup→login→12 menu→
  panel bantuan→bahasa/tema→form Rate Limiting+SSL bundle→TV).

## 2. chrono → time
- `chrono` (unmaintained, RUSTSEC-2026-0543) diganti crate `time` 0.3.
  Parser manual di `util.rs` mempertahankan format lama: RFC3339/Z,
  offset +07:00/+0700, naive = WIB, ModSecurity `Mon DD ... YYYY`,
  combined log `DD/Mon/YYYY:...`, openssl `... GMT`.
- Format keluaran identik (ISO UTC mikrodetik `+00:00`, string WIB).
- `cargo test` 36/36, `cargo audit` 0 vulnerability, warning chrono hilang.

## 3. Theme pastel glass (warna Shield Teal tetap)
- Canvas gradasi mint lembut, kartu glass putih blur, sidebar
  slate-teal `#0c2530→#10333f`, aksen emerald-teal `#0e9f8a`,
  radius kontrol ~10px (bukan pill), gelap glass teal koheren.
- Login/setup/index/tv selaras. Unslop detector: hanya catatan a11y
  lama (label placeholder, focus) — focus-visible ditambahkan.

## 4. Form setting firewall WAF (ModSecurity + OWASP CRS)
- Menu WAF & Keamanan: preset Seimbang/Ketat/Pantau, mode engine,
  Paranoia Level 1–4, anomaly threshold in/out, audit log level,
  batas body request/response, allowed methods/HTTP versions/
  content-types (pipe-delimited CRS), batas argumen (0 = nonaktif).
- Nilai tampil = nilai live dari managed rules (REQUEST-902);
  default form = default live CRS/image, deploy tidak mengubah
  setting WAF produksi.
- Pratinjau perubahan (diff vs live), validasi per field dwibahasa,
  Terapkan = snapshot → render → `nginx -t` → reload, gagal =
  rollback persis; riwayat di audit trail admin; tombol default.
- Per host: mode + Paranoia override (Ikut global/1–4) di panel
  CRS exclusion; render `SecAction` phase:1 per host.
- Backend validator ketat: enum/range/charset token saja, tidak ada
  nilai bebas masuk config (anti-injeksi SecLang).
- Panduan panel kanan per field dwibahasa, bisa disembunyikan,
  highlight field fokus.
- Sampling tidak didukung native ModSecurity/CRS — tidak dibuat-buat.
- Engine tetap ModSecurity + CRS (bukan Coraza).

## Deploy vsaas
- Backup `/root/backups/turboshield-pre-csp-time-theme-20270102-051825.tar.gz`
  dan `/root/backups/turboshield-pre-waf-form-20270102-052458.tar.gz`.
- Recreate `ts-frontend` + `ts-dashboard` saja; WAF tidak disentuh,
  managed rules hash tidak berubah, admin tidak disentuh.
- Verifikasi: health 200, CSP baru tanpa unsafe-inline, aset 200,
  unauth 401, bind hanya 10.1.1.62:8181, WAF normal 200/SQLi 403/XSS 403.
