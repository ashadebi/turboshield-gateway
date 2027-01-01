# Implementasi Fitur OPNsense TurboShield — 18 Desember 2026

Perintah: kerjakan antrean 1→5 (`backlog-opnsense-features-20261218.md`)
di backend Rust + dashboard UI, berurutan, uji penuh per fitur,
deploy preview host 84 `http://10.1.1.230:8182/`. Push GitHub dan
deploy vsaas **tidak** dilakukan (menunggu koordinator/user);
preview Python 8181 tidak disentuh (StartedAt container tidak
berubah, health tetap 200). ClamAV tidak termasuk.

**Hasil: kelima fitur selesai dan teruji lokal + terdeploy ke
preview 8182.** Residual jujur ada di bagian akhir (feed fetch
sukses belum terbukti di sandbox ini, nginx -t sungguhan belum
jalan karena preview tanpa docker.sock/ts-waf).

## Bukti uji ringkas

- `cargo test`: **31/31 lulus** (21 lama paritas + 10 baru:
  CIDR/normalisasi, parser feed Spamhaus/bogon, resolve
  nesting/exclusion + urutan render ACL, siklus nesting,
  jendela jadwal WIB lewat tengah malam, parse upstream,
  validasi path/PEM, parser access log ts_access+combined,
  ingest idempoten+rollup+rotasi, health summary).
- Uji HTTP lokal data sementara + fake Docker API (nginx -t
  sukses/gagal): **111/111 lulus**, termasuk payload jahat per
  fitur, rollback persis saat nginx -t gagal, CSRF salah 403,
  tanpa sesi 401, regresi 13 endpoint lama 200.
- Worker (dinyalakan terpisah): ingest access log (total rollup
  naik), probe health tercatat, feed jatuh tempo dicoba +
  kegagalan teraudit, health endpoint `worker_last_run` terisi.
- `cargo clippy --all-targets`: 6 warning gaya lama (docker.rs,
  threats.rs, main.rs), nol warning baru dari kode fitur.
- JS dashboard: `node --check` lulus; keseimbangan tag div/table/
  select/button cocok.
- Preview 8182 setelah deploy (binary sha256
  `6aa2de27…`, dashboard.html `00bceee3…`, hash lokal = host):
  health 200 + header keamanan + cookie CSRF, root = login,
  GET endpoint fitur baru tanpa sesi = 401 (aliases, analytics,
  crs-exclusions, threats/live, proxy-extras, health-history,
  aliases/lookup), internal basic-auth tanpa token = 403,
  POST tanpa CSRF = 403. Backup sebelum deploy:
  `/opt/turboshield-dashboard-rs-preview/backup-20261218-sebelum-opnsense.tgz`.

## 1. Aliases + IP ACL per proxy host/path ✅

- **Backend**: `features.rs` (model/validasi/render) +
  `features_api.rs` (handler). Data `aliases.json` 0600 atomik:
  `{aliases, acls}`.
- Alias manual CIDR v4/v6 (normalisasi alamat jaringan, prefix
  divalidasi, netmask dotted ditolak), exclusion `!CIDR`,
  nesting `@alias` (kedalaman maks 5, siklus ditolak saat simpan
  dan saat resolve), cap entri manual 5.000.
- URL-table: preset Spamhaus DROP/EDROP + bogon Team Cymru
  v4/v6 atau URL custom http/https; refresh worker sesuai
  `refresh_hours` (1–168, default 12) + tombol manual; snapshot
  `feed_entries` + `feed_updated` + `feed_status/error` tampil
  di UI; cap feed 8 MB / 50.000 entri; feed tanpa entri valid =
  error (alias tidak dikosongkan diam-diam). Fetch memakai jalur
  anti-SSRF TV yang sudah diaudit: resolve sekali, semua alamat
  wajib IP publik global, pin alamat ke reqwest, redirect
  divalidasi per hop, kredensial URL ditolak, `no_proxy`.
- ACL per host/path, mode `block` (exclusion di-allow dulu lalu
  deny isi alias) dan `allow` (exclusion di-deny dulu, allow isi
  alias, `deny all` fail-closed bila alias kosong/disabled).
  Satu ACL per host+path; ACL path spesifik meng-override ACL
  host `/` (semantik inheritance nginx); ACL menyatu ke
  rate-limit location bila path sama, selain itu location
  sendiri. Batas render 20.000 baris per ACL.
- Quick-add blokir IP dari Threat Log (tombol 🚫 per baris +
  live view) ke alias `blocklist` (dibuat bila belum ada);
  pesan jujur bila alias belum dipakai ACL mana pun.
- Diagnostik: referensi pemakaian per alias (ACL + nesting),
  hapus alias terpakai ditolak, cek IP masuk alias/kena ACL apa
  (`GET /api/aliases/lookup?ip=`).
- **API**: `GET/POST /api/aliases`, `POST /api/aliases/delete`,
  `/refresh`, `/quick-block`, `GET /api/aliases/lookup`,
  `POST /api/acl`, `/api/acl/delete`. Semua POST CSRF + sesi,
  audit admin tercatat, snapshot→render→nginx -t→rollback.
- **UI**: menu *Aliases & ACL* (tabel alias + status feed +
  referensi, form manual/url-table, tabel+form ACL, cek IP).
- **Audit batch**: payload `10.0.0.0/8; } server {` ditolak
  (karakter config ditolak mentah, bukan dipotong sebagai
  komentar), CIDR rusak/prefix >maks, nama alias jahat, nesting
  hilang/melingkar, URL feed berkredensial/`file://`, feed ke
  loopback ditolak SSRF guard + status error tercatat, path ACL
  injeksi, mode jahat — semua 400/502 teruji. Rollback
  aliases.json persis byte-per-byte saat nginx -t gagal.

## 2. Analitik trafik sah ala Insight ✅

- **Sumber**: `log_format ts_access` tab-separated dirender
  sekali di `ratelimit-zones.conf` (http context) +
  `access_log /var/log/turboshield/access.log ts_access;` di
  tiap server proxy host. Env `TS_ACCESS_LOG` default sejajar
  audit log. Parser juga menerima combined log format lama
  (host kosong). URI disimpan tanpa query string (privasi +
  kardinalitas), cap panjang field.
- **Rollup** `analytics.db` (SQLite 0600, tabel baru):
  `rollup_minute` retensi 7 hari, `rollup_hour` 90 hari,
  `rollup_day` 400 hari (per host + kelas status: requests,
  bytes), `top_hour` top talker IP & top URI retensi 30 hari.
  Ingest idempoten via offset+inode dalam transaksi yang sama;
  file menyusut/inode berubah = mulai 0; baris terakhir belum
  lengkap tidak dikonsumsi; cap baca 64 MB per ingest.
- **Rotasi** access log oleh worker: copytruncate+gzip,
  `TS_ACCESS_LOG_MAX_MB` default 50, arsip 0600
  `TS_ACCESS_LOG_KEEP` default 14, ingest dulu sebelum potong,
  offset direset. (Race copytruncate sama seperti audit log
  existing: baris yang masuk di antara copy dan truncate bisa
  hilang — dicatat residual.)
- **API**: `GET /api/analytics?hours=&host=` (seri waktu +
  RPS, per host, top IP/URI, status log; ingest oportunistik),
  `POST /api/analytics/ingest`.
- **UI**: menu *Analitik Trafik* (rentang 1 jam–90 hari, filter
  host, kartu requests/bytes/4xx/5xx, grafik bertumpuk kelas
  status, tabel per host, top talker/URI, status log+rotasi).
- **Uji**: access log contoh buatan (12 baris) → total/per
  host/5xx/top URI tanpa query benar; ingest ulang 0 baris;
  unit test rotasi paksa (arsip gz, file kosong, offset reset).

## 3. CRS rule exclusion per host/path + DetectionOnly per host ✅

- Data `features.json` 0600: `exclusions[]` (host, path,
  rule_ids, note, enabled, seq untuk id ctl unik 995000+).
- Render: path `/` → `modsecurity_rules 'SecRuleRemoveById N';`;
  path lain → `SecRule REQUEST_URI "@beginsWith /path"
  "id:…,phase:1,pass,nolog,ctl:ruleRemoveById=N"`. Menyusul
  `SecRuleEngine` host; host Off = exclusion tidak dirender.
- DetectionOnly/On/Off per host dari panel yang sama
  (`POST /api/crs-exclusions/host-mode`), memakai `waf_mode`
  existing (paritas format host tidak berubah).
- Klik rule-id di Threat Log (dan live view) membuka panel ini
  dengan host/path/rule terisi.
- **API**: `GET/POST /api/crs-exclusions`, `/delete`,
  `/host-mode`. Validasi rule-id numerik 10000–999999 (maks
  100), path whitelist (quote/`$`/`;` ditolak) — payload
  `942100; SecRuleEngine Off` dan path ber-quote teruji 400.
- **UI**: panel di menu *WAF & Security* (daftar exclusion
  aktif, form tambah, mode per host).

## 4. Live view log realtime SSE ✅

- `GET /api/threats/live?category=&ip=&host=`: wajib sesi
  cookie (401 tanpa sesi teruji), CSRF tidak berlaku GET,
  sesi dicek ulang tiap poll (dicabut = stream putus), umur
  koneksi maks 30 menit (EventSource reconnect), heartbeat
  15 detik, event awal 10 terakhir yang cocok filter lalu
  event baru dari `threat_events` join `threats` (method
  baru `recent_events_after`, skema DB tidak berubah).
- **UI**: panel *Live View* di Threat Log (filter
  kategori/IP/host, mulai/pause, bersihkan, maks 100 baris
  DOM), klik rule-id → exclusion, tombol blokir IP per baris.
  Semua interpolasi `esc()`, tombol dinamis via `data-*` +
  addEventListener (pelajaran audit M8).
- **Uji**: content-type `text/event-stream`, event awal berisi
  threat tertanam (IP/rule-id) teruji HTTP lokal.

## 5. Paket proxy host ✅

- **Security headers preset** per host di form host:
  `off|basic|strict` (nosniff/frame/referrer/permissions;
  strict + HSTS di server SSL + CSP). Field absen dari klien
  lama = nilai lama dipertahankan (teruji).
- **Basic auth per host/path**: user dikelola di panel *Proxy &
  Routing*; password hanya hash PBKDF2-HMAC-SHA256 200k + salt
  di `features.json` 0600, tidak pernah plaintext, hash tidak
  pernah keluar API (teruji). Render `auth_request
  /_ts_basic_auth` server-level; backend
  `GET /api/internal/basic-auth` memutuskan per path dari
  `X-Original-URI` (rule terpanjang menang), wajib token
  rahasia `X-TS-Auth-Token` (conf host berisi token ditulis
  0600, teruji), backoff per IP+user memakai mekanisme login,
  hash selalu dihitung, `WWW-Authenticate` pada 401, user
  diteruskan `X-Authenticated-User`. Alamat backend env
  `TS_AUTH_BACKEND` whitelist `http://host[:port]`.
- **mTLS per host**: upload CA PEM (validasi blok/base64/
  tanpa private key/maks 64 KB/5 cert + parse X.509 via
  openssl bila ada), mode `on|optional|off`, ditolak bila SSL
  host belum aktif; render `ssl_client_certificate` +
  `ssl_verify_client` + depth 2, DN/verify diteruskan
  `X-Client-Cert-DN`/`X-Client-Cert-Verify`. CA disimpan
  `waf/certs/<slug>/client-ca.pem`.
- **Upstream multi-server**: textarea `host:port [weight]
  [max_fails] [fail_timeout]` (maks 32, validasi upstream
  existing), render blok `upstream ts_up_<domain>_<hash>`
  sebelum server block, `proxy_pass` ke group; kosong =
  render tunggal lama persis. **Verifikasi TLS upstream**:
  toggle + SNI → `proxy_ssl_verify on`, trusted CA sistem,
  `proxy_ssl_server_name on`, `proxy_ssl_name`, session reuse
  off (hanya scheme https).
- **Schedules WIB**: jenis `waf_mode` (On/DetectionOnly/Off),
  `acl` (on/off), `tv` (off/public/token); host tertentu atau
  `*`; hari Senin=1..Minggu=7; jendela boleh lewat tengah
  malam; nilai divalidasi whitelist per jenis. Render memakai
  override jadwal aktif; worker membandingkan tanda tangan
  jadwal tiap menit → transisi = render ulang semua host +
  nginx -t + reload (gagal = rollback + audit). Jadwal TV
  dievaluasi langsung di `tv_guard`. Simpan jadwal yang sedang
  aktif langsung me-render (teruji override DetectionOnly
  muncul, hapus jadwal kembali On).
- **Health history + quality**: probe TCP tiap upstream oleh
  worker 5 menit + tombol *Probe Sekarang*; sampel di
  `analytics.db` retensi 30 hari; UI tabel per upstream
  (status terakhir, sampel, loss %, latency rata-rata/maks,
  terakhir WIB) + API seri per jam. API:
  `GET /api/health-history`, `POST /api/health-history/probe`.
- **API lain**: `GET /api/proxy-extras` (jadwal + basic auth
  tanpa hash), `POST /api/schedules(/delete)`,
  `/api/basic-auth(/delete)`, `/api/mtls`. Hapus proxy host
  membersihkan ACL/exclusion/basic-auth/jadwal host itu.
- **Audit batch**: injeksi scheme/upstream/upstreams/preset/
  SNI/mode mTLS/jadwal/username, password pendek, private key
  sebagai CA, token internal salah (403), kredensial salah
  (401) — semua teruji ditolak. Probe upstream adalah alamat
  konfigurasi admin (fitur, TCP saja, timeout 2 dtk, cap
  64 host × 32 upstream).

## File berubah

- Baru: `dashboard-rs/src/features.rs`,
  `dashboard-rs/src/features_api.rs`,
  `dashboard-rs/src/analytics.rs`.
- Diubah: `dashboard-rs/src/main.rs` (modul, state, worker,
  route, form host, TV schedule), `proxy.rs` (render ACL/
  exclusion/headers/basic-auth/mTLS/upstream/access_log,
  log_format di zones, conf 0600 ber-token), `threats.rs`
  (`recent_events_after` untuk SSE), `util.rs`
  (`TS_ACCESS_LOG`), `dashboard.html` +
  `dashboard/static/dashboard.html` (sinkron, `cmp` bersih),
  `dashboard-rs/README.md`.
- Tidak diubah: format data existing, 48 route paritas
  (regresi teruji), docker-compose (env baru opsional dengan
  default yang benar untuk compose existing).

## Residual / antrean jujur

1. **Feed fetch sukses belum terbukti end-to-end di sandbox
   ini**: DNS sandbox menjawab `www.spamhaus.org` dengan
   198.18.57.149 (benchmarking) sehingga SSRF guard menolak —
   perilaku yang benar. Parser format Spamhaus/bogon teruji
   unit; refresh manual/worker teruji jalur gagalnya. Perlu
   satu kali uji refresh preset di host dengan DNS publik
   normal (preview host 84 atau produksi) sebelum mengandalkan
   feed untuk ACL block.
2. **nginx -t sungguhan belum jalan**: lokal memakai fake
   Docker API; preview 8182 tidak punya docker.sock/ts-waf
   sehingga perubahan yang menyentuh proxy host di preview
   ditolak fail-closed dengan pesan eksplisit. Render config
   perlu divalidasi `nginx -t` di stack WAF asli (terutama:
   `log_format ts_access` tab asli, `auth_request` +
   `WWW-Authenticate` dari subrequest, variabel
   `$ssl_client_s_dn` di server HTTP, blok `upstream` di file
   proxy-hosts, `ctl:ruleRemoveById` di `modsecurity_rules`)
   sebelum cutover. Ini gerbang yang sama dengan residual
   audit sebelumnya (privkey 0600, pinning DNS TV).
3. **Basic auth PBKDF2 per request** (~85 ms) pada path
   terproteksi — diterima untuk panel/admin, bukan untuk
   trafik tinggi; cache verifikasi = pekerjaan lanjutan bila
   perlu.
4. **Copytruncate access log** bisa menghilangkan baris di
   antara copy dan truncate (sama seperti audit log existing).
5. **ACL path vs location lain**: ACL path menyatu dengan
   rate-limit location sepath; `custom_config` admin yang
   membuat location sepath akan gagal nginx -t dan rollback
   (fail-closed, pesan tampil).
6. **Health probe TCP saja** (bukan HTTP): upstream yang
   menerima TCP tapi HTTP-nya rusak terlihat "up". Latency
   adalah waktu connect.
7. Jadwal `acl=off` menonaktifkan semua ACL host pada jendela
   itu (bukan per-ACL); jadwal TV meng-override env selama
   jendela aktif.
8. `cargo audit` formal tetap antrean lama sebelum cutover
   (tidak berubah oleh run ini); dependensi tidak ditambah
   (Cargo.toml utuh — semua fitur memakai crate existing).
