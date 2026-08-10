# Panduan Penggunaan Dashboard

Akses: `http://<server-ip>:8181`. Ganti bahasa (ID/EN) & tema (Dark/Light) di pojok kanan atas.

## 📊 Dashboard
Ringkasan real-time: CPU, Memori, Disk, total ancaman diblokir, grafik serangan per
kategori, System Health (termasuk suhu bila sensor tersedia), dan live threat feed
(auto-refresh tiap 10 detik).

## 🛡️ WAF & Security
- **Engine Mode**: `On` (blokir), `Detection Only` (catat saja), `Off` (nonaktif).
- **Anomaly Threshold**: skor OWASP CRS untuk memblokir (makin kecil makin ketat, default 5).
- **Custom Rules**: aturan ModSecurity SecLang (whitelist IP, blokir User-Agent, rate-limit).
- Klik **Simpan & Reload** → perubahan aktif langsung.

## 🚨 Threat Log
Daftar lengkap serangan yang terdeteksi: waktu, IP asli, method, URI, kategori
(SQLi/XSS/RCE/LFI), dan pesan rule yang memicu.

## 🌐 Proxy & Routing
- **Tambah Host**: domain, upstream (`host:port`), scheme, **Proteksi WAF per-host**
  (On/Detection/Off), WebSocket, Block Exploits, Force SSL, custom nginx config.
- **Edit / Hapus** host dari tabel.
- **🔒 SSL**: per host — Let's Encrypt otomatis atau upload cert+key sendiri.
- Setiap host baru otomatis dilindungi WAF (kecuali diset Off).

## 🤖 AI & Automation
- **Provider**: Gemini, OpenAI, Claude, OpenRouter, Ollama, Custom (OpenAI-compatible).
- Isi API key / model / endpoint sesuai provider, klik **Uji Koneksi** untuk validasi.
- **n8n webhook**: untuk memicu alert otomatis (mis. ke OpenClaw) saat serangan.

## 📡 Integrasi & Monitoring
- **LibreNMS**: URL + X-Auth-Token → tarik metrik perangkat jaringan. Uji Koneksi
  membaca jumlah device.
- **Telegram Bot**: bot token + chat ID. Aktifkan "kirim password admin saat setup"
  agar kredensial admin dikirim ke Telegram otomatis. Uji Koneksi mengirim pesan tes.
- **Wazuh**: (menyusul).

## Tips Keamanan
- Batasi akses `:8181` (firewall/VPN).
- Rutin cek Threat Log & sesuaikan threshold bila ada false positive.
- Untuk false positive tertentu, tambahkan pengecualian di **Custom Rules**
  (`SecRuleRemoveById`) daripada menurunkan proteksi global.


## 🧩 Security Engines

Recommended mode:
- **Primary WAF**: Coraza / ModSecurity CRS.
- **Extra Protection**: CrowdSec.
- **open-appsec**: skipped for now.

Dashboard controls:
- **Status**: refresh CrowdSec/container/bouncer status.
- **Mode**: `Detect only` or `Block`. Blocking requires firewall bouncer.
- **Restart CrowdSec/Bouncer**: restarts `ts-crowdsec` and `crowdsec-firewall-bouncer`.

CrowdSec reads `waf/logs/modsec_audit.log` and nginx logs, then creates decisions. Firewall bouncer enforces decisions with iptables.

## 🔀 Streams

Streams adalah forwarding layer untuk protocol non-HTTP. Pakai ini untuk service mentah seperti:
- TCP proxy
- UDP proxy
- RTMP/SRT-like flow
- SSH tunnel internal
- database port yang memang harus diekspos langsung

Field yang diisi:
- **listen port**: port yang dibuka TurboShield di sisi publik
- **protocol**: `TCP` atau `UDP`
- **upstream host**: host tujuan
- **upstream port**: port tujuan
- **enabled**: aktif / nonaktif

Catatan:
- Streams **tidak** kena ModSecurity / WAF.
- Kalau service harus lewat proteksi HTTP, jangan pakai Streams. Pakai **Proxy & Routing**.
- Kalau upstream mati, stream tidak menampilkan page warning karena bukan HTTP; yang terlihat cuma koneksi gagal di client.

## 📺 TV Portal / HLS-DASH Proxy

TV Portal dipakai untuk publish stream video ke browser lewat HTTP, misalnya host seperti `tv.teelee.my.id`.

Fungsi:
- player ringan langsung di browser
- `hls.js` untuk HLS `.m3u8`
- `dash.js` untuk DASH `.mpd`
- rewrite playlist HLS di server supaya nested playlist dan segment path tetap jalan
- proxy segment/manifest supaya CORS aman
- public page tanpa login untuk konsumsi viewer

API yang dipakai:
- `GET /api/tv/channels` → daftar channel
- `GET /api/tv/playlist/{id}` → playlist hasil rewrite
- `GET /api/tv/proxy/{id}?u=...` → fetch manifest/segment upstream

Catatan penting:
- TV Portal itu **HTTP proxy**, jadi masuk layer Proxy & Routing, bukan Streams.
- Kalau manifest/segment upstream tidak reachable, akses TV akan gagal lebih cepat setelah backend warning siap.
- Untuk HLS, pastikan playlist master dan segment relative path benar; kalau tidak, player kosong walau endpoint hidup.
- Untuk DASH, pastikan upstream `.mpd` bisa di-fetch utuh sebelum playback.

## 🛡️ Proxy Host & WAF Host Toggle

- Host baru default **WAF Off**.
- Proteksi WAF bisa di-set `On`, `Detection Only`, atau `Off` per host.
- Kalau upstream backend unreachable / port mati, TurboShield tampilkan warning page `404 NotFound` dengan teks `Upstream backend unreachable`.
- Tujuan: jangan loading lama atau dianggap aktif padahal backend mati.
