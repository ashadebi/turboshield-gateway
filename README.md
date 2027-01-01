# 🛡️ TurboShield Gateway

**WAF Reverse Proxy + Management Dashboard** — nginx + ModSecurity v3 + OWASP Core Rule Set, dengan panel administrasi berbasis web (FastAPI), manajemen proxy host ala Nginx Proxy Manager, SSL otomatis (Let's Encrypt) / upload sendiri, integrasi AI & monitoring, serta hardening Docker lengkap.

![status](https://img.shields.io/badge/status-active-brightgreen) ![waf](https://img.shields.io/badge/WAF-ModSecurity%20v3%20%2B%20OWASP%20CRS-blue) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

---

## ✨ Fitur

| Modul | Kemampuan |
|---|---|
| **WAF Engine** | nginx + ModSecurity v3 + OWASP CRS (SQLi, XSS, RCE, LFI, path traversal, scanner). Coraza-compatible (SecLang/CRS sama). |
| **Dashboard** | Panel web port **8181**: setup wizard, login (session), health real-time, live threat feed, grafik. |
| **WAF Control** | Toggle engine mode **On / Detection Only / Off**, anomaly threshold, editor custom rules — reload live. |
| **Proxy Manager** | CRUD proxy host (domain, upstream, scheme, WebSocket, block-exploits), **toggle WAF per-host**, custom nginx config. |
| **Streams** | TCP/UDP stream proxy ala NPM via `ts-stream` (tanpa WAF karena bukan HTTP layer). |
| **TV Portal** | Public TV/HLS/DASH portal: lightweight player, HLS rewrite/proxy, DASH playback. |
| **Security Engines** | Coraza/ModSecurity sebagai primary WAF + CrowdSec sebagai IPS/reputation layer dengan firewall bouncer. |
| **SSL Manager** | Let's Encrypt otomatis (certbot) **atau** upload sertifikat sendiri, per-host. |
| **AI Integration** | Gemini / OpenAI / Claude / OpenRouter / Ollama / Custom + n8n webhook. Test koneksi. |
| **Monitoring** | LibreNMS (X-Auth-Token), Telegram bot (alert serangan + kirim password admin saat setup). |
| **Threat Log Persisten** | Log serangan disimpan di SQLite (`dashboard/data/threats.db`), tahan logrotate, bisa difilter (kategori / IP / kata kunci). Detail: [`docs/THREAT-LOG-TELEGRAM.md`](docs/THREAT-LOG-TELEGRAM.md). |
| **i18n & Theme** | Bahasa **Indonesia / English**, tema **Dark / Light**. |
| **Real IP** | IP publik asli klien tercatat di log (Docker `userland-proxy:false` + nginx `real_ip`). |
| **Hardening** | Script instalasi Docker + hardening CIS-inspired (lihat `scripts/`). |

---

## 🛡️ Log Serangan Persisten + Alert Telegram

Dulu: Threat Log cuma baca ulang `modsec_audit.log` di memori (max 200 event) dan hilang saat logrotate. Sekarang:

- **Persisten:** setiap pola serangan unik (IP + method + URI + kategori + pesan pertama) disimpan sekali di SQLite `dashboard/data/threats.db`, kemunculan ulang menaikkan kolom `count` — aman dari logrotate karena dedup pakai fingerprint, bukan offset file.
- **Filter di UI:** halaman Threat Log bisa filter kategori, IP, dan kata kunci (IP/URI), plus kolom Jumlah (`count`).
- **Alert Telegram:** di Integrasi → Telegram, aktifkan "Kirim alert serangan ke Telegram", atur ambang (default 5 serangan/IP dalam 10 menit) dan cooldown (default 15 menit). RCE / SQLi di-alert lebih cepat (≥2x). Alert dikirim worker latar tiap 60 detik (tidak perlu dashboard dibuka; matikan dengan `TS_BACKGROUND_WORKER=0`).
- **Config:** token + chat ID Telegram disimpan seperti sebelumnya di `dashboard/data/ai_config.json` (field `telegram`), ditambah `notify_attacks`, `attack_threshold`, `alert_cooldown_minutes`.

Detail lengkap: [`docs/THREAT-LOG-TELEGRAM.md`](docs/THREAT-LOG-TELEGRAM.md).

## 🔒 Hardening Panel — P0.3 (2 Des 2026)

- **Stored XSS diperbaiki:** semua nilai dari server/log di-escape (`esc()`)
  sebelum masuk `innerHTML`; handler `onclick` berbasis index, bukan nilai.
- **Security header:** CSP + `X-Content-Type-Options: nosniff` +
  `X-Frame-Options: DENY` + `Referrer-Policy: no-referrer` di semua respons.
  Catatan: `script-src` masih mengandung `'unsafe-inline'` karena JS
  dashboard inline — lihat [`docs/SECURITY-P0.3.md`](docs/SECURITY-P0.3.md).
- **Token CSRF:** token per sesi untuk semua POST terautentikasi
  (`GET /api/csrf`); login/setup memakai double-submit cookie `ts_csrf`.
  POST tanpa token valid -> 403.
- **Bind dashboard:** `docker-compose.yml` memakai
  `"${TS_BIND_IP:-127.0.0.1}:8181:8181"` — isi `TS_BIND_IP` dengan IP
  Tailscale/LAN host (vsaas `10.1.1.62`, host 84 `10.1.1.230`).

Detail lengkap: [`docs/SECURITY-P0.3.md`](docs/SECURITY-P0.3.md).

## 📋 Audit 17 Des 2026 — Log, Data & Keamanan Lanjutan

- **Anti double-count:** event unik dicatat di `threat_events`; sync
  berulang no-op. **Zona waktu** dinormalisasi WIB→UTC saat ingest.
- **Rotasi log yang benar-benar jalan:** worker latar merotasi
  `modsec_audit.log` (copytruncate + gzip, default >50 MB, simpan 14
  arsip) + retensi `threats.db` 90 hari + rotasi `docker logs`.
  Template logrotate host di `scripts/logrotate-turboshield`.
- **Log terbaca:** viewer audit teredaksi + status rotasi di Threat
  Log; ekspor CSV/JSON; filter waktu; pagination; severity badge;
  tren 24 jam; Top IP/URI/Host di Overview.
- **Keamanan:** login backoff, ganti/reset password (CLI
  `dashboard/reset_admin.py`), token sesi ter-hash, audit trail admin,
  `nginx -t` + rollback, TV anti-SSRF + sakelar `TS_TV_MODE`, image
  WAF ter-pin nginx 1.30.7, redaksi URI + cap global alert Telegram.

Detail lengkap: [`docs/LOG-ROTASI-DAN-VIEWER.md`](docs/LOG-ROTASI-DAN-VIEWER.md).

## 🚀 Instalasi Cepat

```bash
# 1. Install Docker + hardening (Debian/Ubuntu)
sudo bash scripts/install-docker-hardened.sh

# 2. Deploy stack
cd /opt && git clone <repo-url> turboshield && cd turboshield
docker compose up -d

# 3. Buka dashboard & setup admin
#    http://<server-ip>:8181  → isi email → password digenerate
```

Detail lengkap: [`docs/INSTALL.md`](docs/INSTALL.md).

---

## 🏗️ Arsitektur

```
                  Internet
                     │  :80 / :443
          ┌──────────▼──────────┐
          │   ts-waf (nginx +   │   ← WAF: ModSecurity v3 + OWASP CRS
          │   ModSecurity v3)   │   ← reverse proxy + SSL (Let's Encrypt)
          └──────┬───────┬──────┘
                 │       │ proxy_pass
        ┌────────▼──┐  ┌─▼─────────────┐
        │ ts-testapp│  │ upstream lain │  ← backend yg dilindungi
        └───────────┘  └───────────────┘
          ┌─────────────────────┐
          │ ts-dashboard (:8181)│   ← FastAPI: kontrol WAF, proxy, SSL,
          │   FastAPI + docker  │      AI, monitoring. Reload WAF via
          │   socket            │      docker exec nginx -s reload.
          └─────────────────────┘
```

Detail: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

### Optional: CrowdSec + bouncer

TurboShield can run CrowdSec beside Coraza/ModSecurity:

```bash
docker compose --profile crowdsec up -d crowdsec
apt-get install -y crowdsec-firewall-bouncer
systemctl enable --now crowdsec-firewall-bouncer
```

Recommended mode: Coraza/ModSecurity stays primary WAF; CrowdSec reads nginx/ModSecurity logs and firewall-bouncer enforces IP bans.

---

## 📚 Dokumentasi

- [`docs/INSTALL.md`](docs/INSTALL.md) — instalasi lengkap langkah demi langkah
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — desain sistem & komponen
- [`docs/REAL-IP.md`](docs/REAL-IP.md) — cara IP publik asli tercatat (Docker + nginx)
- [`docs/HARDENING.md`](docs/HARDENING.md) — hardening Docker & host
- [`docs/USAGE.md`](docs/USAGE.md) — panduan pakai dashboard per menu
- [`docs/THREAT-LOG-TELEGRAM.md`](docs/THREAT-LOG-TELEGRAM.md) — log serangan persisten + alert Telegram

---

## 📂 Struktur Repo

```
turboshield/
├── docker-compose.yml          # stack: waf + dashboard + testapp + stream + optional crowdsec
├── dashboard/                  # FastAPI app (backend + static UI)
│   ├── app.py                  # API: auth, WAF, proxy, SSL, AI, monitoring
│   ├── threat_store.py         # log serangan persisten (SQLite) + throttle alert
│   ├── proxy_ai.py             # proxy host generator + SSL + integrasi
│   ├── stream_proxy.py         # TCP/UDP stream CRUD + nginx stream config
│   └── static/                 # setup.html, login.html, dashboard.html, tv.html
├── waf/                        # config WAF (rules, realip, proxy-hosts, streams)
├── crowdsec/                   # CrowdSec acquis/config/data mounts (runtime data ignored)
├── scripts/                    # install-docker-hardened.sh (+ tweak)
└── docs/                       # dokumentasi
```

---

## ⚠️ Catatan Keamanan

- Ganti semua kredensial default & jangan commit `dashboard/data/` (sudah di `.gitignore`).
- Dashboard `:8181` sebaiknya dibatasi (firewall / VPN / proxy ber-auth) — jangan diekspos publik tanpa proteksi.
- Deploy di lingkungan testing dulu sebelum produksi.

## 📄 Lisensi

MIT — lihat [`LICENSE`](LICENSE).

*Dibuat oleh Vio (AI Agent) untuk kawan Agoes.* 🛡️

---

<div align="center">
  <sub>Di sponsori oleh <a href="http://turbo.net.id">PT Artorius Telemetri Sentosa</a></sub>
</div>
