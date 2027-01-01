# Log Serangan Persisten + Alert Telegram

## Masalah yang diperbaiki

Sebelumnya `parse_threats()` di `dashboard/app.py` membaca ulang
`modsec_audit.log` tiap request, menyimpan max 200 event di memori, dan
riwayat hilang begitu logrotate merotasi / me-truncate file. Telegram
sudah ada (`dashboard/proxy_ai.py`: `send_telegram` / `test_telegram`),
tapi hanya dipakai kirim password admin saat setup + tombol uji — tidak
ada alert serangan sama sekali.

## Cara kerja

```
modsec_audit.log (JSON per baris)
        │  sync_from_audit_log() — tiap /api/overview & /api/threats
        ▼
dashboard/data/threats.db  (SQLite, dibuat otomatis)
  ├─ threats    — satu baris per pola serangan unik
  └─ alert_log  — kapan terakhir alert dikirim per IP+kategori
        │  maybe_alert_threats()
        ▼
Telegram (bot API) — hanya bila melewati ambang + di luar cooldown
```

### Database

Lokasi: `dashboard/data/threats.db` (di container: `$TS_DATA_DIR/threats.db`,
default `/app/data/threats.db`). File ini masuk `.gitignore` bersama
`dashboard/data/` — jangan di-commit.

**Tabel `threats`:**

| Kolom | Isi |
|---|---|
| `id` | PK autoincrement |
| `fingerprint` | UNIQUE, sha256(`ip\|method\|uri\|kategori terurut\|pesan pertama`) |
| `time` | `transaction.time_stamp` dari audit log |
| `ip` | `transaction.client_ip` |
| `method`, `uri` | `request.method` / `request.uri` (URI dipotong 255 karakter) |
| `status` | `response.http_code` |
| `categories` | JSON array, dari `details.tags` berawalan `attack-` (default `["anomaly"]`) |
| `messages` | JSON array, max 3 pesan rule pertama |
| `rule_ids` | JSON array, dari `details.ruleId` |
| `first_seen`, `last_seen` | pertama / terakhir pola ini terlihat |
| `count` | jumlah kemunculan pola ini |
| `notified` | cadangan (0 = belum ditandai) |

**Tabel `alert_log`:** `ip`, `category`, `last_alert` (ISO UTC), `count`
(jumlah alert terkirim untuk pasangan itu). UNIQUE(`ip`, `category`).

**Kenapa tahan logrotate:** sinkronisasi tidak memakai offset file.
Setiap baris audit dihitung fingerprint-nya; baris yang sudah ada hanya
menaikkan `count` + `last_seen`. File yang di-truncate lalu ditulis
ulang dari awal tetap aman — tidak ada duplikat, tidak ada data hilang
dari DB (DB adalah sumber kebenaran setelah sync pertama).

Baris audit yang kosong, hilang, atau bukan JSON di-skip. Bila DB gagal
dibuka / rusak, `app.py` otomatis fallback ke parser lama (baca file
langsung) dan endpoint tetap menjawab — log serangan tidak pernah
menggagalkan dashboard.

### Filter di UI

Halaman **Threat Log** (`dashboard.html`, halaman `p-threats`) punya bar
filter: cari (IP/URI), kategori, IP, tombol Terapkan + Reset. Tabel
menampilkan kolom **Jumlah** (`count`) — berapa kali pola itu muncul.

Filter diteruskan ke `GET /api/threats` sebagai query param
(`category`, `ip`, `q`, `since`, `limit` max 500, `offset`).

### Setting Telegram

Di dashboard: **Integrasi & Monitoring → Telegram Bot**.

| Field | Default | Keterangan |
|---|---|---|
| Bot Token, Chat ID | — | sama seperti sebelumnya |
| Kirim password admin saat setup (`notify_setup`) | on | tidak berubah |
| Kirim alert serangan (`notify_attacks`) | on | matikan bila hanya mau password setup |
| Ambang alert (`attack_threshold`) | 5 | serangan per IP dalam 10 menit |
| Cooldown alert (`alert_cooldown_minutes`) | 15 | satu IP+kategori tidak di-alert ulang selama ini |

Tersimpan di `dashboard/data/ai_config.json` bagian `telegram`, bersama
field lama. Token tetap di-mask saat dibaca (`_masked()` di `proxy_ai.py`).

**Aturan alert** (`threat_store.should_alert()`):

- Kategori biasa: jumlah event IP+kategori dalam 10 menit terakhir
  `>= attack_threshold`.
- Kategori `rce` / `sqli`: cukup `>= 2` dalam 10 menit yang sama.
- Bila `alert_log` mencatat alert untuk IP+kategori itu dalam
  `alert_cooldown_minutes` terakhir, alert ditahan (throttle).

**Isi pesan alert:**

```
🛡️ TurboShield Alert
IP: 203.0.113.10
Serangan: 7x (sqli)
URI terakhir: /login.php?id=1%20OR%201=1
Waktu: 2026-11-29 22:10 WIB
```

**Kapan alert dikirim:** `maybe_alert_threats()` dipanggil di akhir
`/api/overview` dan `/api/threats` (setelah sync). Artinya alert
terpicu saat dashboard dibuka / di-refresh (interval refresh dashboard
10 detik), bukan oleh daemon latar. Bila Telegram gagal (token salah,
jaringan putus), error ditangkap dan response API tetap normal.

## Test manual (tanpa menjalankan server)

Semua contoh memakai cookie session dashboard (`ts_session`).

```bash
BASE=http://<server-ip>:8181
COOKIE="ts_session=<isi-cookie-setelah-login>"

# 1. Ambil threat log (sync dari audit log dulu, lalu baca dari SQLite)
curl -s -b "$COOKIE" "$BASE/api/threats?limit=20" | head -c 2000

# 2. Filter: hanya SQLi, hanya IP tertentu, cari URI
curl -s -b "$COOKIE" "$BASE/api/threats?category=sqli&limit=20"
curl -s -b "$COOKIE" "$BASE/api/threats?ip=203.0.113.10"
curl -s -b "$COOKIE" "$BASE/api/threats?q=wp-admin"

# 3. Ringkasan overview (total dari DB, bukan dari file)
curl -s -b "$COOKIE" "$BASE/api/overview" | head -c 2000

# 4. Uji kirim Telegram (pesan tes, tanpa ubah config)
curl -s -b "$COOKIE" -X POST "$BASE/api/integration/telegram/test" \
  -d "token=<bot-token>&chat_id=<chat-id>"

# 5. Simpan setting alert (token kosong = pertahankan token lama)
curl -s -b "$COOKIE" -X POST "$BASE/api/integration/telegram" \
  -d "token=&chat_id=<chat-id>&notify_setup=true&notify_attacks=true&attack_threshold=5&alert_cooldown_minutes=15"
```

Untuk menguji sinkronisasi tanpa server: isi satu baris JSON ModSecurity
ke `waf/logs/modsec_audit.log`, lalu buka Threat Log — baris itu harus
muncul dengan `Jumlah: 1x`; tambahkan baris yang sama lagi, refresh,
`Jumlah` harus naik jadi `2x` (bukan baris baru).

## File yang berubah

- `dashboard/threat_store.py` — baru (stdlib saja: `sqlite3`, `json`, `hashlib`, `pathlib`, `datetime`).
- `dashboard/app.py` — `parse_threats()` via `threat_store` + fallback legacy, `/api/overview` pakai `stats()`, `/api/threats` terima filter, `maybe_alert_threats()`, endpoint Telegram terima 3 field baru.
- `dashboard/static/dashboard.html` — theme (sidebar collapse/drawer, dark mode penuh, radius/shadow), filter Threat Log + kolom Jumlah, setting alert Telegram.
- `README.md`, `docs/THREAT-LOG-TELEGRAM.md` — dokumentasi ini.
