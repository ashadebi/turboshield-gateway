#!/usr/bin/env python3
"""TurboShield — penyimpanan log serangan persisten (SQLite, stdlib saja).

Versi audit 2026-12-17. Perbaikan utama dari versi 2026-11-29:

- **Anti double-count.** Versi lama membaca ulang SELURUH audit log dan
  menaikkan ``count`` untuk setiap baris yang sudah ada, setiap kali
  ``sync_from_audit_log`` dipanggil (tiap refresh dashboard!). Sekarang
  setiap event unik dicatat di tabel ``threat_events`` (kunci:
  ``unique_id`` ModSecurity, fallback hash isi event) dan ``count``
  hanya naik untuk event yang benar-benar baru. Sync berulang = no-op.
- **Normalisasi zona waktu saat ingest.** ``time_stamp`` ModSecurity
  tanpa offset ditafsirkan sebagai waktu lokal container (WIB,
  Asia/Jakarta — sesuai env TZ), lalu disimpan sebagai ISO UTC.
  Versi lama memperlakukannya sebagai UTC sehingga jendela alert
  meleset ~7 jam.
- **Jendela alert akurat.** ``should_alert`` menghitung event nyata
  per IP+kategori di dalam jendela dari ``threat_events``, bukan
  ``count`` kumulatif per fingerprint.
- **WAL + busy_timeout** agar worker latar dan UI bisa menulis/ membaca
  bersamaan tanpa ``database is locked``.
- **Retensi** ``prune_old`` dan **rotasi audit log** ``rotate_audit_log``
  (copytruncate + gzip + prune arsip) yang benar-benar jalan dari
  dashboard — image CRS tidak menjalankan cron/logrotate.
- **Log terbaca + redaksi**: ``read_audit_events`` mengembalikan event
  audit terakhir dalam bentuk manusiawi (waktu WIB, severity, rule id)
  dengan header/body sensitif teredaksi, untuk viewer di dashboard.
"""
import gzip
import hashlib
import json
import os
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB_DIR = Path(os.environ.get("TS_DATA_DIR", "/app/data"))
HIGH_SEVERITY = ("rce", "sqli")
WIB = timezone(timedelta(hours=7))
RETENTION_DAYS = int(os.environ.get("TS_THREAT_RETENTION_DAYS", "90") or 90)
AUDIT_MAX_MB = float(os.environ.get("TS_AUDIT_LOG_MAX_MB", "50") or 50)
AUDIT_KEEP = int(os.environ.get("TS_AUDIT_LOG_KEEP", "14") or 14)

_SEVERITY = {
    "rce": "kritis",
    "sqli": "tinggi",
    "xss": "sedang",
    "lfi": "sedang",
    "rfi": "sedang",
    "traversal": "sedang",
    "protocol": "rendah",
    "scanner": "rendah",
    "anomaly": "rendah",
}
_SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "x-api-key", "apikey",
    "api_key", "password", "passwd", "token", "secret", "session",
    "proxy-authorization",
}


def severity_for(categories):
    """Severity turunan dari kategori serangan (skor CRS asli belum disimpan)."""
    best = "rendah"
    order = ["rendah", "sedang", "tinggi", "kritis"]
    for cat in categories or []:
        sev = _SEVERITY.get(str(cat).lower(), "rendah")
        if order.index(sev) > order.index(best):
            best = sev
    return best


def _db_path(db_path=None):
    if db_path:
        return Path(db_path)
    return DEFAULT_DB_DIR / "threats.db"


def _connect(db_path=None):
    path = _db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT UNIQUE NOT NULL,
            time TEXT NOT NULL,
            ip TEXT NOT NULL,
            method TEXT NOT NULL,
            uri TEXT NOT NULL,
            status TEXT NOT NULL,
            categories TEXT NOT NULL,
            messages TEXT NOT NULL,
            rule_ids TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            notified INTEGER NOT NULL DEFAULT 0
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            category TEXT NOT NULL,
            last_alert TEXT NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            UNIQUE(ip, category)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS threat_events (
            event_key TEXT PRIMARY KEY,
            fingerprint TEXT NOT NULL,
            ip TEXT NOT NULL,
            categories TEXT NOT NULL,
            ts TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )"""
    )
    # migrasi kolom host (ditambahkan 2026-12-17)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(threats)").fetchall()]
    if "host" not in cols:
        conn.execute("ALTER TABLE threats ADD COLUMN host TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_ip ON threats(ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_last_seen ON threats(last_seen)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_ip_cat ON alert_log(ip, category)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON threat_events(ip, ts)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON threat_events(ts)")
    conn.commit()
    return conn


def _meta_get(conn, key):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def _meta_set(conn, key, value):
    conn.execute(
        "INSERT INTO meta(key, value) VALUES(?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)))


def _fingerprint(ip, method, uri, categories, first_message):
    raw = "|".join([ip or "", method or "", uri or "",
                    ",".join(sorted(categories or [])),
                    first_message or ""])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def _parse_time(value):
    """Parse string waktu ke datetime UTC-aware; None bila tak dikenali.

    Timestamp TANPA offset ditafsirkan sebagai WIB (waktu lokal
    container ts-waf, TZ=Asia/Jakarta) — bukan UTC. Ini memperbaiki
    kemelesetan jendela alert ~7 jam pada versi lama.
    """
    if not value:
        return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                "%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M:%S.%f %Y",
                "%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=WIB)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=WIB)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _to_wib_str(iso_value):
    dt = _parse_time(iso_value)
    if dt is None:
        return str(iso_value or "")
    return dt.astimezone(WIB).strftime("%Y-%m-%d %H:%M:%S WIB")


def _parse_audit_line(line):
    """Parse satu baris JSON audit log -> dict event, atau None bila skip."""
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        data = json.loads(line)
    except Exception:
        return None
    trans = data.get("transaction") or {}
    req = trans.get("request") or {}
    resp = trans.get("response") or {}
    messages = trans.get("messages") or []
    rule_msgs = []
    rule_ids = []
    cats = set()
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        if msg.get("message"):
            rule_msgs.append(str(msg["message"]))
        det = msg.get("details") or {}
        rule_id = det.get("ruleId") or det.get("rule_id") or msg.get("ruleId")
        if rule_id is not None:
            rule_ids.append(str(rule_id))
        for tag in det.get("tags") or []:
            if isinstance(tag, str) and tag.startswith("attack-"):
                cats.add(tag.replace("attack-", "", 1))
    categories = sorted(cats) or ["anomaly"]
    host = ""
    headers = req.get("headers") or {}
    if isinstance(headers, dict):
        for key, val in headers.items():
            if str(key).lower() == "host":
                host = str(val)[:255]
                break
    raw_time = str(trans.get("time_stamp", "") or "")
    parsed = _parse_time(raw_time)
    ts_iso = parsed.isoformat() if parsed else _now_iso()
    unique_id = str(trans.get("unique_id") or trans.get("id") or "")
    return {
        "time": ts_iso,
        "time_raw": raw_time,
        "ip": str(trans.get("client_ip", "") or ""),
        "method": str(req.get("method", "") or ""),
        "uri": str(req.get("uri", "") or "")[:255],
        "host": host,
        "status": str(resp.get("http_code", "") or ""),
        "categories": categories,
        "messages": rule_msgs[:3],
        "rule_ids": sorted(set(rule_ids)),
        "unique_id": unique_id,
    }


def _event_key(event):
    if event.get("unique_id"):
        return "uid:" + event["unique_id"]
    raw = "|".join([
        event.get("time_raw") or event.get("time") or "",
        event.get("ip") or "", event.get("method") or "",
        event.get("uri") or "", event.get("status") or "",
        ";".join(event.get("messages") or []),
        ",".join(event.get("rule_ids") or []),
    ])
    return "h:" + hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def sync_from_audit_log(audit_log_path, db_path=None):
    """Sinkronkan file audit log ke SQLite (idempoten).

    Event yang sudah pernah tercatat (kunci di ``threat_events``)
    TIDAK dihitung ulang — sync berulang atas file yang sama adalah
    no-op. Mengembalikan {"new", "updated", "duplicates", "skipped"}.

    Migrasi: bila DB lama sudah punya baris ``threats`` tetapi
    ``threat_events`` masih kosong, sync pertama hanya *menanam*
    kunci event dari isi log saat ini tanpa menaikkan count (count
    lama sudah terlanjur menggelembung oleh bug versi sebelumnya;
    menanam mencegah penggelembungan berikutnya).
    """
    path = Path(audit_log_path)
    if not path.exists():
        return {"new": 0, "updated": 0, "duplicates": 0, "skipped": 0}
    new_count = updated_count = dup_count = skipped = 0
    conn = _connect(db_path)
    try:
        try:
            lines = path.read_text(errors="replace").splitlines()
        except Exception:
            return {"new": 0, "updated": 0, "duplicates": 0, "skipped": 0}
        seed_mode = False
        if _meta_get(conn, "events_seeded") is None:
            n_threats = conn.execute("SELECT COUNT(*) c FROM threats").fetchone()["c"]
            n_events = conn.execute(
                "SELECT COUNT(*) c FROM threat_events").fetchone()["c"]
            seed_mode = n_threats > 0 and n_events == 0
        for line in lines:
            event = _parse_audit_line(line)
            if event is None:
                skipped += 1
                continue
            if not event["ip"] and not event["uri"]:
                skipped += 1
                continue
            fp = _fingerprint(event["ip"], event["method"], event["uri"],
                              event["categories"],
                              event["messages"][0] if event["messages"] else "")
            cur = conn.execute(
                "INSERT OR IGNORE INTO threat_events"
                " (event_key, fingerprint, ip, categories, ts)"
                " VALUES (?, ?, ?, ?, ?)",
                (_event_key(event), fp, event["ip"],
                 json.dumps(event["categories"]), event["time"]))
            if cur.rowcount == 0:
                dup_count += 1
                continue
            if seed_mode:
                continue
            row = conn.execute(
                "SELECT id FROM threats WHERE fingerprint = ?",
                (fp,)).fetchone()
            if row is None:
                conn.execute(
                    """INSERT INTO threats
                       (fingerprint, time, ip, method, uri, status, host,
                        categories, messages, rule_ids, first_seen, last_seen, count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (fp, event["time"], event["ip"], event["method"],
                     event["uri"], event["status"], event["host"],
                     json.dumps(event["categories"]),
                     json.dumps(event["messages"]),
                     json.dumps(event["rule_ids"]),
                     event["time"], event["time"]))
                new_count += 1
            else:
                conn.execute(
                    """UPDATE threats SET count = count + 1, last_seen = ?,
                       time = ?, status = ?,
                       host = CASE WHEN host = '' THEN ? ELSE host END
                       WHERE id = ?""",
                    (event["time"], event["time"], event["status"],
                     event["host"], row["id"]))
                updated_count += 1
        if _meta_get(conn, "events_seeded") is None:
            _meta_set(conn, "events_seeded", _now_iso())
        _meta_set(conn, "last_sync", _now_iso())
        conn.commit()
    finally:
        conn.close()
    return {"new": new_count, "updated": updated_count,
            "duplicates": dup_count, "skipped": skipped}


def _row_to_dict(row):
    cats = json.loads(row["categories"] or "[]")
    return {
        "time": row["time"],
        "time_wib": _to_wib_str(row["time"]),
        "ip": row["ip"],
        "method": row["method"],
        "uri": row["uri"],
        "host": row["host"] if "host" in row.keys() else "",
        "status": row["status"],
        "categories": cats,
        "severity": severity_for(cats),
        "messages": json.loads(row["messages"] or "[]"),
        "rule_ids": json.loads(row["rule_ids"] or "[]"),
        "count": int(row["count"]),
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
    }


def _where(category=None, ip=None, q=None, since=None, until=None):
    where, params = [], []
    if category:
        where.append("categories LIKE ?")
        params.append('%"' + str(category) + '"%')
    if ip:
        where.append("ip = ?")
        params.append(str(ip))
    if q:
        like = "%" + str(q) + "%"
        where.append("(ip LIKE ? OR uri LIKE ? OR messages LIKE ? OR host LIKE ?)")
        params.extend([like, like, like, like])
    if since:
        where.append("last_seen >= ?")
        params.append(str(since))
    if until:
        where.append("last_seen <= ?")
        params.append(str(until))
    return where, params


def query_threats(limit=200, offset=0, category=None, ip=None, q=None,
                  since=None, until=None, db_path=None):
    limit = max(1, min(int(limit or 200), 500))
    offset = max(0, int(offset or 0))
    where, params = _where(category, ip, q, since, until)
    sql = "SELECT * FROM threats"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    conn = _connect(db_path)
    try:
        rows = conn.execute(sql, params).fetchall()
        return [_row_to_dict(r) for r in rows]
    finally:
        conn.close()


def count_threats(category=None, ip=None, q=None, since=None, until=None,
                  db_path=None):
    """Total baris pola unik + total event untuk filter yang sama."""
    where, params = _where(category, ip, q, since, until)
    sql = ("SELECT COUNT(*) AS rows_total, COALESCE(SUM(count),0) AS events_total"
           " FROM threats")
    if where:
        sql += " WHERE " + " AND ".join(where)
    conn = _connect(db_path)
    try:
        row = conn.execute(sql, params).fetchone()
        return {"rows": int(row["rows_total"] or 0),
                "events": int(row["events_total"] or 0)}
    finally:
        conn.close()


def stats(db_path=None):
    """Ringkasan untuk Overview: total, kategori, top IP/URI/host,
    serangan 24 jam terakhir vs 24 jam sebelumnya, tren per jam."""
    conn = _connect(db_path)
    try:
        total_row = conn.execute(
            "SELECT COALESCE(SUM(count), 0) AS total,"
            " COUNT(*) AS distinct_rows FROM threats").fetchone()
        by_category = {}
        by_severity = {}
        for row in conn.execute("SELECT categories, count FROM threats").fetchall():
            try:
                cats = json.loads(row["categories"] or "[]")
            except Exception:
                cats = []
            for cat in cats or ["anomaly"]:
                by_category[cat] = by_category.get(cat, 0) + int(row["count"])
            sev = severity_for(cats)
            by_severity[sev] = by_severity.get(sev, 0) + int(row["count"])
        top_ips = {
            r["ip"]: int(r["n"]) for r in conn.execute(
                "SELECT ip, SUM(count) AS n FROM threats"
                " WHERE ip != '' GROUP BY ip ORDER BY n DESC LIMIT 5").fetchall()}
        top_uris = {
            r["uri"]: int(r["n"]) for r in conn.execute(
                "SELECT uri, SUM(count) AS n FROM threats"
                " WHERE uri != '' GROUP BY uri ORDER BY n DESC LIMIT 5").fetchall()}
        top_hosts = {
            r["host"]: int(r["n"]) for r in conn.execute(
                "SELECT host, SUM(count) AS n FROM threats"
                " WHERE host != '' GROUP BY host ORDER BY n DESC LIMIT 5").fetchall()}
        now = datetime.now(timezone.utc)
        day = timedelta(hours=24)
        def _events_between(start, end):
            row = conn.execute(
                "SELECT COUNT(*) c, COUNT(DISTINCT ip) ips FROM threat_events"
                " WHERE ts >= ? AND ts < ?",
                (start.isoformat(), end.isoformat())).fetchone()
            return int(row["c"] or 0), int(row["ips"] or 0)
        last24, uniq24 = _events_between(now - day, now + timedelta(minutes=1))
        prev24, _ = _events_between(now - 2 * day, now - day)
        trend = []
        for i in range(23, -1, -1):
            bucket_start = now - timedelta(hours=i + 1)
            bucket_end = now - timedelta(hours=i)
            n, _ = _events_between(bucket_start, bucket_end)
            trend.append({
                "hour_wib": bucket_end.astimezone(WIB).strftime("%H:00"),
                "count": n,
            })
        return {
            "total": int(total_row["total"] or 0),
            "distinct": int(total_row["distinct_rows"] or 0),
            "by_category": dict(
                sorted(by_category.items(), key=lambda kv: kv[1], reverse=True)[:8]),
            "by_severity": by_severity,
            "top_ips": top_ips,
            "top_uris": top_uris,
            "top_hosts": top_hosts,
            "last_24h": last24,
            "prev_24h": prev24,
            "unique_ips_24h": uniq24,
            "trend_24h": trend,
        }
    finally:
        conn.close()


def should_alert(ip, category, threshold=5, window_minutes=10,
                 cooldown_minutes=15, db_path=None):
    """True bila IP ini layak di-alert untuk kategori ini.

    Menghitung event NYATA per IP+kategori di dalam jendela dari
    ``threat_events`` (bukan count kumulatif). Kategori rce/sqli
    cukup 2 event. Cooldown per IP+kategori dari ``alert_log``.
    """
    if not ip or not category:
        return False
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(minutes=window_minutes)).isoformat()
    conn = _connect(db_path)
    try:
        recent = 0
        for row in conn.execute(
                "SELECT categories FROM threat_events"
                " WHERE ip = ? AND ts >= ?", (ip, cutoff)).fetchall():
            try:
                cats = json.loads(row["categories"] or "[]")
            except Exception:
                cats = []
            if category in cats:
                recent += 1
        need = 2 if category in HIGH_SEVERITY else max(1, int(threshold))
        if recent < need:
            return False
        last = conn.execute(
            "SELECT last_alert FROM alert_log WHERE ip = ? AND category = ?",
            (ip, category)).fetchone()
        if last:
            last_dt = _parse_time(last["last_alert"])
            if last_dt is not None and last_dt >= now - timedelta(minutes=cooldown_minutes):
                return False
        return True
    finally:
        conn.close()


def record_alert(ip, category, db_path=None):
    if not ip or not category:
        return
    now = _now_iso()
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT id, count FROM alert_log WHERE ip = ? AND category = ?",
            (ip, category)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO alert_log (ip, category, last_alert, count)"
                " VALUES (?, ?, ?, 1)", (ip, category, now))
        else:
            conn.execute(
                "UPDATE alert_log SET last_alert = ?, count = count + 1 WHERE id = ?",
                (now, row["id"]))
        conn.commit()
    finally:
        conn.close()


def prune_old(retention_days=None, db_path=None):
    """Hapus data lebih tua dari retensi (default 90 hari)."""
    days = RETENTION_DAYS if retention_days is None else int(retention_days)
    if days <= 0:
        return {"threats": 0, "events": 0, "alerts": 0}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    conn = _connect(db_path)
    try:
        a = conn.execute("DELETE FROM threats WHERE last_seen < ?", (cutoff,)).rowcount
        b = conn.execute("DELETE FROM threat_events WHERE ts < ?", (cutoff,)).rowcount
        c = conn.execute("DELETE FROM alert_log WHERE last_alert < ?", (cutoff,)).rowcount
        _meta_set(conn, "last_prune", _now_iso())
        conn.commit()
        return {"threats": a, "events": b, "alerts": c}
    finally:
        conn.close()


def _archive_files(audit_log_path):
    path = Path(audit_log_path)
    if not path.parent.exists():
        return []
    return sorted(
        [p for p in path.parent.glob(path.name + ".*.gz") if p.is_file()],
        key=lambda p: p.stat().st_mtime, reverse=True)


def rotate_audit_log(audit_log_path, max_mb=None, keep=None, force=False,
                     db_path=None):
    """Rotasi audit log ala logrotate copytruncate + gzip.

    ModSecurity memegang fd file, jadi file TIDAK di-rename: isi
    disalin ke arsip ``<nama>.YYYYMMDD-HHMMSS.gz`` (chmod 600) lalu
    file asli di-truncate di tempat. Sync ke SQLite dilakukan sebelum
    dan sesudah truncate agar tidak ada event yang hilang; dedup
    ``threat_events`` membuat sync ulang aman.
    """
    path = Path(audit_log_path)
    max_bytes = int((AUDIT_MAX_MB if max_mb is None else float(max_mb)) * 1024 * 1024)
    keep_n = AUDIT_KEEP if keep is None else int(keep)
    if not path.exists():
        return {"rotated": False, "reason": "log tidak ada"}
    size = path.stat().st_size
    if not force and size < max_bytes:
        return {"rotated": False, "reason": "di bawah ambang", "size": size}
    sync_from_audit_log(str(path), db_path=db_path)
    stamp = datetime.now(WIB).strftime("%Y%m%d-%H%M%S")
    archive = path.parent / f"{path.name}.{stamp}.gz"
    with open(path, "rb") as src, gzip.open(archive, "wb") as dst:
        shutil.copyfileobj(src, dst)
    try:
        os.chmod(archive, 0o600)
    except Exception:
        pass
    with open(path, "w"):
        pass  # truncate di tempat; fd ModSecurity tetap valid
    sync_from_audit_log(str(path), db_path=db_path)
    removed = []
    for old in _archive_files(path)[keep_n:]:
        try:
            old.unlink()
            removed.append(old.name)
        except Exception:
            pass
    conn = _connect(db_path)
    try:
        _meta_set(conn, "last_rotation", _now_iso())
        _meta_set(conn, "last_rotation_archive", archive.name)
        conn.commit()
    finally:
        conn.close()
    return {"rotated": True, "archive": archive.name, "size_before": size,
            "pruned_archives": removed}


def log_status(audit_log_path, db_path=None):
    """Status log untuk dashboard: ukuran, arsip, rotasi & sync terakhir."""
    path = Path(audit_log_path)
    db = _db_path(db_path)
    conn = _connect(db_path)
    try:
        meta = {r["key"]: r["value"] for r in
                conn.execute("SELECT key, value FROM meta").fetchall()}
        rows = conn.execute("SELECT COUNT(*) c FROM threats").fetchone()["c"]
        events = conn.execute("SELECT COUNT(*) c FROM threat_events").fetchone()["c"]
    finally:
        conn.close()
    archives = [{
        "name": p.name,
        "size": p.stat().st_size,
        "mtime_wib": datetime.fromtimestamp(
            p.stat().st_mtime, timezone.utc).astimezone(WIB).strftime("%Y-%m-%d %H:%M WIB"),
    } for p in _archive_files(path)]
    return {
        "audit_log": str(path),
        "audit_size": path.stat().st_size if path.exists() else 0,
        "audit_max_mb": AUDIT_MAX_MB,
        "archives": archives,
        "archive_keep": AUDIT_KEEP,
        "db_size": db.stat().st_size if db.exists() else 0,
        "threat_rows": int(rows),
        "threat_events": int(events),
        "retention_days": RETENTION_DAYS,
        "last_sync": meta.get("last_sync"),
        "last_rotation": meta.get("last_rotation"),
        "last_rotation_archive": meta.get("last_rotation_archive"),
        "last_prune": meta.get("last_prune"),
    }


def _redact(obj, depth=0):
    """Redaksi rekursif header/field sensitif + potong string panjang."""
    if depth > 6:
        return "…"
    if isinstance(obj, dict):
        out = {}
        for key, val in obj.items():
            lk = str(key).lower()
            if lk in _SENSITIVE_KEYS or "password" in lk or "token" in lk:
                out[key] = "[REDACTED]"
            elif lk in ("body", "request_body", "response_body") and val:
                out[key] = "[body disembunyikan]"
            else:
                out[key] = _redact(val, depth + 1)
        return out
    if isinstance(obj, list):
        return [_redact(v, depth + 1) for v in obj[:50]]
    if isinstance(obj, str) and len(obj) > 2000:
        return obj[:2000] + "…[dipotong]"
    return obj


def read_audit_events(audit_log_path, limit=100, q=None):
    """Event audit terakhir, manusiawi + teredaksi, untuk viewer log.

    Mengembalikan list terbaru-dulu: waktu WIB, IP, method, URI, host,
    status, kategori, severity, rule id, pesan, dan ``raw`` JSON
    teredaksi (pretty-print di UI). Filter ``q`` mencari di
    IP/URI/host/pesan.
    """
    path = Path(audit_log_path)
    limit = max(1, min(int(limit or 100), 500))
    if not path.exists():
        return []
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > 8 * 1024 * 1024:
                fh.seek(size - 8 * 1024 * 1024)
                fh.readline()  # buang baris parsial
            text = fh.read().decode("utf-8", "replace")
    except Exception:
        return []
    needle = str(q).lower() if q else ""
    out = []
    for line in reversed(text.splitlines()):
        if len(out) >= limit:
            break
        event = _parse_audit_line(line)
        if event is None:
            continue
        if needle:
            hay = " ".join([event["ip"], event["uri"], event["host"],
                            " ".join(event["messages"])]).lower()
            if needle not in hay:
                continue
        try:
            raw = _redact(json.loads(line))
        except Exception:
            raw = {}
        out.append({
            "time": event["time"],
            "time_wib": _to_wib_str(event["time"]),
            "ip": event["ip"],
            "method": event["method"],
            "uri": event["uri"],
            "host": event["host"],
            "status": event["status"],
            "categories": event["categories"],
            "severity": severity_for(event["categories"]),
            "rule_ids": event["rule_ids"],
            "messages": event["messages"],
            "raw": raw,
        })
    return out
