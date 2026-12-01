#!/usr/bin/env python3
"""TurboShield — penyimpanan log serangan persisten (SQLite, stdlib saja).

Menggantikan pembacaan ulang modsec_audit.log di memori (max 200 event,
hilang saat logrotate) dengan tabel SQLite yang tahan rotasi log:

- Dedup memakai fingerprint sha256(ip|method|uri|kategori|pesan pertama),
  BUKAN offset file — jadi aman walau file audit di-truncate / di-rotate
  oleh logrotate (copytruncate) lalu ditulis ulang dari awal.
- Satu baris = satu pola serangan yang unik; kemunculan ulang hanya
  menaikkan ``count`` dan memperbarui ``last_seen``.
- Tidak import proxy_ai (hindari circular import); app.py yang
  memanggil modul ini dan meneruskan config Telegram dari proxy_ai.
"""
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB_DIR = Path(os.environ.get("TS_DATA_DIR", "/app/data"))
HIGH_SEVERITY = ("rce", "sqli")


def _db_path(db_path=None):
    if db_path:
        return Path(db_path)
    return DEFAULT_DB_DIR / "threats.db"


def _connect(db_path=None):
    path = _db_path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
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
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_ip ON threats(ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_threats_last_seen ON threats(last_seen)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alert_ip_cat ON alert_log(ip, category)")
    conn.commit()
    return conn


def _fingerprint(ip, method, uri, categories, first_message):
    raw = "|".join([ip or "", method or "", uri or "",
                    ",".join(sorted(categories or [])),
                    first_message or ""])
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def _parse_time(value):
    """Parse string waktu ke datetime (UTC-aware); None bila tak dikenali.

    Mendukung ISO 8601 (yang dipakai kolom first_seen/last_seen) dan
    format time_stamp ModSecurity, contoh "Sat Nov 29 21:00:00 2026"
    serta "2026-11-29T21:00:00+07:00".
    """
    if not value:
        return None
    text = str(value).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S",
                "%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M:%S.%f %Y"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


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
    return {
        "time": str(trans.get("time_stamp", "") or ""),
        "ip": str(trans.get("client_ip", "") or ""),
        "method": str(req.get("method", "") or ""),
        "uri": str(req.get("uri", "") or "")[:255],
        "status": str(resp.get("http_code", "") or ""),
        "categories": categories,
        "messages": rule_msgs[:3],
        "rule_ids": sorted(set(rule_ids)),
    }


def sync_from_audit_log(audit_log_path, db_path=None):
    """Sinkronkan file audit log ke SQLite.

    Tahan file kosong / hilang / baris bukan JSON (di-skip). Mengembalikan
    dict {"new": int, "updated": int, "skipped": int}.
    """
    path = Path(audit_log_path)
    if not path.exists():
        return {"new": 0, "updated": 0, "skipped": 0}
    new_count = 0
    updated_count = 0
    skipped = 0
    conn = _connect(db_path)
    try:
        try:
            lines = path.read_text(errors="replace").splitlines()
        except Exception:
            return {"new": 0, "updated": 0, "skipped": 0}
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
            now = _now_iso()
            event_time = event["time"] or now
            row = conn.execute(
                "SELECT id, count FROM threats WHERE fingerprint = ?",
                (fp,)).fetchone()
            if row is None:
                conn.execute(
                    """INSERT INTO threats
                       (fingerprint, time, ip, method, uri, status,
                        categories, messages, rule_ids, first_seen, last_seen, count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                    (fp, event_time, event["ip"], event["method"], event["uri"],
                     event["status"], json.dumps(event["categories"]),
                     json.dumps(event["messages"]), json.dumps(event["rule_ids"]),
                     event_time, event_time))
                new_count += 1
            else:
                conn.execute(
                    """UPDATE threats SET count = count + 1, last_seen = ?,
                       time = ?, status = ? WHERE id = ?""",
                    (event_time, event_time, event["status"], row["id"]))
                updated_count += 1
        conn.commit()
    finally:
        conn.close()
    return {"new": new_count, "updated": updated_count, "skipped": skipped}


def _row_to_dict(row):
    return {
        "time": row["time"],
        "ip": row["ip"],
        "method": row["method"],
        "uri": row["uri"],
        "status": row["status"],
        "categories": json.loads(row["categories"] or "[]"),
        "messages": json.loads(row["messages"] or "[]"),
        "rule_ids": json.loads(row["rule_ids"] or "[]"),
        "count": int(row["count"]),
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
    }


def query_threats(limit=200, offset=0, category=None, ip=None, q=None,
                  since=None, db_path=None):
    """Ambil serangan dari DB, terbaru dulu.

    Format tiap dict sama seperti parse_threats() lama, ditambah
    count / first_seen / last_seen / rule_ids.
    """
    limit = max(1, min(int(limit or 200), 500))
    offset = max(0, int(offset or 0))
    where = []
    params = []
    if category:
        where.append("categories LIKE ?")
        params.append('%"' + str(category) + '"%')
    if ip:
        where.append("ip = ?")
        params.append(str(ip))
    if q:
        like = "%" + str(q) + "%"
        where.append("(ip LIKE ? OR uri LIKE ? OR messages LIKE ?)")
        params.extend([like, like, like])
    if since:
        where.append("last_seen >= ?")
        params.append(str(since))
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


def stats(db_path=None):
    """Ringkasan: total event, per kategori, top IP (5)."""
    conn = _connect(db_path)
    try:
        total_row = conn.execute(
            "SELECT COALESCE(SUM(count), 0) AS total,"
            " COUNT(*) AS distinct_rows FROM threats").fetchone()
        total = int(total_row["total"] or 0)
        by_category = {}
        for row in conn.execute("SELECT categories, count FROM threats").fetchall():
            try:
                cats = json.loads(row["categories"] or "[]")
            except Exception:
                cats = []
            for cat in cats or ["anomaly"]:
                by_category[cat] = by_category.get(cat, 0) + int(row["count"])
        top_ips = {}
        for row in conn.execute(
                "SELECT ip, SUM(count) AS n FROM threats"
                " WHERE ip != '' GROUP BY ip ORDER BY n DESC LIMIT 5").fetchall():
            top_ips[row["ip"]] = int(row["n"])
        return {
            "total": total,
            "distinct": int(total_row["distinct_rows"] or 0),
            "by_category": dict(
                sorted(by_category.items(), key=lambda kv: kv[1], reverse=True)[:8]),
            "top_ips": top_ips,
        }
    finally:
        conn.close()


def should_alert(ip, category, threshold=5, window_minutes=10,
                 cooldown_minutes=15, db_path=None):
    """True bila IP ini layak di-alert untuk kategori ini.

    Aturan: jumlah event IP+kategori dalam window >= threshold, ATAU
    kategori rce/sqli dengan count >= 2; DAN tidak ada alert untuk
    ip+kategori yang sama dalam cooldown terakhir.
    """
    if not ip or not category:
        return False
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=window_minutes)
    conn = _connect(db_path)
    try:
        recent = 0
        for row in conn.execute(
                "SELECT categories, count, last_seen FROM threats WHERE ip = ?",
                (ip,)).fetchall():
            try:
                cats = json.loads(row["categories"] or "[]")
            except Exception:
                cats = []
            if category not in cats:
                continue
            seen = _parse_time(row["last_seen"])
            if seen is None or seen >= cutoff:
                recent += int(row["count"])
        if category in HIGH_SEVERITY:
            candidate = recent >= 2
        else:
            candidate = recent >= max(1, int(threshold))
        if not candidate:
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
    """Catat alert terkirim (upsert alert_log)."""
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
