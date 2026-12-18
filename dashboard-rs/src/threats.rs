//! Penyimpanan log serangan persisten (SQLite) — port threat_store.py.
//! Skema DB sama persis: threats, threat_events, alert_log, meta (WAL).
//! Sync idempoten via event_key, timezone naive=WIB, rotasi copytruncate.

use crate::util::*;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub const HIGH_SEVERITY: &[&str] = &["rce", "sqli"];

pub fn retention_days() -> i64 {
    env_or("TS_THREAT_RETENTION_DAYS", "90").parse().unwrap_or(90)
}
pub fn audit_max_mb() -> f64 {
    env_or("TS_AUDIT_LOG_MAX_MB", "50").parse().unwrap_or(50.0)
}
pub fn audit_keep() -> usize {
    env_or("TS_AUDIT_LOG_KEEP", "14").parse().unwrap_or(14)
}

pub fn severity_for(categories: &[String]) -> &'static str {
    let order = ["rendah", "sedang", "tinggi", "kritis"];
    let mut best = "rendah";
    for cat in categories {
        let sev = match cat.to_lowercase().as_str() {
            "rce" => "kritis",
            "sqli" => "tinggi",
            "xss" | "lfi" | "rfi" | "traversal" => "sedang",
            _ => "rendah",
        };
        if order.iter().position(|x| *x == sev) > order.iter().position(|x| *x == best) {
            best = sev;
        }
    }
    best
}

pub struct ThreatStore {
    pub db_path: PathBuf,
    /// Tanda tangan (ukuran, mtime) audit log terakhir yang sudah disync
    /// proses ini. sync membaca+parse SELURUH log; tanpa cache, tiap
    /// overview/threats/export (dan worker tiap menit) membayar itu.
    last_sync_sig: std::sync::Mutex<Option<(u64, i128)>>,
}

impl ThreatStore {
    pub fn new(data_dir: &Path) -> Self {
        ThreatStore {
            db_path: data_dir.join("threats.db"),
            last_sync_sig: std::sync::Mutex::new(None),
        }
    }

    fn connect(&self) -> rusqlite::Result<Connection> {
        if let Some(parent) = self.db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&self.db_path)?;
        // threats.db berisi IP/URI serangan; jangan world-readable
        // mengikuti umask (sebelumnya 0640/0644).
        chmod(&self.db_path, 0o600);
        for suffix in ["-wal", "-shm"] {
            let side = self.db_path.with_extension(format!("db{suffix}"));
            if side.exists() {
                chmod(&side, 0o600);
            }
        }
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,
                time TEXT NOT NULL, ip TEXT NOT NULL, method TEXT NOT NULL,
                uri TEXT NOT NULL, status TEXT NOT NULL,
                categories TEXT NOT NULL, messages TEXT NOT NULL,
                rule_ids TEXT NOT NULL, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 1,
                notified INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS alert_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip TEXT NOT NULL, category TEXT NOT NULL,
                last_alert TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1,
                UNIQUE(ip, category));
             CREATE TABLE IF NOT EXISTS threat_events (
                event_key TEXT PRIMARY KEY, fingerprint TEXT NOT NULL,
                ip TEXT NOT NULL, categories TEXT NOT NULL, ts TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL);",
        )?;
        // migrasi kolom host (2026-12-17)
        let mut stmt = conn.prepare("PRAGMA table_info(threats)")?;
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();
        drop(stmt);
        if !cols.iter().any(|c| c == "host") {
            conn.execute(
                "ALTER TABLE threats ADD COLUMN host TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_threats_ip ON threats(ip);
             CREATE INDEX IF NOT EXISTS idx_threats_last_seen ON threats(last_seen);
             CREATE INDEX IF NOT EXISTS idx_alert_ip_cat ON alert_log(ip, category);
             CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON threat_events(ip, ts);
             CREATE INDEX IF NOT EXISTS idx_events_ts ON threat_events(ts);",
        )?;
        Ok(conn)
    }

    fn meta_get(conn: &Connection, key: &str) -> Option<String> {
        conn.query_row("SELECT value FROM meta WHERE key = ?", [key], |r| {
            r.get::<_, String>(0)
        })
        .ok()
    }

    fn meta_set(conn: &Connection, key: &str, value: &str) {
        let _ = conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        );
    }

    pub fn sync_from_audit_log(&self, audit_log: &Path) -> Value {
        let zero = json!({"new": 0, "updated": 0, "duplicates": 0, "skipped": 0});
        let sig = audit_log.metadata().ok().map(|m| {
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i128)
                .unwrap_or(0);
            (m.len(), mtime)
        });
        if let Some(sig) = sig {
            if self
                .last_sync_sig
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                == Some(&sig)
            {
                return zero;
            }
        }
        let text = match std::fs::read_to_string(audit_log) {
            Ok(t) => t,
            Err(_) => return zero,
        };
        let mut conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return zero,
        };
        let (mut new_c, mut upd_c, mut dup_c, mut skipped) = (0i64, 0i64, 0i64, 0i64);
        let seed_mode = if Self::meta_get(&conn, "events_seeded").is_none() {
            let n_threats: i64 = conn
                .query_row("SELECT COUNT(*) FROM threats", [], |r| r.get(0))
                .unwrap_or(0);
            let n_events: i64 = conn
                .query_row("SELECT COUNT(*) FROM threat_events", [], |r| r.get(0))
                .unwrap_or(0);
            n_threats > 0 && n_events == 0
        } else {
            false
        };
        let tx = match conn.transaction() {
            Ok(t) => t,
            Err(_) => return zero,
        };
        for line in text.lines() {
            let event = match parse_audit_line(line) {
                Some(e) => e,
                None => {
                    skipped += 1;
                    continue;
                }
            };
            if event.ip.is_empty() && event.uri.is_empty() {
                skipped += 1;
                continue;
            }
            let fp = fingerprint(&event);
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO threat_events \
                     (event_key, fingerprint, ip, categories, ts) VALUES (?, ?, ?, ?, ?)",
                    params![
                        event_key(&event),
                        fp,
                        event.ip,
                        serde_json::to_string(&event.categories).unwrap(),
                        event.time
                    ],
                )
                .unwrap_or(0);
            if inserted == 0 {
                dup_c += 1;
                continue;
            }
            if seed_mode {
                continue;
            }
            let row_id: Option<i64> = tx
                .query_row("SELECT id FROM threats WHERE fingerprint = ?", [&fp], |r| {
                    r.get(0)
                })
                .ok();
            match row_id {
                None => {
                    let _ = tx.execute(
                        "INSERT INTO threats (fingerprint, time, ip, method, uri, status, \
                         host, categories, messages, rule_ids, first_seen, last_seen, count) \
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)",
                        params![
                            fp,
                            event.time,
                            event.ip,
                            event.method,
                            event.uri,
                            event.status,
                            event.host,
                            serde_json::to_string(&event.categories).unwrap(),
                            serde_json::to_string(&event.messages).unwrap(),
                            serde_json::to_string(&event.rule_ids).unwrap(),
                            event.time,
                            event.time
                        ],
                    );
                    new_c += 1;
                }
                Some(id) => {
                    let _ = tx.execute(
                        "UPDATE threats SET count = count + 1, last_seen = ?, time = ?, \
                         status = ?, host = CASE WHEN host = '' THEN ? ELSE host END \
                         WHERE id = ?",
                        params![event.time, event.time, event.status, event.host, id],
                    );
                    upd_c += 1;
                }
            }
        }
        if Self::meta_get(&tx, "events_seeded").is_none() {
            Self::meta_set(&tx, "events_seeded", &now_iso());
        }
        Self::meta_set(&tx, "last_sync", &now_iso());
        let _ = tx.commit();
        if let Some(sig) = sig {
            *self.last_sync_sig.lock().unwrap_or_else(|e| e.into_inner()) = Some(sig);
        }
        json!({"new": new_c, "updated": upd_c, "duplicates": dup_c, "skipped": skipped})
    }

    fn where_clause(
        category: Option<&str>,
        ip: Option<&str>,
        q: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
    ) -> (String, Vec<String>) {
        let mut where_parts = Vec::new();
        let mut params = Vec::new();
        if let Some(c) = category {
            where_parts.push("categories LIKE ? ESCAPE '\\'".to_string());
            params.push(format!("%\"{}\"%", escape_like(c)));
        }
        if let Some(i) = ip {
            where_parts.push("ip = ?".to_string());
            params.push(i.to_string());
        }
        if let Some(q) = q {
            where_parts.push(
                "(ip LIKE ? ESCAPE '\\' OR uri LIKE ? ESCAPE '\\' \
                 OR messages LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\')"
                    .to_string(),
            );
            for _ in 0..4 {
                params.push(format!("%{}%", escape_like(q)));
            }
        }
        if let Some(s) = since {
            where_parts.push("last_seen >= ?".to_string());
            params.push(s.to_string());
        }
        if let Some(u) = until {
            where_parts.push("last_seen <= ?".to_string());
            params.push(u.to_string());
        }
        let sql = if where_parts.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", where_parts.join(" AND "))
        };
        (sql, params)
    }

    pub fn query_threats(
        &self,
        limit: i64,
        offset: i64,
        category: Option<&str>,
        ip: Option<&str>,
        q: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
    ) -> Vec<Value> {
        let limit = limit.clamp(1, 500);
        let offset = offset.max(0);
        let (where_sql, mut params) = Self::where_clause(category, ip, q, since, until);
        let sql = format!(
            "SELECT time, ip, method, uri, host, status, categories, messages, \
             rule_ids, count, first_seen, last_seen FROM threats{where_sql} \
             ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?"
        );
        params.push(limit.to_string());
        params.push(offset.to_string());
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut stmt = match conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |row| {
            let cats: Vec<String> =
                serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or_default();
            let time: String = row.get(0)?;
            Ok(json!({
                "time": time,
                "time_wib": to_wib_str(&time),
                "ip": row.get::<_, String>(1)?,
                "method": row.get::<_, String>(2)?,
                "uri": row.get::<_, String>(3)?,
                "host": row.get::<_, String>(4)?,
                "status": row.get::<_, String>(5)?,
                "categories": cats,
                "severity": severity_for(&cats),
                "messages": serde_json::from_str::<Value>(&row.get::<_, String>(7)?).unwrap_or(json!([])),
                "rule_ids": serde_json::from_str::<Value>(&row.get::<_, String>(8)?).unwrap_or(json!([])),
                "count": row.get::<_, i64>(9)?,
                "first_seen": row.get::<_, String>(10)?,
                "last_seen": row.get::<_, String>(11)?,
            }))
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Event ancaman terbaru untuk live view SSE (fitur #4):
    /// threat_events (per kejadian) di-join pola threats-nya.
    /// `after_rowid` 0 = ambil `limit` terakhir (urutan lama->baru).
    pub fn recent_events_after(&self, after_rowid: i64, limit: i64) -> Vec<Value> {
        let limit = limit.clamp(1, 200);
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let sql = if after_rowid > 0 {
            "SELECT e.rowid, e.ts, e.ip, e.categories, t.method, t.uri, t.host,              t.status, t.messages, t.rule_ids, t.count              FROM threat_events e LEFT JOIN threats t ON t.fingerprint = e.fingerprint              WHERE e.rowid > ? ORDER BY e.rowid ASC LIMIT ?"
        } else {
            "SELECT e.rowid, e.ts, e.ip, e.categories, t.method, t.uri, t.host,              t.status, t.messages, t.rule_ids, t.count              FROM threat_events e LEFT JOIN threats t ON t.fingerprint = e.fingerprint              ORDER BY e.rowid DESC LIMIT ?"
        };
        let mut stmt = match conn.prepare(sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let map_row = |row: &rusqlite::Row| {
            let cats: Vec<String> =
                serde_json::from_str(&row.get::<_, String>(3)?).unwrap_or_default();
            let time: String = row.get(1)?;
            Ok(json!({
                "rowid": row.get::<_, i64>(0)?,
                "time": time,
                "time_wib": to_wib_str(&time),
                "ip": row.get::<_, String>(2)?,
                "categories": cats,
                "severity": severity_for(&cats),
                "method": row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                "uri": row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                "host": row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                "status": row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                "messages": row.get::<_, Option<String>>(8)?
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .unwrap_or(json!([])),
                "rule_ids": row.get::<_, Option<String>>(9)?
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .unwrap_or(json!([])),
                "count": row.get::<_, Option<i64>>(10)?.unwrap_or(1),
            }))
        };
        let rows: Vec<Value> = if after_rowid > 0 {
            stmt.query_map(params![after_rowid, limit], map_row)
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default()
        } else {
            stmt.query_map([limit], map_row)
                .map(|it| it.filter_map(Result::ok).collect())
                .unwrap_or_default()
        };
        if after_rowid > 0 {
            rows
        } else {
            rows.into_iter().rev().collect()
        }
    }

    pub fn count_threats(
        &self,
        category: Option<&str>,
        ip: Option<&str>,
        q: Option<&str>,
        since: Option<&str>,
        until: Option<&str>,
    ) -> Value {
        let (where_sql, params) = Self::where_clause(category, ip, q, since, until);
        let sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(count),0) FROM threats{where_sql}"
        );
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return json!({"rows": 0, "events": 0}),
        };
        conn.query_row(&sql, rusqlite::params_from_iter(params.iter()), |r| {
            Ok(json!({"rows": r.get::<_, i64>(0)?, "events": r.get::<_, i64>(1)?}))
        })
        .unwrap_or_else(|_| json!({"rows": 0, "events": 0}))
    }

    pub fn stats(&self) -> Value {
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return json!({}),
        };
        let (total, distinct): (i64, i64) = conn
            .query_row(
                "SELECT COALESCE(SUM(count),0), COUNT(*) FROM threats",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap_or((0, 0));
        let mut by_category: BTreeMap<String, i64> = BTreeMap::new();
        let mut by_severity: BTreeMap<String, i64> = BTreeMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT categories, count FROM threats") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            }) {
                for (cats_json, count) in rows.filter_map(Result::ok) {
                    let cats: Vec<String> =
                        serde_json::from_str(&cats_json).unwrap_or_default();
                    let cats = if cats.is_empty() {
                        vec!["anomaly".to_string()]
                    } else {
                        cats
                    };
                    for cat in &cats {
                        *by_category.entry(cat.clone()).or_default() += count;
                    }
                    *by_severity
                        .entry(severity_for(&cats).to_string())
                        .or_default() += count;
                }
            }
        }
        let mut by_cat_sorted: Vec<(String, i64)> = by_category.into_iter().collect();
        by_cat_sorted.sort_by(|a, b| b.1.cmp(&a.1));
        by_cat_sorted.truncate(8);
        let top = |col: &str| -> Value {
            let sql = format!(
                "SELECT {col}, SUM(count) AS n FROM threats WHERE {col} != '' \
                 GROUP BY {col} ORDER BY n DESC LIMIT 5"
            );
            let mut map = Map::new();
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                }) {
                    for (k, n) in rows.filter_map(Result::ok) {
                        map.insert(k, json!(n));
                    }
                }
            }
            Value::Object(map)
        };
        let now = Utc::now();
        let events_between = |start: chrono::DateTime<Utc>, end: chrono::DateTime<Utc>| -> (i64, i64) {
            conn.query_row(
                "SELECT COUNT(*), COUNT(DISTINCT ip) FROM threat_events \
                 WHERE ts >= ? AND ts < ?",
                params![
                    start.to_rfc3339_opts(chrono::SecondsFormat::Micros, false),
                    end.to_rfc3339_opts(chrono::SecondsFormat::Micros, false)
                ],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .unwrap_or((0, 0))
        };
        let day = Duration::hours(24);
        let (last24, uniq24) = events_between(now - day, now + Duration::minutes(1));
        let (prev24, _) = events_between(now - day * 2, now - day);
        let mut trend = Vec::new();
        for i in (0..24).rev() {
            let bucket_start = now - Duration::hours(i + 1);
            let bucket_end = now - Duration::hours(i);
            let (n, _) = events_between(bucket_start, bucket_end);
            trend.push(json!({
                "hour_wib": bucket_end.with_timezone(&wib()).format("%H:00").to_string(),
                "count": n,
            }));
        }
        json!({
            "total": total,
            "distinct": distinct,
            "by_category": by_cat_sorted.into_iter().collect::<BTreeMap<_,_>>(),
            "by_severity": by_severity,
            "top_ips": top("ip"),
            "top_uris": top("uri"),
            "top_hosts": top("host"),
            "last_24h": last24,
            "prev_24h": prev24,
            "unique_ips_24h": uniq24,
            "trend_24h": trend,
        })
    }

    pub fn should_alert(
        &self,
        ip: &str,
        category: &str,
        threshold: i64,
        window_minutes: i64,
        cooldown_minutes: i64,
    ) -> bool {
        if ip.is_empty() || category.is_empty() {
            return false;
        }
        let now = Utc::now();
        let cutoff = (now - Duration::minutes(window_minutes))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return false,
        };
        let mut recent = 0i64;
        if let Ok(mut stmt) =
            conn.prepare("SELECT categories FROM threat_events WHERE ip = ? AND ts >= ?")
        {
            if let Ok(rows) = stmt.query_map(params![ip, cutoff], |r| r.get::<_, String>(0)) {
                for cats_json in rows.filter_map(Result::ok) {
                    let cats: Vec<String> =
                        serde_json::from_str(&cats_json).unwrap_or_default();
                    if cats.iter().any(|c| c == category) {
                        recent += 1;
                    }
                }
            }
        }
        let need = if HIGH_SEVERITY.contains(&category) {
            2
        } else {
            threshold.max(1)
        };
        if recent < need {
            return false;
        }
        if let Ok(last) = conn.query_row(
            "SELECT last_alert FROM alert_log WHERE ip = ? AND category = ?",
            params![ip, category],
            |r| r.get::<_, String>(0),
        ) {
            if let Some(last_dt) = parse_time(&last) {
                if last_dt >= now - Duration::minutes(cooldown_minutes) {
                    return false;
                }
            }
        }
        true
    }

    pub fn record_alert(&self, ip: &str, category: &str) {
        if ip.is_empty() || category.is_empty() {
            return;
        }
        if let Ok(conn) = self.connect() {
            let _ = conn.execute(
                "INSERT INTO alert_log (ip, category, last_alert, count) VALUES (?, ?, ?, 1) \
                 ON CONFLICT(ip, category) DO UPDATE SET last_alert = excluded.last_alert, \
                 count = count + 1",
                params![ip, category, now_iso()],
            );
        }
    }

    pub fn prune_old(&self) -> Value {
        let days = retention_days();
        if days <= 0 {
            return json!({"threats": 0, "events": 0, "alerts": 0});
        }
        let cutoff = (Utc::now() - Duration::days(days))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, false);
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return json!({"threats": 0, "events": 0, "alerts": 0}),
        };
        let a = conn
            .execute("DELETE FROM threats WHERE last_seen < ?", [&cutoff])
            .unwrap_or(0);
        let b = conn
            .execute("DELETE FROM threat_events WHERE ts < ?", [&cutoff])
            .unwrap_or(0);
        let c = conn
            .execute("DELETE FROM alert_log WHERE last_alert < ?", [&cutoff])
            .unwrap_or(0);
        Self::meta_set(&conn, "last_prune", &now_iso());
        json!({"threats": a, "events": b, "alerts": c})
    }

    fn archive_files(&self, audit_log: &Path) -> Vec<PathBuf> {
        let parent = match audit_log.parent() {
            Some(p) if p.exists() => p,
            _ => return Vec::new(),
        };
        let prefix = format!("{}.", audit_log.file_name().unwrap_or_default().to_string_lossy());
        let mut files: Vec<PathBuf> = std::fs::read_dir(parent)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|p| {
                        let name = p.file_name().unwrap_or_default().to_string_lossy();
                        name.starts_with(&prefix) && name.ends_with(".gz") && p.is_file()
                    })
                    .collect()
            })
            .unwrap_or_default();
        files.sort_by_key(|p| {
            std::cmp::Reverse(
                p.metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
            )
        });
        files
    }

    pub fn rotate_audit_log(&self, audit_log: &Path, force: bool) -> Value {
        if !audit_log.exists() {
            return json!({"rotated": false, "reason": "log tidak ada"});
        }
        let size = audit_log.metadata().map(|m| m.len()).unwrap_or(0);
        let max_bytes = (audit_max_mb() * 1024.0 * 1024.0) as u64;
        if !force && size < max_bytes {
            return json!({"rotated": false, "reason": "di bawah ambang", "size": size});
        }
        self.sync_from_audit_log(audit_log);
        let stamp = Utc::now()
            .with_timezone(&wib())
            .format("%Y%m%d-%H%M%S")
            .to_string();
        let archive_name = format!(
            "{}.{}.gz",
            audit_log.file_name().unwrap_or_default().to_string_lossy(),
            stamp
        );
        let archive = audit_log.with_file_name(&archive_name);
        let copy_result = (|| -> std::io::Result<()> {
            let mut src = std::fs::File::open(audit_log)?;
            // create_new: nama arsip terprediksi (timestamp detik) di
            // direktori yang juga ditulis container WAF — symlink yang
            // ditanam tidak boleh membuat rotasi menimpa file lain.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let dst = opts.open(&archive)?;
            let mut gz = flate2::write::GzEncoder::new(dst, flate2::Compression::default());
            std::io::copy(&mut src, &mut gz)?;
            gz.finish()?;
            Ok(())
        })();
        if let Err(e) = copy_result {
            return json!({"rotated": false, "reason": format!("gagal arsip: {e}")});
        }
        chmod(&archive, 0o600);
        // truncate di tempat; fd ModSecurity tetap valid
        let _ = std::fs::File::create(audit_log);
        self.sync_from_audit_log(audit_log);
        let mut removed = Vec::new();
        for old in self.archive_files(audit_log).into_iter().skip(audit_keep()) {
            let name = old.file_name().unwrap_or_default().to_string_lossy().to_string();
            if std::fs::remove_file(&old).is_ok() {
                removed.push(name);
            }
        }
        if let Ok(conn) = self.connect() {
            Self::meta_set(&conn, "last_rotation", &now_iso());
            Self::meta_set(&conn, "last_rotation_archive", &archive_name);
        }
        json!({"rotated": true, "archive": archive_name, "size_before": size,
               "pruned_archives": removed})
    }

    pub fn log_status(&self, audit_log: &Path) -> Value {
        let mut meta = Map::new();
        let (mut rows, mut events) = (0i64, 0i64);
        if let Ok(conn) = self.connect() {
            if let Ok(mut stmt) = conn.prepare("SELECT key, value FROM meta") {
                if let Ok(iter) = stmt.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                }) {
                    for (k, v) in iter.filter_map(Result::ok) {
                        meta.insert(k, json!(v));
                    }
                }
            }
            rows = conn
                .query_row("SELECT COUNT(*) FROM threats", [], |r| r.get(0))
                .unwrap_or(0);
            events = conn
                .query_row("SELECT COUNT(*) FROM threat_events", [], |r| r.get(0))
                .unwrap_or(0);
        }
        let archives: Vec<Value> = self
            .archive_files(audit_log)
            .iter()
            .map(|p| {
                let m = p.metadata().ok();
                let mtime = m
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .map(|t| {
                        chrono::DateTime::<Utc>::from(t)
                            .with_timezone(&wib())
                            .format("%Y-%m-%d %H:%M WIB")
                            .to_string()
                    })
                    .unwrap_or_default();
                json!({
                    "name": p.file_name().unwrap_or_default().to_string_lossy(),
                    "size": m.map(|m| m.len()).unwrap_or(0),
                    "mtime_wib": mtime,
                })
            })
            .collect();
        json!({
            "audit_log": audit_log.to_string_lossy(),
            "audit_size": audit_log.metadata().map(|m| m.len()).unwrap_or(0),
            "audit_max_mb": audit_max_mb(),
            "archives": archives,
            "archive_keep": audit_keep(),
            "db_size": self.db_path.metadata().map(|m| m.len()).unwrap_or(0),
            "threat_rows": rows,
            "threat_events": events,
            "retention_days": retention_days(),
            "last_sync": meta.get("last_sync").cloned().unwrap_or(Value::Null),
            "last_rotation": meta.get("last_rotation").cloned().unwrap_or(Value::Null),
            "last_rotation_archive": meta.get("last_rotation_archive").cloned().unwrap_or(Value::Null),
            "last_prune": meta.get("last_prune").cloned().unwrap_or(Value::Null),
        })
    }
}

// ---------------- Parse audit log ----------------

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub time: String,
    pub time_raw: String,
    pub ip: String,
    pub method: String,
    pub uri: String,
    pub host: String,
    pub status: String,
    pub categories: Vec<String>,
    pub messages: Vec<String>,
    pub rule_ids: Vec<String>,
    pub unique_id: String,
}

fn str_field(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string().trim_matches('"').to_string(),
    }
}

pub fn parse_audit_line(line: &str) -> Option<AuditEvent> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let data: Value = serde_json::from_str(line).ok()?;
    let trans = data.get("transaction").cloned().unwrap_or(json!({}));
    let req = trans.get("request").cloned().unwrap_or(json!({}));
    let resp = trans.get("response").cloned().unwrap_or(json!({}));
    let mut rule_msgs = Vec::new();
    let mut rule_ids = Vec::new();
    let mut cats: Vec<String> = Vec::new();
    if let Some(messages) = trans.get("messages").and_then(Value::as_array) {
        for msg in messages {
            if let Some(m) = msg.get("message").and_then(Value::as_str) {
                if !m.is_empty() {
                    rule_msgs.push(m.to_string());
                }
            }
            let det = msg.get("details").cloned().unwrap_or(json!({}));
            let rule_id = det
                .get("ruleId")
                .or_else(|| det.get("rule_id"))
                .or_else(|| msg.get("ruleId"));
            if let Some(rid) = rule_id {
                rule_ids.push(str_field(rid));
            }
            if let Some(tags) = det.get("tags").and_then(Value::as_array) {
                for tag in tags {
                    if let Some(t) = tag.as_str() {
                        if let Some(cat) = t.strip_prefix("attack-") {
                            if !cats.iter().any(|c| c == cat) {
                                cats.push(cat.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    cats.sort();
    if cats.is_empty() {
        cats.push("anomaly".to_string());
    }
    rule_ids.sort();
    rule_ids.dedup();
    let mut host = String::new();
    if let Some(headers) = req.get("headers").and_then(Value::as_object) {
        for (k, v) in headers {
            if k.to_lowercase() == "host" {
                host = str_field(v).chars().take(255).collect();
                break;
            }
        }
    }
    let raw_time = str_field(trans.get("time_stamp").unwrap_or(&Value::Null));
    let ts_iso = parse_time(&raw_time)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, false))
        .unwrap_or_else(now_iso);
    Some(AuditEvent {
        time: ts_iso,
        time_raw: raw_time,
        ip: str_field(trans.get("client_ip").unwrap_or(&Value::Null)),
        method: str_field(req.get("method").unwrap_or(&Value::Null)),
        uri: scrub_uri_secrets(
            &str_field(req.get("uri").unwrap_or(&Value::Null))
                .chars()
                .take(255)
                .collect::<String>(),
        ),
        host,
        status: str_field(resp.get("http_code").unwrap_or(&Value::Null)),
        categories: cats,
        messages: rule_msgs.into_iter().take(3).collect(),
        rule_ids,
        unique_id: {
            let uid = str_field(trans.get("unique_id").unwrap_or(&Value::Null));
            if uid.is_empty() {
                str_field(trans.get("id").unwrap_or(&Value::Null))
            } else {
                uid
            }
        },
    })
}

fn fingerprint(event: &AuditEvent) -> String {
    let mut cats = event.categories.clone();
    cats.sort();
    let raw = format!(
        "{}|{}|{}|{}|{}",
        event.ip,
        event.method,
        event.uri,
        cats.join(","),
        event.messages.first().cloned().unwrap_or_default()
    );
    sha256_hex(raw.as_bytes())
}

fn event_key(event: &AuditEvent) -> String {
    if !event.unique_id.is_empty() {
        return format!("uid:{}", event.unique_id);
    }
    let raw = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        if event.time_raw.is_empty() { &event.time } else { &event.time_raw },
        event.ip,
        event.method,
        event.uri,
        event.status,
        event.messages.join(";"),
        event.rule_ids.join(",")
    );
    format!("h:{}", sha256_hex(raw.as_bytes()))
}

// ---------------- Redaksi & viewer ----------------

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "apikey",
    "api_key",
    "password",
    "passwd",
    "token",
    "secret",
    "session",
    "proxy-authorization",
];

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Samarkan nilai parameter query yang sensitif di URI/Referer.
/// Sebelumnya ?token=... ikut tersimpan di threats.db, tampil di
/// overview/export, dan log viewer apa adanya.
pub fn scrub_uri_secrets(uri: &str) -> String {
    let Some((base, query)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let scrubbed: Vec<String> = query
        .split('&')
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let lk = k.to_lowercase();
            if SENSITIVE_KEYS.contains(&lk.as_str())
                || ["password", "token", "secret", "api_key", "apikey", "session", "auth", "credential", "jwt", "key"]
                    .iter()
                    .any(|w| lk.contains(w))
            {
                format!("{k}=[REDACTED]")
            } else {
                let _ = v;
                pair.to_string()
            }
        })
        .collect();
    format!("{base}?{}", scrubbed.join("&"))
}

pub fn redact(obj: &Value, depth: usize) -> Value {
    if depth > 6 {
        return json!("…");
    }
    match obj {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, val) in map {
                let lk = key.to_lowercase();
                if SENSITIVE_KEYS.contains(&lk.as_str())
                    || ["password", "token", "secret", "session", "cookie", "auth", "credential", "jwt", "api-key", "apikey"]
                        .iter()
                        .any(|w| lk.contains(w))
                {
                    out.insert(key.clone(), json!("[REDACTED]"));
                } else if ["uri", "url", "referer", "referrer"].contains(&lk.as_str()) {
                    if let Some(u) = val.as_str() {
                        out.insert(key.clone(), json!(scrub_uri_secrets(u)));
                    } else {
                        out.insert(key.clone(), redact(val, depth + 1));
                    }
                } else if ["body", "request_body", "response_body"].contains(&lk.as_str())
                    && !val.is_null()
                    && val != &json!("")
                {
                    out.insert(key.clone(), json!("[body disembunyikan]"));
                } else {
                    out.insert(key.clone(), redact(val, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter().take(50).map(|v| redact(v, depth + 1)).collect(),
        ),
        Value::String(s) if s.chars().count() > 2000 => {
            json!(format!("{}…[dipotong]", s.chars().take(2000).collect::<String>()))
        }
        other => other.clone(),
    }
}

pub fn read_audit_events(audit_log: &Path, limit: i64, q: Option<&str>) -> Vec<Value> {
    let limit = limit.clamp(1, 500) as usize;
    let mut fh = match std::fs::File::open(audit_log) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let size = fh.metadata().map(|m| m.len()).unwrap_or(0);
    if size > 8 * 1024 * 1024 {
        let _ = fh.seek(SeekFrom::Start(size - 8 * 1024 * 1024));
        // buang baris parsial
        let mut buf = Vec::new();
        let _ = fh.read_to_end(&mut buf);
        let text = String::from_utf8_lossy(&buf);
        let text = text.splitn(2, '\n').nth(1).unwrap_or("");
        return collect_events(text, limit, q);
    }
    let mut text = String::new();
    let _ = fh.read_to_string(&mut text);
    collect_events(&text, limit, q)
}

fn collect_events(text: &str, limit: usize, q: Option<&str>) -> Vec<Value> {
    let needle = q.map(|s| s.to_lowercase()).unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines().rev() {
        if out.len() >= limit {
            break;
        }
        let event = match parse_audit_line(line) {
            Some(e) => e,
            None => continue,
        };
        if !needle.is_empty() {
            let hay = format!(
                "{} {} {} {}",
                event.ip,
                event.uri,
                event.host,
                event.messages.join(" ")
            )
            .to_lowercase();
            if !hay.contains(&needle) {
                continue;
            }
        }
        let raw: Value = serde_json::from_str(line).unwrap_or(json!({}));
        out.push(json!({
            "time": event.time,
            "time_wib": to_wib_str(&event.time),
            "ip": event.ip,
            "method": event.method,
            "uri": event.uri,
            "host": event.host,
            "status": event.status,
            "categories": event.categories,
            "severity": severity_for(&event.categories),
            "rule_ids": event.rule_ids,
            "messages": event.messages,
            "raw": redact(&raw, 0),
        }));
    }
    out
}


#[cfg(test)]
mod tests {
    use super::*;

    fn sample_line(uid: &str, ip: &str) -> String {
        json!({"transaction": {
            "time_stamp": "2026-12-18 07:00:00",
            "unique_id": uid,
            "client_ip": ip,
            "request": {"method": "GET", "uri": "/x?id=1 UNION SELECT",
                        "headers": {"Host": "testing.teelee.my.id",
                                    "Authorization": "Bearer rahasia"}},
            "response": {"http_code": 403},
            "messages": [{"message": "SQL Injection Attack",
                          "details": {"ruleId": "942100",
                                      "tags": ["attack-sqli"]}}]
        }})
        .to_string()
    }

    #[test]
    fn sync_idempotent_and_alert_window() {
        let dir = std::env::temp_dir().join(format!("ts-test-{}", token_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("modsec_audit.log");
        // waktu event = sekarang WIB agar masuk jendela alert
        let now_wib = Utc::now()
            .with_timezone(&wib())
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let mk = |uid: &str| {
            sample_line(uid, "203.0.113.7").replace("2026-12-18 07:00:00", &now_wib)
        };
        std::fs::write(&log, format!("{}\n{}\n", mk("a1"), mk("a2"))).unwrap();
        let store = ThreatStore::new(&dir);
        let first = store.sync_from_audit_log(&log);
        assert_eq!(first["new"], 1);
        assert_eq!(first["updated"], 1);
        for _ in 0..3 {
            let again = store.sync_from_audit_log(&log);
            assert_eq!(again["new"], 0);
            assert_eq!(again["updated"], 0);
            // sync ulang file tak berubah = no-op (cache tanda tangan),
            // bukan parse ulang seluruh log
            assert_eq!(again["duplicates"], 0);
        }
        let rows = store.query_threats(10, 0, None, None, None, None, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["count"], 2);
        assert_eq!(rows[0]["severity"], "tinggi");
        assert_eq!(rows[0]["host"], "testing.teelee.my.id");
        // sqli perlu 2 event -> layak alert; sesudah record -> cooldown
        assert!(store.should_alert("203.0.113.7", "sqli", 5, 10, 15));
        store.record_alert("203.0.113.7", "sqli");
        assert!(!store.should_alert("203.0.113.7", "sqli", 5, 10, 15));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn redact_hides_secrets() {
        let raw: Value = serde_json::from_str(&sample_line("x", "198.51.100.2")).unwrap();
        let red = redact(&raw, 0);
        let s = red.to_string();
        assert!(!s.contains("rahasia"));
        assert!(s.contains("[REDACTED]"));
    }

    #[test]
    fn redact_scrubs_uri_and_custom_secret_headers() {
        let raw = json!({"transaction": {"request": {
            "uri": "/x?token=abc123&q=1&api_key=zzz",
            "headers": {"X-Custom-Secret": "s3cr3t", "Referer": "https://a/?password=hunter2", "Host": "a.id"}
        }}});
        let s = redact(&raw, 0).to_string();
        assert!(!s.contains("abc123") && !s.contains("zzz"));
        assert!(!s.contains("s3cr3t") && !s.contains("hunter2"));
        assert!(s.contains("q=1") && s.contains("a.id"));
        assert_eq!(escape_like("100%_x\\"), "100\\%\\_x\\\\");
    }

    #[test]
    fn rotate_truncates_and_archives() {
        let dir = std::env::temp_dir().join(format!("ts-test-{}", token_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("modsec_audit.log");
        std::fs::write(&log, format!("{}\n", sample_line("r1", "192.0.2.9"))).unwrap();
        let store = ThreatStore::new(&dir);
        let rot = store.rotate_audit_log(&log, true);
        assert_eq!(rot["rotated"], true);
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
        let status = store.log_status(&log);
        assert_eq!(status["archives"].as_array().unwrap().len(), 1);
        assert_eq!(status["threat_events"], 1); // event tidak hilang
        let _ = std::fs::remove_dir_all(&dir);
    }
}
