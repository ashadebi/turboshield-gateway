//! Analitik trafik sah ala Insight (fitur OPNsense #2) +
//! health history/quality upstream (bagian fitur #5).
//!
//! Sumber: nginx access log. Format terstruktur yang dirender
//! dashboard ke tiap proxy host (log_format di ratelimit-zones.conf):
//!   log_format ts_access '$remote_addr\t$time_iso8601\t$host\t'
//!     '$request_method\t$request_uri\t$status\t$body_bytes_sent\t'
//!     '$request_time';
//! Parser juga menerima combined log format lama (host kosong).
//!
//! Penyimpanan: `<data>/analytics.db` (SQLite, 0600, tabel baru —
//! threats.db tidak disentuh):
//! - rollup_minute (retensi 7 hari), rollup_hour (90 hari),
//!   rollup_day (400 hari): per host + kelas status.
//! - top_hour: top talker IP & top URI per jam (retensi 30 hari).
//! - health_samples: probe TCP upstream (retensi 30 hari).
//! - meta: offset+inode access log (ingest idempoten, sadar rotasi).
//!
//! Rotasi access log oleh worker: copytruncate+gzip cap ukuran
//! (TS_ACCESS_LOG_MAX_MB default 50, arsip TS_ACCESS_LOG_KEEP
//! default 14) — pelajaran bug audit log 220 MB tidak diulangi.

use crate::util::*;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct Analytics {
    pub db_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AccessEvent {
    pub ts: i64, // epoch detik UTC
    pub ip: String,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub status: i64,
    pub bytes: i64,
}

pub fn access_log_path(cfg: &Config) -> PathBuf {
    cfg.access_log.clone()
}

fn access_max_mb() -> f64 {
    env_or("TS_ACCESS_LOG_MAX_MB", "50").parse().unwrap_or(50.0)
}
fn access_keep() -> usize {
    env_or("TS_ACCESS_LOG_KEEP", "14").parse().unwrap_or(14)
}

impl Analytics {
    pub fn new(data_dir: &Path) -> Self {
        Analytics {
            db_path: data_dir.join("analytics.db"),
        }
    }

    fn connect(&self) -> rusqlite::Result<Connection> {
        if let Some(parent) = self.db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(&self.db_path)?;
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
             CREATE TABLE IF NOT EXISTS rollup_minute (
                bucket INTEGER NOT NULL, host TEXT NOT NULL,
                status_class TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, host, status_class));
             CREATE TABLE IF NOT EXISTS rollup_hour (
                bucket INTEGER NOT NULL, host TEXT NOT NULL,
                status_class TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, host, status_class));
             CREATE TABLE IF NOT EXISTS rollup_day (
                bucket INTEGER NOT NULL, host TEXT NOT NULL,
                status_class TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, host, status_class));
             CREATE TABLE IF NOT EXISTS top_hour (
                bucket INTEGER NOT NULL, kind TEXT NOT NULL,
                host TEXT NOT NULL, value TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (bucket, kind, host, value));
             CREATE TABLE IF NOT EXISTS health_samples (
                ts INTEGER NOT NULL, host TEXT NOT NULL,
                upstream TEXT NOT NULL, ok INTEGER NOT NULL,
                latency_ms REAL);
             CREATE INDEX IF NOT EXISTS idx_health_ts ON health_samples(ts);
             CREATE INDEX IF NOT EXISTS idx_health_host ON health_samples(host, ts);
             CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL);",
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

    /// Ingest baris baru access log sejak offset terakhir.
    /// Idempoten: offset+inode disimpan dalam transaksi yang sama
    /// dengan rollup; file menyusut/inode berubah (rotasi) -> dari 0.
    /// Baris terakhir belum lengkap (tanpa \n) tidak dikonsumsi.
    pub fn ingest(&self, log_path: &Path) -> Value {
        let mut conn = match self.connect() {
            Ok(c) => c,
            Err(e) => return json!({"error": e.to_string(), "ingested": 0}),
        };
        let (size, inode) = match log_path.metadata() {
            Ok(m) => {
                #[cfg(unix)]
                let inode = {
                    use std::os::unix::fs::MetadataExt;
                    m.ino()
                };
                #[cfg(not(unix))]
                let inode = 0u64;
                (m.len(), inode)
            }
            Err(_) => {
                return json!({"ingested": 0, "skipped": 0, "log_exists": false,
                              "log_path": log_path.to_string_lossy()})
            }
        };
        let mut offset: u64 = Self::meta_get(&conn, "access_offset")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let saved_inode: u64 = Self::meta_get(&conn, "access_inode")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if saved_inode != 0 && saved_inode != inode {
            offset = 0; // file diganti (rotasi rename)
        }
        if size < offset {
            offset = 0; // copytruncate / dipotong
        }
        if size == offset {
            return json!({"ingested": 0, "skipped": 0, "log_exists": true,
                          "log_bytes": size, "offset": offset});
        }
        // cap baca per ingest agar worker tidak menelan file raksasa
        // sekaligus; sisa diambil putaran berikutnya (60 dtk) atau
        // tombol ingest manual.
        let to_read = (size - offset).min(64 * 1024 * 1024);
        let text = {
            let mut fh = match std::fs::File::open(log_path) {
                Ok(f) => f,
                Err(e) => return json!({"error": e.to_string(), "ingested": 0}),
            };
            if fh.seek(SeekFrom::Start(offset)).is_err() {
                return json!({"error": "seek gagal", "ingested": 0});
            }
            let mut buf = vec![0u8; to_read as usize];
            let mut read = 0usize;
            while read < buf.len() {
                match fh.read(&mut buf[read..]) {
                    Ok(0) => break,
                    Ok(n) => read += n,
                    Err(_) => break,
                }
            }
            buf.truncate(read);
            String::from_utf8_lossy(&buf).to_string()
        };
        // hanya konsumsi sampai newline terakhir
        let consumed = match text.rfind('\n') {
            Some(pos) => pos + 1,
            None => {
                return json!({"ingested": 0, "skipped": 0, "log_exists": true,
                              "log_bytes": size, "offset": offset,
                              "note": "baris terakhir belum lengkap"})
            }
        };
        let (mut ingested, mut skipped) = (0i64, 0i64);
        let tx = match conn.transaction() {
            Ok(t) => t,
            Err(e) => return json!({"error": e.to_string(), "ingested": 0}),
        };
        for line in text[..consumed].lines() {
            match parse_access_line(line) {
                Some(ev) => {
                    record_event(&tx, &ev);
                    ingested += 1;
                }
                None => skipped += 1,
            }
        }
        Self::meta_set(&tx, "access_offset", &(offset + consumed as u64).to_string());
        Self::meta_set(&tx, "access_inode", &inode.to_string());
        Self::meta_set(&tx, "access_last_ingest", &now_iso());
        prune(&tx);
        let _ = tx.commit();
        json!({"ingested": ingested, "skipped": skipped, "log_exists": true,
               "log_bytes": size, "offset": offset + consumed as u64})
    }

    /// Rotasi copytruncate+gzip bila melewati cap. Ingest dulu agar
    /// tidak ada baris belum ter-rollup yang ikut terpotong; offset
    /// direset dalam DB setelah truncate.
    pub fn rotate_access_log(&self, log_path: &Path, force: bool) -> Value {
        let size = log_path.metadata().map(|m| m.len()).unwrap_or(0);
        let max_bytes = (access_max_mb() * 1024.0 * 1024.0) as u64;
        if size == 0 || (!force && size <= max_bytes) {
            return json!({"rotated": false, "size": size, "max_bytes": max_bytes});
        }
        let before = self.ingest(log_path);
        let stamp = chrono::Utc::now()
            .with_timezone(&wib())
            .format("%Y%m%d-%H%M%S")
            .to_string();
        let archive = log_path.with_file_name(format!(
            "{}.{}.gz",
            log_path.file_name().unwrap_or_default().to_string_lossy(),
            stamp
        ));
        let result = (|| -> std::io::Result<()> {
            let mut src = std::fs::File::open(log_path)?;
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
            gz.finish()?.sync_all()?;
            // copytruncate: inode sama, nginx tetap menulis ke file ini
            let fh = std::fs::OpenOptions::new().write(true).open(log_path)?;
            fh.set_len(0)?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                if let Ok(conn) = self.connect() {
                    Self::meta_set(&conn, "access_offset", "0");
                    Self::meta_set(&conn, "access_last_rotation", &now_iso());
                }
                prune_archives(log_path, access_keep());
                json!({"rotated": true, "archive": archive.to_string_lossy(),
                       "size_before": size, "ingest_before": before})
            }
            Err(e) => json!({"rotated": false, "error": e.to_string(), "size": size}),
        }
    }

    pub fn status(&self, log_path: &Path) -> Value {
        let conn = self.connect().ok();
        let meta = |k: &str| {
            conn.as_ref()
                .and_then(|c| Self::meta_get(c, k))
                .unwrap_or_default()
        };
        json!({
            "log_path": log_path.to_string_lossy(),
            "log_exists": log_path.exists(),
            "log_bytes": log_path.metadata().map(|m| m.len()).unwrap_or(0),
            "log_max_mb": access_max_mb(),
            "archive_keep": access_keep(),
            "offset": meta("access_offset"),
            "last_ingest": meta("access_last_ingest"),
            "last_rotation": meta("access_last_rotation"),
            "db_bytes": self.db_path.metadata().map(|m| m.len()).unwrap_or(0),
        })
    }

    /// Ringkasan analitik rentang `hours` terakhir.
    /// granularity: minute (<=48 jam), hour (<= 30 hari), day.
    pub fn summary(&self, hours: i64, host_filter: &str) -> Value {
        let hours = hours.clamp(1, 24 * 400);
        let now = chrono::Utc::now().timestamp();
        let since = now - hours * 3600;
        let (table, bucket_secs, gran) = if hours <= 48 {
            ("rollup_minute", 60i64, "minute")
        } else if hours <= 24 * 30 {
            ("rollup_hour", 3600i64, "hour")
        } else {
            ("rollup_day", 86400i64, "day")
        };
        let conn = match self.connect() {
            Ok(c) => c,
            Err(e) => return json!({"error": e.to_string()}),
        };
        let host_cond = if host_filter.is_empty() {
            ""
        } else {
            " AND host = ?2"
        };
        // seri waktu total + per kelas status
        let mut series: Vec<Value> = Vec::new();
        {
            let sql = format!(
                "SELECT bucket, status_class, SUM(requests), SUM(bytes) FROM {table} \
                 WHERE bucket >= ?1{host_cond} GROUP BY bucket, status_class ORDER BY bucket"
            );
            if let Ok(mut stmt) = conn.prepare(&sql) {
                let rows: Vec<(i64, String, i64, i64)> = if host_filter.is_empty() {
                    stmt.query_map([since], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map(|it| it.filter_map(Result::ok).collect())
                    .unwrap_or_default()
                } else {
                    stmt.query_map(params![since, host_filter], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                    })
                    .map(|it| it.filter_map(Result::ok).collect())
                    .unwrap_or_default()
                };
                let mut cur_bucket: Option<i64> = None;
                let mut cur = json!({});
                for (bucket, class, req, bytes) in rows {
                    if cur_bucket != Some(bucket) {
                        if cur_bucket.is_some() {
                            series.push(cur.clone());
                        }
                        cur_bucket = Some(bucket);
                        cur = json!({"bucket": bucket, "time_wib": bucket_wib(bucket),
                                     "requests": 0, "bytes": 0,
                                     "s2xx": 0, "s3xx": 0, "s4xx": 0, "s5xx": 0, "sother": 0});
                    }
                    cur["requests"] = json!(cur["requests"].as_i64().unwrap_or(0) + req);
                    cur["bytes"] = json!(cur["bytes"].as_i64().unwrap_or(0) + bytes);
                    let key = match class.as_str() {
                        "2xx" => "s2xx",
                        "3xx" => "s3xx",
                        "4xx" => "s4xx",
                        "5xx" => "s5xx",
                        _ => "sother",
                    };
                    cur[key] = json!(cur[key].as_i64().unwrap_or(0) + req);
                }
                if cur_bucket.is_some() {
                    cur["rps"] = json!(round3(
                        cur["requests"].as_i64().unwrap_or(0) as f64 / bucket_secs as f64
                    ));
                    series.push(cur);
                }
                for point in series.iter_mut() {
                    if point.get("rps").is_none() {
                        point["rps"] = json!(round3(
                            point["requests"].as_i64().unwrap_or(0) as f64 / bucket_secs as f64
                        ));
                    }
                }
            }
        }
        // per host
        let per_host = query_rows(
            &conn,
            &format!(
                "SELECT host, SUM(requests), SUM(bytes), \
                 SUM(CASE WHEN status_class='5xx' THEN requests ELSE 0 END), \
                 SUM(CASE WHEN status_class='4xx' THEN requests ELSE 0 END) \
                 FROM {table} WHERE bucket >= ?1{host_cond} GROUP BY host \
                 ORDER BY SUM(requests) DESC LIMIT 50"
            ),
            since,
            host_filter,
        )
        .into_iter()
        .map(|r| {
            json!({"host": r.0, "requests": r.1, "bytes": r.2,
                   "errors_5xx": r.3, "errors_4xx": r.4,
                   "avg_rps": round3(r.1 as f64 / (hours * 3600) as f64)})
        })
        .collect::<Vec<_>>();
        // top talkers & URI (top_hour, maks 30 hari)
        let top_since = since.max(now - 30 * 86400);
        let top = |kind: &str| -> Vec<Value> {
            query_rows(
                &conn,
                &format!(
                    "SELECT value, SUM(requests), SUM(bytes), 0, 0 FROM top_hour \
                     WHERE bucket >= ?1 AND kind = '{kind}'{host_cond} \
                     GROUP BY value ORDER BY SUM(bytes) DESC LIMIT 15"
                ),
                top_since,
                host_filter,
            )
            .into_iter()
            .map(|r| json!({"value": r.0, "requests": r.1, "bytes": r.2}))
            .collect()
        };
        let total_requests: i64 = per_host
            .iter()
            .map(|h| h["requests"].as_i64().unwrap_or(0))
            .sum();
        let total_bytes: i64 = per_host
            .iter()
            .map(|h| h["bytes"].as_i64().unwrap_or(0))
            .sum();
        json!({
            "hours": hours,
            "granularity": gran,
            "bucket_secs": bucket_secs,
            "since": since,
            "total_requests": total_requests,
            "total_bytes": total_bytes,
            "avg_rps": round3(total_requests as f64 / (hours * 3600) as f64),
            "series": series,
            "per_host": per_host,
            "top_ips": top("ip"),
            "top_uris": top("uri"),
        })
    }

    // ---------------- Health history ----------------

    pub fn record_health(&self, host: &str, upstream: &str, ok: bool, latency_ms: Option<f64>) {
        if let Ok(conn) = self.connect() {
            let _ = conn.execute(
                "INSERT INTO health_samples(ts, host, upstream, ok, latency_ms) \
                 VALUES(?, ?, ?, ?, ?)",
                params![
                    chrono::Utc::now().timestamp(),
                    host,
                    upstream,
                    ok as i64,
                    latency_ms
                ],
            );
        }
    }

    pub fn health_summary(&self, hours: i64) -> Value {
        let hours = hours.clamp(1, 24 * 30);
        let since = chrono::Utc::now().timestamp() - hours * 3600;
        let conn = match self.connect() {
            Ok(c) => c,
            Err(e) => return json!({"error": e.to_string()}),
        };
        let mut upstreams: Vec<Value> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT host, upstream, COUNT(*), SUM(ok), AVG(latency_ms), \
             MAX(latency_ms), MAX(ts) FROM health_samples WHERE ts >= ?1 \
             GROUP BY host, upstream ORDER BY host, upstream",
        ) {
            if let Ok(rows) = stmt.query_map([since], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<f64>>(4)?,
                    r.get::<_, Option<f64>>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            }) {
                for (host, upstream, samples, ok_count, avg, max, last_ts) in
                    rows.filter_map(Result::ok)
                {
                    let loss = if samples > 0 {
                        round3((samples - ok_count) as f64 / samples as f64 * 100.0)
                    } else {
                        0.0
                    };
                    // status terakhir
                    let last_ok: i64 = conn
                        .query_row(
                            "SELECT ok FROM health_samples WHERE host=?1 AND upstream=?2 \
                             ORDER BY ts DESC LIMIT 1",
                            params![host, upstream],
                            |r| r.get(0),
                        )
                        .unwrap_or(0);
                    upstreams.push(json!({
                        "host": host, "upstream": upstream, "samples": samples,
                        "ok": ok_count, "loss_percent": loss,
                        "avg_latency_ms": avg.map(round3),
                        "max_latency_ms": max.map(round3),
                        "last_ts": last_ts, "last_time_wib": bucket_wib(last_ts),
                        "last_ok": last_ok == 1,
                    }));
                }
            }
        }
        // seri per jam (avg latency + loss) semua upstream
        let mut series: Vec<Value> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT (ts/3600)*3600 AS bucket, COUNT(*), SUM(ok), AVG(latency_ms) \
             FROM health_samples WHERE ts >= ?1 GROUP BY bucket ORDER BY bucket",
        ) {
            if let Ok(rows) = stmt.query_map([since], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<f64>>(3)?,
                ))
            }) {
                for (bucket, samples, ok_count, avg) in rows.filter_map(Result::ok) {
                    series.push(json!({
                        "bucket": bucket, "time_wib": bucket_wib(bucket),
                        "samples": samples,
                        "loss_percent": if samples > 0 {
                            round3((samples - ok_count) as f64 / samples as f64 * 100.0)
                        } else { 0.0 },
                        "avg_latency_ms": avg.map(round3),
                    }));
                }
            }
        }
        json!({"hours": hours, "upstreams": upstreams, "series": series})
    }
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

fn bucket_wib(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0)
        .map(|dt| {
            dt.with_timezone(&wib())
                .format("%Y-%m-%d %H:%M WIB")
                .to_string()
        })
        .unwrap_or_default()
}

fn query_rows(
    conn: &Connection,
    sql: &str,
    since: i64,
    host_filter: &str,
) -> Vec<(String, i64, i64, i64, i64)> {
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let map_row = |r: &rusqlite::Row| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
        ))
    };
    if host_filter.is_empty() {
        stmt.query_map([since], map_row)
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    } else {
        stmt.query_map(params![since, host_filter], map_row)
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }
}

fn status_class(status: i64) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

fn record_event(tx: &rusqlite::Transaction, ev: &AccessEvent) {
    let class = status_class(ev.status);
    for (table, bucket) in [
        ("rollup_minute", ev.ts - ev.ts.rem_euclid(60)),
        ("rollup_hour", ev.ts - ev.ts.rem_euclid(3600)),
        ("rollup_day", ev.ts - ev.ts.rem_euclid(86400)),
    ] {
        let _ = tx.execute(
            &format!(
                "INSERT INTO {table}(bucket, host, status_class, requests, bytes) \
                 VALUES(?, ?, ?, 1, ?) ON CONFLICT(bucket, host, status_class) \
                 DO UPDATE SET requests = requests + 1, bytes = bytes + excluded.bytes"
            ),
            params![bucket, ev.host, class, ev.bytes],
        );
    }
    let hour = ev.ts - ev.ts.rem_euclid(3600);
    // URI tanpa query string (privasi + kardinalitas), cap panjang
    let uri_path: String = ev
        .uri
        .split('?')
        .next()
        .unwrap_or("/")
        .chars()
        .take(200)
        .collect();
    for (kind, value) in [("ip", ev.ip.as_str()), ("uri", uri_path.as_str())] {
        if value.is_empty() {
            continue;
        }
        let _ = tx.execute(
            "INSERT INTO top_hour(bucket, kind, host, value, requests, bytes) \
             VALUES(?, ?, ?, ?, 1, ?) ON CONFLICT(bucket, kind, host, value) \
             DO UPDATE SET requests = requests + 1, bytes = bytes + excluded.bytes",
            params![hour, kind, ev.host, value, ev.bytes],
        );
    }
}

fn prune(tx: &rusqlite::Transaction) {
    let now = chrono::Utc::now().timestamp();
    let _ = tx.execute(
        "DELETE FROM rollup_minute WHERE bucket < ?",
        [now - 7 * 86400],
    );
    let _ = tx.execute(
        "DELETE FROM rollup_hour WHERE bucket < ?",
        [now - 90 * 86400],
    );
    let _ = tx.execute(
        "DELETE FROM rollup_day WHERE bucket < ?",
        [now - 400 * 86400],
    );
    let _ = tx.execute("DELETE FROM top_hour WHERE bucket < ?", [now - 30 * 86400]);
    let _ = tx.execute(
        "DELETE FROM health_samples WHERE ts < ?",
        [now - 30 * 86400],
    );
}

fn prune_archives(log_path: &Path, keep: usize) {
    let Some(dir) = log_path.parent() else { return };
    let prefix = format!(
        "{}.",
        log_path.file_name().unwrap_or_default().to_string_lossy()
    );
    let mut archives: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .map(|n| {
                            let n = n.to_string_lossy();
                            n.starts_with(&prefix) && n.ends_with(".gz")
                        })
                        .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    archives.sort();
    while archives.len() > keep {
        let old = archives.remove(0);
        let _ = std::fs::remove_file(old);
    }
}

/// Parse satu baris access log.
/// 1) Format ts_access tab-separated (dirender dashboard).
/// 2) Combined log format nginx lama (host tidak diketahui -> "").
pub fn parse_access_line(line: &str) -> Option<AccessEvent> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.is_empty() {
        return None;
    }
    if line.contains('\t') {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 7 {
            let ts = parse_time(f[1])?.timestamp();
            return Some(AccessEvent {
                ts,
                ip: f[0].trim().chars().take(64).collect(),
                host: f[2].trim().to_lowercase().chars().take(253).collect(),
                method: f[3].trim().chars().take(16).collect(),
                uri: f[4].trim().chars().take(500).collect(),
                status: f[5].trim().parse().unwrap_or(0),
                bytes: f[6].trim().parse().unwrap_or(0),
            });
        }
        return None;
    }
    // combined: IP - user [10/Oct/2000:13:55:36 +0700] "GET /x HTTP/1.1" 200 1234 "..." "..."
    let ip = line.split_whitespace().next()?.to_string();
    let lb = line.find('[')?;
    let rb = line.find(']')?;
    let ts = parse_time(&line[lb + 1..rb])?.timestamp();
    let q1 = line[rb..].find('"')? + rb;
    let q2 = line[q1 + 1..].find('"')? + q1 + 1;
    let request = &line[q1 + 1..q2];
    let mut parts = request.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let uri = parts.next().unwrap_or_default().chars().take(500).collect();
    let tail: Vec<&str> = line[q2 + 1..].split_whitespace().collect();
    let status: i64 = tail.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let bytes: i64 = tail.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Some(AccessEvent {
        ts,
        ip: ip.chars().take(64).collect(),
        host: String::new(),
        method: method.chars().take(16).collect(),
        uri,
        status,
        bytes,
    })
}

/// Probe TCP satu upstream; (ok, latency_ms).
/// Alamat berasal dari konfigurasi admin (fitur), timeout 2 dtk.
pub fn probe_tcp(upstream: &str) -> (bool, Option<f64>) {
    use std::net::ToSocketAddrs;
    let start = std::time::Instant::now();
    let addr = match upstream.to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => return (false, None),
    };
    match std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)) {
        Ok(_) => (true, Some(start.elapsed().as_secs_f64() * 1000.0)),
        Err(_) => (false, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ts-analytics-{}", token_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_ts_access_and_combined() {
        let ev = parse_access_line(
            "203.0.113.9\t2026-12-18T09:15:00+07:00\tApp.ID\tGET\t/api/x?token=rahasia\t200\t1234\t0.012",
        )
        .unwrap();
        assert_eq!(ev.host, "app.id");
        assert_eq!(ev.status, 200);
        assert_eq!(ev.bytes, 1234);
        // 09:15 WIB = 02:15 UTC
        assert_eq!(
            chrono::DateTime::from_timestamp(ev.ts, 0)
                .unwrap()
                .format("%H:%M")
                .to_string(),
            "02:15"
        );
        let ev2 = parse_access_line(
            "198.51.100.2 - - [18/Dec/2026:09:15:00 +0700] \"POST /login HTTP/1.1\" 403 512 \"-\" \"curl/8\"",
        )
        .unwrap();
        assert_eq!(ev2.method, "POST");
        assert_eq!(ev2.status, 403);
        assert!(parse_access_line("sampah tanpa format").is_none());
        assert!(parse_access_line("").is_none());
    }

    #[test]
    fn ingest_idempotent_rollup_and_rotation() {
        let dir = temp_dir();
        let log = dir.join("access.log");
        let now = chrono::Utc::now().with_timezone(&wib());
        let stamp = now.format("%Y-%m-%dT%H:%M:%S+07:00");
        let mut content = String::new();
        for i in 0..5 {
            content += &format!(
                "203.0.113.{i}\t{stamp}\tapp.id\tGET\t/halaman\t200\t1000\t0.01\n"
            );
        }
        content += &format!(
            "198.51.100.9\t{stamp}\tapp.id\tPOST\t/login\t500\t200\t0.02\n"
        );
        content += "baris rusak\n";
        std::fs::write(&log, &content).unwrap();
        let analytics = Analytics::new(&dir);
        let r1 = analytics.ingest(&log);
        assert_eq!(r1["ingested"], 6);
        assert_eq!(r1["skipped"], 1);
        // idempoten: ingest ulang tanpa data baru = 0
        let r2 = analytics.ingest(&log);
        assert_eq!(r2["ingested"], 0);
        let summary = analytics.summary(24, "");
        assert_eq!(summary["total_requests"], 6);
        assert_eq!(summary["total_bytes"], 5200);
        assert_eq!(summary["per_host"][0]["host"], "app.id");
        assert_eq!(summary["per_host"][0]["errors_5xx"], 1);
        assert_eq!(summary["top_uris"][0]["value"], "/halaman");
        // baris belum lengkap tidak dikonsumsi, lalu dilengkapi
        let mut fh = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        write!(fh, "203.0.113.9\t{stamp}\tapp.id\tGET\t/baru\t200\t10\t0.01").unwrap();
        drop(fh);
        assert_eq!(analytics.ingest(&log)["ingested"], 0);
        let mut fh = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        writeln!(fh).unwrap();
        drop(fh);
        assert_eq!(analytics.ingest(&log)["ingested"], 1);
        // rotasi paksa: arsip gz, file kosong, offset reset, ingest lagi 0
        let rot = analytics.rotate_access_log(&log, true);
        assert_eq!(rot["rotated"], true);
        assert_eq!(log.metadata().unwrap().len(), 0);
        assert_eq!(analytics.ingest(&log)["ingested"], 0);
        let archives: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".gz"))
            .collect();
        assert_eq!(archives.len(), 1);
        // db 0600
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("analytics.db"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn health_record_and_summary() {
        let dir = temp_dir();
        let analytics = Analytics::new(&dir);
        analytics.record_health("app.id", "10.0.0.1:3000", true, Some(12.5));
        analytics.record_health("app.id", "10.0.0.1:3000", false, None);
        let s = analytics.health_summary(24);
        assert_eq!(s["upstreams"][0]["samples"], 2);
        assert_eq!(s["upstreams"][0]["loss_percent"], 50.0);
        assert_eq!(s["upstreams"][0]["last_ok"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
