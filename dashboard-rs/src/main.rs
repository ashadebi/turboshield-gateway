//! TurboShield Gateway — dashboard backend (Rust/axum).
//! Pengganti dashboard Python/FastAPI: kontrak /api/*, cookie, CSRF,
//! format file data, dan skema threats.db sama persis, sehingga
//! frontend static lama jalan tanpa diubah dan admin existing tetap
//! bisa login dengan password yang sama.

mod analytics;
mod docker;
mod features;
mod features_api;
mod proxy;
mod threats;
mod util;

use axum::{
    body::Body,
    extract::{ConnectInfo, Form, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use threats::ThreatStore;
use util::*;

// CSP ketat tanpa 'unsafe-inline'/'unsafe-eval' (2 Jan 2027): JS/CSS
// dieksternalisasi ke /assets, handler inline jadi delegasi
// csp-helpers.js, gaya dinamis via CSSOM. media-src/worker-src blob:
// untuk MSE hls.js/dash.js (TV). Nilai sama persis dengan
// frontend/security-headers.conf.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self' data:; img-src 'self' data:; media-src 'self' blob:; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

#[derive(Clone, Default)]
struct WorkerState {
    started: Option<String>,
    last_run: Option<String>,
    last_error: Option<String>,
    last_sync: Option<Value>,
    last_rotation: Option<Value>,
}

impl WorkerState {
    fn to_json(&self) -> Value {
        json!({
            "started": self.started,
            "last_run": self.last_run,
            "last_error": self.last_error,
            "last_sync": self.last_sync,
            "last_rotation": self.last_rotation,
        })
    }
}

#[derive(Clone)]
struct AppState {
    cfg: Config,
    store: Arc<ThreatStore>,
    analytics: Arc<analytics::Analytics>,
    proxy: Arc<proxy::Proxy>,
    worker: Arc<Mutex<WorkerState>>,
    alert_sent: Arc<Mutex<VecDeque<f64>>>,
}

impl AppState {
    fn docker(&self) -> docker::Docker {
        docker::Docker::new(&self.cfg.docker_sock)
    }
    fn waf_status(&self) -> Value {
        let (state, health) = self.docker().status(&self.cfg.waf_container);
        // Python: docker inspect gagal -> state dari stdout kosong/unknown;
        // container tidak ada di Rust -> "not_installed" (lebih jujur).
        json!({"state": state, "health": health})
    }
    fn waf_reload(&self) -> (bool, String) {
        self.proxy.waf_reload()
    }
    fn waf_test_config(&self) -> (bool, String) {
        self.proxy.waf_test_config()
    }
}

// ---------------- Helper request ----------------

fn cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(raw) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in raw.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

fn client_ip(headers: &HeaderMap, addr: Option<SocketAddr>) -> String {
    if std::env::var("TS_TRUST_XFF").as_deref() == Ok("1") {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            // Ambil entri TERAKHIR: itu yang ditambahkan proxy tepercaya
            // terdekat. Entri pertama dikendalikan klien — memakainya
            // membuat rotasi XFF membypass login backoff sepenuhnya
            // (terbukti di audit). Hanya aktifkan TS_TRUST_XFF bila
            // dashboard hanya terjangkau lewat satu proxy tepercaya.
            if let Some(last) = xff.rsplit(',').next() {
                let last = last.trim();
                if last.parse::<std::net::IpAddr>().is_ok() {
                    return last.to_string();
                }
            }
        }
    }
    addr.map(|a| a.ip().to_string()).unwrap_or_default()
}

/// Batas konkurensi operasi hash password (login/setup/ganti password).
/// PBKDF2 200k ~85 ms CPU dan sebelumnya jalan di worker async: burst
/// paralel menebak melewati backoff sekaligus menyumbat runtime.
fn auth_permit() -> Option<tokio::sync::OwnedSemaphorePermit> {
    static SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SEM.get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .ok()
}

fn cookie_secure(headers: &HeaderMap) -> bool {
    if std::env::var("TS_COOKIE_SECURE").as_deref() == Ok("1") {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_lowercase() == "https")
        .unwrap_or(false)
}

fn err(status: StatusCode, detail: &str) -> Response {
    (status, Json(json!({"detail": detail}))).into_response()
}

fn require_auth(state: &AppState, headers: &HeaderMap) -> Result<String, Response> {
    let jar = cookies(headers);
    match valid_session(&state.cfg, jar.get("ts_session").map(String::as_str)) {
        Some(email) => Ok(email),
        None => Err(err(StatusCode::UNAUTHORIZED, "unauthorized")),
    }
}

fn set_cookie_header(name: &str, value: &str, max_age: i64, http_only: bool, secure: bool) -> String {
    let mut s = format!("{name}={value}; Path=/; Max-Age={max_age}; SameSite=Lax");
    if http_only {
        s += "; HttpOnly";
    }
    if secure {
        s += "; Secure";
    }
    s
}

// ---------------- Middleware: CSRF + security headers ----------------

fn csrf_ok(state: &AppState, req: &Request) -> bool {
    let token = req
        .headers()
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if token.is_empty() {
        return false;
    }
    let path = req.uri().path();
    let jar = cookies(req.headers());
    if path == "/api/login" || path == "/api/setup" {
        return ct_eq(token, jar.get("ts_csrf").map(String::as_str).unwrap_or_default());
    }
    let sessions = load_sessions(&state.cfg);
    let rec = sessions.get(&sess_key(
        jar.get("ts_session").map(String::as_str).unwrap_or_default(),
    ));
    match rec {
        None => true, // belum login -> require_auth yang 401
        Some(rec) => {
            let ts = rec["ts"].as_f64().unwrap_or(0.0);
            if now_unix_f64() - ts > 86400.0 {
                return true;
            }
            let csrf = rec["csrf"].as_str().unwrap_or_default();
            !csrf.is_empty() && ct_eq(token, csrf)
        }
    }
}

async fn security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let is_post_api = req.method() == axum::http::Method::POST && path.starts_with("/api/");
    let has_csrf_cookie = cookies(req.headers()).contains_key("ts_csrf");
    let secure = cookie_secure(req.headers());
    if is_post_api && !csrf_ok(&state, &req) {
        let mut resp = err(StatusCode::FORBIDDEN, "csrf token tidak valid");
        add_security_headers(&mut resp, has_csrf_cookie, secure, &path);
        return resp;
    }
    let mut resp = next.run(req).await;
    add_security_headers(&mut resp, has_csrf_cookie, secure, &path);
    resp
}

fn add_security_headers(resp: &mut Response, has_csrf_cookie: bool, secure: bool, path: &str) {
    let h = resp.headers_mut();
    // handler TV memasang CSP sandbox sendiri untuk konten upstream
    if !h.contains_key("content-security-policy") {
        h.insert("content-security-policy", CSP.parse().unwrap());
    }
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
    h.insert(
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()".parse().unwrap(),
    );
    if secure {
        h.insert(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains".parse().unwrap(),
        );
    }
    // Halaman login/dashboard dan API admin tidak boleh masuk cache
    // browser/proxy bersama. Media TV dikecualikan (player HLS).
    if path == "/" || path == "/tv" || (path.starts_with("/api/") && !path.starts_with("/api/tv/")) {
        h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
    if !has_csrf_cookie {
        let cookie = set_cookie_header("ts_csrf", &token_urlsafe(24), 86400, false, secure);
        h.append(header::SET_COOKIE, cookie.parse().unwrap());
    }
}

// ---------------- System health (pengganti psutil) ----------------

fn cpu_times() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let line = stat.lines().next()?;
    let parts: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|p| p.parse().ok())
        .collect();
    if parts.len() < 5 {
        return None;
    }
    let idle = parts[3] + parts[4];
    let total: u64 = parts.iter().sum();
    Some((idle, total))
}

fn system_health() -> Value {
    // cpu_percent interval 0.3 dtk seperti psutil
    let cpu = {
        let a = cpu_times();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let b = cpu_times();
        match (a, b) {
            (Some((idle_a, total_a)), Some((idle_b, total_b))) if total_b > total_a => {
                let total_d = (total_b - total_a) as f64;
                let idle_d = (idle_b - idle_a) as f64;
                ((1.0 - idle_d / total_d) * 1000.0).round() / 10.0
            }
            _ => 0.0,
        }
    };
    let (mut mem_total_kb, mut mem_avail_kb) = (0u64, 0u64);
    if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(v) = line.strip_prefix("MemTotal:") {
                mem_total_kb = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
            if let Some(v) = line.strip_prefix("MemAvailable:") {
                mem_avail_kb = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
            }
        }
    }
    let mem_used = mem_total_kb.saturating_sub(mem_avail_kb);
    let mem_percent = if mem_total_kb > 0 {
        (mem_used as f64 / mem_total_kb as f64 * 1000.0).round() / 10.0
    } else {
        0.0
    };
    let (disk_percent, disk_free_gb, disk_total_gb) = disk_usage("/");
    let temp = read_temp();
    let boot = boot_time_str();
    json!({
        "cpu_percent": cpu,
        "mem_percent": mem_percent,
        "mem_used_gb": round2(mem_used as f64 * 1024.0 / 1e9),
        "mem_total_gb": round2(mem_total_kb as f64 * 1024.0 / 1e9),
        "disk_percent": disk_percent,
        "disk_free_gb": disk_free_gb,
        "disk_total_gb": disk_total_gb,
        "temp_c": temp,
        "boot": boot,
    })
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn disk_usage(path: &str) -> (f64, f64, f64) {
    unsafe {
        let c_path = std::ffi::CString::new(path).unwrap();
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c_path.as_ptr(), &mut stat) != 0 {
            return (0.0, 0.0, 0.0);
        }
        let total = stat.f_blocks as f64 * stat.f_frsize as f64;
        let free = stat.f_bavail as f64 * stat.f_frsize as f64;
        let used = total - stat.f_bfree as f64 * stat.f_frsize as f64;
        let percent = if total > 0.0 {
            (used / total * 1000.0).round() / 10.0
        } else {
            0.0
        };
        (
            percent,
            (free / 1e9 * 10.0).round() / 10.0,
            (total / 1e9 * 10.0).round() / 10.0,
        )
    }
}

fn read_temp() -> Value {
    for i in 0..8 {
        let p = format!("/sys/class/thermal/thermal_zone{i}/temp");
        if let Ok(txt) = std::fs::read_to_string(&p) {
            if let Ok(milli) = txt.trim().parse::<f64>() {
                return json!((milli / 100.0).round() / 10.0);
            }
        }
    }
    Value::Null
}

fn boot_time_str() -> String {
    if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
        for line in stat.lines() {
            if let Some(v) = line.strip_prefix("btime ") {
                if let Ok(ts) = v.trim().parse::<i64>() {
                    if let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(ts) {
                        // Container TZ=Asia/Jakarta; tampilkan WIB.
                        return fmt_wib(dt, "%Y-%m-%d %H:%M");
                    }
                }
            }
        }
    }
    String::new()
}

// ---------------- Alert Telegram + worker ----------------

async fn maybe_alert_threats(state: &AppState) {
    let tg = state.proxy.load_ai()["telegram"].clone();
    let token = tg["token"].as_str().unwrap_or_default().to_string();
    let chat_id = tg["chat_id"].as_str().unwrap_or_default().to_string();
    if token.is_empty() || chat_id.is_empty() {
        return;
    }
    if !tg["notify_attacks"].as_bool().unwrap_or(true) {
        return;
    }
    let threshold = tg["attack_threshold"].as_i64().unwrap_or(5);
    let cooldown = tg["alert_cooldown_minutes"].as_i64().unwrap_or(15);
    state.store.sync_from_audit_log(&state.cfg.audit_log);
    let mut seen: Vec<(String, String)> = Vec::new();
    for event in state
        .store
        .query_threats(100, 0, None, None, None, None, None)
    {
        let ip = event["ip"].as_str().unwrap_or_default().to_string();
        if ip.is_empty() {
            continue;
        }
        let cats: Vec<String> = event["categories"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_else(|| vec!["anomaly".to_string()]);
        for cat in cats {
            let key = (ip.clone(), cat.clone());
            if seen.contains(&key) {
                continue;
            }
            seen.push(key);
            if !state
                .store
                .should_alert(&ip, &cat, threshold, 10, cooldown)
            {
                continue;
            }
            // batas global: maks 20 alert / 10 menit
            {
                let mut sent = state.alert_sent.lock().unwrap();
                let now = now_unix_f64();
                while sent.front().map(|t| now - t > 600.0).unwrap_or(false) {
                    sent.pop_front();
                }
                if sent.len() >= 20 {
                    audit_admin(
                        &state.cfg,
                        "telegram_alert_capped",
                        "",
                        &format!("cap global tercapai, alert {ip}/{cat} ditahan"),
                        "",
                    );
                    return;
                }
            }
            let count = event["count"].as_i64().unwrap_or(1);
            let wib_now = fmt_wib(now_utc(), "%Y-%m-%d %H:%M WIB");
            let uri = event["uri"].as_str().unwrap_or("-");
            let uri = uri.split('?').next().unwrap_or("-");
            let text = format!(
                "🛡️ TurboShield Alert\nIP: {ip}\nSerangan: {count}x ({cat})\nURI terakhir: {uri}\nWaktu: {wib_now}"
            );
            let (ok, _) = proxy::send_telegram(&token, &chat_id, &text).await;
            if ok {
                state.alert_sent.lock().unwrap().push_back(now_unix_f64());
                state.store.record_alert(&ip, &cat);
            }
        }
    }
}

async fn worker_loop(state: AppState) {
    {
        let mut w = state.worker.lock().unwrap();
        w.started = Some(now_iso());
    }
    let mut last_prune = 0.0f64;
    let mut last_health_probe = 0.0f64;
    let mut last_schedule_sig: Option<String> = None;
    loop {
        let sync = state.store.sync_from_audit_log(&state.cfg.audit_log);
        {
            let mut w = state.worker.lock().unwrap();
            w.last_sync = Some(sync);
        }
        maybe_alert_threats(&state).await;
        let rot = state.store.rotate_audit_log(&state.cfg.audit_log, false);
        if rot["rotated"].as_bool().unwrap_or(false) {
            audit_admin(&state.cfg, "audit_log_rotated", "", &rot.to_string(), "");
            state.worker.lock().unwrap().last_rotation = Some(rot);
        }
        if now_unix_f64() - last_prune > 86400.0 {
            let pruned = state.store.prune_old();
            last_prune = now_unix_f64();
            if pruned["threats"].as_i64().unwrap_or(0) > 0
                || pruned["events"].as_i64().unwrap_or(0) > 0
                || pruned["alerts"].as_i64().unwrap_or(0) > 0
            {
                audit_admin(
                    &state.cfg,
                    "threat_retention_prune",
                    "",
                    &pruned.to_string(),
                    "",
                );
            }
        }
        // Fitur OPNsense #2: ingest access log + rotasi cap ukuran
        {
            let log_path = analytics::access_log_path(&state.cfg);
            let _ = state.analytics.ingest(&log_path);
            let rot = state.analytics.rotate_access_log(&log_path, false);
            if rot["rotated"].as_bool().unwrap_or(false) {
                audit_admin(&state.cfg, "access_log_rotated", "", &rot.to_string(), "");
            }
        }
        // Fitur #1: refresh URL-table feed yang jatuh tempo
        {
            let due: Vec<String> = {
                let data = features::load_aliases(&state.cfg);
                let now = now_unix_f64();
                data["aliases"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter(|a| {
                                a["kind"].as_str() == Some("urltable")
                                    && a["enabled"].as_bool().unwrap_or(true)
                            })
                            .filter(|a| {
                                let updated = a["feed_updated"]
                                    .as_str()
                                    .and_then(parse_time)
                                    .map(|dt| dt.unix_timestamp() as f64)
                                    .unwrap_or(0.0);
                                let interval =
                                    a["refresh_hours"].as_i64().unwrap_or(12).clamp(1, 168)
                                        as f64
                                        * 3600.0;
                                now - updated >= interval
                            })
                            .filter_map(|a| a["name"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            for name in due {
                match features_api::refresh_alias_feed(&state, &name).await {
                    Ok(result) => audit_admin(
                        &state.cfg,
                        "alias_feed_refreshed_worker",
                        "",
                        &format!("alias={name} count={}", result["feed_count"]),
                        "",
                    ),
                    Err(msg) => audit_admin(
                        &state.cfg,
                        "alias_feed_refresh_failed",
                        "",
                        &format!("alias={name} error={}", tail(&msg, 200)),
                        "",
                    ),
                }
            }
        }
        // Fitur #5: transisi jadwal WIB -> render ulang + reload.
        // Putaran pertama: render hanya bila ada jadwal aktif
        // (config di disk mungkin belum mencerminkannya).
        {
            let sig = features::schedule_signature(&state.cfg);
            let changed = match &last_schedule_sig {
                None => !sig.is_empty(),
                Some(prev) => *prev != sig,
            };
            if changed {
                let domains: Vec<String> = state
                    .proxy
                    .load_hosts()
                    .iter()
                    .filter_map(|h| h["domain"].as_str().map(String::from))
                    .collect();
                let _guard = features::lock();
                let snap = features_api::snapshot_files(&state, &domains);
                match features_api::apply_hosts(&state, &domains) {
                    Ok(msg) => audit_admin(
                        &state.cfg,
                        "schedule_transition_applied",
                        "",
                        &format!("signature={sig} {msg}"),
                        "",
                    ),
                    Err(msg) => {
                        features_api::restore_files(&snap);
                        audit_admin(
                            &state.cfg,
                            "schedule_transition_rejected",
                            "",
                            &format!("signature={sig} nginx -t: {}", tail(&msg, 200)),
                            "",
                        );
                    }
                }
            }
            last_schedule_sig = Some(sig);
        }
        // Fitur #5: probe health/quality upstream tiap 5 menit
        if now_unix_f64() - last_health_probe >= 300.0 {
            last_health_probe = now_unix_f64();
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                features_api::probe_all_upstreams(&st)
            })
            .await;
        }
        {
            let mut w = state.worker.lock().unwrap();
            w.last_run = Some(now_iso());
            w.last_error = None;
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}

// ---------------- Routes: root & statis ----------------

fn static_file(state: &AppState, name: &str) -> Response {
    let path = state.cfg.static_dir.join(name);
    match std::fs::read_to_string(&path) {
        Ok(txt) => Html(txt).into_response(),
        Err(_) => err(StatusCode::NOT_FOUND, "static file tidak ditemukan"),
    }
}

async fn root(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    if host == "tv.teelee.my.id" {
        if let Err(resp) = tv_guard(&state.cfg, &headers, None) {
            return resp;
        }
        return static_file(&state, "tv.html");
    }
    if !admin_exists(&state.cfg) {
        return static_file(&state, "setup.html");
    }
    let jar = cookies(&headers);
    if valid_session(&state.cfg, jar.get("ts_session").map(String::as_str)).is_some() {
        return static_file(&state, "dashboard.html");
    }
    static_file(&state, "login.html")
}

async fn assets(
    State(state): State<AppState>,
    AxumPath(path): AxumPath<String>,
) -> Response {
    // Audit keamanan: tolak traversal & path absolut, verifikasi kanonik
    // tetap di bawah direktori assets.
    let assets_dir = state.cfg.static_dir.join("assets");
    let rel = std::path::Path::new(&path);
    if rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::RootDir
            )
        })
    {
        return err(StatusCode::NOT_FOUND, "not found");
    }
    let file = assets_dir.join(rel);
    if let (Ok(canon_file), Ok(canon_dir)) =
        (file.canonicalize(), assets_dir.canonicalize())
    {
        if !canon_file.starts_with(&canon_dir) {
            return err(StatusCode::NOT_FOUND, "not found");
        }
    }
    match std::fs::read(&file) {
        Ok(bytes) => {
            let ctype = match path.rsplit('.').next().unwrap_or_default() {
                "png" => "image/png",
                "jpg" | "jpeg" => "image/jpeg",
                "svg" => "image/svg+xml",
                "ico" => "image/x-icon",
                "webp" => "image/webp",
                "gif" => "image/gif",
                "js" => "text/javascript; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "woff2" => "font/woff2",
                _ => "application/octet-stream",
            };
            Response::builder()
                .header(header::CONTENT_TYPE, ctype)
                .body(Body::from(bytes))
                .unwrap()
        }
        Err(_) => err(StatusCode::NOT_FOUND, "not found"),
    }
}

// ---------------- Routes: auth ----------------

#[derive(Deserialize)]
struct SetupForm {
    email: String,
    #[serde(default)]
    #[allow(dead_code)]
    confirm: String,
}

async fn api_setup(State(state): State<AppState>, Form(form): Form<SetupForm>) -> Response {
    if admin_exists(&state.cfg) {
        return err(StatusCode::BAD_REQUEST, "Setup sudah pernah dilakukan.");
    }
    if !proxy::valid_email(&form.email) {
        return err(StatusCode::BAD_REQUEST, "Email tidak valid.");
    }
    let Some(_permit) = auth_permit() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "Terlalu banyak percobaan. Coba lagi sebentar.");
    };
    let pw = token_urlsafe(18);
    let cfg = state.cfg.clone();
    let email = form.email.clone();
    let pw2 = pw.clone();
    let created = tokio::task::spawn_blocking(move || save_admin_if_absent(&cfg, &email, &pw2))
        .await
        .unwrap_or(false);
    if !created {
        return err(StatusCode::BAD_REQUEST, "Setup sudah pernah dilakukan.");
    }
    audit_admin(
        &state.cfg,
        "setup_admin",
        "",
        &format!("email={}", form.email),
        &form.email,
    );
    let mut tg_sent = false;
    let tg = state.proxy.load_ai()["telegram"].clone();
    let (token, chat_id) = (
        tg["token"].as_str().unwrap_or_default(),
        tg["chat_id"].as_str().unwrap_or_default(),
    );
    if !token.is_empty() && !chat_id.is_empty() && tg["notify_setup"].as_bool().unwrap_or(true) {
        let (ok, _) = proxy::send_telegram(
            token,
            chat_id,
            &format!(
                "🛡️ TurboShield Gateway\nAkun admin dibuat.\nEmail: {}\nPassword: {pw}\n\nSimpan baik-baik & hapus pesan ini setelah dicatat.",
                form.email
            ),
        )
        .await;
        tg_sent = ok;
    }
    Json(json!({
        "status": "ok", "email": form.email, "password": pw,
        "telegram_sent": tg_sent,
        "note": "Simpan password ini — hanya ditampilkan sekali.",
    }))
    .into_response()
}

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    password: String,
}

async fn api_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<LoginForm>,
) -> Response {
    let admin = match load_admin(&state.cfg) {
        Some(a) => a,
        None => return err(StatusCode::BAD_REQUEST, "Belum setup."),
    };
    let ip = client_ip(&headers, Some(addr));
    let wait = login_blocked(&state.cfg, &ip, &form.email);
    if wait > 0 {
        // tidak diaudit per-request: endpoint tanpa auth, audit per
        // request = vektor disk-fill. Kegagalan yang memicu blokir
        // sudah tercatat sebagai login_failed.
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Terlalu banyak percobaan gagal. Coba lagi dalam {wait} detik."),
        );
    }
    let Some(_permit) = auth_permit() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "Terlalu banyak percobaan. Coba lagi sebentar.");
    };
    // cek ulang setelah dapat permit: burst paralel tidak semuanya
    // lolos gerbang backoff sebelum kegagalan pertama tercatat
    let wait = login_blocked(&state.cfg, &ip, &form.email);
    if wait > 0 {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Terlalu banyak percobaan gagal. Coba lagi dalam {wait} detik."),
        );
    }
    let admin_email = admin["email"].as_str().unwrap_or_default().to_string();
    let salt = admin["salt"].as_str().unwrap_or_default().to_string();
    let expected = admin["hash"].as_str().unwrap_or_default().to_string();
    // hash selalu dihitung (hindari timing enumeration email), di
    // thread blocking agar tidak menyumbat worker async
    let pw = form.password.clone();
    let computed = tokio::task::spawn_blocking(move || hash_password(&pw, &salt))
        .await
        .unwrap_or_default();
    if form.email.trim().to_lowercase() != admin_email.to_lowercase()
        || !ct_eq(&computed, &expected)
    {
        login_failed(&state.cfg, &ip, &form.email);
        audit_admin(&state.cfg, "login_failed", &ip, "", &form.email);
        return err(StatusCode::UNAUTHORIZED, "Email atau password salah.");
    }
    login_succeeded(&state.cfg, &ip, &form.email);
    let (tok, csrf) = new_session(&state.cfg, &admin_email);
    audit_admin(&state.cfg, "login_success", &ip, "", &admin_email);
    let mut resp = Json(json!({"status": "ok", "csrf_token": csrf})).into_response();
    let cookie = set_cookie_header("ts_session", &tok, 86400, true, cookie_secure(&headers));
    resp.headers_mut()
        .append(header::SET_COOKIE, cookie.parse().unwrap());
    resp
}

#[derive(Deserialize)]
struct PasswordForm {
    current_password: String,
    new_password: String,
}

async fn api_change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<PasswordForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let ip = client_ip(&headers, Some(addr));
    // tebakan password saat ini memakai backoff yang sama dengan login
    // (sebelumnya tanpa batas: sesi curian bisa menebak tanpa henti)
    let wait = login_blocked(&state.cfg, &ip, &email);
    if wait > 0 {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Terlalu banyak percobaan gagal. Coba lagi dalam {wait} detik."),
        );
    }
    let Some(_permit) = auth_permit() else {
        return err(StatusCode::TOO_MANY_REQUESTS, "Terlalu banyak percobaan. Coba lagi sebentar.");
    };
    let admin = load_admin(&state.cfg).unwrap_or(json!({}));
    let salt = admin["salt"].as_str().unwrap_or_default().to_string();
    let expected = admin["hash"].as_str().unwrap_or_default().to_string();
    let cur = form.current_password.clone();
    let computed = tokio::task::spawn_blocking(move || hash_password(&cur, &salt))
        .await
        .unwrap_or_default();
    if !ct_eq(&computed, &expected) {
        login_failed(&state.cfg, &ip, &email);
        audit_admin(&state.cfg, "password_change_failed", &ip, "", &email);
        return err(StatusCode::UNAUTHORIZED, "Password saat ini salah.");
    }
    login_succeeded(&state.cfg, &ip, &email);
    if form.new_password.chars().count() < 12 {
        return err(StatusCode::BAD_REQUEST, "Password baru minimal 12 karakter.");
    }
    if form.new_password == form.current_password {
        return err(
            StatusCode::BAD_REQUEST,
            "Password baru tidak boleh sama dengan yang lama.",
        );
    }
    {
        let cfg = state.cfg.clone();
        let admin_email = admin["email"].as_str().unwrap_or_default().to_string();
        let new_pw = form.new_password.clone();
        let _ = tokio::task::spawn_blocking(move || save_admin(&cfg, &admin_email, &new_pw)).await;
    }
    let jar = cookies(&headers);
    let keep = sess_key(jar.get("ts_session").map(String::as_str).unwrap_or_default());
    retain_only_session(&state.cfg, &keep);
    audit_admin(&state.cfg, "password_changed", &ip, "sesi lain dicabut", &email);
    Json(json!({"status": "ok"})).into_response()
}

async fn api_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let jar = cookies(&headers);
    remove_session(
        &state.cfg,
        jar.get("ts_session").map(String::as_str).unwrap_or_default(),
    );
    audit_admin(&state.cfg, "logout", &client_ip(&headers, Some(addr)), "", "");
    let mut resp = Json(json!({"status": "ok"})).into_response();
    resp.headers_mut().append(
        header::SET_COOKIE,
        "ts_session=; Path=/; Max-Age=0; SameSite=Lax; HttpOnly"
            .parse()
            .unwrap(),
    );
    resp
}

async fn api_csrf(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let jar = cookies(&headers);
    let tok = jar.get("ts_session").map(String::as_str).unwrap_or_default();
    match session_csrf(&state.cfg, tok) {
        Some(csrf) => Json(json!({"csrf_token": csrf})).into_response(),
        None => err(StatusCode::UNAUTHORIZED, "unauthorized"),
    }
}

// ---------------- Routes: data ----------------

async fn api_overview(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    state.store.sync_from_audit_log(&state.cfg.audit_log);
    let threats = state
        .store
        .query_threats(200, 0, None, None, None, None, None);
    let st = state.store.stats();
    let worker = state.worker.lock().unwrap().to_json();
    let result = json!({
        "health": system_health(),
        "waf": state.waf_status(),
        "threat_total": st["total"],
        "threat_distinct": st["distinct"],
        "threat_by_cat": st["by_category"],
        "threat_by_severity": st["by_severity"],
        "threat_24h": st["last_24h"],
        "threat_prev_24h": st["prev_24h"],
        "unique_ips_24h": st["unique_ips_24h"],
        "trend_24h": st["trend_24h"],
        "top_ips": st["top_ips"],
        "top_uris": st["top_uris"],
        "top_hosts": st["top_hosts"],
        "log_status": state.store.log_status(&state.cfg.audit_log),
        "worker": worker,
        "recent": threats.into_iter().take(20).collect::<Vec<_>>(),
        "admin_email": email,
    });
    maybe_alert_threats(&state).await;
    Json(result).into_response()
}

#[derive(Deserialize, Default)]
struct ThreatsQuery {
    #[serde(default)]
    category: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    since: String,
    #[serde(default)]
    until: String,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
    #[serde(default)]
    format: String,
}

fn opt_str(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

async fn api_threats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ThreatsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    state.store.sync_from_audit_log(&state.cfg.audit_log);
    let threats = state.store.query_threats(
        limit,
        offset,
        opt_str(&q.category),
        opt_str(&q.ip),
        opt_str(&q.q),
        opt_str(&q.since),
        opt_str(&q.until),
    );
    let counts = state.store.count_threats(
        opt_str(&q.category),
        opt_str(&q.ip),
        opt_str(&q.q),
        opt_str(&q.since),
        opt_str(&q.until),
    );
    maybe_alert_threats(&state).await;
    Json(json!({
        "threats": threats,
        "total": counts["rows"],
        "total_rows": counts["rows"],
        "total_events": counts["events"],
        "limit": limit,
        "offset": offset,
    }))
    .into_response()
}

fn csv_safe(value: &Value) -> String {
    let text = match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{text}")
    } else {
        text
    }
}

fn csv_escape(text: &str) -> String {
    if text.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text.to_string()
    }
}

async fn api_threats_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ThreatsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    state.store.sync_from_audit_log(&state.cfg.audit_log);
    let mut rows: Vec<Value> = Vec::new();
    let mut offset = 0i64;
    while rows.len() < 5000 {
        let batch = state.store.query_threats(
            500,
            offset,
            opt_str(&q.category),
            opt_str(&q.ip),
            opt_str(&q.q),
            opt_str(&q.since),
            opt_str(&q.until),
        );
        if batch.is_empty() {
            break;
        }
        offset += batch.len() as i64;
        let n = batch.len();
        rows.extend(batch);
        if n < 500 {
            break;
        }
    }
    rows.truncate(5000);
    let stamp = fmt_wib(now_utc(), "%Y%m%d-%H%M");
    if q.format == "json" {
        let body = serde_json::to_string_pretty(&json!({
            "exported_at_wib": stamp, "count": rows.len(), "threats": rows,
        }))
        .unwrap_or_default();
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"turboshield-threats-{stamp}.json\""),
            )
            .body(Body::from(body))
            .unwrap();
    }
    let mut out = String::from(
        "waktu_wib,ip,method,host,uri,status,kategori,severity,jumlah,rule_ids,pesan\r\n",
    );
    for r in &rows {
        let join_arr = |v: &Value, sep: &str| {
            v.as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .collect::<Vec<_>>()
                        .join(sep)
                })
                .unwrap_or_default()
        };
        let fields = [
            csv_safe(&r["time_wib"]),
            csv_safe(&r["ip"]),
            csv_safe(&r["method"]),
            csv_safe(&r["host"]),
            csv_safe(&r["uri"]),
            csv_safe(&r["status"]),
            csv_safe(&json!(join_arr(&r["categories"], ","))),
            csv_safe(&r["severity"]),
            r["count"].as_i64().unwrap_or(1).to_string(),
            csv_safe(&json!(join_arr(&r["rule_ids"], ","))),
            csv_safe(&json!(join_arr(&r["messages"], "; "))),
        ];
        out += &fields
            .iter()
            .map(|f| csv_escape(f))
            .collect::<Vec<_>>()
            .join(",");
        out += "\r\n";
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "text/csv")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"turboshield-threats-{stamp}.csv\""),
        )
        .body(Body::from(out))
        .unwrap()
}

async fn api_logs_status(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut status = state.store.log_status(&state.cfg.audit_log);
    status["worker"] = state.worker.lock().unwrap().to_json();
    Json(status).into_response()
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    q: String,
}

async fn api_logs_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(json!({
        "events": threats::read_audit_events(&state.cfg.audit_log, q.limit.unwrap_or(100), opt_str(&q.q)),
    }))
    .into_response()
}

async fn api_logs_rotate(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let result = state.store.rotate_audit_log(&state.cfg.audit_log, true);
    audit_admin(
        &state.cfg,
        "audit_log_rotate_manual",
        &client_ip(&headers, Some(addr)),
        &result.to_string(),
        &email,
    );
    Json(json!({
        "status": "ok",
        "rotation": result,
        "log_status": state.store.log_status(&state.cfg.audit_log),
    }))
    .into_response()
}

async fn api_admin_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500) as usize;
    let mut entries: Vec<Value> = Vec::new();
    // baca ekor file saja (maks 2 MB), bukan seluruh audit log
    let tail_text = (|| -> Option<String> {
        use std::io::{Read, Seek, SeekFrom};
        let mut fh = std::fs::File::open(state.cfg.admin_audit()).ok()?;
        let size = fh.metadata().ok()?.len();
        if size > 2 * 1024 * 1024 {
            fh.seek(SeekFrom::Start(size - 2 * 1024 * 1024)).ok()?;
        }
        let mut buf = Vec::new();
        fh.read_to_end(&mut buf).ok()?;
        Some(String::from_utf8_lossy(&buf).to_string())
    })();
    if let Some(text) = tail_text {
        let lines: Vec<&str> = text.lines().collect();
        for line in lines.iter().skip(lines.len().saturating_sub(limit)) {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                entries.push(v);
            }
        }
    }
    entries.reverse();
    Json(json!({"entries": entries})).into_response()
}

// ---------------- Routes: WAF & custom rules ----------------

/// Setting engine WAF global (ModSecurity + OWASP CRS) yang bisa
/// dicustom dari form dashboard. Sumber kebenaran: file managed rules
/// (REQUEST-902) yang dirender dashboard; nilai yang belum ada di file
/// = default live CRS/image saat ini, jadi form menampilkan nilai
/// yang benar-benar berlaku dan deploy tidak mengubah perilaku WAF.
#[derive(Clone, Debug)]
struct WafSettings {
    engine_mode: String,
    paranoia_level: i64,
    inbound_threshold: i64,
    outbound_threshold: i64,
    request_body_limit: i64,
    response_body_limit: i64,
    audit_engine: String,
    allowed_methods: Vec<String>,
    allowed_http_versions: Vec<String>,
    allowed_content_types: Vec<String>,
    max_num_args: i64,
    arg_length: i64,
    total_arg_length: i64,
}

impl Default for WafSettings {
    fn default() -> Self {
        // Default live: compose PARANOIA=1 ANOMALY 5/4, modsecurity.conf
        // image (body 13107200/1048576, audit RelevantOnly), default
        // CRS 901 untuk allowed_*; batas argumen CRS tidak aktif (0).
        WafSettings {
            engine_mode: "On".into(),
            paranoia_level: 1,
            inbound_threshold: 5,
            outbound_threshold: 4,
            request_body_limit: 13_107_200,
            response_body_limit: 1_048_576,
            audit_engine: "RelevantOnly".into(),
            allowed_methods: ["GET", "HEAD", "POST", "OPTIONS"]
                .iter().map(|v| v.to_string()).collect(),
            allowed_http_versions: ["HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0"]
                .iter().map(|v| v.to_string()).collect(),
            allowed_content_types: [
                "application/x-www-form-urlencoded",
                "multipart/form-data",
                "text/xml",
                "application/xml",
                "application/soap+xml",
                "application/json",
            ].iter().map(|v| v.to_string()).collect(),
            max_num_args: 0,
            arg_length: 0,
            total_arg_length: 0,
        }
    }
}

fn parse_pipe_list(txt: &str, var: &str) -> Option<Vec<String>> {
    let pos = txt.find(&format!("tx.{var}="))?;
    let rest = &txt[pos + var.len() + 4..];
    let end = rest.find(|c| c == ',' || c == '"' || c == '\'' || c == '\n')?;
    let items: Vec<String> = rest[..end]
        .split('|')
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    if items.is_empty() { None } else { Some(items) }
}

fn parse_setvar_int(txt: &str, var: &str) -> Option<i64> {
    let pos = txt.find(&format!("tx.{var}="))?;
    let rest = &txt[pos + var.len() + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn parse_directive(txt: &str, name: &str) -> Option<String> {
    for line in txt.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(name) {
            let v = rest.trim().split_whitespace().next()?;
            return Some(v.to_string());
        }
    }
    None
}

fn read_waf_settings(state: &AppState) -> WafSettings {
    let mut cfg = WafSettings::default();
    let Ok(txt) = std::fs::read_to_string(&state.cfg.managed_rule) else {
        return cfg;
    };
    if let Some(v) = parse_directive(&txt, "SecRuleEngine") {
        cfg.engine_mode = v;
    }
    if let Some(v) = parse_directive(&txt, "SecAuditEngine") {
        cfg.audit_engine = v;
    }
    if let Some(v) = parse_directive(&txt, "SecRequestBodyLimit").and_then(|v| v.parse().ok()) {
        cfg.request_body_limit = v;
    }
    if let Some(v) = parse_directive(&txt, "SecResponseBodyLimit").and_then(|v| v.parse().ok()) {
        cfg.response_body_limit = v;
    }
    if let Some(v) = parse_setvar_int(&txt, "blocking_paranoia_level") {
        cfg.paranoia_level = v;
    }
    if let Some(v) = parse_setvar_int(&txt, "inbound_anomaly_score_threshold") {
        cfg.inbound_threshold = v;
    }
    if let Some(v) = parse_setvar_int(&txt, "outbound_anomaly_score_threshold") {
        cfg.outbound_threshold = v;
    }
    if let Some(v) = parse_pipe_list(&txt, "allowed_methods") {
        cfg.allowed_methods = v;
    }
    if let Some(v) = parse_pipe_list(&txt, "allowed_http_versions") {
        cfg.allowed_http_versions = v;
    }
    if let Some(v) = parse_pipe_list(&txt, "allowed_request_content_type") {
        cfg.allowed_content_types = v;
    }
    cfg.max_num_args = parse_setvar_int(&txt, "max_num_args").unwrap_or(0);
    cfg.arg_length = parse_setvar_int(&txt, "arg_length").unwrap_or(0);
    cfg.total_arg_length = parse_setvar_int(&txt, "total_arg_length").unwrap_or(0);
    cfg
}

/// Validator ketat: tidak ada nilai bebas masuk config. Semua token
/// dibatasi charset aman SecLang (tanpa quote/koma/backslash/newline).
fn validate_waf_settings(cfg: &WafSettings) -> Result<(), String> {
    if !["On", "DetectionOnly", "Off"].contains(&cfg.engine_mode.as_str()) {
        return Err("engine_mode harus On/DetectionOnly/Off.".into());
    }
    if !["On", "RelevantOnly", "Off"].contains(&cfg.audit_engine.as_str()) {
        return Err("audit_engine harus On/RelevantOnly/Off.".into());
    }
    if !(1..=4).contains(&cfg.paranoia_level) {
        return Err("paranoia_level harus 1-4.".into());
    }
    if !(1..=100).contains(&cfg.inbound_threshold) || !(1..=100).contains(&cfg.outbound_threshold) {
        return Err("anomaly threshold harus 1-100.".into());
    }
    if !(1024..=104_857_600).contains(&cfg.request_body_limit) {
        return Err("request_body_limit harus 1 KB - 100 MB.".into());
    }
    if !(1024..=10_485_760).contains(&cfg.response_body_limit) {
        return Err("response_body_limit harus 1 KB - 10 MB.".into());
    }
    if cfg.allowed_methods.is_empty() || cfg.allowed_methods.len() > 16 {
        return Err("allowed_methods harus 1-16 metode.".into());
    }
    for m in &cfg.allowed_methods {
        if m.is_empty() || m.len() > 20
            || !m.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("metode tidak valid: {m}"));
        }
    }
    const VERSIONS: [&str; 6] = ["HTTP/0.9", "HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3"];
    // HTTP/3.0 juga diterima (default CRS).
    if cfg.allowed_http_versions.is_empty() || cfg.allowed_http_versions.len() > 7
        || !cfg.allowed_http_versions.iter().all(|v| VERSIONS.contains(&v.as_str()) || v == "HTTP/3.0")
    {
        return Err("allowed_http_versions tidak valid.".into());
    }
    if cfg.allowed_content_types.is_empty() || cfg.allowed_content_types.len() > 32 {
        return Err("allowed_content_types harus 1-32 tipe.".into());
    }
    for ct in &cfg.allowed_content_types {
        let ok = ct.len() <= 80
            && ct.matches('/').count() == 1
            && ct.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()
                || matches!(b, b'/' | b'-' | b'.' | b'+' | b'_' | b'!' | b'#' | b'$' | b'&' | b'^'));
        if !ok {
            return Err(format!("content-type tidak valid: {ct}"));
        }
    }
    if !(0..=10_000).contains(&cfg.max_num_args)
        || !(0..=1_000_000).contains(&cfg.arg_length)
        || !(0..=10_000_000).contains(&cfg.total_arg_length)
    {
        return Err("batas argumen di luar rentang (0 = nonaktif).".into());
    }
    Ok(())
}

fn pipe_list(items: &[String]) -> String {
    items.iter().map(|v| format!("|{v}|")).collect::<Vec<_>>().join(" ")
}

fn render_managed(cfg: &WafSettings) -> String {
    let mut setvars = vec![
        format!("setvar:tx.blocking_paranoia_level={}", cfg.paranoia_level),
        format!("setvar:tx.detection_paranoia_level={}", cfg.paranoia_level),
        format!("setvar:tx.inbound_anomaly_score_threshold={}", cfg.inbound_threshold),
        format!("setvar:tx.outbound_anomaly_score_threshold={}", cfg.outbound_threshold),
        format!("setvar:'tx.allowed_methods={}'", pipe_list(&cfg.allowed_methods)),
        format!("setvar:'tx.allowed_http_versions={}'", pipe_list(&cfg.allowed_http_versions)),
        format!("setvar:'tx.allowed_request_content_type={}'", pipe_list(&cfg.allowed_content_types)),
    ];
    if cfg.max_num_args > 0 {
        setvars.push(format!("setvar:tx.max_num_args={}", cfg.max_num_args));
    }
    if cfg.arg_length > 0 {
        setvars.push(format!("setvar:tx.arg_length={}", cfg.arg_length));
    }
    if cfg.total_arg_length > 0 {
        setvars.push(format!("setvar:tx.total_arg_length={}", cfg.total_arg_length));
    }
    format!(
        "# TurboShield Managed Rules (dikelola dashboard — jangan edit manual)\n\
         # Engine: ModSecurity v3 + OWASP CRS. Form: menu WAF & Keamanan.\n\
         SecRuleEngine {}\n\
         SecAuditEngine {}\n\
         SecRequestBodyLimit {}\n\
         SecResponseBodyLimit {}\n\
         SecAction \"id:90000,phase:1,pass,nolog,\\\n  {}\"\n",
        cfg.engine_mode,
        cfg.audit_engine,
        cfg.request_body_limit,
        cfg.response_body_limit,
        setvars.join(",\\\n  ")
    )
}

fn waf_settings_json(cfg: &WafSettings) -> Value {
    json!({
        "engine_mode": cfg.engine_mode,
        "paranoia_level": cfg.paranoia_level,
        "anomaly_threshold": cfg.inbound_threshold,
        "inbound_threshold": cfg.inbound_threshold,
        "outbound_threshold": cfg.outbound_threshold,
        "request_body_limit": cfg.request_body_limit,
        "response_body_limit": cfg.response_body_limit,
        "audit_engine": cfg.audit_engine,
        "allowed_methods": cfg.allowed_methods,
        "allowed_http_versions": cfg.allowed_http_versions,
        "allowed_content_types": cfg.allowed_content_types,
        "max_num_args": cfg.max_num_args,
        "arg_length": cfg.arg_length,
        "total_arg_length": cfg.total_arg_length,
    })
}

async fn api_waf_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let cfg = read_waf_settings(&state);
    let mut out = waf_settings_json(&cfg);
    out["waf"] = state.waf_status();
    out["defaults"] = waf_settings_json(&WafSettings::default());
    Json(out).into_response()
}

#[derive(Deserialize, Default)]
struct WafForm {
    engine_mode: String,
    anomaly_threshold: i64,
    #[serde(default)]
    paranoia_level: Option<i64>,
    #[serde(default)]
    outbound_threshold: Option<i64>,
    #[serde(default)]
    request_body_limit: Option<i64>,
    #[serde(default)]
    response_body_limit: Option<i64>,
    #[serde(default)]
    audit_engine: Option<String>,
    #[serde(default)]
    allowed_methods: Option<String>,
    #[serde(default)]
    allowed_http_versions: Option<String>,
    #[serde(default)]
    allowed_content_types: Option<String>,
    #[serde(default)]
    max_num_args: Option<i64>,
    #[serde(default)]
    arg_length: Option<i64>,
    #[serde(default)]
    total_arg_length: Option<i64>,
}

fn split_csv(v: &Option<String>, fallback: Vec<String>) -> Vec<String> {
    match v {
        Some(text) => text
            .split(|c| c == ',' || c == '\n' || c == ';')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
        None => fallback,
    }
}

async fn api_waf_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<WafForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    // Field yang tidak dikirim = pertahankan nilai live saat ini
    // (kompatibel form lama mode+threshold saja).
    let cur = read_waf_settings(&state);
    let cfg = WafSettings {
        engine_mode: form.engine_mode.clone(),
        paranoia_level: form.paranoia_level.unwrap_or(cur.paranoia_level),
        inbound_threshold: form.anomaly_threshold,
        outbound_threshold: form.outbound_threshold.unwrap_or(cur.outbound_threshold),
        request_body_limit: form.request_body_limit.unwrap_or(cur.request_body_limit),
        response_body_limit: form.response_body_limit.unwrap_or(cur.response_body_limit),
        audit_engine: form.audit_engine.clone().unwrap_or(cur.audit_engine.clone()),
        allowed_methods: split_csv(&form.allowed_methods, cur.allowed_methods.clone())
            .iter().map(|m| m.to_uppercase()).collect(),
        allowed_http_versions: split_csv(&form.allowed_http_versions, cur.allowed_http_versions.clone())
            .iter().map(|m| m.to_uppercase()).collect(),
        allowed_content_types: split_csv(&form.allowed_content_types, cur.allowed_content_types.clone())
            .iter().map(|m| m.to_lowercase()).collect(),
        max_num_args: form.max_num_args.unwrap_or(cur.max_num_args),
        arg_length: form.arg_length.unwrap_or(cur.arg_length),
        total_arg_length: form.total_arg_length.unwrap_or(cur.total_arg_length),
    };
    if let Err(msg) = validate_waf_settings(&cfg) {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    let ip = client_ip(&headers, Some(addr));
    let old = std::fs::read_to_string(&state.cfg.managed_rule).ok();
    write_text_bind_mount(&state.cfg.managed_rule, &render_managed(&cfg), 0o644);
    let (tok, tmsg) = state.waf_test_config();
    if !tok {
        if let Some(old) = old {
            write_text_bind_mount(&state.cfg.managed_rule, &old, 0o644);
        }
        audit_admin(
            &state.cfg,
            "waf_settings_rejected",
            &ip,
            &format!("nginx -t gagal: {}", tail(&tmsg, 200)),
            &email,
        );
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx invalid, dibatalkan (rollback):\n{}", tail(&tmsg, 400)),
        );
    }
    let (ok, msg) = state.waf_reload();
    audit_admin(
        &state.cfg,
        "waf_settings_changed",
        &ip,
        &format!(
            "mode={} pl={} in={} out={} audit={} reqbody={} respbody={} methods={} reload_ok={ok}",
            cfg.engine_mode, cfg.paranoia_level, cfg.inbound_threshold,
            cfg.outbound_threshold, cfg.audit_engine, cfg.request_body_limit,
            cfg.response_body_limit, cfg.allowed_methods.join("|")
        ),
        &email,
    );
    let mut out = waf_settings_json(&cfg);
    out["status"] = json!(if ok { "ok" } else { "reload_failed" });
    out["reload_msg"] = json!(msg);
    Json(out).into_response()
}

fn tail(s: &str, n: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= n {
        s.to_string()
    } else {
        chars[chars.len() - n..].iter().collect()
    }
}

async fn api_custom_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    match std::fs::read_to_string(&state.cfg.custom_rule) {
        Ok(content) => Json(json!({"content": content})).into_response(),
        Err(e) => Json(json!({"content": "", "error": e.to_string()})).into_response(),
    }
}

#[derive(Deserialize)]
struct CustomForm {
    content: String,
}

async fn api_custom_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<CustomForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let ip = client_ip(&headers, Some(addr));
    let old = std::fs::read_to_string(&state.cfg.custom_rule).ok();
    write_text_bind_mount(&state.cfg.custom_rule, &form.content, 0o644);
    let (tok, tmsg) = state.waf_test_config();
    if !tok {
        if let Some(old) = old {
            write_text_bind_mount(&state.cfg.custom_rule, &old, 0o644);
        }
        audit_admin(
            &state.cfg,
            "custom_rules_rejected",
            &ip,
            &format!("nginx -t gagal: {}", tail(&tmsg, 200)),
            &email,
        );
        return err(
            StatusCode::BAD_REQUEST,
            &format!(
                "Config nginx/ModSecurity invalid, dibatalkan:\n{}",
                tail(&tmsg, 400)
            ),
        );
    }
    let (ok, msg) = state.waf_reload();
    audit_admin(
        &state.cfg,
        "custom_rules_changed",
        &ip,
        &format!("bytes={} reload_ok={ok}", form.content.len()),
        &email,
    );
    Json(json!({
        "status": if ok { "ok" } else { "reload_failed" },
        "reload_msg": msg,
    }))
    .into_response()
}

// Keadaan awal untuk shell frontend statis (service terpisah):
// frontend menyajikan index.html, lalu mengarahkan ke setup/login/
// dashboard berdasarkan jawaban ini. Tanpa data sensitif.
async fn api_bootstrap(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let jar = cookies(&headers);
    Json(json!({
        "setup_required": !admin_exists(&state.cfg),
        "authenticated": valid_session(&state.cfg, jar.get("ts_session").map(String::as_str)).is_some(),
    }))
    .into_response()
}

async fn api_health(State(state): State<AppState>) -> Response {
    let w = state.worker.lock().unwrap();
    Json(json!({
        "status": "healthy",
        "service": "turboshield-dashboard",
        "worker_last_run": w.last_run,
        "worker_error": w.last_error,
        "audit_log_bytes": state.cfg.audit_log.metadata().map(|m| m.len()).unwrap_or(0),
    }))
    .into_response()
}

// ---------------- Routes: proxy manager ----------------

async fn api_hosts_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut hosts = state.proxy.load_hosts();
    let alias_data = features::load_aliases(&state.cfg);
    let feature_data = features::load_features(&state.cfg);
    for h in &mut hosts {
        let domain = h["domain"].as_str().unwrap_or_default().to_string();
        let upstream = h["upstream"].as_str().unwrap_or_default().to_string();
        h["cert_info"] = state.proxy.cert_info(&domain);
        h["upstream_status"] = proxy::Proxy::check_upstream(&upstream);
        // ringkasan fitur OPNsense per host untuk UI (tanpa secret)
        if h["security_headers"].is_null() {
            h["security_headers"] = json!("off");
        }
        if h["upstreams"].is_null() {
            h["upstreams"] = json!([]);
        }
        if h["mtls_mode"].is_null() {
            h["mtls_mode"] = json!("off");
        }
        h["acl_count"] = json!(alias_data["acls"]
            .as_array()
            .map(|a| a.iter().filter(|x| x["host"].as_str() == Some(&domain)).count())
            .unwrap_or(0));
        h["exclusion_count"] = json!(feature_data["exclusions"]
            .as_array()
            .map(|a| a.iter().filter(|x| x["host"].as_str() == Some(&domain)).count())
            .unwrap_or(0));
        h["basic_auth_paths"] = json!(feature_data["basic_auth"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|x| x["host"].as_str() == Some(&domain))
                    .filter_map(|x| x["path"].as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default());
    }
    Json(json!({"hosts": hosts, "ai_providers": proxy::ai_providers()})).into_response()
}

#[derive(Deserialize)]
struct HostForm {
    domain: String,
    upstream: String,
    #[serde(default = "default_http")]
    scheme: String,
    #[serde(default = "default_true")]
    websocket: String,
    #[serde(default = "default_true")]
    block_exploits: String,
    #[serde(default = "default_false")]
    force_ssl: String,
    #[serde(default)]
    ssl_enabled: String,
    #[serde(default)]
    custom_config: String,
    #[serde(default = "default_on")]
    waf_mode: String,
    // Fitur #5 (opsional; klien lama tidak mengirim = nilai lama utuh)
    #[serde(default)]
    security_headers: Option<String>,
    #[serde(default)]
    upstreams_text: Option<String>,
    #[serde(default)]
    upstream_tls_verify: Option<String>,
    #[serde(default)]
    upstream_sni: Option<String>,
}
fn default_http() -> String { "http".to_string() }
fn default_true() -> String { "true".to_string() }
fn default_false() -> String { "false".to_string() }
fn default_on() -> String { "On".to_string() }

async fn api_hosts_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<HostForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let domain = form.domain.trim().to_lowercase();
    // domain -> server_name, upstream -> proxy_pass, scheme -> proxy_pass:
    // ketiganya divalidasi ketat (scheme sebelumnya TIDAK divalidasi sama
    // sekali = injeksi config keluar blok server).
    if !proxy::valid_domain(&domain) {
        return err(StatusCode::BAD_REQUEST, "Domain tidak valid.");
    }
    if !proxy::valid_upstream(form.upstream.trim()) {
        return err(
            StatusCode::BAD_REQUEST,
            "Upstream tidak valid (contoh: 192.168.1.10:3000).",
        );
    }
    if !["http", "https"].contains(&form.scheme.trim().to_lowercase().as_str()) {
        return err(StatusCode::BAD_REQUEST, "Scheme harus http/https.");
    }
    let waf_mode = if ["On", "DetectionOnly", "Off"].contains(&form.waf_mode.as_str()) {
        form.waf_mode.clone()
    } else {
        "On".to_string()
    };
    // validasi paket proxy host (#5) sebelum menyentuh data
    if let Some(preset) = &form.security_headers {
        if !["off", "basic", "strict"].contains(&preset.trim()) {
            return err(
                StatusCode::BAD_REQUEST,
                "Preset security headers harus off/basic/strict.",
            );
        }
    }
    let parsed_upstreams = match &form.upstreams_text {
        Some(text) => match features::parse_upstreams_text(text) {
            Ok(list) => Some(list),
            Err(msg) => return err(StatusCode::BAD_REQUEST, &msg),
        },
        None => None,
    };
    if let Some(sni) = &form.upstream_sni {
        let sni = sni.trim();
        if !sni.is_empty() && !proxy::valid_domain(sni) {
            return err(StatusCode::BAD_REQUEST, "SNI upstream tidak valid.");
        }
    }
    let mut hosts = state.proxy.load_hosts();
    let existing_idx = hosts.iter().position(|h| h["domain"].as_str() == Some(&domain));
    let mut rec = match existing_idx {
        Some(i) => hosts[i].clone(),
        None => json!({"domain": domain, "ssl": {"enabled": false, "force": false}}),
    };
    rec["upstream"] = json!(form.upstream.trim());
    rec["scheme"] = json!(form.scheme.trim().to_lowercase());
    rec["websocket"] = json!(form.websocket == "true");
    rec["block_exploits"] = json!(form.block_exploits == "true");
    rec["custom_config"] = json!(form.custom_config);
    rec["waf_mode"] = json!(waf_mode);
    if let Some(preset) = &form.security_headers {
        rec["security_headers"] = json!(preset.trim());
    }
    if let Some(list) = parsed_upstreams {
        rec["upstreams"] = json!(list);
    }
    if let Some(v) = &form.upstream_tls_verify {
        rec["upstream_tls_verify"] = json!(v == "true");
    }
    if let Some(sni) = &form.upstream_sni {
        rec["upstream_sni"] = json!(sni.trim());
    }
    rec["updated"] = json!(now_iso());
    rec["upstream_status"] = proxy::Proxy::check_upstream(form.upstream.trim());
    if rec["ssl"].is_null() {
        rec["ssl"] = json!({"enabled": false, "force": false});
    }
    if !form.ssl_enabled.is_empty() {
        rec["ssl"]["enabled"] = json!(form.ssl_enabled == "true");
    }
    rec["ssl"]["force"] = json!(form.force_ssl == "true");
    match existing_idx {
        Some(i) => hosts[i] = rec.clone(),
        None => hosts.push(rec.clone()),
    }
    // simpan conf lama: rollback mengembalikan, bukan menghapus host
    // yang sebelumnya jalan
    let conf_path = state
        .cfg
        .waf_dir
        .join("proxy-hosts")
        .join(format!("{}.conf", proxy::slug(&domain)));
    let old_conf = std::fs::read_to_string(&conf_path).ok();
    state.proxy.write_host_conf(&rec);
    let (ok, msg) = state.proxy.waf_test_config();
    if !ok {
        match old_conf {
            Some(old) => write_text(&conf_path, &old, 0o644),
            None => state.proxy.remove_host_conf(&domain),
        }
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx invalid, dibatalkan:\n{}", tail(&msg, 400)),
        );
    }
    state.proxy.save_hosts(&hosts);
    let (rok, rmsg) = state.proxy.waf_reload();
    audit_admin(
        &state.cfg,
        "proxy_host_saved",
        "",
        &format!("domain={domain} waf_mode={waf_mode}"),
        &email,
    );
    Json(json!({
        "status": if rok { "ok" } else { "reload_failed" },
        "reload_msg": rmsg,
        "host": rec,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct DomainForm {
    domain: String,
}

async fn api_hosts_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DomainForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let domain = form.domain.trim().to_lowercase();
    let hosts: Vec<Value> = state
        .proxy
        .load_hosts()
        .into_iter()
        .filter(|h| h["domain"].as_str() != Some(&domain))
        .collect();
    state.proxy.save_hosts(&hosts);
    state.proxy.remove_host_conf(&domain);
    let rl_rules: Vec<Value> = state
        .proxy
        .load_rl_rules()
        .into_iter()
        .filter(|r| r["host"].as_str() != Some(&domain))
        .collect();
    state.proxy.save_rl_rules(&rl_rules);
    state.proxy.regenerate_zones_file();
    // bersihkan ACL/exclusion/basic-auth/jadwal host ini agar tidak
    // ada referensi yatim (alias-nya sendiri tetap ada)
    {
        let _guard = features::lock();
        let mut alias_data = features::load_aliases(&state.cfg);
        if let Some(arr) = alias_data["acls"].as_array_mut() {
            arr.retain(|a| a["host"].as_str() != Some(&domain));
        }
        features::save_aliases(&state.cfg, &alias_data);
        let mut feature_data = features::load_features(&state.cfg);
        for key in ["exclusions", "basic_auth", "schedules"] {
            if let Some(arr) = feature_data[key].as_array_mut() {
                arr.retain(|x| x["host"].as_str() != Some(&domain));
            }
        }
        features::save_features(&state.cfg, &feature_data);
    }
    let (_, msg) = state.proxy.waf_reload();
    audit_admin(
        &state.cfg,
        "proxy_host_deleted",
        "",
        &format!("domain={domain}"),
        &email,
    );
    Json(json!({"status": "ok", "reload_msg": msg})).into_response()
}

// ---------------- Routes: rate limiting ----------------

async fn api_rl_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(json!({
        "rules": state.proxy.load_rl_rules(),
        "scopes": ["ip", "header", "cookie", "apikey"],
        "hosts": state.proxy.load_hosts().iter()
            .filter_map(|h| h["domain"].as_str().map(String::from))
            .collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RlForm {
    #[serde(default)]
    rule_id: String,
    host: String,
    #[serde(default = "default_slash")]
    path_prefix: String,
    #[serde(default = "default_ip_scope")]
    scope: String,
    #[serde(default)]
    key_name: String,
    #[serde(default = "default_header_src")]
    key_source: String,
    rate: i64,
    #[serde(default = "default_unit")]
    unit: String,
    #[serde(default)]
    burst: i64,
    #[serde(default = "default_true")]
    nodelay: String,
    #[serde(default = "default_true")]
    enabled: String,
}
fn default_slash() -> String { "/".to_string() }
fn default_ip_scope() -> String { "ip".to_string() }
fn default_header_src() -> String { "header".to_string() }
fn default_unit() -> String { "s".to_string() }

async fn api_rl_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RlForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let rid = if form.rule_id.trim().is_empty() {
        uuid8()
    } else {
        form.rule_id.trim().to_string()
    };
    let rec = json!({
        "id": rid,
        "host": form.host.trim().to_lowercase(),
        "path_prefix": if form.path_prefix.trim().is_empty() { "/".to_string() } else { form.path_prefix.trim().to_string() },
        "scope": form.scope,
        "key_name": form.key_name.trim(),
        "key_source": form.key_source,
        "rate": form.rate,
        "unit": if ["s", "m"].contains(&form.unit.as_str()) { form.unit.clone() } else { "s".to_string() },
        "burst": if form.burst > 0 { form.burst } else { form.rate.saturating_mul(2).max(1) },
        "nodelay": form.nodelay == "true",
        "enabled": form.enabled == "true",
        "updated": now_iso(),
    });
    if let Err(msg) = proxy::validate_rl_rule(&rec) {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    let host_name = rec["host"].as_str().unwrap_or_default().to_string();
    let host_obj = state
        .proxy
        .load_hosts()
        .into_iter()
        .find(|h| h["domain"].as_str() == Some(&host_name));
    // cek host SEBELUM menyimpan: sebelumnya rule tetap persisten
    // walau request ditolak 400
    let host_obj = match host_obj {
        Some(h) => h,
        None => {
            return err(
                StatusCode::BAD_REQUEST,
                &format!("Host '{host_name}' tidak ditemukan di Proxy Manager."),
            )
        }
    };
    let original_rules = state.proxy.load_rl_rules();
    let mut rules: Vec<Value> = original_rules
        .iter()
        .filter(|r| r["id"].as_str() != Some(&rid))
        .cloned()
        .collect();
    rules.push(rec.clone());
    state.proxy.save_rl_rules(&rules);
    state.proxy.write_host_conf(&host_obj);
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
        state.proxy.save_rl_rules(&original_rules);
        state.proxy.regenerate_zones_file();
        state.proxy.write_host_conf(&host_obj);
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx invalid, rule dibatalkan:\n{tmsg}"),
        );
    }
    let (_, msg2) = state.proxy.waf_reload();
    Json(json!({"status": "ok", "rule": rec, "reload_msg": msg2})).into_response()
}

#[derive(Deserialize)]
struct RuleIdForm {
    rule_id: String,
}

async fn api_rl_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RuleIdForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let rules = state.proxy.load_rl_rules();
    let target = rules
        .iter()
        .find(|r| r["id"].as_str() == Some(&form.rule_id))
        .cloned();
    let rules: Vec<Value> = rules
        .into_iter()
        .filter(|r| r["id"].as_str() != Some(&form.rule_id))
        .collect();
    state.proxy.save_rl_rules(&rules);
    state.proxy.regenerate_zones_file();
    if let Some(target) = target {
        if let Some(host_obj) = state
            .proxy
            .load_hosts()
            .into_iter()
            .find(|h| h["domain"] == target["host"])
        {
            state.proxy.write_host_conf(&host_obj);
        }
    }
    let (_, msg) = state.proxy.waf_reload();
    Json(json!({"status": "ok", "reload_msg": msg})).into_response()
}

// ---------------- Routes: bot protection ----------------

async fn api_bot_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(state.proxy.load_bot_config()).into_response()
}

#[derive(Deserialize)]
struct BotToggleForm {
    section: String,
    key: String,
    enabled: String,
}

async fn api_bot_toggle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BotToggleForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    if !["allow", "challenge", "block"].contains(&form.section.as_str()) {
        return err(StatusCode::BAD_REQUEST, "Section tidak dikenal.");
    }
    let mut cfg = state.proxy.load_bot_config();
    if cfg[&form.section].get(&form.key).is_none() {
        return err(
            StatusCode::NOT_FOUND,
            &format!("Kategori '{}' tidak ditemukan di {}.", form.key, form.section),
        );
    }
    let old_cfg = cfg.clone();
    cfg[&form.section][&form.key]["enabled"] = json!(form.enabled == "true");
    state.proxy.save_bot_config(&cfg);
    state.proxy.regenerate_bot_rule_file();
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
        // rollback: config rusak tidak boleh tertinggal di file
        state.proxy.save_bot_config(&old_cfg);
        state.proxy.regenerate_bot_rule_file();
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx/ModSecurity invalid:\n{tmsg}"),
        );
    }
    let (_, msg) = state.proxy.waf_reload();
    Json(json!({"status": "ok", "reload_msg": msg, "config": cfg})).into_response()
}

#[derive(Deserialize)]
struct BotModeForm {
    challenge_mode: String,
}

async fn api_bot_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BotModeForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    if !["log", "block"].contains(&form.challenge_mode.as_str()) {
        return err(StatusCode::BAD_REQUEST, "Mode harus 'log' atau 'block'.");
    }
    let mut cfg = state.proxy.load_bot_config();
    let old_cfg = cfg.clone();
    cfg["challenge_mode"] = json!(form.challenge_mode);
    state.proxy.save_bot_config(&cfg);
    state.proxy.regenerate_bot_rule_file();
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
        state.proxy.save_bot_config(&old_cfg);
        state.proxy.regenerate_bot_rule_file();
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx/ModSecurity invalid:\n{tmsg}"),
        );
    }
    let (_, msg) = state.proxy.waf_reload();
    Json(json!({"status": "ok", "reload_msg": msg})).into_response()
}

#[derive(Deserialize)]
struct BotCustomForm {
    section: String,
    key: String,
    label: String,
    ua_list: String,
}

async fn api_bot_custom(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<BotCustomForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    if !["allow", "challenge", "block"].contains(&form.section.as_str()) {
        return err(StatusCode::BAD_REQUEST, "Section tidak dikenal.");
    }
    let key: String = form
        .key
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ua: Vec<&str> = form
        .ua_list
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if key.is_empty() || ua.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            "Key dan minimal 1 User-Agent pattern wajib diisi.",
        );
    }
    let mut cfg = state.proxy.load_bot_config();
    cfg[&form.section][&key] = json!({
        "label": if form.label.trim().is_empty() { key.clone() } else { form.label.trim().to_string() },
        "ua": ua,
        "enabled": true,
    });
    state.proxy.save_bot_config(&cfg);
    state.proxy.regenerate_bot_rule_file();
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
        if let Some(map) = cfg[&form.section].as_object_mut() {
            map.remove(&key);
        }
        state.proxy.save_bot_config(&cfg);
        state.proxy.regenerate_bot_rule_file();
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config invalid, kategori dibatalkan:\n{tmsg}"),
        );
    }
    let (_, msg) = state.proxy.waf_reload();
    Json(json!({"status": "ok", "reload_msg": msg, "config": cfg})).into_response()
}

// ---------------- Routes: SSL ----------------

#[derive(Deserialize)]
struct SslLeForm {
    domain: String,
    #[serde(default)]
    le_email: String,
}

async fn api_ssl_le(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SslLeForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let domain = form.domain.trim().to_lowercase();
    if !proxy::valid_domain(&domain) {
        return err(StatusCode::BAD_REQUEST, "Domain tidak valid.");
    }
    let (ok, msg) = state.proxy.request_letsencrypt(&domain, form.le_email.trim());
    if !ok {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    let mut hosts = state.proxy.load_hosts();
    if let Some(h) = hosts
        .iter_mut()
        .find(|h| h["domain"].as_str() == Some(&domain))
    {
        h["ssl"]["enabled"] = json!(true);
        let h = h.clone();
        state.proxy.save_hosts(&hosts);
        state.proxy.write_host_conf(&h);
        let (tok, _) = state.proxy.waf_test_config();
        if tok {
            state.proxy.waf_reload();
        }
    }
    Json(json!({
        "status": "ok", "message": msg,
        "cert_info": state.proxy.cert_info(&domain),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SslUploadForm {
    domain: String,
    cert_pem: String,
    key_pem: String,
}

/// Pasang cert+key lalu aktifkan SSL host; nginx -t gagal = rollback
/// persis (file cert lama + record host lama + conf lama).
fn install_cert_activate(
    state: &AppState,
    domain: &str,
    cert_pem: &str,
    key_pem: &str,
    warnings: Vec<String>,
    audit_detail: &str,
) -> Response {
    let snap = state.proxy.cert_snapshot(domain);
    let hosts_before = state.proxy.load_hosts();
    let (ok, msg) = state.proxy.save_uploaded_cert(domain, cert_pem, key_pem);
    if !ok {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    let mut hosts = hosts_before.clone();
    if let Some(h) = hosts
        .iter_mut()
        .find(|h| h["domain"].as_str() == Some(domain))
    {
        if h["ssl"].is_null() {
            h["ssl"] = json!({"enabled": false, "force": false});
        }
        h["ssl"]["enabled"] = json!(true);
        let h = h.clone();
        state.proxy.save_hosts(&hosts);
        state.proxy.write_host_conf(&h);
        let (tok, tmsg) = state.proxy.waf_test_config();
        if !tok {
            // Rollback persis: cert lama, record lama, conf lama.
            state.proxy.cert_restore(domain, &snap);
            state.proxy.save_hosts(&hosts_before);
            if let Some(old) = hosts_before
                .iter()
                .find(|h| h["domain"].as_str() == Some(domain))
            {
                state.proxy.write_host_conf(old);
            }
            audit_admin(
                &state.cfg,
                "ssl_upload_rollback",
                "",
                &format!("{domain} {audit_detail}"),
                "",
            );
            return err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Config invalid, sertifikat lama dipulihkan:\n{}",
                    tail(&tmsg, 300)
                ),
            );
        }
        state.proxy.waf_reload();
    }
    audit_admin(
        &state.cfg,
        "ssl_upload",
        "",
        &format!("{domain} {audit_detail}"),
        "",
    );
    let mut message = msg;
    for w in &warnings {
        message.push('\n');
        message.push_str(w);
    }
    Json(json!({
        "status": "ok", "message": message, "warnings": warnings,
        "cert_info": state.proxy.cert_info(domain),
    }))
    .into_response()
}

async fn api_ssl_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SslUploadForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let domain = form.domain.trim().to_lowercase();
    if !proxy::valid_domain(&domain) {
        return err(StatusCode::BAD_REQUEST, "Domain tidak valid.");
    }
    install_cert_activate(
        &state,
        &domain,
        &form.cert_pem,
        &form.key_pem,
        Vec::new(),
        "mode=separate",
    )
}

#[derive(Deserialize)]
struct SslBundleForm {
    domain: String,
    mode: String,
    bundle_b64: String,
    #[serde(default)]
    pfx_password: String,
}

async fn api_ssl_upload_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SslBundleForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let domain = form.domain.trim().to_lowercase();
    if !proxy::valid_domain(&domain) {
        return err(StatusCode::BAD_REQUEST, "Domain tidak valid.");
    }
    let mode = form.mode.trim().to_lowercase();
    match state
        .proxy
        .prepare_ssl_bundle(&domain, &mode, &form.bundle_b64, &form.pfx_password)
    {
        Ok((fullchain, key, warnings)) => install_cert_activate(
            &state,
            &domain,
            &fullchain,
            &key,
            warnings,
            &format!("mode=bundle-{mode}"),
        ),
        Err(msg) => err(StatusCode::BAD_REQUEST, &msg),
    }
}

// ---------------- Routes: AI & integrasi ----------------

async fn api_ai_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(json!({
        "config": proxy::masked(&state.proxy.load_ai()),
        "providers": proxy::ai_providers(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AiForm {
    provider: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    n8n_webhook: String,
    #[serde(default = "default_false")]
    enabled: String,
}

async fn api_ai_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AiForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    if proxy::ai_providers().get(&form.provider).is_none() {
        return err(StatusCode::BAD_REQUEST, "Provider tidak dikenal.");
    }
    let mut cfg = state.proxy.load_ai();
    let mut api_key = form.api_key.clone();
    if api_key.is_empty() {
        if let Some(old) = cfg["llm"]["api_key"].as_str() {
            api_key = old.to_string();
        }
    }
    cfg["llm"] = json!({
        "provider": form.provider, "api_key": api_key, "model": form.model,
        "endpoint": form.endpoint, "enabled": form.enabled == "true",
    });
    cfg["n8n"] = json!({"webhook": form.n8n_webhook});
    state.proxy.save_ai(&cfg);
    Json(json!({"status": "ok", "config": proxy::masked(&cfg)})).into_response()
}

#[derive(Deserialize)]
struct AiTestForm {
    provider: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    endpoint: String,
}

async fn api_ai_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<AiTestForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut api_key = form.api_key.clone();
    if api_key.is_empty() {
        if let Some(old) = state.proxy.load_ai()["llm"]["api_key"].as_str() {
            api_key = old.to_string();
        }
    }
    let (ok, msg) =
        proxy::test_ai_connection(&form.provider, &api_key, &form.model, &form.endpoint).await;
    Json(json!({"status": if ok { "ok" } else { "failed" }, "message": msg})).into_response()
}

#[derive(Deserialize)]
struct LibrenmsForm {
    url: String,
    #[serde(default)]
    token: String,
}

async fn api_librenms_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LibrenmsForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut cfg = state.proxy.load_ai();
    let mut token = form.token.clone();
    if token.is_empty() {
        if let Some(old) = cfg["librenms"]["token"].as_str() {
            token = old.to_string();
        }
    }
    cfg["librenms"] = json!({"url": form.url.trim(), "token": token});
    state.proxy.save_ai(&cfg);
    Json(json!({"status": "ok", "config": proxy::masked(&cfg)})).into_response()
}

async fn api_librenms_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<LibrenmsForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut token = form.token.clone();
    if token.is_empty() {
        if let Some(old) = state.proxy.load_ai()["librenms"]["token"].as_str() {
            token = old.to_string();
        }
    }
    let (ok, msg) = proxy::test_librenms(&form.url, &token).await;
    Json(json!({"status": if ok { "ok" } else { "failed" }, "message": msg})).into_response()
}

#[derive(Deserialize)]
struct TelegramForm {
    #[serde(default)]
    token: String,
    #[serde(default)]
    chat_id: String,
    #[serde(default = "default_true")]
    notify_setup: String,
    #[serde(default)]
    notify_attacks: String,
    #[serde(default)]
    attack_threshold: String,
    #[serde(default)]
    alert_cooldown_minutes: String,
}

async fn api_tg_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TelegramForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let mut cfg = state.proxy.load_ai();
    let old = cfg["telegram"].clone();
    let mut token = form.token.clone();
    if token.is_empty() {
        if let Some(old_token) = old["token"].as_str() {
            token = old_token.to_string();
        }
    }
    let notify_attacks = if form.notify_attacks.is_empty() {
        old["notify_attacks"].as_bool().unwrap_or(true)
    } else {
        form.notify_attacks == "true"
    };
    let threshold = if form.attack_threshold.is_empty() {
        old["attack_threshold"].as_i64().unwrap_or(5)
    } else {
        form.attack_threshold.parse().unwrap_or(5)
    }
    .clamp(1, 100);
    let cooldown = if form.alert_cooldown_minutes.is_empty() {
        old["alert_cooldown_minutes"].as_i64().unwrap_or(15)
    } else {
        form.alert_cooldown_minutes.parse().unwrap_or(15)
    }
    .clamp(1, 1440);
    cfg["telegram"] = json!({
        "token": token,
        "chat_id": form.chat_id.trim(),
        "notify_setup": form.notify_setup == "true",
        "notify_attacks": notify_attacks,
        "attack_threshold": threshold,
        "alert_cooldown_minutes": cooldown,
    });
    state.proxy.save_ai(&cfg);
    audit_admin(
        &state.cfg,
        "telegram_config_saved",
        "",
        &format!("notify_attacks={notify_attacks} threshold={threshold}"),
        &email,
    );
    Json(json!({"status": "ok", "config": proxy::masked(&cfg)})).into_response()
}

#[derive(Deserialize)]
struct TelegramTestForm {
    #[serde(default)]
    token: String,
    #[serde(default)]
    chat_id: String,
}

async fn api_tg_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TelegramTestForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut token = form.token.clone();
    if token.is_empty() {
        if let Some(old) = state.proxy.load_ai()["telegram"]["token"].as_str() {
            token = old.to_string();
        }
    }
    let (ok, msg) = proxy::test_telegram(&token, &form.chat_id).await;
    Json(json!({"status": if ok { "ok" } else { "failed" }, "message": msg})).into_response()
}

// ---------------- Routes: streams ----------------

async fn api_streams_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(json!({
        "streams": state.proxy.load_streams(),
        "stream_status": state.proxy.stream_status(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct StreamForm {
    name: String,
    listen_port: i64,
    #[serde(default = "default_tcp")]
    protocol: String,
    upstream_host: String,
    upstream_port: i64,
    #[serde(default = "default_true")]
    enabled: String,
}
fn default_tcp() -> String { "tcp".to_string() }

async fn api_streams_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<StreamForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let (name, lp, proto, uh, up) = match proxy::validate_stream(
        &form.name,
        form.listen_port,
        &form.protocol,
        &form.upstream_host,
        form.upstream_port,
    ) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::BAD_REQUEST, &e),
    };
    let mut items = state.proxy.load_streams();
    for x in &items {
        if x["name"].as_str() != Some(&name)
            && x["enabled"].as_bool().unwrap_or(true)
            && x["listen_port"].as_i64().unwrap_or(0) == lp
            && x["protocol"].as_str().unwrap_or("tcp") == proto
        {
            return err(
                StatusCode::BAD_REQUEST,
                &format!(
                    "Port {lp}/{proto} sudah dipakai stream '{}'.",
                    x["name"].as_str().unwrap_or_default()
                ),
            );
        }
    }
    let existing_idx = items.iter().position(|x| x["name"].as_str() == Some(&name));
    let mut rec = match existing_idx {
        Some(i) => items[i].clone(),
        None => json!({"name": name, "created": now_iso()}),
    };
    rec["listen_port"] = json!(lp);
    rec["protocol"] = json!(proto);
    rec["upstream_host"] = json!(uh);
    rec["upstream_port"] = json!(up);
    rec["enabled"] = json!(form.enabled == "true");
    rec["updated"] = json!(now_iso());
    match existing_idx {
        Some(i) => items[i] = rec.clone(),
        None => items.push(rec.clone()),
    }
    let stream_conf = state
        .cfg
        .waf_dir
        .join("streams.d")
        .join(format!("{}.conf", proxy::slug(&name)));
    let old_stream_conf = std::fs::read_to_string(&stream_conf).ok();
    if rec["enabled"].as_bool().unwrap_or(true) {
        state.proxy.write_stream_conf(&rec);
    } else {
        state.proxy.remove_stream_conf(&name);
    }
    let (ok, msg) = state.proxy.stream_test_config();
    if !ok {
        match old_stream_conf {
            Some(old) => write_text(&stream_conf, &old, 0o644),
            None => state.proxy.remove_stream_conf(&name),
        }
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config stream invalid:\n{}", tail(&msg, 400)),
        );
    }
    state.proxy.save_streams(&items);
    let (rok, rmsg) = state.proxy.stream_reload();
    Json(json!({
        "status": if rok { "ok" } else { "reload_failed" },
        "reload_msg": rmsg,
        "stream": rec,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct StreamDeleteForm {
    name: String,
}

async fn api_streams_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<StreamDeleteForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let items: Vec<Value> = state
        .proxy
        .load_streams()
        .into_iter()
        .filter(|x| x["name"].as_str() != Some(&form.name))
        .collect();
    state.proxy.save_streams(&items);
    state.proxy.remove_stream_conf(&form.name);
    let (ok, msg) = state.proxy.stream_test_config();
    let (rok, rmsg) = if ok {
        state.proxy.stream_reload()
    } else {
        (false, msg)
    };
    Json(json!({
        "status": if rok { "ok" } else { "reload_failed" },
        "reload_msg": rmsg,
    }))
    .into_response()
}

// ---------------- TV portal ----------------

fn tv_channels() -> Vec<Value> {
    serde_json::from_str(include_str!("tv_channels.json")).unwrap_or_default()
}

fn tv_chan(cid: &str) -> Option<Value> {
    tv_channels()
        .into_iter()
        .find(|c| c["id"].as_str() == Some(cid))
}

fn tv_mode(cfg: &Config) -> String {
    // Jadwal WIB kind=tv meng-override env saat jendelanya aktif.
    if let Some(mode) = features::schedule_override(cfg, "tv", "*") {
        return mode;
    }
    let mode = env_or("TS_TV_MODE", "public").to_lowercase();
    if ["off", "public", "token"].contains(&mode.as_str()) {
        mode
    } else {
        "public".to_string()
    }
}

fn tv_guard(cfg: &Config, headers: &HeaderMap, query_token: Option<&str>) -> Result<(), Response> {
    match tv_mode(cfg).as_str() {
        "off" => Err(err(StatusCode::NOT_FOUND, "TV portal nonaktif")),
        "token" => {
            let expected = std::env::var("TS_TV_TOKEN").unwrap_or_default();
            let given = headers
                .get("x-tv-token")
                .and_then(|v| v.to_str().ok())
                .or(query_token)
                .unwrap_or_default();
            if expected.is_empty() || !ct_eq(given, &expected) {
                Err(err(StatusCode::UNAUTHORIZED, "token TV tidak valid"))
            } else {
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

/// Anti-SSRF proxy TV: hanya http/https ke IP publik global.
///
/// Audit independen: versi lama resolve untuk validasi lalu reqwest
/// resolve lagi (TOCTOU DNS-rebinding), literal IPv6 gagal DNS karena
/// host_str berkurung siku, dan IPv4-mapped IPv6 (::ffff:127.0.0.1)
/// lolos klasifikasi global. Sekarang: resolve SEKALI, validasi semua
/// alamat, lalu pin alamat itu ke client reqwest (resolve_to_addrs) —
/// koneksi tidak bisa dibelokkan jawaban DNS kedua. TLS tetap
/// memverifikasi sertifikat terhadap hostname.
struct ResolvedPublic {
    url: reqwest::Url,
    host: String,
    addrs: Vec<SocketAddr>,
    is_ip_literal: bool,
}

fn resolve_public_url(url: &str) -> Result<ResolvedPublic, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "URL tidak valid".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("skema tidak diizinkan".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("kredensial di URL tidak diizinkan".to_string());
    }
    let port = parsed
        .port_or_known_default()
        .ok_or("port tidak dikenal")?;
    // host_str IPv6 berkurung siku ("[::1]") — kupas sebelum parse;
    // versi lama mengopernya ke DNS sehingga semua literal IPv6 gagal
    let host_str = parsed.host_str().ok_or("host kosong")?;
    let host_bare = host_str
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host_str);
    let (host, addrs, is_ip_literal) = if let Ok(ip) = host_bare.parse::<std::net::IpAddr>() {
        (
            host_bare.to_string(),
            vec![SocketAddr::new(ip, port)],
            true,
        )
    } else {
        use std::net::ToSocketAddrs;
        let mut addrs: Vec<SocketAddr> = (host_bare, port)
            .to_socket_addrs()
            .map_err(|_| "DNS gagal".to_string())?
            .collect();
        addrs.sort();
        addrs.dedup();
        (host_bare.to_string(), addrs, false)
    };
    if addrs.is_empty() {
        return Err("DNS kosong".to_string());
    }
    for addr in &addrs {
        if !is_global_ip(addr.ip()) {
            return Err("alamat non-publik ditolak".to_string());
        }
    }
    Ok(ResolvedPublic {
        url: parsed,
        host,
        addrs,
        is_ip_literal,
    })
}

#[cfg(test)]
fn validate_public_url(url: &str) -> Result<reqwest::Url, String> {
    resolve_public_url(url).map(|r| r.url)
}

fn is_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1])) // CGNAT
                || (v4.octets()[0] == 192 && v4.octets()[1] == 0 && v4.octets()[2] == 0)
                || (v4.octets()[0] == 198 && (18..=19).contains(&v4.octets()[1]))
                || v4.octets()[0] >= 240)
        }
        std::net::IpAddr::V6(v6) => {
            // ::ffff:a.b.c.d (mapped) dan ::a.b.c.d (compatible):
            // nilai sebagai IPv4-nya — loopback/privat di dalamnya tolak
            if let Some(v4) = v6.to_ipv4() {
                return is_global_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // hanya global unicast 2000::/3
            if seg[0] & 0xe000 != 0x2000 {
                return false;
            }
            // rentang khusus di dalam 2000::/3
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false; // dokumentasi
            }
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return false; // Teredo (IPv4 tertanam)
            }
            if seg[0] == 0x2001 && seg[1] == 0x0002 {
                return false; // benchmarking
            }
            if seg[0] == 0x2001 && (0x0010..=0x002f).contains(&seg[1]) {
                return false; // ORCHID / ORCHIDv2
            }
            if seg[0] == 0x2002 {
                // 6to4: IPv4 tertanam di segmen 1-2
                let v4 = std::net::Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    (seg[1] & 0xff) as u8,
                    (seg[2] >> 8) as u8,
                    (seg[2] & 0xff) as u8,
                );
                return is_global_ip(std::net::IpAddr::V4(v4));
            }
            if seg[0] & 0xfff0 == 0x3ff0 {
                return false; // 3fff::/20 dokumentasi
            }
            true
        }
    }
}

async fn tv_fetch(url: &str) -> Result<reqwest::Response, String> {
    let mut current = url.to_string();
    for _ in 0..6 {
        let target = current.clone();
        // DNS sinkron di thread blocking, bukan worker async
        let resolved = tokio::task::spawn_blocking(move || resolve_public_url(&target))
            .await
            .map_err(|_| "DNS gagal".to_string())??;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(20))
            .no_proxy();
        if !resolved.is_ip_literal {
            // pin hasil resolusi yang sudah divalidasi (anti rebinding)
            builder = builder.resolve_to_addrs(&resolved.host, &resolved.addrs);
        }
        let client = builder.build().map_err(|e| e.without_url().to_string())?;
        let resp = client
            .get(resolved.url.clone())
            .header("User-Agent", "Mozilla/5.0 TurboShield-TV/1.0")
            .header("Accept", "*/*")
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(header::LOCATION) {
                let loc = loc.to_str().map_err(|_| "redirect tidak valid".to_string())?;
                let next = resolved
                    .url
                    .join(loc)
                    .map_err(|_| "redirect tidak valid".to_string())?;
                // hop berikutnya divalidasi + di-pin ulang di loop
                current = next.to_string();
                continue;
            }
        }
        return Ok(resp);
    }
    Err("terlalu banyak redirect".to_string())
}

/// Content-Type upstream tidak boleh diteruskan apa adanya: URL publik
/// yang mengembalikan text/html akan dieksekusi sebagai halaman di
/// origin dashboard (XSS). Hanya tipe media yang aman diteruskan.
fn safe_media_ctype(raw: &str) -> &'static str {
    let ct = raw.split(';').next().unwrap_or_default().trim().to_lowercase();
    match ct.as_str() {
        "video/mp2t" => "video/MP2T",
        "video/mp4" => "video/mp4",
        "video/webm" => "video/webm",
        "video/x-matroska" => "video/x-matroska",
        "audio/mpeg" => "audio/mpeg",
        "audio/mp4" => "audio/mp4",
        "audio/aac" => "audio/aac",
        "audio/ogg" => "audio/ogg",
        "image/jpeg" => "image/jpeg",
        "image/png" => "image/png",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        "application/vnd.apple.mpegurl" | "application/x-mpegurl" => {
            "application/vnd.apple.mpegurl"
        }
        "application/dash+xml" => "application/dash+xml",
        "text/vtt" => "text/vtt",
        _ if ct.starts_with("video/") => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

/// Baca body playlist dengan cap ukuran (sebelumnya text() tanpa batas
/// = upstream jahat menghabiskan memori).
async fn read_capped_text(resp: reqwest::Response, cap: usize) -> String {
    use futures_util::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => {
                if buf.len() + bytes.len() > cap {
                    return String::new();
                }
                buf.extend_from_slice(&bytes);
            }
            Err(_) => return String::new(),
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn b64u(x: &str) -> String {
    URL_SAFE_NO_PAD.encode(x.as_bytes())
}

fn unb64u(x: &str) -> Result<String, String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(x.trim_end_matches('='))
        .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

fn rewrite_playlist(cid: &str, base_url: &str, txt: &str) -> String {
    let base = reqwest::Url::parse(base_url).ok();
    let join = |rel: &str| -> String {
        match &base {
            Some(b) => b
                .join(rel)
                .map(|u| u.to_string())
                .unwrap_or_else(|_| rel.to_string()),
            None => rel.to_string(),
        }
    };
    let mut out = Vec::new();
    for line in txt.lines() {
        let st = line.trim();
        if st.is_empty() || st.starts_with('#') {
            if line.contains("URI=\"") {
                // ganti URI="..." dengan proxy
                let mut new_line = String::new();
                let mut rest = line;
                while let Some(pos) = rest.find("URI=\"") {
                    new_line += &rest[..pos + 5];
                    let after = &rest[pos + 5..];
                    if let Some(end) = after.find('"') {
                        let uri = &after[..end];
                        new_line += &format!("/api/tv/proxy/{cid}?u={}", b64u(&join(uri)));
                        rest = &after[end..];
                    } else {
                        new_line += after;
                        rest = "";
                        break;
                    }
                }
                new_line += rest;
                out.push(new_line);
            } else {
                out.push(line.to_string());
            }
            continue;
        }
        out.push(format!("/api/tv/proxy/{cid}?u={}", b64u(&join(st))));
    }
    out.join("\n") + "\n"
}

#[derive(Deserialize, Default)]
struct TvQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    u: Option<String>,
}

async fn api_tv_channels(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&state.cfg, &headers, q.token.as_deref()) {
        return r;
    }
    Json(json!({"channels": tv_channels()})).into_response()
}

async fn api_tv_playlist(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(cid): AxumPath<String>,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&state.cfg, &headers, q.token.as_deref()) {
        return r;
    }
    let chan = match tv_chan(&cid) {
        Some(c) => c,
        None => return err(StatusCode::NOT_FOUND, "channel not found"),
    };
    let url = chan["url"].as_str().unwrap_or_default().to_string();
    let resp = match tv_fetch(&url).await {
        Ok(r) => r,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                &format!("upstream playlist error: {e}"),
            )
        }
    };
    let txt = read_capped_text(resp, 4 * 1024 * 1024).await;
    let parsed = reqwest::Url::parse(&url).ok();
    let is_dash = parsed
        .as_ref()
        .map(|u| u.path().contains(".mpd"))
        .unwrap_or(false)
        || url.contains("type=dash");
    if is_dash {
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/dash+xml")
            .header("content-security-policy", "sandbox")
            .body(Body::from(txt))
            .unwrap();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
        .header("content-security-policy", "sandbox")
        .body(Body::from(rewrite_playlist(&cid, &url, &txt)))
        .unwrap()
}

async fn api_tv_proxy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(cid): AxumPath<String>,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&state.cfg, &headers, q.token.as_deref()) {
        return r;
    }
    if tv_chan(&cid).is_none() {
        return err(StatusCode::NOT_FOUND, "channel not found");
    }
    let u = q.u.clone().unwrap_or_default();
    let url = match unb64u(&u) {
        Ok(u) => u,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                &format!("upstream segment error: {e}"),
            )
        }
    };
    let resp = match tv_fetch(&url).await {
        Ok(r) => r,
        Err(e) => {
            return err(
                StatusCode::BAD_GATEWAY,
                &format!("upstream segment error: {e}"),
            )
        }
    };
    let ctype = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let is_playlist = reqwest::Url::parse(&url)
        .map(|u| u.path().contains(".m3u8"))
        .unwrap_or(false)
        || ctype.to_lowercase().contains("mpegurl");
    if is_playlist {
        let txt = read_capped_text(resp, 4 * 1024 * 1024).await;
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
            .header("content-security-policy", "sandbox")
            .body(Body::from(rewrite_playlist(&cid, &url, &txt)))
            .unwrap();
    }
    use futures_util::StreamExt;
    let stream = resp
        .bytes_stream()
        .map(|chunk| chunk.map_err(std::io::Error::other));
    Response::builder()
        // ctype upstream disaring: text/html dari URL publik tidak
        // boleh dieksekusi di origin dashboard
        .header(header::CONTENT_TYPE, safe_media_ctype(&ctype))
        .header("content-security-policy", "sandbox")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn tv_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&state.cfg, &headers, q.token.as_deref()) {
        return r;
    }
    static_file(&state, "tv.html")
}

// ---------------- Security engines ----------------

fn engines_db(state: &AppState) -> std::path::PathBuf {
    state.cfg.data_dir.join("security_engines.json")
}

fn load_engines(state: &AppState) -> Value {
    read_json(&engines_db(state))
        .unwrap_or_else(|| json!({"waf": "coraza", "crowdsec": {"enabled": true, "mode": "detect"}}))
}

fn save_engines(state: &AppState, cfg: &mut Value) {
    cfg["waf"] = json!("coraza");
    cfg["updated"] = json!(now_iso());
    write_json(&engines_db(state), cfg, 0o600);
}

fn crowdsec_status(state: &AppState) -> Value {
    let docker = state.docker();
    let mut base = json!({
        "container": docker.container_status("ts-crowdsec"),
        "bouncer": docker.container_status("crowdsec-firewall-bouncer"),
    });
    base["bouncer_service"] = json!(match std::process::Command::new("systemctl")
        .args(["is-active", "crowdsec-firewall-bouncer"])
        .output()
    {
        Ok(out) => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if s.is_empty() {
                String::from_utf8_lossy(&out.stderr).trim().to_string()
            } else {
                s
            }
        }
        Err(e) => format!("error: {e}"),
    });
    let r = docker.exec("ts-crowdsec", &["cscli", "metrics"], 15);
    base["metrics"] = json!(r.output);
    base
}

async fn api_security_engines(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(json!({
        "config": load_engines(&state),
        "status": {"coraza": state.waf_status(), "crowdsec": crowdsec_status(&state)},
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EnginesForm {
    #[serde(default = "default_false")]
    crowdsec_enabled: String,
    #[serde(default = "default_detect")]
    crowdsec_mode: String,
}
fn default_detect() -> String { "detect".to_string() }

async fn api_security_engines_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<EnginesForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mode = if ["detect", "block"].contains(&form.crowdsec_mode.as_str()) {
        form.crowdsec_mode.clone()
    } else {
        "detect".to_string()
    };
    let enabled = form.crowdsec_enabled == "true";
    let mut cfg = load_engines(&state);
    cfg["waf"] = json!("coraza");
    cfg["crowdsec"] = json!({"enabled": enabled, "mode": mode});
    save_engines(&state, &mut cfg);
    // Python: docker compose --profile crowdsec up / docker stop.
    // Rust via Docker API: start/stop container existing (beda tercatat).
    let (cmd, result) = if enabled {
        (
            "docker start ts-crowdsec",
            state.docker().start_container("ts-crowdsec"),
        )
    } else {
        (
            "docker stop ts-crowdsec",
            state.docker().stop_container("ts-crowdsec"),
        )
    };
    let out = match result {
        Ok(msg) => json!({"cmd": cmd, "code": 0, "stdout": msg, "stderr": ""}),
        Err(e) => json!({"cmd": cmd, "code": 1, "stdout": "", "stderr": e}),
    };
    Json(json!({
        "status": "ok",
        "config": cfg,
        "note": "CrowdSec auto-managed from dashboard.",
        "results": [out],
    }))
    .into_response()
}

async fn api_security_engines_reload(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let mut out = Vec::new();
    match state.docker().start_container("ts-crowdsec") {
        Ok(msg) => out.push(json!({"cmd": "docker start ts-crowdsec", "code": 0, "stdout": msg, "stderr": ""})),
        Err(e) => out.push(json!({"cmd": "docker start ts-crowdsec", "code": 1, "stdout": "", "stderr": e})),
    }
    match std::process::Command::new("systemctl")
        .args(["restart", "crowdsec-firewall-bouncer"])
        .output()
    {
        Ok(o) => out.push(json!({
            "cmd": "systemctl restart crowdsec-firewall-bouncer",
            "code": o.status.code().unwrap_or(-1),
            "stdout": tail(&String::from_utf8_lossy(&o.stdout), 400),
            "stderr": tail(&String::from_utf8_lossy(&o.stderr), 400),
        })),
        Err(e) => out.push(json!({
            "cmd": "systemctl restart crowdsec-firewall-bouncer",
            "error": e.to_string(),
        })),
    }
    Json(json!({"status": "ok", "results": out})).into_response()
}

// ---------------- CLI reset-admin ----------------

fn reset_admin_cli(cfg: &Config, email_arg: Option<String>) -> i32 {
    let old = load_admin(cfg).unwrap_or(json!({}));
    let email = email_arg
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| old["email"].as_str().unwrap_or_default().to_string());
    if !email.contains('@') || !email.contains('.') {
        eprintln!("Email tidak valid. Berikan sebagai argumen: turboshield-dashboard reset-admin email@domain.id");
        return 2;
    }
    let password = token_urlsafe(18);
    let salt = token_hex(16);
    let rec = json!({
        "email": email,
        "salt": salt,
        "hash": hash_password(&password, &salt),
        "created": now_iso(),
        "reset_via": "cli",
    });
    let _ = std::fs::create_dir_all(&cfg.data_dir);
    write_json(&cfg.cred_file(), &rec, 0o600);
    if cfg.sess_file().exists() {
        write_text(&cfg.sess_file(), "{}", 0o600);
    }
    // audit trail gaya reset_admin.py
    use std::io::Write;
    if let Ok(mut fh) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cfg.admin_audit())
    {
        let _ = writeln!(
            fh,
            "{}",
            json!({
                "ts": now_iso(),
                "action": "password_reset_cli",
                "ip": "host-cli",
                "email": email,
                "detail": "semua sesi dicabut",
            })
        );
    }
    chmod(&cfg.admin_audit(), 0o600);
    println!("Password admin TurboShield berhasil di-reset.");
    println!("Email:    {email}");
    println!("Password: {password}");
    println!("Simpan sekarang — hanya ditampilkan sekali. Semua sesi lama dicabut.");
    0
}

// ---------------- Main ----------------

#[tokio::main]
async fn main() {
    let cfg = Config::from_env();
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("reset-admin") {
        std::process::exit(reset_admin_cli(&cfg, args.get(2).cloned()));
    }
    let state = AppState {
        store: Arc::new(ThreatStore::new(&cfg.data_dir)),
        analytics: Arc::new(analytics::Analytics::new(&cfg.data_dir)),
        proxy: Arc::new(proxy::Proxy::new(cfg.clone())),
        cfg: cfg.clone(),
        worker: Arc::new(Mutex::new(WorkerState::default())),
        alert_sent: Arc::new(Mutex::new(VecDeque::new())),
    };
    if std::env::var("TS_BACKGROUND_WORKER").as_deref() != Ok("0") {
        tokio::spawn(worker_loop(state.clone()));
    }
    let app = Router::new()
        .route("/", get(root))
        .route("/assets/{*path}", get(assets))
        .route("/api/setup", post(api_setup))
        .route("/api/login", post(api_login))
        .route("/api/account/password", post(api_change_password))
        .route("/api/logout", post(api_logout))
        .route("/api/csrf", get(api_csrf))
        .route("/api/overview", get(api_overview))
        .route("/api/threats", get(api_threats))
        .route("/api/threats/export", get(api_threats_export))
        .route("/api/logs/status", get(api_logs_status))
        .route("/api/logs/audit", get(api_logs_audit))
        .route("/api/logs/rotate", post(api_logs_rotate))
        .route("/api/admin-audit", get(api_admin_audit))
        .route("/api/waf", get(api_waf_get).post(api_waf_set))
        .route("/api/custom-rules", get(api_custom_get).post(api_custom_set))
        .route("/api/health", get(api_health))
        .route("/api/bootstrap", get(api_bootstrap))
        .route("/api/proxy-hosts", get(api_hosts_list).post(api_hosts_save))
        .route("/api/proxy-hosts/delete", post(api_hosts_delete))
        .route("/api/rate-limits", get(api_rl_list).post(api_rl_save))
        .route("/api/rate-limits/delete", post(api_rl_delete))
        .route("/api/bot-protection", get(api_bot_get))
        .route("/api/bot-protection/toggle", post(api_bot_toggle))
        .route("/api/bot-protection/mode", post(api_bot_mode))
        .route("/api/bot-protection/custom", post(api_bot_custom))
        .route("/api/proxy-hosts/ssl-letsencrypt", post(api_ssl_le))
        .route("/api/proxy-hosts/ssl-upload", post(api_ssl_upload))
        .route("/api/proxy-hosts/ssl-upload-bundle", post(api_ssl_upload_bundle))
        .route("/api/ai-config", get(api_ai_get).post(api_ai_save))
        .route("/api/ai-config/test", post(api_ai_test))
        .route("/api/integration/librenms", post(api_librenms_save))
        .route("/api/integration/librenms/test", post(api_librenms_test))
        .route("/api/integration/telegram", post(api_tg_save))
        .route("/api/integration/telegram/test", post(api_tg_test))
        .route("/api/streams", get(api_streams_list).post(api_streams_save))
        .route("/api/streams/delete", post(api_streams_delete))
        .route("/api/tv/channels", get(api_tv_channels))
        .route("/api/tv/playlist/{cid}", get(api_tv_playlist))
        .route("/api/tv/proxy/{cid}", get(api_tv_proxy))
        .route("/tv", get(tv_page))
        .route(
            "/api/security-engines",
            get(api_security_engines).post(api_security_engines_set),
        )
        .route(
            "/api/security-engines/crowdsec/reload",
            post(api_security_engines_reload),
        )
        // Fitur OPNsense #1: aliases + IP ACL
        .route(
            "/api/aliases",
            get(features_api::api_aliases_list).post(features_api::api_aliases_save),
        )
        .route("/api/aliases/delete", post(features_api::api_aliases_delete))
        .route("/api/aliases/lookup", get(features_api::api_aliases_lookup))
        .route("/api/aliases/refresh", post(features_api::api_aliases_refresh))
        .route(
            "/api/aliases/quick-block",
            post(features_api::api_aliases_quick_block),
        )
        .route("/api/acl", post(features_api::api_acl_save))
        .route("/api/acl/delete", post(features_api::api_acl_delete))
        // #2: analitik trafik sah
        .route("/api/analytics", get(features_api::api_analytics))
        .route(
            "/api/analytics/ingest",
            post(features_api::api_analytics_ingest),
        )
        // #3: CRS exclusion + DetectionOnly per host
        .route(
            "/api/crs-exclusions",
            get(features_api::api_exclusions_list)
                .post(features_api::api_exclusions_save),
        )
        .route(
            "/api/crs-exclusions/delete",
            post(features_api::api_exclusions_delete),
        )
        .route(
            "/api/crs-exclusions/host-mode",
            post(features_api::api_exclusions_host_mode),
        )
        // #4: live view SSE
        .route("/api/threats/live", get(features_api::api_threats_live))
        // #5: paket proxy host
        .route("/api/proxy-extras", get(features_api::api_proxy_extras))
        .route("/api/schedules", post(features_api::api_schedules_save))
        .route("/api/schedules/delete", post(features_api::api_schedules_delete))
        .route("/api/basic-auth", post(features_api::api_basic_auth_save))
        .route(
            "/api/basic-auth/delete",
            post(features_api::api_basic_auth_delete),
        )
        .route(
            "/api/internal/basic-auth",
            get(features_api::api_internal_basic_auth),
        )
        .route("/api/mtls", post(features_api::api_mtls_save))
        .route("/api/health-history", get(features_api::api_health_history))
        .route(
            "/api/health-history/probe",
            post(features_api::api_health_probe),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_middleware,
        ))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&cfg.bind)
        .await
        .unwrap_or_else(|e| panic!("bind {} gagal: {e}", cfg.bind));
    eprintln!("[TurboShield] dashboard Rust listen {}", cfg.bind);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_guard() {
        assert!(validate_public_url("http://127.0.0.1/x").is_err());
        assert!(validate_public_url("http://10.0.0.1/x").is_err());
        assert!(validate_public_url("http://169.254.169.254/latest").is_err());
        assert!(validate_public_url("file:///etc/passwd").is_err());
        assert!(validate_public_url("https://user:pass@8.8.8.8/x").is_err());
        assert!(validate_public_url("https://8.8.8.8/x").is_ok());
        // trik parsing IPv4
        assert!(validate_public_url("http://2130706433/x").is_err());
        assert!(validate_public_url("http://0x7f000001/x").is_err());
        assert!(validate_public_url("http://0177.0.0.1/x").is_err());
        assert!(validate_public_url("http://127.1/x").is_err());
        assert!(validate_public_url("http://100.64.0.1/x").is_err());
        // IPv6 literal + mapped/compatible/6to4 berisi IPv4 privat
        assert!(validate_public_url("http://[::1]/x").is_err());
        assert!(validate_public_url("http://[::ffff:127.0.0.1]/x").is_err());
        assert!(validate_public_url("http://[::ffff:7f00:1]/x").is_err());
        assert!(validate_public_url("http://[::ffff:10.0.0.1]/x").is_err());
        assert!(validate_public_url("http://[::127.0.0.1]/x").is_err());
        assert!(validate_public_url("http://[2002:7f00:1::]/x").is_err());
        assert!(validate_public_url("http://[fe80::1]/x").is_err());
        assert!(validate_public_url("http://[fd00::1]/x").is_err());
        assert!(validate_public_url("http://[2001:db8::1]/x").is_err());
        assert!(validate_public_url("http://[2606:4700:4700::1111]/x").is_ok());
        assert!(validate_public_url("http://[::ffff:8.8.8.8]/x").is_ok());
    }

    #[test]
    fn tv_ctype_sanitized() {
        assert_eq!(safe_media_ctype("text/html; charset=utf-8"), "application/octet-stream");
        assert_eq!(safe_media_ctype("image/svg+xml"), "application/octet-stream");
        assert_eq!(safe_media_ctype("video/mp2t"), "video/MP2T");
        assert_eq!(safe_media_ctype("video/mp4"), "video/mp4");
    }

    #[test]
    fn csv_formula_neutralized() {
        assert_eq!(csv_safe(&json!("=cmd")), "'=cmd");
        assert_eq!(csv_safe(&json!("/normal")), "/normal");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }

    #[test]
    fn playlist_rewrite() {
        let out = rewrite_playlist(
            "tvri-nasional",
            "https://example.com/live/main.m3u8",
            "#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI=\"key.bin\"\nseg1.ts\n",
        );
        assert!(out.contains("/api/tv/proxy/tvri-nasional?u="));
        assert!(!out.contains("seg1.ts\n"));
    }

    #[test]
    fn channels_embedded() {
        assert_eq!(tv_channels().len(), 51);
    }

    #[test]
    fn waf_settings_validate_render_parse() {
        let cfg = WafSettings::default();
        assert!(validate_waf_settings(&cfg).is_ok());
        let rendered = render_managed(&cfg);
        assert!(rendered.contains("SecRuleEngine On"));
        assert!(rendered.contains("tx.blocking_paranoia_level=1"));
        assert!(rendered.contains("tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|"));
        // parse balik dari render
        assert_eq!(parse_setvar_int(&rendered, "inbound_anomaly_score_threshold"), Some(5));
        assert_eq!(parse_pipe_list(&rendered, "allowed_methods").unwrap().len(), 4);
        assert_eq!(parse_directive(&rendered, "SecAuditEngine").as_deref(), Some("RelevantOnly"));
        // injeksi ditolak validator
        let mut bad = cfg.clone();
        bad.allowed_methods = vec!["GET\"\nSecRuleEngine Off".into()];
        assert!(validate_waf_settings(&bad).is_err());
        let mut bad = cfg.clone();
        bad.allowed_content_types = vec!["text/html,evil".into()];
        assert!(validate_waf_settings(&bad).is_err());
        let mut bad = cfg.clone();
        bad.paranoia_level = 9;
        assert!(validate_waf_settings(&bad).is_err());
        let mut bad = cfg.clone();
        bad.allowed_http_versions = vec!["HTTP/9.9".into()];
        assert!(validate_waf_settings(&bad).is_err());
    }

}
