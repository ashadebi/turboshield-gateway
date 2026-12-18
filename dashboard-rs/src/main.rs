//! TurboShield Gateway — dashboard backend (Rust/axum).
//! Pengganti dashboard Python/FastAPI: kontrak /api/*, cookie, CSRF,
//! format file data, dan skema threats.db sama persis, sehingga
//! frontend static lama jalan tanpa diubah dan admin existing tetap
//! bisa login dengan password yang sama.

mod docker;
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

const CSP: &str = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; \
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; \
font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; \
connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
frame-ancestors 'none'";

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
            if !xff.is_empty() {
                return xff.split(',').next().unwrap_or_default().trim().to_string();
            }
        }
    }
    addr.map(|a| a.ip().to_string()).unwrap_or_default()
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
    let is_post_api = req.method() == axum::http::Method::POST
        && req.uri().path().starts_with("/api/");
    let has_csrf_cookie = cookies(req.headers()).contains_key("ts_csrf");
    let secure = cookie_secure(req.headers());
    if is_post_api && !csrf_ok(&state, &req) {
        let mut resp = err(StatusCode::FORBIDDEN, "csrf token tidak valid");
        add_security_headers(&mut resp, has_csrf_cookie, secure);
        return resp;
    }
    let mut resp = next.run(req).await;
    add_security_headers(&mut resp, has_csrf_cookie, secure);
    resp
}

fn add_security_headers(resp: &mut Response, has_csrf_cookie: bool, secure: bool) {
    let h = resp.headers_mut();
    h.insert("content-security-policy", CSP.parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert("referrer-policy", "no-referrer".parse().unwrap());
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
                    if let Some(dt) = chrono::DateTime::from_timestamp(ts, 0) {
                        return dt
                            .with_timezone(&chrono::Local)
                            .format("%Y-%m-%d %H:%M")
                            .to_string();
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
            let wib_now = chrono::Utc::now()
                .with_timezone(&wib())
                .format("%Y-%m-%d %H:%M WIB");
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
        if let Err(resp) = tv_guard(&headers, None) {
            return resp;
        }
        return static_file(&state, "tv.html");
    }
    if load_admin(&state.cfg).is_none() {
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
    if load_admin(&state.cfg).is_some() {
        return err(StatusCode::BAD_REQUEST, "Setup sudah pernah dilakukan.");
    }
    if !form.email.contains('@') || !form.email.contains('.') {
        return err(StatusCode::BAD_REQUEST, "Email tidak valid.");
    }
    let pw = token_urlsafe(12);
    save_admin(&state.cfg, &form.email, &pw);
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
        audit_admin(
            &state.cfg,
            "login_blocked_backoff",
            &ip,
            &format!("sisa {wait} dtk"),
            &form.email,
        );
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("Terlalu banyak percobaan gagal. Coba lagi dalam {wait} detik."),
        );
    }
    let admin_email = admin["email"].as_str().unwrap_or_default();
    let salt = admin["salt"].as_str().unwrap_or_default();
    let expected = admin["hash"].as_str().unwrap_or_default();
    // hash selalu dihitung (hindari timing enumeration email)
    let computed = hash_password(&form.password, salt);
    if form.email.trim().to_lowercase() != admin_email.to_lowercase()
        || !ct_eq(&computed, expected)
    {
        login_failed(&state.cfg, &ip, &form.email);
        audit_admin(&state.cfg, "login_failed", &ip, "", &form.email);
        return err(StatusCode::UNAUTHORIZED, "Email atau password salah.");
    }
    login_succeeded(&state.cfg, &ip, &form.email);
    let (tok, csrf) = new_session(&state.cfg, admin_email);
    audit_admin(&state.cfg, "login_success", &ip, "", admin_email);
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
    let admin = load_admin(&state.cfg).unwrap_or(json!({}));
    let salt = admin["salt"].as_str().unwrap_or_default();
    let expected = admin["hash"].as_str().unwrap_or_default();
    if !ct_eq(&hash_password(&form.current_password, salt), expected) {
        audit_admin(&state.cfg, "password_change_failed", &ip, "", &email);
        return err(StatusCode::UNAUTHORIZED, "Password saat ini salah.");
    }
    if form.new_password.chars().count() < 12 {
        return err(StatusCode::BAD_REQUEST, "Password baru minimal 12 karakter.");
    }
    if form.new_password == form.current_password {
        return err(
            StatusCode::BAD_REQUEST,
            "Password baru tidak boleh sama dengan yang lama.",
        );
    }
    save_admin(
        &state.cfg,
        admin["email"].as_str().unwrap_or_default(),
        &form.new_password,
    );
    let jar = cookies(&headers);
    let keep = sess_key(jar.get("ts_session").map(String::as_str).unwrap_or_default());
    let sessions: Sessions = load_sessions(&state.cfg)
        .into_iter()
        .filter(|(k, _)| *k == keep)
        .collect();
    save_sessions(&state.cfg, &sessions);
    audit_admin(&state.cfg, "password_changed", &ip, "sesi lain dicabut", &email);
    Json(json!({"status": "ok"})).into_response()
}

async fn api_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Response {
    let jar = cookies(&headers);
    let mut sessions = load_sessions(&state.cfg);
    sessions.remove(&sess_key(
        jar.get("ts_session").map(String::as_str).unwrap_or_default(),
    ));
    save_sessions(&state.cfg, &sessions);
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
    let key = sess_key(jar.get("ts_session").map(String::as_str).unwrap_or_default());
    let mut sessions = load_sessions(&state.cfg);
    let rec = sessions.entry(key).or_insert_with(|| json!({}));
    if rec["csrf"].as_str().unwrap_or_default().is_empty() {
        rec["csrf"] = json!(token_urlsafe(32));
        save_sessions(&state.cfg, &sessions);
    }
    Json(json!({"csrf_token": sessions.values().next().map(|_| ()).map(|_| {
        // ambil ulang dari file agar pasti konsisten
        load_sessions(&state.cfg)
            .get(&sess_key(jar.get("ts_session").map(String::as_str).unwrap_or_default()))
            .and_then(|r| r["csrf"].as_str().map(String::from))
            .unwrap_or_default()
    }).unwrap_or_default()}))
    .into_response()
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
    let stamp = chrono::Utc::now()
        .with_timezone(&wib())
        .format("%Y%m%d-%H%M")
        .to_string();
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
    if let Ok(text) = std::fs::read_to_string(state.cfg.admin_audit()) {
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

fn read_managed(state: &AppState) -> (String, i64) {
    let (mut mode, mut thr) = ("On".to_string(), 5i64);
    if let Ok(txt) = std::fs::read_to_string(&state.cfg.managed_rule) {
        for cap in txt.split_whitespace().collect::<Vec<_>>().windows(2) {
            if cap[0] == "SecRuleEngine" {
                mode = cap[1].to_string();
            }
        }
        if let Some(pos) = txt.find("inbound_anomaly_score_threshold=") {
            let rest = &txt[pos + "inbound_anomaly_score_threshold=".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse() {
                thr = n;
            }
        }
    }
    (mode, thr)
}

fn write_managed(state: &AppState, mode: &str, thr: i64) {
    let content = format!(
        "# TurboShield Managed Rules (dikelola dashboard — jangan edit manual)\n\
         SecRuleEngine {mode}\n\
         SecAction \"id:90000,phase:1,pass,nolog,\\\n\
         \x20 setvar:tx.inbound_anomaly_score_threshold={thr},\\\n\
         \x20 setvar:tx.outbound_anomaly_score_threshold=4\"\n"
    );
    write_text(&state.cfg.managed_rule, &content, 0o644);
}

async fn api_waf_get(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let (mode, thr) = read_managed(&state);
    Json(json!({
        "engine_mode": mode, "anomaly_threshold": thr, "waf": state.waf_status(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct WafForm {
    engine_mode: String,
    anomaly_threshold: i64,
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
    if !["On", "DetectionOnly", "Off"].contains(&form.engine_mode.as_str()) {
        return err(StatusCode::BAD_REQUEST, "engine_mode tidak valid.");
    }
    if !(1..=100).contains(&form.anomaly_threshold) {
        return err(StatusCode::BAD_REQUEST, "threshold 1-100.");
    }
    let ip = client_ip(&headers, Some(addr));
    let old = std::fs::read_to_string(&state.cfg.managed_rule).ok();
    write_managed(&state, &form.engine_mode, form.anomaly_threshold);
    let (tok, tmsg) = state.waf_test_config();
    if !tok {
        if let Some(old) = old {
            write_text(&state.cfg.managed_rule, &old, 0o644);
        }
        audit_admin(
            &state.cfg,
            "waf_mode_rejected",
            &ip,
            &format!("nginx -t gagal: {}", tail(&tmsg, 200)),
            &email,
        );
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Config nginx invalid, dibatalkan:\n{}", tail(&tmsg, 400)),
        );
    }
    let (ok, msg) = state.waf_reload();
    audit_admin(
        &state.cfg,
        "waf_mode_changed",
        &ip,
        &format!(
            "mode={} threshold={} reload_ok={ok}",
            form.engine_mode, form.anomaly_threshold
        ),
        &email,
    );
    Json(json!({
        "status": if ok { "ok" } else { "reload_failed" },
        "reload_msg": msg,
        "engine_mode": form.engine_mode,
        "anomaly_threshold": form.anomaly_threshold,
    }))
    .into_response()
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
    write_text(&state.cfg.custom_rule, &form.content, 0o644);
    let (tok, tmsg) = state.waf_test_config();
    if !tok {
        if let Some(old) = old {
            write_text(&state.cfg.custom_rule, &old, 0o644);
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
    for h in &mut hosts {
        let domain = h["domain"].as_str().unwrap_or_default().to_string();
        let upstream = h["upstream"].as_str().unwrap_or_default().to_string();
        h["cert_info"] = state.proxy.cert_info(&domain);
        h["upstream_status"] = proxy::Proxy::check_upstream(&upstream);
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
    // Audit keamanan: domain masuk ke server_name nginx — hanya charset
    // hostname/wildcard, tanpa whitespace/control/;{} (injeksi config).
    if domain.is_empty()
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_*".contains(c))
    {
        return err(StatusCode::BAD_REQUEST, "Domain tidak valid.");
    }
    if form.upstream.trim().is_empty()
        || form
            .upstream
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || ";{}".contains(c))
    {
        return err(
            StatusCode::BAD_REQUEST,
            "Upstream wajib diisi (contoh: 192.168.1.10:3000).",
        );
    }
    let waf_mode = if ["On", "DetectionOnly", "Off"].contains(&form.waf_mode.as_str()) {
        form.waf_mode.clone()
    } else {
        "On".to_string()
    };
    let mut hosts = state.proxy.load_hosts();
    let existing_idx = hosts.iter().position(|h| h["domain"].as_str() == Some(&domain));
    let mut rec = match existing_idx {
        Some(i) => hosts[i].clone(),
        None => json!({"domain": domain, "ssl": {"enabled": false, "force": false}}),
    };
    rec["upstream"] = json!(form.upstream.trim());
    rec["scheme"] = json!(form.scheme);
    rec["websocket"] = json!(form.websocket == "true");
    rec["block_exploits"] = json!(form.block_exploits == "true");
    rec["custom_config"] = json!(form.custom_config);
    rec["waf_mode"] = json!(waf_mode);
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
    state.proxy.write_host_conf(&rec);
    let (ok, msg) = state.proxy.waf_test_config();
    if !ok {
        state.proxy.remove_host_conf(&domain);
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
        "burst": if form.burst > 0 { form.burst } else { (form.rate * 2).max(1) },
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
    let mut rules: Vec<Value> = state
        .proxy
        .load_rl_rules()
        .into_iter()
        .filter(|r| r["id"].as_str() != Some(&rid))
        .collect();
    rules.push(rec.clone());
    state.proxy.save_rl_rules(&rules);
    let host_obj = match host_obj {
        Some(h) => h,
        None => {
            return err(
                StatusCode::BAD_REQUEST,
                &format!("Host '{host_name}' tidak ditemukan di Proxy Manager."),
            )
        }
    };
    state.proxy.write_host_conf(&host_obj);
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
        let rules: Vec<Value> = rules
            .into_iter()
            .filter(|r| r["id"].as_str() != Some(&rid))
            .collect();
        state.proxy.save_rl_rules(&rules);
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
    cfg[&form.section][&form.key]["enabled"] = json!(form.enabled == "true");
    state.proxy.save_bot_config(&cfg);
    state.proxy.regenerate_bot_rule_file();
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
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
    cfg["challenge_mode"] = json!(form.challenge_mode);
    state.proxy.save_bot_config(&cfg);
    state.proxy.regenerate_bot_rule_file();
    let (tok, tmsg) = state.proxy.waf_test_config();
    if !tok {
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
    let (ok, msg) = state.proxy.request_letsencrypt(&domain, &form.le_email);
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

async fn api_ssl_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SslUploadForm>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let domain = form.domain.trim().to_lowercase();
    let (ok, msg) = state
        .proxy
        .save_uploaded_cert(&domain, &form.cert_pem, &form.key_pem);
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
        let (tok, tmsg) = state.proxy.waf_test_config();
        if !tok {
            return err(
                StatusCode::BAD_REQUEST,
                &format!("Config invalid:\n{}", tail(&tmsg, 300)),
            );
        }
        state.proxy.waf_reload();
    }
    Json(json!({
        "status": "ok", "message": msg,
        "cert_info": state.proxy.cert_info(&domain),
    }))
    .into_response()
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
    if rec["enabled"].as_bool().unwrap_or(true) {
        state.proxy.write_stream_conf(&rec);
    } else {
        state.proxy.remove_stream_conf(&name);
    }
    let (ok, msg) = state.proxy.stream_test_config();
    if !ok {
        state.proxy.remove_stream_conf(&name);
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

fn tv_mode() -> String {
    let mode = env_or("TS_TV_MODE", "public").to_lowercase();
    if ["off", "public", "token"].contains(&mode.as_str()) {
        mode
    } else {
        "public".to_string()
    }
}

fn tv_guard(headers: &HeaderMap, query_token: Option<&str>) -> Result<(), Response> {
    match tv_mode().as_str() {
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
fn validate_public_url(url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("skema tidak diizinkan".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("kredensial di URL tidak diizinkan".to_string());
    }
    let host = parsed.host_str().ok_or("host kosong")?;
    let port = parsed
        .port_or_known_default()
        .ok_or("port tidak dikenal")?;
    use std::net::ToSocketAddrs;
    let infos: Vec<std::net::SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS gagal: {e}"))?
        .collect();
    if infos.is_empty() {
        return Err("DNS kosong".to_string());
    }
    for info in infos {
        if !is_global_ip(info.ip()) {
            return Err(format!("alamat non-publik ditolak: {}", info.ip()));
        }
    }
    Ok(parsed)
}

fn is_global_ip(ip: std::net::IpAddr) -> bool {
    // padanan ipaddress.ip_address(...).is_global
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
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80) // link local
        }
    }
}

async fn tv_fetch(url: &str) -> Result<reqwest::Response, String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let mut current = validate_public_url(url)?.to_string();
    for _ in 0..6 {
        let resp = client
            .get(&current)
            .header("User-Agent", "Mozilla/5.0 TurboShield-TV/1.0")
            .header("Accept", "*/*")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if resp.status().is_redirection() {
            if let Some(loc) = resp.headers().get(header::LOCATION) {
                let loc = loc.to_str().map_err(|e| e.to_string())?;
                let next = reqwest::Url::parse(&current)
                    .and_then(|base| base.join(loc))
                    .map_err(|e| e.to_string())?;
                // redirect ke alamat privat = tolak
                current = validate_public_url(next.as_str())?.to_string();
                continue;
            }
        }
        return Ok(resp);
    }
    Err("terlalu banyak redirect".to_string())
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

async fn api_tv_channels(headers: HeaderMap, Query(q): Query<TvQuery>) -> Response {
    if let Err(r) = tv_guard(&headers, q.token.as_deref()) {
        return r;
    }
    Json(json!({"channels": tv_channels()})).into_response()
}

async fn api_tv_playlist(
    headers: HeaderMap,
    AxumPath(cid): AxumPath<String>,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&headers, q.token.as_deref()) {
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
    let txt = resp.text().await.unwrap_or_default();
    let parsed = reqwest::Url::parse(&url).ok();
    let is_dash = parsed
        .as_ref()
        .map(|u| u.path().contains(".mpd"))
        .unwrap_or(false)
        || url.contains("type=dash");
    if is_dash {
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/dash+xml")
            .body(Body::from(txt))
            .unwrap();
    }
    Response::builder()
        .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
        .body(Body::from(rewrite_playlist(&cid, &url, &txt)))
        .unwrap()
}

async fn api_tv_proxy(
    headers: HeaderMap,
    AxumPath(cid): AxumPath<String>,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&headers, q.token.as_deref()) {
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
        let txt = resp.text().await.unwrap_or_default();
        return Response::builder()
            .header(header::CONTENT_TYPE, "application/vnd.apple.mpegurl")
            .body(Body::from(rewrite_playlist(&cid, &url, &txt)))
            .unwrap();
    }
    use futures_util::StreamExt;
    let stream = resp
        .bytes_stream()
        .map(|chunk| chunk.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e)));
    Response::builder()
        .header(header::CONTENT_TYPE, ctype)
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn tv_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TvQuery>,
) -> Response {
    if let Err(r) = tv_guard(&headers, q.token.as_deref()) {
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
}
