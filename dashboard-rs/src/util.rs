//! Util bersama: konfigurasi env, waktu WIB/UTC, kripto (PBKDF2/SHA-256),
//! token acak, baca/tulis JSON data, audit trail admin, sesi, login backoff.
//! Format file mengikuti backend Python apa adanya.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub audit_log: PathBuf,
    pub managed_rule: PathBuf,
    pub custom_rule: PathBuf,
    pub waf_container: String,
    pub stream_container: String,
    pub static_dir: PathBuf,
    pub waf_dir: PathBuf,
    pub docker_sock: PathBuf,
    pub bind: String,
}

impl Config {
    pub fn from_env() -> Self {
        let data_dir = PathBuf::from(env_or("TS_DATA_DIR", "/app/data"));
        let _ = std::fs::create_dir_all(&data_dir);
        Config {
            data_dir,
            audit_log: PathBuf::from(env_or("TS_AUDIT_LOG", "/waf/logs/modsec_audit.log")),
            managed_rule: PathBuf::from(env_or(
                "TS_MANAGED_RULE",
                "/waf/rules/aaa-turboshield-managed.conf",
            )),
            custom_rule: PathBuf::from(env_or(
                "TS_CUSTOM_RULE",
                "/waf/rules/turboshield-custom.conf",
            )),
            waf_container: env_or("TS_WAF_CONTAINER", "ts-waf"),
            stream_container: env_or("TS_STREAM_CONTAINER", "ts-stream"),
            static_dir: PathBuf::from(env_or("TS_STATIC_DIR", "/app/static")),
            waf_dir: PathBuf::from(env_or("TS_WAF_DIR", "/waf")),
            docker_sock: PathBuf::from(env_or("TS_DOCKER_SOCK", "/var/run/docker.sock")),
            bind: env_or("TS_BIND", "0.0.0.0:8181"),
        }
    }
    pub fn cred_file(&self) -> PathBuf {
        self.data_dir.join("admin.json")
    }
    pub fn sess_file(&self) -> PathBuf {
        self.data_dir.join("sessions.json")
    }
    pub fn admin_audit(&self) -> PathBuf {
        self.data_dir.join("admin_audit.log")
    }
    pub fn login_file(&self) -> PathBuf {
        self.data_dir.join("login_attempts.json")
    }
}

// ---------------- Waktu ----------------

pub fn wib() -> FixedOffset {
    FixedOffset::east_opt(7 * 3600).unwrap()
}

/// ISO UTC gaya Python `datetime.now(timezone.utc).isoformat()`.
pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false)
}

pub fn now_wib_str() -> String {
    Utc::now()
        .with_timezone(&wib())
        .format("%Y-%m-%d %H:%M:%S WIB")
        .to_string()
}

/// Parse string waktu ke UTC. Tanpa offset = WIB (waktu lokal container
/// ts-waf) — sama seperti threat_store._parse_time.
pub fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    // ISO dengan offset / Z
    if let Ok(dt) = DateTime::parse_from_rfc3339(&text.replace('Z', "+00:00")) {
        return Some(dt.with_timezone(&Utc));
    }
    // ModSecurity: "Thu Dec 18 ..." — weekday bisa tidak konsisten dgn
    // tanggal; Python strptime mengabaikannya, chrono tidak. Buang prefix.
    let text_owned;
    let text = if text.len() > 4
        && ["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun "]
            .iter()
            .any(|d| text.starts_with(d))
    {
        text_owned = text[4..].to_string();
        &text_owned
    } else {
        text
    };
    const FMTS: &[&str] = &[
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S %Y",
        "%b %d %H:%M:%S%.f %Y",
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
    ];
    for fmt in FMTS {
        if fmt.contains("%z") {
            if let Ok(dt) = DateTime::parse_from_str(text, fmt) {
                return Some(dt.with_timezone(&Utc));
            }
        } else if let Ok(naive) = NaiveDateTime::parse_from_str(text, fmt) {
            return wib()
                .from_local_datetime(&naive)
                .single()
                .map(|dt| dt.with_timezone(&Utc));
        }
    }
    None
}

pub fn to_wib_str(iso_value: &str) -> String {
    match parse_time(iso_value) {
        Some(dt) => dt
            .with_timezone(&wib())
            .format("%Y-%m-%d %H:%M:%S WIB")
            .to_string(),
        None => iso_value.to_string(),
    }
}

// ---------------- Kripto & token ----------------

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// PBKDF2-HMAC-SHA256 200k iterasi — identik hashlib.pbkdf2_hmac Python.
pub fn hash_password(pw: &str, salt: &str) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt.as_bytes());
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut mac = HmacSha256::new_from_slice(pw.as_bytes()).unwrap();
    mac.update(&block);
    let mut u = mac.finalize().into_bytes();
    let mut out = u;
    for _ in 1..200_000 {
        let mut mac = HmacSha256::new_from_slice(pw.as_bytes()).unwrap();
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    hex(&out)
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// secrets.token_urlsafe(n): n byte acak -> base64url tanpa padding.
pub fn token_urlsafe(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// secrets.token_hex(n): n byte acak -> hex.
pub fn token_hex(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex(&buf)
}

pub fn uuid8() -> String {
    token_hex(4)
}

// ---------------- File JSON ----------------

pub fn read_json(path: &Path) -> Option<Value> {
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

/// Tulis atomik (tmp + rename) + chmod. Format isi sama seperti Python.
pub fn write_json(path: &Path, value: &Value, mode: u32) {
    let txt = serde_json::to_string_pretty(value).unwrap_or_default();
    write_text(path, &txt, mode);
}

pub fn write_text(path: &Path, txt: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("tmp-{}", token_hex(4)));
    if std::fs::write(&tmp, txt).is_ok() {
        chmod(&tmp, mode);
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::write(path, txt);
            let _ = std::fs::remove_file(&tmp);
        }
        chmod(path, mode);
    }
}

pub fn chmod(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

// ---------------- Audit trail admin ----------------

pub fn audit_admin(cfg: &Config, action: &str, ip: &str, detail: &str, email: &str) {
    let rec = json!({
        "ts": now_iso(),
        "ts_wib": now_wib_str(),
        "action": action,
        "ip": ip,
        "email": email,
        "detail": detail.chars().take(500).collect::<String>(),
    });
    use std::io::Write;
    if let Ok(mut fh) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cfg.admin_audit())
    {
        let _ = writeln!(fh, "{rec}");
    }
    chmod(&cfg.admin_audit(), 0o600);
}

// ---------------- Admin & sesi ----------------

pub fn load_admin(cfg: &Config) -> Option<Value> {
    read_json(&cfg.cred_file())
}

pub fn save_admin(cfg: &Config, email: &str, pw: &str) {
    let salt = token_hex(16);
    let rec = json!({
        "email": email,
        "salt": salt,
        "hash": hash_password(pw, &salt),
        "created": now_iso(),
    });
    write_json(&cfg.cred_file(), &rec, 0o600);
}

pub type Sessions = BTreeMap<String, Value>;

pub fn load_sessions(cfg: &Config) -> Sessions {
    match read_json(&cfg.sess_file()) {
        Some(Value::Object(map)) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

pub fn save_sessions(cfg: &Config, sessions: &Sessions) {
    let value = Value::Object(sessions.clone().into_iter().collect());
    // Python json.dumps tanpa indent untuk sessions.json
    let txt = serde_json::to_string(&value).unwrap_or_default();
    write_text(&cfg.sess_file(), &txt, 0o600);
}

pub fn sess_key(tok: &str) -> String {
    sha256_hex(tok.as_bytes())
}

pub fn new_session(cfg: &Config, email: &str) -> (String, String) {
    let mut sessions = load_sessions(cfg);
    let tok = token_urlsafe(32);
    let csrf = token_urlsafe(32);
    sessions.insert(
        sess_key(&tok),
        json!({"email": email, "ts": now_unix_f64(), "csrf": csrf}),
    );
    save_sessions(cfg, &sessions);
    (tok, csrf)
}

/// Email pemilik sesi valid, atau None. Sesi >24 jam dihapus.
pub fn valid_session(cfg: &Config, tok: Option<&str>) -> Option<String> {
    let tok = tok?;
    if tok.is_empty() {
        return None;
    }
    let mut sessions = load_sessions(cfg);
    let rec = sessions.get(&sess_key(tok))?.clone();
    let ts = rec.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
    if now_unix_f64() - ts > 86400.0 {
        sessions.remove(&sess_key(tok));
        save_sessions(cfg, &sessions);
        return None;
    }
    rec.get("email").and_then(Value::as_str).map(String::from)
}

pub fn now_unix_f64() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

// ---------------- Login backoff ----------------

fn load_login_state(cfg: &Config) -> BTreeMap<String, Value> {
    match read_json(&cfg.login_file()) {
        Some(Value::Object(map)) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

fn save_login_state(cfg: &Config, state: &BTreeMap<String, Value>) {
    let value = Value::Object(state.clone().into_iter().collect());
    let txt = serde_json::to_string(&value).unwrap_or_default();
    write_text(&cfg.login_file(), &txt, 0o600);
}

fn login_key(ip: &str, email: &str) -> String {
    format!("{ip}|{}", email.trim().to_lowercase())
}

pub fn login_blocked(cfg: &Config, ip: &str, email: &str) -> i64 {
    let state = load_login_state(cfg);
    match state.get(&login_key(ip, email)) {
        Some(rec) => {
            let until = rec.get("blocked_until").and_then(Value::as_f64).unwrap_or(0.0);
            let wait = (until - now_unix_f64()) as i64;
            if wait > 0 {
                wait
            } else {
                0
            }
        }
        None => 0,
    }
}

pub fn login_failed(cfg: &Config, ip: &str, email: &str) {
    let mut state = load_login_state(cfg);
    let key = login_key(ip, email);
    let mut rec = state.get(&key).cloned().unwrap_or_else(|| json!({"fails": 0, "blocked_until": 0}));
    let fails = rec.get("fails").and_then(Value::as_i64).unwrap_or(0) + 1;
    rec["fails"] = json!(fails);
    if fails >= 5 {
        let delay = (30i64 * 2i64.pow((fails - 5).min(20) as u32)).min(900);
        rec["blocked_until"] = json!(now_unix_f64() + delay as f64);
    }
    rec["last"] = json!(now_unix_f64());
    state.insert(key, rec);
    let now = now_unix_f64();
    state.retain(|_, v| now - v.get("last").and_then(Value::as_f64).unwrap_or(0.0) < 86400.0);
    save_login_state(cfg, &state);
}

pub fn login_succeeded(cfg: &Config, ip: &str, email: &str) {
    let mut state = load_login_state(cfg);
    state.remove(&login_key(ip, email));
    save_login_state(cfg, &state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_python() {
        // hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 200000).hex()
        // dihitung dengan Python 3.12 untuk vektor uji ini.
        assert_eq!(
            hash_password("password", "salt"),
            "ca64cfe28ca5559c62fba4afcb19f26889a67d5b135e571bffb087647e01becd"
        );
    }

    #[test]
    fn parse_time_naive_is_wib() {
        let dt = parse_time("2026-12-18 07:00:00").unwrap();
        assert_eq!(dt.format("%H:%M").to_string(), "00:00"); // 07:00 WIB = 00:00 UTC
        let dt = parse_time("Thu Dec 18 07:00:00 2026").unwrap();
        assert_eq!(dt.format("%H:%M").to_string(), "00:00");
    }

    #[test]
    fn token_shapes() {
        assert_eq!(token_hex(16).len(), 32);
        assert!(!token_urlsafe(32).contains('='));
    }
}
