//! Util bersama: konfigurasi env, waktu WIB/UTC, kripto (PBKDF2/SHA-256),
//! token acak, baca/tulis JSON data, audit trail admin, sesi, login backoff.
//! Format file mengikuti backend Python apa adanya.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

/// Lock proses untuk read-modify-write file state (sesi, login backoff,
/// admin). Tanpa ini request paralel saling menimpa: sesi yang dicabut
/// bisa bangkit lagi dan hitungan gagal login hilang (bypass backoff).
fn state_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub audit_log: PathBuf,
    pub access_log: PathBuf,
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
        let audit_log = PathBuf::from(env_or("TS_AUDIT_LOG", "/waf/logs/modsec_audit.log"));
        // TS_ACCESS_LOG default sejajar audit log (mount /waf/logs sama
        // dengan /var/log/turboshield di container WAF).
        let access_log = PathBuf::from(env_or(
            "TS_ACCESS_LOG",
            &audit_log
                .parent()
                .map(|p| p.join("access.log").to_string_lossy().to_string())
                .unwrap_or_else(|| "/waf/logs/access.log".to_string()),
        ));
        Config {
            data_dir,
            audit_log,
            access_log,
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
// Migrasi chrono -> crate `time` (2 Jan 2027): chrono ditandai
// unmaintained (RUSTSEC-2026-0543). Format keluaran & perilaku parse
// dipertahankan persis: ISO UTC mikrodetik +00:00, naive = WIB.

pub fn wib() -> UtcOffset {
    UtcOffset::from_hms(7, 0, 0).unwrap()
}

pub fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// ISO UTC gaya Python `datetime.now(timezone.utc).isoformat()`.
pub fn iso_micros(dt: OffsetDateTime) -> String {
    let dt = dt.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}+00:00",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.microsecond()
    )
}

pub fn now_iso() -> String {
    iso_micros(now_utc())
}

/// Format generik token sederhana: %Y %m %d %H %M %S %b (bulan Inggris
/// singkat) — hanya token yang dipakai codebase ini.
pub fn fmt_dt(dt: OffsetDateTime, fmt: &str) -> String {
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut out = String::with_capacity(fmt.len() + 8);
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&format!("{:04}", dt.year())),
            Some('m') => out.push_str(&format!("{:02}", dt.month() as u8)),
            Some('d') => out.push_str(&format!("{:02}", dt.day())),
            Some('H') => out.push_str(&format!("{:02}", dt.hour())),
            Some('M') => out.push_str(&format!("{:02}", dt.minute())),
            Some('S') => out.push_str(&format!("{:02}", dt.second())),
            Some('b') => out.push_str(MON[(dt.month() as u8 - 1) as usize]),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

pub fn fmt_wib(dt: OffsetDateTime, fmt: &str) -> String {
    fmt_dt(dt.to_offset(wib()), fmt)
}

pub fn now_wib_str() -> String {
    fmt_wib(now_utc(), "%Y-%m-%d %H:%M:%S WIB")
}

fn month_from_name(name: &str) -> Option<Month> {
    Some(match name {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    })
}

fn make_dt(
    year: i32,
    month: Month,
    day: u8,
    h: u8,
    mi: u8,
    sec: u8,
    micros: u32,
    offset: UtcOffset,
) -> Option<OffsetDateTime> {
    let date = Date::from_calendar_date(year, month, day).ok()?;
    let time = Time::from_hms_micro(h, mi, sec, micros).ok()?;
    Some(PrimitiveDateTime::new(date, time).assume_offset(offset))
}

fn parse_hms(s: &str) -> Option<(u8, u8, u8, u32)> {
    let (hms, micros) = match s.split_once('.') {
        Some((h, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut digits = frac.to_string();
            while digits.len() < 6 {
                digits.push('0');
            }
            (h, digits[..6].parse::<u32>().ok()?)
        }
        None => (s, 0),
    };
    let p: Vec<&str> = hms.split(':').collect();
    if p.len() != 3 {
        return None;
    }
    Some((
        p[0].parse().ok()?,
        p[1].parse().ok()?,
        p[2].parse().ok()?,
        micros,
    ))
}

/// Offset akhir string: Z, GMT/UTC, +07:00, +0700, +07. Mengembalikan
/// (sisa string, offset) bila ketemu; naive (None) berarti WIB.
fn split_offset(text: &str) -> (&str, Option<UtcOffset>) {
    let t = text.trim_end();
    if let Some(rest) = t.strip_suffix('Z') {
        return (rest.trim_end(), Some(UtcOffset::UTC));
    }
    for tz in [" GMT", " UTC"] {
        if let Some(rest) = t.strip_suffix(tz) {
            return (rest.trim_end(), Some(UtcOffset::UTC));
        }
    }
    // Cari tanda +/- offset di bagian akhir (sesudah spasi/T terakhir
    // yang memuat jam), pola +HH, +HHMM, +HH:MM.
    let bytes = t.as_bytes();
    for i in (0..bytes.len()).rev() {
        if bytes[i] == b'+' || bytes[i] == b'-' {
            // Tanda tanggal YYYY-MM-DD ada di posisi 4/7 tanpa jam
            // sebelumnya; offset selalu sesudah jam (ada ':' sebelum).
            if !t[..i].contains(':') {
                break;
            }
            let tail = &t[i + 1..];
            let digits: String = tail.chars().filter(|c| *c != ':').collect();
            if tail.len() != digits.len() + tail.matches(':').count()
                || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                break;
            }
            let (hh, mm) = match digits.len() {
                2 => (digits.parse::<i8>().ok(), Some(0i8)),
                4 => (
                    digits[..2].parse::<i8>().ok(),
                    digits[2..].parse::<i8>().ok(),
                ),
                _ => (None, None),
            };
            if let (Some(hh), Some(mm)) = (hh, mm) {
                let sign: i8 = if bytes[i] == b'-' { -1 } else { 1 };
                if let Ok(off) = UtcOffset::from_hms(sign * hh, sign * mm, 0) {
                    return (t[..i].trim_end(), Some(off));
                }
            }
            break;
        }
    }
    (t, None)
}

/// Parse string waktu ke UTC. Tanpa offset = WIB (waktu lokal container
/// ts-waf) — sama seperti threat_store._parse_time.
/// Format yang diterima (sama seperti versi chrono):
/// RFC3339/ISO offset, ISO naive, "YYYY-MM-DD HH:MM:SS[.f]",
/// "Mon DD HH:MM:SS[.f] YYYY" (ModSecurity/openssl, weekday prefix
/// diabaikan), "DD/Mon/YYYY:HH:MM:SS [offset]" (combined log nginx).
pub fn parse_time(value: &str) -> Option<OffsetDateTime> {
    let text = value.trim();
    if text.is_empty() {
        return None;
    }
    // ModSecurity: "Thu Dec 18 ..." — weekday bisa tidak konsisten dgn
    // tanggal; Python strptime mengabaikannya. Buang prefix.
    let text = if text.len() > 4
        && ["Mon ", "Tue ", "Wed ", "Thu ", "Fri ", "Sat ", "Sun "]
            .iter()
            .any(|d| text.starts_with(d))
    {
        &text[4..]
    } else {
        text
    };
    let (body, offset) = split_offset(text);
    let offset = offset.unwrap_or_else(wib);
    let body = body.trim();

    // DD/Mon/YYYY:HH:MM:SS (combined log)
    if body.len() > 11 && body.as_bytes().get(2) == Some(&b'/') {
        let (date_part, time_part) = body.split_once(':')?;
        let dp: Vec<&str> = date_part.split('/').collect();
        if dp.len() == 3 {
            let (h, mi, sec, micros) = parse_hms(time_part.trim())?;
            return make_dt(
                dp[2].parse().ok()?,
                month_from_name(dp[1])?,
                dp[0].parse().ok()?,
                h,
                mi,
                sec,
                micros,
                offset,
            )
            .map(|dt| dt.to_offset(UtcOffset::UTC));
        }
        return None;
    }

    // Mon DD HH:MM:SS[.f] YYYY (ModSecurity / openssl)
    let fields: Vec<&str> = body.split_whitespace().collect();
    if fields.len() == 4 {
        if let Some(month) = month_from_name(fields[0]) {
            let (h, mi, sec, micros) = parse_hms(fields[2])?;
            return make_dt(
                fields[3].parse().ok()?,
                month,
                fields[1].parse().ok()?,
                h,
                mi,
                sec,
                micros,
                offset,
            )
            .map(|dt| dt.to_offset(UtcOffset::UTC));
        }
    }

    // YYYY-MM-DD[T ]HH:MM:SS[.f]
    let (date_part, time_part) = body
        .split_once('T')
        .or_else(|| body.split_once(' '))?;
    let dp: Vec<&str> = date_part.split('-').collect();
    if dp.len() != 3 {
        return None;
    }
    let month = Month::try_from(dp[1].parse::<u8>().ok()?).ok()?;
    let (h, mi, sec, micros) = parse_hms(time_part.trim())?;
    make_dt(
        dp[0].parse().ok()?,
        month,
        dp[2].parse().ok()?,
        h,
        mi,
        sec,
        micros,
        offset,
    )
    .map(|dt| dt.to_offset(UtcOffset::UTC))
}

pub fn to_wib_str(iso_value: &str) -> String {
    match parse_time(iso_value) {
        Some(dt) => fmt_wib(dt, "%Y-%m-%d %H:%M:%S WIB"),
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
    // Audit keamanan: tmp dibuat create_new + 0600 sejak awal. Sebelumnya
    // tmp mengikuti umask (sering 0644) lalu di-chmod — ada jendela file
    // secret (admin/sessions/ai_config) terbaca user lain, dan tmp sisa
    // crash tetap 0644. Rename mengganti symlink tujuan, tidak
    // mengikutinya; fallback tulis-langsung (mengikuti symlink) dibuang.
    let tmp = path.with_extension(format!("tmp-{}", token_hex(8)));
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut fh = opts.open(&tmp)?;
        fh.write_all(txt.as_bytes())?;
        fh.sync_all()?;
        Ok(())
    })();
    if written.is_ok() {
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        chmod(path, mode);
    }
}


/// Tulis in-place untuk file config yang di-bind-mount sebagai FILE
/// tunggal ke container ts-waf (ratelimit-zones.conf, managed/custom/
/// bot rule). Atomic rename di write_text mengganti inode host,
/// sedangkan container tetap memegang inode lama — config baru tidak
/// pernah terlihat nginx (terbukti validasi vsaas 18 Des 2026:
/// log_format ts_access tidak sampai, host baru ditolak nginx -t).
/// In-place truncate mempertahankan inode. Symlink tetap tidak
/// diikuti (O_NOFOLLOW); file baru dibuat 0600 lalu chmod ke mode.
pub fn write_text_bind_mount(path: &Path, txt: &str, mode: u32) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        // O_NOFOLLOW (Linux): tolak symlink, jangan ikuti ke target lain.
        opts.custom_flags(0o400000);
    }
    if let Ok(mut fh) = opts.open(path) {
        let _ = fh.write_all(txt.as_bytes());
        let _ = fh.sync_all();
        drop(fh);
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
    // Rotasi kasar anti disk-fill: audit ditulis juga untuk login gagal
    // tanpa auth, jadi ukurannya tidak boleh tumbuh tanpa batas.
    static AUDIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _guard = AUDIT_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let audit_path = cfg.admin_audit();
    if audit_path.metadata().map(|m| m.len()).unwrap_or(0) > 10 * 1024 * 1024 {
        let rotated = audit_path.with_extension("log.1");
        let _ = std::fs::rename(&audit_path, &rotated);
        chmod(&rotated, 0o600);
    }
    let rec = json!({
        "ts": now_iso(),
        "ts_wib": now_wib_str(),
        "action": action,
        "ip": ip,
        "email": email,
        "detail": detail.chars().take(500).collect::<String>(),
    });
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut fh) = opts.open(&audit_path) {
        let _ = writeln!(fh, "{rec}");
    }
    chmod(&audit_path, 0o600);
}

// ---------------- Admin & sesi ----------------

pub fn load_admin(cfg: &Config) -> Option<Value> {
    read_json(&cfg.cred_file())
}

/// File admin ada (walau isinya rusak). Setup pertama hanya boleh bila
/// file benar-benar belum ada — admin.json korup tidak boleh membuka
/// setup tanpa auth (pengambilalihan); pemulihan lewat reset-admin CLI.
pub fn admin_exists(cfg: &Config) -> bool {
    cfg.cred_file().exists()
}

/// Setup atomik: false bila admin sudah ada. Mencegah dua setup paralel
/// saling menimpa dan setup ulang saat file korup.
pub fn save_admin_if_absent(cfg: &Config, email: &str, pw: &str) -> bool {
    let _guard = state_lock();
    if admin_exists(cfg) {
        return false;
    }
    save_admin(cfg, email, pw);
    true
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
    let _guard = state_lock();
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
    let _guard = state_lock();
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

/// Cabut satu sesi (logout) secara atomik.
pub fn remove_session(cfg: &Config, tok: &str) {
    let _guard = state_lock();
    let mut sessions = load_sessions(cfg);
    sessions.remove(&sess_key(tok));
    save_sessions(cfg, &sessions);
}

/// Cabut semua sesi kecuali satu kunci (ganti password) secara atomik —
/// request paralel tidak bisa membangkitkan sesi yang dicabut.
pub fn retain_only_session(cfg: &Config, keep_key: &str) {
    let _guard = state_lock();
    let sessions: Sessions = load_sessions(cfg)
        .into_iter()
        .filter(|(k, _)| k == keep_key)
        .collect();
    save_sessions(cfg, &sessions);
}

/// CSRF token sesi; buat bila belum ada (sesi lama format Python).
/// None bila sesi tidak ada/kedaluwarsa.
pub fn session_csrf(cfg: &Config, tok: &str) -> Option<String> {
    let _guard = state_lock();
    let mut sessions = load_sessions(cfg);
    let rec = sessions.get_mut(&sess_key(tok))?;
    let ts = rec.get("ts").and_then(Value::as_f64).unwrap_or(0.0);
    if now_unix_f64() - ts > 86400.0 {
        return None;
    }
    if rec["csrf"].as_str().unwrap_or_default().is_empty() {
        rec["csrf"] = json!(token_urlsafe(32));
        let csrf = rec["csrf"].as_str().unwrap_or_default().to_string();
        save_sessions(cfg, &sessions);
        return Some(csrf);
    }
    rec["csrf"].as_str().map(String::from)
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
    let _guard = state_lock();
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
    // Cap jumlah entri: rotasi email/IP tidak boleh menumbuhkan file
    // (dan biaya rewrite-nya) tanpa batas.
    while state.len() > 10_000 {
        let oldest = state
            .iter()
            .min_by(|a, b| {
                let la = a.1.get("last").and_then(Value::as_f64).unwrap_or(0.0);
                let lb = b.1.get("last").and_then(Value::as_f64).unwrap_or(0.0);
                la.partial_cmp(&lb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                state.remove(&k);
            }
            None => break,
        }
    }
    save_login_state(cfg, &state);
}

pub fn login_succeeded(cfg: &Config, ip: &str, email: &str) {
    let _guard = state_lock();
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
        assert_eq!(fmt_dt(dt, "%H:%M"), "00:00"); // 07:00 WIB = 00:00 UTC
        let dt = parse_time("Thu Dec 18 07:00:00 2026").unwrap();
        assert_eq!(fmt_dt(dt, "%H:%M"), "00:00");
    }

    #[test]
    fn parse_time_formats_match_chrono_era() {
        // RFC3339 Z + fraksi -> UTC sama, iso_micros format lama.
        let dt = parse_time("2026-12-18T00:00:00.123456Z").unwrap();
        assert_eq!(iso_micros(dt), "2026-12-18T00:00:00.123456+00:00");
        // Offset +07:00 = WIB.
        let dt = parse_time("2026-12-18T07:00:00+07:00").unwrap();
        assert_eq!(fmt_dt(dt, "%H:%M"), "00:00");
        // Offset tanpa titik dua (combined/ISO %z).
        let dt = parse_time("2026-12-18T07:00:00+0700").unwrap();
        assert_eq!(fmt_dt(dt, "%H:%M"), "00:00");
        // Combined log nginx.
        let dt = parse_time("18/Dec/2026:07:00:00 +0700").unwrap();
        assert_eq!(fmt_dt(dt, "%Y-%m-%d %H:%M"), "2026-12-18 00:00");
        // openssl GMT.
        let dt = parse_time("Dec 18 00:00:00 2026 GMT").unwrap();
        assert_eq!(fmt_dt(dt, "%d %b %Y %H:%M"), "18 Dec 2026 00:00");
        // Naive fraksi = WIB.
        let dt = parse_time("2026-12-18 07:00:00.5").unwrap();
        assert_eq!(iso_micros(dt), "2026-12-18T00:00:00.500000+00:00");
        // Invalid ditolak, bukan panik.
        assert!(parse_time("2026-13-40 99:99:99").is_none());
        assert!(parse_time("bukan waktu").is_none());
        assert!(parse_time("").is_none());
        // Round-trip now_iso.
        let n = now_iso();
        assert!(n.ends_with("+00:00") && n.len() == 32, "{n}");
        assert!(parse_time(&n).is_some());
    }

    #[test]
    fn session_revoke_atomic_and_csrf() {
        let dir = std::env::temp_dir().join(format!("ts-test-{}", token_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            data_dir: dir.clone(),
            audit_log: dir.join("a.log"),
            access_log: dir.join("access.log"),
            managed_rule: dir.join("m.conf"),
            custom_rule: dir.join("c.conf"),
            waf_container: "x".into(),
            stream_container: "y".into(),
            static_dir: dir.clone(),
            waf_dir: dir.clone(),
            docker_sock: dir.join("d.sock"),
            bind: "127.0.0.1:0".into(),
        };
        assert!(!admin_exists(&cfg));
        assert!(save_admin_if_absent(&cfg, "a@b.id", "password-uji-123"));
        assert!(!save_admin_if_absent(&cfg, "evil@b.id", "password-uji-456"));
        let (tok1, csrf1) = new_session(&cfg, "a@b.id");
        let (tok2, _) = new_session(&cfg, "a@b.id");
        assert_eq!(session_csrf(&cfg, &tok1).as_deref(), Some(csrf1.as_str()));
        retain_only_session(&cfg, &sess_key(&tok1));
        assert!(valid_session(&cfg, Some(&tok1)).is_some());
        assert!(valid_session(&cfg, Some(&tok2)).is_none());
        remove_session(&cfg, &tok1);
        assert!(valid_session(&cfg, Some(&tok1)).is_none());
        // file secret 0600
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(cfg.cred_file()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_mount_write_preserves_inode_and_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!("ts-test-{}", token_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("zones.conf");
        std::fs::write(&path, "old\n").unwrap();
        #[cfg(unix)]
        let inode_before = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&path).unwrap().ino()
        };
        write_text_bind_mount(&path, "new-content\n", 0o644);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "new-content\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode_before);
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o644
            );
            // symlink tidak diikuti: target tidak berubah
            let target = dir.join("target.conf");
            std::fs::write(&target, "target\n").unwrap();
            let link = dir.join("link.conf");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            write_text_bind_mount(&link, "evil\n", 0o644);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "target\n");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn token_shapes() {
        assert_eq!(token_hex(16).len(), 32);
        assert!(!token_urlsafe(32).contains('='));
    }
}
