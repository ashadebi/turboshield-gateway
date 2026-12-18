//! Fitur OPNsense untuk TurboShield (18 Des 2026):
//! 1. Aliases (manual CIDR v4/v6 + URL-table threat feed + exclusion
//!    `!CIDR` + nesting `@alias`) dan IP ACL per proxy host/path.
//! 3. CRS rule exclusion per host/path (render di proxy.rs).
//! 5. Paket proxy host: preset security headers, basic auth
//!    (auth_request ke backend ini, hash PBKDF2 saja), mTLS CA,
//!    upstream multi-server + weight + passive health + TLS verify,
//!    schedules WIB.
//!
//! Data baru (format existing tidak diubah):
//! - `<data>/aliases.json`  {aliases:[...], acls:[...]}        0600
//! - `<data>/features.json` {exclusions, schedules, basic_auth,
//!   auth_request_token, exclusion_seq}                        0600
//!
//! Semua tulis atomik via util::write_json. Semua nilai yang masuk
//! config nginx/ModSecurity divalidasi whitelist charset di sini
//! (pelajaran audit: newline/;/}/$ ditolak sebelum render).

use crate::util::*;
use chrono::{Datelike, Timelike};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock};

pub const MAX_MANUAL_ENTRIES: usize = 5_000;
pub const MAX_FEED_ENTRIES: usize = 50_000;
pub const MAX_ACL_RENDER_LINES: usize = 20_000;
pub const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;

/// Lock proses untuk read-modify-write aliases.json/features.json.
/// Handler yang mengubah + me-render config memegang lock ini selama
/// transaksi (snapshot -> ubah -> nginx -t -> commit/rollback) agar
/// dua perubahan paralel tidak saling menimpa. load/save di bawah
/// TIDAK mengambil lock sendiri (render membaca file atomik, aman).
pub fn lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn aliases_file(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("aliases.json")
}
pub fn features_file(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("features.json")
}

pub fn load_aliases(cfg: &Config) -> Value {
    let mut v = read_json(&aliases_file(cfg)).unwrap_or_else(|| json!({}));
    if !v["aliases"].is_array() {
        v["aliases"] = json!([]);
    }
    if !v["acls"].is_array() {
        v["acls"] = json!([]);
    }
    v
}
pub fn save_aliases(cfg: &Config, v: &Value) {
    write_json(&aliases_file(cfg), v, 0o600);
}
pub fn load_features(cfg: &Config) -> Value {
    let mut v = read_json(&features_file(cfg)).unwrap_or_else(|| json!({}));
    for k in ["exclusions", "schedules", "basic_auth"] {
        if !v[k].is_array() {
            v[k] = json!([]);
        }
    }
    v
}
pub fn save_features(cfg: &Config, v: &Value) {
    write_json(&features_file(cfg), v, 0o600);
}

// ---------------- Validasi umum ----------------

/// Nama alias: huruf kecil awal, lalu [a-z0-9_-], maks 64.
/// Aman sebagai identifier config dan referensi @nama.
pub fn valid_alias_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && name.len() <= 64
        && name.chars().next().map(|c| c.is_ascii_lowercase()).unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Path prefix untuk ACL/exclusion/basic-auth/rate-limit style.
/// Masuk ke location nginx atau pola ctl ModSecurity: whitelist ketat.
pub fn valid_path_prefix(p: &str) -> bool {
    let p = p.trim();
    !p.is_empty()
        && p.len() <= 200
        && p.starts_with('/')
        && !p.contains("..")
        && p.chars().all(|c| {
            c.is_ascii_alphanumeric() || "/._~-%".contains(c)
        })
}

pub fn valid_rule_id(id: i64) -> bool {
    (10_000..=999_999).contains(&id)
}

// ---------------- CIDR / entri alias ----------------

#[derive(Clone, Debug, PartialEq)]
pub struct Net {
    pub addr: IpAddr,
    pub prefix: u8,
    pub excluded: bool,
}

impl Net {
    pub fn render(&self) -> String {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        if self.prefix >= max {
            self.addr.to_string()
        } else {
            format!("{}/{}", self.addr, self.prefix)
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - self.prefix as u32)
                };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - self.prefix as u32)
                };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn mask_addr(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let mask = if prefix == 0 {
                0u32
            } else {
                u32::MAX << (32 - prefix as u32)
            };
            IpAddr::V4((u32::from(v4) & mask).into())
        }
        IpAddr::V6(v6) => {
            let mask = if prefix == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            IpAddr::V6((u128::from(v6) & mask).into())
        }
    }
}

/// Parse satu entri alias: `[!]IP[/prefix]` atau `@alias`.
/// Mengembalikan string ternormalisasi (alamat jaringan, bukan host
/// bits) agar yang tersimpan = yang dirender ke nginx.
pub fn parse_entry(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("entri kosong".to_string());
    }
    if let Some(name) = s.strip_prefix('@') {
        let name = name.trim().to_lowercase();
        if !valid_alias_name(&name) {
            return Err(format!("referensi alias tidak valid: {s}"));
        }
        return Ok(format!("@{name}"));
    }
    let (excluded, body) = match s.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, s),
    };
    let net = parse_net(body)?;
    Ok(format!("{}{}", if excluded { "!" } else { "" }, net.render()))
}

pub fn parse_net(body: &str) -> Result<Net, String> {
    let (ip_str, prefix_str) = match body.split_once('/') {
        Some((a, p)) => (a.trim(), Some(p.trim())),
        None => (body.trim(), None),
    };
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("IP/CIDR tidak valid: {body}"))?;
    let max: u8 = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = match prefix_str {
        Some(p) => {
            // tolak netmask dotted (255.255.0.0) & tanda +/-: hanya angka
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("prefix CIDR tidak valid: {body}"));
            }
            let n: u32 = p.parse().map_err(|_| format!("prefix CIDR tidak valid: {body}"))?;
            if n > max as u32 {
                return Err(format!("prefix /{n} melebihi /{max}: {body}"));
            }
            n as u8
        }
        None => max,
    };
    Ok(Net {
        addr: mask_addr(ip, prefix),
        prefix,
        excluded: false,
    })
}

fn entry_to_net(normalized: &str) -> Option<Net> {
    let (excluded, body) = match normalized.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, normalized),
    };
    let mut net = parse_net(body).ok()?;
    net.excluded = excluded;
    Some(net)
}

/// Parse textarea entri manual (satu per baris, komentar # / ;).
pub fn parse_entries_text(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        // komentar hanya '#'; karakter injeksi config ditolak mentah
        // (bukan diam-diam dipotong) agar payload jahat terlihat gagal.
        if line.chars().any(|c| ";{}$\"'\\`".contains(c)) {
            return Err(format!("entri mengandung karakter tidak valid: {}", line.trim()));
        }
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        for tok in line.split([',', ' ', '\t']).filter(|t| !t.is_empty()) {
            let e = parse_entry(tok)?;
            if !out.contains(&e) {
                out.push(e);
            }
            if out.len() > MAX_MANUAL_ENTRIES {
                return Err(format!("entri manual maks {MAX_MANUAL_ENTRIES}"));
            }
        }
    }
    Ok(out)
}

/// Parse isi threat feed URL-table. Format yang didukung:
/// Spamhaus DROP (`1.2.3.0/24 ; SBL123`), bogon Team Cymru (CIDR per
/// baris), daftar IP polos, komentar `#`/`;`. Baris tak dikenal
/// dilewati (feed publik kadang punya header), tapi bila TIDAK ADA
/// satu pun entri valid -> error (jangan kosongkan alias diam-diam).
pub fn parse_feed(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tok = line
            .split([';', '#', ' ', '\t', ','])
            .next()
            .unwrap_or_default()
            .trim();
        if tok.is_empty() {
            continue;
        }
        if let Ok(net) = parse_net(tok) {
            let r = net.render();
            if seen.insert(r.clone()) {
                out.push(r);
            }
            if out.len() > MAX_FEED_ENTRIES {
                return Err(format!("feed melebihi {MAX_FEED_ENTRIES} entri"));
            }
        }
    }
    if out.is_empty() {
        return Err("feed tidak berisi IP/CIDR valid".to_string());
    }
    Ok(out)
}

pub fn feed_preset(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        "spamhaus_drop" => Some((
            "Spamhaus DROP",
            "https://www.spamhaus.org/drop/drop.txt",
        )),
        "spamhaus_edrop" => Some((
            "Spamhaus EDROP",
            "https://www.spamhaus.org/drop/edrop.txt",
        )),
        "bogon_v4" => Some((
            "Team Cymru Bogon IPv4",
            "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt",
        )),
        "bogon_v6" => Some((
            "Team Cymru Bogon IPv6",
            "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv6.txt",
        )),
        _ => None,
    }
}

pub fn find_alias<'a>(data: &'a Value, name: &str) -> Option<&'a Value> {
    data["aliases"]
        .as_array()?
        .iter()
        .find(|a| a["name"].as_str() == Some(name))
}

/// Ekspansi alias (feed + manual + nesting) menjadi daftar Net.
/// Exclusion dipertahankan sebagai flag; urutan render menentukan
/// semantik set-difference di nginx access module.
pub fn resolve_alias(data: &Value, name: &str) -> Result<Vec<Net>, String> {
    fn walk(
        data: &Value,
        name: &str,
        depth: usize,
        visiting: &mut Vec<String>,
        out: &mut Vec<Net>,
    ) -> Result<(), String> {
        if depth > 5 {
            return Err(format!("nesting alias terlalu dalam di @{name}"));
        }
        if visiting.iter().any(|v| v == name) {
            return Err(format!("nesting alias melingkar: {}", visiting.join(" -> ")));
        }
        let alias = find_alias(data, name)
            .ok_or_else(|| format!("alias '{name}' tidak ditemukan"))?;
        if !alias["enabled"].as_bool().unwrap_or(true) {
            return Ok(());
        }
        visiting.push(name.to_string());
        if let Some(feed) = alias["feed_entries"].as_array() {
            for e in feed.iter().filter_map(Value::as_str) {
                if let Some(net) = entry_to_net(e) {
                    out.push(net);
                }
            }
        }
        if let Some(entries) = alias["entries"].as_array() {
            for e in entries.iter().filter_map(Value::as_str) {
                if let Some(nested) = e.strip_prefix('@') {
                    walk(data, nested, depth + 1, visiting, out)?;
                } else if let Some(net) = entry_to_net(e) {
                    out.push(net);
                }
            }
        }
        visiting.pop();
        Ok(())
    }
    let mut out = Vec::new();
    walk(data, name, 0, &mut Vec::new(), &mut out)?;
    // dedup jaga urutan
    let mut seen: HashSet<String> = HashSet::new();
    out.retain(|n| seen.insert(format!("{}{}", n.excluded, n.render())));
    Ok(out)
}

/// Referensi pemakaian alias: ACL + nesting dari alias lain.
pub fn alias_references(data: &Value, name: &str) -> Vec<String> {
    let mut refs = Vec::new();
    if let Some(acls) = data["acls"].as_array() {
        for acl in acls {
            if acl["alias"].as_str() == Some(name) {
                refs.push(format!(
                    "ACL {} {} ({})",
                    acl["host"].as_str().unwrap_or_default(),
                    acl["path"].as_str().unwrap_or("/"),
                    acl["mode"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    if let Some(aliases) = data["aliases"].as_array() {
        for a in aliases {
            if a["name"].as_str() == Some(name) {
                continue;
            }
            if let Some(entries) = a["entries"].as_array() {
                if entries
                    .iter()
                    .any(|e| e.as_str() == Some(&format!("@{name}")))
                {
                    refs.push(format!("nesting di @{}", a["name"].as_str().unwrap_or_default()));
                }
            }
        }
    }
    refs
}

/// Host yang terpengaruh perubahan alias (langsung atau via nesting).
pub fn hosts_using_alias(data: &Value, name: &str) -> Vec<String> {
    // alias yang (transitif) mengandung @name, termasuk dirinya
    let mut affected: HashSet<String> = HashSet::from([name.to_string()]);
    loop {
        let mut grew = false;
        if let Some(aliases) = data["aliases"].as_array() {
            for a in aliases {
                let an = a["name"].as_str().unwrap_or_default().to_string();
                if affected.contains(&an) {
                    continue;
                }
                if let Some(entries) = a["entries"].as_array() {
                    if entries.iter().any(|e| {
                        e.as_str()
                            .and_then(|s| s.strip_prefix('@'))
                            .map(|n| affected.contains(n))
                            .unwrap_or(false)
                    }) {
                        affected.insert(an);
                        grew = true;
                    }
                }
            }
        }
        if !grew {
            break;
        }
    }
    let mut hosts: Vec<String> = Vec::new();
    if let Some(acls) = data["acls"].as_array() {
        for acl in acls {
            if acl["alias"]
                .as_str()
                .map(|a| affected.contains(a))
                .unwrap_or(false)
            {
                let h = acl["host"].as_str().unwrap_or_default().to_string();
                if !h.is_empty() && !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
        }
    }
    hosts
}

// ---------------- ACL render ----------------

/// Direktif allow/deny nginx untuk satu ACL.
/// - mode block: exclusion di-allow dulu, lalu deny isi alias,
///   sisanya allow (default nginx tanpa rule = allow, tapi eksplisit
///   agar inheritance location jelas).
/// - mode allow: exclusion di-deny dulu, lalu allow isi alias,
///   sisanya deny all (fail-closed bila alias kosong/disabled).
pub fn acl_directives(data: &Value, acl: &Value, indent: &str) -> Result<String, String> {
    let alias = acl["alias"].as_str().unwrap_or_default();
    let mode = acl["mode"].as_str().unwrap_or("block");
    let nets = resolve_alias(data, alias)?;
    if nets.len() > MAX_ACL_RENDER_LINES {
        return Err(format!(
            "alias '{alias}' berisi {} entri, melebihi batas render ACL {MAX_ACL_RENDER_LINES}",
            nets.len()
        ));
    }
    let mut out = format!(
        "{indent}# TurboShield ACL: mode={mode} alias=@{alias} path={}\n",
        acl["path"].as_str().unwrap_or("/")
    );
    let (excl_action, incl_action, final_action) = if mode == "allow" {
        ("deny", "allow", "deny")
    } else {
        ("allow", "deny", "allow")
    };
    for net in nets.iter().filter(|n| n.excluded) {
        out += &format!("{indent}{excl_action} {};\n", net.render());
    }
    for net in nets.iter().filter(|n| !n.excluded) {
        out += &format!("{indent}{incl_action} {};\n", net.render());
    }
    out += &format!("{indent}{final_action} all;\n");
    Ok(out)
}

pub fn acl_for<'a>(data: &'a Value, host: &str, path: &str) -> Option<&'a Value> {
    data["acls"].as_array()?.iter().find(|a| {
        a["host"].as_str() == Some(host)
            && a["path"].as_str().unwrap_or("/") == path
            && a["enabled"].as_bool().unwrap_or(true)
    })
}

// ---------------- CRS exclusion render ----------------

/// Baris modsecurity_rules untuk exclusion host ini.
/// path "/"  -> SecRuleRemoveById langsung (server context).
/// path lain -> SecRule ctl:ruleRemoveById bersyarat REQUEST_URI
/// beginsWith path (path sudah whitelist, tanpa quote/$/;).
pub fn exclusion_lines(cfg: &Config, host: &str) -> String {
    let data = load_features(cfg);
    let mut out = String::new();
    if let Some(list) = data["exclusions"].as_array() {
        for ex in list {
            if ex["host"].as_str() != Some(host)
                || !ex["enabled"].as_bool().unwrap_or(true)
            {
                continue;
            }
            let path = ex["path"].as_str().unwrap_or("/");
            if !valid_path_prefix(path) {
                continue; // data lama/rusak tidak boleh masuk config
            }
            let seq = ex["seq"].as_i64().unwrap_or(0);
            let ctl_id = 995_000 + (seq.rem_euclid(4_000));
            if let Some(ids) = ex["rule_ids"].as_array() {
                for id in ids.iter().filter_map(Value::as_i64) {
                    if !valid_rule_id(id) {
                        continue;
                    }
                    if path == "/" {
                        out += &format!(
                            "    modsecurity_rules 'SecRuleRemoveById {id}';\n"
                        );
                    } else {
                        out += &format!(
                            "    modsecurity_rules 'SecRule REQUEST_URI \"@beginsWith {path}\" \"id:{ctl_id},phase:1,pass,nolog,ctl:ruleRemoveById={id}\"';\n"
                        );
                    }
                }
            }
        }
    }
    out
}

// ---------------- Schedules WIB ----------------

pub fn parse_hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    if h.len() != 2 || m.len() != 2 {
        return None;
    }
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    if h > 23 || m > 59 {
        return None;
    }
    Some(h * 60 + m)
}

pub fn valid_schedule(s: &Value) -> Result<(), String> {
    let kind = s["kind"].as_str().unwrap_or_default();
    if !["waf_mode", "acl", "tv"].contains(&kind) {
        return Err("kind jadwal harus waf_mode/acl/tv".to_string());
    }
    let value = s["value"].as_str().unwrap_or_default();
    let ok = match kind {
        "waf_mode" => ["On", "DetectionOnly", "Off"].contains(&value),
        "acl" => ["on", "off"].contains(&value),
        _ => ["off", "public", "token"].contains(&value),
    };
    if !ok {
        return Err(format!("nilai jadwal tidak valid untuk {kind}: {value}"));
    }
    if parse_hhmm(s["start"].as_str().unwrap_or_default()).is_none()
        || parse_hhmm(s["end"].as_str().unwrap_or_default()).is_none()
    {
        return Err("jam jadwal format HH:MM".to_string());
    }
    let days = s["days"].as_array().cloned().unwrap_or_default();
    if days.is_empty()
        || days
            .iter()
            .any(|d| !(1..=7).contains(&d.as_i64().unwrap_or(0)))
    {
        return Err("hari jadwal 1-7 (Senin-Minggu), minimal satu".to_string());
    }
    let host = s["host"].as_str().unwrap_or_default();
    if kind != "tv" && host != "*" && !crate::proxy::valid_domain(host) {
        return Err("host jadwal tidak valid".to_string());
    }
    Ok(())
}

/// Jadwal aktif pada waktu WIB tertentu. Jendela melewati tengah
/// malam (22:00-06:00): bagian dini hari milik hari sebelumnya.
pub fn schedule_active_at(s: &Value, weekday_mon1: u32, minute: u32) -> bool {
    if !s["enabled"].as_bool().unwrap_or(true) {
        return false;
    }
    let (Some(start), Some(end)) = (
        parse_hhmm(s["start"].as_str().unwrap_or_default()),
        parse_hhmm(s["end"].as_str().unwrap_or_default()),
    ) else {
        return false;
    };
    let days: Vec<u32> = s["days"]
        .as_array()
        .map(|a| a.iter().filter_map(|d| d.as_u64().map(|n| n as u32)).collect())
        .unwrap_or_default();
    if start == end {
        return days.contains(&weekday_mon1); // 24 jam pada hari itu
    }
    if start < end {
        days.contains(&weekday_mon1) && minute >= start && minute < end
    } else if minute >= start {
        days.contains(&weekday_mon1)
    } else if minute < end {
        let prev = if weekday_mon1 == 1 { 7 } else { weekday_mon1 - 1 };
        days.contains(&prev)
    } else {
        false
    }
}

fn now_wib_parts() -> (u32, u32) {
    let now = chrono::Utc::now().with_timezone(&wib());
    (
        now.weekday().num_days_from_monday() + 1,
        now.hour() * 60 + now.minute(),
    )
}

/// Override jadwal yang sedang aktif untuk (kind, host); terakhir menang.
pub fn schedule_override(cfg: &Config, kind: &str, host: &str) -> Option<String> {
    let data = load_features(cfg);
    let (wd, minute) = now_wib_parts();
    let mut found = None;
    if let Some(list) = data["schedules"].as_array() {
        for s in list {
            if s["kind"].as_str() != Some(kind) {
                continue;
            }
            let sh = s["host"].as_str().unwrap_or("*");
            if sh != "*" && sh != host {
                continue;
            }
            if schedule_active_at(s, wd, minute) {
                found = s["value"].as_str().map(String::from);
            }
        }
    }
    found
}

/// Tanda tangan jadwal aktif; worker membandingkan tiap menit dan
/// me-render ulang + reload bila berubah.
pub fn schedule_signature(cfg: &Config) -> String {
    let data = load_features(cfg);
    let (wd, minute) = now_wib_parts();
    let mut parts: Vec<String> = Vec::new();
    if let Some(list) = data["schedules"].as_array() {
        for s in list {
            if schedule_active_at(s, wd, minute) {
                parts.push(format!(
                    "{}:{}:{}={}",
                    s["id"].as_str().unwrap_or_default(),
                    s["kind"].as_str().unwrap_or_default(),
                    s["host"].as_str().unwrap_or("*"),
                    s["value"].as_str().unwrap_or_default()
                ));
            }
        }
    }
    parts.join("|")
}

pub fn effective_waf_mode(cfg: &Config, host: &str, configured: &str) -> String {
    schedule_override(cfg, "waf_mode", host).unwrap_or_else(|| configured.to_string())
}

pub fn acl_schedule_off(cfg: &Config, host: &str) -> bool {
    schedule_override(cfg, "acl", host).as_deref() == Some("off")
}

// ---------------- Security headers preset ----------------

pub fn security_header_lines(preset: &str, ssl: bool) -> String {
    match preset {
        "basic" | "strict" => {
            let mut out = String::from(
                "    add_header X-Content-Type-Options \"nosniff\" always;\n\
                 \x20   add_header X-Frame-Options \"SAMEORIGIN\" always;\n\
                 \x20   add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n\
                 \x20   add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n",
            );
            if preset == "strict" {
                if ssl {
                    out += "    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n";
                }
                out += "    add_header Content-Security-Policy \"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:; font-src 'self' data: https:; frame-ancestors 'self'; base-uri 'self'\" always;\n";
            }
            out
        }
        _ => String::new(),
    }
}

// ---------------- Upstream multi-server ----------------

/// Parse textarea upstream: satu per baris
/// `host:port [weight] [max_fails] [fail_timeout_detik]`
/// (koma juga diterima sebagai pemisah kolom).
pub fn parse_upstreams_text(text: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line
            .split([',', ' ', '\t'])
            .filter(|c| !c.is_empty())
            .collect();
        let addr = cols[0].trim();
        if !crate::proxy::valid_upstream(addr) {
            return Err(format!("upstream tidak valid: {addr}"));
        }
        let num = |i: usize, default: i64, lo: i64, hi: i64, label: &str| -> Result<i64, String> {
            match cols.get(i) {
                None => Ok(default),
                Some(v) => {
                    let n: i64 = v
                        .parse()
                        .map_err(|_| format!("{label} harus angka: {line}"))?;
                    if !(lo..=hi).contains(&n) {
                        return Err(format!("{label} harus {lo}-{hi}: {line}"));
                    }
                    Ok(n)
                }
            }
        };
        out.push(json!({
            "addr": addr,
            "weight": num(1, 1, 1, 1000, "weight")?,
            "max_fails": num(2, 3, 0, 100, "max_fails")?,
            "fail_timeout": num(3, 10, 1, 3600, "fail_timeout")?,
        }));
        if out.len() > 32 {
            return Err("upstream maks 32 server per host".to_string());
        }
    }
    Ok(out)
}

pub fn upstream_group_name(domain: &str) -> String {
    let base: String = crate::proxy::slug(domain)
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .take(40)
        .collect();
    format!("ts_up_{base}_{}", &sha256_hex(domain.as_bytes())[..6])
}

/// (blok upstream http-context, target proxy_pass tanpa scheme).
/// Tanpa daftar upstreams -> target = upstream tunggal lama (paritas).
pub fn upstream_block(host: &Value) -> (String, String) {
    let domain = host["domain"].as_str().unwrap_or_default();
    let list = host["upstreams"].as_array().cloned().unwrap_or_default();
    let valid: Vec<&Value> = list
        .iter()
        .filter(|u| {
            u["addr"]
                .as_str()
                .map(crate::proxy::valid_upstream)
                .unwrap_or(false)
        })
        .collect();
    if valid.is_empty() {
        return (
            String::new(),
            host["upstream"].as_str().unwrap_or_default().to_string(),
        );
    }
    let group = upstream_group_name(domain);
    let mut block = format!("# TurboShield upstream group: {domain}\nupstream {group} {{\n");
    for u in valid {
        block += &format!(
            "    server {} weight={} max_fails={} fail_timeout={}s;\n",
            u["addr"].as_str().unwrap_or_default(),
            u["weight"].as_i64().unwrap_or(1).clamp(1, 1000),
            u["max_fails"].as_i64().unwrap_or(3).clamp(0, 100),
            u["fail_timeout"].as_i64().unwrap_or(10).clamp(1, 3600),
        );
    }
    block += "}\n";
    (block, group)
}

/// Direktif verifikasi TLS upstream (hanya scheme https + toggle on).
pub fn upstream_tls_lines(host: &Value, indent: &str) -> String {
    let scheme = host["scheme"].as_str().unwrap_or("http");
    if scheme != "https" || !host["upstream_tls_verify"].as_bool().unwrap_or(false) {
        return String::new();
    }
    let sni = host["upstream_sni"].as_str().unwrap_or_default().trim();
    let sni = if crate::proxy::valid_domain(sni) {
        sni.to_string()
    } else {
        "$host".to_string()
    };
    format!(
        "{indent}proxy_ssl_verify on;\n\
         {indent}proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;\n\
         {indent}proxy_ssl_server_name on;\n\
         {indent}proxy_ssl_name {sni};\n\
         {indent}proxy_ssl_session_reuse off;\n"
    )
}

// ---------------- Basic auth (auth_request) ----------------

pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

/// Token rahasia nginx -> dashboard untuk /api/internal/basic-auth.
/// Dibuat saat basic auth pertama disimpan; hanya ada di
/// features.json (0600) dan conf host yang memakai basic auth
/// (conf itu ditulis 0600, lihat proxy::write_host_conf).
pub fn auth_request_token(cfg: &Config) -> String {
    load_features(cfg)["auth_request_token"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

pub fn ensure_auth_request_token(data: &mut Value) -> String {
    let cur = data["auth_request_token"].as_str().unwrap_or_default().to_string();
    if cur.len() >= 32 {
        return cur;
    }
    let tok = token_urlsafe(32);
    data["auth_request_token"] = json!(tok);
    tok
}

/// Backend auth_request: alamat dashboard dari container WAF.
/// Env TS_AUTH_BACKEND, default nama container dashboard compose.
pub fn auth_backend() -> String {
    let raw = env_or("TS_AUTH_BACKEND", "http://ts-dashboard:8181");
    let raw = raw.trim().trim_end_matches('/').to_string();
    // whitelist: http://host[:port] saja, masuk proxy_pass config
    let ok = raw.strip_prefix("http://").map(|rest| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:-_".contains(c))
    }).unwrap_or(false);
    if ok {
        raw
    } else {
        "http://ts-dashboard:8181".to_string()
    }
}

pub fn basic_auth_rules_for(cfg: &Config, host: &str) -> Vec<Value> {
    load_features(cfg)["basic_auth"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|r| {
                    r["host"].as_str() == Some(host)
                        && r["enabled"].as_bool().unwrap_or(true)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Snippet server-context basic auth; kosong bila tak ada rule aktif.
/// Keputusan per path diambil backend dari X-Original-URI, sehingga
/// satu auth_request server-level melayani semua path host ini.
pub fn basic_auth_lines(cfg: &Config, host: &str) -> String {
    if basic_auth_rules_for(cfg, host).is_empty() {
        return String::new();
    }
    let token = auth_request_token(cfg);
    if token.is_empty() {
        return String::new();
    }
    format!(
        "    auth_request /_ts_basic_auth;\n\
         \x20   auth_request_set $ts_auth_user $upstream_http_x_ts_user;\n\
         \x20   location = /_ts_basic_auth {{\n\
         \x20       internal;\n\
         \x20       proxy_pass {}/api/internal/basic-auth;\n\
         \x20       proxy_pass_request_body off;\n\
         \x20       proxy_set_header Content-Length \"\";\n\
         \x20       proxy_set_header X-Original-URI $request_uri;\n\
         \x20       proxy_set_header X-TS-Host $host;\n\
         \x20       proxy_set_header X-Real-IP $remote_addr;\n\
         \x20       proxy_set_header X-TS-Auth-Token \"{token}\";\n\
         \x20       proxy_set_header Authorization $http_authorization;\n\
         \x20   }}\n",
        auth_backend()
    )
}

pub enum BasicAuthVerdict {
    /// Tidak ada rule untuk host/path ini.
    NoRule,
    Allow(String),
    Deny,
}

/// Verifikasi kredensial Basic terhadap hash tersimpan.
/// Hash selalu dihitung (anti timing enumeration user).
pub fn verify_basic_auth(
    cfg: &Config,
    host: &str,
    uri_path: &str,
    authorization: &str,
) -> BasicAuthVerdict {
    let rules = basic_auth_rules_for(cfg, host);
    let rule = rules
        .iter()
        .filter(|r| {
            let p = r["path"].as_str().unwrap_or("/");
            uri_path == p || uri_path.starts_with(&format!("{}/", p.trim_end_matches('/')))
                || p == "/"
        })
        .max_by_key(|r| r["path"].as_str().unwrap_or("/").len());
    let rule = match rule {
        Some(r) => r.clone(),
        None => return BasicAuthVerdict::NoRule,
    };
    let creds = authorization
        .strip_prefix("Basic ")
        .and_then(|b64| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()
        })
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|s| s.split_once(':').map(|(u, p)| (u.to_string(), p.to_string())));
    let (user, pass) = match creds {
        Some(c) => c,
        None => return BasicAuthVerdict::Deny,
    };
    let rec = rule["users"]
        .as_array()
        .and_then(|users| users.iter().find(|u| u["username"].as_str() == Some(&user)))
        .cloned();
    let (salt, expected) = match &rec {
        Some(r) => (
            r["salt"].as_str().unwrap_or_default().to_string(),
            r["hash"].as_str().unwrap_or_default().to_string(),
        ),
        None => ("0".repeat(32), "0".repeat(64)),
    };
    let computed = hash_password(&pass, &salt);
    if rec.is_some() && ct_eq(&computed, &expected) {
        BasicAuthVerdict::Allow(user)
    } else {
        BasicAuthVerdict::Deny
    }
}

// ---------------- mTLS ----------------

/// Validasi PEM CA: 1-5 blok CERTIFICATE, base64 valid, tanpa
/// private key, maks 64 KB. (Parse X.509 penuh via openssl di
/// handler bila tersedia.)
pub fn validate_ca_pem(pem: &str) -> Result<usize, String> {
    if pem.len() > 64 * 1024 {
        return Err("CA PEM maks 64 KB".to_string());
    }
    if pem.contains("PRIVATE KEY") {
        return Err("jangan unggah private key; cukup CA certificate".to_string());
    }
    use base64::Engine;
    let mut count = 0usize;
    let mut rest = pem;
    while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[begin + "-----BEGIN CERTIFICATE-----".len()..];
        let Some(end) = after.find("-----END CERTIFICATE-----") else {
            return Err("blok CERTIFICATE tidak ditutup".to_string());
        };
        let b64: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        if b64.is_empty()
            || base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .map(|d| d.len() < 100)
                .unwrap_or(true)
        {
            return Err("isi sertifikat CA tidak valid (base64/DER)".to_string());
        }
        count += 1;
        if count > 5 {
            return Err("CA PEM maks 5 sertifikat (chain)".to_string());
        }
        rest = &after[end + "-----END CERTIFICATE-----".len()..];
    }
    if count == 0 {
        return Err("tidak ada blok BEGIN CERTIFICATE".to_string());
    }
    Ok(count)
}

pub fn mtls_lines(host: &Value) -> String {
    let mode = host["mtls_mode"].as_str().unwrap_or("off");
    if mode != "on" && mode != "optional" {
        return String::new();
    }
    let slug = crate::proxy::slug(host["domain"].as_str().unwrap_or_default());
    format!(
        "    ssl_client_certificate /etc/nginx/certs/{slug}/client-ca.pem;\n\
         \x20   ssl_verify_client {mode};\n\
         \x20   ssl_verify_depth 2;\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_data() -> Value {
        json!({
            "aliases": [
                {"name": "kantor", "kind": "manual", "enabled": true,
                 "entries": ["203.0.113.0/24", "!203.0.113.66", "2001:db8:1::/48"]},
                {"name": "blokir", "kind": "manual", "enabled": true,
                 "entries": ["198.51.100.9", "@kantor"]},
                {"name": "feed", "kind": "urltable", "enabled": true,
                 "entries": [], "feed_entries": ["192.0.2.0/24"]}
            ],
            "acls": [
                {"id": "a1", "host": "app.id", "path": "/", "mode": "block",
                 "alias": "blokir", "enabled": true}
            ]
        })
    }

    #[test]
    fn cidr_validation_and_normalization() {
        assert_eq!(parse_entry("203.0.113.77/24").unwrap(), "203.0.113.0/24");
        assert_eq!(parse_entry("!203.0.113.66").unwrap(), "!203.0.113.66");
        assert_eq!(parse_entry("2001:db8::1/32").unwrap(), "2001:db8::/32");
        assert!(parse_entry("999.1.1.1").is_err());
        assert!(parse_entry("10.0.0.0/33").is_err());
        assert!(parse_entry("10.0.0.0/255.0.0.0").is_err());
        assert!(parse_entry("10.0.0.0/-1").is_err());
        assert!(parse_entry("evil; } server {").is_err());
        assert!(parse_entry("$(reboot)").is_err());
        assert!(parse_entry("@Kantor!").is_err());
        assert_eq!(parse_entry("@kantor").unwrap(), "@kantor");
        let net = parse_net("203.0.113.0/24").unwrap();
        assert!(net.contains("203.0.113.9".parse().unwrap()));
        assert!(!net.contains("203.0.114.9".parse().unwrap()));
    }

    #[test]
    fn feed_parsing_spamhaus_and_bogon() {
        let spam = "; Spamhaus DROP\n203.0.113.0/24 ; SBL123\n198.51.100.0/25 ; SBL9\n";
        assert_eq!(parse_feed(spam).unwrap().len(), 2);
        let bogon = "# bogons\n0.0.0.0/8\n10.0.0.0/8\nbukan-ip\n";
        assert_eq!(parse_feed(bogon).unwrap(), vec!["0.0.0.0/8", "10.0.0.0/8"]);
        assert!(parse_feed("<html>error</html>").is_err());
        assert!(parse_feed("").is_err());
    }

    #[test]
    fn resolve_nesting_exclusion_and_acl_render() {
        let data = sample_data();
        let nets = resolve_alias(&data, "blokir").unwrap();
        assert_eq!(nets.len(), 4);
        assert!(nets.iter().any(|n| n.excluded && n.render() == "203.0.113.66"));
        let acl = &data["acls"][0];
        let conf = acl_directives(&data, acl, "    ").unwrap();
        // exclusion allow harus sebelum deny jaringan induknya
        let allow_pos = conf.find("allow 203.0.113.66;").unwrap();
        let deny_pos = conf.find("deny 203.0.113.0/24;").unwrap();
        assert!(allow_pos < deny_pos);
        assert!(conf.contains("allow all;"));
        // mode allow: fail-closed
        let acl_allow = json!({"host": "app.id", "path": "/admin", "mode": "allow",
                                "alias": "kantor", "enabled": true});
        let conf = acl_directives(&data, &acl_allow, "    ").unwrap();
        assert!(conf.contains("deny 203.0.113.66;"));
        assert!(conf.trim_end().ends_with("deny all;"));
        assert_eq!(hosts_using_alias(&data, "kantor"), vec!["app.id"]);
        assert!(!alias_references(&data, "kantor").is_empty());
    }

    #[test]
    fn nesting_cycle_rejected() {
        let data = json!({"aliases": [
            {"name": "a", "enabled": true, "entries": ["@b"]},
            {"name": "b", "enabled": true, "entries": ["@a"]}
        ], "acls": []});
        assert!(resolve_alias(&data, "a").is_err());
    }

    #[test]
    fn schedule_windows_wib() {
        // Senin-Jumat 22:00-06:00 (lewat tengah malam)
        let s = json!({"kind": "waf_mode", "value": "On", "host": "*",
                       "days": [1,2,3,4,5], "start": "22:00", "end": "06:00",
                       "enabled": true});
        assert!(schedule_active_at(&s, 1, 23 * 60)); // Senin 23:00
        assert!(schedule_active_at(&s, 2, 5 * 60)); // Selasa 05:00 (milik Senin)
        assert!(schedule_active_at(&s, 6, 5 * 60)); // Sabtu 05:00 milik Jumat malam: aktif
        assert!(!schedule_active_at(&s, 7, 5 * 60)); // Minggu 05:00 milik Sabtu: tidak
        assert!(!schedule_active_at(&s, 1, 12 * 60));
        let day = json!({"kind": "acl", "value": "off", "host": "app.id",
                         "days": [6,7], "start": "08:00", "end": "17:00", "enabled": true});
        assert!(schedule_active_at(&day, 6, 9 * 60));
        assert!(!schedule_active_at(&day, 1, 9 * 60));
        assert!(valid_schedule(&s).is_ok());
        assert!(valid_schedule(&json!({"kind": "waf_mode", "value": "On;evil",
            "host": "*", "days": [1], "start": "22:00", "end": "06:00"})).is_err());
    }

    #[test]
    fn upstream_parse_and_block() {
        let list = parse_upstreams_text("10.0.0.1:3000 2 3 10\n10.0.0.2:3000\n# komentar\n").unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["weight"], 2);
        assert!(parse_upstreams_text("evil; } server {").is_err());
        assert!(parse_upstreams_text("10.0.0.1:3000 0").is_err());
        let host = json!({"domain": "app.id", "upstream": "10.0.0.1:3000", "upstreams": list});
        let (block, target) = upstream_block(&host);
        assert!(block.contains("weight=2 max_fails=3 fail_timeout=10s"));
        assert!(target.starts_with("ts_up_app_id_"));
        let plain = json!({"domain": "app.id", "upstream": "10.0.0.1:3000"});
        assert_eq!(upstream_block(&plain).1, "10.0.0.1:3000");
    }

    #[test]
    fn path_and_pem_validation() {
        assert!(valid_path_prefix("/admin/panel-1"));
        assert!(!valid_path_prefix("/admin; }"));
        assert!(!valid_path_prefix("/$host"));
        assert!(!valid_path_prefix("admin"));
        assert!(!valid_path_prefix("/../etc"));
        assert!(validate_ca_pem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----").is_err());
        assert!(validate_ca_pem("bukan pem").is_err());
        assert!(validate_ca_pem(
            "-----BEGIN CERTIFICATE-----\n@@@bukan-base64@@@\n-----END CERTIFICATE-----"
        )
        .is_err());
    }
}
