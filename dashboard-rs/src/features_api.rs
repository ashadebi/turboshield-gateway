//! Handler HTTP fitur OPNsense (#1 aliases/ACL, #2 analitik,
//! #3 CRS exclusion, #4 live SSE, #5 paket proxy host).
//! Semua POST melewati middleware CSRF global + require_auth di sini.
//! Setiap perubahan yang menyentuh config nginx memakai pola:
//! snapshot file -> ubah data -> render host terdampak ->
//! nginx -t -> gagal = restore snapshot persis, sukses = reload.

use crate::features;
use crate::*;
use axum::extract::{ConnectInfo, Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;

// ---------------- Snapshot / apply config ----------------

pub type Snapshot = Vec<(PathBuf, Option<Vec<u8>>)>;

pub fn snapshot_files(state: &AppState, domains: &[String]) -> Snapshot {
    let mut paths: Vec<PathBuf> = vec![
        features::aliases_file(&state.cfg),
        features::features_file(&state.cfg),
        state.cfg.data_dir.join("proxy_hosts.json"),
        state.cfg.waf_dir.join("ratelimit-zones.conf"),
    ];
    for d in domains {
        paths.push(
            state
                .cfg
                .waf_dir
                .join("proxy-hosts")
                .join(format!("{}.conf", proxy::slug(d))),
        );
        paths.push(
            state
                .cfg
                .waf_dir
                .join("certs")
                .join(proxy::slug(d))
                .join("client-ca.pem"),
        );
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|p| {
            let content = std::fs::read(&p).ok();
            (p, content)
        })
        .collect()
}

pub fn restore_files(snap: &Snapshot) {
    for (path, content) in snap {
        match content {
            Some(bytes) => {
                // Conf proxy-host bertoken basic-auth: 0640 + group
                // nginx (master CRS uid/gid 101), sama seperti
                // write_host_conf; selain itu token world-readable
                // sesudah rollback.
                let has_token = String::from_utf8_lossy(bytes).contains("X-TS-Auth-Token");
                let mode = if has_token {
                    0o640
                } else if path
                    .file_name()
                    .map(|n| n.to_string_lossy().ends_with(".json"))
                    .unwrap_or(false)
                {
                    0o600
                } else {
                    0o644
                };
                // File config single-file bind mount ke ts-waf wajib
                // in-place; rename memutus mount (lihat util).
                let fname = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if [
                    "ratelimit-zones.conf",
                    "aaa-turboshield-managed.conf",
                    "turboshield-custom.conf",
                    "bot-protection.conf",
                ]
                .contains(&fname.as_str())
                {
                    write_text_bind_mount(path, &String::from_utf8_lossy(bytes), mode);
                } else {
                    write_text(path, &String::from_utf8_lossy(bytes), mode);
                }
                if has_token {
                    let gid: u32 = std::env::var("TS_NGINX_GID")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(101);
                    #[cfg(unix)]
                    let _ = std::os::unix::fs::chown(path, None, Some(gid));
                }
            }
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// Render ulang host terdampak + nginx -t + reload.
/// Err = nginx -t gagal (pemanggil wajib restore snapshot).
pub fn apply_hosts(state: &AppState, domains: &[String]) -> Result<String, String> {
    let hosts = state.proxy.load_hosts();
    let mut rendered = 0usize;
    for domain in domains {
        if let Some(host) = hosts.iter().find(|h| h["domain"].as_str() == Some(domain)) {
            state.proxy.write_host_conf(host);
            rendered += 1;
        }
    }
    if rendered == 0 {
        return Ok("tidak ada proxy host terdampak".to_string());
    }
    let (ok, msg) = state.proxy.waf_test_config();
    if !ok {
        return Err(msg);
    }
    let (rok, rmsg) = state.proxy.waf_reload();
    if rok {
        Ok("WAF di-reload".to_string())
    } else {
        Ok(format!("tersimpan, reload gagal: {rmsg}"))
    }
}

fn commit(
    state: &AppState,
    domains: &[String],
    snap: &Snapshot,
) -> Result<String, Response> {
    match apply_hosts(state, domains) {
        Ok(msg) => Ok(msg),
        Err(msg) => {
            restore_files(snap);
            // Bedakan config invalid vs nginx -t tidak bisa jalan
            // (preview tanpa docker.sock): dua-duanya rollback
            // fail-closed, tapi pesannya harus jujur.
            let detail = if msg.contains("docker socket tidak terjangkau") {
                format!(
                    "nginx -t tidak bisa dijalankan (docker socket/WAF tidak terjangkau — di preview ini memang tidak dipasang), perubahan dibatalkan:\n{}",
                    tail(&msg, 300)
                )
            } else {
                format!(
                    "Config nginx invalid, perubahan dibatalkan:\n{}",
                    tail(&msg, 400)
                )
            };
            Err(err(StatusCode::BAD_REQUEST, &detail))
        }
    }
}

fn host_domains(state: &AppState) -> Vec<String> {
    state
        .proxy
        .load_hosts()
        .iter()
        .filter_map(|h| h["domain"].as_str().map(String::from))
        .collect()
}

fn require_host(state: &AppState, domain: &str) -> Result<Value, Response> {
    state
        .proxy
        .load_hosts()
        .into_iter()
        .find(|h| h["domain"].as_str() == Some(domain))
        .ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                &format!("Host '{domain}' tidak ditemukan di Proxy Manager."),
            )
        })
}

// ---------------- #1 Aliases & ACL ----------------

fn alias_summary(data: &Value, alias: &Value) -> Value {
    let name = alias["name"].as_str().unwrap_or_default();
    let resolved = features::resolve_alias(data, name)
        .map(|nets| nets.len())
        .unwrap_or(0);
    json!({
        "name": name,
        "description": alias["description"],
        "kind": alias["kind"],
        "enabled": alias["enabled"].as_bool().unwrap_or(true),
        "entries": alias["entries"],
        "url": alias["url"],
        "preset": alias["preset"],
        "refresh_hours": alias["refresh_hours"],
        "feed_count": alias["feed_entries"].as_array().map(|a| a.len()).unwrap_or(0),
        "feed_updated": alias["feed_updated"],
        "feed_status": alias["feed_status"],
        "feed_error": alias["feed_error"],
        "resolved_count": resolved,
        "references": features::alias_references(data, name),
        "updated": alias["updated"],
    })
}

pub async fn api_aliases_list(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let data = features::load_aliases(&state.cfg);
    let aliases: Vec<Value> = data["aliases"]
        .as_array()
        .map(|a| a.iter().map(|al| alias_summary(&data, al)).collect())
        .unwrap_or_default();
    Json(json!({
        "aliases": aliases,
        "acls": data["acls"],
        "hosts": host_domains(&state),
        "presets": [
            {"id": "spamhaus_drop", "label": "Spamhaus DROP"},
            {"id": "spamhaus_edrop", "label": "Spamhaus EDROP"},
            {"id": "bogon_v4", "label": "Team Cymru Bogon IPv4"},
            {"id": "bogon_v6", "label": "Team Cymru Bogon IPv6"},
        ],
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct AliasForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_manual")]
    kind: String,
    #[serde(default)]
    entries: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    preset: String,
    #[serde(default)]
    refresh_hours: i64,
    #[serde(default = "default_true_str")]
    enabled: String,
}
fn default_manual() -> String {
    "manual".to_string()
}
fn default_true_str() -> String {
    "true".to_string()
}

pub async fn api_aliases_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<AliasForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let name = form.name.trim().to_lowercase();
    if !features::valid_alias_name(&name) {
        return err(
            StatusCode::BAD_REQUEST,
            "Nama alias: huruf kecil awal, lalu huruf kecil/angka/_/- (maks 64).",
        );
    }
    if !["manual", "urltable"].contains(&form.kind.as_str()) {
        return err(StatusCode::BAD_REQUEST, "kind harus manual/urltable.");
    }
    let entries = match features::parse_entries_text(&form.entries) {
        Ok(e) => e,
        Err(msg) => return err(StatusCode::BAD_REQUEST, &msg),
    };
    // URL feed: preset menang; URL custom divalidasi anti-SSRF saat
    // fetch (resolve+pin IP publik), di sini cek skema/kredensial.
    let mut url = form.url.trim().to_string();
    if !form.preset.trim().is_empty() {
        match features::feed_preset(form.preset.trim()) {
            Some((_, preset_url)) => url = preset_url.to_string(),
            None => return err(StatusCode::BAD_REQUEST, "Preset feed tidak dikenal."),
        }
    }
    if form.kind == "urltable" {
        if url.is_empty() {
            return err(
                StatusCode::BAD_REQUEST,
                "URL-table wajib preset atau URL feed.",
            );
        }
        if let Err(msg) = validate_feed_url_shape(&url) {
            return err(StatusCode::BAD_REQUEST, &msg);
        }
    }
    let refresh_hours = if form.refresh_hours == 0 {
        12
    } else {
        form.refresh_hours.clamp(1, 168)
    };
    let description: String = form
        .description
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();

    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    let affected = features::hosts_using_alias(&data, &name);
    let snap = snapshot_files(&state, &affected);
    let existing = data["aliases"]
        .as_array()
        .and_then(|a| a.iter().position(|x| x["name"].as_str() == Some(&name)));
    let mut rec = match existing {
        Some(i) => data["aliases"][i].clone(),
        None => json!({"name": name, "feed_entries": [], "feed_status": "belum pernah fetch"}),
    };
    rec["description"] = json!(description);
    rec["kind"] = json!(form.kind);
    rec["entries"] = json!(entries);
    rec["url"] = json!(url);
    rec["preset"] = json!(form.preset.trim());
    rec["refresh_hours"] = json!(refresh_hours);
    rec["enabled"] = json!(form.enabled == "true");
    rec["updated"] = json!(now_iso());
    match existing {
        Some(i) => data["aliases"][i] = rec.clone(),
        None => {
            if data["aliases"].as_array().map(|a| a.len()).unwrap_or(0) >= 200 {
                return err(StatusCode::BAD_REQUEST, "Alias maks 200.");
            }
            data["aliases"].as_array_mut().unwrap().push(rec.clone());
        }
    }
    // validasi resolve (nesting melingkar / referensi hilang) sebelum simpan
    if let Err(msg) = features::resolve_alias(&data, &name) {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    features::save_aliases(&state.cfg, &data);
    let msg = match commit(&state, &affected, &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "alias_saved",
        &client_ip(&headers, Some(addr)),
        &format!("alias={name} kind={} entries={}", form.kind, entries.len()),
        &email,
    );
    Json(json!({"status": "ok", "message": msg,
                "alias": alias_summary(&features::load_aliases(&state.cfg), &rec)}))
    .into_response()
}

fn validate_feed_url_shape(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "URL feed tidak valid".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("URL feed hanya http/https".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL feed tidak boleh berisi kredensial".to_string());
    }
    if parsed.host_str().unwrap_or_default().is_empty() {
        return Err("URL feed tanpa host".to_string());
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct NameForm {
    name: String,
}

pub async fn api_aliases_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<NameForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let name = form.name.trim().to_lowercase();
    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    let refs = features::alias_references(&data, &name);
    if !refs.is_empty() {
        return err(
            StatusCode::BAD_REQUEST,
            &format!(
                "Alias '{name}' masih dipakai: {}. Hapus ACL/nesting dulu.",
                refs.join(", ")
            ),
        );
    }
    if let Some(arr) = data["aliases"].as_array_mut() {
        arr.retain(|a| a["name"].as_str() != Some(&name));
    }
    features::save_aliases(&state.cfg, &data);
    audit_admin(
        &state.cfg,
        "alias_deleted",
        &client_ip(&headers, Some(addr)),
        &format!("alias={name}"),
        &email,
    );
    Json(json!({"status": "ok"})).into_response()
}

/// Fetch feed satu alias (anti-SSRF: resolve sekali + pin IP publik,
/// redirect divalidasi per hop — jalur tv_fetch yang sudah diaudit),
/// parse, simpan snapshot, render ulang host terdampak.
pub async fn refresh_alias_feed(state: &AppState, name: &str) -> Result<Value, String> {
    let (url, kind) = {
        let data = features::load_aliases(&state.cfg);
        let alias = features::find_alias(&data, name)
            .ok_or_else(|| format!("alias '{name}' tidak ditemukan"))?;
        (
            alias["url"].as_str().unwrap_or_default().to_string(),
            alias["kind"].as_str().unwrap_or_default().to_string(),
        )
    };
    if kind != "urltable" || url.is_empty() {
        return Err(format!("alias '{name}' bukan URL-table"));
    }
    validate_feed_url_shape(&url)?;
    let resp = tv_fetch(&url).await?;
    if !resp.status().is_success() {
        return Err(format!("feed HTTP {}", resp.status().as_u16()));
    }
    let text = read_capped_text(resp, features::MAX_FEED_BYTES).await;
    if text.is_empty() {
        return Err("feed kosong / melebihi batas ukuran".to_string());
    }
    let entries = features::parse_feed(&text)?;

    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    let affected = features::hosts_using_alias(&data, name);
    let snap = snapshot_files(state, &affected);
    let idx = data["aliases"]
        .as_array()
        .and_then(|a| a.iter().position(|x| x["name"].as_str() == Some(name)))
        .ok_or_else(|| format!("alias '{name}' tidak ditemukan"))?;
    data["aliases"][idx]["feed_entries"] = json!(entries);
    data["aliases"][idx]["feed_updated"] = json!(now_iso());
    data["aliases"][idx]["feed_status"] = json!("ok");
    data["aliases"][idx]["feed_error"] = json!("");
    features::save_aliases(&state.cfg, &data);
    match apply_hosts(state, &affected) {
        Ok(msg) => Ok(json!({"status": "ok", "alias": name,
                             "feed_count": entries.len(), "message": msg})),
        Err(msg) => {
            restore_files(&snap);
            Err(format!(
                "Config nginx invalid setelah refresh feed, snapshot lama dipulihkan: {}",
                tail(&msg, 300)
            ))
        }
    }
}

pub async fn api_aliases_refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<NameForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let name = form.name.trim().to_lowercase();
    match refresh_alias_feed(&state, &name).await {
        Ok(result) => {
            audit_admin(
                &state.cfg,
                "alias_feed_refreshed",
                &client_ip(&headers, Some(addr)),
                &format!("alias={name} count={}", result["feed_count"]),
                &email,
            );
            Json(result).into_response()
        }
        Err(msg) => {
            // catat kegagalan di status feed agar terlihat di UI
            let _guard = features::lock();
            let mut data = features::load_aliases(&state.cfg);
            if let Some(arr) = data["aliases"].as_array_mut() {
                for a in arr.iter_mut() {
                    if a["name"].as_str() == Some(&name) {
                        a["feed_status"] = json!("error");
                        a["feed_error"] = json!(msg.chars().take(300).collect::<String>());
                    }
                }
            }
            features::save_aliases(&state.cfg, &data);
            err(StatusCode::BAD_GATEWAY, &msg)
        }
    }
}

#[derive(Deserialize, Default)]
pub struct LookupQuery {
    #[serde(default)]
    ip: String,
}

/// Diagnostik ala OPNsense: IP ini masuk alias mana / kena ACL apa.
pub async fn api_aliases_lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LookupQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let ip: std::net::IpAddr = match q.ip.trim().parse() {
        Ok(ip) => ip,
        Err(_) => return err(StatusCode::BAD_REQUEST, "IP tidak valid."),
    };
    let data = features::load_aliases(&state.cfg);
    let mut in_aliases: Vec<Value> = Vec::new();
    if let Some(aliases) = data["aliases"].as_array() {
        for alias in aliases {
            let name = alias["name"].as_str().unwrap_or_default();
            if let Ok(nets) = features::resolve_alias(&data, name) {
                let included = nets.iter().any(|n| !n.excluded && n.contains(ip));
                let excluded = nets.iter().any(|n| n.excluded && n.contains(ip));
                if included || excluded {
                    in_aliases.push(json!({
                        "alias": name, "included": included, "excluded": excluded,
                        "effective": included && !excluded,
                    }));
                }
            }
        }
    }
    let effective: Vec<String> = in_aliases
        .iter()
        .filter(|a| a["effective"].as_bool().unwrap_or(false))
        .filter_map(|a| a["alias"].as_str().map(String::from))
        .collect();
    let acls: Vec<Value> = data["acls"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|acl| {
                    acl["alias"]
                        .as_str()
                        .map(|a| effective.iter().any(|e| e == a))
                        .unwrap_or(false)
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Json(json!({"ip": ip.to_string(), "aliases": in_aliases, "acls": acls})).into_response()
}

#[derive(Deserialize)]
pub struct QuickBlockForm {
    ip: String,
    #[serde(default)]
    alias: String,
}

/// Quick-add blokir IP dari Threat Log: tambah IP ke alias blokir
/// (default `blocklist`, dibuat bila belum ada) + render ulang.
pub async fn api_aliases_quick_block(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<QuickBlockForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let ip: std::net::IpAddr = match form.ip.trim().parse() {
        Ok(ip) => ip,
        Err(_) => return err(StatusCode::BAD_REQUEST, "IP tidak valid."),
    };
    let alias_name = if form.alias.trim().is_empty() {
        "blocklist".to_string()
    } else {
        form.alias.trim().to_lowercase()
    };
    if !features::valid_alias_name(&alias_name) {
        return err(StatusCode::BAD_REQUEST, "Nama alias tidak valid.");
    }
    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    let affected = features::hosts_using_alias(&data, &alias_name);
    let snap = snapshot_files(&state, &affected);
    let idx = data["aliases"]
        .as_array()
        .and_then(|a| a.iter().position(|x| x["name"].as_str() == Some(&alias_name)));
    let idx = match idx {
        Some(i) => i,
        None => {
            data["aliases"].as_array_mut().unwrap().push(json!({
                "name": alias_name, "description": "Blokir cepat dari Threat Log",
                "kind": "manual", "enabled": true, "entries": [],
                "feed_entries": [], "updated": now_iso(),
            }));
            data["aliases"].as_array().unwrap().len() - 1
        }
    };
    let entry = ip.to_string();
    let entries = data["aliases"][idx]["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let already = entries.iter().any(|e| e.as_str() == Some(&entry));
    if !already {
        if entries.len() >= features::MAX_MANUAL_ENTRIES {
            return err(StatusCode::BAD_REQUEST, "Alias blokir penuh.");
        }
        data["aliases"][idx]["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!(entry));
        data["aliases"][idx]["updated"] = json!(now_iso());
        features::save_aliases(&state.cfg, &data);
        if let Err(r) = commit(&state, &affected, &snap) {
            return r;
        }
    }
    audit_admin(
        &state.cfg,
        "alias_quick_block",
        &client_ip(&headers, Some(addr)),
        &format!("ip={ip} alias={alias_name} already={already}"),
        &email,
    );
    Json(json!({
        "status": "ok", "alias": alias_name, "ip": entry, "already": already,
        "applied_hosts": affected,
        "message": if affected.is_empty() {
            "IP masuk alias, tapi alias belum dipakai ACL host mana pun — buat ACL mode block di menu Aliases & ACL agar benar-benar memblokir.".to_string()
        } else {
            format!("IP diblokir via alias @{alias_name} di {} host.", affected.len())
        },
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct AclForm {
    #[serde(default)]
    id: String,
    host: String,
    #[serde(default = "default_slash_str")]
    path: String,
    #[serde(default = "default_block_str")]
    mode: String,
    alias: String,
    #[serde(default = "default_true_str")]
    enabled: String,
}
fn default_slash_str() -> String {
    "/".to_string()
}
fn default_block_str() -> String {
    "block".to_string()
}

pub async fn api_acl_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<AclForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    let path = if form.path.trim().is_empty() {
        "/".to_string()
    } else {
        form.path.trim().to_string()
    };
    let alias = form.alias.trim().to_lowercase();
    if !["allow", "block"].contains(&form.mode.as_str()) {
        return err(StatusCode::BAD_REQUEST, "Mode ACL harus allow/block.");
    }
    if !features::valid_path_prefix(&path) {
        return err(StatusCode::BAD_REQUEST, "Path ACL tidak valid.");
    }
    if let Err(r) = require_host(&state, &host) {
        return r;
    }
    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    if features::find_alias(&data, &alias).is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            &format!("Alias '{alias}' tidak ditemukan."),
        );
    }
    // satu ACL per host+path (yang baru menggantikan yang lama)
    let id = if form.id.trim().is_empty() {
        uuid8()
    } else {
        form.id.trim().to_string()
    };
    let rec = json!({
        "id": id, "host": host, "path": path, "mode": form.mode,
        "alias": alias, "enabled": form.enabled == "true",
        "updated": now_iso(),
    });
    // cek batas render sebelum simpan
    if let Err(msg) = features::acl_directives(&data, &rec, "    ") {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    if let Some(arr) = data["acls"].as_array_mut() {
        arr.retain(|a| {
            !(a["host"].as_str() == Some(&host)
                && a["path"].as_str().unwrap_or("/") == path)
                && a["id"].as_str() != Some(&id)
        });
        arr.push(rec.clone());
    }
    features::save_aliases(&state.cfg, &data);
    let msg = match commit(&state, std::slice::from_ref(&host), &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "acl_saved",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} path={path} mode={} alias={alias}", form.mode),
        &email,
    );
    Json(json!({"status": "ok", "message": msg, "acl": rec})).into_response()
}

#[derive(Deserialize)]
pub struct IdForm {
    id: String,
}

pub async fn api_acl_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<IdForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let _guard = features::lock();
    let mut data = features::load_aliases(&state.cfg);
    let target = data["acls"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"].as_str() == Some(&form.id)))
        .cloned();
    let host = target
        .as_ref()
        .and_then(|t| t["host"].as_str().map(String::from))
        .unwrap_or_default();
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    if let Some(arr) = data["acls"].as_array_mut() {
        arr.retain(|a| a["id"].as_str() != Some(&form.id));
    }
    features::save_aliases(&state.cfg, &data);
    if let Err(r) = commit(&state, std::slice::from_ref(&host), &snap) {
        return r;
    }
    audit_admin(
        &state.cfg,
        "acl_deleted",
        &client_ip(&headers, Some(addr)),
        &format!("id={} host={host}", form.id),
        &email,
    );
    Json(json!({"status": "ok"})).into_response()
}

// ---------------- #2 Analitik trafik ----------------

#[derive(Deserialize, Default)]
pub struct AnalyticsQuery {
    #[serde(default)]
    hours: Option<i64>,
    #[serde(default)]
    host: String,
}

pub async fn api_analytics(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AnalyticsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let log_path = crate::analytics::access_log_path(&state.cfg);
    let ingest = state.analytics.ingest(&log_path);
    let mut summary = state
        .analytics
        .summary(q.hours.unwrap_or(24), q.host.trim());
    summary["ingest"] = ingest;
    summary["log_status"] = state.analytics.status(&log_path);
    summary["hosts"] = json!(host_domains(&state));
    Json(summary).into_response()
}

pub async fn api_analytics_ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let log_path = crate::analytics::access_log_path(&state.cfg);
    let ingest = state.analytics.ingest(&log_path);
    let rotation = state.analytics.rotate_access_log(&log_path, false);
    Json(json!({"status": "ok", "ingest": ingest, "rotation": rotation,
                "log_status": state.analytics.status(&log_path)}))
    .into_response()
}

// ---------------- #3 CRS exclusion ----------------

pub async fn api_exclusions_list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let data = features::load_features(&state.cfg);
    let hosts: Vec<Value> = state
        .proxy
        .load_hosts()
        .iter()
        .map(|h| {
            json!({"domain": h["domain"],
                   "waf_mode": h["waf_mode"].as_str().unwrap_or("On"),
                   "waf_paranoia": h["waf_paranoia"].as_i64().unwrap_or(0),
                   "effective_waf_mode": features::effective_waf_mode(
                       &state.cfg,
                       h["domain"].as_str().unwrap_or_default(),
                       h["waf_mode"].as_str().unwrap_or("On"))})
        })
        .collect();
    Json(json!({"exclusions": data["exclusions"], "hosts": hosts})).into_response()
}

#[derive(Deserialize)]
pub struct ExclusionForm {
    #[serde(default)]
    id: String,
    host: String,
    #[serde(default = "default_slash_str")]
    path: String,
    rule_ids: String,
    #[serde(default)]
    note: String,
    #[serde(default = "default_true_str")]
    enabled: String,
}

pub async fn api_exclusions_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<ExclusionForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    let path = if form.path.trim().is_empty() {
        "/".to_string()
    } else {
        form.path.trim().to_string()
    };
    if !features::valid_path_prefix(&path) {
        return err(StatusCode::BAD_REQUEST, "Path exclusion tidak valid.");
    }
    let mut rule_ids: Vec<i64> = Vec::new();
    for tok in form.rule_ids.split([',', ' ', ';']).filter(|t| !t.trim().is_empty()) {
        let id: i64 = match tok.trim().parse() {
            Ok(n) if features::valid_rule_id(n) => n,
            _ => {
                return err(
                    StatusCode::BAD_REQUEST,
                    &format!("Rule-id tidak valid: {} (numerik 10000-999999)", tok.trim()),
                )
            }
        };
        if !rule_ids.contains(&id) {
            rule_ids.push(id);
        }
    }
    if rule_ids.is_empty() || rule_ids.len() > 100 {
        return err(StatusCode::BAD_REQUEST, "Isi 1-100 rule-id CRS.");
    }
    if let Err(r) = require_host(&state, &host) {
        return r;
    }
    let note: String = form
        .note
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    let id = if form.id.trim().is_empty() {
        uuid8()
    } else {
        form.id.trim().to_string()
    };
    let seq = data["exclusion_seq"].as_i64().unwrap_or(0) + 1;
    data["exclusion_seq"] = json!(seq);
    let rec = json!({
        "id": id, "seq": seq, "host": host, "path": path,
        "rule_ids": rule_ids, "note": note,
        "enabled": form.enabled == "true", "updated": now_iso(),
    });
    if let Some(arr) = data["exclusions"].as_array_mut() {
        arr.retain(|x| x["id"].as_str() != Some(&id));
        arr.push(rec.clone());
    }
    features::save_features(&state.cfg, &data);
    let msg = match commit(&state, std::slice::from_ref(&host), &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "crs_exclusion_saved",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} path={path} rules={rule_ids:?}"),
        &email,
    );
    Json(json!({"status": "ok", "message": msg, "exclusion": rec})).into_response()
}

pub async fn api_exclusions_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<IdForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    let host = data["exclusions"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"].as_str() == Some(&form.id)))
        .and_then(|x| x["host"].as_str().map(String::from))
        .unwrap_or_default();
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    if let Some(arr) = data["exclusions"].as_array_mut() {
        arr.retain(|x| x["id"].as_str() != Some(&form.id));
    }
    features::save_features(&state.cfg, &data);
    if let Err(r) = commit(&state, std::slice::from_ref(&host), &snap) {
        return r;
    }
    audit_admin(
        &state.cfg,
        "crs_exclusion_deleted",
        &client_ip(&headers, Some(addr)),
        &format!("id={} host={host}", form.id),
        &email,
    );
    Json(json!({"status": "ok"})).into_response()
}

#[derive(Deserialize)]
pub struct HostModeForm {
    host: String,
    waf_mode: String,
    #[serde(default)]
    waf_paranoia: Option<i64>,
}

/// DetectionOnly/On/Off per host dari panel exclusion (learning mode).
pub async fn api_exclusions_host_mode(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<HostModeForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    if !["On", "DetectionOnly", "Off"].contains(&form.waf_mode.as_str()) {
        return err(StatusCode::BAD_REQUEST, "waf_mode harus On/DetectionOnly/Off.");
    }
    if let Some(pl) = form.waf_paranoia {
        if !(0..=4).contains(&pl) {
            return err(StatusCode::BAD_REQUEST, "waf_paranoia harus 0 (global) atau 1-4.");
        }
    }
    if let Err(r) = require_host(&state, &host) {
        return r;
    }
    let _guard = features::lock();
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    let mut hosts = state.proxy.load_hosts();
    for h in hosts.iter_mut() {
        if h["domain"].as_str() == Some(&host) {
            h["waf_mode"] = json!(form.waf_mode);
            if let Some(pl) = form.waf_paranoia {
                h["waf_paranoia"] = json!(pl);
            }
            h["updated"] = json!(now_iso());
        }
    }
    state.proxy.save_hosts(&hosts);
    let msg = match commit(&state, std::slice::from_ref(&host), &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "host_waf_mode_changed",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} mode={} paranoia={:?}", form.waf_mode, form.waf_paranoia),
        &email,
    );
    Json(json!({"status": "ok", "message": msg})).into_response()
}

// ---------------- #4 Live view SSE ----------------

#[derive(Deserialize, Default)]
pub struct LiveQuery {
    #[serde(default)]
    category: String,
    #[serde(default)]
    ip: String,
    #[serde(default)]
    host: String,
}

fn live_match(ev: &Value, q: &LiveQuery) -> bool {
    if !q.category.is_empty()
        && !ev["categories"]
            .as_array()
            .map(|a| a.iter().any(|c| c.as_str() == Some(&q.category)))
            .unwrap_or(false)
    {
        return false;
    }
    if !q.ip.is_empty() && ev["ip"].as_str() != Some(&q.ip) {
        return false;
    }
    if !q.host.is_empty() && ev["host"].as_str() != Some(&q.host) {
        return false;
    }
    true
}

/// SSE event ancaman baru. Wajib sesi (cookie); CSRF tidak berlaku
/// untuk GET. Sesi dicek ulang tiap poll — sesi dicabut = stream putus.
/// Batas umur koneksi 30 menit, EventSource reconnect otomatis.
pub async fn api_threats_live(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LiveQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let session_tok = cookies(&headers)
        .get("ts_session")
        .cloned()
        .unwrap_or_default();
    state.store.sync_from_audit_log(&state.cfg.audit_log);
    struct LiveState {
        app: AppState,
        query: LiveQuery,
        session_tok: String,
        last_rowid: i64,
        started: std::time::Instant,
        last_heartbeat: std::time::Instant,
        initial: std::collections::VecDeque<Value>,
    }
    let initial_events = state.store.recent_events_after(0, 10);
    let last_rowid = initial_events
        .iter()
        .filter_map(|e| e["rowid"].as_i64())
        .max()
        .unwrap_or(0);
    let initial: std::collections::VecDeque<Value> = initial_events
        .into_iter()
        .filter(|e| live_match(e, &q))
        .collect();
    let init = LiveState {
        app: state,
        query: q,
        session_tok,
        last_rowid,
        started: std::time::Instant::now(),
        last_heartbeat: std::time::Instant::now(),
        initial,
    };
    let stream = futures_util::stream::unfold(init, |mut st| async move {
        // event awal (10 terakhir yang cocok filter)
        if let Some(ev) = st.initial.pop_front() {
            let payload = format!("event: threat\ndata: {ev}\n\n");
            return Some((Ok::<_, std::io::Error>(payload), st));
        }
        loop {
            if st.started.elapsed() > std::time::Duration::from_secs(1800) {
                return None;
            }
            valid_session(&st.app.cfg, Some(&st.session_tok))?;
            st.app.store.sync_from_audit_log(&st.app.cfg.audit_log);
            let events = st.app.store.recent_events_after(st.last_rowid, 50);
            if let Some(max_id) = events.iter().filter_map(|e| e["rowid"].as_i64()).max() {
                st.last_rowid = max_id;
            }
            let matched: Vec<Value> = events
                .into_iter()
                .filter(|e| live_match(e, &st.query))
                .collect();
            if !matched.is_empty() {
                let mut payload = String::new();
                for ev in matched {
                    payload += &format!("event: threat\ndata: {ev}\n\n");
                }
                st.last_heartbeat = std::time::Instant::now();
                return Some((Ok(payload), st));
            }
            if st.last_heartbeat.elapsed() > std::time::Duration::from_secs(15) {
                st.last_heartbeat = std::time::Instant::now();
                return Some((Ok(": heartbeat\n\n".to_string()), st));
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(stream))
        .unwrap()
}

// ---------------- #5 Paket proxy host ----------------

pub async fn api_proxy_extras(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let data = features::load_features(&state.cfg);
    // basic auth: hanya host/path/username — hash tidak pernah keluar API
    let basic_auth: Vec<Value> = data["basic_auth"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| {
                    json!({
                        "host": r["host"], "path": r["path"],
                        "enabled": r["enabled"].as_bool().unwrap_or(true),
                        "users": r["users"].as_array()
                            .map(|u| u.iter().filter_map(|x| x["username"].as_str().map(String::from)).collect::<Vec<_>>())
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Json(json!({
        "schedules": data["schedules"],
        "schedule_signature": features::schedule_signature(&state.cfg),
        "basic_auth": basic_auth,
        "hosts": host_domains(&state),
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct ScheduleForm {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    host: String,
    kind: String,
    value: String,
    days: String,
    start: String,
    end: String,
    #[serde(default = "default_true_str")]
    enabled: String,
}

pub async fn api_schedules_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<ScheduleForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let days: Vec<i64> = form
        .days
        .split(',')
        .filter_map(|d| d.trim().parse().ok())
        .collect();
    let host = form.host.trim().to_lowercase();
    let id = if form.id.trim().is_empty() {
        uuid8()
    } else {
        form.id.trim().to_string()
    };
    let rec = json!({
        "id": id,
        "name": form.name.trim().chars().filter(|c| !c.is_control()).take(80).collect::<String>(),
        "host": host, "kind": form.kind.trim(), "value": form.value.trim(),
        "days": days, "start": form.start.trim(), "end": form.end.trim(),
        "enabled": form.enabled == "true", "updated": now_iso(),
    });
    if let Err(msg) = features::valid_schedule(&rec) {
        return err(StatusCode::BAD_REQUEST, &msg);
    }
    if host != "*" && form.kind != "tv" {
        if let Err(r) = require_host(&state, &host) {
            return r;
        }
    }
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    // render ulang host terdampak sekarang juga (jadwal mungkin
    // sedang aktif); worker menangani transisi berikutnya.
    let affected: Vec<String> = if host == "*" {
        host_domains(&state)
    } else if form.kind == "tv" {
        Vec::new()
    } else {
        vec![host.clone()]
    };
    let snap = snapshot_files(&state, &affected);
    if let Some(arr) = data["schedules"].as_array_mut() {
        arr.retain(|x| x["id"].as_str() != Some(&id));
        arr.push(rec.clone());
    }
    features::save_features(&state.cfg, &data);
    let msg = match commit(&state, &affected, &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "schedule_saved",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} kind={} value={} {}-{} days={days:?}",
                 form.kind, form.value, form.start, form.end),
        &email,
    );
    Json(json!({"status": "ok", "message": msg, "schedule": rec})).into_response()
}

pub async fn api_schedules_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<IdForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    let target = data["schedules"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"].as_str() == Some(&form.id)))
        .cloned();
    let affected: Vec<String> = match target.as_ref() {
        Some(t) if t["host"].as_str() == Some("*") => host_domains(&state),
        Some(t) if t["kind"].as_str() != Some("tv") => {
            vec![t["host"].as_str().unwrap_or_default().to_string()]
        }
        _ => Vec::new(),
    };
    let snap = snapshot_files(&state, &affected);
    if let Some(arr) = data["schedules"].as_array_mut() {
        arr.retain(|x| x["id"].as_str() != Some(&form.id));
    }
    features::save_features(&state.cfg, &data);
    if let Err(r) = commit(&state, &affected, &snap) {
        return r;
    }
    audit_admin(
        &state.cfg,
        "schedule_deleted",
        &client_ip(&headers, Some(addr)),
        &format!("id={}", form.id),
        &email,
    );
    Json(json!({"status": "ok"})).into_response()
}

#[derive(Deserialize)]
pub struct BasicAuthForm {
    host: String,
    #[serde(default = "default_slash_str")]
    path: String,
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default = "default_true_str")]
    enabled: String,
}

/// Tambah/ubah user basic auth per host/path. Password hanya
/// disimpan sebagai hash PBKDF2-HMAC-SHA256 + salt (format sama
/// admin), tidak pernah plaintext, tidak pernah keluar API.
pub async fn api_basic_auth_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<BasicAuthForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    let path = if form.path.trim().is_empty() {
        "/".to_string()
    } else {
        form.path.trim().to_string()
    };
    let username = form.username.trim().to_string();
    if !features::valid_path_prefix(&path) {
        return err(StatusCode::BAD_REQUEST, "Path basic auth tidak valid.");
    }
    if !features::valid_username(&username) {
        return err(
            StatusCode::BAD_REQUEST,
            "Username hanya huruf/angka/._- (maks 64).",
        );
    }
    if form.password.len() < 12 {
        return err(StatusCode::BAD_REQUEST, "Password basic auth minimal 12 karakter.");
    }
    if let Err(r) = require_host(&state, &host) {
        return r;
    }
    let salt = token_hex(16);
    let hash = tokio::task::spawn_blocking({
        let pw = form.password.clone();
        let salt = salt.clone();
        move || hash_password(&pw, &salt)
    })
    .await
    .unwrap_or_default();
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    features::ensure_auth_request_token(&mut data);
    let rules = data["basic_auth"].as_array_mut().unwrap();
    let idx = rules.iter().position(|r| {
        r["host"].as_str() == Some(&host) && r["path"].as_str().unwrap_or("/") == path
    });
    let idx = match idx {
        Some(i) => i,
        None => {
            rules.push(json!({"host": host, "path": path, "enabled": true, "users": []}));
            rules.len() - 1
        }
    };
    data["basic_auth"][idx]["enabled"] = json!(form.enabled == "true");
    let users = data["basic_auth"][idx]["users"].as_array_mut().unwrap();
    users.retain(|u| u["username"].as_str() != Some(&username));
    users.push(json!({"username": username, "salt": salt, "hash": hash}));
    features::save_features(&state.cfg, &data);
    let msg = match commit(&state, std::slice::from_ref(&host), &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "basic_auth_saved",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} path={path} user={username}"),
        &email,
    );
    Json(json!({"status": "ok", "message": msg})).into_response()
}

#[derive(Deserialize)]
pub struct BasicAuthDeleteForm {
    host: String,
    #[serde(default = "default_slash_str")]
    path: String,
    #[serde(default)]
    username: String,
}

pub async fn api_basic_auth_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<BasicAuthDeleteForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    let path = if form.path.trim().is_empty() {
        "/".to_string()
    } else {
        form.path.trim().to_string()
    };
    let _guard = features::lock();
    let mut data = features::load_features(&state.cfg);
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    if let Some(rules) = data["basic_auth"].as_array_mut() {
        for rule in rules.iter_mut() {
            if rule["host"].as_str() == Some(&host)
                && rule["path"].as_str().unwrap_or("/") == path
            {
                if form.username.trim().is_empty() {
                    rule["users"] = json!([]);
                    rule["enabled"] = json!(false);
                } else if let Some(users) = rule["users"].as_array_mut() {
                    users.retain(|u| u["username"].as_str() != Some(form.username.trim()));
                }
            }
        }
        // rule tanpa user = nonaktif efektif; bersihkan
        rules.retain(|r| {
            r["users"]
                .as_array()
                .map(|u| !u.is_empty())
                .unwrap_or(false)
        });
    }
    features::save_features(&state.cfg, &data);
    if let Err(r) = commit(&state, std::slice::from_ref(&host), &snap) {
        return r;
    }
    audit_admin(
        &state.cfg,
        "basic_auth_deleted",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} path={path} user={}", form.username.trim()),
        &email,
    );
    Json(json!({"status": "ok"})).into_response()
}

/// Endpoint internal auth_request nginx. Bukan sesi admin: wajib
/// token rahasia X-TS-Auth-Token (hanya nginx yang tahu, dari conf
/// 0600). Backoff per IP+user memakai mekanisme login yang sama.
pub async fn api_internal_basic_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let expected = features::auth_request_token(&state.cfg);
    let given = headers
        .get("x-ts-auth-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if expected.is_empty() || !ct_eq(given, &expected) {
        return err(StatusCode::FORBIDDEN, "forbidden");
    }
    let host = headers
        .get("x-ts-host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .split(':')
        .next()
        .unwrap_or_default()
        .to_lowercase();
    let uri = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/")
        .to_string();
    let uri_path = uri.split('?').next().unwrap_or("/").to_string();
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let client = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    // username untuk kunci backoff (tanpa verifikasi dulu)
    let username_hint = authorization
        .strip_prefix("Basic ")
        .and_then(|b64| {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .ok()
        })
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(u, _)| u.to_string()))
        .unwrap_or_default();
    let backoff_key = format!("basic:{host}:{username_hint}");
    if login_blocked(&state.cfg, &client, &backoff_key) > 0 {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("www-authenticate", "Basic realm=\"TurboShield\"")
            .body(Body::from("too many attempts"))
            .unwrap();
    }
    let cfg = state.cfg.clone();
    let verdict = tokio::task::spawn_blocking(move || {
        features::verify_basic_auth(&cfg, &host, &uri_path, &authorization)
    })
    .await
    .unwrap_or(features::BasicAuthVerdict::Deny);
    match verdict {
        features::BasicAuthVerdict::NoRule => {
            (StatusCode::OK, "ok").into_response()
        }
        features::BasicAuthVerdict::Allow(user) => {
            login_succeeded(&state.cfg, &client, &backoff_key);
            Response::builder()
                .status(StatusCode::OK)
                .header("x-ts-user", user)
                .body(Body::from("ok"))
                .unwrap()
        }
        features::BasicAuthVerdict::Deny => {
            if !username_hint.is_empty() {
                login_failed(&state.cfg, &client, &backoff_key);
            }
            Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("www-authenticate", "Basic realm=\"TurboShield\"")
                .body(Body::from("unauthorized"))
                .unwrap()
        }
    }
}

#[derive(Deserialize)]
pub struct MtlsForm {
    host: String,
    #[serde(default)]
    ca_pem: String,
    #[serde(default = "default_off_str")]
    mode: String,
}
fn default_off_str() -> String {
    "off".to_string()
}

/// Opsi mTLS per host: upload CA, ssl_verify_client on/optional,
/// CN/DN diteruskan ke upstream (X-Client-Cert-DN/Verify).
pub async fn api_mtls_save(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Form(form): Form<MtlsForm>,
) -> Response {
    let email = match require_auth(&state, &headers) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let host = form.host.trim().to_lowercase();
    if !["off", "on", "optional"].contains(&form.mode.as_str()) {
        return err(StatusCode::BAD_REQUEST, "Mode mTLS harus off/on/optional.");
    }
    let host_rec = match require_host(&state, &host) {
        Ok(h) => h,
        Err(r) => return r,
    };
    if form.mode != "off" && !host_rec["ssl"]["enabled"].as_bool().unwrap_or(false) {
        return err(
            StatusCode::BAD_REQUEST,
            "mTLS butuh SSL aktif di host ini dulu (menu SSL).",
        );
    }
    if !form.ca_pem.trim().is_empty() {
        if let Err(msg) = features::validate_ca_pem(&form.ca_pem) {
            return err(StatusCode::BAD_REQUEST, &msg);
        }
        // parse X.509 sungguhan via openssl bila tersedia
        if let Err(msg) = openssl_check_cert(&form.ca_pem) {
            return err(StatusCode::BAD_REQUEST, &msg);
        }
    }
    let ca_path = state
        .cfg
        .waf_dir
        .join("certs")
        .join(proxy::slug(&host))
        .join("client-ca.pem");
    if form.mode != "off" && form.ca_pem.trim().is_empty() && !ca_path.exists() {
        return err(
            StatusCode::BAD_REQUEST,
            "Upload CA certificate dulu untuk mengaktifkan mTLS.",
        );
    }
    let _guard = features::lock();
    let snap = snapshot_files(&state, std::slice::from_ref(&host));
    if !form.ca_pem.trim().is_empty() {
        write_text(&ca_path, form.ca_pem.trim(), 0o644);
    }
    let mut hosts = state.proxy.load_hosts();
    for h in hosts.iter_mut() {
        if h["domain"].as_str() == Some(&host) {
            h["mtls_mode"] = json!(form.mode);
            h["updated"] = json!(now_iso());
        }
    }
    state.proxy.save_hosts(&hosts);
    let msg = match commit(&state, std::slice::from_ref(&host), &snap) {
        Ok(m) => m,
        Err(r) => return r,
    };
    audit_admin(
        &state.cfg,
        "mtls_saved",
        &client_ip(&headers, Some(addr)),
        &format!("host={host} mode={}", form.mode),
        &email,
    );
    Json(json!({"status": "ok", "message": msg})).into_response()
}

fn openssl_check_cert(pem: &str) -> Result<(), String> {
    use std::io::Write;
    let mut child = match std::process::Command::new("openssl")
        .args(["x509", "-noout", "-subject"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return Ok(()), // openssl tak ada: validasi PEM dasar sudah jalan
    };
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(pem.as_bytes());
    }
    match child.wait() {
        Ok(status) if status.success() => Ok(()),
        _ => Err("CA PEM gagal di-parse sebagai sertifikat X.509".to_string()),
    }
}

// ---------------- Health history ----------------

#[derive(Deserialize, Default)]
pub struct HealthQuery {
    #[serde(default)]
    hours: Option<i64>,
}

pub async fn api_health_history(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HealthQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    Json(state.analytics.health_summary(q.hours.unwrap_or(24))).into_response()
}

/// Probe semua upstream sekarang (juga jalan berkala oleh worker).
pub fn probe_all_upstreams(state: &AppState) -> Value {
    let mut results: Vec<Value> = Vec::new();
    for host in state.proxy.load_hosts().iter().take(64) {
        let domain = host["domain"].as_str().unwrap_or_default().to_string();
        let mut addrs: Vec<String> = host["upstreams"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|u| u["addr"].as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if addrs.is_empty() {
            let up = host["upstream"].as_str().unwrap_or_default();
            if !up.is_empty() {
                addrs.push(up.to_string());
            }
        }
        for addr in addrs.into_iter().take(32) {
            let (ok, latency) = crate::analytics::probe_tcp(&addr);
            state.analytics.record_health(&domain, &addr, ok, latency);
            results.push(json!({"host": domain, "upstream": addr, "ok": ok,
                                "latency_ms": latency}));
        }
    }
    json!({"probed": results.len(), "results": results})
}

pub async fn api_health_probe(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_auth(&state, &headers) {
        return r;
    }
    let st = state.clone();
    let result = tokio::task::spawn_blocking(move || probe_all_upstreams(&st))
        .await
        .unwrap_or_else(|_| json!({"probed": 0, "results": []}));
    Json(json!({"status": "ok", "probe": result,
                "health": state.analytics.health_summary(24)}))
    .into_response()
}
