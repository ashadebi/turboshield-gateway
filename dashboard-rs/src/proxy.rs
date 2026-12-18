//! Proxy Manager + rate limiting + bot protection + streams + AI/Telegram/
//! LibreNMS — port proxy_ai.py, ratelimit.py, botprotect.py, stream_proxy.py.
//! Generator config nginx menghasilkan teks yang sama seperti Python.

use crate::docker::Docker;
use crate::util::*;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

pub struct Proxy {
    pub cfg: Config,
}

impl Proxy {
    pub fn new(cfg: Config) -> Self {
        for d in [self_proxy_dir(&cfg), cfg.waf_dir.join("certs"), cfg.waf_dir.join("acme")] {
            let _ = std::fs::create_dir_all(d);
        }
        Proxy { cfg }
    }

    fn hosts_db(&self) -> PathBuf {
        self.cfg.data_dir.join("proxy_hosts.json")
    }
    fn ai_db(&self) -> PathBuf {
        self.cfg.data_dir.join("ai_config.json")
    }
    fn rl_db(&self) -> PathBuf {
        self.cfg.data_dir.join("rate_limits.json")
    }
    fn bot_db(&self) -> PathBuf {
        self.cfg.data_dir.join("bot_protection.json")
    }
    fn streams_db(&self) -> PathBuf {
        self.cfg.data_dir.join("streams.json")
    }
    fn proxy_dir(&self) -> PathBuf {
        self_proxy_dir(&self.cfg)
    }
    fn certs_dir(&self) -> PathBuf {
        self.cfg.waf_dir.join("certs")
    }
    fn zones_file(&self) -> PathBuf {
        self.cfg.waf_dir.join("ratelimit-zones.conf")
    }
    fn bot_rule(&self) -> PathBuf {
        self.cfg.waf_dir.join("rules/bot-protection.conf")
    }
    fn stream_dir(&self) -> PathBuf {
        self.cfg.waf_dir.join("streams.d")
    }

    fn docker(&self) -> Docker {
        Docker::new(&self.cfg.docker_sock)
    }

    pub fn waf_reload(&self) -> (bool, String) {
        let r = self
            .docker()
            .exec(&self.cfg.waf_container, &["nginx", "-s", "reload"], 20);
        (r.code == 0, r.output)
    }

    pub fn waf_test_config(&self) -> (bool, String) {
        let r = self
            .docker()
            .exec(&self.cfg.waf_container, &["nginx", "-t"], 20);
        (r.code == 0, r.output)
    }

    // ---------------- Proxy hosts ----------------

    pub fn load_hosts(&self) -> Vec<Value> {
        match read_json(&self.hosts_db()) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        }
    }

    pub fn save_hosts(&self, hosts: &[Value]) {
        write_json(&self.hosts_db(), &Value::Array(hosts.to_vec()), 0o600);
    }

    pub fn check_upstream(upstream: &str) -> Value {
        let result = (|| -> Result<(), String> {
            let (host, port) = upstream
                .rsplit_once(':')
                .ok_or_else(|| "format upstream host:port".to_string())?;
            let port: u16 = port.parse().map_err(|e| format!("{e}"))?;
            let addr = format!("{host}:{port}");
            let sock_addr: std::net::SocketAddr = match addr.parse() {
                Ok(a) => a,
                Err(_) => {
                    use std::net::ToSocketAddrs;
                    addr.to_socket_addrs()
                        .map_err(|e| e.to_string())?
                        .next()
                        .ok_or("DNS upstream kosong")?
                }
            };
            std::net::TcpStream::connect_timeout(&sock_addr, Duration::from_secs(2))
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        match result {
            Ok(()) => json!({"ok": true, "message": "upstream reachable"}),
            Err(e) => json!({"ok": false, "message": format!("upstream unreachable: {e}")}),
        }
    }

    pub fn render_host_conf(&self, h: &Value) -> String {
        let dom = h["domain"].as_str().unwrap_or_default();
        let slug = slug(dom);
        // scheme masuk ke proxy_pass — whitelist, jangan percaya file/form
        let scheme = match h["scheme"].as_str().unwrap_or("http") {
            "https" => "https",
            _ => "http",
        };
        let up = h["upstream"].as_str().unwrap_or_default();
        // Fitur #5: upstream multi-server (group) bila daftar diisi,
        // selain itu target tunggal lama persis (paritas render).
        let (upstream_block, upstream_target) = crate::features::upstream_block(h);
        let up_host = format!("{scheme}://{upstream_target}");
        let ws = h["websocket"].as_bool().unwrap_or(true);
        let block_exploits = h["block_exploits"].as_bool().unwrap_or(true);
        let custom = h["custom_config"].as_str().unwrap_or_default();
        let upstream_status = if h.get("upstream_status").is_some() {
            h["upstream_status"].clone()
        } else {
            Self::check_upstream(up)
        };
        let upstream_dead = !upstream_status["ok"].as_bool().unwrap_or(false);
        let ssl_on = h["ssl"]["enabled"].as_bool().unwrap_or(false);
        let force_ssl = h["ssl"]["force"].as_bool().unwrap_or(false) && ssl_on;
        // Jadwal WIB bisa meng-override mode WAF host ini (fitur #5);
        // worker me-render ulang saat jendela jadwal berubah.
        let waf_mode_owned = crate::features::effective_waf_mode(
            &self.cfg,
            dom,
            h["waf_mode"].as_str().unwrap_or("On"),
        );
        let waf_mode = waf_mode_owned.as_str();

        let waf_lines = if waf_mode == "Off" {
            "    modsecurity off;\n".to_string()
        } else {
            // Fitur #3: CRS exclusion per host/path menyusul engine.
            format!(
                "    modsecurity on;\n    modsecurity_rules 'SecRuleEngine {}';\n{}",
                if waf_mode == "DetectionOnly" {
                    "DetectionOnly"
                } else {
                    "On"
                },
                crate::features::exclusion_lines(&self.cfg, dom)
            )
        };
        let header_preset = h["security_headers"].as_str().unwrap_or("off");
        let basic_auth = crate::features::basic_auth_lines(&self.cfg, dom);
        let server_acl = self.acl_lines_for(dom, "/", "    ");
        // Header tambahan ke upstream: user basic-auth + identitas
        // sertifikat klien mTLS (kosong bila fitur tidak aktif).
        let mut identity_lines = String::new();
        if !basic_auth.is_empty() {
            identity_lines +=
                "        proxy_set_header X-Authenticated-User $ts_auth_user;\n";
        }
        if matches!(h["mtls_mode"].as_str(), Some("on") | Some("optional")) {
            identity_lines += "        proxy_set_header X-Client-Cert-Verify $ssl_client_verify;\n        proxy_set_header X-Client-Cert-DN $ssl_client_s_dn;\n";
        }
        let extra_lines = format!(
            "{}{}",
            identity_lines,
            crate::features::upstream_tls_lines(h, "        ")
        );
        let ws_lines = if ws {
            "        proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection $connection_upgrade;\n"
                .to_string()
        } else {
            String::new()
        };
        let exploit_lines = if block_exploits {
            "    if ($request_uri ~* \"(\\.\\./|\\.git|\\.env|/wp-admin|/xmlrpc)\") { return 403; }\n"
                .to_string()
        } else {
            String::new()
        };
        let proxy_body = if upstream_dead {
            "        return 404 '<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>404 NotFound</title><style>body{margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;background:#0f172a;color:#fff;font-family:Inter,Arial,sans-serif;text-align:center}h1{font-size:144px;line-height:1;margin:0;font-weight:800;letter-spacing:.02em}p{margin:16px 0 0;font-size:28px;opacity:.9}.sub{margin-top:10px;font-size:15px;color:#cbd5e1}</style></head><body><div><h1>404</h1><p>NotFound</p><div class=\"sub\">Upstream backend unreachable</div></div></body></html>';\n".to_string()
        } else {
            format!(
                "        proxy_pass {up_host};\n\
                 \x20       proxy_http_version 1.1;\n\
                 \x20       proxy_set_header Host $host;\n\
                 \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                 \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                 \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                 {ws_lines}{extra_lines}"
            )
        };
        let common_loc = format!(
            "    proxy_intercept_errors on;\n\
             \x20   error_page 403 /_turboshield_403.html;\n\
             \x20   error_page 404 /_turboshield_404.html;\n\
             \x20   error_page 502 503 504 =404 /_turboshield_404_upstream.html;\n\
             \x20   location = /_turboshield_403.html {{\n\
             \x20       internal;\n\
             \x20       default_type text/html;\n\
             \x20       return 403 '<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>403 Forbidden</title><style>body{{margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;background:#0f172a;color:#fff;font-family:Inter,Arial,sans-serif;text-align:center}}h1{{font-size:144px;line-height:1;margin:0;font-weight:800;letter-spacing:.02em}}p{{margin:16px 0 0;font-size:28px;opacity:.9}}</style></head><body><div><h1>403</h1><p>Forbidden</p></div></body></html>';\n\
             \x20   }}\n\
             \x20   location = /_turboshield_404.html {{\n\
             \x20       internal;\n\
             \x20       default_type text/html;\n\
             \x20       return 404 '<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>404 NotFound</title><style>body{{margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;background:#0f172a;color:#fff;font-family:Inter,Arial,sans-serif;text-align:center}}h1{{font-size:144px;line-height:1;margin:0;font-weight:800;letter-spacing:.02em}}p{{margin:16px 0 0;font-size:28px;opacity:.9}}</style></head><body><div><h1>404</h1><p>NotFound</p></div></body></html>';\n\
             \x20   }}\n\
             \x20   location = /_turboshield_404_upstream.html {{\n\
             \x20       internal;\n\
             \x20       default_type text/html;\n\
             \x20       return 404 '<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>404 NotFound</title><style>body{{margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;background:#0f172a;color:#fff;font-family:Inter,Arial,sans-serif;text-align:center}}h1{{font-size:144px;line-height:1;margin:0;font-weight:800;letter-spacing:.02em}}p{{margin:16px 0 0;font-size:28px;opacity:.9}}.sub{{margin-top:10px;font-size:15px;color:#cbd5e1}}</style></head><body><div><h1>404</h1><p>NotFound</p><div class=\"sub\">Upstream backend unreachable</div></div></body></html>';\n\
             \x20   }}\n\
             \x20   location / {{\n\
             \x20       client_max_body_size 0;\n\
             {proxy_body}\
             \x20   }}\n\
             \x20   include includes/location_common.conf;\n"
        );
        let acme_loc = "    location /.well-known/acme-challenge/ {\n        root /var/www/acme;\n    }\n";

        let dom_comment: String = dom.chars().filter(|c| !c.is_control()).collect();
        let mut conf = format!("# TurboShield managed host: {dom_comment}\n");
        conf += &upstream_block;
        conf += "server {\n";
        conf += "    listen 8080;\n";
        conf += &format!("    server_name {dom};\n");
        conf += "    access_log /var/log/turboshield/access.log ts_access;\n";
        conf += &waf_lines;
        conf += &crate::features::security_header_lines(header_preset, false);
        conf += &server_acl;
        conf += &basic_auth;
        conf += acme_loc;
        conf += &exploit_lines;
        if force_ssl {
            conf += "    location / { return 301 https://$host$request_uri; }\n";
        } else {
            conf += &self.render_rl_locations(dom, &ws_lines, &up_host, &extra_lines);
            conf += &self.render_acl_path_locations(dom, &proxy_body);
            conf += &common_loc;
        }
        if !custom.trim().is_empty() {
            conf += "    # --- custom config ---\n";
            for line in custom.lines() {
                conf += &format!("    {line}\n");
            }
        }
        conf += "}\n";
        if ssl_on {
            conf += "server {\n";
            conf += "    listen 8443 ssl;\n";
            conf += &format!("    server_name {dom};\n");
            conf += "    access_log /var/log/turboshield/access.log ts_access;\n";
            conf += &waf_lines;
            conf += &crate::features::security_header_lines(header_preset, true);
            conf += &server_acl;
            conf += &basic_auth;
            conf += &crate::features::mtls_lines(h);
            conf += &format!("    ssl_certificate /etc/nginx/certs/{slug}/fullchain.pem;\n");
            conf += &format!("    ssl_certificate_key /etc/nginx/certs/{slug}/privkey.pem;\n");
            conf += "    ssl_protocols TLSv1.2 TLSv1.3;\n";
            conf += "    ssl_prefer_server_ciphers off;\n";
            conf += acme_loc;
            conf += &exploit_lines;
            conf += &self.render_rl_locations(dom, &ws_lines, &up_host, &extra_lines);
            conf += &self.render_acl_path_locations(dom, &proxy_body);
            conf += &common_loc;
            if !custom.trim().is_empty() {
                for line in custom.lines() {
                    conf += &format!("    {line}\n");
                }
            }
            conf += "}\n";
        }
        conf
    }

    pub fn write_host_conf(&self, h: &Value) {
        let dom = h["domain"].as_str().unwrap_or_default();
        self.regenerate_zones_file();
        let path = self.proxy_dir().join(format!("{}.conf", slug(dom)));
        let _ = std::fs::create_dir_all(self.proxy_dir());
        let conf = self.render_host_conf(h);
        // Conf berisi token auth_request basic-auth tidak boleh
        // world-readable. Master nginx image CRS berjalan sebagai
        // user nginx (uid/gid 101), BUKAN root — mode 0600 milik root
        // membuat nginx -t gagal "Permission denied" (terbukti
        // validasi vsaas 18 Des 2026). Jadi 0640 + group nginx
        // (TS_NGINX_GID, default 101); chown best-effort.
        if conf.contains("X-TS-Auth-Token") {
            write_text(&path, &conf, 0o640);
            let gid: u32 = std::env::var("TS_NGINX_GID")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(101);
            #[cfg(unix)]
            let _ = std::os::unix::fs::chown(&path, None, Some(gid));
        } else {
            write_text(&path, &conf, 0o644);
        }
    }

    pub fn remove_host_conf(&self, domain: &str) {
        let _ = std::fs::remove_file(self.proxy_dir().join(format!("{}.conf", slug(domain))));
    }

    // ---------------- SSL ----------------

    pub fn request_letsencrypt(&self, domain: &str, email: &str) -> (bool, String) {
        // domain dipakai sebagai argumen certbot DAN komponen path
        // le_live.join(domain): tanpa validasi, "../../etc" membaca
        // pasangan cert/key di luar direktori LE.
        if !valid_domain(domain) || domain.starts_with('*') {
            return (false, "Domain tidak valid untuk Let's Encrypt.".to_string());
        }
        if !email.is_empty() && !valid_email(email) {
            return (false, "Email Let's Encrypt tidak valid.".to_string());
        }
        let dest = self.certs_dir().join(slug(domain));
        let _ = std::fs::create_dir_all(&dest);
        let waf_host = self.docker().host_path_of("/waf");
        let host_acme = std::env::var("TS_HOST_ACME").unwrap_or_else(|_| {
            if waf_host.is_empty() {
                String::new()
            } else {
                format!("{waf_host}/acme")
            }
        });
        let host_le = std::env::var("TS_HOST_LE").unwrap_or_else(|_| {
            if waf_host.is_empty() {
                String::new()
            } else {
                format!("{waf_host}/letsencrypt")
            }
        });
        if host_acme.is_empty() || host_le.is_empty() {
            return (
                false,
                "Tidak bisa menentukan path host untuk certbot. \
                 Set env TS_HOST_ACME & TS_HOST_LE di docker-compose.yml, \
                 atau pastikan dashboard punya akses docker.sock untuk auto-detect."
                    .to_string(),
            );
        }
        let mut cmd: Vec<String> = [
            "certonly",
            "--webroot",
            "-w",
            "/var/www/acme",
            "--non-interactive",
            "--agree-tos",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if email.is_empty() {
            cmd.push("--register-unsafely-without-email".to_string());
        } else {
            cmd.push("--email".to_string());
            cmd.push(email.to_string());
        }
        cmd.push("-d".to_string());
        cmd.push(domain.to_string());
        let binds = vec![
            format!("{host_acme}:/var/www/acme"),
            format!("{host_le}:/etc/letsencrypt"),
        ];
        let r = self
            .docker()
            .run_oneshot("certbot/certbot", &cmd, &binds, 120);
        let le_live = PathBuf::from(env_or("TS_LE_LIVE", "/waf/letsencrypt/live")).join(domain);
        let fc = le_live.join("fullchain.pem");
        let pk = le_live.join("privkey.pem");
        if fc.exists() && pk.exists() {
            let _ = std::fs::copy(&fc, dest.join("fullchain.pem"));
            let _ = std::fs::copy(&pk, dest.join("privkey.pem"));
            chmod(&dest.join("fullchain.pem"), 0o644);
            chmod(&dest.join("privkey.pem"), 0o600);
            return (true, "Sertifikat Let's Encrypt berhasil diterbitkan.".to_string());
        }
        let tail: String = r
            .output
            .chars()
            .rev()
            .take(800)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        (false, format!("certbot gagal:\n{tail}"))
    }

    pub fn save_uploaded_cert(
        &self,
        domain: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> (bool, String) {
        let dest = self.certs_dir().join(slug(domain));
        let _ = std::fs::create_dir_all(&dest);
        if !cert_pem.contains("BEGIN CERTIFICATE") {
            return (
                false,
                "File sertifikat tidak valid (tidak ada BEGIN CERTIFICATE).".to_string(),
            );
        }
        if !key_pem.contains("PRIVATE KEY") {
            return (
                false,
                "File private key tidak valid (tidak ada PRIVATE KEY).".to_string(),
            );
        }
        write_text(&dest.join("fullchain.pem"), cert_pem, 0o644);
        write_text(&dest.join("privkey.pem"), key_pem, 0o600);
        (true, "Sertifikat berhasil diunggah.".to_string())
    }

    pub fn cert_info(&self, domain: &str) -> Value {
        let fc = self.certs_dir().join(slug(domain)).join("fullchain.pem");
        if !fc.exists() {
            return Value::Null;
        }
        match std::process::Command::new("openssl")
            .args([
                "x509",
                "-in",
                fc.to_string_lossy().as_ref(),
                "-noout",
                "-enddate",
                "-issuer",
            ])
            .output()
        {
            Ok(out) => json!(String::from_utf8_lossy(&out.stdout).trim()),
            Err(_) => Value::Null,
        }
    }

    // ---------------- Rate limiting ----------------

    pub fn load_rl_rules(&self) -> Vec<Value> {
        match read_json(&self.rl_db()) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        }
    }

    pub fn save_rl_rules(&self, rules: &[Value]) {
        write_json(&self.rl_db(), &Value::Array(rules.to_vec()), 0o600);
    }

    pub fn regenerate_zones_file(&self) {
        let mut lines = String::from(
            "# TurboShield — rate-limit zones (auto-generated, jangan edit manual)\n\
             # Format access log terstruktur untuk analitik trafik (fitur OPNsense #2).\n\
             log_format ts_access '$remote_addr\t$time_iso8601\t$host\t$request_method\t$request_uri\t$status\t$body_bytes_sent\t$request_time';\n",
        );
        for r in self.load_rl_rules() {
            if !r["enabled"].as_bool().unwrap_or(true) {
                continue;
            }
            lines += &format!(
                "limit_req_zone {} zone={}:10m rate={}r/{};\n",
                zone_key_expr(&r),
                zone_name(&r),
                r["rate"].as_i64().unwrap_or(0),
                r["unit"].as_str().unwrap_or("s")
            );
        }
        write_text_bind_mount(&self.zones_file(), &lines, 0o644);
    }

    /// Direktif ACL untuk host+path tertentu (kosong bila tidak ada /
    /// jadwal ACL sedang off). Error resolve alias = fail-closed.
    fn acl_lines_for(&self, domain: &str, path: &str, indent: &str) -> String {
        if crate::features::acl_schedule_off(&self.cfg, domain) {
            return String::new();
        }
        let data = crate::features::load_aliases(&self.cfg);
        match crate::features::acl_for(&data, domain, path) {
            Some(acl) => crate::features::acl_directives(&data, acl, indent)
                .unwrap_or_else(|_| {
                    format!("{indent}# TurboShield ACL error: alias tidak bisa di-resolve, fail-closed\n{indent}deny all;\n")
                }),
            None => String::new(),
        }
    }

    /// Location tambahan untuk ACL path != "/" yang tidak punya
    /// rate-limit location sendiri (bila punya, ACL menyatu di sana).
    fn render_acl_path_locations(&self, domain: &str, proxy_body: &str) -> String {
        if crate::features::acl_schedule_off(&self.cfg, domain) {
            return String::new();
        }
        let data = crate::features::load_aliases(&self.cfg);
        let rl_paths: Vec<String> = self
            .load_rl_rules()
            .iter()
            .filter(|r| r["host"].as_str() == Some(domain))
            .filter_map(|r| r["path_prefix"].as_str().map(String::from))
            .collect();
        let mut out = String::new();
        if let Some(acls) = data["acls"].as_array() {
            for acl in acls {
                let path = acl["path"].as_str().unwrap_or("/");
                if acl["host"].as_str() != Some(domain)
                    || path == "/"
                    || !acl["enabled"].as_bool().unwrap_or(true)
                    || rl_paths.iter().any(|p| p == path)
                    || !crate::features::valid_path_prefix(path)
                {
                    continue;
                }
                let directives = crate::features::acl_directives(&data, acl, "        ")
                    .unwrap_or_else(|_| {
                        "        # TurboShield ACL error: fail-closed\n        deny all;\n".to_string()
                    });
                out += &format!(
                    "    location {path} {{\n{directives}        client_max_body_size 0;\n{proxy_body}    }}\n"
                );
            }
        }
        out
    }

    fn render_rl_locations(
        &self,
        domain: &str,
        ws_lines: &str,
        up_host: &str,
        extra_lines: &str,
    ) -> String {
        let mut out = String::new();
        for r in self.load_rl_rules() {
            if r["host"].as_str() != Some(domain) || !r["enabled"].as_bool().unwrap_or(true) {
                continue;
            }
            let rate = r["rate"].as_i64().unwrap_or(0);
            let burst = r["burst"].as_i64().unwrap_or_else(|| (rate * 2).max(1));
            let nodelay = if r["nodelay"].as_bool().unwrap_or(true) {
                " nodelay"
            } else {
                ""
            };
            let acl_lines = self.acl_lines_for(domain, r["path_prefix"].as_str().unwrap_or("/"), "        ");
            out += &format!(
                "    location {} {{\n{acl_lines}\
                 \x20       limit_req zone={} burst={burst}{nodelay};\n\
                 \x20       limit_req_status 429;\n\
                 \x20       client_max_body_size 0;\n\
                 \x20       proxy_pass {up_host};\n\
                 \x20       proxy_http_version 1.1;\n\
                 \x20       proxy_set_header Host $host;\n\
                 \x20       proxy_set_header X-Real-IP $remote_addr;\n\
                 \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
                 \x20       proxy_set_header X-Forwarded-Proto $scheme;\n\
                 {ws_lines}{extra_lines}\
                 \x20   }}\n",
                r["path_prefix"].as_str().unwrap_or("/"),
                zone_name(&r)
            );
        }
        out
    }

    // ---------------- Bot protection ----------------

    pub fn load_bot_config(&self) -> Value {
        let mut base = bot_defaults();
        if let Some(cfg) = read_json(&self.bot_db()) {
            for section in ["allow", "challenge", "block"] {
                if let (Some(base_map), Some(cfg_map)) = (
                    base[section].as_object_mut(),
                    cfg[section].as_object(),
                ) {
                    for (k, v) in cfg_map {
                        base_map.insert(k.clone(), v.clone());
                    }
                }
            }
            base["challenge_mode"] = cfg["challenge_mode"].clone();
            if base["challenge_mode"].is_null() {
                base["challenge_mode"] = json!("log");
            }
        }
        base
    }

    pub fn save_bot_config(&self, cfg: &Value) {
        write_json(&self.bot_db(), cfg, 0o644);
    }

    pub fn regenerate_bot_rule_file(&self) {
        let cfg = self.load_bot_config();
        let mut lines =
            String::from("# TurboShield — Bot Protection (auto-generated, jangan edit manual)\n");
        let mut idx = 90401;
        if let Some(allow) = cfg["allow"].as_object() {
            for (key, e) in allow {
                if !e["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                lines += &format!(
                    "SecRule REQUEST_HEADERS:User-Agent \"@pm {}\" \
                     \"id:{idx},phase:1,pass,nolog,tag:'turboshield/bot-allow/{}',skipAfter:TS_BOT_END\"\n",
                    pm_pattern(e),
                    bot_key(key)
                );
                idx += 1;
            }
        }
        idx = 90410;
        if let Some(block) = cfg["block"].as_object() {
            for (key, e) in block {
                if !e["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                lines += &format!(
                    "SecRule REQUEST_HEADERS:User-Agent \"@pm {}\" \
                     \"id:{idx},phase:1,deny,status:403,log,msg:'TurboShield Bot-Block: {}',tag:'turboshield/bot-block/{}'\"\n",
                    pm_pattern(e),
                    bot_key(key),
                    bot_key(key)
                );
                idx += 1;
            }
        }
        idx = 90440;
        let challenge_deny = cfg["challenge_mode"].as_str() == Some("block");
        if let Some(challenge) = cfg["challenge"].as_object() {
            for (key, e) in challenge {
                if !e["enabled"].as_bool().unwrap_or(false) {
                    continue;
                }
                if challenge_deny {
                    lines += &format!(
                        "SecRule REQUEST_HEADERS:User-Agent \"@pm {}\" \
                         \"id:{idx},phase:1,deny,status:403,log,msg:'TurboShield Bot-Challenge(block): {}',tag:'turboshield/bot-challenge/{}'\"\n",
                        pm_pattern(e),
                        bot_key(key),
                        bot_key(key)
                    );
                } else {
                    lines += &format!(
                        "SecRule REQUEST_HEADERS:User-Agent \"@pm {}\" \
                         \"id:{idx},phase:1,pass,log,msg:'TurboShield Bot-Challenge(log): {}',tag:'turboshield/bot-challenge/{}'\"\n",
                        pm_pattern(e),
                        bot_key(key),
                        bot_key(key)
                    );
                }
                idx += 1;
            }
        }
        lines += "SecMarker \"TS_BOT_END\"\n";
        write_text_bind_mount(&self.bot_rule(), &lines, 0o644);
    }

    // ---------------- Streams ----------------

    pub fn load_streams(&self) -> Vec<Value> {
        match read_json(&self.streams_db()) {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        }
    }

    pub fn save_streams(&self, items: &[Value]) {
        write_json(&self.streams_db(), &Value::Array(items.to_vec()), 0o600);
    }

    pub fn write_stream_conf(&self, s: &Value) {
        let _ = std::fs::create_dir_all(self.stream_dir());
        let name = s["name"].as_str().unwrap_or_default();
        write_text(
            &self.stream_dir().join(format!("{}.conf", slug(name))),
            &render_stream(s),
            0o644,
        );
    }

    pub fn remove_stream_conf(&self, name: &str) {
        let _ = std::fs::remove_file(self.stream_dir().join(format!("{}.conf", slug(name))));
    }

    pub fn stream_test_config(&self) -> (bool, String) {
        let r = self
            .docker()
            .exec(&self.cfg.stream_container, &["nginx", "-t"], 20);
        (r.code == 0, r.output)
    }

    pub fn stream_reload(&self) -> (bool, String) {
        let r = self
            .docker()
            .exec(&self.cfg.stream_container, &["nginx", "-s", "reload"], 20);
        (r.code == 0, r.output)
    }

    pub fn stream_status(&self) -> String {
        self.docker().container_status(&self.cfg.stream_container)
    }

    // ---------------- AI / integrasi config ----------------

    pub fn load_ai(&self) -> Value {
        read_json(&self.ai_db()).unwrap_or_else(|| json!({}))
    }

    pub fn save_ai(&self, cfg: &Value) {
        write_json(&self.ai_db(), cfg, 0o600);
    }
}

fn self_proxy_dir(cfg: &Config) -> PathBuf {
    cfg.waf_dir.join("proxy-hosts")
}

/// Hostname valid untuk server_name/certbot/path: label alnum-_ dipisah
/// titik, wildcard hanya sebagai prefix "*.", tanpa label kosong/"..".
pub fn valid_domain(d: &str) -> bool {
    let d = d.trim();
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    let body = d.strip_prefix("*.").unwrap_or(d);
    if body.is_empty() || body.contains('*') {
        return false;
    }
    body.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

pub fn valid_email(e: &str) -> bool {
    let e = e.trim();
    !e.is_empty()
        && e.len() <= 254
        && !e.starts_with('-')
        && e.chars().all(|c| !c.is_whitespace() && !c.is_control())
        && e.split_once('@').map(|(a, b)| !a.is_empty() && b.contains('.')).unwrap_or(false)
}

/// Upstream proxy host: hostname/IP[:port] atau [IPv6]:port. Menolak
/// $variable, #komentar, /path, @userinfo, quote — semua masuk
/// proxy_pass nginx.
pub fn valid_upstream(u: &str) -> bool {
    let u = u.trim();
    if u.is_empty() || u.len() > 255 {
        return false;
    }
    let (host, port) = if let Some(rest) = u.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, tail)) => {
                if h.parse::<std::net::Ipv6Addr>().is_err() {
                    return false;
                }
                (h, tail.strip_prefix(':'))
            }
            None => return false,
        }
    } else {
        match u.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (u, None),
        }
    };
    if let Some(p) = port {
        match p.parse::<u32>() {
            Ok(n) if (1..=65535).contains(&n) => {}
            _ => return false,
        }
    }
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c))
        && !host.starts_with(['.', '-'])
}

fn bot_key(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn slug(s: &str) -> String {
    // Audit keamanan: slug dipakai sebagai nama file/dir (proxy-hosts,
    // certs, streams). ".." tidak boleh lolos jadi path traversal.
    let cleaned: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_start_matches('.').to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "_".to_string()
    } else {
        cleaned.replace("..", "_")
    }
}

fn zone_name(rule: &Value) -> String {
    let id = rule["id"].as_str().unwrap_or_default().to_lowercase();
    let cleaned: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(24)
        .collect();
    format!("tsrl_{cleaned}")
}

fn norm_ident(name: &str) -> String {
    name.trim()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .to_lowercase()
}

fn zone_key_expr(rule: &Value) -> String {
    match rule["scope"].as_str().unwrap_or("ip") {
        "header" => format!("$http_{}", norm_ident(rule["key_name"].as_str().unwrap_or(""))),
        "cookie" => format!("$cookie_{}", norm_ident(rule["key_name"].as_str().unwrap_or(""))),
        "apikey" => {
            let name = rule["key_name"].as_str().unwrap_or("x_api_key");
            if rule["key_source"].as_str() == Some("query") {
                format!("$arg_{}", norm_ident(name))
            } else {
                format!("$http_{}", norm_ident(name))
            }
        }
        _ => "$binary_remote_addr".to_string(),
    }
}

pub fn validate_rl_rule(rule: &Value) -> Result<(), String> {
    if rule["host"].as_str().unwrap_or_default().is_empty() {
        return Err("Host wajib dipilih.".to_string());
    }
    let path_prefix = rule["path_prefix"].as_str().unwrap_or_default();
    if !path_prefix.starts_with('/') {
        return Err("Path harus diawali '/'.".to_string());
    }
    // path_prefix masuk ke location nginx — tolak injeksi config
    if path_prefix
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || ";{}$#\"'\\`".contains(c))
    {
        return Err("Path mengandung karakter tidak valid.".to_string());
    }
    let scope = rule["scope"].as_str().unwrap_or_default();
    if !["ip", "header", "cookie", "apikey"].contains(&scope) {
        return Err(format!("Scope tidak dikenal: {scope}"));
    }
    if ["header", "cookie", "apikey"].contains(&scope)
        && rule["key_name"].as_str().unwrap_or_default().trim().is_empty()
    {
        return Err("Nama header/cookie/API-key wajib diisi untuk scope ini.".to_string());
    }
    let rate = rule["rate"].as_i64().unwrap_or(0);
    if !(1..=1_000_000).contains(&rate) {
        return Err("Rate harus 1-1000000.".to_string());
    }
    let burst = rule["burst"].as_i64().unwrap_or(0);
    if !(0..=1_000_000).contains(&burst) {
        return Err("Burst harus 0-1000000.".to_string());
    }
    if !["s", "m"].contains(&rule["unit"].as_str().unwrap_or_default()) {
        return Err("Unit harus 's' (detik) atau 'm' (menit).".to_string());
    }
    Ok(())
}

fn pm_pattern(entry: &Value) -> String {
    entry["ua"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|t| {
                        // backslash di akhir pola meng-escape quote penutup
                        // SecRule -> injeksi struktur rule; buang \ " '
                        t.chars()
                            .filter(|c| !c.is_control() && !matches!(c, '"' | '\'' | '\\'))
                            .collect::<String>()
                    })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default()
}

fn bot_defaults() -> Value {
    let cat = |label: &str, ua: &[&str]| json!({"label": label, "ua": ua, "enabled": true});
    json!({
        "allow": {
            "google": cat("Googlebot", &["Googlebot", "AdsBot-Google", "Mediapartners-Google"]),
            "bing": cat("Bingbot", &["bingbot", "BingPreview"]),
            "apple": cat("Applebot", &["Applebot"]),
            "facebook": cat("Facebook/Meta", &["facebookexternalhit", "Facebot"]),
            "telegram": cat("Telegram", &["TelegramBot"]),
            "slack": cat("Slack", &["Slackbot"]),
            "discord": cat("Discord", &["Discordbot"]),
        },
        "challenge": {
            "unknown_bot": cat("Unknown Bot (generik)", &["bot", "crawler", "spider"]),
            "scraper": cat("Scraper generik", &["scrapy", "HttpClient", "libwww-perl"]),
            "python": cat("Python Requests", &["python-requests", "python-urllib", "aiohttp"]),
            "curl": cat("curl", &["curl/"]),
            "gohttp": cat("Go-http-client", &["Go-http-client"]),
        },
        "block": {
            "sqlmap": cat("sqlmap", &["sqlmap"]),
            "nikto": cat("nikto", &["nikto"]),
            "nmap": cat("nmap", &["nmap", "Nmap Scripting Engine"]),
            "wpscan": cat("wpscan", &["wpscan"]),
            "dirbuster": cat("dirbuster", &["dirbuster", "gobuster", "feroxbuster"]),
            "masscan": cat("masscan", &["masscan"]),
            "havij": cat("havij", &["havij"]),
            "acunetix": cat("acunetix", &["acunetix"]),
            "nessus": cat("nessus", &["nessus"]),
        },
        "challenge_mode": "log",
    })
}

pub fn render_stream(s: &Value) -> String {
    let proto = s["protocol"].as_str().unwrap_or("tcp").to_lowercase();
    let udp = proto == "udp";
    let listen = format!(
        "{}{}",
        s["listen_port"].as_i64().unwrap_or(0),
        if udp { " udp" } else { "" }
    );
    let mut lines = vec![
        format!(
            "# TurboShield managed stream: {}",
            s["name"]
                .as_str()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        ),
        "server {".to_string(),
        format!("    listen {listen};"),
        format!(
            "    proxy_pass {}:{};",
            s["upstream_host"].as_str().unwrap_or_default(),
            s["upstream_port"].as_i64().unwrap_or(0)
        ),
        "    proxy_connect_timeout 10s;".to_string(),
        "    proxy_timeout 1h;".to_string(),
    ];
    if udp {
        lines.push("    proxy_responses 1;".to_string());
    }
    lines.push("}".to_string());
    lines.join("\n") + "\n"
}

pub fn validate_stream(
    name: &str,
    listen_port: i64,
    protocol: &str,
    upstream_host: &str,
    upstream_port: i64,
) -> Result<(String, i64, String, String, i64), String> {
    let name = name.trim().to_string();
    let protocol = protocol.to_lowercase();
    let upstream_host = upstream_host.trim().to_string();
    if name.is_empty() {
        return Err("Nama stream wajib diisi.".to_string());
    }
    // name masuk komentar config; newline = injeksi blok server stream
    if name.chars().count() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " -_.".contains(c))
    {
        return Err("Nama stream hanya huruf/angka/spasi/-_. (maks 64).".to_string());
    }
    if protocol != "tcp" && protocol != "udp" {
        return Err("Protocol harus tcp/udp.".to_string());
    }
    if !(1..=65535).contains(&listen_port) || !(1..=65535).contains(&upstream_port) {
        return Err("Port harus 1-65535.".to_string());
    }
    if [80, 443, 8181].contains(&listen_port) {
        return Err("Port 80/443/8181 dipakai TurboShield.".to_string());
    }
    if upstream_host.is_empty()
        || !upstream_host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.:-".contains(c))
    {
        return Err("Upstream host tidak valid.".to_string());
    }
    Ok((name, listen_port, protocol, upstream_host, upstream_port))
}

pub fn ai_providers() -> Value {
    json!({
        "gemini": {"label": "Google Gemini", "needs": ["api_key", "model"], "default_model": "gemini-2.0-flash"},
        "openai": {"label": "OpenAI", "needs": ["api_key", "model"], "default_model": "gpt-4o-mini"},
        "claude": {"label": "Anthropic Claude", "needs": ["api_key", "model"], "default_model": "claude-sonnet-4"},
        "openrouter": {"label": "OpenRouter", "needs": ["api_key", "model"], "default_model": "anthropic/claude-3.5-sonnet"},
        "ollama": {"label": "Ollama (self-host)", "needs": ["endpoint", "model"], "default_model": "llama3.1"},
        "custom": {"label": "Custom OpenAI-compatible", "needs": ["endpoint", "api_key", "model"], "default_model": ""},
    })
}

pub fn masked(cfg: &Value) -> Value {
    let mut out = cfg.clone();
    for section in ["llm", "n8n", "librenms", "telegram"] {
        if let Some(map) = out[section].as_object_mut() {
            for kf in ["api_key", "token", "auth_token"] {
                if let Some(k) = map.get(kf).and_then(Value::as_str) {
                    if !k.is_empty() {
                        let masked = if k.chars().count() > 10 {
                            format!(
                                "{}...{}",
                                k.chars().take(4).collect::<String>(),
                                k.chars().rev().take(4).collect::<String>()
                                    .chars().rev().collect::<String>()
                            )
                        } else {
                            "***".to_string()
                        };
                        map.insert(kf.to_string(), json!(masked));
                    }
                }
            }
        }
    }
    out
}

// ---------------- HTTP keluar (Telegram/LibreNMS/AI) ----------------

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        // env proxy (HTTP_PROXY dll) tidak boleh membelokkan panggilan
        // ber-token (Telegram/AI/LibreNMS) ke proxy tak dikenal
        .no_proxy()
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .unwrap_or_default()
}

pub async fn send_telegram(token: &str, chat_id: &str, text: &str) -> (bool, String) {
    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    match http_client()
        .post(&url)
        .form(&[("chat_id", chat_id), ("text", text)])
        .send()
        .await
    {
        Ok(resp) => {
            let d: Value = resp.json().await.unwrap_or(json!({}));
            if d["ok"].as_bool().unwrap_or(false) {
                (true, "Pesan terkirim.".to_string())
            } else {
                (false, "Gagal kirim (cek chat_id).".to_string())
            }
        }
        Err(e) => (false, e.without_url().to_string()),
    }
}

pub async fn test_telegram(token: &str, chat_id: &str) -> (bool, String) {
    if token.is_empty() {
        return (false, "Bot token wajib diisi.".to_string());
    }
    let url = format!("https://api.telegram.org/bot{token}/getMe");
    match http_client().get(&url).send().await {
        Ok(resp) => {
            if !resp.status().is_success() {
                return (false, format!("HTTP {}: cek bot token.", resp.status().as_u16()));
            }
            let d: Value = resp.json().await.unwrap_or(json!({}));
            if !d["ok"].as_bool().unwrap_or(false) {
                return (false, "Token tidak valid.".to_string());
            }
            let bot = d["result"]["username"].as_str().unwrap_or("?");
            if !chat_id.is_empty() {
                let (ok2, msg2) =
                    send_telegram(token, chat_id, "✅ TurboShield: koneksi bot berhasil.").await;
                return (ok2, format!("Bot @{bot} OK. {msg2}"));
            }
            (true, format!("Bot @{bot} valid. (isi Chat ID utk uji kirim pesan)"))
        }
        Err(e) => (false, e.without_url().to_string()),
    }
}

pub async fn test_librenms(url: &str, token: &str) -> (bool, String) {
    if url.is_empty() {
        return (false, "URL LibreNMS wajib diisi.".to_string());
    }
    let endpoint = format!("{}/api/v0/devices", url.trim_end_matches('/'));
    match http_client()
        .get(&endpoint)
        .header("X-Auth-Token", token)
        .send()
        .await
    {
        Ok(resp) => {
            if resp.status().as_u16() == 200 {
                let data: Value = resp.json().await.unwrap_or(json!({}));
                let n = data["devices"].as_array().map(|a| a.len()).unwrap_or(0);
                (true, format!("Koneksi OK — {n} device terbaca dari LibreNMS."))
            } else {
                (
                    false,
                    format!("HTTP {}: {} (cek token/URL)", resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("")),
                )
            }
        }
        Err(e) => (false, e.without_url().to_string()),
    }
}

pub async fn test_ai_connection(
    provider: &str,
    api_key: &str,
    _model: &str,
    endpoint: &str,
) -> (bool, String) {
    let client = http_client();
    let req = match provider {
        "gemini" => client.get(format!(
            "https://generativelanguage.googleapis.com/v1beta/models?key={api_key}"
        )),
        "openai" => client
            .get("https://api.openai.com/v1/models")
            .header("Authorization", format!("Bearer {api_key}")),
        "claude" => client
            .get("https://api.anthropic.com/v1/models")
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01"),
        "openrouter" => client
            .get("https://openrouter.ai/api/v1/models")
            .header("Authorization", format!("Bearer {api_key}")),
        "ollama" | "custom" => {
            let base = endpoint.trim_end_matches('/');
            if base.is_empty() {
                return (false, "Endpoint wajib diisi.".to_string());
            }
            let path = if provider == "ollama" { "/api/tags" } else { "/models" };
            let mut r = client.get(format!("{base}{path}"));
            if !api_key.is_empty() {
                r = r.header("Authorization", format!("Bearer {api_key}"));
            }
            r
        }
        _ => return (false, "Provider tidak dikenal.".to_string()),
    };
    match req.send().await {
        Ok(resp) => {
            if resp.status().as_u16() == 200 {
                (true, format!("Koneksi OK (HTTP 200) ke {provider}."))
            } else {
                (
                    false,
                    format!(
                        "HTTP {}: {} (cek API key/model)",
                        resp.status().as_u16(),
                        resp.status().canonical_reason().unwrap_or("")
                    ),
                )
            }
        }
        Err(e) => (false, e.without_url().to_string()),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_no_traversal() {
        assert_eq!(slug(".."), "_");
        assert_eq!(slug("../etc"), "_etc");
        assert_eq!(slug("a..b"), "a_b");
        assert_eq!(slug("Example.COM"), "example.com");
    }

    #[test]
    fn validators_reject_config_injection() {
        assert!(valid_domain("app.example.id"));
        assert!(valid_domain("*.example.id"));
        assert!(!valid_domain("../../etc"));
        assert!(!valid_domain("a..b"));
        assert!(!valid_domain("-evil.id"));
        assert!(!valid_domain("a.id; } server {"));
        assert!(valid_upstream("192.168.1.10:3000"));
        assert!(valid_upstream("backend.local:8080"));
        assert!(valid_upstream("[::1]:8080"));
        assert!(!valid_upstream("127.0.0.1:8181; }"));
        assert!(!valid_upstream("$host:80"));
        assert!(!valid_upstream("evil.com#@127.0.0.1:80"));
        assert!(!valid_upstream("127.0.0.1:99999"));
        assert!(!valid_email("--config-dir=/tmp/x"));
        assert!(valid_email("admin@example.id"));
        assert!(validate_stream("x\nserver { listen 1; }", 1935, "tcp", "127.0.0.1", 1936).is_err());
        let e = json!({"ua": ["foo\\", "a\"b"]});
        assert_eq!(pm_pattern(&e), "foo ab");
    }

    #[test]
    fn masked_hides_middle() {
        let cfg = json!({"telegram": {"token": "1234567890abcdef", "chat_id": "1"}});
        let m = masked(&cfg);
        assert_eq!(m["telegram"]["token"], "1234...cdef");
        assert_eq!(m["telegram"]["chat_id"], "1");
    }

    #[test]
    fn stream_render_and_validate() {
        let s = json!({"name": "dns", "listen_port": 5353, "protocol": "udp",
                       "upstream_host": "10.0.0.1", "upstream_port": 53});
        let conf = render_stream(&s);
        assert!(conf.contains("listen 5353 udp;"));
        assert!(conf.contains("proxy_responses 1;"));
        assert!(validate_stream("x", 80, "tcp", "10.0.0.1", 80).is_err());
        assert!(validate_stream("x", 8080, "tcp", "bad host!", 80).is_err());
    }

    #[test]
    fn rl_validate() {
        let bad = json!({"host": "", "path_prefix": "/", "scope": "ip", "rate": 10, "unit": "s"});
        assert!(validate_rl_rule(&bad).is_err());
        let ok = json!({"host": "a.id", "path_prefix": "/api", "scope": "header",
                        "key_name": "X-Api-Key", "rate": 10, "unit": "s"});
        assert!(validate_rl_rule(&ok).is_ok());
        assert_eq!(zone_key_expr(&ok), "$http_x_api_key");
    }
}
