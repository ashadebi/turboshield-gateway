//! Klien Docker Engine API minimal lewat unix socket.
//! Pengganti subprocess `docker` CLI di backend Python: binary Rust
//! tidak butuh docker-cli terpasang di container dashboard.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub struct Docker {
    sock: std::path::PathBuf,
}

pub struct ExecResult {
    pub code: i64,
    pub output: String,
}

impl Docker {
    pub fn new(sock: &Path) -> Self {
        Docker {
            sock: sock.to_path_buf(),
        }
    }

    /// HTTP/1.1 mentah ke Engine API. Mengembalikan (status, body bytes).
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_secs: u64,
    ) -> Result<(u16, Vec<u8>), String> {
        let mut stream = UnixStream::connect(&self.sock)
            .map_err(|e| format!("docker socket tidak terjangkau: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
        );
        if body.is_some() {
            req += "Content-Type: application/json\r\n";
            req += &format!("Content-Length: {}\r\n", payload.len());
        }
        req += "\r\n";
        req += &payload;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        // cap respons daemon (exec/logs) agar tidak menghabiskan memori
        let mut raw = Vec::new();
        stream
            .take(32 * 1024 * 1024)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        // pisah header/body
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("respons docker tidak valid")?;
        let head = String::from_utf8_lossy(&raw[..split]).to_string();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body_bytes = raw[split + 4..].to_vec();
        if head.to_lowercase().contains("transfer-encoding: chunked") {
            body_bytes = dechunk(&body_bytes);
        }
        Ok((status, body_bytes))
    }

    fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_secs: u64,
    ) -> Result<(u16, Value), String> {
        let (status, bytes) = self.request(method, path, body, timeout_secs)?;
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, value))
    }

    /// docker inspect container -> JSON (atau None bila tidak ada).
    pub fn inspect(&self, name: &str) -> Option<Value> {
        let (status, value) = self
            .request_json("GET", &format!("/containers/{}/json", enc_seg(name)), None, 10)
            .ok()?;
        if status == 200 {
            Some(value)
        } else {
            None
        }
    }

    /// State.Status (+ Health) seperti `docker inspect -f`.
    pub fn status(&self, name: &str) -> (String, String) {
        match self.inspect(name) {
            Some(v) => {
                let state = v["State"]["Status"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string();
                let health = v["State"]["Health"]["Status"]
                    .as_str()
                    .unwrap_or("n/a")
                    .to_string();
                (state, health)
            }
            None => ("not_installed".to_string(), "n/a".to_string()),
        }
    }

    pub fn container_status(&self, name: &str) -> String {
        self.status(name).0
    }

    /// docker exec <container> <cmd...> -> (exit code, stdout+stderr).
    pub fn exec(&self, container: &str, cmd: &[&str], timeout_secs: u64) -> ExecResult {
        let create = json!({
            "AttachStdout": true, "AttachStderr": true, "Tty": false,
            "Cmd": cmd,
        });
        let (status, value) = match self.request_json(
            "POST",
            &format!("/containers/{}/exec", enc_seg(container)),
            Some(&create),
            10,
        ) {
            Ok(r) => r,
            Err(e) => return ExecResult { code: -1, output: e },
        };
        if status != 201 {
            return ExecResult {
                code: -1,
                output: value["message"]
                    .as_str()
                    .unwrap_or("docker exec create gagal")
                    .to_string(),
            };
        }
        let exec_id = value["Id"].as_str().unwrap_or_default().to_string();
        let start = json!({"Detach": false, "Tty": false});
        let (_, bytes) = match self.request(
            "POST",
            &format!("/exec/{}/start", enc_seg(&exec_id)),
            Some(&start),
            timeout_secs,
        ) {
            Ok(r) => r,
            Err(e) => return ExecResult { code: -1, output: e },
        };
        let output = demux(&bytes);
        let code = self
            .request_json("GET", &format!("/exec/{}/json", enc_seg(&exec_id)), None, 10)
            .ok()
            .and_then(|(_, v)| v["ExitCode"].as_i64())
            .unwrap_or(-1);
        ExecResult {
            code,
            output: output.trim().to_string(),
        }
    }

    pub fn start_container(&self, name: &str) -> Result<String, String> {
        let (status, value) = self.request_json(
            "POST",
            &format!("/containers/{}/start", enc_seg(name)),
            None,
            30,
        )?;
        match status {
            204 => Ok("started".to_string()),
            304 => Ok("already running".to_string()),
            404 => Err(format!(
                "container {name} belum ada — buat dulu via docker compose di host"
            )),
            _ => Err(value["message"]
                .as_str()
                .unwrap_or("docker start gagal")
                .to_string()),
        }
    }

    pub fn stop_container(&self, name: &str) -> Result<String, String> {
        let (status, value) =
            self.request_json("POST", &format!("/containers/{}/stop", enc_seg(name)), None, 30)?;
        match status {
            204 => Ok("stopped".to_string()),
            304 => Ok("already stopped".to_string()),
            404 => Err(format!("container {name} tidak ditemukan")),
            _ => Err(value["message"]
                .as_str()
                .unwrap_or("docker stop gagal")
                .to_string()),
        }
    }

    /// docker run --rm -v ... image cmd... (untuk certbot).
    /// Mengembalikan (exit code, log gabungan).
    pub fn run_oneshot(
        &self,
        image: &str,
        cmd: &[String],
        binds: &[String],
        timeout_secs: u64,
    ) -> ExecResult {
        let name = format!("ts-oneshot-{}", crate::util::token_hex(4));
        let create = json!({
            "Image": image,
            "Cmd": cmd,
            "HostConfig": {"Binds": binds},
        });
        let (status, value) = match self.request_json(
            "POST",
            &format!("/containers/create?name={name}"),
            Some(&create),
            30,
        ) {
            Ok(r) => r,
            Err(e) => return ExecResult { code: -1, output: e },
        };
        if status != 201 {
            return ExecResult {
                code: -1,
                output: value["message"]
                    .as_str()
                    .unwrap_or("docker create gagal")
                    .to_string(),
            };
        }
        let id = value["Id"].as_str().unwrap_or_default().to_string();
        let _ = self.request_json("POST", &format!("/containers/{}/start", enc_seg(&id)), None, 30);
        let code = self
            .request_json("POST", &format!("/containers/{}/wait", enc_seg(&id)), None, timeout_secs)
            .ok()
            .and_then(|(_, v)| v["StatusCode"].as_i64())
            .unwrap_or(-1);
        let logs = self
            .request(
                "GET",
                &format!("/containers/{}/logs?stdout=1&stderr=1", enc_seg(&id)),
                None,
                15,
            )
            .map(|(_, bytes)| demux(&bytes))
            .unwrap_or_default();
        let _ = self.request_json(
            "DELETE",
            &format!("/containers/{}?force=1", enc_seg(&id)),
            None,
            15,
        );
        ExecResult { code, output: logs }
    }

    /// Path host dari bind mount container ini sendiri (untuk certbot).
    pub fn host_path_of(&self, container_mount: &str) -> String {
        let cid = std::env::var("HOSTNAME").unwrap_or_default();
        if cid.is_empty() {
            return String::new();
        }
        if let Some(v) = self.inspect(&cid) {
            if let Some(mounts) = v["Mounts"].as_array() {
                for m in mounts {
                    if m["Destination"].as_str() == Some(container_mount) {
                        return m["Source"].as_str().unwrap_or_default().to_string();
                    }
                }
            }
        }
        String::new()
    }
}

/// Percent-encode satu segmen path Docker API. Nama container berasal
/// dari env, exec/container id dari respons daemon — keduanya tidak
/// boleh bisa menyisipkan "/" atau ".." ke path API.
fn enc_seg(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Stream exec/logs Docker: frame 8 byte (stream type + ukuran BE).
fn demux(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let size = u32::from_be_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
            as usize;
        let start = i + 8;
        let end = (start + size).min(bytes.len());
        out.extend_from_slice(&bytes[start..end]);
        i = start + size;
    }
    if out.is_empty() && !bytes.is_empty() {
        // bukan format multiplex (mis. TTY) — kembalikan apa adanya
        return String::from_utf8_lossy(bytes).to_string();
    }
    String::from_utf8_lossy(&out).to_string()
}

fn dechunk(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = bytes;
    loop {
        let line_end = match rest.windows(2).position(|w| w == b"\r\n") {
            Some(p) => p,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&rest[..line_end]).to_string();
        let size = usize::from_str_radix(size_str.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = line_end + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        rest = &rest[(end + 2).min(rest.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demux_frames() {
        let mut raw = vec![1u8, 0, 0, 0, 0, 0, 0, 5];
        raw.extend_from_slice(b"hello");
        raw.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
        raw.extend_from_slice(b"err");
        assert_eq!(demux(&raw), "helloerr");
    }

    #[test]
    fn enc_seg_blocks_path_injection() {
        assert_eq!(enc_seg("ts-waf"), "ts-waf");
        assert_eq!(enc_seg("../../containers/x"), "..%2F..%2Fcontainers%2Fx");
        assert_eq!(enc_seg("a b?force=1"), "a%20b%3Fforce%3D1");
    }

    #[test]
    fn dechunk_body() {
        assert_eq!(dechunk(b"5\r\nhello\r\n0\r\n\r\n"), b"hello");
    }
}
