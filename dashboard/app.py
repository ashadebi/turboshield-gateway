#!/usr/bin/env python3
"""TurboShield Gateway — Dashboard backend (FastAPI).
Menyediakan: setup wizard (first-run), login/session, system health, threat feed
(dari ModSecurity audit log), dan kontrol WAF (engine mode, anomaly threshold, custom rules).
"""
import os, json, secrets, hashlib, time, subprocess, re, uuid
import csv, io, ipaddress, socket, threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from collections import deque, Counter

try:
    import threat_store as TS
except Exception:  # jalankan tanpa DB bila modul tak tersedia
    TS = None

from fastapi import FastAPI, Request, Response, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
import psutil

# ---------------- Konfigurasi ----------------
DATA_DIR   = Path(os.environ.get("TS_DATA_DIR", "/app/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
CRED_FILE  = DATA_DIR / "admin.json"
SESS_FILE  = DATA_DIR / "sessions.json"
AUDIT_LOG  = os.environ.get("TS_AUDIT_LOG", "/waf/logs/modsec_audit.log")
MANAGED    = os.environ.get("TS_MANAGED_RULE", "/waf/rules/aaa-turboshield-managed.conf")
CUSTOM     = os.environ.get("TS_CUSTOM_RULE", "/waf/rules/turboshield-custom.conf")
WAF_CT     = os.environ.get("TS_WAF_CONTAINER", "ts-waf")
ADMIN_AUDIT = DATA_DIR / "admin_audit.log"
LOGIN_FILE  = DATA_DIR / "login_attempts.json"
WIB = timezone(timedelta(hours=7))

def _client_ip(request: Request) -> str:
    # Dashboard hanya di-bind Tailscale/LAN; X-Forwarded-For hanya dipercaya
    # bila operator eksplisit mengaktifkannya (di belakang reverse proxy tepercaya).
    if os.environ.get("TS_TRUST_XFF") == "1":
        xff = request.headers.get("x-forwarded-for") or ""
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else ""

def _cookie_secure(request: Request) -> bool:
    if os.environ.get("TS_COOKIE_SECURE") == "1":
        return True
    if (request.headers.get("x-forwarded-proto") or "").lower() == "https":
        return True
    return request.url.scheme == "https"

def audit_admin(action: str, ip: str = "", detail: str = "", email: str = ""):
    """Audit trail tindakan admin (append-only JSON lines, chmod 600).
    Tidak pernah menggagalkan request utama."""
    try:
        rec = {"ts": datetime.now(timezone.utc).isoformat(),
               "ts_wib": datetime.now(WIB).strftime("%Y-%m-%d %H:%M:%S WIB"),
               "action": action, "ip": ip, "email": email,
               "detail": str(detail)[:500]}
        with open(ADMIN_AUDIT, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        os.chmod(ADMIN_AUDIT, 0o600)
    except Exception:
        pass

# --- Login backoff eksponensial (P0.4): 5 gagal -> jeda 30 dtk, x2, maks 15 mnt.
# State persisten di data/login_attempts.json agar selamat dari restart.
def _load_login_state():
    try:
        return json.loads(LOGIN_FILE.read_text()) if LOGIN_FILE.exists() else {}
    except Exception:
        return {}

def _save_login_state(state):
    try:
        LOGIN_FILE.write_text(json.dumps(state)); os.chmod(LOGIN_FILE, 0o600)
    except Exception:
        pass

def _login_blocked(ip: str, email: str) -> int:
    """Sisa detik backoff untuk IP+email ini (0 = boleh coba)."""
    rec = _load_login_state().get(f"{ip}|{email.strip().lower()}")
    if not rec:
        return 0
    wait = int(rec.get("blocked_until", 0) - time.time())
    return wait if wait > 0 else 0

def _login_failed(ip: str, email: str):
    state = _load_login_state()
    key = f"{ip}|{email.strip().lower()}"
    rec = state.get(key, {"fails": 0, "blocked_until": 0})
    rec["fails"] = int(rec.get("fails", 0)) + 1
    if rec["fails"] >= 5:
        delay = min(30 * (2 ** (rec["fails"] - 5)), 900)
        rec["blocked_until"] = time.time() + delay
    rec["last"] = time.time()
    state[key] = rec
    # bersihkan entri basi > 1 hari agar file tidak tumbuh tanpa batas
    state = {k: v for k, v in state.items() if time.time() - v.get("last", 0) < 86400}
    _save_login_state(state)

def _login_succeeded(ip: str, email: str):
    state = _load_login_state()
    state.pop(f"{ip}|{email.strip().lower()}", None)
    _save_login_state(state)

def _sess_key(tok: str) -> str:
    """Token sesi disimpan ter-hash di sessions.json (bukan mentah)."""
    return hashlib.sha256((tok or "").encode()).hexdigest()


app = FastAPI(title="TurboShield Gateway", docs_url=None, redoc_url=None)

# ---------------- Security headers + CSRF (P0.3) ----------------
# CSP: 'unsafe-inline' TERPAKSA — seluruh JS dashboard inline + 37 onclick +
# Chart.js dari CDN. Tanpa itu dashboard mati total. Follow-up P1:
# eksternalisasi JS + addEventListener -> nonce CSP. Yang tetap diblokir
# CSP ini: resource eksternal di luar jsdelivr/fonts, object/plugin,
# framing, dan form-action ke luar origin.
CSP = ("default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; "
       "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
       "frame-ancestors 'none'")

def _csrf_ok(request: Request) -> bool:
    """Validasi token CSRF untuk POST /api/*.
    /api/login & /api/setup (belum ada sesi): double-submit cookie ts_csrf.
    Endpoint lain: token terikat sesi (sessions.json). Tanpa sesi valid,
    serahkan ke require_auth (401) — jangan bocorkan 403."""
    token = request.headers.get("x-csrf-token") or ""
    if not token:
        return False
    path = request.url.path
    if path in ("/api/login", "/api/setup"):
        return secrets.compare_digest(token, request.cookies.get("ts_csrf") or "")
    rec = load_sessions().get(_sess_key(request.cookies.get("ts_session") or ""))
    if not rec or time.time() - rec.get("ts", 0) > 86400:
        return True  # belum login -> require_auth yang akan 401
    return bool(rec.get("csrf")) and secrets.compare_digest(token, rec["csrf"])

from starlette.middleware.base import BaseHTTPMiddleware

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.method == "POST" and request.url.path.startswith("/api/"):
            if not _csrf_ok(request):
                return JSONResponse({"detail": "csrf token tidak valid"}, status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if "ts_csrf" not in request.cookies:
            resp.set_cookie("ts_csrf", secrets.token_urlsafe(24),
                            samesite="lax", max_age=86400, path="/",
                            secure=_cookie_secure(request))
        return resp

app.add_middleware(SecurityHeadersMiddleware)

# ---------------- Util auth ----------------
def _hash(pw: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()

def load_admin():
    return json.loads(CRED_FILE.read_text()) if CRED_FILE.exists() else None

def save_admin(email, pw):
    salt = secrets.token_hex(16)
    CRED_FILE.write_text(json.dumps({
        "email": email, "salt": salt, "hash": _hash(pw, salt),
        "created": datetime.now(timezone.utc).isoformat()
    }))
    os.chmod(CRED_FILE, 0o600)

def load_sessions():
    if SESS_FILE.exists():
        try: return json.loads(SESS_FILE.read_text())
        except Exception: return {}
    return {}

def save_sessions(s):
    SESS_FILE.write_text(json.dumps(s)); os.chmod(SESS_FILE, 0o600)

def new_session(email):
    s = load_sessions(); tok = secrets.token_urlsafe(32)
    s[_sess_key(tok)] = {"email": email, "ts": time.time(),
                         "csrf": secrets.token_urlsafe(32)}
    save_sessions(s); return tok

def valid_session(tok):
    if not tok: return None
    s = load_sessions(); rec = s.get(_sess_key(tok))
    if not rec: return None
    if time.time() - rec["ts"] > 86400:  # 24 jam
        s.pop(_sess_key(tok), None); save_sessions(s); return None
    return rec["email"]

def require_auth(request: Request):
    email = valid_session(request.cookies.get("ts_session"))
    if not email: raise HTTPException(status_code=401, detail="unauthorized")
    return email

# ---------------- Util WAF ----------------
def waf_reload():
    try:
        r = subprocess.run(["docker", "exec", WAF_CT, "nginx", "-s", "reload"],
                           capture_output=True, text=True, timeout=20)
        return r.returncode == 0, (r.stderr or r.stdout).strip()
    except Exception as e:
        return False, str(e)

def waf_test_config():
    """nginx -t di container WAF sebelum reload (P0.5)."""
    try:
        r = subprocess.run(["docker", "exec", WAF_CT, "nginx", "-t"],
                           capture_output=True, text=True, timeout=20)
        return r.returncode == 0, (r.stderr or r.stdout).strip()
    except Exception as e:
        return False, str(e)

def read_managed():
    """Ambil engine mode & threshold dari file managed."""
    mode, thr = "On", 5
    try:
        txt = Path(MANAGED).read_text()
        m = re.search(r"SecRuleEngine\s+(\w+)", txt)
        if m: mode = m.group(1)
        t = re.search(r"inbound_anomaly_score_threshold=(\d+)", txt)
        if t: thr = int(t.group(1))
    except Exception: pass
    return mode, thr

def write_managed(mode, thr):
    content = f"""# TurboShield Managed Rules (dikelola dashboard — jangan edit manual)
SecRuleEngine {mode}
SecAction "id:90000,phase:1,pass,nolog,\\
  setvar:tx.inbound_anomaly_score_threshold={thr},\\
  setvar:tx.outbound_anomaly_score_threshold=4"
"""
    Path(MANAGED).write_text(content)
    try: os.chmod(MANAGED, 0o644)   # WAJIB world-readable agar WAF (uid nginx) bisa baca
    except Exception: pass

# ---------------- Util threat feed ----------------
def _parse_threats_legacy(limit=200):
    """Parser lama: baca audit log langsung (fallback bila DB gagal)."""
    events = deque(maxlen=limit)
    p = Path(AUDIT_LOG)
    if not p.exists(): return []
    try:
        for line in p.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line.startswith("{"): continue
            try: j = json.loads(line)
            except Exception: continue
            tx = j.get("transaction", {})
            msgs = tx.get("messages", []) or j.get("transaction", {}).get("messages", [])
            # image format: top-level 'transaction'
            trans = j.get("transaction", {})
            req = trans.get("request", {})
            resp = trans.get("response", {})
            ms = trans.get("messages", [])
            rule_msgs = []
            cats = set()
            for m in ms:
                det = m.get("details", {})
                rule_msgs.append(m.get("message", ""))
                for t in (det.get("tags") or []):
                    if t.startswith("attack-"): cats.add(t.replace("attack-", ""))
            events.append({
                "time": trans.get("time_stamp", ""),
                "ip": trans.get("client_ip", ""),
                "method": req.get("method", ""),
                "uri": (req.get("uri", "") or "")[:120],
                "status": resp.get("http_code", ""),
                "categories": sorted(cats) or ["anomaly"],
                "messages": rule_msgs[:3],
            })
    except Exception:
        return list(events)[::-1]
    return list(events)[::-1]


def parse_threats(limit=200):
    """Daftar serangan terbaru — dari SQLite (threat_store), fallback legacy."""
    if TS is not None:
        try:
            TS.sync_from_audit_log(AUDIT_LOG)
            return TS.query_threats(limit=limit)
        except Exception:
            pass
    return _parse_threats_legacy(limit)


_ALERT_SENT = deque()  # timestamp alert terkirim (batas global anti banjir)

def maybe_alert_threats():
    """Kirim alert Telegram untuk IP/kategori yang melewati ambang.

    Dipanggil di akhir /api/overview dan /api/threats. Tidak pernah
    menggagalkan response: semua kegagalan ditangkap di sini.
    """
    if TS is None:
        return
    try:
        import proxy_ai as _px
        tg = _px.load_ai().get("telegram", {})
        if not tg.get("token") or not tg.get("chat_id"):
            return
        if not tg.get("notify_attacks", True):
            return
        try:
            threshold = int(tg.get("attack_threshold", 5) or 5)
        except Exception:
            threshold = 5
        try:
            cooldown = int(tg.get("alert_cooldown_minutes", 15) or 15)
        except Exception:
            cooldown = 15
        TS.sync_from_audit_log(AUDIT_LOG)
        seen = set()
        for event in TS.query_threats(limit=100):
            ip = event.get("ip") or ""
            if not ip:
                continue
            for cat in event.get("categories") or ["anomaly"]:
                key = (ip, cat)
                if key in seen:
                    continue
                seen.add(key)
                if not TS.should_alert(ip, cat, threshold=threshold,
                                       cooldown_minutes=cooldown):
                    continue
                # batas global: maks 20 alert / 10 menit, selebihnya ditahan
                now_ts = time.time()
                while _ALERT_SENT and now_ts - _ALERT_SENT[0] > 600:
                    _ALERT_SENT.popleft()
                if len(_ALERT_SENT) >= 20:
                    audit_admin("telegram_alert_capped", "",
                                f"cap global tercapai, alert {ip}/{cat} ditahan")
                    return
                count = int(event.get("count") or 1)
                wib = datetime.now(timezone.utc).astimezone(
                    timezone(timedelta(hours=7))).strftime("%Y-%m-%d %H:%M WIB")
                text = (
                    "🛡️ TurboShield Alert\n"
                    f"IP: {ip}\n"
                    f"Serangan: {count}x ({cat})\n"
                    # redaksi: query string bisa memuat token/password — buang
                    f"URI terakhir: {(event.get('uri') or '-').split('?')[0]}\n"
                    f"Waktu: {wib}"
                )
                ok, _msg = _px.send_telegram(tg["token"], tg["chat_id"], text)
                if ok:
                    _ALERT_SENT.append(time.time())
                    TS.record_alert(ip, cat)
    except Exception:
        pass


# ---------------- Util system health ----------------
def system_health():
    cpu = psutil.cpu_percent(interval=0.3)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    temp = None
    try:
        t = psutil.sensors_temperatures()
        for _, arr in (t or {}).items():
            if arr: temp = round(arr[0].current, 1); break
    except Exception: pass
    return {
        "cpu_percent": cpu,
        "mem_percent": mem.percent,
        "mem_used_gb": round(mem.used/1e9, 2), "mem_total_gb": round(mem.total/1e9, 2),
        "disk_percent": disk.percent,
        "disk_free_gb": round(disk.free/1e9, 1), "disk_total_gb": round(disk.total/1e9, 1),
        "temp_c": temp,  # None -> "N/A" di UI (VPS biasanya tak ada sensor)
        "boot": datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M"),
    }

def waf_status():
    try:
        r = subprocess.run(["docker", "inspect", "-f",
             "{{.State.Status}}|{{.State.Health.Status}}", WAF_CT],
             capture_output=True, text=True, timeout=10)
        st = r.stdout.strip().split("|")
        return {"state": st[0] if st else "unknown",
                "health": st[1] if len(st) > 1 else "n/a"}
    except Exception as e:
        return {"state": "error", "health": str(e)}

# ---------------- Worker latar (P0.6 versi in-process) ----------------
# Satu thread daemon: sync audit log -> alert Telegram -> rotasi log ->
# retensi. Alert tidak lagi bergantung dashboard dibuka. Matikan dengan
# TS_BACKGROUND_WORKER=0. uvicorn jalan 1 worker (start.sh) sehingga
# hanya ada satu penulis latar; SQLite WAL menangani pembaca UI.
WORKER_STATE = {"started": None, "last_run": None, "last_error": None,
                "last_sync": None, "last_rotation": None}

def _worker_loop():
    WORKER_STATE["started"] = datetime.now(timezone.utc).isoformat()
    last_prune = 0.0
    while True:
        try:
            if TS is not None:
                WORKER_STATE["last_sync"] = TS.sync_from_audit_log(AUDIT_LOG)
                maybe_alert_threats()
                rot = TS.rotate_audit_log(AUDIT_LOG)
                if rot.get("rotated"):
                    WORKER_STATE["last_rotation"] = rot
                    audit_admin("audit_log_rotated", "", str(rot))
                if time.time() - last_prune > 86400:
                    pruned = TS.prune_old()
                    last_prune = time.time()
                    if any(pruned.values()):
                        audit_admin("threat_retention_prune", "", str(pruned))
            WORKER_STATE["last_run"] = datetime.now(timezone.utc).isoformat()
            WORKER_STATE["last_error"] = None
        except Exception as e:  # worker tidak boleh mati diam-diam
            WORKER_STATE["last_error"] = f"{type(e).__name__}: {e}"
        time.sleep(60)

if TS is not None and os.environ.get("TS_BACKGROUND_WORKER", "1") != "0":
    threading.Thread(target=_worker_loop, daemon=True,
                     name="ts-background-worker").start()

# ================= ROUTES: AUTH =================
from fastapi.staticfiles import StaticFiles

@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if host == "tv.teelee.my.id":
        _tv_guard(request)
        return HTMLResponse(Path("/app/static/tv.html").read_text())
    if load_admin() is None:
        return HTMLResponse(Path("/app/static/setup.html").read_text())
    if valid_session(request.cookies.get("ts_session")):
        return HTMLResponse(Path("/app/static/dashboard.html").read_text())
    return HTMLResponse(Path("/app/static/login.html").read_text())

# logo & aset statis (favicon, app-icon) — publik, cuma file gambar
if Path("/app/static/assets").exists():
    app.mount("/assets", StaticFiles(directory="/app/static/assets"), name="assets")

@app.post("/api/setup")
def api_setup(email: str = Form(...), confirm: str = Form(default="")):
    if load_admin() is not None:
        raise HTTPException(400, "Setup sudah pernah dilakukan.")
    if "@" not in email or "." not in email:
        raise HTTPException(400, "Email tidak valid.")
    pw = secrets.token_urlsafe(12)  # password kuat auto-generate
    save_admin(email, pw)
    audit_admin("setup_admin", "", f"email={email}", email)
    # kirim ke Telegram bila sudah dikonfigurasi
    tg_sent = False
    try:
        import proxy_ai as _px
        tg = _px.load_ai().get("telegram", {})
        if tg.get("token") and tg.get("chat_id") and tg.get("notify_setup", True):
            ok, _ = _px.send_telegram(tg["token"], tg["chat_id"],
                f"🛡️ TurboShield Gateway\nAkun admin dibuat.\nEmail: {email}\nPassword: {pw}\n\nSimpan baik-baik & hapus pesan ini setelah dicatat.")
            tg_sent = ok
    except Exception:
        pass
    return {"status": "ok", "email": email, "password": pw, "telegram_sent": tg_sent,
            "note": "Simpan password ini — hanya ditampilkan sekali."}

@app.post("/api/login")
def api_login(request: Request, email: str = Form(...), password: str = Form(...)):
    a = load_admin()
    if not a: raise HTTPException(400, "Belum setup.")
    ip = _client_ip(request)
    wait = _login_blocked(ip, email)
    if wait > 0:
        audit_admin("login_blocked_backoff", ip, f"sisa {wait} dtk", email)
        raise HTTPException(429, f"Terlalu banyak percobaan gagal. "
                                 f"Coba lagi dalam {wait} detik.")
    if email.strip().lower() != a["email"].lower() or _hash(password, a["salt"]) != a["hash"]:
        _login_failed(ip, email)
        audit_admin("login_failed", ip, "", email)
        raise HTTPException(401, "Email atau password salah.")
    _login_succeeded(ip, email)
    tok = new_session(a["email"])
    csrf = load_sessions().get(_sess_key(tok), {}).get("csrf", "")
    audit_admin("login_success", ip, "", a["email"])
    r = JSONResponse({"status": "ok", "csrf_token": csrf})
    r.set_cookie("ts_session", tok, httponly=True, samesite="lax",
                 max_age=86400, secure=_cookie_secure(request))
    return r

@app.post("/api/account/password")
def api_change_password(request: Request, email: str = Depends(require_auth),
                        current_password: str = Form(...),
                        new_password: str = Form(...)):
    """Ganti password admin (P0.4). Sesi lain dicabut; sesi ini dipertahankan."""
    a = load_admin()
    if not a or _hash(current_password, a["salt"]) != a["hash"]:
        audit_admin("password_change_failed", _client_ip(request), "", email)
        raise HTTPException(401, "Password saat ini salah.")
    if len(new_password) < 12:
        raise HTTPException(400, "Password baru minimal 12 karakter.")
    if new_password == current_password:
        raise HTTPException(400, "Password baru tidak boleh sama dengan yang lama.")
    save_admin(a["email"], new_password)
    keep = _sess_key(request.cookies.get("ts_session") or "")
    sessions = load_sessions()
    save_sessions({k: v for k, v in sessions.items() if k == keep})
    audit_admin("password_changed", _client_ip(request),
                "sesi lain dicabut", email)
    return {"status": "ok"}

@app.post("/api/logout")
def api_logout(request: Request):
    tok = request.cookies.get("ts_session")
    s = load_sessions(); s.pop(_sess_key(tok or ""), None); save_sessions(s)
    audit_admin("logout", _client_ip(request))
    r = JSONResponse({"status": "ok"}); r.delete_cookie("ts_session"); return r

@app.get("/api/csrf")
def api_csrf(request: Request, email: str = Depends(require_auth)):
    """Token CSRF terikat sesi — diambil frontend setelah login (P0.3)."""
    tok = request.cookies.get("ts_session")
    s = load_sessions(); rec = s.get(_sess_key(tok or "")) or {}
    if not rec.get("csrf"):
        rec["csrf"] = secrets.token_urlsafe(32)
        s[_sess_key(tok or "")] = rec; save_sessions(s)
    return {"csrf_token": rec["csrf"]}

# ================= ROUTES: DATA (protected) =================
@app.get("/api/overview")
def api_overview(email: str = Depends(require_auth)):
    threats = parse_threats(200)
    if TS is not None:
        try:
            st = TS.stats()
            result = {
                "health": system_health(),
                "waf": waf_status(),
                "threat_total": st["total"],
                "threat_distinct": st.get("distinct", 0),
                "threat_by_cat": st["by_category"],
                "threat_by_severity": st.get("by_severity", {}),
                "threat_24h": st.get("last_24h", 0),
                "threat_prev_24h": st.get("prev_24h", 0),
                "unique_ips_24h": st.get("unique_ips_24h", 0),
                "trend_24h": st.get("trend_24h", []),
                "top_ips": st["top_ips"],
                "top_uris": st.get("top_uris", {}),
                "top_hosts": st.get("top_hosts", {}),
                "log_status": TS.log_status(AUDIT_LOG),
                "worker": WORKER_STATE,
                "recent": threats[:20],
                "admin_email": email,
            }
            try:
                maybe_alert_threats()
            except Exception:
                pass
            return result
        except Exception:
            pass
    cat = Counter()
    for t in threats:
        for c in t["categories"]: cat[c] += 1
    top_ip = Counter(t["ip"] for t in threats if t["ip"])
    result = {
        "health": system_health(),
        "waf": waf_status(),
        "threat_total": len(threats),
        "threat_by_cat": dict(cat.most_common(8)),
        "top_ips": dict(top_ip.most_common(5)),
        "recent": threats[:20],
        "admin_email": email,
    }
    try:
        maybe_alert_threats()
    except Exception:
        pass
    return result

@app.get("/api/threats")
def api_threats(email: str = Depends(require_auth),
                category: str = "", ip: str = "", q: str = "",
                since: str = "", until: str = "",
                limit: int = 200, offset: int = 0):
    limit = max(1, min(int(limit or 200), 500))
    offset = max(0, int(offset or 0))
    if TS is not None:
        try:
            TS.sync_from_audit_log(AUDIT_LOG)
            threats = TS.query_threats(limit=limit, offset=offset,
                                       category=category or None,
                                       ip=ip or None, q=q or None,
                                       since=since or None,
                                       until=until or None)
            counts = TS.count_threats(category=category or None,
                                      ip=ip or None, q=q or None,
                                      since=since or None,
                                      until=until or None)
            try:
                maybe_alert_threats()
            except Exception:
                pass
            # total = jumlah baris pola unik (basis pagination yang benar);
            # total_events = jumlah seluruh kemunculan serangan.
            return {"threats": threats, "total": counts["rows"],
                    "total_rows": counts["rows"],
                    "total_events": counts["events"],
                    "limit": limit, "offset": offset}
        except Exception:
            pass
    threats = parse_threats(200)
    try:
        maybe_alert_threats()
    except Exception:
        pass
    return {"threats": threats, "total": len(threats),
            "total_rows": len(threats), "total_events": len(threats),
            "limit": limit, "offset": offset}

def _csv_safe(value):
    """Anti CSV formula injection: awalan = + - @ \t \r dinetralkan."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text

@app.get("/api/threats/export")
def api_threats_export(email: str = Depends(require_auth),
                       format: str = "csv", category: str = "", ip: str = "",
                       q: str = "", since: str = "", until: str = ""):
    """Ekspor threat log sesuai filter (P1.3). Maks 5000 baris pola."""
    if TS is None:
        raise HTTPException(503, "threat_store tidak tersedia")
    TS.sync_from_audit_log(AUDIT_LOG)
    rows = []
    offset = 0
    while len(rows) < 5000:
        batch = TS.query_threats(limit=500, offset=offset,
                                 category=category or None, ip=ip or None,
                                 q=q or None, since=since or None,
                                 until=until or None)
        if not batch:
            break
        rows.extend(batch)
        offset += len(batch)
        if len(batch) < 500:
            break
    rows = rows[:5000]
    stamp = datetime.now(WIB).strftime("%Y%m%d-%H%M")
    if format == "json":
        body = json.dumps({"exported_at_wib": stamp, "count": len(rows),
                           "threats": rows}, ensure_ascii=False, indent=2)
        return Response(body, media_type="application/json", headers={
            "Content-Disposition": f'attachment; filename="turboshield-threats-{stamp}.json"'})
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["waktu_wib", "ip", "method", "host", "uri", "status",
                     "kategori", "severity", "jumlah", "rule_ids", "pesan"])
    for r in rows:
        writer.writerow([_csv_safe(r.get("time_wib")), _csv_safe(r.get("ip")),
                         _csv_safe(r.get("method")), _csv_safe(r.get("host")),
                         _csv_safe(r.get("uri")), _csv_safe(r.get("status")),
                         _csv_safe(",".join(r.get("categories") or [])),
                         _csv_safe(r.get("severity")), r.get("count") or 1,
                         _csv_safe(",".join(r.get("rule_ids") or [])),
                         _csv_safe("; ".join(r.get("messages") or []))])
    return Response(buf.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": f'attachment; filename="turboshield-threats-{stamp}.csv"'})

@app.get("/api/logs/status")
def api_logs_status(email: str = Depends(require_auth)):
    if TS is None:
        raise HTTPException(503, "threat_store tidak tersedia")
    status = TS.log_status(AUDIT_LOG)
    status["worker"] = WORKER_STATE
    return status

@app.get("/api/logs/audit")
def api_logs_audit(email: str = Depends(require_auth),
                   limit: int = 100, q: str = ""):
    """Viewer log audit: event terakhir, manusiawi, teredaksi."""
    if TS is None:
        raise HTTPException(503, "threat_store tidak tersedia")
    return {"events": TS.read_audit_events(AUDIT_LOG, limit=limit, q=q or None)}

@app.post("/api/logs/rotate")
def api_logs_rotate(request: Request, email: str = Depends(require_auth)):
    """Rotasi audit log sekarang (copytruncate + gzip + prune arsip)."""
    if TS is None:
        raise HTTPException(503, "threat_store tidak tersedia")
    result = TS.rotate_audit_log(AUDIT_LOG, force=True)
    audit_admin("audit_log_rotate_manual", _client_ip(request),
                str(result), email)
    return {"status": "ok", "rotation": result,
            "log_status": TS.log_status(AUDIT_LOG)}

@app.get("/api/admin-audit")
def api_admin_audit(email: str = Depends(require_auth), limit: int = 100):
    """Audit trail tindakan admin, terbaru dulu (P1.1)."""
    limit = max(1, min(int(limit or 100), 500))
    entries = []
    if ADMIN_AUDIT.exists():
        for line in ADMIN_AUDIT.read_text(errors="replace").splitlines()[-limit:]:
            try:
                entries.append(json.loads(line))
            except Exception:
                continue
    return {"entries": entries[::-1]}

@app.get("/api/waf")
def api_waf_get(email: str = Depends(require_auth)):
    mode, thr = read_managed()
    return {"engine_mode": mode, "anomaly_threshold": thr, "waf": waf_status()}

@app.post("/api/waf")
def api_waf_set(request: Request, email: str = Depends(require_auth),
                engine_mode: str = Form(...), anomaly_threshold: int = Form(...)):
    if engine_mode not in ("On", "DetectionOnly", "Off"):
        raise HTTPException(400, "engine_mode tidak valid.")
    if not (1 <= anomaly_threshold <= 100):
        raise HTTPException(400, "threshold 1-100.")
    old_content = Path(MANAGED).read_text() if Path(MANAGED).exists() else None
    write_managed(engine_mode, anomaly_threshold)
    tok, tmsg = waf_test_config()
    if not tok:
        if old_content is not None:
            Path(MANAGED).write_text(old_content)
            try: os.chmod(MANAGED, 0o644)
            except Exception: pass
        audit_admin("waf_mode_rejected", _client_ip(request),
                    f"nginx -t gagal: {tmsg[-200:]}", email)
        raise HTTPException(400, f"Config nginx invalid, dibatalkan:\n{tmsg[-400:]}")
    ok, msg = waf_reload()
    audit_admin("waf_mode_changed", _client_ip(request),
                f"mode={engine_mode} threshold={anomaly_threshold} reload_ok={ok}",
                email)
    return {"status": "ok" if ok else "reload_failed", "reload_msg": msg,
            "engine_mode": engine_mode, "anomaly_threshold": anomaly_threshold}

@app.get("/api/custom-rules")
def api_custom_get(email: str = Depends(require_auth)):
    try: return {"content": Path(CUSTOM).read_text()}
    except Exception as e: return {"content": "", "error": str(e)}

@app.post("/api/custom-rules")
def api_custom_set(request: Request, email: str = Depends(require_auth),
                   content: str = Form(...)):
    old_content = Path(CUSTOM).read_text() if Path(CUSTOM).exists() else None
    Path(CUSTOM).write_text(content)
    try: os.chmod(CUSTOM, 0o644)
    except Exception: pass
    tok, tmsg = waf_test_config()
    if not tok:
        if old_content is not None:
            Path(CUSTOM).write_text(old_content)
            try: os.chmod(CUSTOM, 0o644)
            except Exception: pass
        audit_admin("custom_rules_rejected", _client_ip(request),
                    f"nginx -t gagal: {tmsg[-200:]}", email)
        raise HTTPException(400, f"Config nginx/ModSecurity invalid, dibatalkan:\n{tmsg[-400:]}")
    ok, msg = waf_reload()
    audit_admin("custom_rules_changed", _client_ip(request),
                f"bytes={len(content)} reload_ok={ok}", email)
    return {"status": "ok" if ok else "reload_failed", "reload_msg": msg}

@app.get("/api/health")
def api_health():  # publik utk healthcheck — tanpa data sensitif
    out = {"status": "healthy", "service": "turboshield-dashboard",
           "worker_last_run": WORKER_STATE.get("last_run"),
           "worker_error": WORKER_STATE.get("last_error")}
    try:
        audit_path = Path(AUDIT_LOG)
        out["audit_log_bytes"] = audit_path.stat().st_size if audit_path.exists() else 0
    except Exception:
        out["audit_log_bytes"] = None
    return out

# ================= ROUTES: PROXY MANAGER =================
import proxy_ai as PX

@app.get("/api/proxy-hosts")
def api_hosts_list(email: str = Depends(require_auth)):
    hosts = PX.load_hosts()
    for h in hosts:
        h["cert_info"] = PX.cert_info(h["domain"])
        h["upstream_status"] = PX.check_upstream(h.get("upstream", ""))
    return {"hosts": hosts, "ai_providers": PX.AI_PROVIDERS}

@app.post("/api/proxy-hosts")
def api_hosts_save(email: str = Depends(require_auth),
                   domain: str = Form(...), upstream: str = Form(...),
                   scheme: str = Form("http"), websocket: str = Form("true"),
                   block_exploits: str = Form("true"), force_ssl: str = Form("false"),
                   ssl_enabled: str = Form(""), custom_config: str = Form(""),
                   waf_mode: str = Form("On")):
    domain = domain.strip().lower()
    if not domain or " " in domain:
        raise HTTPException(400, "Domain tidak valid.")
    if not upstream.strip():
        raise HTTPException(400, "Upstream wajib diisi (contoh: 192.168.1.10:3000).")
    if waf_mode not in ("On", "DetectionOnly", "Off"):
        waf_mode = "On"
    hosts = PX.load_hosts()
    existing = next((h for h in hosts if h["domain"] == domain), None)
    rec = existing or {"domain": domain, "ssl": {"enabled": False, "force": False}}
    rec.update({
        "upstream": upstream.strip(), "scheme": scheme,
        "websocket": websocket == "true", "block_exploits": block_exploits == "true",
        "custom_config": custom_config, "waf_mode": waf_mode,
        "updated": datetime.now(timezone.utc).isoformat(),
    })
    rec["upstream_status"] = PX.check_upstream(rec["upstream"])
    rec.setdefault("ssl", {"enabled": False, "force": False})
    # ssl_enabled hanya di-set bila param dikirim eksplisit; else pertahankan (dikelola panel SSL)
    if ssl_enabled != "":
        rec["ssl"]["enabled"] = ssl_enabled == "true"
    rec["ssl"]["force"] = force_ssl == "true"
    if not existing: hosts.append(rec)
    # tulis config + test + reload
    PX.write_host_conf(rec)
    ok, msg = PX.waf_test_config()
    if not ok:
        PX.remove_host_conf(domain)
        raise HTTPException(400, f"Config nginx invalid, dibatalkan:\n{msg[-400:]}")
    PX.save_hosts(hosts)
    rok, rmsg = PX.waf_reload()
    audit_admin("proxy_host_saved", "", f"domain={domain} waf_mode={waf_mode}", email)
    return {"status": "ok" if rok else "reload_failed", "reload_msg": rmsg, "host": rec}

@app.post("/api/proxy-hosts/delete")
def api_hosts_delete(email: str = Depends(require_auth), domain: str = Form(...)):
    domain = domain.strip().lower()
    hosts = [h for h in PX.load_hosts() if h["domain"] != domain]
    PX.save_hosts(hosts)
    PX.remove_host_conf(domain)
    # bersihkan rate-limit rules yg nempel di host yg dihapus + regenerate zona
    rl_rules = [r for r in RL.load_rules() if r.get("host") != domain]
    RL.save_rules(rl_rules)
    RL.regenerate_zones_file()
    ok, msg = PX.waf_reload()
    audit_admin("proxy_host_deleted", "", f"domain={domain}", email)
    return {"status": "ok", "reload_msg": msg}

# ================= ROUTES: RATE LIMITING =================
import ratelimit as RL

@app.get("/api/rate-limits")
def api_rl_list(email: str = Depends(require_auth)):
    return {"rules": RL.load_rules(), "scopes": list(RL.SCOPES),
            "hosts": [h["domain"] for h in PX.load_hosts()]}

@app.post("/api/rate-limits")
def api_rl_save(email: str = Depends(require_auth),
                 rule_id: str = Form(""), host: str = Form(...),
                 path_prefix: str = Form("/"), scope: str = Form("ip"),
                 key_name: str = Form(""), key_source: str = Form("header"),
                 rate: int = Form(...), unit: str = Form("s"),
                 burst: int = Form(0), nodelay: str = Form("true"),
                 enabled: str = Form("true")):
    rules = RL.load_rules()
    rid = rule_id.strip() or str(uuid.uuid4())[:8]
    rec = {
        "id": rid, "host": host.strip().lower(), "path_prefix": path_prefix.strip() or "/",
        "scope": scope, "key_name": key_name.strip(), "key_source": key_source,
        "rate": rate, "unit": unit if unit in ("s", "m") else "s",
        "burst": burst if burst > 0 else max(1, rate * 2),
        "nodelay": nodelay == "true", "enabled": enabled == "true",
        "updated": datetime.now(timezone.utc).isoformat(),
    }
    ok, msg = RL.validate_rule(rec)
    if not ok:
        raise HTTPException(400, msg)
    rules = [r for r in rules if r["id"] != rid]
    rules.append(rec)
    RL.save_rules(rules)
    # regenerate zona + config host yg terdampak, lalu reload
    host_obj = next((h for h in PX.load_hosts() if h["domain"] == rec["host"]), None)
    if not host_obj:
        raise HTTPException(400, f"Host '{rec['host']}' tidak ditemukan di Proxy Manager.")
    PX.write_host_conf(host_obj)
    tok, tmsg = PX.waf_test_config()
    if not tok:
        rules = [r for r in rules if r["id"] != rid]
        RL.save_rules(rules); RL.regenerate_zones_file(); PX.write_host_conf(host_obj)
        raise HTTPException(400, f"Config nginx invalid, rule dibatalkan:\n{tmsg}")
    ok2, msg2 = PX.waf_reload()
    return {"status": "ok", "rule": rec, "reload_msg": msg2}

@app.post("/api/rate-limits/delete")
def api_rl_delete(email: str = Depends(require_auth), rule_id: str = Form(...)):
    rules = RL.load_rules()
    target = next((r for r in rules if r["id"] == rule_id), None)
    rules = [r for r in rules if r["id"] != rule_id]
    RL.save_rules(rules)
    RL.regenerate_zones_file()
    if target:
        host_obj = next((h for h in PX.load_hosts() if h["domain"] == target["host"]), None)
        if host_obj:
            PX.write_host_conf(host_obj)
    ok, msg = PX.waf_reload()
    return {"status": "ok", "reload_msg": msg}

# ================= ROUTES: BOT PROTECTION =================
import botprotect as BP

@app.get("/api/bot-protection")
def api_bot_get(email: str = Depends(require_auth)):
    return BP.load_config()

@app.post("/api/bot-protection/toggle")
def api_bot_toggle(email: str = Depends(require_auth),
                    section: str = Form(...), key: str = Form(...), enabled: str = Form(...)):
    if section not in ("allow", "challenge", "block"):
        raise HTTPException(400, "Section tidak dikenal.")
    cfg = BP.load_config()
    if key not in cfg[section]:
        raise HTTPException(404, f"Kategori '{key}' tidak ditemukan di {section}.")
    cfg[section][key]["enabled"] = enabled == "true"
    BP.save_config(cfg)
    BP.regenerate_rule_file()
    tok, tmsg = PX.waf_test_config()
    if not tok:
        raise HTTPException(400, f"Config nginx/ModSecurity invalid:\n{tmsg}")
    ok, msg = PX.waf_reload()
    return {"status": "ok", "reload_msg": msg, "config": cfg}

@app.post("/api/bot-protection/mode")
def api_bot_mode(email: str = Depends(require_auth), challenge_mode: str = Form(...)):
    if challenge_mode not in ("log", "block"):
        raise HTTPException(400, "Mode harus 'log' atau 'block'.")
    cfg = BP.load_config()
    cfg["challenge_mode"] = challenge_mode
    BP.save_config(cfg)
    BP.regenerate_rule_file()
    tok, tmsg = PX.waf_test_config()
    if not tok:
        raise HTTPException(400, f"Config nginx/ModSecurity invalid:\n{tmsg}")
    ok, msg = PX.waf_reload()
    return {"status": "ok", "reload_msg": msg}

@app.post("/api/bot-protection/custom")
def api_bot_add_custom(email: str = Depends(require_auth),
                        section: str = Form(...), key: str = Form(...),
                        label: str = Form(...), ua_list: str = Form(...)):
    if section not in ("allow", "challenge", "block"):
        raise HTTPException(400, "Section tidak dikenal.")
    key = re.sub(r"[^a-z0-9_]", "_", key.strip().lower())
    ua = [t.strip() for t in ua_list.split(",") if t.strip()]
    if not key or not ua:
        raise HTTPException(400, "Key dan minimal 1 User-Agent pattern wajib diisi.")
    cfg = BP.load_config()
    cfg[section][key] = {"label": label.strip() or key, "ua": ua, "enabled": True}
    BP.save_config(cfg)
    BP.regenerate_rule_file()
    tok, tmsg = PX.waf_test_config()
    if not tok:
        del cfg[section][key]
        BP.save_config(cfg); BP.regenerate_rule_file()
        raise HTTPException(400, f"Config invalid, kategori dibatalkan:\n{tmsg}")
    ok, msg = PX.waf_reload()
    return {"status": "ok", "reload_msg": msg, "config": cfg}

@app.post("/api/proxy-hosts/ssl-letsencrypt")
def api_ssl_le(email: str = Depends(require_auth), domain: str = Form(...), le_email: str = Form("")):
    domain = domain.strip().lower()
    ok, msg = PX.request_letsencrypt(domain, le_email)
    if not ok: raise HTTPException(400, msg)
    hosts = PX.load_hosts()
    h = next((x for x in hosts if x["domain"] == domain), None)
    if h:
        h.setdefault("ssl", {})["enabled"] = True
        PX.save_hosts(hosts); PX.write_host_conf(h)
        tok, tmsg = PX.waf_test_config()
        if tok: PX.waf_reload()
    return {"status": "ok", "message": msg, "cert_info": PX.cert_info(domain)}

@app.post("/api/proxy-hosts/ssl-upload")
def api_ssl_upload(email: str = Depends(require_auth), domain: str = Form(...),
                   cert_pem: str = Form(...), key_pem: str = Form(...)):
    domain = domain.strip().lower()
    ok, msg = PX.save_uploaded_cert(domain, cert_pem, key_pem)
    if not ok: raise HTTPException(400, msg)
    hosts = PX.load_hosts()
    h = next((x for x in hosts if x["domain"] == domain), None)
    if h:
        h.setdefault("ssl", {})["enabled"] = True
        PX.save_hosts(hosts); PX.write_host_conf(h)
        tok, tmsg = PX.waf_test_config()
        if not tok:
            raise HTTPException(400, f"Config invalid:\n{tmsg[-300:]}")
        PX.waf_reload()
    return {"status": "ok", "message": msg, "cert_info": PX.cert_info(domain)}

# ================= ROUTES: AI INTEGRATION =================
@app.get("/api/ai-config")
def api_ai_get(email: str = Depends(require_auth)):
    return {"config": PX._masked(PX.load_ai()), "providers": PX.AI_PROVIDERS}

@app.post("/api/ai-config")
def api_ai_save(email: str = Depends(require_auth),
                provider: str = Form(...), api_key: str = Form(""),
                model: str = Form(""), endpoint: str = Form(""),
                n8n_webhook: str = Form(""), enabled: str = Form("false")):
    if provider not in PX.AI_PROVIDERS:
        raise HTTPException(400, "Provider tidak dikenal.")
    cfg = PX.load_ai()
    # jika api_key kosong & sudah ada sebelumnya (masked), pertahankan yg lama
    old = cfg.get("llm", {})
    if not api_key and old.get("api_key"):
        api_key = old["api_key"]
    cfg["llm"] = {"provider": provider, "api_key": api_key, "model": model, "endpoint": endpoint,
                  "enabled": enabled == "true"}
    cfg["n8n"] = {"webhook": n8n_webhook}
    PX.save_ai(cfg)
    return {"status": "ok", "config": PX._masked(cfg)}

@app.post("/api/ai-config/test")
def api_ai_test(email: str = Depends(require_auth),
                provider: str = Form(...), api_key: str = Form(""),
                model: str = Form(""), endpoint: str = Form("")):
    cfg = PX.load_ai()
    if not api_key and cfg.get("llm", {}).get("api_key"):
        api_key = cfg["llm"]["api_key"]
    ok, msg = PX.test_ai_connection(provider, api_key, model, endpoint)
    return {"status": "ok" if ok else "failed", "message": msg}

# ================= ROUTES: LibreNMS =================
@app.post("/api/integration/librenms")
def api_librenms_save(email: str = Depends(require_auth),
                      url: str = Form(...), token: str = Form("")):
    cfg = PX.load_ai()
    old = cfg.get("librenms", {})
    if not token and old.get("token"):
        token = old["token"]
    cfg["librenms"] = {"url": url.strip(), "token": token}
    PX.save_ai(cfg)
    return {"status": "ok", "config": PX._masked(cfg)}

@app.post("/api/integration/librenms/test")
def api_librenms_test(email: str = Depends(require_auth),
                      url: str = Form(...), token: str = Form("")):
    cfg = PX.load_ai()
    if not token and cfg.get("librenms", {}).get("token"):
        token = cfg["librenms"]["token"]
    ok, msg = PX.test_librenms(url, token)
    return {"status": "ok" if ok else "failed", "message": msg}

# ================= ROUTES: Telegram =================
@app.post("/api/integration/telegram")
def api_tg_save(email: str = Depends(require_auth),
                token: str = Form(""), chat_id: str = Form(""),
                notify_setup: str = Form("true"),
                notify_attacks: str = Form(""), attack_threshold: str = Form(""),
                alert_cooldown_minutes: str = Form("")):
    cfg = PX.load_ai()
    old = cfg.get("telegram", {})
    if not token and old.get("token"):
        token = old["token"]
    # Pertahankan nilai lama bila field baru tidak dikirim (form lama).
    if notify_attacks == "":
        notify_attacks_val = old.get("notify_attacks", True)
    else:
        notify_attacks_val = notify_attacks == "true"
    try:
        threshold_val = int(attack_threshold) if attack_threshold != "" else int(old.get("attack_threshold", 5) or 5)
    except Exception:
        threshold_val = 5
    threshold_val = max(1, min(threshold_val, 100))
    try:
        cooldown_val = int(alert_cooldown_minutes) if alert_cooldown_minutes != "" else int(old.get("alert_cooldown_minutes", 15) or 15)
    except Exception:
        cooldown_val = 15
    cooldown_val = max(1, min(cooldown_val, 1440))
    cfg["telegram"] = {"token": token, "chat_id": chat_id.strip(),
                       "notify_setup": notify_setup == "true",
                       "notify_attacks": bool(notify_attacks_val),
                       "attack_threshold": threshold_val,
                       "alert_cooldown_minutes": cooldown_val}
    PX.save_ai(cfg)
    audit_admin("telegram_config_saved", "",
                f"notify_attacks={notify_attacks_val} threshold={threshold_val}", email)
    return {"status": "ok", "config": PX._masked(cfg)}

@app.post("/api/integration/telegram/test")
def api_tg_test(email: str = Depends(require_auth),
                token: str = Form(""), chat_id: str = Form("")):
    cfg = PX.load_ai()
    if not token and cfg.get("telegram", {}).get("token"):
        token = cfg["telegram"]["token"]
    ok, msg = PX.test_telegram(token, chat_id)
    return {"status": "ok" if ok else "failed", "message": msg}


# ================= ROUTES: STREAMS (TCP/UDP, NPM-like) =================
import stream_proxy as SP

@app.get("/api/streams")
def api_streams_list(email: str = Depends(require_auth)):
    return {"streams": SP.load_streams(), "stream_status": SP.status()}

@app.post("/api/streams")
def api_streams_save(email: str = Depends(require_auth),
                     name: str = Form(...), listen_port: int = Form(...),
                     protocol: str = Form("tcp"), upstream_host: str = Form(...),
                     upstream_port: int = Form(...), enabled: str = Form("true")):
    try:
        name, lp, proto, uh, up = SP.validate(name, listen_port, protocol, upstream_host, upstream_port)
    except Exception as e:
        raise HTTPException(400, str(e))
    items = SP.load_streams()
    old = next((x for x in items if x.get("name") == name), None)
    # unique listen port/protocol among enabled streams except self
    for x in items:
        if x.get("name") != name and x.get("enabled", True) and int(x.get("listen_port",0)) == lp and x.get("protocol","tcp") == proto:
            raise HTTPException(400, f"Port {lp}/{proto} sudah dipakai stream '{x.get('name')}'.")
    rec = old or {"name": name, "created": datetime.now(timezone.utc).isoformat()}
    rec.update({"listen_port": lp, "protocol": proto, "upstream_host": uh, "upstream_port": up,
                "enabled": enabled == "true", "updated": datetime.now(timezone.utc).isoformat()})
    if not old: items.append(rec)
    if rec["enabled"]: SP.write_conf(rec)
    else: SP.remove_conf(name)
    ok,msg = SP.test_config()
    if not ok:
        SP.remove_conf(name)
        raise HTTPException(400, "Config stream invalid:\n" + msg[-400:])
    SP.save_streams(items)
    rok,rmsg = SP.reload_stream()
    return {"status":"ok" if rok else "reload_failed", "reload_msg": rmsg, "stream": rec}

@app.post("/api/streams/delete")
def api_streams_delete(email: str = Depends(require_auth), name: str = Form(...)):
    items=[x for x in SP.load_streams() if x.get("name") != name]
    SP.save_streams(items); SP.remove_conf(name)
    ok,msg=SP.test_config()
    if ok: rok,rmsg=SP.reload_stream()
    else: rok,rmsg=False,msg
    return {"status":"ok" if rok else "reload_failed", "reload_msg":rmsg}


# ================= TV Teelee public HLS dashboard (no auth) =================
import base64, urllib.parse, urllib.request
from fastapi.responses import PlainTextResponse, StreamingResponse

TV_CHANNELS = [
 {"id":"tvri-nasional","name":"TVRI Nasional","group":"TVRI","url":"https://ott-balancer.tvri.go.id/live/eds/Nasional/hls/Nasional.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-world","name":"TVRI World","group":"TVRI","url":"https://ott-balancer.tvri.go.id/live/eds/TVRIWorld/hls/TVRIWorld.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-sport","name":"TVRI Sport","group":"TVRI","url":"https://ott-balancer.tvri.go.id/live/eds/SportHD/hls/SportHD.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-aceh","name":"TVRI Aceh","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Aceh/hls/Aceh.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-bali","name":"TVRI Bali","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Bali/hls/Bali.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-babel","name":"TVRI Bangka Belitung","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Babel/hls/Babel.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-bengkulu","name":"TVRI Bengkulu","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Bengkulu/hls/Bengkulu.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-gorontalo","name":"TVRI Gorontalo","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Gorontalo/hls/Gorontalo.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-jabar","name":"TVRI Jawa Barat","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Jabar/hls/Jabar.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-jateng","name":"TVRI Jawa Tengah","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Jateng/hls/Jateng.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-jatim","name":"TVRI Jawa Timur","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Jatim/hls/Jatim.m3u8","note":"Official TVRI HLS"},
 {"id":"tvri-kalbar","name":"TVRI Kalimantan Barat","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Kalbar/hls/Kalbar.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-kalsel","name":"TVRI Kalimantan Selatan","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Kalsel/hls/Kalsel.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-kalteng","name":"TVRI Kalimantan Tengah","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Kalteng/hls/Kalteng.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-kaltim","name":"TVRI Kalimantan Timur","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Kaltim/hls/Kaltim.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-lampung","name":"TVRI Lampung","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Lampung/hls/Lampung.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-maluku","name":"TVRI Maluku","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Ambon/hls/Ambon.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sulut","name":"TVRI North Sulawesi","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sulut/hls/Sulut.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sumut","name":"TVRI North Sumatra","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sumut/hls/Sumut.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-ntb","name":"TVRI Nusa Tenggara Barat","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/NTB/hls/NTB.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-ntt","name":"TVRI Nusa Tenggara Timur","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/NTT/hls/NTT.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-papua","name":"TVRI Papua","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Papua/hls/Papua.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-riau","name":"TVRI Riau","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Riau/hls/Riau.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sulbar","name":"TVRI Sulawesi Barat","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sulbar/hls/Sulbar.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sulsel","name":"TVRI Sulawesi Selatan","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sulsel/hls/Sulsel.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sulteng","name":"TVRI Sulawesi Tengah","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sulteng/hls/Sulteng.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sultra","name":"TVRI Sulawesi Tenggara","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sultra/hls/Sultra.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sumbar","name":"TVRI Sumatera Barat","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sumbar/hls/Sumbar.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-sumsel","name":"TVRI Sumatera Selatan","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Sumsel/hls/Sumsel.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-pabar","name":"TVRI West Papua","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Pabar/hls/Pabar.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"tvri-jogja","name":"TVRI Yogyakarta","group":"TVRI Daerah","url":"https://ott-balancer.tvri.go.id/live/eds/Jogjakarta/hls/Jogjakarta.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"sctv-video","name":"SCTV (Video)","group":"DASH","url":"https://tvratu.my.id/vid/index.mpd?id=204&type=dash","note":"DASH source dhanytv, tested playlist OK"},
 {"id":"indosiar-video","name":"Indosiar (Video)","group":"DASH","url":"https://tvratu.my.id/vid/index.mpd?id=205&type=dash","note":"DASH source dhanytv, tested playlist OK"},
 {"id":"rcti-dash","name":"RCTI","group":"DASH","url":"https://cdnbal1.indihometv.com/atm/DASH/rcti/rcti-avc1_2500000=7-3277707030000000.mpd","note":"DASH source dhanytv, tested playlist OK"},
 {"id":"kompas-tv-dash","name":"Kompas TV","group":"DASH","url":"https://cdnbal1.indihometv.com/atm/DASH/KOMPAS_TV/KOMPAS_TV-avc1_2500000=7-3277707030000000.mpd","note":"DASH source dhanytv, tested playlist OK"},
 {"id":"metro-tv","name":"Metro TV","group":"FTA News","url":"https://edge.medcom.id/live-edge/smil:metro.smil/playlist.m3u8","note":"Stable HLS"},
 {"id":"cnn-indonesia","name":"CNN Indonesia","group":"News","url":"https://live.cnnindonesia.com/livecnn/smil:cnntv.smil/playlist.m3u8","note":"Tested OK"},
 {"id":"cnbc-indonesia","name":"CNBC Indonesia","group":"News","url":"https://live.cnbcindonesia.com/livecnbc/smil:cnbctv.smil/playlist.m3u8","note":"Tested OK"},
 {"id":"rri-net","name":"RRI Net","group":"FTA Public","url":"https://private-streaming.rri.go.id/memfs/6f77c7b5-feb2-4935-9f89-e7e9fca0a54a_output_0.m3u8","note":"RRI HLS"},
 {"id":"rtv","name":"RTV","group":"FTA Lokal","url":"https://rtvstream.rtv.co.id:4555/hls/rtv.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"nusantara-tv","name":"Nusantara TV","group":"FTA Lokal","url":"https://nusantaratv.siar.us/nusantaratv/live/playlist.m3u8","note":"Tested OK"},
 {"id":"garuda-tv","name":"Garuda TV","group":"FTA Lokal","url":"https://hgmtv.com:19360/garudatvlivestreaming/480p.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"daai-tv","name":"DAAI TV","group":"FTA Lokal","url":"https://pull.daaiplus.com/live-DAAIPLUS/live-DAAIPLUS_HD.m3u8","note":"Source dhanytv alt, HLS"},
 {"id":"rodja-tv","name":"Rodja TV","group":"Religious","url":"https://rodjatv.com/rodjatv/live.m3u8","note":"Tested OK"},
 {"id":"brtv","name":"BRTV","group":"FTA Lokal","url":"https://live.artidijitalmedya.com/artidijital_brtv/brtv/playlist.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"banjar-tv","name":"BanjarTV","group":"FTA Lokal","url":"https://banjartv.siar.us/banjartv/live/playlist.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"caruban-tv","name":"CarubanTV","group":"FTA Lokal","url":"https://stream.carubantv.id/hls/0/stream.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"fgtv","name":"FGTV","group":"FTA Lokal","url":"https://fgtvlive.fgtv.com/smil:fgtv.smil/playlist.m3u8","note":"Source dhanytv, tested OK"},
 {"id":"biznet-adventure","name":"Biznet Adventure","group":"Public Channel","url":"http://livestream.biznetvideo.net/biznet_adventure/smil:adventure.smil/playlist.m3u8","note":"Tested OK"},
 {"id":"biznet-kids","name":"Biznet Kids","group":"Public Channel","url":"http://livestream.biznetvideo.net/biznet_kids/smil:kids.smil/index.m3u8","note":"Tested OK"},
 {"id":"biznet-lifestyle","name":"Biznet Lifestyle","group":"Public Channel","url":"http://livestream.biznetvideo.net/biznet_lifestyle/smil:lifestyle.smil/index.m3u8","note":"Tested OK"},
]



def _tv_chan(cid): return next((c for c in TV_CHANNELS if c["id"] == cid), None)
def _b64u(x): return base64.urlsafe_b64encode(x.encode()).decode().rstrip('=')
def _unb64u(x): return base64.urlsafe_b64decode((x+'='*(-len(x)%4)).encode()).decode()

def _tv_mode() -> str:
    """Sakelar TV portal (P0.5): TS_TV_MODE=off|public|token.
    Default public demi kompatibilitas deployment yang sudah jalan;
    set off/token untuk menutup permukaan publik ini."""
    mode = (os.environ.get("TS_TV_MODE", "public") or "public").lower()
    return mode if mode in ("off", "public", "token") else "public"

def _tv_guard(request: Request):
    mode = _tv_mode()
    if mode == "off":
        raise HTTPException(404, "TV portal nonaktif")
    if mode == "token":
        expected = os.environ.get("TS_TV_TOKEN", "")
        given = (request.headers.get("x-tv-token")
                 or request.query_params.get("token") or "")
        if not expected or not secrets.compare_digest(given, expected):
            raise HTTPException(401, "token TV tidak valid")

def _validate_public_url(url: str) -> str:
    """Anti-SSRF untuk proxy TV: hanya http/https ke IP publik global.
    Hostname di-resolve dan SEMUA alamat hasil harus global — loopback,
    privat, link-local (termasuk metadata cloud), dan reserved ditolak.
    Kredensial di URL ditolak."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("skema tidak diizinkan")
    if parsed.username or parsed.password:
        raise ValueError("kredensial di URL tidak diizinkan")
    host = parsed.hostname
    if not host:
        raise ValueError("host kosong")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except Exception as e:
        raise ValueError(f"DNS gagal: {e}")
    if not infos:
        raise ValueError("DNS kosong")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ValueError(f"alamat non-publik ditolak: {ip}")
    return url

class _TvRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_public_url(newurl)  # redirect ke alamat privat = tolak
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def _tv_fetch(url):
    _validate_public_url(url)
    opener = urllib.request.build_opener(_TvRedirectHandler())
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 TurboShield-TV/1.0",
                      "Accept": "*/*"})
    return opener.open(req, timeout=20)

@app.get("/api/tv/channels")
def api_tv_channels(request: Request):
    _tv_guard(request)
    return {"channels":TV_CHANNELS}

@app.get("/api/tv/playlist/{cid}")
def api_tv_playlist(cid: str, request: Request):
    _tv_guard(request)
    c=_tv_chan(cid)
    if not c: raise HTTPException(404,"channel not found")
    try: txt=_tv_fetch(c["url"]).read().decode('utf-8','replace')
    except Exception as e: raise HTTPException(502,f"upstream playlist error: {e}")
    if '.mpd' in urllib.parse.urlparse(c["url"]).path or 'type=dash' in c["url"]:
        return PlainTextResponse(txt, media_type='application/dash+xml')
    out=[]
    for line in txt.splitlines():
        st=line.strip()
        if not st or st.startswith('#'):
            if 'URI="' in line:
                def rep(m): return 'URI="/api/tv/proxy/%s?u=%s"' % (cid,_b64u(urllib.parse.urljoin(c["url"],m.group(1))))
                line=re.sub(r'URI="([^"]+)"',rep,line)
            out.append(line); continue
        out.append('/api/tv/proxy/%s?u=%s' % (cid,_b64u(urllib.parse.urljoin(c["url"],st))))
    return PlainTextResponse('\n'.join(out)+'\n',media_type='application/vnd.apple.mpegurl')

def _tv_rewrite_playlist(cid: str, base_url: str, txt: str) -> str:
    out=[]
    for line in txt.splitlines():
        st=line.strip()
        if not st or st.startswith('#'):
            if 'URI="' in line:
                def rep(m): return 'URI="/api/tv/proxy/%s?u=%s"' % (cid,_b64u(urllib.parse.urljoin(base_url,m.group(1))))
                line=re.sub(r'URI="([^"]+)"',rep,line)
            out.append(line); continue
        out.append('/api/tv/proxy/%s?u=%s' % (cid,_b64u(urllib.parse.urljoin(base_url,st))))
    return '\n'.join(out)+'\n'

@app.get("/api/tv/proxy/{cid}")
def api_tv_proxy(cid: str, u: str, request: Request):
    _tv_guard(request)
    if not _tv_chan(cid): raise HTTPException(404,"channel not found")
    try:
        url=_unb64u(u)
        r=_tv_fetch(url)  # _validate_public_url di dalam: anti-SSRF
        ctype=r.headers.get('Content-Type') or 'application/octet-stream'
        if '.m3u8' in urllib.parse.urlparse(url).path or 'mpegurl' in ctype.lower():
            txt=r.read().decode('utf-8','replace')
            return PlainTextResponse(_tv_rewrite_playlist(cid,url,txt),media_type='application/vnd.apple.mpegurl')
    except Exception as e: raise HTTPException(502,f"upstream segment error: {e}")
    return StreamingResponse(r,media_type=ctype)

@app.get("/tv", response_class=HTMLResponse)
def tv_page_public(request: Request):
    _tv_guard(request)
    return HTMLResponse(Path('/app/static/tv.html').read_text())



# ================= ROUTES: SECURITY ENGINES =================
ENGINES_DB = DATA_DIR / "security_engines.json"

def _engines_default():
    return {"waf":"coraza","crowdsec":{"enabled":True,"mode":"detect"}}

def load_engines():
    if ENGINES_DB.exists():
        try: return json.loads(ENGINES_DB.read_text())
        except Exception: pass
    return _engines_default()

def save_engines(cfg):
    cfg["waf"] = "coraza"  # open-appsec skipped for now
    cfg["updated"] = datetime.now(timezone.utc).isoformat()
    ENGINES_DB.write_text(json.dumps(cfg, indent=2)); os.chmod(ENGINES_DB,0o600)

def _docker_status(name):
    try:
        r=subprocess.run(["docker","inspect","-f","{{.State.Status}}",name],capture_output=True,text=True,timeout=8)
        return r.stdout.strip() if r.returncode==0 else "not_installed"
    except Exception as e: return "error: "+str(e)

def _crowdsec_status():
    base={"container":_docker_status("ts-crowdsec"),"bouncer":_docker_status("crowdsec-firewall-bouncer")}
    try:
        r=subprocess.run(["systemctl","is-active","crowdsec-firewall-bouncer"],capture_output=True,text=True,timeout=8)
        base["bouncer_service"]=(r.stdout or r.stderr).strip() or "unknown"
    except Exception as e:
        base["bouncer_service"]="error: "+str(e)
    try:
        r=subprocess.run(["docker","exec","ts-crowdsec","cscli","metrics"],capture_output=True,text=True,timeout=15)
        base["metrics"]=(r.stdout or r.stderr).strip()
    except Exception as e:
        base["metrics"]="error: "+str(e)
    return base

@app.get("/api/security-engines")
def api_security_engines(email: str = Depends(require_auth)):
    cfg=load_engines()
    return {"config":cfg,"status":{"coraza":waf_status(),"crowdsec":_crowdsec_status()}}

@app.post("/api/security-engines")
def api_security_engines_set(email: str = Depends(require_auth), crowdsec_enabled: str = Form("false"), crowdsec_mode: str = Form("detect")):
    if crowdsec_mode not in ("detect","block"):
        crowdsec_mode="detect"
    enabled = crowdsec_enabled == "true"
    cfg=load_engines(); cfg["waf"]="coraza"; cfg["crowdsec"]={"enabled": enabled, "mode": crowdsec_mode}
    save_engines(cfg)
    out=[]
    if enabled:
        cmds = [
            ["docker","compose","--profile","crowdsec","up","-d","crowdsec"],
        ]
    else:
        cmds = [
            ["docker","stop","ts-crowdsec"],
        ]
    for cmd in cmds:
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
            out.append({"cmd":" ".join(cmd),"code":r.returncode,"stdout":r.stdout[-400:],"stderr":r.stderr[-400:]})
        except Exception as e:
            out.append({"cmd":" ".join(cmd),"error":str(e)})
    return {"status":"ok","config":cfg,"note":"CrowdSec auto-managed from dashboard.","results":out}

@app.post("/api/security-engines/crowdsec/reload")
def api_security_engines_reload(email: str = Depends(require_auth)):
    out=[]
    for cmd in (["docker","compose","--profile","crowdsec","up","-d","crowdsec"],["systemctl","restart","crowdsec-firewall-bouncer"]):
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
            out.append({"cmd":" ".join(cmd),"code":r.returncode,"stdout":r.stdout[-400:],"stderr":r.stderr[-400:]})
        except Exception as e:
            out.append({"cmd":" ".join(cmd),"error":str(e)})
    return {"status":"ok","results":out}
