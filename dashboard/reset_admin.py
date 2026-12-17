#!/usr/bin/env python3
"""Reset password admin TurboShield dari host (P0.4 — jalur utama).

Pemakaian di host deployment:
    docker exec -it ts-dashboard python3 /app/reset_admin.py
    docker exec -it ts-dashboard python3 /app/reset_admin.py email@baru.id

Password baru digenerate acak dan ditampilkan SEKALI di terminal.
Semua sesi login dicabut. Email lama dipertahankan bila argumen kosong.
"""
import hashlib
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path(os.environ.get("TS_DATA_DIR", "/app/data"))
CRED_FILE = DATA_DIR / "admin.json"
SESS_FILE = DATA_DIR / "sessions.json"
AUDIT_FILE = DATA_DIR / "admin_audit.log"


def main() -> int:
    email = sys.argv[1].strip() if len(sys.argv) > 1 else ""
    old = {}
    if CRED_FILE.exists():
        try:
            old = json.loads(CRED_FILE.read_text())
        except Exception:
            old = {}
    email = email or old.get("email", "")
    if "@" not in email or "." not in email:
        print("Email tidak valid. Berikan sebagai argumen: reset_admin.py email@domain.id")
        return 2
    password = secrets.token_urlsafe(16)
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 200_000).hex()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CRED_FILE.write_text(json.dumps({
        "email": email, "salt": salt, "hash": digest,
        "created": datetime.now(timezone.utc).isoformat(),
        "reset_via": "cli",
    }))
    os.chmod(CRED_FILE, 0o600)
    if SESS_FILE.exists():
        SESS_FILE.write_text("{}")
        os.chmod(SESS_FILE, 0o600)
    try:
        with open(AUDIT_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "ts": datetime.now(timezone.utc).isoformat(),
                "action": "password_reset_cli", "ip": "host-cli",
                "email": email, "detail": "semua sesi dicabut"}) + "\n")
        os.chmod(AUDIT_FILE, 0o600)
    except Exception:
        pass
    print("Password admin TurboShield berhasil di-reset.")
    print(f"Email:    {email}")
    print(f"Password: {password}")
    print("Simpan sekarang — hanya ditampilkan sekali. Semua sesi lama dicabut.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
