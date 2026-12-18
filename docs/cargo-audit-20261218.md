# Cargo Audit Backend Rust — 18 Desember 2026

Gerbang cutover TurboShield: audit RustSec formal atas
`dashboard-rs/Cargo.lock` dengan `cargo-audit 0.23.0`.

## Temuan awal

- **1 vulnerability**: `libsqlite3-sys 0.30.1` (via `rusqlite 0.32.1`,
  bundled) — RUSTSEC-2026-0459, C SQLite CVE-2026-119375, severity
  6.8 (medium). Solusi: `libsqlite3-sys >= 0.39.0`.
- **1 warning**: `chrono 0.4.46` unmaintained (RUSTSEC-2026-0543),
  tidak ada fixed upgrade. Belum ditangani; migrasi ke crate `time`
  menyusul bila diputuskan.

## Perbaikan

- `rusqlite` 0.32.1 → **0.41.1** (versi minimal yang membawa
  `libsqlite3-sys` **0.39.1** ≥ 0.39.0; `Cargo.toml` minta `0.41`,
  fitur `bundled` tetap).
- Dependensi turunan ikut naik seperlunya (hashbrown, hashlink,
  foldhash, rsqlite-vfs, sqlite-wasm-rs). Tidak ada perubahan kode:
  API rusqlite yang dipakai tidak berubah.
- Audit ulang: **0 vulnerability**, 195 crate dependencies, tersisa
  1 warning chrono di atas.

## Uji ulang

- `cargo test` 31/31 PASS, clippy tanpa warning keamanan baru
  (4 warning gaya lama).
- Matriks HTTP lokal + preview host 84 port 8182: lihat laporan
  pengerjaan 18 Des 2026 (health/heartbeat, security header, login
  CSRF, overview, threats, endpoint Aliases/Analitik).
