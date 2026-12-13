-- Skema database Cloudflare D1 untuk Sistem Pembuatan Jadwal Kapal.
-- Sama dengan skema SQLite lokal, ditambah tabel rate_limits untuk keamanan login
-- yang tetap berlaku di banyak instance Worker sekaligus.

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  username_key TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('SUPERADMIN', 'USER')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  expires_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

-- Hanya boleh ada satu akun SUPERADMIN.
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_single_superadmin
  ON users (role) WHERE role = 'SUPERADMIN';

CREATE TABLE IF NOT EXISTS sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

-- Kode aktivitas login: acak 5 digit, sekali pakai, dan kedaluwarsa.
CREATE TABLE IF NOT EXISTS login_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_login_codes_expires ON login_codes (expires_at);

-- Pengaturan pribadi setiap akun (contoh: nama perusahaan pada dokumen).
CREATE TABLE IF NOT EXISTS user_settings (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  PRIMARY KEY (user_id, key)
);

-- Daftar nama kapal milik setiap akun USER (diatur oleh SUPERADMIN).
CREATE TABLE IF NOT EXISTS user_ships (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_user_ships_user ON user_ships (user_id, sort_order, id);

-- Rute dan jam keberangkatan milik setiap akun.
CREATE TABLE IF NOT EXISTS user_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  time TEXT NOT NULL,
  route TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_user_routes_user ON user_routes (user_id, sort_order, id);

-- Gambar milik setiap akun (logo atas, logo tengah, foto kapal) disimpan permanen.
CREATE TABLE IF NOT EXISTS user_media (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('logo', 'midLogo', 'photo')),
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, kind)
);

-- Penghitung percobaan login / permintaan kode aktivitas per alamat IP.
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits (reset_at);
