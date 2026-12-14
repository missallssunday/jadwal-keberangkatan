'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { hashPassword } = require('./security');

const DAY_MS = 24 * 60 * 60 * 1000;

const SCHEMA = `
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

  /* Hanya boleh ada satu akun SUPERADMIN. */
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

  /* Kode aktivitas login: acak 5 digit, sekali pakai, dan kedaluwarsa. */
  CREATE TABLE IF NOT EXISTS login_codes (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
  );

  CREATE INDEX IF NOT EXISTS idx_login_codes_expires ON login_codes (expires_at);

  /* Pengaturan pribadi setiap akun (contoh: nama perusahaan pada dokumen). */
  CREATE TABLE IF NOT EXISTS user_settings (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (user_id, key)
  );

  /* Daftar nama kapal milik setiap akun USER (diatur oleh SUPERADMIN). */
  CREATE TABLE IF NOT EXISTS user_ships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE INDEX IF NOT EXISTS idx_user_ships_user ON user_ships (user_id, sort_order, id);

  /* Rute dan jam keberangkatan milik setiap akun. */
  CREATE TABLE IF NOT EXISTS user_routes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    time TEXT NOT NULL,
    route TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE INDEX IF NOT EXISTS idx_user_routes_user ON user_routes (user_id, sort_order, id);

  /* Gambar milik setiap akun (logo atas, logo tengah, foto kapal) disimpan permanen. */
  CREATE TABLE IF NOT EXISTS user_media (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('logo', 'midLogo', 'photo')),
    data TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, kind)
  );
`;

function createDatabase(config) {
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });

  const db = new DatabaseSync(config.dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec(SCHEMA);

  const statements = {
    countSuperadmins: db.prepare("SELECT COUNT(*) AS total FROM users WHERE role = 'SUPERADMIN'"),
    findByUsername: db.prepare('SELECT * FROM users WHERE username_key = ?'),
    findById: db.prepare('SELECT * FROM users WHERE id = ?'),
    listUsers: db.prepare("SELECT * FROM users WHERE role = 'USER' ORDER BY created_at DESC, id DESC"),
    insertUser: db.prepare(`
      INSERT INTO users (username, username_key, name, password_hash, role, enabled, expires_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `),
    updateExpiry: db.prepare('UPDATE users SET expires_at = ?, updated_at = ? WHERE id = ?'),
    updateEnabled: db.prepare('UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?'),
    updatePassword: db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?'),
    deleteUser: db.prepare('DELETE FROM users WHERE id = ?'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)'),
    findSession: db.prepare('SELECT * FROM sessions WHERE token_hash = ?'),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    deleteUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
    deleteExpiredSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
    insertLoginCode: db.prepare(
      'INSERT INTO login_codes (id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?)'
    ),
    findLoginCode: db.prepare('SELECT * FROM login_codes WHERE id = ?'),
    consumeLoginCode: db.prepare('UPDATE login_codes SET used_at = ? WHERE id = ? AND used_at IS NULL'),
    deleteOldLoginCodes: db.prepare('DELETE FROM login_codes WHERE expires_at <= ? OR used_at IS NOT NULL'),
    getUserSetting: db.prepare('SELECT value FROM user_settings WHERE user_id = ? AND key = ?'),
    setUserSetting: db.prepare(`
      INSERT INTO user_settings (user_id, key, value) VALUES (?, ?, ?)
      ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value
    `),
    listUserShips: db.prepare('SELECT name FROM user_ships WHERE user_id = ? ORDER BY sort_order, id'),
    deleteUserShips: db.prepare('DELETE FROM user_ships WHERE user_id = ?'),
    insertUserShip: db.prepare('INSERT INTO user_ships (user_id, name, sort_order) VALUES (?, ?, ?)'),
    listUserRoutes: db.prepare('SELECT id, time, route FROM user_routes WHERE user_id = ? ORDER BY sort_order, id'),
    deleteUserRoutes: db.prepare('DELETE FROM user_routes WHERE user_id = ?'),
    insertUserRoute: db.prepare('INSERT INTO user_routes (user_id, time, route, sort_order) VALUES (?, ?, ?, ?)'),
    listUserMedia: db.prepare('SELECT kind, data FROM user_media WHERE user_id = ?'),
    setUserMediaItem: db.prepare(`
      INSERT INTO user_media (user_id, kind, data, updated_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(user_id, kind) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at
    `),
    deleteUserMediaItem: db.prepare('DELETE FROM user_media WHERE user_id = ? AND kind = ?')
  };

  function getUserShips(userId) {
    return statements.listUserShips.all(Number(userId)).map((row) => row.name);
  }

  function insertUserShips(userId, ships) {
    const id = Number(userId);
    const list = Array.isArray(ships) ? ships : [];
    list.forEach((name, index) => {
      statements.insertUserShip.run(id, String(name), index);
    });
  }

  function setUserShips(userId, ships) {
    db.exec('BEGIN');
    try {
      statements.deleteUserShips.run(Number(userId));
      insertUserShips(userId, ships);
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function getUserRoutes(userId) {
    return statements.listUserRoutes.all(Number(userId)).map((row) => ({
      id: Number(row.id),
      time: row.time,
      route: row.route
    }));
  }

  function setUserRoutes(userId, routes) {
    db.exec('BEGIN');
    try {
      statements.deleteUserRoutes.run(Number(userId));
      const list = Array.isArray(routes) ? routes : [];
      list.forEach((item, index) => {
        statements.insertUserRoute.run(Number(userId), String(item.time), String(item.route), index);
      });
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }

  function getUserMedia(userId) {
    const media = { logo: '', midLogo: '', photo: '' };
    statements.listUserMedia.all(Number(userId)).forEach((row) => {
      if (Object.prototype.hasOwnProperty.call(media, row.kind)) media[row.kind] = row.data;
    });
    return media;
  }

  function setUserMedia(userId, kind, data) {
    statements.setUserMediaItem.run(Number(userId), String(kind), String(data), Date.now());
  }

  function deleteUserMedia(userId, kind) {
    statements.deleteUserMediaItem.run(Number(userId), String(kind));
  }

  function findUserById(id) {
    return statements.findById.get(Number(id)) || null;
  }

  function findUserByUsername(username) {
    return statements.findByUsername.get(String(username || '').trim().toLowerCase()) || null;
  }

  /* Akun SUPERADMIN dibuat otomatis sekali; tidak pernah ada duplikat. */
  function seedSuperadmin() {
    const { total } = statements.countSuperadmins.get();
    if (Number(total) > 0) return false;
    const now = Date.now();
    statements.insertUser.run(
      config.superadminUsername,
      config.superadminUsername.toLowerCase(),
      config.superadminName,
      hashPassword(config.superadminPassword),
      'SUPERADMIN',
      1,
      null,
      now,
      now
    );
    return true;
  }

  seedSuperadmin();

  return {
    findUserById,
    findUserByUsername,
    listUsers() {
      return statements.listUsers.all();
    },
    createUser({ username, name, passwordHash, ships, unlimited }) {
      const now = Date.now();
      /* UPDATE: akun UNLIMITED tidak memiliki tanggal kedaluwarsa. */
      const expiresAt = unlimited ? null : now + config.userDurationDays * DAY_MS;
      db.exec('BEGIN');
      try {
        const info = statements.insertUser.run(
          username,
          username.toLowerCase(),
          name,
          passwordHash,
          'USER',
          1,
          expiresAt,
          now,
          now
        );
        const id = Number(info.lastInsertRowid);
        insertUserShips(id, ships);
        db.exec('COMMIT');
        return findUserById(id);
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    setExpiry(id, expiresAt) {
      statements.updateExpiry.run(Number(expiresAt), Date.now(), Number(id));
      return findUserById(id);
    },
    setEnabled(id, enabled) {
      statements.updateEnabled.run(enabled ? 1 : 0, Date.now(), Number(id));
      return findUserById(id);
    },
    setPasswordHash(id, passwordHash) {
      statements.updatePassword.run(passwordHash, Date.now(), Number(id));
      return findUserById(id);
    },
    deleteUser(id) {
      statements.deleteUser.run(Number(id));
    },
    createSession(tokenHash, userId, expiresAt) {
      statements.insertSession.run(tokenHash, Number(userId), Date.now(), Number(expiresAt));
    },
    findSession(tokenHash) {
      return statements.findSession.get(String(tokenHash)) || null;
    },
    deleteSession(tokenHash) {
      statements.deleteSession.run(String(tokenHash));
    },
    deleteUserSessions(userId) {
      statements.deleteUserSessions.run(Number(userId));
    },
    purgeExpiredSessions() {
      statements.deleteExpiredSessions.run(Date.now());
    },
    createLoginCode(id, codeHash, expiresAt) {
      statements.insertLoginCode.run(String(id), String(codeHash), Date.now(), Number(expiresAt));
    },
    findLoginCode(id) {
      return statements.findLoginCode.get(String(id)) || null;
    },
    consumeLoginCode(id) {
      const info = statements.consumeLoginCode.run(Date.now(), String(id));
      return info.changes > 0;
    },
    purgeLoginCodes() {
      statements.deleteOldLoginCodes.run(Date.now());
    },
    getUserSetting(userId, key) {
      const row = statements.getUserSetting.get(Number(userId), String(key));
      return row ? row.value : null;
    },
    setUserSetting(userId, key, value) {
      statements.setUserSetting.run(Number(userId), String(key), String(value));
    },
    getUserShips,
    setUserShips,
    getUserRoutes,
    setUserRoutes,
    getUserMedia,
    setUserMedia,
    deleteUserMedia,
    close() {
      db.close();
    }
  };
}

module.exports = { createDatabase, DAY_MS };
