/*
 * Akses database Cloudflare D1.
 * D1 adalah SQLite versi online, jadi skema dan query tetap sama dengan
 * backend/database.js; bedanya semua operasi bersifat async (menunggu jaringan).
 */
import { hashPassword } from './security.js';

export const DAY_MS = 24 * 60 * 60 * 1000;

export function createDatabase(d1, config) {
  function statement(sql, args) {
    const prepared = d1.prepare(sql);
    return args.length ? prepared.bind(...args) : prepared;
  }

  async function first(sql, ...args) {
    return statement(sql, args).first();
  }

  async function all(sql, ...args) {
    const result = await statement(sql, args).all();
    return result.results || [];
  }

  async function run(sql, ...args) {
    return statement(sql, args).run();
  }

  async function findUserById(id) {
    return (await first('SELECT * FROM users WHERE id = ?', Number(id))) || null;
  }

  async function findUserByUsername(username) {
    const key = String(username || '').trim().toLowerCase();
    return (await first('SELECT * FROM users WHERE username_key = ?', key)) || null;
  }

  async function setExpiry(id, expiresAt) {
    await run('UPDATE users SET expires_at = ?, updated_at = ? WHERE id = ?', Number(expiresAt), Date.now(), Number(id));
    return findUserById(id);
  }

  async function setEnabled(id, enabled) {
    await run('UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?', enabled ? 1 : 0, Date.now(), Number(id));
    return findUserById(id);
  }

  async function setPasswordHash(id, passwordHash) {
    await run('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?', passwordHash, Date.now(), Number(id));
    return findUserById(id);
  }

  /* Akun SUPERADMIN dibuat otomatis sekali; tidak pernah ada duplikat. */
  async function seedSuperadmin() {
    const row = await first("SELECT COUNT(*) AS total FROM users WHERE role = 'SUPERADMIN'");
    if (Number(row.total) > 0) return false;
    if (!config.superadminPassword) {
      console.warn('SUPERADMIN_PASSWORD belum diatur; akun SUPERADMIN tidak dibuat otomatis.');
      return false;
    }
    const now = Date.now();
    await run(
      `INSERT INTO users (username, username_key, name, password_hash, role, enabled, expires_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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

  return {
    findUserById,
    findUserByUsername,

    async listUsers() {
      return all("SELECT * FROM users WHERE role = 'USER' ORDER BY created_at DESC, id DESC");
    },

    /* Semua daftar kapal sekaligus, dikelompokkan per ID user (menghindari N+1 query). */
    async getAllShipsByUser() {
      const rows = await all('SELECT user_id, name FROM user_ships ORDER BY user_id, sort_order, id');
      const map = new Map();
      for (const row of rows) {
        const id = Number(row.user_id);
        if (!map.has(id)) map.set(id, []);
        map.get(id).push(row.name);
      }
      return map;
    },

    async createUser({ username, name, passwordHash, ships, unlimited }) {
      const now = Date.now();
      /* UPDATE: akun UNLIMITED tidak memiliki tanggal kedaluwarsa. */
      const expiresAt = unlimited ? null : now + config.userDurationDays * DAY_MS;
      const usernameKey = String(username).toLowerCase();
      const list = Array.isArray(ships) ? ships : [];

      /* Satu batch = satu transaksi. Kapal diambil dari akun yang baru dibuat. */
      const statements = [
        d1
          .prepare(
            `INSERT INTO users (username, username_key, name, password_hash, role, enabled, expires_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(username, usernameKey, name, passwordHash, 'USER', 1, expiresAt, now, now)
      ];
      list.forEach((ship, index) => {
        statements.push(
          d1
            .prepare(
              `INSERT INTO user_ships (user_id, name, sort_order)
               SELECT id, ?, ? FROM users WHERE username_key = ?`
            )
            .bind(String(ship), index, usernameKey)
        );
      });

      await d1.batch(statements);
      return findUserByUsername(username);
    },

    setExpiry,
    setEnabled,
    setPasswordHash,

    async deleteUser(id) {
      await run('DELETE FROM users WHERE id = ?', Number(id));
    },

    async createSession(tokenHash, userId, expiresAt) {
      await run(
        'INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)',
        tokenHash,
        Number(userId),
        Date.now(),
        Number(expiresAt)
      );
    },

    async findSession(tokenHash) {
      return (await first('SELECT * FROM sessions WHERE token_hash = ?', String(tokenHash))) || null;
    },

    async deleteSession(tokenHash) {
      await run('DELETE FROM sessions WHERE token_hash = ?', String(tokenHash));
    },

    async deleteUserSessions(userId) {
      await run('DELETE FROM sessions WHERE user_id = ?', Number(userId));
    },

    async purgeExpiredSessions() {
      await run('DELETE FROM sessions WHERE expires_at <= ?', Date.now());
    },

    async createLoginCode(id, codeHash, expiresAt) {
      await run(
        'INSERT INTO login_codes (id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?)',
        String(id),
        String(codeHash),
        Date.now(),
        Number(expiresAt)
      );
    },

    async findLoginCode(id) {
      return (await first('SELECT * FROM login_codes WHERE id = ?', String(id))) || null;
    },

    async consumeLoginCode(id) {
      const result = await run(
        'UPDATE login_codes SET used_at = ? WHERE id = ? AND used_at IS NULL',
        Date.now(),
        String(id)
      );
      return Number(result.meta.changes) > 0;
    },

    async purgeLoginCodes() {
      await run('DELETE FROM login_codes WHERE expires_at <= ? OR used_at IS NOT NULL', Date.now());
    },

    async getUserSetting(userId, key) {
      const row = await first(
        'SELECT value FROM user_settings WHERE user_id = ? AND key = ?',
        Number(userId),
        String(key)
      );
      return row ? row.value : null;
    },

    async setUserSetting(userId, key, value) {
      await run(
        `INSERT INTO user_settings (user_id, key, value) VALUES (?, ?, ?)
         ON CONFLICT(user_id, key) DO UPDATE SET value = excluded.value`,
        Number(userId),
        String(key),
        String(value)
      );
    },

    async getUserShips(userId) {
      const rows = await all('SELECT name FROM user_ships WHERE user_id = ? ORDER BY sort_order, id', Number(userId));
      return rows.map((row) => row.name);
    },

    async setUserShips(userId, ships) {
      const id = Number(userId);
      const list = Array.isArray(ships) ? ships : [];
      const statements = [d1.prepare('DELETE FROM user_ships WHERE user_id = ?').bind(id)];
      list.forEach((name, index) => {
        statements.push(
          d1.prepare('INSERT INTO user_ships (user_id, name, sort_order) VALUES (?, ?, ?)').bind(id, String(name), index)
        );
      });
      await d1.batch(statements);
    },

    async getUserRoutes(userId) {
      const rows = await all(
        'SELECT id, time, route FROM user_routes WHERE user_id = ? ORDER BY sort_order, id',
        Number(userId)
      );
      return rows.map((row) => ({ id: Number(row.id), time: row.time, route: row.route }));
    },

    async setUserRoutes(userId, routes) {
      const id = Number(userId);
      const list = Array.isArray(routes) ? routes : [];
      const statements = [d1.prepare('DELETE FROM user_routes WHERE user_id = ?').bind(id)];
      list.forEach((item, index) => {
        statements.push(
          d1
            .prepare('INSERT INTO user_routes (user_id, time, route, sort_order) VALUES (?, ?, ?, ?)')
            .bind(id, String(item.time), String(item.route), index)
        );
      });
      await d1.batch(statements);
    },

    async getUserMedia(userId) {
      const media = { logo: '', midLogo: '', photo: '' };
      const rows = await all('SELECT kind, data FROM user_media WHERE user_id = ?', Number(userId));
      for (const row of rows) {
        if (Object.prototype.hasOwnProperty.call(media, row.kind)) media[row.kind] = row.data;
      }
      return media;
    },

    async setUserMedia(userId, kind, data) {
      await run(
        `INSERT INTO user_media (user_id, kind, data, updated_at) VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id, kind) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
        Number(userId),
        String(kind),
        String(data),
        Date.now()
      );
    },

    async deleteUserMedia(userId, kind) {
      await run('DELETE FROM user_media WHERE user_id = ? AND kind = ?', Number(userId), String(kind));
    },

    /* ---------- Rate limit (dipakai bersama semua instance Worker) ---------- */

    async getRateLimit(bucket) {
      return (await first('SELECT count, reset_at FROM rate_limits WHERE bucket = ?', String(bucket))) || null;
    },

    async setRateLimit(bucket, count, resetAt) {
      await run(
        `INSERT INTO rate_limits (bucket, count, reset_at) VALUES (?, ?, ?)
         ON CONFLICT(bucket) DO UPDATE SET count = excluded.count, reset_at = excluded.reset_at`,
        String(bucket),
        Number(count),
        Number(resetAt)
      );
    },

    async incrementRateLimit(bucket) {
      await run('UPDATE rate_limits SET count = count + 1 WHERE bucket = ?', String(bucket));
    },

    async deleteRateLimit(bucket) {
      await run('DELETE FROM rate_limits WHERE bucket = ?', String(bucket));
    },

    async purgeRateLimits() {
      await run('DELETE FROM rate_limits WHERE reset_at <= ?', Date.now());
    },

    seedSuperadmin
  };
}
