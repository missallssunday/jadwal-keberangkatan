'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const config = require('./config');
const { createDatabase, DAY_MS } = require('./database');
const {
  hashPassword,
  verifyPassword,
  randomToken,
  randomFiveDigitCode,
  sha256,
  safeEqualText,
  parseCookies,
  validateUsername,
  validateName,
  validatePassword
} = require('./security');

/* Folder frontend berisi seluruh file statis yang disajikan ke browser. */
const ROOT = path.resolve(__dirname, '..', 'frontend');
const SESSION_COOKIE = 'lidoma_session';
const SESSION_MS = config.sessionHours * 60 * 60 * 1000;
const MAX_BODY_BYTES = 8 * 1024 * 1024;
const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 8;
const LOGIN_CODE_TTL_MS = 10 * 60 * 1000;
const LOGIN_CODE_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_CODE_MAX_REQUESTS = 60;
const EXPIRED_MESSAGE =
  'MASA AKTIF AKUN ANDA TELAH HABIS. SILAKAN HUBUNGI SUPERADMIN UNTUK PERPANJANGAN MASA AKTIF.';
const DISABLED_MESSAGE = 'Akun Anda dinonaktifkan. Hubungi SUPERADMIN.';
const COMPANY_NAME_KEY = 'company_name';
const COMPANY_NAME_MAX = 120;
/* UPDATE: CHANDRA SPECIAL ACCOUNT - nama perusahaan multi-baris & WhatsApp kedua. */
const COMPANY_NAME_MAX_CHANDRA = 300;
const COMPANY_WHATSAPP_KEY = 'company_whatsapp';
const COMPANY_WHATSAPP_MAX = 24;
const COMPANY_WHATSAPP2_KEY = 'company_whatsapp_2';
const COMPANY_WHATSAPP_MAX_CHANDRA = 60;
const COMPANY_INSTAGRAM_KEY = 'company_instagram';
const COMPANY_INSTAGRAM_MAX = 40;
const SHIP_NAME_MAX = 60;
const SHIP_LIST_MAX = 100;
const ROUTE_NAME_MAX = 70;
const ROUTE_LIST_MAX = 100;
const MEDIA_KINDS = new Set(['logo', 'midLogo', 'photo']);
const MEDIA_DATA_MAX = 3000000;
const MEDIA_DATA_PATTERN = /^data:image\/(png|jpe?g|webp|svg\+xml);base64,[a-z0-9+/=]+$/i;

const db = createDatabase(config);

/* Hash dummy agar waktu verifikasi tetap sama saat username tidak ditemukan. */
const DUMMY_HASH = hashPassword('kata-sandi-tidak-valid');

const loginAttempts = new Map();
const codeRequests = new Map();

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.pdf': 'application/pdf',
  '.txt': 'text/plain; charset=utf-8'
};

/* ---------- Utilitas HTTP ---------- */

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; " +
      "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; " +
      "base-uri 'self'; frame-ancestors 'none'"
  );
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function isSecureRequest(req) {
  if (req.socket.encrypted) return true;
  return config.trustProxy && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

function setSessionCookie(req, res, token) {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(SESSION_MS / 1000)}${secure}`
  );
}

function clearSessionCookie(req, res) {
  const secure = isSecureRequest(req) ? '; Secure' : '';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`);
}

function requireTrustedOrigin(req, res) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    if (new URL(origin).host === req.headers.host) return true;
  } catch (error) {
    /* jatuh ke penolakan di bawah */
  }
  sendJson(res, 403, { message: 'Asal permintaan tidak valid.' });
  return false;
}

function requireJsonRequest(req, res) {
  if (!requireTrustedOrigin(req, res)) return false;
  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    sendJson(res, 415, { message: 'Permintaan harus menggunakan format JSON.' });
    return false;
  }
  return true;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(httpError(413, 'Data yang dikirim terlalu besar.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' ? parsed : {});
      } catch (error) {
        reject(httpError(400, 'Format data tidak valid.'));
      }
    });
    req.on('error', reject);
  });
}

function drainBody(req) {
  req.resume();
}

/* ---------- Rate limit login ---------- */

function clientIp(req) {
  return req.socket.remoteAddress || 'unknown';
}

function checkLoginRate(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    loginAttempts.set(ip, { count: 0, resetAt: now + LOGIN_WINDOW_MS });
    return { allowed: true };
  }
  if (entry.count >= LOGIN_MAX_ATTEMPTS) {
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
  }
  return { allowed: true };
}

function registerLoginFailure(ip) {
  const entry = loginAttempts.get(ip);
  if (entry) entry.count += 1;
}

function clearLoginFailures(ip) {
  loginAttempts.delete(ip);
}

/* Batasi permintaan kode aktivitas agar tidak membanjiri database. */
function checkCodeRequestRate(ip) {
  const now = Date.now();
  const entry = codeRequests.get(ip);
  if (!entry || entry.resetAt <= now) {
    codeRequests.set(ip, { count: 1, resetAt: now + LOGIN_CODE_WINDOW_MS });
    return true;
  }
  if (entry.count >= LOGIN_CODE_MAX_REQUESTS) return false;
  entry.count += 1;
  return true;
}

/* ---------- Autentikasi ---------- */

function publicUser(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    username: row.username,
    name: row.name,
    role: row.role,
    enabled: Boolean(row.enabled),
    expiresAt: row.expires_at === null ? null : Number(row.expires_at),
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
    ships: row.role === 'USER' ? db.getUserShips(row.id) : []
  };
}

/* UPDATE: CHANDRA SPECIAL ACCOUNT - akun USER khusus, bukan SUPERADMIN. */
function isChandraAccount(user) {
  return String((user && user.username) || '').trim().toUpperCase() === 'CHANDRA';
}

/* Membersihkan daftar nama kapal: trim, buang kosong, dan hilangkan duplikat. */
function parseShipNames(value) {
  if (value === undefined) return { ships: [] };
  if (!Array.isArray(value)) return { error: 'Daftar nama kapal tidak valid.' };

  const ships = [];
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string') return { error: 'Setiap nama kapal harus berupa teks.' };
    const name = item.replace(/\s+/g, ' ').trim();
    if (!name) continue;
    if (name.length > SHIP_NAME_MAX) {
      return { error: `Nama kapal maksimal ${SHIP_NAME_MAX} karakter.` };
    }
    const key = name.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    ships.push(name);
    if (ships.length > SHIP_LIST_MAX) {
      return { error: `Maksimal ${SHIP_LIST_MAX} nama kapal untuk setiap akun.` };
    }
  }
  return { ships };
}

function authenticate(req) {
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE];
  if (!token || token.length > 128) {
    return { error: { status: 401, message: 'Silakan login terlebih dahulu.' } };
  }
  const tokenHash = sha256(token);
  const session = db.findSession(tokenHash);
  if (!session) {
    return { error: { status: 401, message: 'Sesi tidak ditemukan. Silakan login kembali.' } };
  }
  if (Number(session.expires_at) <= Date.now()) {
    db.deleteSession(tokenHash);
    return { error: { status: 401, message: 'Sesi telah berakhir. Silakan login kembali.' } };
  }
  const user = db.findUserById(session.user_id);
  if (!user) {
    db.deleteSession(tokenHash);
    return { error: { status: 401, message: 'Akun tidak ditemukan. Silakan login kembali.' } };
  }
  if (user.role === 'USER') {
    if (!user.enabled) {
      db.deleteUserSessions(user.id);
      return {
        error: { status: 401, message: DISABLED_MESSAGE, code: 'ACCOUNT_DISABLED' }
      };
    }
    /* UPDATE: expires_at null berarti akun UNLIMITED (tanpa kedaluwarsa). */
    if (user.expires_at !== null && user.expires_at !== undefined && Number(user.expires_at) <= Date.now()) {
      db.deleteUserSessions(user.id);
      return {
        error: { status: 401, message: EXPIRED_MESSAGE, code: 'ACCOUNT_EXPIRED' }
      };
    }
  }
  return { user, tokenHash };
}

/* Jam rute disimpan seragam sebagai HH:MM. */
function normalizeRouteTime(value) {
  const match = /^(\d{1,2})[:.](\d{2})$/.exec(String(value || '').trim());
  if (!match) return null;
  const hours = Number(match[1]);
  const minutes = Number(match[2]);
  if (!Number.isInteger(hours) || hours < 0 || hours > 23) return null;
  if (!Number.isInteger(minutes) || minutes < 0 || minutes > 59) return null;
  return `${String(hours).padStart(2, '0')}:${match[2]}`;
}

function parseRoutes(value) {
  if (!Array.isArray(value)) return { error: 'Daftar rute tidak valid.' };
  if (value.length > ROUTE_LIST_MAX) return { error: `Maksimal ${ROUTE_LIST_MAX} rute.` };

  const routes = [];
  for (const item of value) {
    if (!item || typeof item !== 'object') return { error: 'Setiap rute harus berupa objek.' };
    const time = normalizeRouteTime(item.time);
    if (!time) return { error: 'Jam keberangkatan tidak valid. Gunakan format HH:MM.' };
    const route = typeof item.route === 'string' ? item.route.replace(/\s+/g, ' ').trim() : '';
    if (!route) return { error: 'Nama rute wajib diisi.' };
    if (route.length > ROUTE_NAME_MAX) {
      return { error: `Nama rute maksimal ${ROUTE_NAME_MAX} karakter.` };
    }
    routes.push({ time, route });
  }
  return { routes };
}

/* Gambar dikirim sebagai data URL dan disimpan sebagai teks di database. */
function parseMediaData(value) {
  if (typeof value !== 'string') return { error: 'Data gambar tidak valid.' };
  const data = value.trim();
  if (!data) return { data: '' };
  if (data.length > MEDIA_DATA_MAX) {
    return { error: 'Ukuran gambar terlalu besar. Maksimal sekitar 2 MB.' };
  }
  if (!MEDIA_DATA_PATTERN.test(data)) {
    return { error: 'Format gambar tidak didukung. Gunakan PNG, JPG, WEBP, atau SVG.' };
  }
  return { data };
}

/* ---------- Handler autentikasi ---------- */

/* Membuat kode aktivitas acak 5 digit yang hanya berlaku sekali pakai. */
function handleActivityCode(req, res) {
  if (!requireTrustedOrigin(req, res)) return;
  drainBody(req);

  const ip = clientIp(req);
  if (!checkCodeRequestRate(ip)) {
    sendJson(res, 429, {
      message: 'Terlalu banyak permintaan kode aktivitas. Coba lagi beberapa saat lagi.',
      code: 'RATE_LIMITED'
    });
    return;
  }

  db.purgeLoginCodes();
  const id = randomToken();
  const code = randomFiveDigitCode();
  const expiresAt = Date.now() + LOGIN_CODE_TTL_MS;
  db.createLoginCode(id, sha256(`${id}:${code}`), expiresAt);
  sendJson(res, 200, { id, code, expiresAt, serverNow: Date.now() });
}

async function handleLogin(req, res) {
  if (!requireJsonRequest(req, res)) return;

  const ip = clientIp(req);
  const rate = checkLoginRate(ip);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfter));
    sendJson(res, 429, {
      message: `Terlalu banyak percobaan login. Coba lagi dalam ${Math.ceil(rate.retryAfter / 60)} menit.`,
      code: 'RATE_LIMITED'
    });
    return;
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const activityCode = typeof body.activityCode === 'string' ? body.activityCode.trim() : '';
  const activityCodeId = typeof body.activityCodeId === 'string' ? body.activityCodeId.trim() : '';

  if (!username || !password || !activityCode || !activityCodeId) {
    registerLoginFailure(ip);
    sendJson(res, 400, {
      message: 'Nama pengguna, kata sandi, dan kode aktivitas wajib diisi.',
      code: 'VALIDATION'
    });
    return;
  }
  if (username.length > 32 || password.length > 128 || activityCode.length > 16 || activityCodeId.length > 128) {
    registerLoginFailure(ip);
    sendJson(res, 401, {
      message: 'Nama pengguna, kata sandi, atau kode aktivitas salah.',
      code: 'INVALID_CREDENTIALS'
    });
    return;
  }

  const user = db.findUserByUsername(username);
  const passwordOk = verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
  const codeRow = db.findLoginCode(activityCodeId);
  const activityOk = Boolean(
    codeRow &&
    !codeRow.used_at &&
    Number(codeRow.expires_at) > Date.now() &&
    safeEqualText(sha256(`${activityCodeId}:${activityCode}`), codeRow.code_hash)
  );

  if (!user || !passwordOk || !activityOk) {
    registerLoginFailure(ip);
    sendJson(res, 401, {
      message: 'Nama pengguna, kata sandi, atau kode aktivitas salah.',
      code: 'INVALID_CREDENTIALS'
    });
    return;
  }

  if (user.role === 'USER') {
    if (!user.enabled) {
      sendJson(res, 403, {
        message: DISABLED_MESSAGE,
        code: 'ACCOUNT_DISABLED'
      });
      return;
    }
    /* UPDATE: expires_at null berarti akun UNLIMITED (tanpa kedaluwarsa). */
    if (user.expires_at !== null && user.expires_at !== undefined && Number(user.expires_at) <= Date.now()) {
      sendJson(res, 403, {
        message: EXPIRED_MESSAGE,
        code: 'ACCOUNT_EXPIRED'
      });
      return;
    }
  }

  /* Kode hanya boleh dipakai sekali; UPDATE atomik mencegah pemakaian ganda. */
  if (!db.consumeLoginCode(activityCodeId)) {
    registerLoginFailure(ip);
    sendJson(res, 401, {
      message: 'Kode aktivitas sudah digunakan. Muat ulang halaman login untuk mendapatkan kode baru.',
      code: 'INVALID_CREDENTIALS'
    });
    return;
  }

  clearLoginFailures(ip);
  db.purgeExpiredSessions();
  const token = randomToken();
  db.createSession(sha256(token), user.id, Date.now() + SESSION_MS);
  setSessionCookie(req, res, token);
  sendJson(res, 200, { user: publicUser(user), serverNow: Date.now() });
}

function handleLogout(req, res) {
  const cookies = parseCookies(req.headers.cookie || '');
  const token = cookies[SESSION_COOKIE];
  if (token) db.deleteSession(sha256(token));
  clearSessionCookie(req, res);
  drainBody(req);
  sendJson(res, 200, { ok: true, serverNow: Date.now() });
}

function handleSession(req, res) {
  const auth = authenticate(req);
  if (auth.error) {
    if (auth.error.status === 401) clearSessionCookie(req, res);
    sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
    return;
  }
  sendJson(res, 200, { user: publicUser(auth.user), serverNow: Date.now() });
}

/* ---------- Pengaturan pribadi akun ---------- */

function publicSettings(userId) {
  return {
    companyName: db.getUserSetting(userId, COMPANY_NAME_KEY) || '',
    whatsapp: db.getUserSetting(userId, COMPANY_WHATSAPP_KEY) || '',
    whatsapp2: db.getUserSetting(userId, COMPANY_WHATSAPP2_KEY) || '',
    instagram: db.getUserSetting(userId, COMPANY_INSTAGRAM_KEY) || ''
  };
}

function handleGetSettings(req, res, auth) {
  sendJson(res, 200, { settings: publicSettings(auth.user.id), serverNow: Date.now() });
}

async function handleUpdateSettings(req, res, auth) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const pending = [];
  const specialAccount = isChandraAccount(auth.user);
  if (body.companyName !== undefined) {
    if (typeof body.companyName !== 'string') {
      sendJson(res, 400, { message: 'Nama perusahaan tidak valid.', field: 'companyName' });
      return;
    }
    /* UPDATE: CHANDRA boleh memakai beberapa baris; Enter tidak diubah menjadi spasi. */
    const companyName = specialAccount
      ? body.companyName
        .replace(/\r\n?/g, '\n')
        .split('\n')
        .map((line) => line.replace(/[ \t]+/g, ' ').trim())
        .join('\n')
        .trim()
      : body.companyName.replace(/\s+/g, ' ').trim();
    const companyMax = specialAccount ? COMPANY_NAME_MAX_CHANDRA : COMPANY_NAME_MAX;
    if (companyName.length > companyMax) {
      sendJson(res, 400, {
        message: `Nama perusahaan maksimal ${companyMax} karakter.`,
        field: 'companyName'
      });
      return;
    }
    pending.push([COMPANY_NAME_KEY, companyName]);
  }
  if (body.whatsapp !== undefined) {
    if (typeof body.whatsapp !== 'string') {
      sendJson(res, 400, { message: 'Nomor WhatsApp tidak valid.', field: 'whatsapp' });
      return;
    }
    const whatsapp = body.whatsapp.replace(/\s+/g, ' ').trim();
    const whatsappMax = specialAccount ? COMPANY_WHATSAPP_MAX_CHANDRA : COMPANY_WHATSAPP_MAX;
    if (whatsapp.length > whatsappMax) {
      sendJson(res, 400, {
        message: `Nomor WhatsApp maksimal ${whatsappMax} karakter.`,
        field: 'whatsapp'
      });
      return;
    }
    pending.push([COMPANY_WHATSAPP_KEY, whatsapp]);
  }
  /* UPDATE: CHANDRA SPECIAL ACCOUNT - WhatsApp kedua (boleh huruf, spasi, tanda hubung). */
  if (body.whatsapp2 !== undefined && specialAccount) {
    if (typeof body.whatsapp2 !== 'string') {
      sendJson(res, 400, { message: 'Nomor WhatsApp kedua tidak valid.', field: 'whatsapp2' });
      return;
    }
    const whatsapp2 = body.whatsapp2.replace(/\s+/g, ' ').trim();
    if (whatsapp2.length > COMPANY_WHATSAPP_MAX_CHANDRA) {
      sendJson(res, 400, {
        message: `Nomor WhatsApp kedua maksimal ${COMPANY_WHATSAPP_MAX_CHANDRA} karakter.`,
        field: 'whatsapp2'
      });
      return;
    }
    pending.push([COMPANY_WHATSAPP2_KEY, whatsapp2]);
  }
  if (body.instagram !== undefined) {
    if (typeof body.instagram !== 'string') {
      sendJson(res, 400, { message: 'Username Instagram tidak valid.', field: 'instagram' });
      return;
    }
    const instagram = body.instagram.replace(/\s+/g, ' ').trim();
    if (instagram.length > COMPANY_INSTAGRAM_MAX) {
      sendJson(res, 400, {
        message: `Username Instagram maksimal ${COMPANY_INSTAGRAM_MAX} karakter.`,
        field: 'instagram'
      });
      return;
    }
    pending.push([COMPANY_INSTAGRAM_KEY, instagram]);
  }
  if (!pending.length) {
    sendJson(res, 400, { message: 'Tidak ada data identitas yang diperbarui.' });
    return;
  }

  pending.forEach(([key, value]) => db.setUserSetting(auth.user.id, key, value));
  sendJson(res, 200, { settings: publicSettings(auth.user.id), serverNow: Date.now() });
}

/*
 * Reset kata sandi akun yang sedang login.
 * Hanya akun pemilik sesi yang diubah; akun pengguna lain tidak tersentuh.
 */
async function handleChangeOwnPassword(req, res, auth) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

  if (!currentPassword || !newPassword) {
    sendJson(res, 400, { message: 'Kata sandi lama dan kata sandi baru wajib diisi.' });
    return;
  }
  if (!verifyPassword(currentPassword, auth.user.password_hash)) {
    sendJson(res, 400, { message: 'Kata sandi lama tidak sesuai.', field: 'currentPassword' });
    return;
  }
  if (!validatePassword(newPassword)) {
    sendJson(res, 400, { message: 'Kata sandi baru harus 6–128 karakter.', field: 'newPassword' });
    return;
  }

  db.setPasswordHash(auth.user.id, hashPassword(newPassword));
  sendJson(res, 200, {
    ok: true,
    message: 'Kata sandi berhasil diperbarui.',
    serverNow: Date.now()
  });
}

/* ---------- Gambar milik akun (logo atas, logo tengah, foto kapal) ---------- */

function mediaPayload(userId) {
  return { media: db.getUserMedia(userId), serverNow: Date.now() };
}

function handleGetMedia(req, res, auth) {
  sendJson(res, 200, mediaPayload(auth.user.id));
}

async function handlePutMedia(req, res, auth, kind) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const parsed = parseMediaData(body.data);
  if (parsed.error) {
    sendJson(res, 400, { message: parsed.error, field: 'data' });
    return;
  }

  if (parsed.data) db.setUserMedia(auth.user.id, kind, parsed.data);
  else db.deleteUserMedia(auth.user.id, kind);
  sendJson(res, 200, mediaPayload(auth.user.id));
}

function handleDeleteMedia(req, res, auth, kind) {
  if (!requireTrustedOrigin(req, res)) return;
  drainBody(req);
  db.deleteUserMedia(auth.user.id, kind);
  sendJson(res, 200, mediaPayload(auth.user.id));
}

/* ---------- Rute & jam keberangkatan milik akun ---------- */

function handleGetRoutes(req, res, auth) {
  sendJson(res, 200, {
    routes: db.getUserRoutes(auth.user.id),
    serverNow: Date.now()
  });
}

async function handleUpdateRoutes(req, res, auth) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const parsed = parseRoutes(body.routes);
  if (parsed.error) {
    sendJson(res, 400, { message: parsed.error, field: 'routes' });
    return;
  }

  db.setUserRoutes(auth.user.id, parsed.routes);
  sendJson(res, 200, {
    routes: db.getUserRoutes(auth.user.id),
    serverNow: Date.now()
  });
}

/* ---------- Handler manajemen akun (khusus SUPERADMIN) ---------- */

function handleListUsers(req, res) {
  sendJson(res, 200, {
    users: db.listUsers().map(publicUser),
    serverNow: Date.now()
  });
}

async function handleCreateUser(req, res) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const parsedShips = parseShipNames(body.ships);

  if (parsedShips.error) {
    sendJson(res, 400, { message: parsedShips.error, field: 'ships' });
    return;
  }
  if (!validateUsername(username)) {
    sendJson(res, 400, {
      message: 'Username harus 3–32 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.',
      field: 'username'
    });
    return;
  }
  if (!validateName(name)) {
    sendJson(res, 400, { message: 'Nama pengguna harus 2–80 karakter.', field: 'name' });
    return;
  }
  if (!validatePassword(password)) {
    sendJson(res, 400, { message: 'Password harus 6–128 karakter.', field: 'password' });
    return;
  }
  if (db.findUserByUsername(username)) {
    sendJson(res, 409, { message: 'Username sudah digunakan. Pilih username lain.', field: 'username' });
    return;
  }

  try {
    const user = db.createUser({
      username,
      name,
      passwordHash: hashPassword(password),
      ships: parsedShips.ships,
      /* UPDATE: akun UNLIMITED tanpa tanggal kedaluwarsa. */
      unlimited: body.unlimited === true
    });
    sendJson(res, 201, { user: publicUser(user), serverNow: Date.now() });
  } catch (error) {
    if (String(error.message).includes('UNIQUE')) {
      sendJson(res, 409, { message: 'Username sudah digunakan. Pilih username lain.', field: 'username' });
      return;
    }
    throw error;
  }
}

function getTargetUser(id, res) {
  const user = db.findUserById(Number(id));
  if (!user) {
    sendJson(res, 404, { message: 'Akun tidak ditemukan.' });
    return null;
  }
  if (user.role !== 'USER') {
    sendJson(res, 403, { message: 'Akun SUPERADMIN tidak dapat dikelola melalui halaman ini.' });
    return null;
  }
  return user;
}

async function handleExtendUser(req, res, target) {
  if (!requireJsonRequest(req, res)) return;
  try {
    await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }
  const now = Date.now();
  /* UPDATE: akun UNLIMITED tidak dapat / tidak perlu diperpanjang. */
  if (target.expires_at === null || target.expires_at === undefined) {
    sendJson(res, 409, {
      message: 'Akun ini memiliki masa aktif UNLIMITED dan tidak perlu diperpanjang.',
      code: 'UNLIMITED',
      serverNow: now
    });
    return;
  }
  const expiresAt = Number(target.expires_at) || 0;
  /* Perpanjangan hanya boleh setelah masa aktif sebelumnya benar-benar habis. */
  if (expiresAt > now) {
    sendJson(res, 409, {
      message: 'Masa aktif akun masih berjalan. Perpanjangan hanya dapat dilakukan setelah masa aktif habis.',
      code: 'STILL_ACTIVE',
      serverNow: now
    });
    return;
  }
  const updated = db.setExpiry(target.id, now + 30 * DAY_MS);
  sendJson(res, 200, { user: publicUser(updated), serverNow: now });
}

async function handleToggleUser(req, res, target) {
  if (!requireJsonRequest(req, res)) return;
  try {
    await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }
  const updated = db.setEnabled(target.id, !target.enabled);
  sendJson(res, 200, { user: publicUser(updated), serverNow: Date.now() });
}

async function handleResetPassword(req, res, target) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }
  const password = typeof body.password === 'string' ? body.password : '';
  if (!validatePassword(password)) {
    sendJson(res, 400, { message: 'Password harus 6–128 karakter.' });
    return;
  }
  db.setPasswordHash(target.id, hashPassword(password));
  db.deleteUserSessions(target.id);
  sendJson(res, 200, {
    ok: true,
    message: 'Password berhasil diubah. User harus login ulang.',
    serverNow: Date.now()
  });
}

async function handleUpdateShips(req, res, target) {
  if (!requireJsonRequest(req, res)) return;
  let body;
  try {
    body = await readJsonBody(req);
  } catch (error) {
    sendJson(res, error.status || 400, { message: error.message });
    return;
  }
  const parsedShips = parseShipNames(body.ships);
  if (parsedShips.error) {
    sendJson(res, 400, { message: parsedShips.error, field: 'ships' });
    return;
  }
  db.setUserShips(target.id, parsedShips.ships);
  sendJson(res, 200, {
    user: publicUser(db.findUserById(target.id)),
    serverNow: Date.now()
  });
}

function handleDeleteUser(req, res, target) {
  if (!requireTrustedOrigin(req, res)) return;
  drainBody(req);
  db.deleteUser(target.id);
  sendJson(res, 200, { ok: true, serverNow: Date.now() });
}

/* ---------- Router API ---------- */

async function handleApi(req, res, url) {
  const pathname = url.pathname;
  const method = req.method || 'GET';

  if (pathname === '/api/auth/activity-code' && method === 'GET') return handleActivityCode(req, res);
  if (pathname === '/api/auth/login' && method === 'POST') return handleLogin(req, res);
  if (pathname === '/api/auth/logout' && method === 'POST') return handleLogout(req, res);
  if (pathname === '/api/auth/session' && method === 'GET') return handleSession(req, res);

  if (pathname === '/api/settings' && (method === 'GET' || method === 'PUT')) {
    const auth = authenticate(req);
    if (auth.error) {
      if (auth.error.status === 401) clearSessionCookie(req, res);
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    if (method === 'GET') return handleGetSettings(req, res, auth);
    return handleUpdateSettings(req, res, auth);
  }

  if (pathname === '/api/profile/password' && method === 'POST') {
    const auth = authenticate(req);
    if (auth.error) {
      if (auth.error.status === 401) clearSessionCookie(req, res);
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    return handleChangeOwnPassword(req, res, auth);
  }

  if (pathname === '/api/media' && method === 'GET') {
    const auth = authenticate(req);
    if (auth.error) {
      if (auth.error.status === 401) clearSessionCookie(req, res);
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    return handleGetMedia(req, res, auth);
  }

  const mediaMatch = /^\/api\/media\/(logo|midLogo|photo)$/.exec(pathname);
  if (mediaMatch && (method === 'PUT' || method === 'DELETE')) {
    const auth = authenticate(req);
    if (auth.error) {
      if (auth.error.status === 401) clearSessionCookie(req, res);
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    const kind = mediaMatch[1];
    if (!MEDIA_KINDS.has(kind)) {
      sendJson(res, 400, { message: 'Jenis gambar tidak valid.' });
      return;
    }
    if (method === 'PUT') return handlePutMedia(req, res, auth, kind);
    return handleDeleteMedia(req, res, auth, kind);
  }

  if (pathname === '/api/routes' && (method === 'GET' || method === 'PUT')) {
    const auth = authenticate(req);
    if (auth.error) {
      if (auth.error.status === 401) clearSessionCookie(req, res);
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    if (method === 'GET') return handleGetRoutes(req, res, auth);
    return handleUpdateRoutes(req, res, auth);
  }

  if (pathname === '/api/admin/users' || pathname.startsWith('/api/admin/users/')) {
    const auth = authenticate(req);
    if (auth.error) {
      sendJson(res, auth.error.status, { message: auth.error.message, code: auth.error.code });
      return;
    }
    if (auth.user.role !== 'SUPERADMIN') {
      sendJson(res, 403, { message: 'Halaman ini hanya untuk SUPERADMIN.' });
      return;
    }

    if (pathname === '/api/admin/users') {
      if (method === 'GET') return handleListUsers(req, res);
      if (method === 'POST') return handleCreateUser(req, res);
    }

    const actionMatch = /^\/api\/admin\/users\/(\d+)\/(extend|toggle|password|ships)$/.exec(pathname);
    if (actionMatch && method === 'POST') {
      const target = getTargetUser(actionMatch[1], res);
      if (!target) return;
      if (actionMatch[2] === 'extend') return handleExtendUser(req, res, target);
      if (actionMatch[2] === 'toggle') return handleToggleUser(req, res, target);
      if (actionMatch[2] === 'ships') return handleUpdateShips(req, res, target);
      return handleResetPassword(req, res, target);
    }

    const deleteMatch = /^\/api\/admin\/users\/(\d+)$/.exec(pathname);
    if (deleteMatch && method === 'DELETE') {
      const target = getTargetUser(deleteMatch[1], res);
      if (!target) return;
      return handleDeleteUser(req, res, target);
    }
  }

  sendJson(res, 404, { message: 'Endpoint tidak ditemukan.' });
}

/* ---------- File statis ---------- */

function serveStatic(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    sendJson(res, 405, { message: 'Metode tidak diizinkan.' });
    return;
  }

  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname);
  } catch (error) {
    pathname = url.pathname;
  }
  if (pathname === '/') pathname = '/index.html';

  const filePath = path.resolve(ROOT, `.${pathname}`);
  const relative = path.relative(ROOT, filePath);
  const segments = relative.split(path.sep);

  if (
    !relative ||
    relative.startsWith('..') ||
    path.isAbsolute(relative) ||
    segments[0] === 'backend' ||
    segments.some((segment) => segment.startsWith('.'))
  ) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Halaman tidak ditemukan.');
    return;
  }

  fs.stat(filePath, (error, stat) => {
    if (error || !stat.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Halaman tidak ditemukan.');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = pathname === '/manifest.json'
      ? 'application/manifest+json; charset=utf-8'
      : (MIME_TYPES[ext] || 'application/octet-stream');
    const headers = {
      'Content-Type': contentType,
      'Content-Length': stat.size
    };
    if (pathname === '/index.html' || pathname === '/manifest.json') {
      headers['Cache-Control'] = 'no-store';
    } else if (ext === '.css' || ext === '.js') {
      headers['Cache-Control'] = 'no-cache';
    } else {
      headers['Cache-Control'] = 'public, max-age=3600';
    }

    res.writeHead(200, headers);
    if (req.method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  });
}

/* ---------- Server ---------- */

const server = http.createServer((req, res) => {
  setSecurityHeaders(res);
  let url;
  try {
    url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  } catch (error) {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Permintaan tidak valid.');
    return;
  }

  if (url.pathname.startsWith('/api/')) {
    handleApi(req, res, url).catch((error) => {
      console.error('Kesalahan API:', error);
      if (!res.headersSent) {
        sendJson(res, 500, { message: 'Terjadi kesalahan pada server.' });
      } else {
        res.end();
      }
    });
    return;
  }

  serveStatic(req, res, url);
});

function lanAddresses() {
  const result = [];
  const interfaces = os.networkInterfaces();
  for (const entries of Object.values(interfaces)) {
    for (const entry of entries || []) {
      if (entry && entry.family === 'IPv4' && !entry.internal) result.push(entry.address);
    }
  }
  return result;
}

server.listen(config.port, config.host, () => {
  const addresses = lanAddresses();
  console.log('');
  console.log('  ================================================');
  console.log('   JADWAL KAPAL - SERVER BERJALAN');
  console.log('  ================================================');
  console.log(`   Lokal     : http://localhost:${config.port}`);
  for (const address of addresses) {
    console.log(`   Jaringan  : http://${address}:${config.port}`);
  }
  console.log(`   Database  : ${config.dbPath}`);
  console.log(`   SUPERADMIN: ${config.superadminUsername}`);
  console.log('  ================================================');
  console.log('');
});

function shutdown() {
  server.close(() => {
    try {
      db.close();
    } catch (error) {
      /* abaikan */
    }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 3000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
