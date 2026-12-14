/*
 * Backend Cloudflare Workers untuk Sistem Pembuatan Jadwal Kapal.
 *
 * Logika sama dengan backend/server.js (versi Node.js lokal):
 * - login dengan kode aktivitas sekali pakai
 * - manajemen akun USER khusus SUPERADMIN
 * - masa aktif 30 hari dihitung dari waktu server
 *
 * Perbedaan: request/response memakai API fetch Workers, dan data disimpan
 * di Cloudflare D1 (bukan file SQLite lokal).
 */
import { getConfig } from './config.js';
import { createDatabase, DAY_MS } from './database.js';
import {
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
} from './security.js';

const SESSION_COOKIE = 'lidoma_session';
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
/* D1 membatasi satu baris maksimal 2 MB; sisakan ruang untuk kolom lain. */
const MEDIA_DATA_MAX = 1900000;
const MEDIA_DATA_PATTERN = /^data:image\/(png|jpe?g|webp|svg\+xml);base64,[a-z0-9+/=]+$/i;

/*
 * Hash dummy agar waktu verifikasi tetap sama saat username tidak ditemukan.
 * Nilainya tetap (bukan dihitung saat start) supaya cold start Worker cepat.
 */
const DUMMY_HASH =
  'scrypt:6822acdf8b873130f4cdca4da92ff8cd:47dc5e931c02db9f88b3bf625c97aedb9d788163ccda6a408eed0e47f158b96adbb52670760a59a80215f77e347a7c69957dbc4560dc35a3f0a2ae7235087076';

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy':
    "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; " +
    "script-src 'self'; connect-src 'self'; font-src 'self'; object-src 'none'; " +
    "base-uri 'self'; frame-ancestors 'none'"
};

/* ---------- Utilitas HTTP ---------- */

function json(payload, status = 200, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS,
      ...headers
    }
  });
}

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function clientIp(request) {
  return (
    request.headers.get('cf-connecting-ip') ||
    (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'local'
  );
}

function requireTrustedOrigin(request) {
  const origin = request.headers.get('origin');
  if (!origin) return null;
  try {
    if (new URL(origin).host === new URL(request.url).host) return null;
  } catch (error) {
    /* jatuh ke penolakan di bawah */
  }
  return json({ message: 'Asal permintaan tidak valid.' }, 403);
}

function requireJsonRequest(request) {
  const originError = requireTrustedOrigin(request);
  if (originError) return originError;
  const contentType = String(request.headers.get('content-type') || '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    return json({ message: 'Permintaan harus menggunakan format JSON.' }, 415);
  }
  return null;
}

async function readJsonBody(request) {
  const declared = Number(request.headers.get('content-length') || 0);
  if (declared && declared > MAX_BODY_BYTES) throw httpError(413, 'Data yang dikirim terlalu besar.');
  const text = await request.text();
  if (!text) return {};
  if (text.length > MAX_BODY_BYTES) throw httpError(413, 'Data yang dikirim terlalu besar.');
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (error) {
    throw httpError(400, 'Format data tidak valid.');
  }
}

/* Produksi selalu HTTPS (Cloudflare); HTTP hanya dipakai saat pengembangan lokal. */
function isSecureRequest(request) {
  try {
    return new URL(request.url).protocol === 'https:';
  } catch (error) {
    return true;
  }
}

function sessionCookie(token, config, request) {
  const maxAge = Math.floor((config.sessionHours * 60 * 60 * 1000) / 1000);
  const secure = isSecureRequest(request) ? '; Secure' : '';
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;
}

function clearSessionCookie(request) {
  const secure = isSecureRequest(request) ? '; Secure' : '';
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
}

/* ---------- Rate limit (tersimpan di D1, berlaku lintas instance) ---------- */

async function checkRate(db, bucket, max, windowMs) {
  const row = await db.getRateLimit(bucket);
  if (!row) return { allowed: true };
  const resetAt = Number(row.reset_at);
  if (resetAt <= Date.now()) return { allowed: true };
  if (Number(row.count) >= max) {
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((resetAt - Date.now()) / 1000)) };
  }
  return { allowed: true };
}

async function registerRateFailure(db, bucket, windowMs) {
  const now = Date.now();
  const row = await db.getRateLimit(bucket);
  if (!row || Number(row.reset_at) <= now) await db.setRateLimit(bucket, 1, now + windowMs);
  else await db.incrementRateLimit(bucket);
}

async function hitRateLimit(db, bucket, max, windowMs) {
  const now = Date.now();
  const row = await db.getRateLimit(bucket);
  if (!row || Number(row.reset_at) <= now) {
    await db.setRateLimit(bucket, 1, now + windowMs);
    return { allowed: true };
  }
  if (Number(row.count) >= max) {
    return { allowed: false, retryAfter: Math.max(1, Math.ceil((Number(row.reset_at) - now) / 1000)) };
  }
  await db.incrementRateLimit(bucket);
  return { allowed: true };
}

/* ---------- Autentikasi ---------- */

function publicUserBase(row) {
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
    ships: []
  };
}

async function publicUser(row, db) {
  const base = publicUserBase(row);
  if (base && row.role === 'USER') base.ships = await db.getUserShips(row.id);
  return base;
}

/* UPDATE: CHANDRA SPECIAL ACCOUNT - akun USER khusus, bukan SUPERADMIN. */
function isChandraAccount(user) {
  return String((user && user.username) || '').trim().toUpperCase() === 'CHANDRA';
}

function authErrorResponse(request, auth) {
  const headers = auth.error.status === 401 ? { 'Set-Cookie': clearSessionCookie(request) } : {};
  return json({ message: auth.error.message, code: auth.error.code }, auth.error.status, headers);
}

async function authenticate(request, db) {
  const cookies = parseCookies(request.headers.get('cookie') || '');
  const token = cookies[SESSION_COOKIE];
  if (!token || token.length > 128) {
    return { error: { status: 401, message: 'Silakan login terlebih dahulu.' } };
  }
  const tokenHash = sha256(token);
  const session = await db.findSession(tokenHash);
  if (!session) {
    return { error: { status: 401, message: 'Sesi tidak ditemukan. Silakan login kembali.' } };
  }
  if (Number(session.expires_at) <= Date.now()) {
    await db.deleteSession(tokenHash);
    return { error: { status: 401, message: 'Sesi telah berakhir. Silakan login kembali.' } };
  }
  const user = await db.findUserById(session.user_id);
  if (!user) {
    await db.deleteSession(tokenHash);
    return { error: { status: 401, message: 'Akun tidak ditemukan. Silakan login kembali.' } };
  }
  if (user.role === 'USER') {
    if (!user.enabled) {
      await db.deleteUserSessions(user.id);
      return { error: { status: 401, message: DISABLED_MESSAGE, code: 'ACCOUNT_DISABLED' } };
    }
    /* UPDATE: expires_at null berarti akun UNLIMITED (tanpa kedaluwarsa). */
    if (user.expires_at !== null && user.expires_at !== undefined && Number(user.expires_at) <= Date.now()) {
      await db.deleteUserSessions(user.id);
      return { error: { status: 401, message: EXPIRED_MESSAGE, code: 'ACCOUNT_EXPIRED' } };
    }
  }
  return { user, tokenHash };
}

/* ---------- Validasi data ---------- */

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
    if (name.length > SHIP_NAME_MAX) return { error: `Nama kapal maksimal ${SHIP_NAME_MAX} karakter.` };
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
    if (route.length > ROUTE_NAME_MAX) return { error: `Nama rute maksimal ${ROUTE_NAME_MAX} karakter.` };
    routes.push({ time, route });
  }
  return { routes };
}

/* Gambar dikirim sebagai data URL dan disimpan sebagai teks di database. */
function parseMediaData(value) {
  if (typeof value !== 'string') return { error: 'Data gambar tidak valid.' };
  const data = value.trim();
  if (!data) return { data: '' };
  if (data.length > MEDIA_DATA_MAX) return { error: 'Ukuran gambar terlalu besar. Maksimal sekitar 1,9 MB.' };
  if (!MEDIA_DATA_PATTERN.test(data)) {
    return { error: 'Format gambar tidak didukung. Gunakan PNG, JPG, WEBP, atau SVG.' };
  }
  return { data };
}

/* ---------- Handler autentikasi ---------- */

/* Membuat kode aktivitas acak 5 digit yang hanya berlaku sekali pakai. */
async function handleActivityCode(request, db) {
  const originError = requireTrustedOrigin(request);
  if (originError) return originError;

  const ip = clientIp(request);
  const rate = await hitRateLimit(db, `code:${ip}`, LOGIN_CODE_MAX_REQUESTS, LOGIN_CODE_WINDOW_MS);
  if (!rate.allowed) {
    return json(
      { message: 'Terlalu banyak permintaan kode aktivitas. Coba lagi beberapa saat lagi.', code: 'RATE_LIMITED' },
      429
    );
  }

  await db.purgeLoginCodes();
  await db.purgeRateLimits();
  const id = randomToken();
  const code = randomFiveDigitCode();
  const expiresAt = Date.now() + LOGIN_CODE_TTL_MS;
  await db.createLoginCode(id, sha256(`${id}:${code}`), expiresAt);
  return json({ id, code, expiresAt, serverNow: Date.now() });
}

async function handleLogin(request, db, config) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;

  const ip = clientIp(request);
  const bucket = `login:${ip}`;
  const rate = await checkRate(db, bucket, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MS);
  if (!rate.allowed) {
    return json(
      {
        message: `Terlalu banyak percobaan login. Coba lagi dalam ${Math.ceil(rate.retryAfter / 60)} menit.`,
        code: 'RATE_LIMITED'
      },
      429,
      { 'Retry-After': String(rate.retryAfter) }
    );
  }

  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const activityCode = typeof body.activityCode === 'string' ? body.activityCode.trim() : '';
  const activityCodeId = typeof body.activityCodeId === 'string' ? body.activityCodeId.trim() : '';

  if (!username || !password || !activityCode || !activityCodeId) {
    await registerRateFailure(db, bucket, LOGIN_WINDOW_MS);
    return json(
      { message: 'Nama pengguna, kata sandi, dan kode aktivitas wajib diisi.', code: 'VALIDATION' },
      400
    );
  }
  if (username.length > 32 || password.length > 128 || activityCode.length > 16 || activityCodeId.length > 128) {
    await registerRateFailure(db, bucket, LOGIN_WINDOW_MS);
    return json(
      { message: 'Nama pengguna, kata sandi, atau kode aktivitas salah.', code: 'INVALID_CREDENTIALS' },
      401
    );
  }

  const user = await db.findUserByUsername(username);
  const passwordOk = verifyPassword(password, user ? user.password_hash : DUMMY_HASH);
  const codeRow = await db.findLoginCode(activityCodeId);
  const activityOk = Boolean(
    codeRow &&
      !codeRow.used_at &&
      Number(codeRow.expires_at) > Date.now() &&
      safeEqualText(sha256(`${activityCodeId}:${activityCode}`), codeRow.code_hash)
  );

  if (!user || !passwordOk || !activityOk) {
    await registerRateFailure(db, bucket, LOGIN_WINDOW_MS);
    return json(
      { message: 'Nama pengguna, kata sandi, atau kode aktivitas salah.', code: 'INVALID_CREDENTIALS' },
      401
    );
  }

  if (user.role === 'USER') {
    if (!user.enabled) {
      return json({ message: DISABLED_MESSAGE, code: 'ACCOUNT_DISABLED' }, 403);
    }
    /* UPDATE: expires_at null berarti akun UNLIMITED (tanpa kedaluwarsa). */
    if (user.expires_at !== null && user.expires_at !== undefined && Number(user.expires_at) <= Date.now()) {
      return json({ message: EXPIRED_MESSAGE, code: 'ACCOUNT_EXPIRED' }, 403);
    }
  }

  /* Kode hanya boleh dipakai sekali; UPDATE atomik mencegah pemakaian ganda. */
  if (!(await db.consumeLoginCode(activityCodeId))) {
    await registerRateFailure(db, bucket, LOGIN_WINDOW_MS);
    return json(
      {
        message: 'Kode aktivitas sudah digunakan. Muat ulang halaman login untuk mendapatkan kode baru.',
        code: 'INVALID_CREDENTIALS'
      },
      401
    );
  }

  await db.deleteRateLimit(bucket);
  await db.purgeExpiredSessions();
  const token = randomToken();
  await db.createSession(sha256(token), user.id, Date.now() + config.sessionHours * 60 * 60 * 1000);
  return json({ user: await publicUser(user, db), serverNow: Date.now() }, 200, {
    'Set-Cookie': sessionCookie(token, config, request)
  });
}

async function handleLogout(request, db) {
  const cookies = parseCookies(request.headers.get('cookie') || '');
  const token = cookies[SESSION_COOKIE];
  if (token) await db.deleteSession(sha256(token));
  return json({ ok: true, serverNow: Date.now() }, 200, { 'Set-Cookie': clearSessionCookie(request) });
}

async function handleSession(request, db) {
  const auth = await authenticate(request, db);
  if (auth.error) return authErrorResponse(request, auth);
  return json({ user: await publicUser(auth.user, db), serverNow: Date.now() });
}

/* ---------- Pengaturan pribadi akun ---------- */

async function publicSettings(db, userId) {
  return {
    companyName: (await db.getUserSetting(userId, COMPANY_NAME_KEY)) || '',
    whatsapp: (await db.getUserSetting(userId, COMPANY_WHATSAPP_KEY)) || '',
    whatsapp2: (await db.getUserSetting(userId, COMPANY_WHATSAPP2_KEY)) || '',
    instagram: (await db.getUserSetting(userId, COMPANY_INSTAGRAM_KEY)) || ''
  };
}

async function handleGetSettings(db, user) {
  return json({ settings: await publicSettings(db, user.id), serverNow: Date.now() });
}

async function handleUpdateSettings(request, db, user) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const pending = [];
  const specialAccount = isChandraAccount(user);
  if (body.companyName !== undefined) {
    if (typeof body.companyName !== 'string') {
      return json({ message: 'Nama perusahaan tidak valid.', field: 'companyName' }, 400);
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
      return json({ message: `Nama perusahaan maksimal ${companyMax} karakter.`, field: 'companyName' }, 400);
    }
    pending.push([COMPANY_NAME_KEY, companyName]);
  }
  if (body.whatsapp !== undefined) {
    if (typeof body.whatsapp !== 'string') {
      return json({ message: 'Nomor WhatsApp tidak valid.', field: 'whatsapp' }, 400);
    }
    const whatsapp = body.whatsapp.replace(/\s+/g, ' ').trim();
    const whatsappMax = specialAccount ? COMPANY_WHATSAPP_MAX_CHANDRA : COMPANY_WHATSAPP_MAX;
    if (whatsapp.length > whatsappMax) {
      return json({ message: `Nomor WhatsApp maksimal ${whatsappMax} karakter.`, field: 'whatsapp' }, 400);
    }
    pending.push([COMPANY_WHATSAPP_KEY, whatsapp]);
  }
  /* UPDATE: CHANDRA SPECIAL ACCOUNT - WhatsApp kedua (boleh huruf, spasi, tanda hubung). */
  if (body.whatsapp2 !== undefined && specialAccount) {
    if (typeof body.whatsapp2 !== 'string') {
      return json({ message: 'Nomor WhatsApp kedua tidak valid.', field: 'whatsapp2' }, 400);
    }
    const whatsapp2 = body.whatsapp2.replace(/\s+/g, ' ').trim();
    if (whatsapp2.length > COMPANY_WHATSAPP_MAX_CHANDRA) {
      return json({ message: `Nomor WhatsApp kedua maksimal ${COMPANY_WHATSAPP_MAX_CHANDRA} karakter.`, field: 'whatsapp2' }, 400);
    }
    pending.push([COMPANY_WHATSAPP2_KEY, whatsapp2]);
  }
  if (body.instagram !== undefined) {
    if (typeof body.instagram !== 'string') {
      return json({ message: 'Username Instagram tidak valid.', field: 'instagram' }, 400);
    }
    const instagram = body.instagram.replace(/\s+/g, ' ').trim();
    if (instagram.length > COMPANY_INSTAGRAM_MAX) {
      return json({ message: `Username Instagram maksimal ${COMPANY_INSTAGRAM_MAX} karakter.`, field: 'instagram' }, 400);
    }
    pending.push([COMPANY_INSTAGRAM_KEY, instagram]);
  }
  if (!pending.length) {
    return json({ message: 'Tidak ada data identitas yang diperbarui.' }, 400);
  }

  for (const [key, value] of pending) {
    await db.setUserSetting(user.id, key, value);
  }
  return json({ settings: await publicSettings(db, user.id), serverNow: Date.now() });
}

/*
 * Reset kata sandi akun yang sedang login.
 * Hanya akun pemilik sesi yang diubah; akun pengguna lain tidak tersentuh.
 */
async function handleChangeOwnPassword(request, db, user) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const currentPassword = typeof body.currentPassword === 'string' ? body.currentPassword : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

  if (!currentPassword || !newPassword) {
    return json({ message: 'Kata sandi lama dan kata sandi baru wajib diisi.' }, 400);
  }
  if (!verifyPassword(currentPassword, user.password_hash)) {
    return json({ message: 'Kata sandi lama tidak sesuai.', field: 'currentPassword' }, 400);
  }
  if (!validatePassword(newPassword)) {
    return json({ message: 'Kata sandi baru harus 6–128 karakter.', field: 'newPassword' }, 400);
  }

  await db.setPasswordHash(user.id, hashPassword(newPassword));
  return json({ ok: true, message: 'Kata sandi berhasil diperbarui.', serverNow: Date.now() });
}

/* ---------- Gambar milik akun (logo atas, logo tengah, foto kapal) ---------- */

async function mediaPayload(db, userId) {
  return { media: await db.getUserMedia(userId), serverNow: Date.now() };
}

async function handleGetMedia(db, user) {
  return json(await mediaPayload(db, user.id));
}

async function handlePutMedia(request, db, user, kind) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const parsed = parseMediaData(body.data);
  if (parsed.error) return json({ message: parsed.error, field: 'data' }, 400);

  if (parsed.data) await db.setUserMedia(user.id, kind, parsed.data);
  else await db.deleteUserMedia(user.id, kind);
  return json(await mediaPayload(db, user.id));
}

async function handleDeleteMedia(request, db, user, kind) {
  const originError = requireTrustedOrigin(request);
  if (originError) return originError;
  await db.deleteUserMedia(user.id, kind);
  return json(await mediaPayload(db, user.id));
}

/* ---------- Rute & jam keberangkatan milik akun ---------- */

async function handleGetRoutes(db, user) {
  return json({ routes: await db.getUserRoutes(user.id), serverNow: Date.now() });
}

async function handleUpdateRoutes(request, db, user) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const parsed = parseRoutes(body.routes);
  if (parsed.error) return json({ message: parsed.error, field: 'routes' }, 400);

  await db.setUserRoutes(user.id, parsed.routes);
  return json({ routes: await db.getUserRoutes(user.id), serverNow: Date.now() });
}

/* ---------- Handler manajemen akun (khusus SUPERADMIN) ---------- */

async function handleListUsers(db) {
  const users = await db.listUsers();
  const shipsByUser = await db.getAllShipsByUser();
  return json({
    users: users.map((row) => {
      const base = publicUserBase(row);
      base.ships = shipsByUser.get(Number(row.id)) || [];
      return base;
    }),
    serverNow: Date.now()
  });
}

async function handleCreateUser(request, db) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const parsedShips = parseShipNames(body.ships);

  if (parsedShips.error) return json({ message: parsedShips.error, field: 'ships' }, 400);
  if (!validateUsername(username)) {
    return json(
      {
        message: 'Username harus 3–32 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.',
        field: 'username'
      },
      400
    );
  }
  if (!validateName(name)) return json({ message: 'Nama pengguna harus 2–80 karakter.', field: 'name' }, 400);
  if (!validatePassword(password)) return json({ message: 'Password harus 6–128 karakter.', field: 'password' }, 400);
  if (await db.findUserByUsername(username)) {
    return json({ message: 'Username sudah digunakan. Pilih username lain.', field: 'username' }, 409);
  }

  try {
    const user = await db.createUser({
      username,
      name,
      passwordHash: hashPassword(password),
      ships: parsedShips.ships,
      /* UPDATE: akun UNLIMITED tanpa tanggal kedaluwarsa. */
      unlimited: body.unlimited === true
    });
    return json({ user: await publicUser(user, db), serverNow: Date.now() }, 201);
  } catch (error) {
    if (String(error.message).includes('UNIQUE')) {
      return json({ message: 'Username sudah digunakan. Pilih username lain.', field: 'username' }, 409);
    }
    throw error;
  }
}

async function getTargetUser(id, db) {
  const user = await db.findUserById(Number(id));
  if (!user) return { response: json({ message: 'Akun tidak ditemukan.' }, 404) };
  if (user.role !== 'USER') {
    return { response: json({ message: 'Akun SUPERADMIN tidak dapat dikelola melalui halaman ini.' }, 403) };
  }
  return { user };
}

async function handleExtendUser(request, db, target) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  try {
    await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }
  const now = Date.now();
  /* UPDATE: akun UNLIMITED tidak dapat / tidak perlu diperpanjang. */
  if (target.expires_at === null || target.expires_at === undefined) {
    return json(
      {
        message: 'Akun ini memiliki masa aktif UNLIMITED dan tidak perlu diperpanjang.',
        code: 'UNLIMITED',
        serverNow: now
      },
      409
    );
  }
  const expiresAt = Number(target.expires_at) || 0;
  /* Perpanjangan hanya boleh setelah masa aktif sebelumnya benar-benar habis. */
  if (expiresAt > now) {
    return json(
      {
        message: 'Masa aktif akun masih berjalan. Perpanjangan hanya dapat dilakukan setelah masa aktif habis.',
        code: 'STILL_ACTIVE',
        serverNow: now
      },
      409
    );
  }
  const updated = await db.setExpiry(target.id, now + 30 * DAY_MS);
  return json({ user: await publicUser(updated, db), serverNow: now });
}

async function handleToggleUser(request, db, target) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  try {
    await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }
  const updated = await db.setEnabled(target.id, !target.enabled);
  return json({ user: await publicUser(updated, db), serverNow: Date.now() });
}

async function handleResetPassword(request, db, target) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }
  const password = typeof body.password === 'string' ? body.password : '';
  if (!validatePassword(password)) return json({ message: 'Password harus 6–128 karakter.' }, 400);
  await db.setPasswordHash(target.id, hashPassword(password));
  await db.deleteUserSessions(target.id);
  return json({ ok: true, message: 'Password berhasil diubah. User harus login ulang.', serverNow: Date.now() });
}

async function handleUpdateShips(request, db, target) {
  const badRequest = requireJsonRequest(request);
  if (badRequest) return badRequest;
  let body;
  try {
    body = await readJsonBody(request);
  } catch (error) {
    return json({ message: error.message }, error.status || 400);
  }
  const parsedShips = parseShipNames(body.ships);
  if (parsedShips.error) return json({ message: parsedShips.error, field: 'ships' }, 400);
  await db.setUserShips(target.id, parsedShips.ships);
  return json({ user: await publicUser(await db.findUserById(target.id), db), serverNow: Date.now() });
}

async function handleDeleteUser(request, db, target) {
  const originError = requireTrustedOrigin(request);
  if (originError) return originError;
  await db.deleteUser(target.id);
  return json({ ok: true, serverNow: Date.now() });
}

/* ---------- Router API ---------- */

async function handleApi(request, db, config, url) {
  const pathname = url.pathname;
  const method = request.method || 'GET';

  if (pathname === '/api/auth/activity-code' && method === 'GET') return handleActivityCode(request, db);
  if (pathname === '/api/auth/login' && method === 'POST') return handleLogin(request, db, config);
  if (pathname === '/api/auth/logout' && method === 'POST') return handleLogout(request, db);
  if (pathname === '/api/auth/session' && method === 'GET') return handleSession(request, db);

  if (pathname === '/api/settings' && (method === 'GET' || method === 'PUT')) {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    if (method === 'GET') return handleGetSettings(db, auth.user);
    return handleUpdateSettings(request, db, auth.user);
  }

  if (pathname === '/api/profile/password' && method === 'POST') {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    return handleChangeOwnPassword(request, db, auth.user);
  }

  if (pathname === '/api/media' && method === 'GET') {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    return handleGetMedia(db, auth.user);
  }

  const mediaMatch = /^\/api\/media\/(logo|midLogo|photo)$/.exec(pathname);
  if (mediaMatch && (method === 'PUT' || method === 'DELETE')) {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    const kind = mediaMatch[1];
    if (!MEDIA_KINDS.has(kind)) return json({ message: 'Jenis gambar tidak valid.' }, 400);
    if (method === 'PUT') return handlePutMedia(request, db, auth.user, kind);
    return handleDeleteMedia(request, db, auth.user, kind);
  }

  if (pathname === '/api/routes' && (method === 'GET' || method === 'PUT')) {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    if (method === 'GET') return handleGetRoutes(db, auth.user);
    return handleUpdateRoutes(request, db, auth.user);
  }

  if (pathname === '/api/admin/users' || pathname.startsWith('/api/admin/users/')) {
    const auth = await authenticate(request, db);
    if (auth.error) return authErrorResponse(request, auth);
    if (auth.user.role !== 'SUPERADMIN') {
      return json({ message: 'Halaman ini hanya untuk SUPERADMIN.' }, 403);
    }

    if (pathname === '/api/admin/users') {
      if (method === 'GET') return handleListUsers(db);
      if (method === 'POST') return handleCreateUser(request, db);
    }

    const actionMatch = /^\/api\/admin\/users\/(\d+)\/(extend|toggle|password|ships)$/.exec(pathname);
    if (actionMatch && method === 'POST') {
      const target = await getTargetUser(actionMatch[1], db);
      if (target.response) return target.response;
      if (actionMatch[2] === 'extend') return handleExtendUser(request, db, target.user);
      if (actionMatch[2] === 'toggle') return handleToggleUser(request, db, target.user);
      if (actionMatch[2] === 'ships') return handleUpdateShips(request, db, target.user);
      return handleResetPassword(request, db, target.user);
    }

    const deleteMatch = /^\/api\/admin\/users\/(\d+)$/.exec(pathname);
    if (deleteMatch && method === 'DELETE') {
      const target = await getTargetUser(deleteMatch[1], db);
      if (target.response) return target.response;
      return handleDeleteUser(request, db, target.user);
    }
  }

  return json({ message: 'Endpoint tidak ditemukan.' }, 404);
}

/* ---------- Entry point Worker ---------- */

/* Seed SUPERADMIN cukup sekali per instance Worker, bukan setiap request. */
let seedPromise = null;

function ensureSeeded(db) {
  if (!seedPromise) {
    seedPromise = db.seedSuperadmin().catch((error) => {
      seedPromise = null;
      throw error;
    });
  }
  return seedPromise;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    /* Selain /api/*, sajikan file frontend langsung dari folder frontend/. */
    if (!url.pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    try {
      const config = getConfig(env);
      const db = createDatabase(env.DB, config);
      await ensureSeeded(db);
      return await handleApi(request, db, config, url);
    } catch (error) {
      console.error('Kesalahan API:', error);
      return json({ message: 'Terjadi kesalahan pada server.' }, 500);
    }
  }
};
