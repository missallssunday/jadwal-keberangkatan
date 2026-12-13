'use strict';

const crypto = require('node:crypto');

const SCRYPT_PREFIX = 'scrypt';
const SCRYPT_KEYLENGTH = 64;

/* Password disimpan sebagai: scrypt:<salt hex>:<hash hex> */
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, SCRYPT_KEYLENGTH);
  return `${SCRYPT_PREFIX}:${salt.toString('hex')}:${hash.toString('hex')}`;
}

function verifyPassword(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 3 || parts[0] !== SCRYPT_PREFIX) return false;
  try {
    const salt = Buffer.from(parts[1], 'hex');
    const expected = Buffer.from(parts[2], 'hex');
    if (!salt.length || !expected.length) return false;
    const actual = crypto.scryptSync(String(password), salt, expected.length);
    return crypto.timingSafeEqual(actual, expected);
  } catch (error) {
    return false;
  }
}

function randomToken() {
  return crypto.randomBytes(32).toString('base64url');
}

/* Kode aktivitas 5 digit angka acak (selalu 5 digit, tanpa nol di depan). */
function randomFiveDigitCode() {
  return String(crypto.randomInt(10000, 100000));
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

/* Perbandingan teks yang tahan timing attack. */
function safeEqualText(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a)).digest();
  const hashB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function parseCookies(header) {
  const cookies = {};
  String(header || '')
    .split(';')
    .forEach((part) => {
      const index = part.indexOf('=');
      if (index === -1) return;
      const key = part.slice(0, index).trim();
      if (!key) return;
      try {
        cookies[key] = decodeURIComponent(part.slice(index + 1).trim());
      } catch (error) {
        cookies[key] = part.slice(index + 1).trim();
      }
    });
  return cookies;
}

function validateUsername(value) {
  return /^[A-Za-z0-9._-]{3,32}$/.test(String(value || ''));
}

function validateName(value) {
  const name = String(value || '').trim();
  return name.length >= 2 && name.length <= 80;
}

function validatePassword(value) {
  const password = String(value || '');
  return password.length >= 6 && password.length <= 128;
}

module.exports = {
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
};
