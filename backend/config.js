'use strict';

const fs = require('node:fs');
const path = require('node:path');

/* Memuat backend/.env tanpa dependensi tambahan (dotenv). */
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const result = {};
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/.exec(line);
    if (!match) continue;
    let value = match[2];
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    result[match[1]] = value;
  }
  return result;
}

const fileEnv = loadEnvFile(path.join(__dirname, '.env'));
const env = { ...fileEnv, ...process.env };

const config = {
  port: Number(env.PORT) || 3000,
  host: env.HOST || '0.0.0.0',
  superadminUsername: String(env.SUPERADMIN_USERNAME || 'ELDHI'),
  superadminPassword: String(env.SUPERADMIN_PASSWORD || '270900'),
  superadminName: String(env.SUPERADMIN_NAME || 'Muhammad Eldhi'),
  sessionHours: Math.max(1, Number(env.SESSION_HOURS) || 12),
  userDurationDays: 30,
  dbPath: env.DB_PATH
    ? path.resolve(__dirname, env.DB_PATH)
    : path.join(__dirname, 'data', 'jadwal-kapal.db'),
  trustProxy: String(env.TRUST_PROXY || '').toLowerCase() === 'true'
};

module.exports = config;
