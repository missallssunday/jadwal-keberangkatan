/*
 * Ekspor data dari database SQLite lokal (backend/data/jadwal-kapal.db)
 * menjadi berkas yang siap diimpor ke Cloudflare D1.
 *
 * Hasil:
 * - database/migration/data.sql : INSERT untuk users, user_settings, user_ships, user_routes
 * - database/migration/media/*  : logo/foto diekspor sebagai file gambar
 *
 * Catatan: gambar TIDAK dimasukkan ke SQL karena D1 membatasi panjang satu
 * statement SQL 100 KB, sedangkan satu gambar bisa ~1 MB. Unggah ulang gambar
 * melalui aplikasi setelah deploy (data aslinya tetap tersimpan di file ini).
 *
 * Jalankan: npm run db:export
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = path.join(ROOT, 'backend', 'data', 'jadwal-kapal.db');
const OUT_DIR = path.join(ROOT, 'database', 'migration');
const MEDIA_DIR = path.join(OUT_DIR, 'media');

function sqlValue(value) {
  if (value === null || value === undefined) return 'NULL';
  if (typeof value === 'number') return Number.isFinite(value) ? String(value) : 'NULL';
  return `'${String(value).replace(/'/g, "''")}'`;
}

function insertSql(table, columns, row) {
  const values = columns.map((column) => sqlValue(row[column])).join(', ');
  return `INSERT OR REPLACE INTO ${table} (${columns.join(', ')}) VALUES (${values});`;
}

if (!fs.existsSync(SOURCE)) {
  console.error(`Database lokal tidak ditemukan: ${SOURCE}`);
  process.exit(1);
}

/* Salin database (termasuk WAL) agar file asli tidak tersentuh. */
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'jadwal-kapal-export-'));
for (const suffix of ['', '-wal', '-shm']) {
  const file = SOURCE + suffix;
  if (fs.existsSync(file)) fs.copyFileSync(file, path.join(tempDir, 'jadwal-kapal.db' + suffix));
}

const db = new DatabaseSync(path.join(tempDir, 'jadwal-kapal.db'));
fs.mkdirSync(MEDIA_DIR, { recursive: true });

const lines = [];
lines.push('-- Data migrasi dari database lokal ke Cloudflare D1.');
lines.push('-- Dibuat otomatis oleh scripts/export-local-data.js. JANGAN diunggah ke GitHub.');
lines.push('-- Jalankan: npm run db:import');
lines.push('');

const users = db.prepare('SELECT * FROM users ORDER BY id').all();
for (const row of users) {
  lines.push(
    insertSql(
      'users',
      [
        'id',
        'username',
        'username_key',
        'name',
        'password_hash',
        'role',
        'enabled',
        'expires_at',
        'created_at',
        'updated_at'
      ],
      row
    )
  );
}
lines.push(`-- ${users.length} user`);

const settings = db.prepare('SELECT * FROM user_settings ORDER BY user_id, key').all();
for (const row of settings) lines.push(insertSql('user_settings', ['user_id', 'key', 'value'], row));

const ships = db.prepare('SELECT * FROM user_ships ORDER BY user_id, sort_order, id').all();
for (const row of ships) lines.push(insertSql('user_ships', ['id', 'user_id', 'name', 'sort_order'], row));

const routes = db.prepare('SELECT * FROM user_routes ORDER BY user_id, sort_order, id').all();
for (const row of routes) lines.push(insertSql('user_routes', ['id', 'user_id', 'time', 'route', 'sort_order'], row));

lines.push('');
lines.push('-- Sesi login, kode aktivitas, dan tabel lama "settings" tidak dimigrasi.');
lines.push('-- Semua user perlu login ulang setelah migrasi (wajar dan lebih aman).');
lines.push('');

fs.writeFileSync(path.join(OUT_DIR, 'data.sql'), lines.join('\n'), 'utf8');

/* Gambar disimpan sebagai file agar bisa diunggah ulang lewat aplikasi. */
const EXT = { png: 'png', jpg: 'jpg', jpeg: 'jpeg', webp: 'webp', 'svg+xml': 'svg' };
const media = db.prepare('SELECT user_id, kind, data FROM user_media ORDER BY user_id, kind').all();
let mediaCount = 0;
for (const row of media) {
  const match = /^data:image\/(png|jpe?g|webp|svg\+xml);base64,([a-z0-9+/=]+)$/i.exec(row.data);
  if (!match) {
    console.warn(`  Lewati media user #${row.user_id} (${row.kind}): format tidak dikenali.`);
    continue;
  }
  const ext = EXT[match[1].toLowerCase()] || 'bin';
  const file = path.join(MEDIA_DIR, `user-${row.user_id}-${row.kind}.${ext}`);
  fs.writeFileSync(file, Buffer.from(match[2], 'base64'));
  mediaCount += 1;
}

db.close();
fs.rmSync(tempDir, { recursive: true, force: true });

console.log('Ekspor selesai:');
console.log(`  - database/migration/data.sql (${users.length} user, ${ships.length} kapal, ${routes.length} rute, ${settings.length} pengaturan)`);
console.log(`  - database/migration/media/ (${mediaCount} gambar)`);
console.log('Impor ke D1: npm run db:import');
