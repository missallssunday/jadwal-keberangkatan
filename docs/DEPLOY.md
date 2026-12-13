# Panduan Deploy Online: GitHub + Cloudflare Workers + D1

Panduan ini mengubah sistem yang tadinya berjalan di komputer lokal menjadi sistem online
yang bisa diakses dari mana saja. Kerjakan berurutan, satu per satu.

## Arsitektur

```
GitHub            → menyimpan source code & version control
Cloudflare Workers → menjalankan backend/API + menyajikan frontend
Cloudflare D1     → database online (akun, masa aktif, kapal, rute, gambar)
```

Folder `backend/` (Node.js + SQLite) tetap ada untuk pemakaian lokal.
Versi online memakai folder `worker/` dan konfigurasi `wrangler.jsonc`.

---

## 1. Prasyarat

- Akun GitHub (source code sudah diunggah).
- Akun Cloudflare: buat gratis di <https://dash.cloudflare.com/sign-up>.
- Node.js 22+ dan Git sudah terpasang (di komputer ini: Node 24, Git 2.56).
- Buka PowerShell di folder project ini:

  ```powershell
  cd "D:\JADWAL KAPAL DUMAI"
  npm.cmd install
  ```

  > Jika `npm` diblokir kebijakan PowerShell, gunakan `npm.cmd` seperti di atas.

## 2. Upload semua file terbaru ke GitHub

File baru (`worker/`, `database/`, `wrangler.jsonc`, `package.json`, `scripts/`, `docs/`)
harus ikut diunggah:

```powershell
git add .
git status --short          # pastikan .env, .dev.vars, backend/data, migration TIDAK muncul
git commit -m "Siapkan versi Cloudflare Workers + D1"
git push
```

Jika repository ini belum terhubung ke GitHub:

```powershell
git remote add origin https://github.com/USERNAME/jadwal-kapal-dumai.git
git push -u origin main
```

> **Jangan pernah** mengunggah `backend/.env`, `.dev.vars`, `backend/data/`, atau `database/migration/`.
> Semuanya sudah masuk `.gitignore` dan berisi data rahasia user.

## 3. Login ke Cloudflare

```powershell
npx.cmd wrangler login
```

Browser akan terbuka → login → klik **Allow**. Cek berhasil:

```powershell
npx.cmd wrangler whoami
```

## 4. Buat database D1

```powershell
npx.cmd wrangler d1 create jadwal-kapal-db
```

Perintah ini menampilkan `database_id`. **Salin nilai tersebut** ke `wrangler.jsonc`:

```jsonc
"database_id": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

## 5. Isi database

Terapkan skema tabel:

```powershell
npm.cmd run db:schema
```

Impor data dari database lokal (akun, kapal, rute, pengaturan):

```powershell
npm.cmd run db:export
npm.cmd run db:import
```

> Gambar (logo/foto) tidak bisa diimpor lewat SQL karena batas 100 KB per statement D1.
> Hasil ekspornya tersimpan di `database/migration/media/` untuk diunggah ulang lewat aplikasi
> setelah deploy (lihat langkah 8).

## 6. Secret produksi

Password SUPERADMIN untuk pembuatan database kosong, disimpan terenkripsi di Cloudflare
(tidak pernah masuk GitHub):

```powershell
npx.cmd wrangler secret put SUPERADMIN_PASSWORD
```

Opsional (variabel biasa di `wrangler.jsonc` bagian `vars`): `SUPERADMIN_USERNAME`,
`SUPERADMIN_NAME`, `SESSION_HOURS`.

> Karena database sudah berisi akun SUPERADMIN hasil migrasi, password login tetap memakai
> password lama sampai Anda menggantinya dari aplikasi.

## 7. Deploy

```powershell
npm.cmd run deploy
```

Wrangler menampilkan alamat online, contoh:

```
https://jadwal-kapal-dumai.NAMA-SUBDOMAIN.workers.dev
```

Buka alamat tersebut di browser.

## 8. Uji sistem

1. Login sebagai SUPERADMIN.
2. Buka halaman **Manajemen Akun USER**.
3. Pastikan daftar user muncul dengan tanggal masa aktif yang benar.
4. Buat user baru → masa aktif otomatis 30 hari.
5. Perpanjangan hanya bisa dilakukan setelah masa aktif habis. Untuk menguji:
   - Matikan akun lalu coba login sebagai user → ditolak.
   - Lewat admin: tombol perpanjang pada akun yang kedaluwarsa → aktif kembali 30 hari.
6. Unggah logo/foto akun yang diekspor di `database/migration/media/`.
7. Buka dari HP/perangkat lain → login dengan akun yang sama → data harus sama
   (karena semua perangkat membaca database D1 yang sama).

Contoh mengosongkan masa aktif untuk pengujian (opsional, remote):

```powershell
npx.cmd wrangler d1 execute jadwal-kapal-db --remote --command "UPDATE users SET expires_at = 0 WHERE username_key = 'dumai'"
```

## 9. Deployment otomatis dari GitHub

Setiap `git push` ke `main` akan otomatis men-deploy ulang lewat Workers Builds:

1. Buka <https://dash.cloudflare.com> → **Workers & Pages**.
2. Pilih Worker `jadwal-kapal-dumai`.
3. Masuk **Settings** → **Build** (Workers Builds).
4. Klik **Connect** pada bagian Git Repository → pilih repository GitHub
   `jadwal-kapal-dumai` → branch `main`.
5. Build command: `npm install` (atau kosongkan jika sudah terdeteksi).
   Deploy command: `npx wrangler deploy`.
6. Simpan. Uji dengan mengubah satu file, commit, dan push → Cloudflare otomatis deploy.

> Perpanjangan masa aktif user **tidak** memicu deployment. Data masa aktif diperbarui
> langsung di database D1 melalui API admin, jadi langsung berlaku tanpa upload ulang.

## 10. Domain kustom (opsional)

Jika Anda punya domain (mis. `dumai.example.com`):

1. Worker → **Settings** → **Domains & Routes** → **Add** → **Custom domain**.
2. Masukkan domain → **Add domain**.
3. Ikuti petunjuk DNS yang ditampilkan Cloudflare.

Tanpa domain kustom, alamat `*.workers.dev` sudah bisa dipakai permanen.

## 11. Catatan penting

- **Paket Workers:** login memakai `scrypt` (sengaja lambat untuk keamanan, ±64 ms CPU).
  Workers **Free** dibatasi 10 ms CPU per request, sehingga login berisiko gagal
  (`Error 1102`). Workers **Paid ($5/bulan)** memberikan 30 detik CPU dan sangat
  disarankan untuk sistem ini.
- **Keamanan:** semua endpoint admin memeriksa role SUPERADMIN di backend. User tidak
  bisa mengubah masa aktifnya sendiri. Kedaluwarsa dihitung dari waktu server, bukan
  waktu perangkat.
- **Batas gambar:** D1 membatasi satu baris maksimal 2 MB, jadi aplikasi membatasi
  gambar ±1,9 MB.
- **Database lokal** tetap tersimpan di `backend/data/` sebagai cadangan. Jangan dihapus.
