# Sistem Pembuatan Jadwal Kapal

Website pembuatan jadwal keberangkatan kapal dengan dua jenis akun: **SUPERADMIN** dan **USER**. Nama perusahaan pada dokumen jadwal dapat diisi sendiri oleh setiap akun.

> **Mode online (Cloudflare):** versi yang berjalan di Cloudflare Workers + D1 ada di folder `worker/`, dengan konfigurasi `wrangler.jsonc`. Panduan lengkap: [`docs/DEPLOY.md`](docs/DEPLOY.md). Folder `backend/` tetap dipakai untuk mode lokal (Node.js + SQLite).

## Struktur Project

```
PROJECT/
├── frontend/           # Seluruh file web yang disajikan ke browser
│   ├── index.html      # Struktur halaman (login, jadwal kapal, dashboard admin)
│   ├── style.css       # Seluruh tampilan, warna, layout, dan responsivitas
│   ├── javascript.js   # Fungsi jadwal kapal + login, logout, dan manajemen akun
│   ├── manifest.json   # Konfigurasi PWA
│   ├── service-worker.js
│   └── assets/         # Logo aplikasi, ikon PWA, dan gambar pendukung
├── assets/
│   └── images/         # Sumber logo dan foto-foto kapal
└── backend/
    ├── server.js       # Server HTTP, API autentikasi, dan file statis
    ├── database.js     # Skema dan akses database SQLite
    ├── security.js     # Hash password, token sesi, validasi
    ├── config.js       # Konfigurasi (.env)
    ├── package.json
    └── data/           # Database dibuat otomatis di sini
```

## Menjalankan

1. Install **Node.js 22.13+** (disarankan Node 22 LTS atau Node 24) dari <https://nodejs.org>.
2. Buka terminal di folder project ini, lalu jalankan:

   ```bash
   node backend/server.js
   ```

   Atau dari folder `backend`:

   ```bash
   npm start
   ```

3. Buka <http://localhost:3000> di browser.
4. Untuk akses dari perangkat lain dalam jaringan yang sama, buka alamat **Jaringan** yang tampil di terminal (contoh `http://192.168.1.10:3000`).

Tidak ada dependensi npm yang perlu di-install. Backend memakai modul bawaan Node.js (`node:http`, `node:sqlite`).

## Memasang sebagai Aplikasi (PWA)

1. Buka aplikasi melalui **Google Chrome** pada perangkat Android.
2. Tekan menu tiga titik, lalu pilih **Instal aplikasi** atau **Tambahkan ke layar utama**.
3. Aplikasi terpasang dengan nama **JADWAL KEBERANGKATAN** dan ikon dari `frontend/assets/icons/`.
4. Setelah dipasang, aplikasi dibuka dalam mode **standalone** (tanpa address bar).

> PWA memerlukan koneksi aman: **HTTPS** atau `localhost`. Untuk akses dari HP melalui alamat IP jaringan, gunakan reverse proxy HTTPS.

## Akun Awal

| Informasi | Data |
| --- | --- |
| Username | `ELDHI` |
| Password | `270900` |
| Role | SUPERADMIN |

> **Penting:** ganti `SUPERADMIN_PASSWORD` sebelum dipakai di lingkungan nyata. Salin `backend/.env.example` menjadi `backend/.env` lalu sesuaikan.

## Alur Sistem

1. SUPERADMIN login, lalu diarahkan ke halaman **Manajemen Akun USER**.
2. SUPERADMIN membuat akun USER sekaligus mengatur **daftar nama kapal** milik akun tersebut. Setiap akun otomatis aktif selama **30 hari**.
3. Halaman login menampilkan **kode aktivitas acak 5 digit** yang dibuat oleh server. Kode ini diperbarui otomatis setiap halaman login dibuka dan setelah setiap percobaan login.
4. USER login dengan username, password, dan mengetik ulang 5 digit kode aktivitas tersebut. Kode hanya dapat dipakai sekali.
5. Sistem memeriksa role, status akun, masa aktif, dan kode aktivitas dari database di server.
6. USER diarahkan ke halaman pembuatan jadwal kapal yang sudah ada.
7. SUPERADMIN dapat memperpanjang 30 hari, mengaktifkan/menonaktifkan, mereset password, mengubah daftar nama kapal, dan menghapus akun.
8. Setiap USER hanya melihat nama kapal yang diatur untuk akunnya sendiri; daftar ini tersimpan di database berdasarkan ID akun.

## Catatan Keamanan

- Password disimpan sebagai hash **scrypt** bersalt, bukan teks biasa.
- Sesi login memakai token acak di cookie `HttpOnly` + `SameSite=Strict`; token disimpan sebagai hash di database.
- Semua endpoint manajemen akun diperiksa role-nya di backend, bukan hanya di tampilan.
- Kode aktivitas dibuat acak oleh server, hanya berlaku sekali pakai, dan kedaluwarsa setelah 10 menit.
- Masa aktif diperiksa dari timestamp server/database, sehingga tidak bisa dimanipulasi dari browser.
- Akun yang dinonaktifkan atau kedaluwarsa langsung kehilangan seluruh sesinya, dan pengguna otomatis dikembalikan ke halaman login.
- Perubahan akun (tambah, perpanjang, ON/OFF, reset password, hapus) hanya bisa dilakukan oleh SUPERADMIN yang sedang login.
- Jika sistem dipakai lewat internet, jalankan di belakang reverse proxy **HTTPS** dan set `TRUST_PROXY=true`.

## Penyimpanan Data

- **Data akun, role, status, masa aktif, daftar nama kapal per akun, rute & jam keberangkatan per akun, pengaturan pribadi akun** (misalnya nama perusahaan), serta **logo perusahaan, logo tengah, dan foto kapal**: database SQLite terpusat di `backend/data/jadwal-kapal.db`.
- **Data jadwal kapal** (hari, tanggal, dan pilihan nama kapal per jam): tersimpan di browser perangkat, dipisahkan per akun dengan kunci penyimpanan berakhiran ID akun (`:u<ID>`), sehingga data antar-USER tidak tercampur.
- Logo dan foto tersimpan permanen di database berdasarkan ID akun, sehingga tetap tersedia setelah refresh, logout, login kembali, maupun pergantian hari. Rute dan jam keberangkatan juga tetap tersedia karena disimpan di database dan hanya dihapus oleh pemilik akun.

## Troubleshooting

- **`ExperimentalWarning: SQLite is an experimental feature`** saat memulai di Node 22: peringatan ini normal dan tidak mengganggu. Modul SQLite bawaan Node tetap berfungsi.
- **Port 3000 sudah dipakai**: ubah `PORT` di `backend/.env` (atau variabel lingkungan) lalu jalankan ulang.
- **Tidak bisa diakses dari HP/perangkat lain**: pastikan perangkat berada di jaringan yang sama, gunakan alamat Jaringan yang tampil di terminal, dan izinkan Node.js pada firewall Windows.
- **Kode aktivitas tidak muncul**: pastikan backend berjalan, lalu muat ulang halaman login. Kode dibuat otomatis oleh server.

