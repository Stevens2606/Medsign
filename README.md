# MedSign PQ

Layanan verifikasi integritas citra rontgen berbasis tanda tangan digital hibrida pascakuantum (ECDSA P-256 + ML-DSA-65).
Kelompok 17, D3 Teknologi Informasi, Institut Teknologi Del.

## Tampilan

### Halaman pengguna

| Beranda | Paket dan harga |
|---|---|
| ![Beranda](docs/screenshots/beranda.png) | ![Paket dan harga](docs/screenshots/paket.png) |

| Dashboard | Tandatangani citra |
|---|---|
| ![Dashboard pengguna](docs/screenshots/dashboard-pengguna.png) | ![Tandatangani](docs/screenshots/tandatangani.png) |

![Cek keaslian](docs/screenshots/cek-keaslian.png)

### Panel admin (Kelola Situs)

![Ringkasan admin](docs/screenshots/admin-ringkasan.png)

| Paket dan harga | Pengguna |
|---|---|
| ![Admin paket](docs/screenshots/admin-paket.png) | ![Admin pengguna](docs/screenshots/admin-pengguna.png) |

![Admin pesanan](docs/screenshots/admin-pesanan.png)

## Fitur

**Untuk fasyankes dan perorangan**

1. Daftar dan masuk akun. Kunci ECDSA dan ML-DSA dibuat otomatis dan disimpan terenkripsi.
2. Tandatangani citra rontgen PNG/JPG. Tanda tangan disisipkan ke metadata PNG (chunk `medsignpq`).
3. Cek keaslian publik tanpa login: ASLI, TIDAK ASLI (citra diubah atau tanda tangan tidak valid), atau belum ditandatangani.
4. Dashboard: paket aktif, kuota, dan riwayat penandatanganan.
5. Pembelian paket lewat Midtrans (mode sandbox untuk pengujian).

**Untuk admin (Kelola Situs)**

1. Ringkasan: jumlah pengguna, citra ditandatangani, pendapatan, dan grafik aktivitas 14 hari.
2. Paket dan Harga: ubah harga, kuota, dan masa aktif paket, atau tambah paket baru.
3. Pengguna: ubah paket, aktifkan atau nonaktifkan akun, jadikan admin, atur ulang sandi.
4. Pesanan: pantau pembayaran dan riwayat aktivasi paket.
5. Pengaturan: pengumuman dan pengaturan situs.

## Cara menjalankan

Butuh Python 3.10+ dan PostgreSQL 14+ (diuji pada PostgreSQL 17). Pustaka `cryptography` versi 46 ke atas sudah mendukung ML-DSA.

1. Buat database kosong, misalnya `medsignpq`, lewat pgAdmin atau `psql`.
2. Pasang pustaka:

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

3. Atur variabel lingkungan (PowerShell, tempel semua baris sekaligus di jendela yang sama):

```
$env:DATABASE_URL="postgresql://postgres:SANDI_DB@localhost:5432/medsignpq"
$env:ADMIN_EMAILS="email-admin@contoh.com"
$env:ADMIN_PASSWORD="sandi-admin-awal"
$env:MIDTRANS_SERVER_KEY="SB-Mid-server-xxxx"
```

4. Jalankan:

```
python app.py
```

Buka http://127.0.0.1:5000. Tabel dibuat otomatis saat pertama kali jalan, dan akun admin dibuat dari `ADMIN_EMAILS` (email pertama) dan `ADMIN_PASSWORD`. Setelah akun admin ada, `ADMIN_PASSWORD` boleh dihapus dari lingkungan.

## Variabel lingkungan

| Variabel | Fungsi |
|---|---|
| `DATABASE_URL` | Alamat PostgreSQL. Karakter khusus pada sandi harus di-URL-encode. |
| `SECRET_KEY` | Kunci sesi Flask. Wajib diisi saat hosting. |
| `KEY_ENCRYPTION_KEY` | Kunci untuk mengenkripsi kunci privat semua pengguna.