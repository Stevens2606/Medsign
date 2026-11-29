# MedSign PQ

Layanan verifikasi integritas citra rontgen berbasis tanda tangan digital hibrida pascakuantum (ECDSA P-256 + ML-DSA-65).
Kelompok 17, D3 Teknologi Informasi, Institut Teknologi Del.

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
| `KEY_ENCRYPTION_KEY` | Kunci untuk mengenkripsi kunci privat semua pengguna. Wajib diisi saat hosting dan harus dicadangkan. |
| `COOKIE_SECURE` | Isi `1` saat memakai HTTPS. |
| `ADMIN_EMAILS` | Daftar email admin, dipisah koma. |
| `ADMIN_PASSWORD` | Sandi awal akun admin pertama. |
| `MIDTRANS_SERVER_KEY` | Server Key Midtrans. Awalan `SB-` otomatis dikenali sebagai sandbox. |

Daftar lengkap dan komentar tiap variabel ada di bagian atas `app.py`.

## Struktur

```
app.py            halaman, akun, admin, pembayaran, akses database (PostgreSQL)
crypto_core.py    hash SHA3-256, tanda tangan dan verifikasi hibrida, metadata PNG
templates/        halaman HTML (Jinja2), termasuk halaman admin
static/           CSS dan logo
```

## Catatan keamanan

* Jangan pernah mengunggah `.env`, kunci Midtrans, sandi database, atau file kunci server ke GitHub. Semuanya sudah dikecualikan lewat `.gitignore`.
* `KEY_ENCRYPTION_KEY` adalah kunci untuk membuka kunci privat semua pengguna. Simpan cadangannya di tempat aman. Kalau hilang, tanda tangan baru tidak bisa dibuat untuk akun yang sudah ada.
* Ganti Server Key Midtrans dan sandi admin jika pernah tertulis di tempat yang bisa dilihat orang lain.
* Kirim citra bertanda tangan sebagai dokumen atau file, bukan foto WhatsApp, karena kompresi foto menghapus metadata.

## Hosting

Aplikasi butuh PostgreSQL. Layanan gratis yang tidak menyediakan PostgreSQL (misalnya PythonAnywhere gratis) tidak cocok. Gunakan VPS, atau PostgreSQL eksternal seperti Neon atau Supabase lewat `DATABASE_URL`. Untuk pembayaran sungguhan, Midtrans perlu mode produksi, dan URL notifikasi webhook harus diarahkan ke domain aplikasi.
