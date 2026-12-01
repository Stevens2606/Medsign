"""
app.py
Aplikasi web MedSign PQ (versi 5 - PostgreSQL atau SQLite + panel admin).
Jalankan:  python app.py   lalu buka http://127.0.0.1:5000
Database: kalau DATABASE_URL diisi, memakai PostgreSQL (disarankan untuk produksi).
Kalau DATABASE_URL kosong, memakai SQLite di folder instance (cukup untuk demo / hosting gratis).
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import urllib.request
from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps
from pathlib import Path
from urllib.parse import quote

from cryptography.fernet import Fernet
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_file, session, url_for)
from PIL import UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

import crypto_core as cc

try:  # untuk QR code tautan cek (pip install "qrcode[pil]")
    import qrcode
except ImportError:  # kalau belum terinstal, halaman tetap jalan tanpa QR code
    qrcode = None

BASE_DIR = Path(__file__).resolve().parent
INSTANCE = Path(os.environ.get("MEDSIGN_INSTANCE", BASE_DIR / "instance"))
SIGNED_DIR = INSTANCE / "signed"
ALLOWED_EXT = {"png", "jpg", "jpeg"}

ORG_TYPES = ["Rumah Sakit", "Klinik Radiologi", "Laboratorium Radiologi",
             "Perorangan (tenaga/mahasiswa kesehatan)", "Lainnya"]
METODE_BAYAR = ["QRIS", "DANA", "GoPay", "OVO", "ShopeePay", "Transfer bank", "Tunai", "Gratis (mitra)"]

# Nilai awal paket dan pengaturan. Hanya dipakai SEKALI saat database masih kosong.
# Setelah itu semuanya diubah lewat halaman Admin, bukan lewat kode.
# (plan_key, nama, kuota, harga_rp, durasi_hari, kuota_per, aktif, bisa_dibayar, urutan)
# kuota_per: "masa" = kuota berlaku untuk seluruh masa aktif paket, "bulan" = kuota direset tiap bulan
DEFAULT_PLANS = [
    ("coba_gratis", "Coba Gratis", 5, 0, 7, "masa", True, False, 1),
    ("starter", "Starter", 30, 25000, 30, "masa", True, True, 2),
    ("uji_coba", "Mitra Uji Coba", 300, 0, 90, "bulan", True, False, 3),
    ("klinik", "Klinik", 500, 350000, 30, "bulan", True, True, 4),
    ("rumah_sakit", "Rumah Sakit", 2000, 750000, 30, "bulan", True, True, 5),
]
DEFAULT_SETTINGS = {
    "nomor_wa": os.environ.get("NOMOR_WA", "6281234567890"),  # format 62xxxxxxxxxx
    "link_form": os.environ.get("LINK_FORM", ""),             # Google Form pemesanan (opsional)
    "pengumuman": "",                                         # teks pengumuman di bagian atas halaman
    "pendaftaran_dibuka": "1",                                # 1 = orang baru boleh daftar
    "pembayaran_aktif": "1",                                  # 1 = tombol bayar Midtrans tampil
    "paket_awal": "coba_gratis",                              # paket otomatis untuk akun baru
}

# ---------------------------------------------------------------- PENGATURAN DATABASE
# DATABASE_URL: alamat PostgreSQL (disarankan untuk produksi), contoh
#   postgresql://postgres:SANDI@localhost:5432/medsignpq
# Kalau sandi mengandung karakter khusus (@ : / ? # %), tulis dalam bentuk URL-encoded.
# Kalau DATABASE_URL KOSONG, aplikasi memakai SQLite: file instance/medsign.db
# (cocok untuk demo atau hosting gratis, tidak disarankan untuk banyak pengguna sekaligus).
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
USE_SQLITE = not DATABASE_URL
if not USE_SQLITE:
    import psycopg
    from psycopg.rows import dict_row

# ---------------------------------------------------------------- PENGATURAN MIDTRANS
# Isi lewat environment variable, JANGAN ditulis langsung di kode.
# MIDTRANS_SERVER_KEY : Server Key dari dashboard Midtrans (sandbox diawali "SB-Mid-server-").
# Mode sandbox/produksi ditentukan otomatis dari awalan "SB-" pada key tersebut.
MIDTRANS_SERVER_KEY = os.environ.get("MIDTRANS_SERVER_KEY", "").strip()
MIDTRANS_SANDBOX = MIDTRANS_SERVER_KEY.startswith("SB-") or not MIDTRANS_SERVER_KEY
SNAP_URL = ("https://app.sandbox.midtrans.com" if MIDTRANS_SANDBOX else "https://app.midtrans.com") \
    + "/snap/v1/transactions"
STATUS_URL = ("https://api.sandbox.midtrans.com" if MIDTRANS_SANDBOX else "https://api.midtrans.com") \
    + "/v2/{order_id}/status"

# ---------------------------------------------------------------- PENGATURAN EMAIL (OTP)
# Kode OTP pendaftaran dikirim lewat SMTP. Isi lewat environment variable:
#   SMTP_HOST     contoh smtp.gmail.com
#   SMTP_PORT     587 (STARTTLS, default) atau 465 (SSL)
#   SMTP_USER     alamat email pengirim
#   SMTP_PASSWORD sandi aplikasi (untuk Gmail: "App password", bukan sandi login biasa)
#   SMTP_FROM     (opsional) tampilan pengirim, default sama dengan SMTP_USER
# Kalau SMTP_HOST belum diisi, kode OTP hanya dicetak di terminal server (khusus uji lokal).
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or 587)
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "").strip() or SMTP_USER
OTP_BERLAKU_MENIT = 10       # kode kedaluwarsa setelah sekian menit
OTP_MAKS_SALAH = 5           # salah memasukkan kode lebih dari ini, harus minta kode baru
OTP_JEDA_KIRIM_DETIK = 60    # jarak minimum antar pengiriman kode ke email yang sama

app = Flask(__name__, instance_path=str(INSTANCE))
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Setelah web memakai HTTPS, set environment variable COOKIE_SECURE=1
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"


# ------------------------------------------------------------------ setup
def _load_or_create(path: Path, make) -> bytes:
    if not path.exists():
        path.write_bytes(make())
    return path.read_bytes()


INSTANCE.mkdir(exist_ok=True)
SIGNED_DIR.mkdir(exist_ok=True)
app.secret_key = os.environ.get("SECRET_KEY") or _load_or_create(
    INSTANCE / "flask.key", lambda: secrets.token_hex(32).encode()).decode()
FERNET = Fernet(os.environ.get("KEY_ENCRYPTION_KEY") or _load_or_create(
    INSTANCE / "kek.key", Fernet.generate_key))

SCHEMA = """
CREATE TABLE IF NOT EXISTS plans (
    plan_key TEXT PRIMARY KEY,
    nama TEXT NOT NULL,
    kuota INTEGER NOT NULL,
    harga_rp INTEGER NOT NULL DEFAULT 0,
    durasi_hari INTEGER NOT NULL,
    kuota_per TEXT NOT NULL DEFAULT 'masa',
    aktif BOOLEAN NOT NULL DEFAULT TRUE,
    bisa_dibayar BOOLEAN NOT NULL DEFAULT FALSE,
    urutan INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS settings (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    org_name TEXT NOT NULL,
    org_type TEXT NOT NULL,
    pic_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    phone TEXT,
    password_hash TEXT NOT NULL,
    ec_public TEXT NOT NULL,
    ml_public TEXT NOT NULL,
    ec_private_enc TEXT NOT NULL,
    ml_private_enc TEXT NOT NULL,
    plan TEXT NOT NULL REFERENCES plans(plan_key),
    plan_start TEXT NOT NULL,
    plan_until TEXT NOT NULL,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_registrations (
    email TEXT PRIMARY KEY,
    org_name TEXT NOT NULL,
    org_type TEXT NOT NULL,
    pic_name TEXT NOT NULL,
    phone TEXT,
    password_hash TEXT NOT NULL,
    otp_hash TEXT NOT NULL,
    otp_expires TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_sent TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS signatures (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    filename TEXT NOT NULL,
    description TEXT,
    image_hash TEXT NOT NULL,
    width INTEGER,
    height INTEGER,
    signed_at TEXT NOT NULL,
    file_path TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activations (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    plan TEXT NOT NULL,
    harga_rp INTEGER NOT NULL,
    metode TEXT,
    catatan TEXT,
    admin_email TEXT,
    activated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS verifications (
    id SERIAL PRIMARY KEY,
    signature_id TEXT,
    result TEXT NOT NULL,
    checked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    order_id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id),
    plan TEXT NOT NULL,
    amount INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    payment_type TEXT,
    redirect_url TEXT,
    created_at TEXT NOT NULL,
    paid_at TEXT
);
"""


SCHEMA_SQLITE = SCHEMA.replace("SERIAL PRIMARY KEY", "INTEGER PRIMARY KEY AUTOINCREMENT")


class _Hasil:
    """Pengganti hasil query untuk INSERT ... RETURNING id di SQLite."""

    def __init__(self, new_id):
        self._id = new_id

    def fetchone(self):
        return {"id": self._id}


def _dict_row_sqlite(cursor, row):
    return {col[0]: row[i] for i, col in enumerate(cursor.description)}


class DB:
    """Pembungkus tipis koneksi database.
    PostgreSQL: tanda tanya (?) pada query otomatis menjadi %s.
    SQLite: query dipakai apa adanya; RETURNING id diganti dengan lastrowid."""

    def __init__(self, conn, sqlite=False):
        self.conn = conn
        self.sqlite = sqlite

    def execute(self, sql, args=()):
        if not self.sqlite:
            return self.conn.execute(sql.replace("?", "%s"), args)
        returning = False
        bersih = sql.rstrip()
        if bersih.upper().endswith("RETURNING ID"):
            sql, returning = bersih[: -len("RETURNING ID")], True
        cur = self.conn.execute(sql, args)
        return _Hasil(cur.lastrowid) if returning else cur

    def script(self, sql):
        """Menjalankan beberapa perintah sekaligus (dipakai untuk membuat tabel)."""
        if self.sqlite:
            self.conn.executescript(sql)
        else:
            self.conn.execute(sql)

    def commit(self):
        self.conn.commit()

    def close(self):
        self.conn.close()


def raw_db():
    if USE_SQLITE:
        conn = sqlite3.connect(str(INSTANCE / "medsign.db"), timeout=30)
        conn.row_factory = _dict_row_sqlite
        conn.execute("PRAGMA foreign_keys = ON")
        return DB(conn, sqlite=True)
    return DB(psycopg.connect(DATABASE_URL, row_factory=dict_row))


def get_db():
    if "db" not in g:
        g.db = raw_db()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db():
    """Membuat tabel, lalu mengisi paket dan pengaturan awal kalau masih kosong."""
    db = raw_db()
    try:
        db.script(SCHEMA_SQLITE if USE_SQLITE else SCHEMA)
        if db.execute("SELECT COUNT(*) AS n FROM plans").fetchone()["n"] == 0:
            for p in DEFAULT_PLANS:
                db.execute(
                    """INSERT INTO plans (plan_key, nama, kuota, harga_rp, durasi_hari, kuota_per,
                       aktif, bisa_dibayar, urutan) VALUES (?,?,?,?,?,?,?,?,?)""", p)
        for name, value in DEFAULT_SETTINGS.items():
            db.execute("INSERT INTO settings (name, value) VALUES (?,?) ON CONFLICT (name) DO NOTHING",
                       (name, value))
        db.commit()
    finally:
        db.close()


def seed_admin():
    """Membuat akun admin pertama otomatis saat server dinyalakan.
    Syarat: ADMIN_EMAILS dan ADMIN_PASSWORD terisi (email pertama yang dipakai).
    Kalau akun dengan email itu sudah ada, tidak ada yang diubah.
    Admin berikutnya diatur dari halaman Admin > Pengguna."""
    emails = [e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "").split(",") if e.strip()]
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not emails or not password:
        return
    if len(password) < 8:
        print("[MedSign PQ] ADMIN_PASSWORD minimal 8 karakter, akun admin tidak dibuat.")
        return
    email = emails[0]
    db = raw_db()
    try:
        if db.execute("SELECT 1 AS x FROM users WHERE email = ?", (email,)).fetchone():
            return
        plan_key = "rumah_sakit"
        if not db.execute("SELECT 1 AS x FROM plans WHERE plan_key = ?", (plan_key,)).fetchone():
            plan_key = db.execute("SELECT plan_key FROM plans ORDER BY urutan LIMIT 1").fetchone()["plan_key"]
        ec_priv, ml_priv = cc.generate_keypairs()
        mulai = now_iso()
        sampai = (datetime.now() + timedelta(days=3650)).strftime("%Y-%m-%d %H:%M:%S")
        db.execute(
            """INSERT INTO users (org_name, org_type, pic_name, email, phone, password_hash,
               ec_public, ml_public, ec_private_enc, ml_private_enc, plan, plan_start, plan_until,
               is_admin, is_active, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            ("MedSign PQ (Admin)", "Lainnya", "Administrator", email, "", generate_password_hash(password),
             cc.public_to_pem(ec_priv.public_key()), cc.public_to_pem(ml_priv.public_key()),
             cc.encrypt_private(ec_priv, FERNET), cc.encrypt_private(ml_priv, FERNET),
             plan_key, mulai, sampai, True, True, mulai))
        db.commit()
        print(f"[MedSign PQ] Akun admin dibuat untuk {email}.")
    finally:
        db.close()


init_db()
seed_admin()


# ------------------------------------------------------------------ paket & pengaturan (dari database)
def _label_harga(harga_rp, kuota_per):
    if harga_rp == 0:
        return "Gratis"
    teks = "Rp" + f"{harga_rp:,}".replace(",", ".")
    return teks + ("/bulan" if kuota_per == "bulan" else "")


def plans():
    """Semua paket (dict berkunci plan_key), dimuat sekali per permintaan."""
    if "plans" not in g:
        rows = get_db().execute("SELECT * FROM plans ORDER BY urutan, plan_key").fetchall()
        g.plans = {r["plan_key"]: {
            "key": r["plan_key"], "nama": r["nama"], "kuota": r["kuota"],
            "harga_rp": r["harga_rp"], "harga": _label_harga(r["harga_rp"], r["kuota_per"]),
            "durasi_hari": r["durasi_hari"], "kuota_per": r["kuota_per"],
            "aktif": r["aktif"], "bisa_dibayar": r["bisa_dibayar"], "urutan": r["urutan"],
        } for r in rows}
    return g.plans


def settings():
    if "settings" not in g:
        rows = get_db().execute("SELECT name, value FROM settings").fetchall()
        g.settings = {r["name"]: r["value"] for r in rows}
    return g.settings


def setting(name, default=""):
    return settings().get(name, default)


def save_settings(values: dict):
    db = get_db()
    for name, value in values.items():
        db.execute("INSERT INTO settings (name, value) VALUES (?,?) "
                   "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value", (name, value))
    db.commit()
    g.pop("settings", None)


def paket_awal():
    key = setting("paket_awal", "coba_gratis")
    return key if key in plans() else next(iter(plans()))


def bayar_aktif():
    return bool(MIDTRANS_SERVER_KEY) and setting("pembayaran_aktif", "1") == "1"


@app.template_filter("tgl")
def format_tanggal(value):
    try:
        dt = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return value
    bulan = ["Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"]
    return f"{dt.day} {bulan[dt.month - 1]} {dt.year}, {dt:%H:%M} WIB"


@app.template_filter("rupiah")
def format_rupiah(value):
    return "Rp" + f"{int(value or 0):,}".replace(",", ".")


def beli_url(plan_key="starter", email=""):
    """Tautan cadangan Beli Paket (dipakai kalau Midtrans tidak aktif): Google Form atau WhatsApp tim."""
    link_form = setting("link_form")
    if link_form:
        return link_form
    nama = plans().get(plan_key, {}).get("nama", plan_key)
    pesan = f"Halo MedSign PQ, saya ingin membeli paket {nama}."
    if email:
        pesan += f" Email akun saya: {email}"
    return f"https://wa.me/{setting('nomor_wa')}?text=" + quote(pesan)


def qr_data_uri(text):
    """Membuat QR code dari teks (tautan cek) dalam bentuk data URI PNG untuk ditampilkan di HTML."""
    if qrcode is None:
        return None
    img = qrcode.make(text, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


# ------------------------------------------------------------------ auth
def current_user():
    uid = session.get("uid")
    if uid is None:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if user is not None and not user["is_active"]:
        session.clear()  # akun dinonaktifkan admin
        return None
    return user


def is_admin(user):
    return bool(user is not None and user["is_admin"])


@app.context_processor
def inject_user():
    user = current_user()
    return {"user": user, "PLANS": plans(), "is_admin": is_admin(user), "beli_url": beli_url,
            "pengumuman": setting("pengumuman")}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            flash("Silakan login terlebih dahulu.", "info")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not is_admin(current_user()):
            abort(404)
        return view(*args, **kwargs)
    return wrapper


def quota_used(user):
    """Jumlah citra yang sudah ditandatangani dalam periode kuota paket aktif."""
    plan = plans()[user["plan"]]
    if plan["kuota_per"] == "masa":
        mulai = user["plan_start"]
    else:
        mulai = datetime.now().strftime("%Y-%m-01 00:00:00")
    row = get_db().execute(
        "SELECT COUNT(*) AS n FROM signatures WHERE user_id = ? AND signed_at >= ?",
        (user["id"], mulai)).fetchone()
    return row["n"]


def plan_expired(user):
    return now_iso() > user["plan_until"]


def activate_plan(uid, plan_key, harga, metode, catatan, admin_email=None):
    """Mengaktifkan paket untuk pengguna dan mencatatnya sebagai aktivasi/penjualan."""
    plan = plans()[plan_key]
    mulai = now_iso()
    plan_until = (datetime.now() + timedelta(days=plan["durasi_hari"])).strftime("%Y-%m-%d %H:%M:%S")
    db = get_db()
    db.execute("UPDATE users SET plan = ?, plan_start = ?, plan_until = ? WHERE id = ?",
               (plan_key, mulai, plan_until, uid))
    db.execute(
        """INSERT INTO activations (user_id, plan, harga_rp, metode, catatan, admin_email, activated_at)
           VALUES (?,?,?,?,?,?,?)""",
        (uid, plan_key, harga, metode, catatan, admin_email, mulai))
    db.commit()
    return plan_until


# ------------------------------------------------------------------ Midtrans
def midtrans_request(method, url, payload=None):
    """Panggilan ke API Midtrans dengan Server Key (Basic auth). Memakai pustaka standar Python."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    auth = base64.b64encode((MIDTRANS_SERVER_KEY + ":").encode()).decode()
    req.add_header("Authorization", "Basic " + auth)
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode())


def sync_order(order, data):
    """Menyamakan status pesanan dengan data dari Midtrans. Paket diaktifkan tepat satu kali."""
    ts = data.get("transaction_status")
    fraud = data.get("fraud_status")
    ptype = data.get("payment_type")
    try:
        if int(float(data.get("gross_amount", order["amount"]))) != order["amount"]:
            return order["status"]
    except (TypeError, ValueError):
        return order["status"]

    if ts in ("capture", "settlement") and fraud in (None, "accept"):
        new = "paid"
    elif ts == "pending":
        new = "pending"
    elif ts == "expire":
        new = "expired"
    elif ts in ("deny", "cancel", "failure"):
        new = "failed"
    else:
        return order["status"]

    db = get_db()
    if new == "paid":
        cur = db.execute(
            "UPDATE orders SET status = 'paid', payment_type = ?, paid_at = ? WHERE id = ? AND status != 'paid'",
            (ptype, now_iso(), order["id"]))
        db.commit()
        if cur.rowcount == 1:  # baru berubah jadi lunas -> aktifkan paket (sekali saja)
            activate_plan(order["user_id"], order["plan"], order["amount"],
                          f"Midtrans ({ptype or '-'})", f"Pesanan {order['order_id']}")
        return "paid"
    db.execute("UPDATE orders SET status = ?, payment_type = COALESCE(?, payment_type) "
               "WHERE id = ? AND status != 'paid'", (new, ptype, order["id"]))
    db.commit()
    return new


# ------------------------------------------------------------------ halaman publik
@app.route("/")
def index():
    db = get_db()
    stats = {
        "fasyankes": db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"],
        "citra": db.execute("SELECT COUNT(*) AS n FROM signatures").fetchone()["n"],
        "cek": db.execute("SELECT COUNT(*) AS n FROM verifications").fetchone()["n"],
    }
    return render_template("index.html", stats=stats)


@app.route("/paket")
@login_required
def paket():
    """Halaman harga. Tidak ada di menu; muncul saat jatah habis / masa aktif berakhir."""
    user = current_user()
    pending = get_db().execute(
        "SELECT * FROM orders WHERE user_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 3",
        (user["id"],)).fetchall()
    return render_template("paket.html", bayar_aktif=bayar_aktif(), pending=pending)


@app.route("/paket/bayar/<plan_key>", methods=["POST"])
@login_required
def paket_bayar(plan_key):
    """Membuat pesanan dan mengarahkan pengguna ke halaman pembayaran Midtrans."""
    plan = plans().get(plan_key)
    if plan is None or not plan["aktif"] or not plan["bisa_dibayar"] or plan["harga_rp"] <= 0:
        abort(404)
    if not bayar_aktif():
        flash("Pembayaran otomatis belum diaktifkan. Silakan pesan lewat WhatsApp.", "error")
        return redirect(url_for("paket"))
    user = current_user()
    order_id = f"MSPQ-{plan_key[:3].upper()}-{user['id']}-{secrets.token_hex(4).upper()}"
    customer = {"first_name": user["pic_name"][:50], "email": user["email"]}
    if user["phone"]:
        customer["phone"] = user["phone"]
    body = {
        "transaction_details": {"order_id": order_id, "gross_amount": plan["harga_rp"]},
        "item_details": [{"id": plan_key, "price": plan["harga_rp"], "quantity": 1,
                          "name": f"Paket {plan['nama']} MedSign PQ"[:50]}],
        "customer_details": customer,
        "callbacks": {"finish": url_for("paket_selesai", _external=True)},
        "expiry": {"unit": "hours", "duration": 24},
    }
    try:
        resp = midtrans_request("POST", SNAP_URL, body)
        redirect_url = resp.get("redirect_url")
        if not redirect_url:
            raise ValueError(f"Respons Midtrans tanpa redirect_url: {resp}")
    except Exception:  # noqa: BLE001 - tampilkan pesan ramah, detail masuk log server
        app.logger.exception("Gagal membuat transaksi Midtrans")
        flash("Gagal membuat pembayaran. Periksa Server Key Midtrans dan koneksi internet, lalu coba lagi.", "error")
        return redirect(url_for("paket"))
    db = get_db()
    db.execute(
        """INSERT INTO orders (order_id, user_id, plan, amount, status, redirect_url, created_at)
           VALUES (?,?,?,?,?,?,?)""",
        (order_id, user["id"], plan_key, plan["harga_rp"], "pending", redirect_url, now_iso()))
    db.commit()
    return redirect(redirect_url)


@app.route("/paket/selesai")
@login_required
def paket_selesai():
    """Tujuan kembali dari Midtrans. Status pesanan dicek langsung ke Midtrans lalu paket diaktifkan."""
    order_id = request.args.get("order_id", "")
    user = current_user()
    order = get_db().execute(
        "SELECT * FROM orders WHERE order_id = ? AND user_id = ?", (order_id, user["id"])).fetchone()
    if order is None:
        flash("Pesanan tidak ditemukan.", "error")
        return redirect(url_for("paket"))
    status = order["status"]
    if status != "paid" and MIDTRANS_SERVER_KEY:
        try:
            data = midtrans_request("GET", STATUS_URL.format(order_id=order_id))
            status = sync_order(order, data)
        except Exception:  # noqa: BLE001
            app.logger.exception("Gagal mengecek status Midtrans")
    if status == "paid":
        user = current_user()
        flash(f"Pembayaran berhasil. Paket {plans()[order['plan']]['nama']} aktif sampai "
              f"{format_tanggal(user['plan_until'])}.", "success")
        return redirect(url_for("dashboard"))
    if status == "pending":
        flash("Pembayaran belum selesai. Selesaikan pembayaran, lalu cek status lagi di halaman paket.", "info")
        return redirect(url_for("paket"))
    flash("Pembayaran gagal atau sudah kedaluwarsa. Silakan pilih paket lagi.", "error")
    return redirect(url_for("paket"))


@app.route("/midtrans/notifikasi", methods=["POST"])
def midtrans_notifikasi():
    """Webhook dari Midtrans (butuh web yang bisa diakses internet). Tanda tangan notifikasi diverifikasi."""
    data = request.get_json(silent=True) or {}
    order_id = str(data.get("order_id", ""))
    raw = order_id + str(data.get("status_code", "")) + str(data.get("gross_amount", "")) + MIDTRANS_SERVER_KEY
    expected = hashlib.sha512(raw.encode()).hexdigest()
    if not MIDTRANS_SERVER_KEY or not hmac.compare_digest(expected, str(data.get("signature_key", ""))):
        return "tanda tangan tidak valid", 403
    order = get_db().execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
    if order is not None:
        sync_order(order, data)
    return "ok", 200


# ------------------------------------------------------------------ pendaftaran dengan OTP email
def _otp_hash(email, kode):
    return hmac.new(app.secret_key.encode(), f"{email}:{kode}".encode(), hashlib.sha256).hexdigest()


def _waktu(teks):
    return datetime.strptime(teks, "%Y-%m-%d %H:%M:%S")


def kirim_email(tujuan, subjek, isi):
    """True = terkirim, False = gagal, None = SMTP belum diatur (kode dicetak di terminal)."""
    if not SMTP_HOST or not SMTP_FROM:
        print(f"\n[MedSign PQ] SMTP belum diatur. Email yang seharusnya dikirim ke {tujuan}:\n"
              f"  Subjek: {subjek}\n  {isi}\n")
        return None
    msg = EmailMessage()
    msg["Subject"] = subjek
    msg["From"] = SMTP_FROM
    msg["To"] = tujuan
    msg.set_content(isi)
    try:
        konteks = ssl.create_default_context()
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20, context=konteks) as s:
                if SMTP_USER:
                    s.login(SMTP_USER, SMTP_PASSWORD)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                s.starttls(context=konteks)
                if SMTP_USER:
                    s.login(SMTP_USER, SMTP_PASSWORD)
                s.send_message(msg)
        return True
    except Exception as exc:  # jaringan, sandi salah, dll.
        print(f"[MedSign PQ] Gagal mengirim email ke {tujuan}: {exc}")
        return False


def _kode_baru(email, nama):
    """Membuat kode OTP 6 digit lalu mengirimkannya. Mengembalikan (hasil_kirim, otp_hash, kedaluwarsa)."""
    kode = f"{secrets.randbelow(10 ** 6):06d}"
    kedaluwarsa = (datetime.now() + timedelta(minutes=OTP_BERLAKU_MENIT)).strftime("%Y-%m-%d %H:%M:%S")
    isi = (f"Halo {nama},\n\n"
           f"Kode verifikasi pendaftaran MedSign PQ Anda: {kode}\n\n"
           f"Kode berlaku {OTP_BERLAKU_MENIT} menit. Jangan berikan kode ini kepada siapa pun.\n"
           f"Jika Anda tidak merasa mendaftar, abaikan email ini.\n\n"
           f"MedSign PQ")
    hasil = kirim_email(email, "Kode verifikasi MedSign PQ", isi)
    return hasil, _otp_hash(email, kode), kedaluwarsa


def buat_akun(db, org_name, org_type, pic_name, email, phone, password_hash):
    """Membuat akun beserta kunci hibridanya. Dipanggil setelah email terverifikasi."""
    awal = plans()[paket_awal()]
    ec_priv, ml_priv = cc.generate_keypairs()
    mulai = now_iso()
    plan_until = (datetime.now() + timedelta(days=awal["durasi_hari"])).strftime("%Y-%m-%d %H:%M:%S")
    cur = db.execute(
        """INSERT INTO users (org_name, org_type, pic_name, email, phone, password_hash,
           ec_public, ml_public, ec_private_enc, ml_private_enc, plan, plan_start, plan_until,
           is_admin, is_active, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id""",
        (org_name, org_type, pic_name, email, phone, password_hash,
         cc.public_to_pem(ec_priv.public_key()), cc.public_to_pem(ml_priv.public_key()),
         cc.encrypt_private(ec_priv, FERNET), cc.encrypt_private(ml_priv, FERNET),
         awal["key"], mulai, plan_until, False, True, mulai))
    new_id = cur.fetchone()["id"]
    db.commit()
    return new_id, awal


@app.route("/daftar", methods=["GET", "POST"])
def register():
    if setting("pendaftaran_dibuka", "1") != "1":
        flash("Pendaftaran akun baru sedang ditutup.", "info")
        return redirect(url_for("login"))
    form = request.form
    if request.method == "POST":
        org_name = form.get("org_name", "").strip()
        org_type = form.get("org_type", "")
        pic_name = form.get("pic_name", "").strip()
        email = form.get("email", "").strip().lower()
        phone = form.get("phone", "").strip()
        password = form.get("password", "")
        confirm = form.get("confirm", "")

        errors = []
        if len(org_name) < 3:
            errors.append("Nama fasyankes/instansi minimal 3 karakter.")
        if org_type not in ORG_TYPES:
            errors.append("Pilih jenis fasyankes atau perorangan.")
        if len(pic_name) < 3:
            errors.append("Nama penanggung jawab minimal 3 karakter.")
        if "@" not in email or "." not in email.split("@")[-1]:
            errors.append("Format email tidak valid.")
        if len(password) < 8:
            errors.append("Kata sandi minimal 8 karakter.")
        if password != confirm:
            errors.append("Konfirmasi kata sandi tidak sama.")
        db = get_db()
        if not errors and db.execute("SELECT 1 AS x FROM users WHERE email = ?", (email,)).fetchone():
            errors.append("Email sudah terdaftar. Silakan login.")

        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", form=form, org_types=ORG_TYPES)

        # Data disimpan sementara. Akun BARU dibuat setelah kode OTP di email benar.
        sekarang = now_iso()
        db.execute("DELETE FROM pending_registrations WHERE last_sent < ?",
                   ((datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S"),))
        lama = db.execute("SELECT last_sent FROM pending_registrations WHERE email = ?", (email,)).fetchone()
        masih_jeda = lama is not None and \
            (datetime.now() - _waktu(lama["last_sent"])).total_seconds() < OTP_JEDA_KIRIM_DETIK
        if masih_jeda:
            # Kode yang sudah dikirim masih baru: perbarui isian saja, jangan kirim email lagi.
            db.execute("""UPDATE pending_registrations SET org_name=?, org_type=?, pic_name=?, phone=?,
                          password_hash=? WHERE email=?""",
                       (org_name, org_type, pic_name, phone, generate_password_hash(password), email))
            db.commit()
            session["pending_email"] = email
            flash("Kode verifikasi sudah dikirim. Silakan cek email Anda, atau tunggu sebentar "
                  "sebelum meminta kode baru.", "info")
            return redirect(url_for("verify_email"))

        hasil, kode_hash, kedaluwarsa = _kode_baru(email, pic_name)
        if hasil is False:
            flash("Kode verifikasi gagal dikirim. Periksa alamat email Anda lalu coba lagi.", "error")
            return render_template("register.html", form=form, org_types=ORG_TYPES)
        db.execute(
            """INSERT INTO pending_registrations (email, org_name, org_type, pic_name, phone, password_hash,
               otp_hash, otp_expires, attempts, last_sent, created_at)
               VALUES (?,?,?,?,?,?,?,?,0,?,?)
               ON CONFLICT (email) DO UPDATE SET org_name=EXCLUDED.org_name, org_type=EXCLUDED.org_type,
               pic_name=EXCLUDED.pic_name, phone=EXCLUDED.phone, password_hash=EXCLUDED.password_hash,
               otp_hash=EXCLUDED.otp_hash, otp_expires=EXCLUDED.otp_expires, attempts=0,
               last_sent=EXCLUDED.last_sent""",
            (email, org_name, org_type, pic_name, phone, generate_password_hash(password),
             kode_hash, kedaluwarsa, sekarang, sekarang))
        db.commit()
        session.clear()
        session["pending_email"] = email
        if hasil is None:
            flash("Mode uji: SMTP belum diatur, kode OTP ditampilkan di terminal server.", "info")
        else:
            flash(f"Kode verifikasi 6 digit sudah dikirim ke {email}.", "success")
        return redirect(url_for("verify_email"))
    return render_template("register.html", form=form, org_types=ORG_TYPES)


def _tahan_email(email):
    """Menyamarkan email untuk ditampilkan: st***@gmail.com"""
    nama, _, domain = email.partition("@")
    return (nama[:2] + "***" if len(nama) > 2 else nama[:1] + "***") + "@" + domain


@app.route("/verifikasi-email", methods=["GET", "POST"])
def verify_email():
    email = session.get("pending_email", "")
    db = get_db()
    row = db.execute("SELECT * FROM pending_registrations WHERE email = ?", (email,)).fetchone() if email else None
    if row is None:
        flash("Sesi pendaftaran tidak ditemukan. Silakan daftar kembali.", "info")
        return redirect(url_for("register"))

    if request.method == "POST":
        kode = re.sub(r"\D", "", request.form.get("kode", ""))
        if row["attempts"] >= OTP_MAKS_SALAH:
            flash("Terlalu banyak kode yang salah. Silakan kirim ulang kode baru.", "error")
        elif now_iso() > row["otp_expires"]:
            flash("Kode sudah kedaluwarsa. Silakan kirim ulang kode baru.", "error")
        elif len(kode) != 6 or not hmac.compare_digest(_otp_hash(email, kode), row["otp_hash"]):
            db.execute("UPDATE pending_registrations SET attempts = attempts + 1 WHERE email = ?", (email,))
            db.commit()
            sisa = max(OTP_MAKS_SALAH - row["attempts"] - 1, 0)
            flash(f"Kode salah. Sisa percobaan: {sisa}.", "error")
        else:
            if db.execute("SELECT 1 AS x FROM users WHERE email = ?", (email,)).fetchone():
                db.execute("DELETE FROM pending_registrations WHERE email = ?", (email,))
                db.commit()
                flash("Email ini sudah terdaftar. Silakan login.", "info")
                return redirect(url_for("login"))
            new_id, awal = buat_akun(db, row["org_name"], row["org_type"], row["pic_name"], email,
                                     row["phone"], row["password_hash"])
            db.execute("DELETE FROM pending_registrations WHERE email = ?", (email,))
            db.commit()
            session.clear()
            session["uid"] = new_id
            flash(f"Email terverifikasi dan akun berhasil dibuat. Anda mendapat jatah gratis "
                  f"{awal['kuota']} citra selama {awal['durasi_hari']} hari. "
                  f"Kunci tanda tangan hibrida Anda sudah disiapkan.", "success")
            return redirect(url_for("dashboard"))
        row = db.execute("SELECT * FROM pending_registrations WHERE email = ?", (email,)).fetchone()

    sisa_menit = max(int((_waktu(row["otp_expires"]) - datetime.now()).total_seconds() // 60) + 1, 0)
    return render_template("verifikasi.html", email_samar=_tahan_email(email),
                           menit=OTP_BERLAKU_MENIT, sisa_menit=sisa_menit,
                           mode_uji=not SMTP_HOST)


@app.route("/verifikasi-email/kirim-ulang", methods=["POST"])
def verify_email_resend():
    email = session.get("pending_email", "")
    db = get_db()
    row = db.execute("SELECT * FROM pending_registrations WHERE email = ?", (email,)).fetchone() if email else None
    if row is None:
        flash("Sesi pendaftaran tidak ditemukan. Silakan daftar kembali.", "info")
        return redirect(url_for("register"))
    tunggu = OTP_JEDA_KIRIM_DETIK - (datetime.now() - _waktu(row["last_sent"])).total_seconds()
    if tunggu > 0:
        flash(f"Tunggu {int(tunggu) + 1} detik sebelum meminta kode baru.", "info")
        return redirect(url_for("verify_email"))
    hasil, kode_hash, kedaluwarsa = _kode_baru(email, row["pic_name"])
    if hasil is False:
        flash("Kode verifikasi gagal dikirim. Coba lagi sebentar lagi.", "error")
        return redirect(url_for("verify_email"))
    db.execute("""UPDATE pending_registrations SET otp_hash=?, otp_expires=?, attempts=0, last_sent=?
                  WHERE email=?""", (kode_hash, kedaluwarsa, now_iso(), email))
    db.commit()
    flash("Kode baru sudah dikirim." if hasil else
          "Mode uji: SMTP belum diatur, kode OTP ditampilkan di terminal server.", "success" if hasil else "info")
    return redirect(url_for("verify_email"))


@app.route("/masuk", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            flash("Email atau kata sandi salah.", "error")
            return render_template("login.html", email=email)
        if not row["is_active"]:
            flash("Akun ini dinonaktifkan. Hubungi admin MedSign PQ.", "error")
            return render_template("login.html", email=email)
        session.clear()
        session["uid"] = row["id"]
        nxt = request.args.get("next", "")
        return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
    return render_template("login.html", email="")


@app.route("/keluar")
def logout():
    session.clear()
    flash("Anda sudah logout.", "info")
    return redirect(url_for("index"))


# ------------------------------------------------------------------ fasyankes
@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    rows = get_db().execute(
        """SELECT s.*, (SELECT COUNT(*) FROM verifications v WHERE v.signature_id = s.id) AS n_cek
           FROM signatures s WHERE user_id = ? ORDER BY signed_at DESC""", (user["id"],)).fetchall()
    plan = plans()[user["plan"]]
    used = quota_used(user)
    return render_template("dashboard.html", rows=rows, plan=plan, used=used,
                           remaining=max(plan["kuota"] - used, 0), expired=plan_expired(user))


def _allowed(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXT


@app.route("/tandatangani", methods=["GET", "POST"])
@login_required
def sign():
    user = current_user()
    plan = plans()[user["plan"]]
    used = quota_used(user)

    # Jatah habis atau masa aktif berakhir: arahkan ke halaman paket untuk menawarkan harga.
    if plan_expired(user):
        flash("Masa aktif paket Anda sudah berakhir. Silakan pilih paket untuk melanjutkan.", "error")
        return redirect(url_for("paket"))
    if used >= plan["kuota"]:
        flash("Kuota paket Anda sudah habis. Silakan pilih paket untuk melanjutkan.", "error")
        return redirect(url_for("paket"))

    if request.method == "POST":
        file = request.files.get("image")
        description = request.form.get("description", "").strip()[:120]
        if file is None or file.filename == "":
            flash("Pilih file citra rontgen terlebih dahulu.", "error")
            return redirect(url_for("sign"))
        if not _allowed(file.filename):
            flash("Format file harus PNG atau JPG.", "error")
            return redirect(url_for("sign"))
        try:
            img = cc.open_image(file.read())
        except cc.ImageTooLarge:
            flash("Dimensi citra terlalu besar (maksimal sekitar 40 megapiksel).", "error")
            return redirect(url_for("sign"))
        except (UnidentifiedImageError, OSError):
            flash("File tidak dapat dibaca sebagai citra. Pastikan file PNG/JPG tidak rusak.", "error")
            return redirect(url_for("sign"))

        existing = cc.read_signature(img)
        if existing is not None:
            flash("Citra ini sudah memiliki tanda tangan MedSign PQ (ID "
                  f"{existing['payload'].get('sid', '-')}). Gunakan citra asli yang belum ditandatangani.", "error")
            return redirect(url_for("sign"))

        sid = "MSPQ-" + secrets.token_hex(4).upper()
        signed_at = now_iso()
        payload = {
            "sid": sid,
            "signer_id": user["id"],
            "signer_name": user["org_name"],
            "signed_at": signed_at,
        }
        ec_priv = cc.decrypt_private(user["ec_private_enc"], FERNET)
        ml_priv = cc.decrypt_private(user["ml_private_enc"], FERNET)
        png_bytes, meta = cc.sign_image(img, payload, ec_priv, ml_priv)

        base = Path(file.filename).stem[:60] or "citra"
        out_name = f"{base}_signed.png"
        path = SIGNED_DIR / f"{sid}.png"
        path.write_bytes(png_bytes)
        db = get_db()
        db.execute(
            """INSERT INTO signatures (id, user_id, filename, description, image_hash, width, height, signed_at, file_path)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (sid, user["id"], out_name, description, meta["payload"]["image_hash"],
             img.width, img.height, signed_at, str(path)))
        db.commit()
        flash("Citra berhasil ditandatangani dengan tanda tangan hibrida.", "success")
        return redirect(url_for("sign_result", sid=sid))
    return render_template("sign.html", plan=plan, used=used, remaining=max(plan["kuota"] - used, 0))


def _own_signature(sid):
    row = get_db().execute("SELECT * FROM signatures WHERE id = ?", (sid,)).fetchone()
    if row is None or row["user_id"] != current_user()["id"]:
        abort(404)
    return row


@app.route("/tandatangani/<sid>")
@login_required
def sign_result(sid):
    row = _own_signature(sid)
    check_url = url_for("check_record", sid=sid, _external=True)
    return render_template("sign_result.html", row=row, check_url=check_url, qr=qr_data_uri(check_url))


@app.route("/unduh/<sid>")
@login_required
def download(sid):
    row = _own_signature(sid)
    # File dicari di folder instance/signed yang sedang dipakai, bukan dari alamat lama di database,
    # supaya tetap bisa diunduh walaupun folder proyek dipindah atau di-hosting.
    path = SIGNED_DIR / f"{sid}.png"
    if not path.exists():
        flash("File citra bertanda tangan tidak ditemukan di server. Silakan tandatangani ulang citranya.", "error")
        return redirect(url_for("dashboard"))
    return send_file(path, mimetype="image/png", as_attachment=True, download_name=row["filename"])


# ------------------------------------------------------------------ verifikasi (wajib login)
def _log_check(sid, result):
    db = get_db()
    db.execute("INSERT INTO verifications (signature_id, result, checked_at) VALUES (?,?,?)",
               (sid, result, now_iso()))
    db.commit()


@app.route("/cek", methods=["GET", "POST"])
@login_required
def check():
    if request.method == "GET":
        return render_template("check.html")

    file = request.files.get("image")
    if file is None or file.filename == "":
        flash("Pilih file citra yang ingin dicek.", "error")
        return redirect(url_for("check"))
    try:
        img = cc.open_image(file.read())
    except cc.ImageTooLarge:
        flash("Dimensi citra terlalu besar (maksimal sekitar 40 megapiksel).", "error")
        return redirect(url_for("check"))
    except (UnidentifiedImageError, OSError):
        flash("File tidak dapat dibaca sebagai citra.", "error")
        return redirect(url_for("check"))

    meta = cc.read_signature(img)
    if meta is None:
        _log_check(None, "tidak_bertanda_tangan")
        ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
        return render_template("check_result.html", status="unsigned", filename=file.filename,
                               is_jpg=ext in ("jpg", "jpeg"))

    payload = meta["payload"]
    db = get_db()
    signer_id = payload.get("signer_id")
    signer = db.execute("SELECT * FROM users WHERE id = ?", (signer_id,)).fetchone() \
        if isinstance(signer_id, int) else None
    record = db.execute("SELECT * FROM signatures WHERE id = ?", (str(payload.get("sid")),)).fetchone()
    if signer is None or record is None:
        _log_check(str(payload.get("sid")), "tidak_terdaftar")
        return render_template("check_result.html", status="unknown", payload=payload, filename=file.filename)

    result = cc.verify_image(img, meta, cc.load_public(signer["ec_public"]), cc.load_public(signer["ml_public"]))
    if result["valid"]:
        status = "valid"
    elif not result["hash_ok"] and result["ecdsa_ok"] and result["mldsa_ok"]:
        status = "modified"
    else:
        status = "invalid"
    _log_check(payload["sid"], status)
    return render_template("check_result.html", status=status, result=result, payload=payload,
                           signer=signer, record=record, filename=file.filename)


@app.route("/cek/<sid>")
@login_required
def check_record(sid):
    db = get_db()
    record = db.execute(
        """SELECT s.*, u.org_name, u.org_type FROM signatures s JOIN users u ON u.id = s.user_id
           WHERE s.id = ?""", (sid,)).fetchone()
    return render_template("check_record.html", record=record, sid=sid)


# ------------------------------------------------------------------ ADMIN: ringkasan
def _angka(form, nama, minimum, maksimum, label):
    raw = form.get(nama, "").strip().replace(".", "").replace(",", "")
    if not raw.isdigit():
        raise ValueError(f"{label} harus berupa angka.")
    n = int(raw)
    if not minimum <= n <= maksimum:
        raise ValueError(f"{label} harus antara {minimum} dan {maksimum}.")
    return n


LABEL_CEK = {
    "valid": ("Asli (valid)", "#20BBB0"),
    "modified": ("Citra dimodifikasi", "#F5A524"),
    "invalid": ("Tanda tangan tidak sah", "#E5484D"),
    "tidak_terdaftar": ("Penandatangan tidak terdaftar", "#8B5CF6"),
    "tidak_bertanda_tangan": ("Tanpa tanda tangan", "#94A3B8"),
}


def _data_grafik(db):
    """Data untuk grafik di halaman admin: aktivitas 14 hari, pengguna per paket, hasil pengecekan."""
    hari = [(datetime.now() - timedelta(days=i)).date() for i in range(13, -1, -1)]
    awal = hari[0].strftime("%Y-%m-%d 00:00:00")

    def per_hari(sql):
        m = {r["d"]: r["n"] for r in db.execute(sql, (awal,)).fetchall()}
        return [m.get(h.strftime("%Y-%m-%d"), 0) for h in hari]

    tanda_tangan = per_hari(
        "SELECT substr(signed_at, 1, 10) AS d, COUNT(*) AS n FROM signatures WHERE signed_at >= ? GROUP BY 1")
    cek = per_hari(
        "SELECT substr(checked_at, 1, 10) AS d, COUNT(*) AS n FROM verifications WHERE checked_at >= ? GROUP BY 1")
    semua_paket = plans()
    paket = [{"label": semua_paket[r["plan"]]["nama"] if r["plan"] in semua_paket else r["plan"], "n": r["n"]}
             for r in db.execute("SELECT plan, COUNT(*) AS n FROM users GROUP BY plan ORDER BY n DESC").fetchall()]
    hasil_cek = []
    for r in db.execute("SELECT result, COUNT(*) AS n FROM verifications GROUP BY result ORDER BY n DESC").fetchall():
        label, warna = LABEL_CEK.get(r["result"], (r["result"], "#94A3B8"))
        hasil_cek.append({"label": label, "n": r["n"], "warna": warna})
    return {"hari": [f"{h.day}/{h.month}" for h in hari], "tanda_tangan": tanda_tangan, "cek": cek,
            "paket": paket, "hasil_cek": hasil_cek}


@app.route("/admin")
@login_required
@admin_required
def admin():
    db = get_db()
    stats = {
        "pengguna": db.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"],
        "citra": db.execute("SELECT COUNT(*) AS n FROM signatures").fetchone()["n"],
        "cek": db.execute("SELECT COUNT(*) AS n FROM verifications").fetchone()["n"],
        "transaksi": db.execute("SELECT COUNT(*) AS n FROM activations WHERE harga_rp > 0").fetchone()["n"],
        "pendapatan": db.execute(
            "SELECT COALESCE(SUM(harga_rp), 0) AS n FROM activations WHERE harga_rp > 0").fetchone()["n"],
        "pending": db.execute("SELECT COUNT(*) AS n FROM orders WHERE status = 'pending'").fetchone()["n"],
    }
    pengguna_baru = db.execute(
        "SELECT * FROM users ORDER BY created_at DESC LIMIT 5").fetchall()
    pesanan_baru = db.execute(
        """SELECT o.*, u.email, u.org_name FROM orders o JOIN users u ON u.id = o.user_id
           ORDER BY o.id DESC LIMIT 5""").fetchall()
    return render_template("admin.html", stats=stats, pengguna_baru=pengguna_baru, pesanan_baru=pesanan_baru,
                           grafik=_data_grafik(db))


# ------------------------------------------------------------------ ADMIN: paket & harga
def _baca_paket(form):
    nama = form.get("nama", "").strip()
    if not 3 <= len(nama) <= 40:
        raise ValueError("Nama paket harus 3 sampai 40 karakter.")
    kuota_per = form.get("kuota_per", "")
    if kuota_per not in ("masa", "bulan"):
        raise ValueError("Pilih jenis kuota: seluruh masa aktif atau per bulan.")
    harga = _angka(form, "harga_rp", 0, 100_000_000, "Harga")
    return {
        "nama": nama,
        "kuota": _angka(form, "kuota", 1, 1_000_000, "Kuota"),
        "harga_rp": harga,
        "durasi_hari": _angka(form, "durasi_hari", 1, 3650, "Durasi"),
        "kuota_per": kuota_per,
        "aktif": form.get("aktif") == "1",
        "bisa_dibayar": form.get("bisa_dibayar") == "1" and harga > 0,
        "urutan": _angka(form, "urutan", 0, 999, "Urutan"),
    }


@app.route("/admin/paket")
@login_required
@admin_required
def admin_paket():
    jumlah = {r["plan"]: r["n"] for r in get_db().execute(
        "SELECT plan, COUNT(*) AS n FROM users GROUP BY plan").fetchall()}
    return render_template("admin_paket.html", plan_list=list(plans().values()), jumlah=jumlah,
                           paket_awal=paket_awal())


@app.route("/admin/paket/<plan_key>", methods=["POST"])
@login_required
@admin_required
def admin_paket_simpan(plan_key):
    if plan_key not in plans():
        abort(404)
    try:
        d = _baca_paket(request.form)
        if plan_key == paket_awal() and not d["aktif"]:
            raise ValueError("Paket awal untuk akun baru tidak boleh dinonaktifkan. "
                             "Ganti dulu paket awal di menu Pengaturan.")
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("admin_paket"))
    db = get_db()
    db.execute(
        """UPDATE plans SET nama = ?, kuota = ?, harga_rp = ?, durasi_hari = ?, kuota_per = ?,
           aktif = ?, bisa_dibayar = ?, urutan = ? WHERE plan_key = ?""",
        (d["nama"], d["kuota"], d["harga_rp"], d["durasi_hari"], d["kuota_per"],
         d["aktif"], d["bisa_dibayar"], d["urutan"], plan_key))
    db.commit()
    flash(f"Paket {d['nama']} disimpan. Perubahan harga berlaku untuk pesanan berikutnya.", "success")
    return redirect(url_for("admin_paket"))


@app.route("/admin/paket/baru", methods=["POST"])
@login_required
@admin_required
def admin_paket_baru():
    plan_key = request.form.get("plan_key", "").strip().lower()
    try:
        if not re.fullmatch(r"[a-z0-9_]{3,30}", plan_key):
            raise ValueError("Kode paket 3 sampai 30 karakter: huruf kecil, angka, dan garis bawah.")
        if plan_key in plans():
            raise ValueError("Kode paket itu sudah dipakai.")
        d = _baca_paket(request.form)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("admin_paket"))
    db = get_db()
    db.execute(
        """INSERT INTO plans (plan_key, nama, kuota, harga_rp, durasi_hari, kuota_per, aktif, bisa_dibayar, urutan)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (plan_key, d["nama"], d["kuota"], d["harga_rp"], d["durasi_hari"], d["kuota_per"],
         d["aktif"], d["bisa_dibayar"], d["urutan"]))
    db.commit()
    flash(f"Paket {d['nama']} ditambahkan.", "success")
    return redirect(url_for("admin_paket"))


# ------------------------------------------------------------------ ADMIN: pengguna
@app.route("/admin/pengguna")
@login_required
@admin_required
def admin_pengguna():
    db = get_db()
    q = request.args.get("q", "").strip().lower()
    sql = "SELECT * FROM users"
    args = ()
    if q:
        sql += " WHERE lower(email) LIKE ? OR lower(org_name) LIKE ? OR lower(pic_name) LIKE ?"
        args = (f"%{q}%",) * 3
    users = db.execute(sql + " ORDER BY created_at DESC LIMIT 200", args).fetchall()
    rows = [{"u": u, "plan": plans()[u["plan"]], "used": quota_used(u), "expired": plan_expired(u)}
            for u in users]
    return render_template("admin_pengguna.html", rows=rows, q=q, metode_list=METODE_BAYAR,
                           plan_list=list(plans().values()))


def _kembali_pengguna():
    return redirect(url_for("admin_pengguna", q=request.form.get("q", "")))


def _target_pengguna(uid):
    target = get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if target is None:
        abort(404)
    return target


@app.route("/admin/pengguna/<int:uid>/paket", methods=["POST"])
@login_required
@admin_required
def admin_pengguna_paket(uid):
    target = _target_pengguna(uid)
    plan_key = request.form.get("plan", "")
    metode = request.form.get("metode", "")
    catatan = request.form.get("catatan", "").strip()[:200]
    if plan_key not in plans():
        flash("Paket tidak valid.", "error")
        return _kembali_pengguna()
    if metode not in METODE_BAYAR:
        flash("Pilih metode pembayaran.", "error")
        return _kembali_pengguna()
    plan = plans()[plan_key]
    harga = 0 if metode == "Gratis (mitra)" else plan["harga_rp"]
    plan_until = activate_plan(uid, plan_key, harga, metode, catatan, current_user()["email"])
    flash(f"Paket {plan['nama']} untuk {target['email']} aktif sampai {format_tanggal(plan_until)}.", "success")
    return _kembali_pengguna()


@app.route("/admin/pengguna/<int:uid>/aktif", methods=["POST"])
@login_required
@admin_required
def admin_pengguna_aktif(uid):
    target = _target_pengguna(uid)
    if target["id"] == current_user()["id"]:
        flash("Anda tidak bisa menonaktifkan akun Anda sendiri.", "error")
        return _kembali_pengguna()
    baru = not target["is_active"]
    db = get_db()
    db.execute("UPDATE users SET is_active = ? WHERE id = ?", (baru, uid))
    db.commit()
    flash(f"Akun {target['email']} {'diaktifkan kembali' if baru else 'dinonaktifkan'}.", "success")
    return _kembali_pengguna()


@app.route("/admin/pengguna/<int:uid>/admin", methods=["POST"])
@login_required
@admin_required
def admin_pengguna_admin(uid):
    target = _target_pengguna(uid)
    if target["id"] == current_user()["id"]:
        flash("Anda tidak bisa mencabut peran admin Anda sendiri.", "error")
        return _kembali_pengguna()
    baru = not target["is_admin"]
    db = get_db()
    db.execute("UPDATE users SET is_admin = ? WHERE id = ?", (baru, uid))
    db.commit()
    flash(f"{target['email']} {'dijadikan admin' if baru else 'tidak lagi menjadi admin'}.", "success")
    return _kembali_pengguna()


@app.route("/admin/pengguna/<int:uid>/sandi", methods=["POST"])
@login_required
@admin_required
def admin_pengguna_sandi(uid):
    target = _target_pengguna(uid)
    sandi = request.form.get("sandi_baru", "")
    if len(sandi) < 8:
        flash("Kata sandi baru minimal 8 karakter.", "error")
        return _kembali_pengguna()
    db = get_db()
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(sandi), uid))
    db.commit()
    flash(f"Kata sandi {target['email']} sudah diganti. Sampaikan ke pemilik akun lewat jalur yang aman.", "success")
    return _kembali_pengguna()


# ------------------------------------------------------------------ ADMIN: pesanan & pembayaran
@app.route("/admin/pesanan")
@login_required
@admin_required
def admin_pesanan():
    db = get_db()
    orders = db.execute(
        """SELECT o.*, u.email, u.org_name FROM orders o JOIN users u ON u.id = o.user_id
           ORDER BY o.id DESC LIMIT 100""").fetchall()
    sales = db.execute(
        """SELECT a.*, u.org_name, u.email FROM activations a JOIN users u ON u.id = a.user_id
           ORDER BY a.id DESC LIMIT 100""").fetchall()
    return render_template("admin_pesanan.html", orders=orders, sales=sales, midtrans_aktif=bool(MIDTRANS_SERVER_KEY))


@app.route("/admin/pesanan/<int:oid>/cek", methods=["POST"])
@login_required
@admin_required
def admin_pesanan_cek(oid):
    order = get_db().execute("SELECT * FROM orders WHERE id = ?", (oid,)).fetchone()
    if order is None:
        abort(404)
    if not MIDTRANS_SERVER_KEY:
        flash("Server Key Midtrans belum diisi, status tidak bisa dicek.", "error")
        return redirect(url_for("admin_pesanan"))
    try:
        data = midtrans_request("GET", STATUS_URL.format(order_id=order["order_id"]))
        status = sync_order(order, data)
        flash(f"Status pesanan {order['order_id']}: {status}.", "success")
    except Exception:  # noqa: BLE001
        app.logger.exception("Gagal mengecek status pesanan dari admin")
        flash("Midtrans belum memiliki transaksi untuk pesanan ini, atau koneksi gagal.", "error")
    return redirect(url_for("admin_pesanan"))


# ------------------------------------------------------------------ ADMIN: pengaturan situs
@app.route("/admin/pengaturan", methods=["GET", "POST"])
@login_required
@admin_required
def admin_pengaturan():
    if request.method == "POST":
        f = request.form
        nomor_wa = f.get("nomor_wa", "").strip()
        link_form = f.get("link_form", "").strip()
        pengumuman = f.get("pengumuman", "").strip()
        awal = f.get("paket_awal", "")
        try:
            if not re.fullmatch(r"\d{8,15}", nomor_wa):
                raise ValueError("Nomor WhatsApp berupa angka 8-15 digit, format 62xxxxxxxxxx.")
            if link_form and not link_form.startswith(("http://", "https://")):
                raise ValueError("Link Google Form harus diawali http:// atau https://.")
            if len(pengumuman) > 300:
                raise ValueError("Pengumuman maksimal 300 karakter.")
            if awal not in plans() or not plans()[awal]["aktif"]:
                raise ValueError("Paket awal harus salah satu paket yang aktif.")
        except ValueError as e:
            flash(str(e), "error")
            return redirect(url_for("admin_pengaturan"))
        save_settings({
            "nomor_wa": nomor_wa,
            "link_form": link_form,
            "pengumuman": pengumuman,
            "paket_awal": awal,
            "pendaftaran_dibuka": "1" if f.get("pendaftaran_dibuka") == "1" else "0",
            "pembayaran_aktif": "1" if f.get("pembayaran_aktif") == "1" else "0",
        })
        flash("Pengaturan disimpan.", "success")
        return redirect(url_for("admin_pengaturan"))
    return render_template("admin_pengaturan.html", plan_list=list(plans().values()), S=settings(),
                           midtrans_key_ada=bool(MIDTRANS_SERVER_KEY), midtrans_sandbox=MIDTRANS_SANDBOX)


@app.errorhandler(413)
def too_large(_e):
    flash("Ukuran file melebihi 20 MB.", "error")
    return redirect(request.referrer or url_for("index"))


@app.errorhandler(404)
def not_found(_e):
    return render_template("404.html"), 404


if __name__ == "__main__":
    # Mode debug hanya untuk pengembangan lokal: set FLASK_DEBUG=1. Jangan pernah aktif di server.
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")