"""
crypto_core.py
Inti kriptografi MedSign PQ: tanda tangan digital hibrida ECDSA P-256 + ML-DSA-65
untuk citra medis. Paket tanda tangan disimpan di metadata PNG (chunk tEXt "medsignpq").

Alur:
  1. Hash SHA3-256 dihitung dari piksel citra.
  2. Hash dimasukkan ke payload (JSON kanonik).
  3. Payload yang sama ditandatangani oleh ECDSA dan ML-DSA.
  4. Citra dan paket tanda tangan disimpan sebagai PNG (piksel tidak berubah).
Citra dinyatakan asli hanya jika hash cocok DAN kedua tanda tangan sah.
"""
import base64
import hashlib
import hmac
import io
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from PIL import Image
from PIL.PngImagePlugin import PngInfo

META_KEY = "medsignpq"
VERSION = 1
ALG_LABEL = "ECDSA-P256-SHA256+ML-DSA-65"
MAX_PIXELS = 40_000_000  # batas ukuran citra (sekitar 40 megapiksel) agar server tidak kehabisan memori


class ImageTooLarge(Exception):
    """Dimensi citra melebihi MAX_PIXELS."""


# ------------------------------------------------------------------ kunci
def generate_keypairs():
    """Membuat pasangan kunci ECDSA P-256 dan ML-DSA-65. Mengembalikan (ec_private, ml_private)."""
    return ec.generate_private_key(ec.SECP256R1()), mldsa.MLDSA65PrivateKey.generate()


def public_to_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def load_public(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def encrypt_private(private_key, fernet) -> str:
    """Kunci privat disimpan terenkripsi (Fernet) di database, tidak pernah dalam bentuk polos."""
    raw = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return fernet.encrypt(raw).decode()


def decrypt_private(token: str, fernet):
    return serialization.load_pem_private_key(fernet.decrypt(token.encode()), password=None)


# ------------------------------------------------------------------ citra
def open_image(data: bytes) -> Image.Image:
    """Membuka citra dari bytes. Menolak citra yang terlalu besar.
    Hasilnya selalu mode L (abu-abu) atau RGB supaya hash piksel konsisten.
    Metadata PNG asli tetap dibawa di img.info."""
    try:
        img = Image.open(io.BytesIO(data))
    except Image.DecompressionBombError as exc:
        raise ImageTooLarge(str(exc)) from exc
    if img.width * img.height > MAX_PIXELS:
        raise ImageTooLarge(f"{img.width}x{img.height}")
    img.load()
    info = dict(img.info)
    if img.mode not in ("L", "RGB"):
        img = img.convert("RGB")
    img.info = info
    return img


def image_hash(img: Image.Image) -> str:
    """SHA3-256 dari mode, ukuran, dan seluruh piksel citra."""
    h = hashlib.sha3_256()
    h.update(f"{img.mode}|{img.width}x{img.height}|".encode())
    h.update(img.tobytes())
    return h.hexdigest()


def _canonical(payload: dict) -> bytes:
    """JSON kanonik: urutan kunci tetap, tanpa spasi. Pesan yang ditandatangani harus identik byte per byte."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


# ------------------------------------------------------------------ tanda tangan
def sign_image(img: Image.Image, payload: dict, ec_priv, ml_priv):
    """Menandatangani citra. Mengembalikan (bytes PNG bertanda tangan, meta)."""
    payload = dict(payload)
    payload["alg"] = ALG_LABEL
    payload["image_hash"] = image_hash(img)
    message = _canonical(payload)
    meta = {
        "v": VERSION,
        "payload": payload,
        "ec_sig": base64.b64encode(ec_priv.sign(message, ec.ECDSA(hashes.SHA256()))).decode(),
        "ml_sig": base64.b64encode(ml_priv.sign(message)).decode(),
    }
    info = PngInfo()
    info.add_text(META_KEY, json.dumps(meta, separators=(",", ":")))
    buf = io.BytesIO()
    img.save(buf, format="PNG", pnginfo=info)
    return buf.getvalue(), meta


def read_signature(img: Image.Image):
    """Membaca paket tanda tangan dari metadata citra. None kalau tidak ada atau bentuknya tidak sah."""
    raw = img.info.get(META_KEY)
    if not isinstance(raw, str):
        return None
    try:
        meta = json.loads(raw)
    except ValueError:
        return None
    if (not isinstance(meta, dict) or not isinstance(meta.get("payload"), dict)
            or not isinstance(meta.get("ec_sig"), str) or not isinstance(meta.get("ml_sig"), str)):
        return None
    return meta


def verify_image(img: Image.Image, meta: dict, ec_pub, ml_pub) -> dict:
    """Memeriksa hash piksel dan kedua tanda tangan. Kunci publik berasal dari database, bukan dari citra."""
    payload = meta["payload"]
    message = _canonical(payload)
    actual = image_hash(img)
    expected = str(payload.get("image_hash", ""))
    hash_ok = hmac.compare_digest(actual, expected)

    try:
        ec_pub.verify(base64.b64decode(meta["ec_sig"], validate=True), message, ec.ECDSA(hashes.SHA256()))
        ecdsa_ok = True
    except (InvalidSignature, ValueError, TypeError):
        ecdsa_ok = False
    try:
        ml_pub.verify(base64.b64decode(meta["ml_sig"], validate=True), message)
        mldsa_ok = True
    except (InvalidSignature, ValueError, TypeError):
        mldsa_ok = False

    return {
        "valid": hash_ok and ecdsa_ok and mldsa_ok,
        "hash_ok": hash_ok,
        "ecdsa_ok": ecdsa_ok,
        "mldsa_ok": mldsa_ok,
        "hash_expected": expected,
        "hash_actual": actual,
    }