"""Autentikasi: sandi di-hash scrypt, sesi bertoken acak (hanya hash token disimpan), peran admin | developer.
Pipeline CI/CD memakai token proyek (bukan akun pengguna)."""
import hashlib
import hmac
import os
import secrets
import time
from datetime import datetime, timedelta

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from . import models
from .config import ADMIN_PASSWORD, ADMIN_USER, SESSION_HOURS
from .db import get_db

PERAN = ("admin", "developer")
_gagal: dict[str, list[float]] = {}  # pembatasan percobaan masuk (dalam memori, per proses)
MAX_GAGAL, JENDELA = 5, 300


def hash_sandi(sandi: str) -> str:
    salt = os.urandom(16)
    h = hashlib.scrypt(sandi.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def cek_sandi(sandi: str, simpan: str) -> bool:
    try:
        _, salt, h = simpan.split("$")
        calc = hashlib.scrypt(sandi.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc.hex(), h)
    except Exception:
        return False


def _hash_token(t: str) -> str:
    return hashlib.sha256(t.encode()).hexdigest()


def bootstrap_admin(db: Session):
    if db.query(models.Pengguna).count() == 0:
        db.add(models.Pengguna(nama=ADMIN_USER, peran="admin", sandi_hash=hash_sandi(ADMIN_PASSWORD)))
        db.commit()


def terlalu_sering_gagal(nama: str) -> bool:
    now = time.time()
    _gagal[nama] = [t for t in _gagal.get(nama, []) if now - t < JENDELA]
    return len(_gagal[nama]) >= MAX_GAGAL


def catat_gagal(nama: str):
    _gagal.setdefault(nama, []).append(time.time())


def reset_gagal(nama: str):
    _gagal.pop(nama, None)


def login(db: Session, nama: str, sandi: str):
    if terlalu_sering_gagal(nama):
        raise HTTPException(429, "Terlalu banyak percobaan gagal. Coba lagi beberapa menit lagi.")
    u = db.query(models.Pengguna).filter_by(nama=nama).first()
    if not u or not u.aktif or not cek_sandi(sandi, u.sandi_hash):
        catat_gagal(nama)
        raise HTTPException(401, "Nama pengguna atau sandi salah")
    reset_gagal(nama)
    tok = "s_" + secrets.token_urlsafe(32)
    db.add(models.Sesi(token_hash=_hash_token(tok), pengguna_id=u.id, kedaluwarsa=datetime.utcnow() + timedelta(hours=SESSION_HOURS)))
    db.commit()
    return tok, u


def _bearer(authorization: str | None) -> str:
    return authorization[7:].strip() if authorization and authorization.lower().startswith("bearer ") else ""


def pengguna_dari_token(db: Session, token: str):
    if not token.startswith("s_"):
        return None
    s = db.query(models.Sesi).filter_by(token_hash=_hash_token(token)).first()
    if not s or s.kedaluwarsa < datetime.utcnow():
        return None
    u = db.get(models.Pengguna, s.pengguna_id)
    return u if u and u.aktif else None


def current_user(authorization: str | None = Header(None), db: Session = Depends(get_db)) -> models.Pengguna:
    u = pengguna_dari_token(db, _bearer(authorization))
    if not u:
        raise HTTPException(401, "Belum masuk atau sesi berakhir")
    return u


def require_admin(u: models.Pengguna = Depends(current_user)) -> models.Pengguna:
    if u.peran != "admin":
        raise HTTPException(403, "Hanya administrator yang boleh melakukan ini")
    return u


def aktor_proyek(db: Session, p: models.Proyek, authorization: str | None, izinkan_pipeline=True):
    """Kembalikan nama pelaku: pengguna bila sesi sah, 'pipeline' bila token proyek cocok."""
    tok = _bearer(authorization)
    if izinkan_pipeline and tok and hmac.compare_digest(tok, p.token):
        return "pipeline"
    u = pengguna_dari_token(db, tok)
    if u:
        return u.nama
    raise HTTPException(401, "Token tidak valid")
