"""Alur pemindaian: baca repositori read-only, pecah unit, klasifikasi, hitung risiko, simpan temuan."""
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session

from . import models
from .config import SCAN_EXT, SKIP_DIRS
from .engines import get_engine
from .explain import jelaskan
from .preprocess import extract_units, strip_comments
from .risk import BLOCKING_STATUS, risk_of


def _log(db: Session, f, pelaku, teks):
    db.add(models.Riwayat(temuan_id=f.id, pelaku=pelaku, teks=teks))


def _resolve_root(p: models.Proyek):
    if p.repo_url:
        tmp = tempfile.mkdtemp(prefix="simkk_")
        cmd = ["git", "clone", "--depth", "1", "--branch", p.branch, p.repo_url, tmp]
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}  # jangan menunggu kredensial; gagal cepat bila repositori privat
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
        except FileNotFoundError:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError("Clone gagal: perintah git tidak terpasang di server")
        except subprocess.TimeoutExpired:
            shutil.rmtree(tmp, ignore_errors=True)
            raise RuntimeError("Clone gagal: waktu habis (300 detik)")
        if r.returncode != 0:
            shutil.rmtree(tmp, ignore_errors=True)
            err = r.stderr.strip()[:300]
            petunjuk = ""
            if "not found in upstream" in err or "Remote branch" in err:
                petunjuk = f" Petunjuk: cabang '{p.branch}' tidak ada; cek nama cabang (mis. main atau master) di pengaturan proyek."
            elif "could not read Username" in err or "Authentication" in err or "not found" in err.lower():
                petunjuk = " Petunjuk: repositori mungkin privat atau URL salah; SIMKK belum menyimpan kredensial clone."
            raise RuntimeError("Clone gagal: " + err + petunjuk)
        return Path(tmp), tmp
    root = Path(p.repo_path)
    if not root.is_dir():
        raise RuntimeError(f"Folder repositori tidak dapat dibaca: {p.repo_path}")
    return root, None


def _cuplikan(u, ev):
    lines = [ln[:300] for ln in u["text"].split("\n")]
    return {"mulai": u["start"], "baris": lines[:80], "terpotong": len(lines) > 80}


def _iter_files(root: Path):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            if fn.endswith(SCAN_EXT) and not fn.endswith(".min.js"):
                yield Path(dp) / fn


def scan_project(db: Session, p: models.Proyek, pemicu: str = "manual", force_engine: str | None = None) -> models.Pemindaian:
    eng = get_engine(force_engine or ("heuristik" if p.mesin == "heuristik" else None))
    sc = models.Pemindaian(proyek_id=p.id, pemicu=pemicu, mesin=eng.name, cadangan=eng.fallback)
    db.add(sc)
    db.commit()
    tmp = None
    try:
        root, tmp = _resolve_root(p)
        seen, n_units, n_trunc, dicatat = set(), 0, 0, set()
        for fp in _iter_files(root):
            rel = fp.relative_to(root).as_posix()
            code = fp.read_text(encoding="utf-8", errors="replace")  # hanya baca
            for u in extract_units(rel, strip_comments(code)):
                n_units += 1
                ntok, trunc, text = eng.prepare(u["text"])
                n_trunc += int(trunc)
                r = eng.classify(text)
                if r["label"] == "aman":
                    continue
                key = f"{rel}::{u['name']}::{r['label']}"
                seen.add(key)
                level, why = risk_of(r["label"], r["conf"])
                ev = [u["start"] + i for i in r["ev"]]  # kosong bila model melapor tanpa pola sink; tidak ada baris yang disorot
                baris = ev[0] if ev else u["start"]
                alasan = jelaskan(r["label"], r["conf"], u["text"], rel, u["start"], bool(r.get("model")), r["why"])
                f = db.query(models.Temuan).filter_by(proyek_id=p.id, kunci=key).first()
                if f:
                    was_gone = not f.aktif
                    f.keyakinan, f.risiko, f.penjelasan_risiko = r["conf"], level, why
                    f.bukti, f.alasan_deteksi, f.baris, f.aktif, f.pemindaian_akhir = ev, alasan, baris, True, sc.id
                    f.cuplikan = _cuplikan(u, ev)
                    if f.status == "Diperbaiki":
                        f.status = "Terbuka"
                        _log(db, f, pemicu, f"Muncul lagi pada pemindaian #{sc.id}; status kembali Terbuka.")
                    elif was_gone:
                        _log(db, f, pemicu, f"Terdeteksi lagi pada pemindaian #{sc.id}.")
                else:
                    f = models.Temuan(proyek_id=p.id, pemindaian_awal=sc.id, pemindaian_akhir=sc.id, kunci=key, berkas=rel,
                                      unit=u["name"], baris=baris, label=r["label"], keyakinan=r["conf"], risiko=level,
                                      penjelasan_risiko=why, bukti=ev, alasan_deteksi=alasan, cuplikan=_cuplikan(u, ev))
                    db.add(f)
                    db.flush()
                    _log(db, f, pemicu, f"Temuan dibuat pada pemindaian #{sc.id}: {r['label']}, risiko {level}.")
                if f.id not in dicatat:  # catat apa yang dilaporkan pemindaian ini, agar tiap mesin dapat dievaluasi sendiri
                    dicatat.add(f.id)
                    db.add(models.HasilPemindaian(pemindaian_id=sc.id, temuan_id=f.id, label=r["label"], keyakinan=r["conf"], risiko=level))
        for f in db.query(models.Temuan).filter_by(proyek_id=p.id, aktif=True).all():
            if f.kunci not in seen:
                f.aktif = False
                if f.status in BLOCKING_STATUS:
                    f.status = "Diperbaiki"
                    _log(db, f, pemicu, f"Tidak terdeteksi pada pemindaian #{sc.id}; ditandai Diperbaiki (terverifikasi pindai ulang).")
                else:
                    _log(db, f, pemicu, f"Tidak terdeteksi pada pemindaian #{sc.id}.")
        sc.status, sc.jumlah_unit, sc.jumlah_terpotong = "selesai", n_units, n_trunc
    except Exception as e:  # repositori tidak terbaca atau mesin gagal: catat status gagal beserta galatnya
        sc.status, sc.galat = "gagal", f"{type(e).__name__}: {e}"
    finally:
        sc.selesai = datetime.utcnow()
        db.commit()
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return sc
