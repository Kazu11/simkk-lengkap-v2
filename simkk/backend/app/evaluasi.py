"""Evaluasi mesin dari pemeriksaan manual: jumlah temuan, durasi, benar/salah, presisi dengan selang kepercayaan Wilson 95%.
Hanya presisi yang dapat dihitung dari temuan yang dilaporkan; recall membutuhkan kebenaran dasar (ground truth) yang tidak ada di sini."""
import csv
import io
from math import sqrt

from . import models
from .risk import LABEL_NAME, LEVELS


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    m = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((c - m) / d, 4), round((c + m) / d, 4)]


def durasi(sc):
    return round((sc.selesai - sc.mulai).total_seconds(), 1) if sc.selesai and sc.mulai else None


def statistik_pemindaian(db, sc):
    """Ringkasan satu pemindaian; jumlah_temuan None bila pemindaian itu tidak punya catatan hasil (mis. dibuat sebelum fitur ini)."""
    rows = db.query(models.HasilPemindaian).filter_by(pemindaian_id=sc.id).all()
    base = {"durasi_detik": durasi(sc), "jumlah_temuan": None, "per_risiko": {}, "diperiksa": 0, "benar": 0, "salah": 0, "presisi": None, "presisi_ci95": None}
    if not rows:
        return base
    ver = {t.id: t.pemeriksaan for t in db.query(models.Temuan).filter(models.Temuan.id.in_([r.temuan_id for r in rows])).all()}
    benar = sum(ver.get(r.temuan_id) == "benar" for r in rows)
    salah = sum(ver.get(r.temuan_id) == "salah" for r in rows)
    n = benar + salah
    base.update(jumlah_temuan=len(rows), per_risiko={l: sum(r.risiko == l for r in rows) for l in reversed(LEVELS)},
                diperiksa=n, benar=benar, salah=salah, presisi=round(benar / n, 4) if n else None, presisi_ci95=wilson(benar, n))
    return base


def tabel_pemeriksaan(db, proyek_id):
    """Baris untuk Tabel hasil pemeriksaan manual: satu baris per temuan yang sudah diperiksa, beserta mesin yang melaporkannya."""
    fs = db.query(models.Temuan).filter(models.Temuan.proyek_id == proyek_id, models.Temuan.pemeriksaan.isnot(None)).order_by(models.Temuan.id).all()
    mesin = {}
    for hp, sc in db.query(models.HasilPemindaian, models.Pemindaian).join(models.Pemindaian, models.Pemindaian.id == models.HasilPemindaian.pemindaian_id).filter(
            models.Pemindaian.proyek_id == proyek_id).all():
        mesin.setdefault(hp.temuan_id, set()).add(sc.mesin)
    return [{"no": i, "id": f.id, "berkas": f.berkas, "fungsi": f.unit, "baris": f.baris, "jenis": LABEL_NAME[f.label], "risiko": f.risiko,
             "keyakinan": round(f.keyakinan, 4), "mesin": "; ".join(sorted(mesin.get(f.id, []))) or "-",
             "hasil": "Benar (TP)" if f.pemeriksaan == "benar" else "Salah (FP)", "keterangan": f.catatan_pemeriksaan or "",
             "diperiksa_oleh": f.diperiksa_oleh or ""} for i, f in enumerate(fs, 1)]


def csv_pemeriksaan(rows):
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["No", "Berkas", "Fungsi", "Jenis", "Risiko", "Mesin", "Hasil pemeriksaan manual", "Keterangan"])
    for r in rows:
        w.writerow([r["no"], f'{r["berkas"]}:{r["baris"]}', r["fungsi"], r["jenis"], r["risiko"], r["mesin"], r["hasil"], r["keterangan"]])
    return out.getvalue()


def catat_hasil_terakhir_bila_kosong(db):
    """Pemindaian terakhir tiap proyek yang dibuat sebelum fitur ini: himpunan temuannya dapat dipulihkan dari pemindaian_akhir."""
    for p in db.query(models.Proyek).all():
        sc = db.query(models.Pemindaian).filter_by(proyek_id=p.id, status="selesai").order_by(models.Pemindaian.id.desc()).first()
        if not sc or db.query(models.HasilPemindaian).filter_by(pemindaian_id=sc.id).first():
            continue
        for f in db.query(models.Temuan).filter_by(proyek_id=p.id, pemindaian_akhir=sc.id, aktif=True).all():
            db.add(models.HasilPemindaian(pemindaian_id=sc.id, temuan_id=f.id, label=f.label, keyakinan=f.keyakinan, risiko=f.risiko))
    db.commit()
