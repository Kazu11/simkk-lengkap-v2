"""Pembuatan laporan (JSON, CSV, Markdown) dengan filter periode, jenis, status."""
import csv
import io
from datetime import datetime

from . import models
from .risk import LABEL_NAME, LEVELS, STATUSES


def _f(f):
    return {"id": f.id, "berkas": f.berkas, "unit": f.unit, "baris": f.baris, "jenis": LABEL_NAME[f.label], "label": f.label,
            "keyakinan": round(f.keyakinan, 4), "risiko": f.risiko, "status": f.status, "penugasan": f.penugasan,
            "alasan": f.alasan, "aktif": f.aktif, "dibuat": f.dibuat.isoformat(timespec="seconds") if f.dibuat else ""}


def build(db, p, dari=None, sampai=None, jenis=None, status=None, risiko=None):
    q = db.query(models.Temuan).filter_by(proyek_id=p.id)
    if jenis:
        q = q.filter_by(label=jenis)
    if status:
        q = q.filter_by(status=status)
    if risiko:
        q = q.filter_by(risiko=risiko)
    if dari:
        q = q.filter(models.Temuan.dibuat >= datetime.fromisoformat(dari))
    if sampai:
        q = q.filter(models.Temuan.dibuat < datetime.fromisoformat(sampai).replace(hour=23, minute=59, second=59))
    fs = q.order_by(models.Temuan.id).all()
    act = [f for f in fs if f.aktif]
    last = db.query(models.Pemindaian).filter_by(proyek_id=p.id).order_by(models.Pemindaian.id.desc()).first()
    return {"proyek": {"id": p.id, "nama": p.nama, "branch": p.branch},
            "dibuat": datetime.utcnow().isoformat(timespec="seconds") + "Z",
            "filter": {"dari": dari, "sampai": sampai, "jenis": jenis, "status": status, "risiko": risiko},
            "pemindaian_terakhir": ({"id": last.id, "mulai": last.mulai.isoformat(timespec="seconds"), "status": last.status,
                                     "mesin": last.mesin, "cadangan": last.cadangan} if last else None),
            "temuan_aktif": len(act),
            "menurut_risiko": {l: sum(f.risiko == l for f in act) for l in reversed(LEVELS)},
            "menurut_status": {s: sum(f.status == s for f in fs) for s in STATUSES},
            "catatan": "Keluaran model adalah indikasi untuk ditinjau manusia, bukan bukti kerentanan.",
            "temuan": [_f(f) for f in fs]}


def _safe(v):
    s = str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # cegah formula injection di spreadsheet


def to_csv(rep) -> str:
    out = io.StringIO()
    cols = ["id", "berkas", "unit", "baris", "jenis", "keyakinan", "risiko", "status", "penugasan", "alasan", "aktif", "dibuat"]
    w = csv.writer(out)
    w.writerow(cols)
    for t in rep["temuan"]:
        w.writerow([_safe(t[c]) for c in cols])
    return out.getvalue()


def _md(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_md(rep) -> str:
    p, m = rep["proyek"], rep["menurut_risiko"]
    L = [f"# Laporan kerentanan: {_md(p['nama'])}", "", f"Dibuat: {rep['dibuat']}  ", f"Cabang: {_md(p['branch'])}  "]
    pt = rep["pemindaian_terakhir"]
    if pt:
        L.append(f"Pemindaian terakhir: #{pt['id']} ({pt['status']}), mesin: {_md(pt['mesin'])}" + (" [cadangan]" if pt["cadangan"] else "") + "  ")
    L += ["", f"Temuan aktif: **{rep['temuan_aktif']}** (" + ", ".join(f"{k} {v}" for k, v in m.items()) + ")", "",
          "> " + rep["catatan"], "", "| # | Berkas | Unit | Baris | Jenis | Keyakinan | Risiko | Status | Penugasan |", "|---|---|---|---|---|---|---|---|---|"]
    for t in rep["temuan"]:
        L.append(f"| {t['id']} | {_md(t['berkas'])} | {_md(t['unit'])} | {t['baris']} | {_md(t['jenis'])} | {t['keyakinan']:.2f} | {t['risiko']} | {t['status']} | {_md(t['penugasan'])} |")
    return "\n".join(L) + "\n"
