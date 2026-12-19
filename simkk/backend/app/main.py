from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import auth, evaluasi, githubsync, models, report as rpt
from .config import STATIC_DIR
from .db import Base, SessionLocal, engine, get_db, migrasi
from .engines import engine_status
from .risk import LABEL_NAME, LEVELS, STATUSES, NEED_REASON, is_blocking
from .scanner import scan_project


@asynccontextmanager
async def lifespan(_):
    Base.metadata.create_all(engine)
    migrasi()
    with SessionLocal() as db:
        auth.bootstrap_admin(db)
        # pemindaian yang terputus karena server berhenti tidak boleh tertinggal berstatus "berjalan"
        for sc in db.query(models.Pemindaian).filter_by(status="berjalan").all():
            sc.status, sc.galat, sc.selesai = "gagal", "Terhenti: server dimulai ulang sebelum pemindaian selesai", datetime.utcnow()
        db.commit()
        evaluasi.catat_hasil_terakhir_bila_kosong(db)
    yield


app = FastAPI(title="SIMKK", description="Sistem Informasi Manajemen Kerentanan Kode", lifespan=lifespan)


@app.middleware("http")
async def _headers(request, call_next):
    r = await call_next(request)
    r.headers.setdefault("X-Content-Type-Options", "nosniff")
    r.headers.setdefault("X-Frame-Options", "DENY")
    r.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith("/api"):
        r.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:")
    return r


# ---------- skema ----------
class LoginIn(BaseModel):
    nama: str
    sandi: str


class PenggunaIn(BaseModel):
    nama: str = Field(min_length=3, max_length=100)
    sandi: str = Field(min_length=8, max_length=200)
    peran: str = "developer"


class SandiIn(BaseModel):
    sandi: str = Field(min_length=8, max_length=200)


class ProyekIn(BaseModel):
    nama: str = Field(min_length=1, max_length=150)
    repo_path: str = ""
    repo_url: str = ""
    branch: str = "master"
    token: str = Field(min_length=8, max_length=100)
    mesin: str = "auto"
    github_repo: str = ""
    github_branch: str = "main"
    github_path: str = "simkk"
    sync_otomatis: bool = False


class ProyekPatch(BaseModel):
    nama: Optional[str] = None
    repo_path: Optional[str] = None
    repo_url: Optional[str] = None
    branch: Optional[str] = None
    token: Optional[str] = Field(None, min_length=8, max_length=100)
    mesin: Optional[str] = None
    github_repo: Optional[str] = None
    github_branch: Optional[str] = None
    github_path: Optional[str] = None
    sync_otomatis: Optional[bool] = None


class TemuanPatch(BaseModel):
    status: Optional[str] = None
    penugasan: Optional[str] = None
    alasan: Optional[str] = None
    pemeriksaan: Optional[str] = None  # benar | salah | "" (hapus)
    catatan_pemeriksaan: Optional[str] = None


# ---------- util ----------
def _proyek(db, pid) -> models.Proyek:
    p = db.get(models.Proyek, pid)
    if not p:
        raise HTTPException(404, "Proyek tidak ditemukan")
    return p


def _validasi_proyek(d: dict):
    if d.get("mesin", "auto") not in ("auto", "heuristik"):
        raise HTTPException(422, "mesin harus auto atau heuristik")
    if d.get("github_repo"):
        try:
            githubsync.validasi(d["github_repo"], d.get("github_path", "simkk"))
        except githubsync.SyncError as e:
            raise HTTPException(422, str(e))


def _ringkas(db, p: models.Proyek):
    fs = db.query(models.Temuan).filter_by(proyek_id=p.id).all()
    act = [f for f in fs if f.aktif]
    last = db.query(models.Pemindaian).filter_by(proyek_id=p.id).order_by(models.Pemindaian.id.desc()).first()
    return {"id": p.id, "nama": p.nama, "branch": p.branch, "mesin": p.mesin, "temuan_aktif": len(act),
            "menurut_risiko": {l: sum(f.risiko == l for f in act) for l in reversed(LEVELS)},
            "gate": "gagal" if any(is_blocking(f) for f in fs) else ("lulus" if last and last.status == "selesai" else "belum dipindai"),
            "pemindaian_terakhir": last.mulai.isoformat(timespec="seconds") + "Z" if last else None,
            "github_repo": p.github_repo, "sync_otomatis": p.sync_otomatis}


def _detail_proyek(db, p, admin: bool):
    d = {**_ringkas(db, p), "repo_path": p.repo_path, "repo_url": p.repo_url, "github_branch": p.github_branch, "github_path": p.github_path}
    if admin:
        d["token"] = p.token
    return d


def _f(f: models.Temuan, detail=False):
    d = {"id": f.id, "proyek_id": f.proyek_id, "berkas": f.berkas, "unit": f.unit, "baris": f.baris, "label": f.label,
         "jenis": LABEL_NAME[f.label], "keyakinan": round(f.keyakinan, 4), "risiko": f.risiko, "status": f.status,
         "penugasan": f.penugasan, "alasan": f.alasan, "aktif": f.aktif, "dibuat": f.dibuat.isoformat(timespec="seconds") + "Z" if f.dibuat else "",
         "pemeriksaan": f.pemeriksaan or "", "catatan_pemeriksaan": f.catatan_pemeriksaan or "", "diperiksa_oleh": f.diperiksa_oleh or ""}
    if detail:
        d.update(penjelasan_risiko=f.penjelasan_risiko, bukti=f.bukti, alasan_deteksi=f.alasan_deteksi, cuplikan=f.cuplikan or {})
    return d


# ---------- autentikasi & pengguna ----------
@app.post("/api/auth/login")
def login(body: LoginIn, db: Session = Depends(get_db)):
    tok, u = auth.login(db, body.nama, body.sandi)
    return {"token": tok, "nama": u.nama, "peran": u.peran}


@app.post("/api/auth/logout")
def logout(authorization: str | None = Header(None), db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    s = db.query(models.Sesi).filter_by(token_hash=auth._hash_token(auth._bearer(authorization))).first()
    if s:
        db.delete(s)
        db.commit()
    return {"ok": True}


@app.get("/api/auth/me")
def me(u=Depends(auth.current_user)):
    return {"nama": u.nama, "peran": u.peran}


@app.get("/api/users")
def users(db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    return [{"id": u.id, "nama": u.nama, "peran": u.peran, "aktif": u.aktif} for u in db.query(models.Pengguna).order_by(models.Pengguna.id).all()]


@app.post("/api/users", status_code=201)
def create_user(body: PenggunaIn, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    if body.peran not in auth.PERAN:
        raise HTTPException(422, "peran harus admin atau developer")
    if db.query(models.Pengguna).filter_by(nama=body.nama).first():
        raise HTTPException(409, "Nama pengguna sudah dipakai")
    u = models.Pengguna(nama=body.nama, peran=body.peran, sandi_hash=auth.hash_sandi(body.sandi))
    db.add(u)
    db.commit()
    return {"id": u.id, "nama": u.nama, "peran": u.peran}


@app.put("/api/users/{uid}/sandi")
def reset_sandi(uid: int, body: SandiIn, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    u = db.get(models.Pengguna, uid)
    if not u:
        raise HTTPException(404, "Pengguna tidak ditemukan")
    u.sandi_hash = auth.hash_sandi(body.sandi)
    db.query(models.Sesi).filter_by(pengguna_id=uid).delete()
    db.commit()
    return {"ok": True}


@app.put("/api/users/{uid}/aktif")
def set_aktif(uid: int, aktif: bool, db: Session = Depends(get_db), a=Depends(auth.require_admin)):
    u = db.get(models.Pengguna, uid)
    if not u:
        raise HTTPException(404, "Pengguna tidak ditemukan")
    if u.id == a.id and not aktif:
        raise HTTPException(422, "Tidak dapat menonaktifkan akun sendiri")
    u.aktif = aktif
    if not aktif:
        db.query(models.Sesi).filter_by(pengguna_id=uid).delete()
    db.commit()
    return {"ok": True}


# ---------- mesin ----------
@app.get("/api/engine")
def engine_info():
    d = engine_status()
    d.pop("model_dir", None)  # jalur server tidak perlu dibuka ke publik
    return d


# ---------- proyek ----------
@app.post("/api/projects", status_code=201)
def create_project(body: ProyekIn, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    if not (body.repo_path or body.repo_url):
        raise HTTPException(422, "Isi repo_path (salinan lokal read-only) atau repo_url")
    _validasi_proyek(body.model_dump())
    p = models.Proyek(**body.model_dump())
    db.add(p)
    db.commit()
    return {"id": p.id, "nama": p.nama}


@app.get("/api/projects")
def list_projects(db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    return [_ringkas(db, p) for p in db.query(models.Proyek).order_by(models.Proyek.id).all()]


@app.get("/api/projects/{pid}")
def get_project(pid: int, db: Session = Depends(get_db), u=Depends(auth.current_user)):
    return _detail_proyek(db, _proyek(db, pid), u.peran == "admin")


@app.patch("/api/projects/{pid}")
def patch_project(pid: int, body: ProyekPatch, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    p = _proyek(db, pid)
    d = body.model_dump(exclude_unset=True)
    _validasi_proyek({"mesin": d.get("mesin", p.mesin), "github_repo": d.get("github_repo", p.github_repo), "github_path": d.get("github_path", p.github_path)})
    for k, v in d.items():
        if v is not None:
            setattr(p, k, v)
    db.commit()
    return _detail_proyek(db, p, True)


@app.delete("/api/projects/{pid}")
def delete_project(pid: int, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    p = _proyek(db, pid)
    ids = [f.id for f in db.query(models.Temuan).filter_by(proyek_id=pid).all()]
    if ids:
        db.query(models.Riwayat).filter(models.Riwayat.temuan_id.in_(ids)).delete(synchronize_session=False)
    for m in (models.Temuan, models.Pemindaian, models.SinkronGithub):
        db.query(m).filter_by(proyek_id=pid).delete()
    db.delete(p)
    db.commit()
    return {"ok": True}


# ---------- pemindaian ----------
def _sync_log(db, p, rep_obj):
    try:
        tautan = githubsync.sync(p, rep_obj, rpt.to_md(rep_obj))
        row = models.SinkronGithub(proyek_id=p.id, status="berhasil", pesan="Laporan terkirim ke GitHub", tautan=tautan)
    except githubsync.SyncError as e:
        row = models.SinkronGithub(proyek_id=p.id, status="gagal", pesan=str(e), tautan=[])
    db.add(row)
    db.commit()
    return row


def _do_scan(pid, authorization, db, pemicu):
    p = _proyek(db, pid)
    aktor = auth.aktor_proyek(db, p, authorization, izinkan_pipeline=True)
    jalan = db.query(models.Pemindaian).filter_by(proyek_id=pid, status="berjalan").first()
    if jalan:
        raise HTTPException(409, f"Pemindaian #{jalan.id} pada proyek ini masih berjalan; tunggu sampai selesai")
    sc = scan_project(db, p, pemicu if aktor == "pipeline" else f"manual ({aktor})")
    sync = None
    if sc.status == "selesai" and p.sync_otomatis and p.github_repo:
        sync = _sync_log(db, p, rpt.build(db, p)).status  # kegagalan sinkronisasi tidak menggagalkan pemindaian
    body = {"scan_id": sc.id, "status": sc.status, "mesin": sc.mesin, "cadangan": sc.cadangan, "unit": sc.jumlah_unit,
            "unit_terpotong": sc.jumlah_terpotong, "galat": sc.galat, "sinkron_github": sync}
    return JSONResponse(body, status_code=200 if sc.status == "selesai" else 500)


@app.post("/api/projects/{pid}/scan")
def scan(pid: int, authorization: str | None = Header(None), db: Session = Depends(get_db)):
    return _do_scan(pid, authorization, db, "manual/API")


@app.post("/api/webhook/{pid}")
def webhook(pid: int, authorization: str | None = Header(None), db: Session = Depends(get_db)):
    p = _proyek(db, pid)
    auth.aktor_proyek(db, p, authorization)  # token proyek atau sesi sah
    return _do_scan(pid, authorization, db, "webhook CI/CD")


@app.get("/api/projects/{pid}/scans")
def scans(pid: int, db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    _proyek(db, pid)
    rows = db.query(models.Pemindaian).filter_by(proyek_id=pid).order_by(models.Pemindaian.id.desc()).limit(50).all()
    return [{"id": s.id, "pemicu": s.pemicu, "mulai": s.mulai.isoformat(timespec="seconds") + "Z", "selesai": s.selesai.isoformat(timespec="seconds") + "Z" if s.selesai else None,
             "status": s.status, "mesin": s.mesin, "cadangan": s.cadangan, "unit": s.jumlah_unit, "unit_terpotong": s.jumlah_terpotong, "galat": s.galat,
             **evaluasi.statistik_pemindaian(db, s)} for s in rows]


@app.get("/api/projects/{pid}/evaluasi")
def evaluasi_proyek(pid: int, format: str = Query("json", pattern="^(json|csv)$"), db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    """Ringkasan tiap pemindaian yang selesai (durasi, jumlah temuan, hasil pemeriksaan manual) dan tabel temuan yang sudah diperiksa."""
    _proyek(db, pid)
    tabel = evaluasi.tabel_pemeriksaan(db, pid)
    if format == "csv":
        return Response(evaluasi.csv_pemeriksaan(tabel), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="simkk-pemeriksaan-{pid}.csv"'})
    rows = db.query(models.Pemindaian).filter_by(proyek_id=pid, status="selesai").order_by(models.Pemindaian.id.desc()).all()
    total = db.query(models.Temuan).filter_by(proyek_id=pid, aktif=True).count()
    return {"pemindaian": [{"id": s.id, "mulai": s.mulai.isoformat(timespec="seconds") + "Z", "mesin": s.mesin, "unit": s.jumlah_unit, **evaluasi.statistik_pemindaian(db, s)} for s in rows],
            "temuan_aktif": total, "diperiksa_total": len(tabel), "pemeriksaan": tabel,
            "catatan": "Presisi = benar / (benar + salah) hanya dari temuan yang sudah diperiksa; bila hanya sampel, laporkan sebagai perkiraan. Recall tidak dapat dihitung tanpa kebenaran dasar."}


# ---------- temuan ----------
@app.get("/api/projects/{pid}/findings")
def findings(pid: int, status: str | None = None, risiko: str | None = None, jenis: str | None = None, aktif: bool | None = None, pemeriksaan: str | None = None,
             db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    _proyek(db, pid)
    q = db.query(models.Temuan).filter_by(proyek_id=pid)
    for col, v in (("status", status), ("risiko", risiko), ("label", jenis), ("aktif", aktif)):
        if v is not None and v != "":
            q = q.filter(getattr(models.Temuan, col) == v)
    if pemeriksaan == "belum":
        q = q.filter(models.Temuan.pemeriksaan.is_(None))
    elif pemeriksaan in ("benar", "salah"):
        q = q.filter(models.Temuan.pemeriksaan == pemeriksaan)
    return [_f(f) for f in q.order_by(models.Temuan.id).all()]


@app.get("/api/findings/{fid}")
def finding(fid: int, db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    f = db.get(models.Temuan, fid)
    if not f:
        raise HTTPException(404, "Temuan tidak ditemukan")
    h = db.query(models.Riwayat).filter_by(temuan_id=fid).order_by(models.Riwayat.id).all()
    return {**_f(f, True), "riwayat": [{"waktu": x.waktu.isoformat(timespec="seconds") + "Z", "pelaku": x.pelaku, "teks": x.teks} for x in h]}


@app.patch("/api/findings/{fid}")
def patch_finding(fid: int, body: TemuanPatch, db: Session = Depends(get_db), u=Depends(auth.current_user)):
    f = db.get(models.Temuan, fid)
    if not f:
        raise HTTPException(404, "Temuan tidak ditemukan")
    if body.status is not None and body.status != f.status:
        if body.status not in STATUSES:
            raise HTTPException(422, f"Status harus salah satu dari {STATUSES}")
        if body.status in NEED_REASON and not (body.alasan or "").strip():
            raise HTTPException(422, f"Alasan wajib diisi untuk status {body.status}")
        db.add(models.Riwayat(temuan_id=f.id, pelaku=u.nama, teks=f"Status {f.status} -> {body.status}" + (f" (alasan: {body.alasan})" if body.alasan else "")))
        f.status, f.alasan = body.status, (body.alasan or "")
    if body.penugasan is not None and body.penugasan != f.penugasan:
        db.add(models.Riwayat(temuan_id=f.id, pelaku=u.nama, teks=f"Ditugaskan kepada {body.penugasan}" if body.penugasan else "Penugasan dihapus"))
        f.penugasan = body.penugasan
    if body.pemeriksaan is not None or body.catatan_pemeriksaan is not None:
        baru = (body.pemeriksaan if body.pemeriksaan is not None else (f.pemeriksaan or "")).strip().lower()
        if baru not in ("", "benar", "salah"):
            raise HTTPException(422, "pemeriksaan harus benar, salah, atau kosong")
        cat = (body.catatan_pemeriksaan if body.catatan_pemeriksaan is not None else (f.catatan_pemeriksaan or "")).strip()
        if baru == "salah" and not cat:
            raise HTTPException(422, "Catatan wajib diisi bila pemeriksaan = salah (positif palsu): tulis alasan singkat")
        if baru != (f.pemeriksaan or "") or cat != (f.catatan_pemeriksaan or ""):
            lama = f.pemeriksaan or "belum diperiksa"
            db.add(models.Riwayat(temuan_id=f.id, pelaku=u.nama, teks=f"Pemeriksaan manual: {lama} -> {baru or 'belum diperiksa'}" + (f" (catatan: {cat})" if cat else "")))
            f.pemeriksaan, f.catatan_pemeriksaan = baru or None, cat or None
            f.diperiksa_oleh, f.diperiksa_pada = (u.nama, datetime.utcnow()) if baru else (None, None)
    db.commit()
    return _f(f)


# ---------- security gate ----------
@app.get("/api/projects/{pid}/gate")
def gate(pid: int, authorization: str | None = Header(None), db: Session = Depends(get_db)):
    p = _proyek(db, pid)
    auth.aktor_proyek(db, p, authorization)
    blocking = [f for f in db.query(models.Temuan).filter_by(proyek_id=pid).all() if is_blocking(f)]
    if not blocking:
        return {"gate": "lulus", "blocking": 0}
    return JSONResponse({"gate": "gagal", "blocking": [{"id": f.id, "risiko": f.risiko, "status": f.status, "unit": f.unit, "berkas": f.berkas} for f in blocking]}, status_code=409)


# ---------- laporan ----------
@app.get("/api/projects/{pid}/report")
def report(pid: int, format: str = Query("json", pattern="^(json|csv|md)$"), dari: str | None = None, sampai: str | None = None,
           jenis: str | None = None, status: str | None = None, risiko: str | None = None,
           db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    p = _proyek(db, pid)
    try:
        rep = rpt.build(db, p, dari or None, sampai or None, jenis or None, status or None, risiko or None)
    except ValueError:
        raise HTTPException(422, "Format tanggal harus YYYY-MM-DD")
    if format == "csv":
        return Response(rpt.to_csv(rep), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="simkk-laporan-{pid}.csv"'})
    if format == "md":
        return Response(rpt.to_md(rep), media_type="text/markdown; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="simkk-laporan-{pid}.md"'})
    return rep


# ---------- sinkronisasi GitHub (KF-09) ----------
@app.post("/api/projects/{pid}/sync")
def sync_now(pid: int, db: Session = Depends(get_db), _a=Depends(auth.require_admin)):
    p = _proyek(db, pid)
    if not p.github_repo:
        raise HTTPException(422, "Repositori GitHub tujuan belum diisi pada pengaturan proyek")
    row = _sync_log(db, p, rpt.build(db, p))
    return JSONResponse({"status": row.status, "pesan": row.pesan, "tautan": row.tautan}, status_code=200 if row.status == "berhasil" else 502)


@app.get("/api/projects/{pid}/sync")
def sync_log(pid: int, db: Session = Depends(get_db), _u=Depends(auth.current_user)):
    _proyek(db, pid)
    rows = db.query(models.SinkronGithub).filter_by(proyek_id=pid).order_by(models.SinkronGithub.id.desc()).limit(20).all()
    return [{"waktu": r.waktu.isoformat(timespec="seconds") + "Z", "status": r.status, "pesan": r.pesan, "tautan": r.tautan} for r in rows]


# ---------- antarmuka web ----------
if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC_DIR / "index.html")
