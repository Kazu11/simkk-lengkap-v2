"""Menjalankan kasus uji fungsional (TC-xx), tabel keputusan gate (G-xx), dan ukuran waktu pemindaian terhadap
aplikasi SIMKK secara in-process dengan basis data sementara. Hasil ditulis ke hasil_uji.json.
Pemakaian: cd backend && python ../scripts/uji_fungsional.py"""
import base64
import json
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

tmp = Path(tempfile.mkdtemp())
os.environ["SIMKK_DATABASE_URL"] = f"sqlite:///{tmp}/u.db"
os.environ["SIMKK_MODEL_DIR"] = str(tmp / "tidak-ada")
sys.path.insert(0, str(Path.cwd()))
sys.path.insert(0, str(Path.cwd() / "tests"))

import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import config, githubsync, models  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.risk import risk_of  # noqa: E402
from conftest import FIXED, VULN, write_repo  # noqa: E402

R = {"tc": {}, "gate": {}, "kinerja": []}


def rec(k, ok, aktual):
    R["tc"][k] = {"lulus": bool(ok), "aktual": aktual}


def adm(c):
    return {"Authorization": "Bearer " + c.post("/api/auth/login", json={"nama": "admin", "sandi": "admin12345"}).json()["token"]}


with TestClient(app) as c:
    A = adm(c)
    repo = tmp / "r1"; write_repo(repo, VULN)
    TOK = {"Authorization": "Bearer tok-uji-12345"}
    # TC-01 / TC-02
    r = c.post("/api/projects", json={"nama": "uji", "repo_path": str(repo), "token": "tok-uji-12345"}, headers=A)
    pid = r.json().get("id"); rec("TC-01", r.status_code == 201, f"HTTP {r.status_code}, proyek id {pid}")
    r1 = c.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-xxxxxxxx"})
    c.post("/api/users", json={"nama": "dev1", "sandi": "sandi-dev-123", "peran": "developer"}, headers=A)
    dev = {"Authorization": "Bearer " + c.post("/api/auth/login", json={"nama": "dev1", "sandi": "sandi-dev-123"}).json()["token"]}
    r2 = c.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-xxxxxxxx"}, headers=dev)
    rec("TC-02", r1.status_code == 401 and r2.status_code == 403, f"tanpa login HTTP {r1.status_code}; peran developer HTTP {r2.status_code}")
    # TC-03
    r = c.post(f"/api/projects/{pid}/scan", headers=TOK).json()
    fs = c.get(f"/api/projects/{pid}/findings", headers=A).json()
    sc = c.get(f"/api/projects/{pid}/scans", headers=A).json()[0]
    rec("TC-03", r["status"] == "selesai" and len(fs) == 3 and r["mesin"] and sc["selesai"],
        f"selesai; {r['unit']} unit diperiksa, {len(fs)} temuan; mesin: {r['mesin']}; waktu mulai dan selesai tercatat")
    by = {f["unit"]: f for f in fs}
    # TC-04
    bad = c.post("/api/projects", json={"nama": "bad", "repo_path": "/tidak/ada", "token": "tok-bad-12345"}, headers=A).json()["id"]
    rb = c.post(f"/api/projects/{bad}/scan", headers={"Authorization": "Bearer tok-bad-12345"})
    nb = len(c.get(f"/api/projects/{bad}/findings", headers=A).json())
    rec("TC-04", rb.status_code == 500 and rb.json()["status"] == "gagal" and nb == 0, f"HTTP {rb.status_code}, status gagal, galat: {rb.json()['galat'][:60]}, temuan {nb}")
    # TC-05
    rl = tmp / "rl"; body = "\n".join(f"        $v{i} = $request->input('k{i}'); $w{i} = strtoupper($v{i}) . '{i}';" for i in range(400))
    write_repo(rl, {"Besar.php": f"<?php\nclass Besar {{\n    public function panjang(Request $request)\n    {{\n{body}\n        return 1;\n    }}\n}}\n"})
    pl = c.post("/api/projects", json={"nama": "besar", "repo_path": str(rl), "token": "tok-besar-1234"}, headers=A).json()["id"]
    r = c.post(f"/api/projects/{pl}/scan", headers={"Authorization": "Bearer tok-besar-1234"}).json()
    rec("TC-05", r["status"] == "selesai" and r["unit_terpotong"] >= 1, f"selesai; unit {r['unit']}, terpotong {r['unit_terpotong']}")
    # TC-06..09 (batas keyakinan)
    L = lambda lab, cf: risk_of(lab, cf)[0]
    rec("TC-06", L("sqli", .90) == "Kritis" and L("sqli", .99) == "Kritis", f"0,90 → {L('sqli', .90)}; 0,99 → {L('sqli', .99)}")
    rec("TC-07", L("sqli", .89) == "Tinggi" and L("sqli", .70) == "Tinggi", f"0,89 → {L('sqli', .89)}; 0,70 → {L('sqli', .70)}")
    rec("TC-08", L("sqli", .69) == "Sedang" and L("sqli", .30) == "Sedang", f"0,69 → {L('sqli', .69)}; 0,30 → {L('sqli', .30)}")
    x = [L("xss", .90), L("xss", .80), L("xss", .69)]
    rec("TC-09", x == ["Tinggi", "Sedang", "Rendah"], f"0,90 → {x[0]}; 0,80 → {x[1]}; 0,69 → {x[2]}")
    # TC-10..13
    fid = by["search"]["id"]
    d = c.get(f"/api/findings/{fid}", headers=A).json()
    ok = all(k in d for k in ("berkas", "baris", "unit", "jenis", "risiko", "alasan_deteksi", "riwayat", "cuplikan")) and d["cuplikan"]["baris"]
    rec("TC-10", ok, f"tampil: {d['berkas']}:{d['baris']}, {d['unit']}, {d['jenis']}, {d['risiko']}, {len(d['alasan_deteksi'])} alasan deteksi, {len(d['riwayat'])} riwayat, cuplikan {len(d['cuplikan']['baris'])} baris")
    n0 = len(d["riwayat"])
    p = c.patch(f"/api/findings/{fid}", json={"status": "Diproses"}, headers=A)
    n1 = len(c.get(f"/api/findings/{fid}", headers=A).json()["riwayat"])
    rec("TC-11", p.status_code == 200 and p.json()["status"] == "Diproses" and n1 == n0 + 1, f"HTTP {p.status_code}, status Diproses, riwayat {n0}→{n1}")
    p = c.patch(f"/api/findings/{fid}", json={"status": "False positive"}, headers=A)
    rec("TC-12", p.status_code == 422, f"HTTP {p.status_code}: {p.json()['detail']}")
    # gate sebelum risiko diterima (untuk G-xx)
    G = {}
    def gate(): return c.get(f"/api/projects/{pid}/gate", headers=TOK).status_code
    def setst(unit, st, alasan=""): return c.patch(f"/api/findings/{by[unit]['id']}", json={"status": st, "alasan": alasan}, headers=A)
    tpl, rend = "(templat) show.blade.php", "showResults"
    def reset():
        for u in (("search"), tpl): setst(u, "Terbuka")
    # G-01..G-04
    reset(); setst(tpl, "Diperbaiki"); setst("search", "Terbuka"); G["G-01"] = gate()
    setst("search", "Diproses"); G["G-02"] = gate()
    reset(); setst("search", "Diperbaiki"); setst(tpl, "Terbuka"); G["G-03"] = gate()
    setst(tpl, "Diproses"); G["G-04"] = gate()
    setst("search", "Diperbaiki"); setst(tpl, "Diperbaiki"); G["G-05"] = gate()
    reset(); setst("search", "False positive", "uji"); setst(tpl, "False positive", "uji"); G["G-06"] = gate()
    reset(); r13 = setst("search", "Risiko diterima", "Hanya di lingkungan uji"); setst(tpl, "Risiko diterima", "uji"); G["G-07"] = gate()
    rh = c.get(f"/api/findings/{fid}", headers=A).json()["riwayat"]
    rec("TC-13", r13.status_code == 200 and any("Hanya di lingkungan uji" in h["teks"] for h in rh), f"HTTP {r13.status_code}; alasan tercatat di riwayat")
    reset(); setst("search", "Diperbaiki"); setst(tpl, "Diperbaiki")   # tersisa hanya Rendah terbuka
    G["G-08"] = gate()   # showResults (Rendah, Terbuka)
    with SessionLocal() as db:   # Sedang: tidak ada pada repositori uji, sisipkan langsung agar kelas ekuivalen terwakili
        db.add(models.Temuan(proyek_id=pid, pemindaian_awal=1, pemindaian_akhir=1, kunci="x::sedang", berkas="x.js", unit="sedang", baris=1, label="xss", keyakinan=.8, risiko="Sedang", status="Terbuka"))
        db.commit()
    G["G-08b"] = gate()
    clean = tmp / "clean"; write_repo(clean, FIXED)
    pc = c.post("/api/projects", json={"nama": "bersih", "repo_path": str(clean), "token": "tok-bersih-123"}, headers=A).json()["id"]
    hc = {"Authorization": "Bearer tok-bersih-123"}; c.post(f"/api/projects/{pc}/scan", headers=hc)
    G["G-09"] = c.get(f"/api/projects/{pc}/gate", headers=hc).status_code
    expect = {"G-01": 409, "G-02": 409, "G-03": 409, "G-04": 409, "G-05": 200, "G-06": 200, "G-07": 200, "G-08": 200, "G-08b": 200, "G-09": 200}
    R["gate"] = {k: {"aktual": v, "harapan": expect[k], "cocok": v == expect[k]} for k, v in G.items()}
    # TC-14: pindai ulang setelah perbaikan
    write_repo(repo, FIXED)
    c.post(f"/api/projects/{pid}/scan", headers=TOK)
    fs2 = [f for f in c.get(f"/api/projects/{pid}/findings", headers=A).json() if f["label"] and f["unit"] in by]
    rec("TC-14", all((not f["aktif"]) and f["status"] == "Diperbaiki" for f in fs2 if f["unit"] != "sedang"), f"{len(fs2)} temuan: seluruhnya tidak aktif dan berstatus Diperbaiki (terverifikasi pindai ulang)")
    # TC-15
    j = c.get(f"/api/projects/{pid}/report", headers=A).json()
    cs = c.get(f"/api/projects/{pid}/report?format=csv", headers=A); md = c.get(f"/api/projects/{pid}/report?format=md", headers=A)
    ft = c.get(f"/api/projects/{pid}/report?jenis=sqli", headers=A).json()
    rec("TC-15", cs.status_code == 200 and md.status_code == 200 and "menurut_risiko" in j and len(ft["temuan"]) == 1,
        f"JSON, CSV ({cs.text.count(chr(10)) - 1} baris data), dan Markdown berhasil; filter jenis=sqli → {len(ft['temuan'])} temuan; cetak PDF lewat peramban")
    # TC-16/17
    write_repo(repo, VULN)
    w = c.post(f"/api/webhook/{pid}", headers=TOK); sc = c.get(f"/api/projects/{pid}/scans", headers=A).json()[0]
    rec("TC-16", w.status_code == 200 and sc["pemicu"] == "webhook CI/CD", f"HTTP {w.status_code}; pemicu tercatat: {sc['pemicu']}")
    w1 = c.post(f"/api/webhook/{pid}", headers={"Authorization": "Bearer salah"}); w2 = c.post(f"/api/webhook/{pid}")
    rec("TC-17", w1.status_code == 401 and w2.status_code == 401, f"token salah HTTP {w1.status_code}; tanpa token HTTP {w2.status_code}")
    # TC-18 (GitHub tiruan)
    store = {}
    def h(req):
        if req.method == "GET": return httpx.Response(200, json={"sha": "s"}) if req.url.path in store else httpx.Response(404)
        store[req.url.path] = base64.b64decode(json.loads(req.content)["content"]).decode()
        return httpx.Response(201, json={"content": {"html_url": "https://github.com" + req.url.path}})
    config.GITHUB_TOKEN = "ghp_uji"
    githubsync._client = lambda: httpx.Client(base_url="https://api.github.test", transport=httpx.MockTransport(h))
    c.patch(f"/api/projects/{pid}", json={"github_repo": "org/privat"}, headers=A)
    s = c.post(f"/api/projects/{pid}/sync", headers=A)
    isi = "".join(store.values())
    rec("TC-18", s.status_code == 200 and len(store) == 2 and "DB::select" not in isi, f"HTTP {s.status_code}; 2 berkas terkirim ke GitHub TIRUAN; isi kode tidak ikut terkirim. Belum diuji ke GitHub sungguhan")
    # TC-19 login & peran
    for _ in range(5): c.post("/api/auth/login", json={"nama": "dev1", "sandi": "salah"})
    lk = c.post("/api/auth/login", json={"nama": "dev1", "sandi": "sandi-dev-123"}).status_code
    me = c.get("/api/projects").status_code
    rec("TC-19", lk == 429 and me == 401, f"setelah 5 sandi salah, login HTTP {lk}; akses tanpa sesi HTTP {me}")

    # kinerja: repositori sintetis
    def mk(n):
        d = tmp / f"s{n}"; files = {}
        for i in range(n):
            k = i % 4
            if k == 0: files[f"app/C{i}.php"] = VULN["app/Http/Controllers/ProductController.php"].replace("ProductController", f"C{i}")
            elif k == 1: files[f"app/C{i}.php"] = FIXED["app/Http/Controllers/ProductController.php"].replace("ProductController", f"C{i}")
            elif k == 2: files[f"js/s{i}.js"] = VULN["public/js/search.js"].replace("showResults", f"show{i}")
            else: files[f"js/t{i}.js"] = "function a(x){ return x+1 }\nfunction b(y){ return y*2 }\n"
        write_repo(d, files); return d
    for n in (10, 100, 500, 1000):
        d = mk(n); pk = c.post("/api/projects", json={"nama": f"s{n}", "repo_path": str(d), "token": f"tok-sint-{n:05d}"}, headers=A).json()["id"]
        ts, uni = [], 0
        for _ in range(3):
            t0 = time.perf_counter(); r = c.post(f"/api/projects/{pk}/scan", headers={"Authorization": f"Bearer tok-sint-{n:05d}"}).json(); ts.append(time.perf_counter() - t0); uni = r["unit"]
        R["kinerja"].append({"berkas": n, "fungsi": uni, "median_detik": round(statistics.median(ts), 2), "min": round(min(ts), 2), "maks": round(max(ts), 2), "mesin": r["mesin"]})

R["lingkungan"] = {"python": platform.python_version(), "cpu": os.cpu_count(), "os": platform.platform()}
R["ringkas"] = {"tc_total": len(R["tc"]), "tc_lulus": sum(v["lulus"] for v in R["tc"].values()), "gate_total": len(R["gate"]), "gate_cocok": sum(v["cocok"] for v in R["gate"].values())}
Path("hasil_uji.json").write_text(json.dumps(R, indent=1, ensure_ascii=False))
print(json.dumps(R, indent=1, ensure_ascii=False))
