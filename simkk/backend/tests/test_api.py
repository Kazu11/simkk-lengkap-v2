from conftest import FIXED, VULN, buat_proyek, login, write_repo

TOK = {"Authorization": "Bearer tok-12345678"}


def test_alur_penuh(client, tmp_path):
    c = client
    write_repo(tmp_path, VULN)
    adm = login(c)
    pid = buat_proyek(c, adm, tmp_path)
    assert c.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer salah"}).status_code == 401
    assert c.get(f"/api/projects/{pid}/gate").status_code == 401
    r = c.post(f"/api/projects/{pid}/scan", headers=TOK)
    assert r.status_code == 200 and r.json()["cadangan"] is True
    fs = c.get(f"/api/projects/{pid}/findings", headers=adm).json()
    assert {f["unit"] for f in fs} == {"search", "(templat) show.blade.php", "showResults"}
    by = {f["unit"]: f for f in fs}
    assert by["search"]["risiko"] == "Kritis"
    assert by["(templat) show.blade.php"]["risiko"] == "Tinggi"
    assert by["showResults"]["risiko"] == "Rendah"
    assert c.get(f"/api/projects/{pid}/gate", headers=TOK).status_code == 409
    fid = by["search"]["id"]
    d = c.get(f"/api/findings/{fid}", headers=adm).json()
    assert d["cuplikan"]["baris"] and d["bukti"]
    judul = {x["judul"]: x["isi"] for x in d["alasan_deteksi"]}
    assert judul["Status bukti"].startswith("Didukung") and "Baris" in judul["Bukti pada kode"]
    assert {"Mengapa ini berbahaya (jika benar)", "Cara memperbaiki", "Cara memeriksa"} <= set(judul)
    assert c.patch(f"/api/findings/{fid}", json={"status": "False positive"}, headers=adm).status_code == 422
    assert c.patch(f"/api/findings/{fid}", json={"status": "Status ngawur"}, headers=adm).status_code == 422
    assert c.patch(f"/api/findings/{fid}", json={"penugasan": "Rina"}, headers=adm).json()["penugasan"] == "Rina"
    write_repo(tmp_path, FIXED)
    assert c.post(f"/api/webhook/{pid}", headers=TOK).status_code == 200
    fs2 = c.get(f"/api/projects/{pid}/findings", headers=adm).json()
    assert all(f["aktif"] is False and f["status"] == "Diperbaiki" for f in fs2)
    assert c.get(f"/api/projects/{pid}/gate", headers=TOK).status_code == 200
    h = c.get(f"/api/findings/{fid}", headers=adm).json()["riwayat"]
    assert any("terverifikasi" in x["teks"] for x in h)
    assert any(x["pelaku"] == "admin" and "Ditugaskan" in x["teks"] for x in h)  # pelaku dari sesi, bukan dari isian
    assert c.get(f"/api/projects/{pid}/report", headers=adm).json()["temuan_aktif"] == 0


def test_risiko_diterima_dengan_alasan_melewati_gate(client, tmp_path):
    c = client
    write_repo(tmp_path, {"a.php": VULN["app/Http/Controllers/ProductController.php"]})
    adm = login(c)
    pid = buat_proyek(c, adm, tmp_path, token="tok-22222222")
    h = {"Authorization": "Bearer tok-22222222"}
    c.post(f"/api/projects/{pid}/scan", headers=h)
    fid = c.get(f"/api/projects/{pid}/findings", headers=adm).json()[0]["id"]
    assert c.get(f"/api/projects/{pid}/gate", headers=h).status_code == 409
    assert c.patch(f"/api/findings/{fid}", json={"status": "Risiko diterima", "alasan": "Hanya lingkungan uji"}, headers=adm).status_code == 200
    assert c.get(f"/api/projects/{pid}/gate", headers=h).status_code == 200


def test_repositori_tidak_terbaca_dicatat_gagal(client):
    adm = login(client)
    pid = buat_proyek(client, adm, "/tidak/ada", token="tok-33333333")
    r = client.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer tok-33333333"})
    assert r.status_code == 500 and "tidak dapat dibaca" in r.json()["galat"]
    sc = client.get(f"/api/projects/{pid}/scans", headers=adm).json()
    assert sc[0]["status"] == "gagal"


def test_engine_info_publik(client):
    e = client.get("/api/engine").json()
    assert e["cadangan"] is True and e["model_ditemukan"] is False and "model_dir" not in e


def test_mesin_dipaksa_heuristik(client, tmp_path):
    write_repo(tmp_path, VULN)
    adm = login(client)
    pid = buat_proyek(client, adm, tmp_path, token="tok-44444444", mesin="heuristik")
    assert client.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer tok-44444444"}).json()["mesin"].startswith("Heuristik")
    assert client.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-55555555", "mesin": "ngawur"}, headers=adm).status_code == 422


def test_pemindaian_ganda_ditolak_dan_pemindaian_terputus_dibersihkan(client, tmp_path):
    from app import models
    from app.db import SessionLocal
    write_repo(tmp_path, VULN)
    adm = login(client)
    pid = buat_proyek(client, adm, tmp_path, token="tok-ganda-1234")
    h = {"Authorization": "Bearer tok-ganda-1234"}
    with SessionLocal() as db:
        db.add(models.Pemindaian(proyek_id=pid, pemicu="uji", mesin="x", cadangan=True, status="berjalan"))
        db.commit()
    r = client.post(f"/api/projects/{pid}/scan", headers=h)
    assert r.status_code == 409 and "masih berjalan" in r.json()["detail"]
    # simulasi server dimulai ulang: lifespan menandai yang tertinggal sebagai gagal
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app):
        pass
    sc = client.get(f"/api/projects/{pid}/scans", headers=adm).json()[0]
    assert sc["status"] == "gagal" and "Terhenti" in sc["galat"]
    assert client.post(f"/api/projects/{pid}/scan", headers=h).status_code == 200


def test_penjelasan_jujur_bila_model_tanpa_bukti_pola():
    from app.explain import jelaskan
    blade = "@foreach($paket as $p)\n <h3>{{ $p->nama }}</h3>\n@endforeach"
    j = {x["judul"]: x["isi"] for x in jelaskan("sqli", 0.91, blade, "resources/views/p.blade.php", 1, True)}
    assert j["Status bukti"].startswith("Hanya prediksi model")
    assert "positif palsu" in j["Bukti pada kode"] and "templat tampilan" in j["Bukti pada kode"]
