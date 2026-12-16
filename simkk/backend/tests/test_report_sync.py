import base64
import json

import httpx

from app import config, githubsync
from conftest import VULN, buat_proyek, login, write_repo

TOK = {"Authorization": "Bearer tok-12345678"}


def _siap(client, tmp_path, **kw):
    write_repo(tmp_path, VULN)
    adm = login(client)
    pid = buat_proyek(client, adm, tmp_path, **kw)
    client.post(f"/api/projects/{pid}/scan", headers=TOK)
    return adm, pid


def test_laporan_csv_md_filter(client, tmp_path):
    adm, pid = _siap(client, tmp_path)
    csv_t = client.get(f"/api/projects/{pid}/report?format=csv", headers=adm)
    assert csv_t.headers["content-type"].startswith("text/csv") and csv_t.text.count("\n") == 4
    md = client.get(f"/api/projects/{pid}/report?format=md", headers=adm).text
    assert "# Laporan kerentanan" in md and "Keluaran model adalah indikasi" in md
    j = client.get(f"/api/projects/{pid}/report?jenis=sqli", headers=adm).json()
    assert len(j["temuan"]) == 1 and j["temuan"][0]["label"] == "sqli"
    assert len(client.get(f"/api/projects/{pid}/report?dari=2999-01-01", headers=adm).json()["temuan"]) == 0
    assert client.get(f"/api/projects/{pid}/report?dari=bukan-tanggal", headers=adm).status_code == 422
    assert client.get(f"/api/projects/{pid}/report?format=xlsx", headers=adm).status_code == 422


def test_csv_menetralkan_formula():
    from app.report import _safe
    assert _safe("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _safe("aman") == "aman"


def _mock(store, gagal_di=None):
    def h(req: httpx.Request):
        assert req.headers["authorization"] == "Bearer ghp_test"
        path = req.url.path
        if req.method == "GET":
            return httpx.Response(200, json={"sha": "abc"}) if path in store else httpx.Response(404)
        if path == gagal_di:
            return httpx.Response(403)
        body = json.loads(req.content)
        if path in store:
            assert body["sha"] == "abc"          # pembaruan memakai sha berkas lama
        store[path] = base64.b64decode(body["content"]).decode()
        return httpx.Response(201, json={"content": {"html_url": f"https://github.com{path}"}})
    return httpx.MockTransport(h)


def test_sync_github_berhasil_dan_tanpa_kode(client, tmp_path, monkeypatch):
    adm, pid = _siap(client, tmp_path)
    store = {}
    monkeypatch.setattr(config, "GITHUB_TOKEN", "ghp_test")
    monkeypatch.setattr(githubsync, "_client", lambda: httpx.Client(base_url="https://api.github.test", transport=_mock(store)))
    assert client.post(f"/api/projects/{pid}/sync", headers=adm).status_code == 422  # repositori belum diisi
    client.patch(f"/api/projects/{pid}", json={"github_repo": "org/laporan-privat", "github_path": "simkk/uji"}, headers=adm)
    r = client.post(f"/api/projects/{pid}/sync", headers=adm)
    assert r.status_code == 200 and len(r.json()["tautan"]) == 2
    assert set(store) == {"/repos/org/laporan-privat/contents/simkk/uji/simkk-laporan.json", "/repos/org/laporan-privat/contents/simkk/uji/simkk-laporan.md"}
    isi = "".join(store.values())
    assert "ProductController" in isi and "DB::select" not in isi      # metadata saja, bukan isi kode
    assert client.post(f"/api/projects/{pid}/sync", headers=adm).status_code == 200  # kedua kali: update dengan sha
    log = client.get(f"/api/projects/{pid}/sync", headers=adm).json()
    assert [x["status"] for x in log] == ["berhasil", "berhasil"]


def test_sync_gagal_dicatat_tanpa_bocor_token(client, tmp_path, monkeypatch):
    adm, pid = _siap(client, tmp_path)
    monkeypatch.setattr(config, "GITHUB_TOKEN", "ghp_test")
    monkeypatch.setattr(githubsync, "_client", lambda: httpx.Client(base_url="https://api.github.test", transport=_mock({}, gagal_di="/repos/o/r/contents/simkk/simkk-laporan.json")))
    client.patch(f"/api/projects/{pid}", json={"github_repo": "o/r"}, headers=adm)
    r = client.post(f"/api/projects/{pid}/sync", headers=adm)
    assert r.status_code == 502 and "403" in r.json()["pesan"] and "ghp_test" not in r.text
    monkeypatch.setattr(config, "GITHUB_TOKEN", "")
    assert "belum diatur" in client.post(f"/api/projects/{pid}/sync", headers=adm).json()["pesan"]


def test_sync_otomatis_setelah_pemindaian_dan_validasi(client, tmp_path, monkeypatch):
    write_repo(tmp_path, VULN)
    adm = login(client)
    assert client.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-77777777", "github_repo": "../../etc"}, headers=adm).status_code == 422
    assert client.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-77777777", "github_repo": "o/r", "github_path": "../x"}, headers=adm).status_code == 422
    store = {}
    monkeypatch.setattr(config, "GITHUB_TOKEN", "ghp_test")
    monkeypatch.setattr(githubsync, "_client", lambda: httpx.Client(base_url="https://api.github.test", transport=_mock(store)))
    pid = buat_proyek(client, adm, tmp_path, token="tok-88888888", github_repo="o/r", sync_otomatis=True)
    r = client.post(f"/api/projects/{pid}/scan", headers={"Authorization": "Bearer tok-88888888"})
    assert r.json()["sinkron_github"] == "berhasil" and len(store) == 2


def test_hapus_proyek(client, tmp_path):
    adm, pid = _siap(client, tmp_path)
    assert client.delete(f"/api/projects/{pid}", headers=adm).status_code == 200
    assert client.get(f"/api/projects/{pid}", headers=adm).status_code == 404
