from conftest import buat_proyek, login


def test_semua_endpoint_butuh_login(client):
    for m, u in (("get", "/api/projects"), ("get", "/api/projects/1/findings"), ("get", "/api/findings/1"), ("get", "/api/users"),
                 ("get", "/api/projects/1/report"), ("get", "/api/auth/me")):
        assert getattr(client, m)(u).status_code == 401, u


def test_peran_developer_dibatasi(client, tmp_path):
    adm = login(client)
    assert client.post("/api/users", json={"nama": "rina", "sandi": "sandi-rina-1", "peran": "developer"}, headers=adm).status_code == 201
    dev = login(client, "rina", "sandi-rina-1")
    assert client.get("/api/auth/me", headers=dev).json()["peran"] == "developer"
    assert client.post("/api/projects", json={"nama": "x", "repo_path": "/", "token": "tok-99999999"}, headers=dev).status_code == 403
    assert client.get("/api/users", headers=dev).status_code == 403
    pid = buat_proyek(client, adm, tmp_path, token="tok-66666666")
    d = client.get(f"/api/projects/{pid}", headers=dev).json()
    assert "token" not in d                       # rahasia pipeline hanya untuk admin
    assert client.get(f"/api/projects/{pid}", headers=adm).json()["token"] == "tok-66666666"
    assert client.post(f"/api/projects/{pid}/sync", headers=dev).status_code == 403


def test_sandi_salah_dibatasi_dan_logout(client):
    for _ in range(5):
        assert client.post("/api/auth/login", json={"nama": "admin", "sandi": "salah"}).status_code == 401
    assert client.post("/api/auth/login", json={"nama": "admin", "sandi": "admin12345"}).status_code == 429


def test_logout_mencabut_sesi(client):
    h = login(client)
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401


def test_sandi_pendek_ditolak_dan_nama_ganda(client):
    adm = login(client)
    assert client.post("/api/users", json={"nama": "budi", "sandi": "pendek"}, headers=adm).status_code == 422
    assert client.post("/api/users", json={"nama": "admin", "sandi": "panjang-sekali-1"}, headers=adm).status_code == 409


def test_reset_sandi_mencabut_sesi_lama(client):
    adm = login(client)
    client.post("/api/users", json={"nama": "tono", "sandi": "sandi-tono-1"}, headers=adm)
    uid = [u for u in client.get("/api/users", headers=adm).json() if u["nama"] == "tono"][0]["id"]
    dev = login(client, "tono", "sandi-tono-1")
    client.put(f"/api/users/{uid}/sandi", json={"sandi": "sandi-baru-123"}, headers=adm)
    assert client.get("/api/auth/me", headers=dev).status_code == 401
    login(client, "tono", "sandi-baru-123")
