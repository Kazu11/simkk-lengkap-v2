"""KF-09: sinkronisasi laporan ke repositori GitHub privat lewat GitHub Contents API.
Hanya metadata temuan yang dikirim (berkas, unit, baris, risiko, status), tanpa isi kode."""
import base64
import json
import re

import httpx

from . import config

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
PATH_RE = re.compile(r"^[A-Za-z0-9_./-]*$")


class SyncError(Exception):
    pass


def _client():  # titik penggantian untuk pengujian
    return httpx.Client(base_url=config.GITHUB_API, timeout=20)


def validasi(repo: str, path: str):
    if not REPO_RE.match(repo or ""):
        raise SyncError("Format repositori harus pemilik/nama")
    if not PATH_RE.match(path or "") or ".." in path or path.startswith("/"):
        raise SyncError("Folder tujuan tidak valid")


def _put(c, repo, branch, path, content: str, pesan: str):
    url = f"/repos/{repo}/contents/{path}"
    r = c.get(url, params={"ref": branch})
    sha = None
    if r.status_code == 200:
        sha = r.json().get("sha")
    elif r.status_code != 404:
        raise SyncError(f"GitHub menolak pembacaan {path}: HTTP {r.status_code}")
    body = {"message": pesan, "content": base64.b64encode(content.encode()).decode(), "branch": branch}
    if sha:
        body["sha"] = sha
    r = c.put(url, json=body)
    if r.status_code not in (200, 201):
        raise SyncError(f"GitHub menolak penulisan {path}: HTTP {r.status_code}")
    return (r.json().get("content") or {}).get("html_url", "")


def sync(p, rep: dict, md: str) -> list[str]:
    if not config.GITHUB_TOKEN:
        raise SyncError("SIMKK_GITHUB_TOKEN belum diatur di server")
    validasi(p.github_repo, p.github_path)
    folder = p.github_path.strip("/")
    base = f"{folder}/" if folder else ""
    pesan = f"SIMKK: laporan {p.nama} ({rep['temuan_aktif']} temuan aktif)"
    try:
        with _client() as c:
            c.headers.update({"Authorization": f"Bearer {config.GITHUB_TOKEN}", "Accept": "application/vnd.github+json",
                              "X-GitHub-Api-Version": "2022-11-28"})
            return [_put(c, p.github_repo, p.github_branch, base + "simkk-laporan.json", json.dumps(rep, ensure_ascii=False, indent=2), pesan),
                    _put(c, p.github_repo, p.github_branch, base + "simkk-laporan.md", md, pesan)]
    except httpx.HTTPError as e:
        raise SyncError(f"Tidak dapat menghubungi GitHub: {type(e).__name__}")
