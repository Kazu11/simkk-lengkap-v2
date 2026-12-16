import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp()
os.environ["SIMKK_DATABASE_URL"] = f"sqlite:///{_tmp}/t.db"
os.environ["SIMKK_MODEL_DIR"] = f"{_tmp}/tidak-ada"
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

VULN = {
    "app/Http/Controllers/ProductController.php": '''<?php
class ProductController extends Controller
{
    public function search(Request $request)
    {
        $q = $request->input('q');
        $rows = DB::select("SELECT * FROM products WHERE name LIKE '%" . $q . "%'");
        return $rows;
    }

    public function show($id)
    {
        return Product::where('id', $id)->firstOrFail();
    }
}
''',
    "resources/views/blog/show.blade.php": '''<div>{!! $post->body !!}</div>
<script>
  const params = new URLSearchParams(location.search);
  document.getElementById('hl').innerHTML = params.get('highlight');
</script>
''',
    "public/js/search.js": '''function showResults(items) {
  document.querySelector('#r').innerHTML = items.map(i => '<li>' + i.name + '</li>').join('');
}
''',
}
FIXED = {
    "app/Http/Controllers/ProductController.php": VULN["app/Http/Controllers/ProductController.php"].replace(
        '''DB::select("SELECT * FROM products WHERE name LIKE '%" . $q . "%'")''',
        '''DB::select("SELECT * FROM products WHERE name LIKE ?", ['%' . $q . '%'])'''),
    "resources/views/blog/show.blade.php": '''<div>{!! Purify::clean($post->body) !!}</div>
<script>
  const params = new URLSearchParams(location.search);
  document.getElementById('hl').textContent = params.get('highlight');
</script>
''',
    "public/js/search.js": '''function showResults(items) {
  items.forEach(i => { const li = document.createElement('li'); li.textContent = i.name; document.querySelector('#r').appendChild(li); });
}
''',
}


def write_repo(root: Path, files: dict):
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(code, encoding="utf-8")


import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture()
def client():
    from app import auth
    from app.main import app
    auth._gagal.clear()
    with TestClient(app) as c:
        yield c


def login(c, nama="admin", sandi="admin12345"):
    r = c.post("/api/auth/login", json={"nama": nama, "sandi": sandi})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def buat_proyek(c, adm, path, token="tok-12345678", **kw):
    r = c.post("/api/projects", json={"nama": "uji", "repo_path": str(path), "token": token, **kw}, headers=adm)
    assert r.status_code == 201, r.text
    return r.json()["id"]
