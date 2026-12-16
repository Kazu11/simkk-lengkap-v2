"""Membuat repositori contoh (Laravel mini, sengaja rentan) dan proyek demo lewat API SIMKK.
Pemakaian: python scripts/demo_seed.py [http://localhost:8000] [admin] [sandi]"""
import sys
from pathlib import Path

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8000"
USER = sys.argv[2] if len(sys.argv) > 2 else "admin"
PWD = sys.argv[3] if len(sys.argv) > 3 else "admin12345"
ROOT = Path(__file__).resolve().parent.parent / "demo_repo"

FILES = {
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
for rel, code in FILES.items():
    p = ROOT / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(code, encoding="utf-8")

with httpx.Client(base_url=BASE, timeout=60) as c:
    tok = c.post("/api/auth/login", json={"nama": USER, "sandi": PWD}).json()["token"]
    h = {"Authorization": "Bearer " + tok}
    r = c.post("/api/projects", headers=h, json={"nama": "Aplikasi Penjualan (demo)", "repo_path": str(ROOT), "branch": "master", "token": "demo-token-pipeline"})
    pid = r.json()["id"]
    s = c.post(f"/api/projects/{pid}/scan", headers=h)
    print("proyek", pid, "| pemindaian:", s.status_code, s.json())
