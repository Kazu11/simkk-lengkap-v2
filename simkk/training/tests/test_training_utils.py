import sqlite3
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import finetune_codebert as ft  # noqa: E402


def _make_db(path):
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE method_change(method_change_id INT, file_change_id INT, code TEXT, before_change TEXT);
    CREATE TABLE file_change(file_change_id INT, hash TEXT, programming_language TEXT, filename TEXT);
    CREATE TABLE fixes(cve_id TEXT, hash TEXT, repo_url TEXT);
    CREATE TABLE cwe_classification(cve_id TEXT, cwe_id TEXT);""")
    mid = 0
    for i in range(60):  # 60 CVE, masing-masing repositori sendiri, bergantian SQLi dan XSS
        cwe = "CWE-89" if i % 2 == 0 else "CWE-79"
        con.execute("INSERT INTO fixes VALUES (?,?,?)", (f"CVE-{i}", f"h{i}", f"https://github.com/o/r{i}"))
        con.execute("INSERT INTO cwe_classification VALUES (?,?)", (f"CVE-{i}", cwe))
        con.execute("INSERT INTO file_change VALUES (?,?,?,?)", (i, f"h{i}", "PHP", "a.php"))
        bad = f"function f{i}($r) {{ // komentar\n DB::select(\"SELECT * FROM t WHERE x = '$q{i}'\"); }}" if cwe == "CWE-89" else f"function f{i}() {{ echo $_GET['v{i}']; }}"
        good = f"function f{i}($r) {{ return {i}; }}"
        con.execute("INSERT INTO method_change VALUES (?,?,?,?)", (mid, i, bad, "True")); mid += 1
        con.execute("INSERT INTO method_change VALUES (?,?,?,?)", (mid, i, good, "False")); mid += 1
    con.execute("INSERT INTO method_change VALUES (?,?,?,?)", (mid, 0, "   ", "False"))  # kosong harus dibuang
    con.commit(); con.close()


@pytest.fixture()
def data(tmp_path):
    db = tmp_path / "c.db"; _make_db(db)
    return ft.build_dataset(ft.load_cvefixes(str(db)))


def test_skema_dan_pelabelan(tmp_path, data):
    assert ft.inspect_schema(str(tmp_path / "c.db")) == []
    assert set(data["label"]) == {"aman", "sqli", "xss"}
    assert (data["label"] == "sqli").sum() == 30 and (data["label"] == "xss").sum() == 30 and (data["label"] == "aman").sum() == 60
    assert not data["code_clean"].str.contains("komentar").any()      # komentar dibuang
    assert (data["code_clean"].str.strip() != "").all()


def test_skema_salah_memberi_pesan_jelas(tmp_path):
    con = sqlite3.connect(tmp_path / "x.db"); con.execute("CREATE TABLE fixes(a INT)"); con.commit(); con.close()
    with pytest.raises(RuntimeError, match="Skema CVEfixes tidak sesuai"):
        ft.load_cvefixes(str(tmp_path / "x.db"))


def test_split_80_10_10_tanpa_kebocoran_kelompok(data):
    tr, va, te = ft.split_dataset(data)
    assert len(tr) + len(va) + len(te) == len(data)
    assert abs(len(te) / len(data) - 0.1) < 0.06 and abs(len(va) / len(data) - 0.1) < 0.06
    g = lambda d: set(d["group"])
    assert not (g(tr) & g(va)) and not (g(tr) & g(te)) and not (g(va) & g(te))


def test_bobot_kelas_kelas_kecil_lebih_berat():
    w = ft.class_weights([0] * 80 + [1] * 15 + [2] * 5)
    assert w[2] > w[1] > w[0]


def test_macro_f1_dan_bootstrap():
    y = np.array([0, 0, 1, 1, 2, 2] * 10); g = np.repeat(np.arange(12), 5)
    assert ft.macro_scores(y, y)["f1"] == 1.0
    ci = ft.bootstrap_ci(y, y, g, n_boot=50)
    assert ci["f1"] == (1.0, 1.0)
    bad = y.copy(); bad[::3] = (bad[::3] + 1) % 3
    lo, hi = ft.bootstrap_ci(y, bad, g, n_boot=100)["f1"]
    assert 0 <= lo <= ft.macro_scores(y, bad)["f1"] + 0.2 and hi <= 1


def test_mcnemar_eksak():
    y = np.zeros(100, dtype=int)
    a = y.copy(); b = y.copy(); b[:30] = 1                      # A benar semua, B salah 30
    r = ft.mcnemar_exact(y, a, b)
    assert (r["b"], r["c"]) == (30, 0) and r["p"] < 1e-6
    assert ft.mcnemar_exact(y, a, a)["p"] == 1.0                # identik: tidak ada beda
    c = y.copy(); c[:5] = 1; d = y.copy(); d[5:10] = 1          # b=5, c=5 -> p=1
    assert ft.mcnemar_exact(y, c, d)["p"] == 1.0


def test_dampak_panjang(data):
    df = data.head(20); pred = df["y"].values
    out = ft.length_buckets(df, pred, np.array([10] * 10 + [900] * 10))
    assert out["pendek"]["n"] == 10 and out["panjang"]["n"] == 10 and out["pendek"]["f1"] == 1.0


def test_salinan_bersama_identik_dengan_backend():
    root = Path(__file__).resolve().parents[2]
    for f in ("preprocess.py", "heuristic.py"):
        assert (root / "training/shared" / f).read_bytes() == (root / "backend/app" / f).read_bytes(), f"{f} tidak sinkron"


def test_split_repositori_raksasa_tetap_menghasilkan_val_dan_uji():
    rng = np.random.default_rng(3)
    rows = []
    for r, n in enumerate([6000] + [int(x) for x in np.clip(rng.lognormal(3, 1.1, 200), 1, 300)]):
        pc = [.5, .02, .48] if r == 0 else rng.dirichlet([3, .8, 1.2])
        for i, y in enumerate(rng.choice(3, size=n, p=pc)):
            rows.append((f"r{r}", f"c{r}_{i % max(1, n // 30)}", y))
    d = pd.DataFrame(rows, columns=["group", "cve", "y"])
    tr, va, te = ft.split_dataset(d, log=lambda *_: None)
    assert len(tr) + len(va) + len(te) == len(d)
    for part in (va, te):
        assert 0.06 < len(part) / len(d) < 0.14 and set(part["y"]) == {0, 1, 2}
