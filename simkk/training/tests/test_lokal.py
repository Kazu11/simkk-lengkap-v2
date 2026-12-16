import gzip, sqlite3, subprocess, sys, zipfile
from pathlib import Path
import pandas as pd
ROOT = Path(__file__).resolve().parents[1]


def test_skrip_lokal(tmp_path):
    src = sqlite3.connect(":memory:")
    src.executescript("""
    CREATE TABLE method_change(method_change_id INT, file_change_id INT, code TEXT, before_change TEXT);
    CREATE TABLE file_change(file_change_id INT, hash TEXT, programming_language TEXT, filename TEXT);
    CREATE TABLE fixes(cve_id TEXT, hash TEXT, repo_url TEXT);
    CREATE TABLE cwe_classification(cve_id TEXT, cwe_id TEXT);
    INSERT INTO fixes VALUES('CVE-1','h1','r1');
    INSERT INTO cwe_classification VALUES('CVE-1','CWE-89');
    INSERT INTO file_change VALUES(1,'h1','PHP','a.php');
    INSERT INTO method_change VALUES(1,1,'function a(){ return 1; }','True');
    INSERT INTO method_change VALUES(2,1,'function b(){ return 2; }','False');
    """)
    with gzip.open(tmp_path / "d.sql.gz", "wt") as f:
        f.write("\n".join(src.iterdump()) + "\n")
    with zipfile.ZipFile(tmp_path / "d.zip", "w") as z:
        z.write(tmp_path / "d.sql.gz", "Data/d.sql.gz")
    out = tmp_path / "o.csv.gz"
    r = subprocess.run([sys.executable, str(ROOT / "siapkan_dataset_lokal.py"), str(tmp_path / "d.zip"),
                        "--out", str(out), "--workdir", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    d = pd.read_csv(out, keep_default_na=False)
    assert sorted(d["label"]) == ["aman", "sqli"] and d["y"].astype(int).tolist()
