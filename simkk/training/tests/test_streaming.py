import sqlite3, sys
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import finetune_codebert as ft


def make_db(path):
    con = sqlite3.connect(path)
    con.executescript("""
    CREATE TABLE method_change(method_change_id INT, file_change_id INT, code TEXT, before_change TEXT);
    CREATE TABLE file_change(file_change_id INT, hash TEXT, programming_language TEXT, filename TEXT);
    CREATE TABLE fixes(cve_id TEXT, hash TEXT, repo_url TEXT);
    CREATE TABLE cwe_classification(cve_id TEXT, cwe_id TEXT);
    INSERT INTO fixes VALUES('CVE-1','h1','r1'),('CVE-2','h2','r2');
    INSERT INTO cwe_classification VALUES('CVE-1','CWE-89'),('CVE-2','CWE-79');
    INSERT INTO file_change VALUES(1,'h1','PHP','a.php'),(2,'h2','JavaScript','b.js');
    """)
    rows = []
    for i in range(1, 60):
        fc = 1 if i % 2 else 2
        rows.append((i, fc, f"function f{i%23}(){{ // c\n return {i%23}; }}", "True" if i % 3 == 0 else "False"))
    rows.append((100, 1, "function dup(){ return 1; }", "True"))     # label bertentangan dengan 101
    rows.append((101, 1, "function dup(){ return 1; }", "False"))
    rows.append((102, 1, "   ", "True"))                               # kosong
    con.executemany("INSERT INTO method_change VALUES(?,?,?,?)", rows)
    con.commit(); con.close()


def test_streaming_sama_dengan_build(tmp_path):
    db = str(tmp_path / "t.db"); make_db(db)
    ref = ft.build_dataset(ft.load_cvefixes(db))
    for cs in (7, 1000):
        got = ft.load_dataset_streaming(db, chunksize=cs, log=lambda *_: None)
        pd.testing.assert_frame_equal(got.reset_index(drop=True), ref.reset_index(drop=True), check_dtype=False)
    assert "function dup(){ return 1; }" not in set(ref["code_clean"])
