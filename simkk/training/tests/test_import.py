import gzip, sqlite3, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import finetune_codebert as ft


def test_import_filtered(tmp_path):
    src = sqlite3.connect(":memory:")
    src.executescript("""
    CREATE TABLE cve(cve_id TEXT, description TEXT);
    CREATE TABLE method_change(method_change_id INT, file_change_id INT, name TEXT, code TEXT, before_change TEXT, extra TEXT);
    CREATE TABLE file_change(file_change_id INT, hash TEXT, filename TEXT, code_before TEXT, code_after TEXT, programming_language TEXT);
    CREATE TABLE fixes(cve_id TEXT, hash TEXT, repo_url TEXT, note TEXT);
    CREATE TABLE cwe_classification(cve_id TEXT, cwe_id TEXT);
    """)
    tricky = "$q = \"\nINSERT INTO users VALUES (1);\nCREATE TABLE x(a);\n\";\necho 1;\nreturn $q;"
    src.execute("INSERT INTO cve VALUES('CVE-1','d;')")
    src.execute("INSERT INTO fixes VALUES('CVE-1','h1','r1','n')")
    src.execute("INSERT INTO cwe_classification VALUES('CVE-1','CWE-89')")
    src.execute("INSERT INTO file_change VALUES(1,'h1','a.php','BIG;\nBIG;','BIG2;','PHP')")
    src.execute("INSERT INTO method_change VALUES(1,1,'f',?, 'True','e')", (tricky,))
    src.execute("INSERT INTO method_change VALUES(2,1,'g','function g(){ return 1; }','False','e')")
    src.commit()
    dump = "\n".join(src.iterdump()) + "\n"
    gz = tmp_path / "d.sql.gz"
    with gzip.open(gz, "wt") as f:
        f.write("-- komentar\n" + dump)
    zp = tmp_path / "d.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(gz, "Data/d.sql.gz")
    out = str(tmp_path / "o.db")
    stats = ft.import_dump_filtered(str(zp), "Data/d.sql.gz", out, log=lambda *_: None, commit_every=3)
    assert stats == {"method_change": 2, "file_change": 1, "fixes": 1, "cwe_classification": 1}
    assert ft.inspect_schema(out) == []
    con = sqlite3.connect(out)
    codes = [r[0] for r in con.execute("SELECT code FROM method_change ORDER BY method_change_id")]
    assert codes[0] == tricky and codes[1].startswith("function g")
    assert "code_before" not in {r[1] for r in con.execute("PRAGMA table_info(file_change)")}
    df = ft.load_cvefixes(out)
    assert len(df) == 2 and set(df["cwe"]) == {"CWE-89"}
