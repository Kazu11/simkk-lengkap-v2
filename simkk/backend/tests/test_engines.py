from app import heuristic
from app.preprocess import estimate_tokens, extract_units, strip_comments
from app.risk import risk_of


def test_risiko_aturan():
    assert risk_of("sqli", 0.95)[0] == "Kritis"
    assert risk_of("sqli", 0.80)[0] == "Tinggi"
    assert risk_of("sqli", 0.60)[0] == "Sedang"
    assert risk_of("xss", 0.95)[0] == "Tinggi"
    assert risk_of("xss", 0.80)[0] == "Sedang"
    assert risk_of("xss", 0.60)[0] == "Rendah"


def test_komentar_tidak_menggeser_baris():
    code = "a // komentar1\n/* komentar2\nkomentar3 */ d\n# komentar4\n"
    out = strip_comments(code)
    assert out.count("\n") == code.count("\n")
    assert "komentar" not in out and out.startswith("a ") and "d" in out.split("\n")[2]


def test_url_dalam_string_tidak_dianggap_komentar():
    assert "https://contoh.id" in strip_comments("$u = 'https://contoh.id/x';")


def test_unit_dan_pemotongan():
    code = "function a() {\n return 1;\n}\nfunction b() {\n return 2;\n}\n"
    assert [u["name"] for u in extract_units("x.js", code)] == ["a", "b"]
    long = "function z() {\n" + "$x = array_merge($a, $b);\n" * 400 + "}\n"
    t = estimate_tokens(long)
    assert t["truncated"] and t["total"] > 510 and t["cut"] < len(long)


def test_kerentanan_di_luar_batas_token_tidak_terbaca():
    body = "function ekspor(Request $request) {\n" + "$r[] = ['k' => $data['v'] ?? 0];\n" * 300 + "$y = $request->input('y');\nDB::select(\"SELECT * FROM t WHERE y = $y\");\n}\n"
    t = estimate_tokens(body)
    assert heuristic.analyze(body)["label"] == "sqli"                      # utuh: terdeteksi
    assert heuristic.analyze(body[: t["cut"]])["label"] == "aman"          # terpotong: lolos (keterbatasan 512 token)
