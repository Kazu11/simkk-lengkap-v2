"""Pra-pemrosesan kode. Satu sumber untuk pelatihan dan pemindaian agar tokenisasi dan pembersihan identik."""
import re

MAX_TOKENS = 510  # 512 dikurangi 2 token khusus (<s>, </s>)
_TOK = re.compile(r"[A-Za-z_]+|\d+|[^\sA-Za-z_\d]")
_EXT_BLADE = ".blade.php"


def _blank(m):
    return re.sub(r"[^\n]", " ", m.group(0))


def strip_comments(code: str) -> str:
    """Hapus komentar tanpa menggeser nomor baris."""
    code = re.sub(r"/\*[\s\S]*?\*/", _blank, code)
    code = re.sub(r"\{\{--[\s\S]*?--\}\}", _blank, code)
    code = re.sub(r"<!--[\s\S]*?-->", _blank, code)
    code = re.sub(r"(^|[^:\\'\"])(//[^\n]*)", lambda m: m.group(1) + re.sub(r"[^\n]", " ", m.group(2)), code)
    code = re.sub(r"^[ \t]*#(?!\[)[^\n]*", _blank, code, flags=re.M)
    return code


def normalize_ws(code: str) -> str:
    return "\n".join(re.sub(r"[ \t]+", " ", ln).rstrip() for ln in code.splitlines()).strip()


def extract_units(path: str, code: str):
    """Pecah berkas menjadi unit analisis. Templat Blade dianggap satu unit."""
    if path.endswith(_EXT_BLADE):
        return [{"name": "(templat) " + path.split("/")[-1], "start": 1, "text": code}]
    units = []
    rx = re.compile(
        r"(?:function\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{;]*\{)|"
        r"(?:(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:function\s*)?\([^)]*\)\s*(?:=>)?\s*\{)"
    )
    pos = 0
    while True:
        m = rx.search(code, pos)
        if not m:
            break
        depth, i = 0, m.end() - 1
        while i < len(code):
            ch = code[i]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        units.append({"name": m.group(1) or m.group(2), "start": code.count("\n", 0, m.start()) + 1, "text": code[m.start(): i + 1]})
        pos = i + 1
    return units or [{"name": "(berkas)", "start": 1, "text": code}]


def estimate_tokens(text: str):
    """Perkiraan jumlah token BPE dan posisi karakter pemotongan di batas MAX_TOKENS.
    Hanya dipakai bila tokenizer CodeBERT tidak tersedia."""
    n, cut, over = 0, len(text), False
    for m in _TOK.finditer(text):
        n += -(-len(m.group(0)) // 5) if re.match(r"^[A-Za-z_]+$", m.group(0)) else 1
        if not over and n > MAX_TOKENS:
            over, cut = True, m.start()
    return {"total": n, "truncated": over, "cut": cut}
