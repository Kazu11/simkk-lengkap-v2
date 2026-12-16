"""Mesin heuristik source-sink: pembanding dan mesin cadangan SIMKK."""
import re

try:
    from .preprocess import strip_comments  # noqa: F401
except ImportError:  # dipakai sebagai modul biasa
    from preprocess import strip_comments  # noqa: F401

SRC = re.compile(r"\$_(GET|POST|REQUEST|COOKIE)\b|\$request\b|\brequest\(|\bInput::|\breq\.(query|body|params)|location\.(search|hash|href)|URLSearchParams|document\.location|\.get\(['\"]\w+['\"]\)")
SQL_SINK = re.compile(r"(DB::(raw|select|statement|unprepared|insert|update|delete)|whereRaw|selectRaw|orderByRaw|havingRaw|mysqli_query|mysql_query|->query)\s*\(")
JS_SINK = re.compile(r"(\.innerHTML|\.outerHTML)\s*\+?=|document\.write(ln)?\s*\(|insertAdjacentHTML\s*\(|\.html\(|dangerouslySetInnerHTML")
BLADE_RAW = re.compile(r"\{!!\s*([\s\S]*?)\s*!!\}")
_DYN = re.compile(r"[\"'][^\"']*\$\w+|[\"']\s*\.\s*\$|\.\s*\$\w+|\{\$")
_PARAM = re.compile(r",\s*\[[^\]]*\]\s*\)")
_CAST = re.compile(r"intval|\(int\)|\(float\)|is_numeric")
_ESC = re.compile(r"\b(e|clean|htmlspecialchars|strip_tags)\s*\(")
_JS_SAN = re.compile(r"DOMPurify\.sanitize|escapeHtml|textContent|encodeURIComponent")


def locate_sinks(text: str):
    """Baris kandidat (indeks 0) untuk bukti. CodeBERT hanya memberi label; lokasi dicari oleh alur pemindaian."""
    return [i for i, ln in enumerate(text.split("\n")) if SQL_SINK.search(ln) or JS_SINK.search(ln) or "{!!" in ln]


def analyze(text: str):
    lines = text.split("\n")
    has_src = bool(SRC.search(text))
    best = {"sqli": None, "xss": None}

    def add(cls, score, i, why):
        score = max(0.05, min(0.97, score))
        b = best[cls] or {"conf": 0.0, "ev": [], "why": []}
        best[cls] = b
        b["ev"].append(i)
        if why not in b["why"]:
            b["why"].append(why)
        b["conf"] = max(b["conf"], score)

    for i, ln in enumerate(lines):
        if SQL_SINK.search(ln):
            stmt = " ".join(lines[i:i + 4]).split(";")[0]
            if _DYN.search(stmt) and not (_PARAM.search(stmt) or "prepare(" in stmt):
                s = 0.92 if has_src else 0.62
                if _CAST.search(stmt):
                    s -= 0.35
                add("sqli", s, i, "Masukan pengguna (source) masuk ke kueri SQL dinamis (sink) tanpa parameter binding." if has_src
                    else "Kueri SQL dibentuk dari variabel tanpa parameter binding; sumber masukan tidak terlihat di unit ini.")
        raw = BLADE_RAW.search(ln)
        if raw:
            s = 0.88 if has_src else 0.74
            if _ESC.search(raw.group(1)):
                s -= 0.40
            add("xss", s, i, "Keluaran Blade tanpa escape ({!! !!}) dapat menampilkan HTML/skrip dari data pengguna.")
        if JS_SINK.search(ln):
            s = 0.94 if has_src else 0.62
            if _JS_SAN.search(ln):
                s -= 0.40
            add("xss", s, i, "Data dari URL/permintaan (source) ditulis ke DOM sebagai HTML (sink) tanpa sanitasi." if has_src
                else "Penulisan HTML ke DOM (sink); sumber data tidak terlihat di unit ini.")
        if re.search(r"\b(echo|print)\b[^;]*(\$_(GET|POST|REQUEST)|\$request->)", ln) and not re.search(r"htmlspecialchars|\be\(", ln):
            add("xss", 0.90, i, "Masukan pengguna dicetak langsung tanpa htmlspecialchars.")

    any_sink = any(SQL_SINK.search(l) or JS_SINK.search(l) or "{!!" in l for l in lines)
    label, conf, ev, why = "aman", (0.75 if any_sink else 0.90), [], []
    for cls in ("sqli", "xss"):
        b = best[cls]
        if b and b["conf"] >= 0.5 and (label == "aman" or b["conf"] > conf):
            label, conf, ev, why = cls, b["conf"], sorted(set(b["ev"])), list(b["why"])
    return {"label": label, "conf": conf, "ev": ev, "why": why}


def predict_label(code: str) -> str:
    """Untuk pembanding pada data uji: label saja."""
    return analyze(strip_comments(code))["label"]
