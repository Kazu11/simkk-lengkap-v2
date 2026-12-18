"""Penjelasan temuan yang dapat dibaca manusia.

Dihitung dari kode unit itu sendiri (bukan dari bobot model), sehingga tiap temuan menjawab:
apa yang dilaporkan, apa buktinya pada kode, mengapa berbahaya, bagaimana memperbaiki, dan bagaimana memeriksanya.
Bila CodeBERT melapor tetapi tidak ada pola berbahaya yang dikenali di kode, hal itu dinyatakan terang-terangan."""
import re

from .heuristic import BLADE_RAW, JS_SINK, SQL_SINK, SRC, _CAST, _DYN, _ESC, _JS_SAN, _PARAM

_CONFIG = re.compile(r"(^|/)(vite|postcss|tailwind|webpack|eslint|babel|jest|rollup)\.config\.[cm]?js$|(^|/)(index|artisan)\.php$|(^|/)bootstrap/|(^|/)config/")


def _snip(s: str, n: int = 140) -> str:
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def _item(judul: str, isi: str) -> dict:
    return {"judul": judul, "isi": isi}


def _scan_evidence(text: str, label: str):
    """Kembalikan (daftar_bukti, ada_sumber) dari pola yang benar-benar ada di kode."""
    lines = text.split("\n")
    has_src = bool(SRC.search(text))
    found = []
    for i, ln in enumerate(lines):
        stmt = " ".join(lines[i:i + 4]).split(";")[0]
        if label == "sqli" and SQL_SINK.search(ln):
            dyn = bool(_DYN.search(stmt))
            binding = bool(_PARAM.search(stmt) or "prepare(" in stmt)
            cast = bool(_CAST.search(stmt))
            found.append({"i": i, "kind": "sql", "dyn": dyn, "binding": binding, "cast": cast, "kode": ln})
        elif label == "xss":
            m = BLADE_RAW.search(ln)
            if m:
                found.append({"i": i, "kind": "blade", "esc": bool(_ESC.search(m.group(1))), "kode": ln})
            elif JS_SINK.search(ln):
                found.append({"i": i, "kind": "js", "san": bool(_JS_SAN.search(ln)), "kode": ln})
            elif re.search(r"\b(echo|print)\b[^;]*(\$_(GET|POST|REQUEST)|\$request->)", ln):
                found.append({"i": i, "kind": "echo", "kode": ln})
    return found, has_src


def _bukti_teks(e: dict, has_src: bool, base: int) -> str:
    n = base + e["i"]
    k = e["kind"]
    if k == "sql":
        if e["binding"]:
            ket = "kueri memakai parameter binding, jadi pola ini sebenarnya aman"
        elif e["dyn"]:
            ket = "nilai variabel disambung langsung ke teks kueri (bukan parameter), sehingga isi variabel bisa mengubah struktur kueri"
            if e["cast"]:
                ket += "; namun ada konversi tipe (intval/(int)/is_numeric) yang mengurangi risiko"
        else:
            ket = "kueri SQL mentah dipakai, tetapi tidak terlihat ada variabel yang disambung"
        return f"Baris {n}: «{_snip(e['kode'])}» — {ket}."
    if k == "blade":
        ket = ("ada fungsi escape di dalamnya, jadi risikonya lebih kecil" if e["esc"] else
               "tanda {!! !!} menampilkan isi apa adanya tanpa escape HTML, berbeda dengan {{ }} yang otomatis di-escape")
        return f"Baris {n}: «{_snip(e['kode'])}» — {ket}."
    if k == "js":
        ket = ("ada fungsi sanitasi pada baris ini" if e["san"] else
               "teks ditulis ke halaman sebagai HTML, bukan sebagai teks biasa (textContent), sehingga tag <script> atau atribut onerror ikut dijalankan")
        return f"Baris {n}: «{_snip(e['kode'])}» — {ket}."
    return f"Baris {n}: «{_snip(e['kode'])}» — masukan pengguna dicetak langsung tanpa htmlspecialchars."


_BAHAYA = {
    "sqli": ("SQL injection: penyerang mengisi input (misalnya kolom pencarian atau parameter URL) dengan potongan SQL seperti ' OR '1'='1. "
             "Bila input itu disambung ke kueri, struktur kueri berubah sehingga penyerang bisa membaca data yang bukan haknya, melewati login, atau mengubah/menghapus data (CWE-89)."),
    "xss": ("XSS: penyerang menyisipkan skrip (misalnya <script> atau <img onerror=…>) ke data yang kemudian ditampilkan ke pengguna lain. "
            "Skrip itu berjalan di browser korban dan dapat mencuri sesi/cookie atau mengubah isi halaman (CWE-79)."),
}
_PERBAIKI = {
    "sqli": "Gunakan parameter binding, misalnya DB::select('… WHERE id = ?', [$id]) atau query builder/Eloquent (->where('id', $id)). Jangan menyambung variabel ke teks SQL; untuk ORDER BY, cocokkan input dengan daftar kolom yang diizinkan.",
    "xss": "Tampilkan data dengan {{ $data }} pada Blade (otomatis di-escape), atau htmlspecialchars() pada PHP. Di JavaScript pakai textContent, bukan innerHTML; bila HTML memang perlu, bersihkan dengan DOMPurify.sanitize().",
}


def jelaskan(label: str, conf: float, text: str, berkas: str, start: int, dari_model: bool, alasan_mesin: list | None = None) -> list:
    """Susun penjelasan terstruktur: daftar {judul, isi}. text = isi unit; start = nomor baris pertama unit di berkas."""
    nama = "SQL injection" if label == "sqli" else "XSS"
    found, has_src = _scan_evidence(text, label)
    nyata = [e for e in found if not (e["kind"] == "sql" and e["binding"])]
    out = []

    pelapor = "CodeBERT" if dari_model else "Mesin heuristik"
    out.append(_item("Apa yang dilaporkan",
                     f"{pelapor} menilai unit kode ini condong ke kelas {nama} dengan keyakinan {conf:.2f} (skala 0–1). "
                     "Ini adalah perkiraan statistik, bukan pembuktian kerentanan; manusia perlu memastikannya."))

    if nyata:
        out.append(_item("Bukti pada kode", " ".join(_bukti_teks(e, has_src, start) for e in nyata[:3])
                         + (" " + ("Masukan pengguna ($_GET/$_POST/request) terlihat di unit yang sama, jadi data dari luar mungkin sampai ke baris tersebut."
                                   if has_src else "Sumber data tidak terlihat di unit ini; periksa dari mana variabelnya berasal.")))
                   )
        status = "Didukung pola pada kode"
    else:
        ket = (f"Tidak ditemukan pola {nama} yang dikenali di unit ini "
               + ("(kueri SQL mentah dengan variabel yang disambung)." if label == "sqli" else "(keluaran tanpa escape {!! !!}, innerHTML, document.write, atau echo masukan pengguna)."))
        if _CONFIG.search(berkas) or berkas.endswith(".blade.php"):
            ket += (" Berkas ini berupa " + ("templat tampilan; {{ }} pada Blade sudah otomatis di-escape dan tidak ada akses database di templat." if berkas.endswith(".blade.php")
                                              else "berkas konfigurasi/titik masuk yang umumnya tidak memproses masukan pengguna."))
        ket += " Dengan demikian prediksi model ini tidak didukung bukti pada kode dan kemungkinan besar positif palsu; tinjau manual sebelum diperbaiki."
        out.append(_item("Bukti pada kode", ket))
        status = "Hanya prediksi model, tidak ada pola pendukung"
    out.insert(0, _item("Status bukti", status))

    out.append(_item("Mengapa ini berbahaya (jika benar)", _BAHAYA[label]))
    out.append(_item("Cara memperbaiki", _PERBAIKI[label]))
    if nyata:
        out.append(_item("Cara memeriksa", "Telusuri apakah variabel pada baris bukti berasal dari input pengguna (form, URL, cookie). "
                         "Jika ya, perbaiki seperti di atas. Jika datanya pasti dari sumber tepercaya atau konstanta, tandai “False positive” dan tulis alasannya."))
    else:
        out.append(_item("Cara memeriksa", "Buka berkas, cari apakah ada kueri SQL atau keluaran HTML yang memakai data pengguna. "
                         "Jika tidak ada, tandai “False positive” dan tulis alasannya; keputusan itu tercatat di riwayat."))
    out.append(_item("Catatan tingkat risiko", "Tingkat risiko dihitung dari jenis kerentanan dan keyakinan model, bukan dari analisis alur data penuh"
                     + ("; pada temuan ini tidak ada pola pendukung, sehingga tingkat risiko perlu dibaca dengan hati-hati." if not nyata else ".")))
    return out
