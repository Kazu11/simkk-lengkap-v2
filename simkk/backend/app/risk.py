"""Aturan klasifikasi risiko dan security gate (rancangan awal prototipe, dapat dikalibrasi)."""
LEVELS = ["Rendah", "Sedang", "Tinggi", "Kritis"]
STATUSES = ["Terbuka", "Diproses", "Diperbaiki", "False positive", "Risiko diterima"]
BLOCKING_STATUS = {"Terbuka", "Diproses"}
NEED_REASON = {"False positive", "Risiko diterima"}
HIGH_CONF, LOW_CONF = 0.90, 0.70
LABEL_NAME = {"sqli": "SQL injection (CWE-89)", "xss": "XSS (CWE-79)"}


def risk_of(label: str, conf: float):
    base = 2 if label == "sqli" else 1  # SQLi mulai Tinggi, XSS mulai Sedang
    d = 1 if conf >= HIGH_CONF else (-1 if conf < LOW_CONF else 0)
    lvl = max(0, min(3, base + d))
    nama = "SQL injection" if label == "sqli" else "XSS"
    dasar = ("biasanya berdampak besar (data bocor atau berubah), jadi dinilai mulai dari Tinggi" if label == "sqli"
             else "biasanya berdampak sedang (sesi atau tampilan pengguna terganggu), jadi dinilai mulai dari Sedang")
    teks = f"{nama} {dasar}."
    teks += (f" Keyakinan model {conf:.2f} sama dengan atau di atas {HIGH_CONF:.2f}, sehingga naik satu tingkat" if d == 1
             else f" Keyakinan model {conf:.2f} di bawah {LOW_CONF:.2f}, sehingga turun satu tingkat" if d == -1
             else f" Keyakinan model {conf:.2f} berada di antara {LOW_CONF:.2f} dan {HIGH_CONF:.2f}, sehingga tingkat tidak berubah")
    return LEVELS[lvl], teks + f" menjadi {LEVELS[lvl]}." if d else f"{teks}: tetap {LEVELS[lvl]}."


def is_blocking(f) -> bool:
    return bool(f.aktif and f.risiko in ("Kritis", "Tinggi") and f.status in BLOCKING_STATUS)
