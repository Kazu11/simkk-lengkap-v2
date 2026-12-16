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
    teks = f"{nama} dimulai dari {LEVELS[base]}"
    teks += (f", naik satu tingkat karena keyakinan {conf:.2f} >= {HIGH_CONF:.2f}" if d == 1
             else f", turun satu tingkat karena keyakinan {conf:.2f} < {LOW_CONF:.2f}" if d == -1
             else f", tidak berubah (keyakinan {conf:.2f})")
    return LEVELS[lvl], teks + f" -> {LEVELS[lvl]}."


def is_blocking(f) -> bool:
    return bool(f.aktif and f.risiko in ("Kritis", "Tinggi") and f.status in BLOCKING_STATUS)
