"""Siapkan dataset bersih CVEfixes di KOMPUTER SENDIRI, lalu unggah hasilnya (kecil) ke Kaggle.

Pemakaian:
    pip install pandas numpy
    python siapkan_dataset_lokal.py CVEfixes_v1.0.8.zip
Jika berkas zip belum ada di jalur itu, skrip mengunduhnya dari Zenodo (12,7 GB; dilanjutkan otomatis jika terputus,
checksum MD5 diperiksa).
Hasil: data_bersih.csv.gz di folder saat ini (jalur lain: --out). Butuh ruang disk beberapa GB untuk berkas kerja.
Skrip ini harus berada di folder yang sama dengan finetune_codebert.py dan folder shared/.
"""
import argparse
import os
import sys
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import finetune_codebert as ft  # noqa: E402


URL = "https://zenodo.org/records/13118970/files/CVEfixes_v1.0.8.zip?download=1"
MD5 = "4586a358977acfa4c60b1a2cdd096221"  # sesuai halaman Zenodo


def md5_file(path, chunk=1 << 24):
    import hashlib

    h = hashlib.md5()
    with open(path, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.hexdigest()


def unduh(url, path, md5=None, retries=8, log=print):
    """Unduh dengan resume (Range). Ulangi otomatis saat koneksi putus. Periksa MD5 di akhir bila diberikan."""
    import urllib.error
    import urllib.request

    for attempt in range(1, retries + 1):
        have = os.path.getsize(path) if os.path.exists(path) else 0
        req = urllib.request.Request(url, headers={"Range": f"bytes={have}-"} if have else {})
        try:
            resp = urllib.request.urlopen(req, timeout=60)
        except urllib.error.HTTPError as e:
            if e.code == 416:  # sudah lengkap
                break
            if attempt == retries:
                raise
            time.sleep(min(30, 2 * attempt))
            continue
        except (urllib.error.URLError, OSError):
            if attempt == retries:
                raise
            time.sleep(min(30, 2 * attempt))
            continue
        mode = "ab" if resp.status == 206 else "wb"
        if mode == "wb":
            have = 0
        total = have + int(resp.headers.get("Content-Length", 0))
        last = time.time()
        try:
            with resp, open(path, mode) as f:
                while chunk := resp.read(1 << 20):
                    f.write(chunk)
                    have += len(chunk)
                    if time.time() - last > 5:
                        log(f"  {have / 1e9:.2f} / {total / 1e9:.2f} GB")
                        last = time.time()
            if total and have < total:
                raise OSError("unduhan terpotong")
            break
        except OSError:
            if attempt == retries:
                raise
            log("  koneksi putus, melanjutkan...")
            time.sleep(min(30, 2 * attempt))
    if md5:
        got = md5_file(path)
        if got != md5:
            raise RuntimeError(f"Checksum tidak cocok ({got}); hapus {path} lalu ulangi.")
    log("Unduhan lengkap dan checksum cocok." if md5 else "Unduhan lengkap.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zip", help="Jalur CVEfixes_v1.0.8.zip (diunduh jika belum ada)")
    ap.add_argument("--url", default=URL)
    ap.add_argument("--out", default="data_bersih.csv.gz")
    ap.add_argument("--workdir", default=".", help="Folder berkas kerja (database kecil)")
    ap.add_argument("--chunksize", type=int, default=5000)
    a = ap.parse_args()

    if not os.path.exists(a.zip):
        print("Berkas zip belum ada, mengunduh dari Zenodo (12,7 GB)...")
        unduh(a.url, a.zip, MD5 if a.url == URL else None)
    with zipfile.ZipFile(a.zip) as z:
        dumps = [i for i in z.infolist() if i.filename.lower().endswith(".sql.gz") and "__MACOSX" not in i.filename]
    if not dumps:
        sys.exit("Tidak ada berkas .sql.gz di dalam zip.")
    member = max(dumps, key=lambda i: i.file_size).filename
    db = os.path.join(a.workdir, "CVEfixes_kecil.db")
    t0 = time.time()
    if os.path.exists(db):
        print("Memakai database kecil yang sudah ada:", db)
    else:
        print("Dump:", member, "| mengimpor (bisa lama, jangan dihentikan)...")
        print("Baris per tabel:", ft.import_dump_filtered(a.zip, member, db))
    print("Membangun dataset bersih...")
    data = ft.load_dataset_streaming(db, chunksize=a.chunksize, log=lambda *_: None)
    data.to_csv(a.out, index=False, compression="gzip")
    print(f"Selesai dalam {int(time.time() - t0)} detik: {len(data)} fungsi -> {a.out} ({os.path.getsize(a.out) / 1e6:.1f} MB)")
    print(data["label"].value_counts().to_string())


if __name__ == "__main__":
    main()
