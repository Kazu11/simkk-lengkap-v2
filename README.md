# SIMKK: Sistem Informasi Manajemen Kerentanan Kode

Arsitektur tiga lapis sesuai proposal: antarmuka web (HTML/CSS/JS) → FastAPI → MySQL (SQLite untuk uji lokal).
Mesin analisis: CodeBERT hasil fine-tuning bila terpasang; bila tidak, heuristik source-sink sebagai cadangan. Mesin yang dipakai tercatat di setiap pemindaian.

## Status jujur
| Bagian | Status |
|---|---|
| KF-01 Proyek dan repositori (folder read-only atau clone dangkal) | Selesai, diuji |
| KF-02 Pemindaian SAST (pecah unit, klasifikasi, batas 512 token tercatat) | Selesai, diuji dengan mesin heuristik dan **model mini berbobot acak** (menguji jalur pemuatan, bukan kinerja) |
| KF-03 Klasifikasi risiko (aturan dasar + keyakinan, dengan penjelasan) | Selesai, diuji |
| KF-04 Pencatatan temuan, riwayat, penugasan, cuplikan kode | Selesai, diuji |
| KF-05 Pemantauan status (alasan wajib untuk False positive/Risiko diterima) | Selesai, diuji |
| KF-06 Laporan (tampilan, CSV, Markdown, cetak/PDF lewat peramban; filter periode, jenis, status, risiko) | Selesai, diuji |
| KF-07 Pemicu pipeline (webhook token proyek) | Selesai, diuji; contoh GitHub Actions di `.github/workflows` dan `ci/simkk_gate.sh` |
| KF-08 Security gate (HTTP 200 lulus / 409 gagal) | Selesai, diuji; skrip gate dijalankan terhadap server sungguhan |
| KF-09 Sinkronisasi ke repositori GitHub privat | Selesai dan diuji dengan **GitHub palsu (MockTransport)**; **belum diuji ke GitHub sungguhan** |
| Login, peran admin/developer, sesi, pembatasan percobaan masuk | Selesai, diuji |
| Antarmuka web | Selesai, dicek di OperaGX (tanpa galat konsol); diuji di peramban berbasis Chrome dan sudah diuji pengguna (UAT) |
| MySQL | `schema.sql` dan `docker-compose.yml` disediakan, **belum dijalankan** (tidak ada Docker di lingkungan penyusunan); jalur yang diuji adalah SQLite |
| Model CodeBERT hasil fine-tuning | Sudah di fine tunning menggunakan Kaggle Notebook, hasilnya terdapat di cd simkk/backend/models/codebert-simkk |

## Kinerja Model CodeBERT
Hasil nyata fine-tuning Anda di data uji (3.368 fungsi): CodeBERT F1 makro 0,377 (CI 95% 0,249–0,491), heuristik 0,494 (0,315–0,571). Selisihnya tidak signifikan dan CodeBERT tidak lebih baik. Karena itu:
- Keluaran model diperlakukan sebagai **indikasi untuk ditinjau manusia**, bukan bukti. Hal ini tertulis di antarmuka dan laporan.
- Aturan risiko dan gate sudah dikalibrasi kinerja model.
- Setiap proyek dapat memaksa mesin heuristik (Pengaturan proyek → Mesin analisis).
- SIMKK mengelola siklus temuan dan membuat keputusan gate yang dapat ditelusuri.
bisa di cek pada :
https://www.kaggle.com/code/foxmarc04/kaggle-finetune-codebert-version-2/notebook

hasil kalibrasi dan diagnosa untuk hasil F1 Score :
https://www.kaggle.com/code/foxmarc04/kaggle-diagnosa/notebook

## Menjalankan
```bash
cd simkk/backend
pip install -r requirements.txt
export SIMKK_ADMIN_PASSWORD='ganti-sandi-panjang'     # akun admin pertama dibuat otomatis saat tabel pengguna kosong
uvicorn app.main:app --port 8000                      # buka http://localhost:8000
python ../scripts/demo_seed.py http://localhost:8000 admin 'ganti-sandi-panjang'   # opsional: proyek demo dengan 3 temuan
```
Tanpa `SIMKK_ADMIN_PASSWORD`, sandi bawaan adalah `admin12345`: **hanya untuk percobaan lokal**.

### Memasang model CodeBERT hasil fine-tuning
1. Dari Kaggle, unduh folder `/kaggle/working/simkk/hasil/codebert-simkk` (berisi `config.json`, bobot, tokenizer, `labels.json`).
2. Letakkan di `backend/models/codebert-simkk/` (atau atur `SIMKK_MODEL_DIR`).
3. `pip install -r requirements-model.txt`, lalu mulai ulang server. Halaman **Mesin analisis** menunjukkan mesin aktif dan galat pemuatan bila ada (bila gagal, sistem jatuh ke heuristik dan mencatatnya).

### MySQL / Docker
```bash
cp .env.contoh .env       # isi semua nilai
mkdir -p models repos     # taruh codebert-simkk di ./models, salinan repositori di ./repos
docker compose up --build
```
Atau tanpa Docker: `export SIMKK_DATABASE_URL="mysql+pymysql://user:sandi@localhost/simkk"`.

### Sinkronisasi GitHub (KF-09)
Buat repositori **privat** tujuan dan token dengan izin *Contents: read & write* hanya untuk repositori itu. Atur `SIMKK_GITHUB_TOKEN` di server (token tidak disimpan di basis data). Isi repositori tujuan di Pengaturan proyek, lalu "Sinkronkan sekarang" atau aktifkan sinkronisasi otomatis setelah pemindaian. Yang dikirim hanya metadata (berkas, unit, baris, risiko, status), tanpa isi kode.

## Pipeline CI/CD
Salin `ci/simkk_gate.sh` ke repositori aplikasi, atur `SIMKK_URL`, `SIMKK_PROJECT_ID`, `SIMKK_TOKEN` sebagai secret, dan jalankan sebelum deploy. Contoh: `.github/workflows/simkk-gate.yml`.

## Keamanan yang sudah ada
Sandi di-hash scrypt; sesi bertoken acak (hanya hash disimpan, kedaluwarsa 12 jam); pembatasan 5 percobaan gagal per 5 menit; semua data butuh login; token pipeline hanya terlihat admin; pelaku di riwayat diambil dari sesi, bukan isian; antarmuka tidak memakai innerHTML (isi kode temuan tidak bisa mengeksekusi skrip) ditambah CSP; CSV menetralkan sel berawalan `= + - @`; folder repositori hanya dibaca.

**Belum ada**: HTTPS (pasang di belakang reverse proxy), pembatasan percobaan masuk lintas-proses, pemindaian berjalan di latar belakang (pemindaian repo besar menahan permintaan), migrasi skema (gunakan DB baru atau ubah manual), pengujian beban.

## Pengujian
```bash
cd backend && python -m pytest -q tests           # 25 uji: API, peran, laporan, GitHub (palsu), jalur CodeBERT (model mini acak)
cd ../training && python -m pytest -q tests       # uji fungsi data/metrik
```
Struktur: `backend/app` (API, mesin, pemindai), `backend/static` (antarmuka), `training/` (skrip fine-tuning Colab/Kaggle), `ci/`, `scripts/`.
