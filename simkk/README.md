# Lampiran A — Instrumen Wawancara Narasumber dan UAT
 
> Lampiran ini adalah instrumen pengumpulan data, bukan transkrip atau hasil wawancara. Satu narasumber direncanakan: pengembang aplikasi studi kasus.
 
## Daftar Isi
 
- [A.1 Status dan Identitas Narasumber](#a1-status-dan-identitas-narasumber)
- [A.2 Persetujuan dan Kerahasiaan](#a2-persetujuan-dan-kerahasiaan)
- [A.3 Panduan Wawancara Semi-Terstruktur](#a3-panduan-wawancara-semi-terstruktur)
- [A.4 Pencatatan dan Analisis](#a4-pencatatan-dan-analisis)
- [A.5 Instrumen UAT](#a5-instrumen-uat)
 
---
 
## A.1 Status dan Identitas Narasumber
 
| Item | Keterangan |
|---|---|
| Nama/kode narasumber | MA |
| Peran | Pengembang aplikasi studi kasus |
| Periode keterlibatan | 8 bulan |
| Tanggal wawancara | 12 Desember 2026 |
| Media | Google Meet |
| Durasi | 20 menit |
 
---
 
## A.2 Persetujuan dan Kerahasiaan
 
Sebelum wawancara, peneliti menjelaskan tujuan, kegiatan, penggunaan data, hak menolak pertanyaan dan menghentikan partisipasi, serta rencana anonimisasi.
 
| Jenis persetujuan | Status |
|---|---|
| Persetujuan berpartisipasi | Ya |
| Persetujuan rekaman | Tidak |
| Persetujuan kutipan anonim | Tidak |
 
Identitas, rekaman, dan kode sumber hanya diakses pihak berwenang. Izin narasumber tidak menggantikan izin pemilik kode.
 
---
 
## A.3 Panduan Wawancara Semi-Terstruktur
 
#### P1
 
**Pertanyaan:** Bagaimana peran Anda dan alur pengembangan aplikasi selama pengembangan aplikasi?
 
> **Jawaban:** saya bertindak sebagai eksekutor pembuatan dan pengembangan aplikasi website profil perusahaan ini
 
#### P2
 
**Pertanyaan:** Bahasa, framework, alat pengendalian versi, serta artefak apa yang masih tersedia untuk memverifikasi keterangan tersebut?
 
> **Jawaban:** Saya mengandalkan catatan perubahan commit pada setiap versi yang saya upload ke github
 
#### P3
 
**Pertanyaan:** Bagaimana pemeriksaan keamanan kode dilakukan, bila pernah dilakukan? Siapa yang bertanggung jawab?
 
> **Jawaban:** Belum pernah sama sekali, jadi saya hanya membuat aplikasi ini dapat berjalan.
 
#### P4
 
**Pertanyaan:** Bagaimana temuan dicatat, ditugaskan, diprioritaskan, dan dinyatakan selesai? Dapatkah Anda menunjukkan contoh artefak yang boleh digunakan?
 
> **Jawaban:** Saya hanya mengandalkan beberapa laporan tiketing dari tim terkait ketika saya masih aktif di perusahaan ini. Tidak ada aturan dan catatan khusus untuk setiap temuan terkait aplikasi website ini secara eksplisit
 
#### P5
 
**Pertanyaan:** Apa hambatan utama dalam pemeriksaan dan pengelolaan temuan? Bagian mana yang merupakan ingatan dan mana yang memiliki bukti tertulis?
 
> **Jawaban:** Paling sulit adalah memastikan temuan ini masuk dalam bug server atau hanya sekedar kesalahan user dalam mengerti atau memahami fungsi yang ada pada aplikasi website ini. Sejauh ini tidak ada karena tiketing itu bersifat temporal, dan saya tidak menyimpannya.
 
#### P6
 
**Pertanyaan:** Fungsi apa yang wajib dimiliki prototipe? Apa alasan dan prioritas masing-masing fungsi?
 
> **Jawaban:** saya melihat prototipe ini punya banyak fungsi yang cukup membantu dalam memahami dan memetakan kesalahan penulisan kode, fundamental adalah report hasil analisa dari si mesin. Karena sebagai developer, saya sangat membutuhkan analisa mendalaman dan inisiasi dalam memahami kerentanan kode.
 
#### P7
 
**Pertanyaan:** Bagaimana temuan, lokasi kode, keterbatasan analisis, dan riwayat penanganan sebaiknya ditampilkan?
 
> **Jawaban:** Sebaiknya ditampilkan dengan highlight dan bisa memberikan penjelasan mengenai kenapa kode ini bisa menjadi sebuah kerentanan.
 
#### P8
 
**Pertanyaan:** Bagaimana kriteria penerimaan untuk pemindaian, pembaruan status, dan pelaporan? Apakah integrasi CI/CD diperlukan sebagai rancangan saja?
 
> **Jawaban:** Sebetulnya implementasi CI/CD itu sangat penting, kriteria harus didasarkan pada aturan aturan yang ketat dan penyusunan aturannya harus diambil dari situs yang menyusun OWASP
 
#### P9
 
**Pertanyaan:** Setelah mencoba prototipe, tugas mana yang dapat atau tidak dapat diselesaikan, dan perbaikan apa yang paling diperlukan?
 
> **Jawaban:** Sebenarnnya kondisi aplikasi sayangan senang, dan merayakana. Tapi sejauh ini tidak ada fungsi apikasi komersial
 
---
 
## A.4 Pencatatan dan Analisis
 
Setiap jawaban dicatat beserta kode pertanyaan, kutipan, artefak pendukung, tema, dan ID kebutuhan terkait. Ringkasan interpretasi dikirim kepada narasumber untuk *member checking*. Ketidaksesuaian antara ingatan dan artefak dicatat, bukan disembunyikan. Kolom transkrip dan hasil dibiarkan kosong sampai wawancara benar-benar dilakukan.
 
---
 
## A.5 Instrumen UAT
 
### Skenario Tugas
 
1. Membuat proyek dan menetapkan repositori berizin.
2. Menjalankan pemindaian.
3. Menelusuri temuan.
4. Memperbarui status sesuai hak akses.
5. Menghasilkan laporan.
 
Untuk setiap tugas, dicatat:
 
- prasyarat
- hasil yang diharapkan
- hasil aktual
- bukti
- hambatan
- status: **berhasil** / **gagal** / **terblokir**
 
### Skala Penilaian
 
| Skor | Keterangan |
|:---:|---|
| 1 | Sangat tidak setuju |
| 2 | Tidak setuju |
| 3 | Netral |
| 4 | Setuju |
| 5 | Sangat setuju |
 
### Butir Penilaian
 
Butir berikut digunakan setelah tugas dijalankan.
 
| Kode | Pernyataan | Skor/alasan |
|---|---|:---:|
| UAT-01 | Fungsi utama sesuai kebutuhan yang disepakati. | Setuju (4) |
| UAT-02 | Langkah pemindaian mudah dipahami. | Setuju (4) |
| UAT-03 | Temuan dan lokasi kode dapat ditelusuri. | Setuju (4) |
| UAT-04 | Status penanganan dapat diperbarui dan ditinjau. | Setuju (4) |
| UAT-05 | Laporan mendukung peninjauan temuan. | Setuju (4) |
| UAT-06 | Keterbatasan prediksi dan kegagalan pemindaian ditampilkan dengan jelas. | Setuju (4) |
 
### Pertanyaan Terbuka
 
**1. Apa hambatan paling penting?**
 
> Hambatan paling penting yang saya lihat di sini adalah fungsinya tidak banyak otomatis, dan banyak yang harus dicek secara manual. Saya pikir ini membantu untuk saya mengidentifikasi kerentanan tidak dari nol.
 
**2. Fungsi apa yang belum sesuai?**
 
> Menurut saya sejauh ini, semua fungsi sudah sangat lengkap, tapi harus ada hasil improvisasi dari tampilan.
 
**3. Perubahan apa yang diprioritaskan?**
 
> Perubahan paling besar mungkin lebih menyederhanakan tampilannya agar bisa lebih interaktif.
 
---
 
> Tidak ada nilai atau kesimpulan penerimaan yang diisi sebelum evaluasi.
 
