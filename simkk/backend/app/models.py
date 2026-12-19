"""Model data sesuai class diagram: Pengguna, Proyek, Pemindaian, Temuan, Riwayat."""
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


class Pengguna(Base):
    __tablename__ = "pengguna"
    id: Mapped[int] = mapped_column(primary_key=True)
    nama: Mapped[str] = mapped_column(String(100), unique=True)
    peran: Mapped[str] = mapped_column(String(30), default="developer")  # admin | developer
    sandi_hash: Mapped[str] = mapped_column(String(300), default="")
    aktif: Mapped[bool] = mapped_column(Boolean, default=True)


class Sesi(Base):
    __tablename__ = "sesi"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    pengguna_id: Mapped[int] = mapped_column(ForeignKey("pengguna.id"))
    dibuat: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    kedaluwarsa: Mapped[datetime] = mapped_column(DateTime)


class Proyek(Base):
    __tablename__ = "proyek"
    id: Mapped[int] = mapped_column(primary_key=True)
    nama: Mapped[str] = mapped_column(String(150))
    repo_path: Mapped[str] = mapped_column(String(500), default="")  # salinan lokal read-only
    repo_url: Mapped[str] = mapped_column(String(500), default="")   # bila diisi: clone dangkal ke folder sementara
    branch: Mapped[str] = mapped_column(String(100), default="master")
    token: Mapped[str] = mapped_column(String(100))  # rahasia pipeline CI/CD
    mesin: Mapped[str] = mapped_column(String(20), default="auto")  # auto (CodeBERT bila ada) | heuristik
    github_repo: Mapped[str] = mapped_column(String(200), default="")  # pemilik/repositori privat tujuan sinkronisasi (KF-09)
    github_branch: Mapped[str] = mapped_column(String(100), default="main")
    github_path: Mapped[str] = mapped_column(String(200), default="simkk")
    sync_otomatis: Mapped[bool] = mapped_column(Boolean, default=False)
    pemindaian: Mapped[list["Pemindaian"]] = relationship(back_populates="proyek")


class Pemindaian(Base):
    __tablename__ = "pemindaian"
    id: Mapped[int] = mapped_column(primary_key=True)
    proyek_id: Mapped[int] = mapped_column(ForeignKey("proyek.id"))
    pemicu: Mapped[str] = mapped_column(String(60), default="manual")
    mulai: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    selesai: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="berjalan")  # berjalan, selesai, gagal
    mesin: Mapped[str] = mapped_column(String(80), default="")
    cadangan: Mapped[bool] = mapped_column(Boolean, default=False)
    galat: Mapped[str] = mapped_column(Text, default="")
    jumlah_unit: Mapped[int] = mapped_column(Integer, default=0)
    jumlah_terpotong: Mapped[int] = mapped_column(Integer, default=0)
    proyek: Mapped[Proyek] = relationship(back_populates="pemindaian")


class Temuan(Base):
    __tablename__ = "temuan"
    id: Mapped[int] = mapped_column(primary_key=True)
    proyek_id: Mapped[int] = mapped_column(ForeignKey("proyek.id"), index=True)
    pemindaian_awal: Mapped[int] = mapped_column(Integer)
    pemindaian_akhir: Mapped[int] = mapped_column(Integer)
    kunci: Mapped[str] = mapped_column(String(600), index=True)
    berkas: Mapped[str] = mapped_column(String(500))
    unit: Mapped[str] = mapped_column(String(200))
    baris: Mapped[int] = mapped_column(Integer)
    label: Mapped[str] = mapped_column(String(10))  # sqli | xss
    keyakinan: Mapped[float] = mapped_column(Float)
    risiko: Mapped[str] = mapped_column(String(10))
    penjelasan_risiko: Mapped[str] = mapped_column(Text, default="")
    bukti: Mapped[list] = mapped_column(JSON, default=list)
    alasan_deteksi: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="Terbuka")
    penugasan: Mapped[str] = mapped_column(String(100), default="")
    alasan: Mapped[str] = mapped_column(Text, default="")
    aktif: Mapped[bool] = mapped_column(Boolean, default=True)
    dibuat: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    cuplikan: Mapped[dict] = mapped_column(JSON, default=dict)  # {"mulai": n, "baris": [...]} potongan kode untuk peninjauan
    # pemeriksaan manual oleh manusia untuk evaluasi mesin: benar (kerentanan nyata, TP) | salah (positif palsu, FP) | kosong = belum diperiksa
    pemeriksaan: Mapped[str | None] = mapped_column(String(10), nullable=True)
    catatan_pemeriksaan: Mapped[str | None] = mapped_column(Text, nullable=True)
    diperiksa_oleh: Mapped[str | None] = mapped_column(String(100), nullable=True)
    diperiksa_pada: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class HasilPemindaian(Base):
    """Temuan yang dilaporkan satu pemindaian (dan oleh mesin apa), agar tiap mesin dapat dievaluasi sendiri-sendiri."""
    __tablename__ = "hasil_pemindaian"
    id: Mapped[int] = mapped_column(primary_key=True)
    pemindaian_id: Mapped[int] = mapped_column(ForeignKey("pemindaian.id"), index=True)
    temuan_id: Mapped[int] = mapped_column(ForeignKey("temuan.id"), index=True)
    label: Mapped[str] = mapped_column(String(10))
    keyakinan: Mapped[float] = mapped_column(Float)
    risiko: Mapped[str] = mapped_column(String(10))


class SinkronGithub(Base):
    __tablename__ = "sinkron_github"
    id: Mapped[int] = mapped_column(primary_key=True)
    proyek_id: Mapped[int] = mapped_column(ForeignKey("proyek.id"), index=True)
    waktu: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    status: Mapped[str] = mapped_column(String(20))  # berhasil | gagal
    pesan: Mapped[str] = mapped_column(Text, default="")
    tautan: Mapped[list] = mapped_column(JSON, default=list)


class Riwayat(Base):
    __tablename__ = "riwayat"
    id: Mapped[int] = mapped_column(primary_key=True)
    temuan_id: Mapped[int] = mapped_column(ForeignKey("temuan.id"), index=True)
    waktu: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    pelaku: Mapped[str] = mapped_column(String(100))
    teks: Mapped[str] = mapped_column(Text)
