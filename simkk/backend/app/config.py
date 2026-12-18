import os
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DATABASE_URL = os.getenv("SIMKK_DATABASE_URL", f"sqlite:///{BASE / 'simkk.db'}")
# MySQL: mysql+pymysql://user:sandi@localhost:3306/simkk
MODEL_DIR = Path(os.getenv("SIMKK_MODEL_DIR", str(BASE / "models" / "codebert-simkk")))
STATIC_DIR = BASE / "static"
# Akun administrator pertama dibuat otomatis bila tabel pengguna kosong. WAJIB diganti di lingkungan nyata.
ADMIN_USER = os.getenv("SIMKK_ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("SIMKK_ADMIN_PASSWORD", "admin12345")
SESSION_HOURS = int(os.getenv("SIMKK_SESSION_HOURS", "12"))
# Token GitHub untuk sinkronisasi (KF-09): hanya dari lingkungan, tidak disimpan di basis data.
GITHUB_TOKEN = os.getenv("SIMKK_GITHUB_TOKEN", "")
GITHUB_API = os.getenv("SIMKK_GITHUB_API", "https://api.github.com")
SCAN_EXT = (".php", ".js")
SKIP_DIRS = {"vendor", "node_modules", "storage", ".git", "build", "dist", "cache"}
