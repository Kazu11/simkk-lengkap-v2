from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import DATABASE_URL

_kw = {"connect_args": {"check_same_thread": False, "timeout": 30}} if DATABASE_URL.startswith("sqlite") else {"pool_pre_ping": True}
engine = create_engine(DATABASE_URL, **_kw)
if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_pragma(dbapi_con, _):  # WAL: pembaca tidak menghalangi penulis; tunggu hingga 30 dtk bila terkunci
        cur = dbapi_con.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=30000")
        cur.close()
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def migrasi():
    """Tambahkan kolom baru pada basis data lama (create_all hanya membuat tabel yang belum ada). Kolom baru selalu nullable."""
    from sqlalchemy import inspect, text
    insp = inspect(engine)
    for tbl in Base.metadata.sorted_tables:
        if not insp.has_table(tbl.name):
            continue
        ada = {c["name"] for c in insp.get_columns(tbl.name)}
        for col in tbl.columns:
            if col.name not in ada:
                with engine.begin() as con:
                    con.execute(text(f'ALTER TABLE {tbl.name} ADD COLUMN {col.name} {col.type.compile(engine.dialect)}'))
