import os, sqlite3
from pathlib import Path
from contextlib import contextmanager

distributed = bool(os.getenv("PGHOST"))
root = Path(os.getenv("DATA_DIR", "data"))
root.mkdir(mode=0o700, exist_ok=True)


@contextmanager
def database():
    if distributed:
        from .postgres import pool, Session

        with pool(os.getpid()).connection() as connection:
            yield Session(connection)
        return
    db = sqlite3.connect(root / "console.db", timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(migrate=False):
    with database() as db:
        if distributed:
            if not migrate:
                info = db.execute(
                    "SELECT current_user AS name,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user"
                ).fetchone()
                if (
                    info["name"] != "vg_console"
                    or info["rolsuper"]
                    or info["rolbypassrls"]
                ):
                    raise RuntimeError("Expected restricted API database login")
                if not db.execute(
                    "SELECT 1 FROM schema_versions WHERE name='012.sql'"
                ).fetchone():
                    raise RuntimeError(
                        "Run PostgreSQL migrations before starting the API"
                    )
                return
            db.execute("SELECT pg_advisory_xact_lock(174631)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS schema_versions(name text primary key)"
            )
            for file in sorted(Path("migrations/postgres").glob("*.sql")):
                if not db.execute(
                    "SELECT 1 FROM schema_versions WHERE name=?", (file.name,)
                ).fetchone():
                    db.execute(file.read_text())
                    db.execute("INSERT INTO schema_versions VALUES(?)", (file.name,))
            return
        db.execute("PRAGMA journal_mode=WAL")
        if db.execute("PRAGMA user_version").fetchone()[0] == 0:
            db.executescript(Path("migrations/001.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 1:
            db.executescript(Path("migrations/002.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 2:
            db.executescript(Path("migrations/003.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 3:
            db.executescript(Path("migrations/004.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 4:
            db.executescript(Path("migrations/005.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 5:
            db.executescript(Path("migrations/006.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 6:
            db.executescript(Path("migrations/007.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 7:
            db.executescript(Path("migrations/008.sql").read_text())
        if db.execute("PRAGMA user_version").fetchone()[0] == 8:
            db.executescript(Path("migrations/009.sql").read_text())
        db.execute(
            "UPDATE snapshots SET state='INTERRUPTED' WHERE state IN ('QUEUED','PARSING')"
        )


if __name__ == "__main__":
    if not distributed or os.getenv("PGUSER") != "vulngraph":
        raise SystemExit("Migration role required")
    initialize(migrate=True)
