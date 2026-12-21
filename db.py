"""Database access for standalone tools. Never loads .env or initializes Flask."""
import sqlite3
import secrets
from pathlib import Path
from contextlib import contextmanager


def is_postgres(url):
    return url.startswith(("postgres://", "postgresql://"))


@contextmanager
def connection(url, readonly=False):
    if is_postgres(url):
        import psycopg
        from psycopg.rows import dict_row
        db = psycopg.connect(url, row_factory=dict_row, connect_timeout=5)
        if readonly:
            db.read_only = True
    else:
        if not url.startswith("sqlite:///"):
            raise ValueError("Expected sqlite:/// or postgresql:// URL")
        path=url.removeprefix('sqlite:///')
        db = (sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True,timeout=5)
              if readonly else sqlite3.connect(path,timeout=5))
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        if readonly:
            db.execute('PRAGMA query_only=ON')
    try:
        yield db
    finally:
        db.close()


def execute(db, sql, args=()):
    if not isinstance(db, sqlite3.Connection):
        sql = sql.replace("?", "%s")
    return db.execute(sql, args)


@contextmanager
def transaction(db, *, immediate=False):
    """Commit a unit of work without closing a psycopg connection between batches."""
    if isinstance(db,sqlite3.Connection):
        if db.in_transaction:
            name='unit_'+secrets.token_hex(8)
            db.execute('SAVEPOINT '+name)
            try:
                yield
                db.execute('RELEASE SAVEPOINT '+name)
            except Exception:
                db.execute('ROLLBACK TO SAVEPOINT '+name)
                db.execute('RELEASE SAVEPOINT '+name)
                raise
        else:
            db.execute('BEGIN IMMEDIATE' if immediate else 'BEGIN')
            with db:
                yield
    else:
        with db.transaction():
            yield


def row(db, sql, args=()):
    value = execute(db, sql, args).fetchone()
    return dict(value) if value else None


def rows(db, sql, args=()):
    return [dict(item) for item in execute(db, sql, args).fetchall()]


def ai_ready(db):
    if isinstance(db, sqlite3.Connection):
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_schema_versions'").fetchone()
    else:
        exists = row(db, "SELECT to_regclass('ai_schema_versions') AS name")["name"]
    return bool(exists and row(db, "SELECT version FROM ai_schema_versions WHERE version=1"))
