"""One connection interface for SQLite files and PostgreSQL URLs."""

import re
import sqlite3
from contextlib import contextmanager, nullcontext
from functools import lru_cache
from pathlib import Path
from threading import RLock


def is_postgres(database) -> bool:
    return str(database).startswith(("postgresql://", "postgres://"))


def prepare(database) -> None:
    if not is_postgres(database) and str(database) != ":memory:":
        Path(database).parent.mkdir(parents=True, exist_ok=True)


@contextmanager
def connect(database, write: bool = False):
    """Yield a connection inside one transaction. `write` locks SQLite before the first read."""
    if is_postgres(database):
        with _pool(str(database)).connection() as connection:
            yield _Postgres(connection)
        return
    connection = sqlite3.connect(database, timeout=30, check_same_thread=False)
    try:
        with connection:
            if write:
                connection.execute("BEGIN IMMEDIATE")
            yield connection
    finally:
        connection.close()


# The stores use two SQLite JSON functions. Defining them here keeps one set of queries.
_FUNCTIONS = """
CREATE OR REPLACE FUNCTION json_extract(doc text, path text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$ SELECT jsonb_path_query_first(doc::jsonb, path::jsonpath) #>> '{}' $$;
CREATE OR REPLACE FUNCTION json_each(doc text, path text) RETURNS TABLE(value text)
LANGUAGE sql IMMUTABLE AS $$ SELECT item::text FROM jsonb_path_query(doc::jsonb, path::jsonpath) list,
jsonb_array_elements(list) item $$;
"""

def errors() -> tuple[type[Exception], ...]:
    """Database exceptions for the drivers that are installed."""
    try:
        import psycopg
    except ImportError:
        return (sqlite3.Error,)
    return sqlite3.Error, psycopg.Error


def table_exists(connection, name: str) -> bool:
    if isinstance(connection, _Postgres):
        return connection.execute("SELECT to_regclass(?)", (name,)).fetchone()[0] is not None
    query = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?"
    return connection.execute(query, (name,)).fetchone() is not None


class OperationLock:
    """Serialize infrastructure changes across threads, and across replicas on PostgreSQL."""

    def __init__(self, database: str):
        self._database = database
        self._threads = RLock()
        self._depth = 0

    @contextmanager
    def __call__(self):
        with self._threads:
            outermost = self._depth == 0 and is_postgres(self._database)
            with _pool(self._database).connection() if outermost else nullcontext() as connection:
                if connection:
                    connection.execute("SELECT pg_advisory_xact_lock(7263302)")
                self._depth += 1
                try:
                    yield
                finally:
                    self._depth -= 1


_SCHEMA_LOCK = "SELECT pg_advisory_xact_lock(7263301)"


@lru_cache
def _pool(url: str):
    try:
        from psycopg_pool import ConnectionPool
    except ImportError as exc:
        raise RuntimeError("Install PostgreSQL support with: pip install 'opspilot[postgres]'") from exc
    pool = ConnectionPool(url, min_size=1, max_size=10, open=True, check=ConnectionPool.check_connection)
    with pool.connection() as connection:
        connection.execute(_SCHEMA_LOCK)
        connection.execute(_FUNCTIONS)
    return pool


class _Postgres:
    def __init__(self, connection):
        self.connection = connection

    def execute(self, sql: str, params=()):
        if sql.lstrip().startswith("CREATE TABLE"):
            # Concurrent CREATE TABLE IF NOT EXISTS can still collide in PostgreSQL.
            self.connection.execute(_SCHEMA_LOCK)
            sql = re.sub(r"INTEGER PRIMARY KEY( AUTOINCREMENT)?", "BIGSERIAL PRIMARY KEY", sql)
            # Stand in for SQLite's implicit insertion-order column.
            sql = re.sub(r"(CREATE TABLE (?:IF NOT EXISTS )?\w+ \()", r"\1rowid BIGSERIAL, ", sql)
        # jsonb rejects an escaped NUL, which would make the row unreadable to json_extract.
        params = [p.replace("\\u0000", "\\ufffd") if isinstance(p, str) else p for p in params]
        return self.connection.execute(sql.replace("?", "%s"), params or None)
