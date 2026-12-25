import os
import uuid

import pytest


@pytest.fixture
def database(tmp_path):
    """A fresh SQLite file, or a fresh schema when OPSPILOT_TEST_POSTGRES is set."""
    url = os.getenv("OPSPILOT_TEST_POSTGRES")
    if not url:
        yield str(tmp_path / "test.db")
        return
    import psycopg

    from opspilot import db

    schema = "test_" + uuid.uuid4().hex
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute(f"CREATE SCHEMA {schema}")
        scoped = f"{url}?options=-csearch_path%3D{schema}"
        yield scoped
        db._pool(scoped).close()
        admin.execute(f"DROP SCHEMA {schema} CASCADE")
