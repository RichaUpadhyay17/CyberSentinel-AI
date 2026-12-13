"""Apply the database migrations that run at application startup."""

import argparse
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory

from psycopg import sql

from sentinel import storage
from sentinel.config import database_location, is_postgres_url, runtime_directory


IMPORT_TABLES = (
    "accounts", "detection_settings", "account_settings", "analyses", "events",
    "alerts", "analysis_uploads", "investigation_history", "admin_audit",
)
IDENTITY_TABLES = ("accounts", "investigation_history", "admin_audit")


def copy_sqlite_backup(path, destination):
    """Copy a consistent SQLite snapshot into an unused PostgreSQL database."""
    if not is_postgres_url(destination):
        raise ValueError("Set SENTINEL_DATABASE_URL before importing a SQLite backup.")
    if not path.is_file():
        raise ValueError("The SQLite backup does not exist.")

    with TemporaryDirectory() as folder:
        snapshot = Path(folder) / "backup.sqlite3"
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
            if not source.execute("SELECT 1 FROM sqlite_schema WHERE name = 'analyses' AND type = 'table'").fetchone():
                raise ValueError("The file is not a CyberSentinel AI database.")
            with closing(sqlite3.connect(snapshot)) as copy:
                source.backup(copy)
        storage.initialize(snapshot)
        storage.initialize(destination)
        with closing(storage.connect(snapshot)) as source, closing(storage.connect(destination)) as target, target:
            if source.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("The backup contains inconsistent references.")
            storage.begin_write(target)
            if target.execute("SELECT last_id FROM analysis_sequence WHERE id = 1").fetchone()[0] or any(
                target.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in IMPORT_TABLES
            ):
                raise ValueError("The PostgreSQL database already contains records. Import requires an unused database.")
            for table in IMPORT_TABLES:
                rows = source.execute(f"SELECT * FROM {table}")
                columns = [column[0] for column in rows.description]
                if table == "events":
                    rows = _event_rows(rows, columns)
                target.copy_rows(table, columns, rows)
            state = source.execute("""
                SELECT MAX(last_id, COALESCE((SELECT MAX(id) FROM analyses), 0))
                FROM analysis_sequence WHERE id = 1
            """).fetchone()[0]
            target.execute("UPDATE analysis_sequence SET last_id = ? WHERE id = 1", (state,))
            for table in IDENTITY_TABLES:
                statement = sql.SQL("""
                    SELECT setval(pg_get_serial_sequence(%s, 'id'),
                                  GREATEST(COALESCE(MAX(id), 1), 1), COUNT(*) > 0)
                    FROM {}
                """).format(sql.Identifier(table))
                target.connection.execute(statement, (table,))
            if storage.sole_admin_enabled(source):
                target.execute("""
                    CREATE UNIQUE INDEX accounts_sole_admin ON accounts (is_admin) WHERE is_admin = 1
                """)


def _event_rows(rows, columns):
    rule = columns.index("rule_flag")
    ml = columns.index("ml_flag")
    for row in rows:
        values = list(row)
        values[rule], values[ml] = bool(values[rule]), bool(values[ml])
        yield values


def main(argv=()):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sqlite-backup", type=Path, help="Copy a SQLite backup into an unused PostgreSQL database.")
    args = parser.parse_args(argv)
    database = database_location(runtime_directory())
    try:
        if args.sqlite_backup:
            copy_sqlite_backup(args.sqlite_backup, database)
            print("SQLite records imported. Users must sign in again.")
        else:
            if not is_postgres_url(database):
                database.parent.mkdir(parents=True, exist_ok=True)
            storage.initialize(database)
            print("Database schema is up to date.")
    except (ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from None


if __name__ == "__main__":
    main(sys.argv[1:])
