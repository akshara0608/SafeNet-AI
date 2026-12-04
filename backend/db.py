"""
SafeNet-AI database access

Uses PostgreSQL when DATABASE_URL is set (postgres:// or postgresql://),
otherwise a local SQLite file (backend/safenet.db, or SAFENET_DB_PATH).

Queries are written once with "?" placeholders; they are converted to
"%s" for PostgreSQL. Rows come back as plain dicts.

One connection is kept per process (per Vercel function instance) and
guarded by a lock. A connection dropped while an instance was idle or
frozen is reopened on the next call. On Vercel, use Supabase's
Transaction pooler (port 6543), which suits many short-lived instances.
"""

import logging
import os
import sqlite3
import threading


DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
IS_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))

SQLITE_PATH = os.environ.get("SAFENET_DB_PATH") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "safenet.db"
)

_lock = threading.RLock()
_conn = None
_logger = logging.getLogger(__name__)

if IS_POSTGRES:
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from psycopg.rows import dict_row


class IntegrityError(Exception):
    """Raised for unique/foreign key violations on either backend."""


def _postgres_options():
    """
    Extra connection options for hosted PostgreSQL (e.g. Supabase):
    - prepare_threshold=None: psycopg otherwise turns repeated queries
      into server-side prepared statements, which break behind a
      transaction-mode connection pooler (Supabase port 6543).
    - sslmode=require for any non-local host whose URL does not set
      sslmode, so credentials never travel unencrypted.
    """

    options = {"prepare_threshold": None}
    info = conninfo_to_dict(DATABASE_URL)
    host = info.get("host", "")
    local = not host or host.startswith("/") or host in ("localhost", "127.0.0.1", "::1")

    if "sslmode" not in info and not local:
        options["sslmode"] = "require"

    return options


def _open():
    if IS_POSTGRES:
        return psycopg.connect(
            DATABASE_URL, row_factory=dict_row, autocommit=False,
            connect_timeout=15, **_postgres_options()
        )

    conn = sqlite3.connect(SQLITE_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _connection():
    global _conn

    if _conn is None or (IS_POSTGRES and _conn.closed):
        _conn = _open()

    return _conn


def _sql(query):
    return query.replace("?", "%s") if IS_POSTGRES else query


def _run(query, params, fetch):
    global _conn

    with _lock:
        for attempt in (1, 2):
            conn = _connection()

            try:
                cur = conn.execute(_sql(query), tuple(params))

                if fetch == "one":
                    row = cur.fetchone()
                    result = dict(row) if row is not None else None
                elif fetch == "all":
                    result = [dict(r) for r in cur.fetchall()]
                else:
                    result = cur.rowcount

                conn.commit()
                return result

            except sqlite3.IntegrityError as e:
                conn.rollback()
                raise IntegrityError(str(e)) from e

            except Exception as e:
                if IS_POSTGRES and isinstance(e, psycopg.IntegrityError):
                    conn.rollback()
                    raise IntegrityError(str(e)) from e

                if IS_POSTGRES and isinstance(e, psycopg.OperationalError) \
                        and attempt == 1:
                    _logger.warning("Database connection lost, reconnecting: %s", e)
                    try:
                        conn.close()
                    except Exception:
                        pass
                    _conn = None
                    continue

                try:
                    conn.rollback()
                except Exception:
                    pass
                raise


def execute(query, params=()):
    """Run a statement. Returns the affected row count."""
    return _run(query, params, None)


def fetchone(query, params=()):
    return _run(query, params, "one")


def fetchall(query, params=()):
    return _run(query, params, "all")


def table_columns(table):
    """Column names of a table, or an empty set if it does not exist."""

    if IS_POSTGRES:
        rows = fetchall(
            "SELECT column_name AS name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = ?",
            (table,)
        )
    else:
        rows = fetchall(f"PRAGMA table_info({table})")

    return {r["name"] for r in rows}


def id_column():
    """Auto-increment primary key definition for the active backend."""

    if IS_POSTGRES:
        return "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"

    return "id INTEGER PRIMARY KEY AUTOINCREMENT"


def backend_name():
    return "postgresql" if IS_POSTGRES else "sqlite"
