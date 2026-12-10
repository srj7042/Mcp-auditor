"""SQLAlchemy database engine and session management (SQLite default, PostgreSQL compatible)."""

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    """Declarative base for all MCP Auditor ORM models."""


def create_auditor_engine(database_url: str) -> Engine:
    """Create SQLAlchemy engine with SQLite foreign-key enforcement when applicable."""
    connect_args: dict[str, object] = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False

    engine = create_engine(database_url, connect_args=connect_args, future=True)

    if database_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
            cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


class DatabaseManager:
    """Manages database initialization and transactional sessions."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.engine = create_auditor_engine(database_url)
        self._session_factory = sessionmaker(
            bind=self.engine,
            autoflush=False,
            expire_on_commit=False,
            class_=Session,
        )

    def init_db(self) -> None:
        """Create tables if they do not exist and run lightweight SQLite column migrations."""
        import mcp_auditor.database.models  # noqa: F401

        Base.metadata.create_all(self.engine)
        if self.database_url.startswith("sqlite"):
            self._migrate_sqlite_columns()
            if self.database_url.startswith("sqlite:///"):
                from pathlib import Path

                db_file = Path(self.database_url.removeprefix("sqlite:///"))
                if db_file.is_file():
                    db_file.chmod(0o600)

    def _migrate_sqlite_columns(self) -> None:
        """Add new columns to existing SQLite tables without losing data."""
        migrations = {
            "fix_approvals": [
                ("patch_sha256", "VARCHAR(64)"),
                ("file_sha256", "VARCHAR(64)"),
                ("resolved_path", "TEXT"),
                ("expires_at", "DATETIME"),
                ("consumed_at", "DATETIME"),
                ("pending_code", "VARCHAR(16)"),
            ],
            "remediation_actions": [
                ("patched_file_sha256", "VARCHAR(64)"),
                ("backup_sha256", "VARCHAR(64)"),
            ],
            "test_execution_approvals": [
                ("command_json", "JSON"),
                ("command_sha256", "VARCHAR(64)"),
                ("resolved_root", "TEXT"),
                ("expires_at", "DATETIME"),
                ("consumed_at", "DATETIME"),
            ],
        }
        with self.engine.begin() as conn:
            for table, cols in migrations.items():
                existing = {
                    row[1]
                    for row in conn.exec_driver_sql(f"PRAGMA table_info({table})").fetchall()  # noqa: S608
                }
                for col_name, col_type in cols:
                    if col_name not in existing:
                        conn.exec_driver_sql(
                            f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}"
                        )

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Provide a transactional scope around a series of operations."""
        sess = self._session_factory()
        try:
            yield sess
            sess.commit()
        except Exception:
            sess.rollback()
            raise
        finally:
            sess.close()
