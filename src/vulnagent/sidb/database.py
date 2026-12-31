"""Engine and session management for the information system database."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from vulnagent.config import get_settings
from vulnagent.sidb.models import Base

_engine: Engine | None = None
_SessionFactory: sessionmaker[Session] | None = None


def _configure_sqlite(engine: Engine) -> None:
    """Enable foreign-key enforcement, which SQLite leaves off by default."""

    @event.listens_for(engine, "connect")
    def _set_pragma(dbapi_connection, _):  # type: ignore[no-untyped-def]
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def get_engine(url: str | None = None, echo: bool | None = None) -> Engine:
    """Return the process-wide engine, creating it on first use."""
    global _engine, _SessionFactory
    if _engine is not None and url is None:
        return _engine

    settings = get_settings()
    db_url = url or settings.database.url
    db_echo = settings.database.echo if echo is None else echo

    if db_url.startswith("sqlite:///"):
        Path(db_url.removeprefix("sqlite:///")).parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(db_url, echo=db_echo, future=True)
    if engine.dialect.name == "sqlite":
        _configure_sqlite(engine)

    if url is None:
        _engine = engine
        _SessionFactory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    return engine


def get_session_factory() -> sessionmaker[Session]:
    if _SessionFactory is None:
        get_engine()
    assert _SessionFactory is not None
    return _SessionFactory


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope: commit on success, roll back on any exception."""
    session = get_session_factory()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def create_schema(engine: Engine | None = None) -> None:
    Base.metadata.create_all(engine or get_engine())


def drop_schema(engine: Engine | None = None) -> None:
    Base.metadata.drop_all(engine or get_engine())


#: Tables that hold the state of the business process. Everything else -
#: ``agent_run``, ``agent_step``, ``audit_log`` - is the observability record of the
#: agent, and survives a reseed on purpose: wiping it would destroy the cost and
#: reliability history that the functional test campaign is measuring.
BUSINESS_TABLES = (
    "remediation_action",
    "risk_assessment",
    "finding",
    "shield_catalog",
    "vulnerability",
    "asset",
    "owner_group",
    "business_service",
)


def reset_business_data(engine: Engine | None = None) -> None:
    """Empty the business tables, in dependency order, keeping the agent history."""
    engine = engine or get_engine()
    Base.metadata.create_all(engine)
    with engine.begin() as connection:
        for table_name in BUSINESS_TABLES:
            table = Base.metadata.tables.get(table_name)
            if table is not None:
                connection.execute(table.delete())


def reset_engine() -> None:
    """Drop cached engine/session factory. Used by the test suite."""
    global _engine, _SessionFactory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionFactory = None
