from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str | None = None):
    settings = get_settings()
    return create_engine(url or settings.database_url, pool_pre_ping=True, pool_size=10, max_overflow=20)


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, class_=Session)


engine = None
SessionLocal = None


def init_engine(url: str | None = None):
    global engine, SessionLocal
    engine = make_engine(url)
    SessionLocal = make_session_factory(engine)
    return engine


def get_session() -> Iterator[Session]:
    if SessionLocal is None:
        init_engine()
    assert SessionLocal is not None
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
