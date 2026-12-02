"""Database factory that wires the transition UDFs into Peewee SQLite."""

from __future__ import annotations

from typing import Any

from peewee import SqliteDatabase

from .fields import install_reading_udfs


def create_sqlite_database(path: str = ":memory:", **kwargs: Any) -> SqliteDatabase:
    """Create a :class:`~peewee.SqliteDatabase` with reading UDFs installed.

    Peewee loads registered functions onto every new connection (including
    connections opened after the fact), so the custom field expression and
    the expression indexes keep working for the whole process lifetime.
    """
    database = SqliteDatabase(path, **kwargs)
    install_reading_udfs(database)
    return database
