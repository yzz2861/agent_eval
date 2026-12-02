from __future__ import annotations

import typing as t
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import date
from datetime import datetime
from datetime import tzinfo
from datetime import UTC
from functools import wraps
from zoneinfo import ZoneInfo

import click

from flask import current_app
from flask import Flask
from flask import has_app_context

if t.TYPE_CHECKING:
    from collections.abc import Iterator


_cv_business_time: ContextVar[BusinessTime | None] = ContextVar(
    "flask.theater_business_time", default=None
)


class BusinessTime:
    """An explicitly configured point in time and the timezone for a venue."""

    def __init__(
        self,
        timezone: str | tzinfo,
        *, now: datetime | None = None,
    ) -> None:
        self.timezone = _as_timezone(timezone)
        self.now = _as_utc(now)

    @property
    def business_date(self) -> date:
        return self.now.astimezone(self.timezone).date()


def _as_timezone(value: str | tzinfo) -> tzinfo:
    if isinstance(value, str):
        return ZoneInfo(value)

    return value


def _as_utc(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(UTC)

    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)

    return value.astimezone(UTC)


def _configured_timezone() -> tzinfo:
    return _as_timezone(current_app.config["THEATER_TIMEZONE"])


def _configured_now() -> datetime | None:
    value = current_app.config.get("THEATER_NOW")

    if value is None:
        return None

    if isinstance(value, str):
        return datetime.fromisoformat(value)

    return value


def push_business_time(
    timezone: str | tzinfo,
    *, now: datetime | None = None,
) -> t.Any:
    """Push a business time onto the current context."""
    business_time = BusinessTime(timezone, now=now)
    return _cv_business_time.set(business_time)


def pop_business_time(token: t.Any) -> None:
    """Remove a business time pushed with :func:`push_business_time`."""
    _cv_business_time.reset(token)


@contextmanager
def business_time(
    timezone: str | tzinfo,
    *, now: datetime | None = None,
) -> Iterator[BusinessTime]:
    """Temporarily make an explicit business time the active context."""
    token = push_business_time(timezone, now=now)

    try:
        yield get_business_time()
    finally:
        pop_business_time(token)


def get_business_time() -> BusinessTime:
    """Get the active business time, creating it from the current activity."""
    business_time = _cv_business_time.get(None)

    if business_time is not None:
        return business_time

    if not has_app_context():
        raise RuntimeError("Working outside of a business time context.")

    return BusinessTime(_configured_timezone(), now=_configured_now())


def get_business_date() -> date:
    """Get the venue's current business date."""
    return get_business_time().business_date


def business_time_option(f: t.Callable[..., t.Any]) -> t.Callable[..., t.Any]:
    """Add the explicit CLI timezone selection required by a command."""

    @click.option(
        "--timezone",
        required=True,
        help="The venue timezone used to calculate the business date.",
    )
    @click.option(
        "--now", type=click.DateTime(), help="UTC time for testing, without an offset."
    )
    @wraps(f)
    def wrapper(
        timezone: str, now: datetime | None, *args: t.Any, **kwargs: t.Any
    ) -> t.Any:
        with business_time(timezone, now=now):
            return f(*args, **kwargs)

    return wrapper


def init_theater_time(app: Flask) -> None:
    """Register HTTP and CLI entry points for theater business time."""
    app.config.setdefault("THEATER_TIMEZONE", "UTC")
    app.config.setdefault("THEATER_NOW", None)

    @app.route("/business-date")
    def business_date_view() -> dict[str, str]:
        current = get_business_time()
        return {
            "business_date": current.business_date.isoformat(),
            "timezone": str(current.timezone),
        }

    @app.cli.command("settlement-date")
    @business_time_option
    def settlement_date_command() -> None:
        click.echo(get_business_date().isoformat())
