from datetime import datetime
from datetime import UTC

import click
from flask import Flask
from flask import stream_with_context
from flask.theater_time import business_time
from flask.theater_time import business_time_option
from flask.theater_time import BusinessTime
from flask.theater_time import get_business_date
from flask.theater_time import init_theater_time
from flask.theater_time import pop_business_time
from flask.theater_time import push_business_time

FIXED_NOW = datetime(2026, 1, 1, 2, 30, tzinfo=UTC)


def create_app(timezone: str) -> Flask:
    app = Flask(__name__)
    app.config["THEATER_TIMEZONE"] = timezone
    app.config["THEATER_NOW"] = FIXED_NOW
    init_theater_time(app)

    @app.route("/stream-business-date")
    def stream_business_date():
        original_date = get_business_date().isoformat()

        @stream_with_context
        def generate():
            yield original_date
            yield get_business_date().isoformat()

        return app.response_class(generate(), mimetype="text/plain")

    return app


def test_http_uses_each_apps_configured_timezone() -> None:
    shanghai_app = create_app("Asia/Shanghai")
    los_angeles_app = create_app("America/Los_Angeles")

    shanghai_response = shanghai_app.test_client().get("/business-date")
    los_angeles_response = los_angeles_app.test_client().get("/business-date")

    assert shanghai_response.json == {
        "business_date": "2026-01-01",
        "timezone": "Asia/Shanghai",
    }
    assert los_angeles_response.json == {
        "business_date": "2025-12-31",
        "timezone": "America/Los_Angeles",
    }


def test_cli_requires_explicit_timezone() -> None:
    app = create_app("UTC")
    runner = app.test_cli_runner()

    result = runner.invoke(args=["settlement-date"])

    assert result.exit_code != 0
    assert "Missing option '--timezone'" in result.output


def test_cli_uses_explicit_timezone_with_fixed_time() -> None:
    app = create_app("UTC")
    runner = app.test_cli_runner()

    result = runner.invoke(
        args=[
            "settlement-date",
            "--timezone",
            "America/Los_Angeles",
            "--now",
            "2026-01-01T02:30:00",
        ]
    )

    assert result.exit_code == 0, result.output
    assert result.output == "2025-12-31\n"


def test_cli_rejects_aware_fixed_time() -> None:
    app = create_app("UTC")

    result = app.test_cli_runner().invoke(
        args=[
            "settlement-date",
            "--timezone",
            "UTC",
            "--now",
            "2026-01-01T02:30:00+00:00",
        ]
    )

    assert result.exit_code != 0
    assert "does not match the formats" in result.output


def test_stream_with_context_keeps_business_date_until_finished() -> None:
    app = create_app("Asia/Shanghai")

    response = app.test_client().get("/stream-business-date")
    assert response.data.decode() == "2026-01-012026-01-01"


def test_same_utc_moment_has_three_explicit_business_dates() -> None:
    shanghai_app = create_app("Asia/Shanghai")
    los_angeles_app = create_app("America/Los_Angeles")
    cli_app = create_app("UTC")

    shanghai_date = shanghai_app.test_client().get("/business-date").json[
        "business_date"
    ]
    los_angeles_date = los_angeles_app.test_client().get("/business-date").json[
        "business_date"
    ]

    cli_result = cli_app.test_cli_runner().invoke(
        args=[
            "settlement-date",
            "--timezone",
            "Pacific/Auckland",
            "--now",
            "2026-01-01T02:30:00",
        ]
    )

    assert (shanghai_date, los_angeles_date, cli_result.output.strip()) == (
        "2026-01-01",
        "2025-12-31",
        "2026-01-01",
    )


def test_click_command_uses_injected_business_time() -> None:
    app = create_app("UTC")

    @app.cli.command("custom-settlement")
    @business_time_option
    def custom_settlement() -> None:
        click.echo(get_business_date().isoformat())

    result = app.test_cli_runner().invoke(
        args=[
            "custom-settlement",
            "--timezone",
            "America/Los_Angeles",
            "--now",
            "2026-01-01T02:30:00",
        ]
    )

    assert result.exit_code == 0, result.output
    assert result.output == "2025-12-31\n"


def test_business_time_context_is_restored_after_use() -> None:
    token = push_business_time("UTC", now=FIXED_NOW)

    with business_time("America/Los_Angeles", now=FIXED_NOW):
        current = get_business_date()

    assert current.isoformat() == "2025-12-31"
    assert get_business_date().isoformat() == "2026-01-01"
    pop_business_time(token)


def test_business_time_stores_utc_and_configured_timezone() -> None:
    current = BusinessTime("America/Los_Angeles", now=FIXED_NOW)

    assert current.now == FIXED_NOW
    assert str(current.timezone) == "America/Los_Angeles"
    assert current.business_date.isoformat() == "2025-12-31"


def test_http_accepts_iso_string_fixed_time() -> None:
    app = create_app("America/Los_Angeles")
    app.config["THEATER_NOW"] = "2026-01-01T02:30:00"

    response = app.test_client().get("/business-date")

    assert response.json["business_date"] == "2025-12-31"
