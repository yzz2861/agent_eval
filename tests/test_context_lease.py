from __future__ import annotations

import flask
import pytest
from flask.globals import app_ctx


class Connection:
    def __init__(self, name: str, events: list[str]) -> None:
        self.name = name
        self.events = events

    def close(self) -> None:
        self.events.append(f"close:{self.name}")


def test_lease_transfers_only_selected_resources(app):
    events: list[str] = []

    with app.app_context() as ctx:
        first = ctx.add_resource(Connection("first", events))
        ctx.add_resource(Connection("second", events))
        lease = ctx.lease(first)

        assert ctx.is_leased(first)
        assert ctx.is_leased("first")
        assert not ctx.is_leased("second")

    assert events == ["close:second"]
    lease.release()
    assert events == ["close:second", "close:first"]


def test_lease_can_outlive_context(app):
    events: list[str] = []
    ctx = app.app_context()
    ctx.push()
    connection = ctx.add_resource(Connection("db", events), key="db")
    lease = ctx.lease("db")
    ctx.pop()

    assert connection is lease["db"]
    assert events == []

    lease.release()
    assert events == ["close:db"]
    lease.release()
    assert events == ["close:db"]


def test_lease_release_order_and_deferred_cleanup(app):
    events: list[str] = []
    conn_a = Connection("a", events)
    conn_b = Connection("b", events)

    with app.app_context() as ctx:
        flask.g.marker = "still-active"
        lease = ctx.lease({"a": conn_a, "b": conn_b})
        lease.defer(
            lambda: events.append(f"cleanup:{flask.g.marker}:{ctx.is_leased(conn_a)}")
        )
        lease.release()

    assert events == ["close:b", "close:a", "cleanup:still-active:True"]


def test_stream_generator_error_close_order(app):
    events: list[str] = []

    @app.teardown_appcontext
    def teardown(error):
        events.append(f"teardown:{type(error).__name__ if error else None}")

    def generate():
        try:
            yield "one"
            raise ValueError("stream failed")
        finally:
            events.append("generator-finally")

    ctx = app.test_request_context()
    ctx.push()
    connection = ctx.add_resource(Connection("stream", events))
    lease = ctx.lease(connection)
    stream = flask.stream_with_context(generate(), lease=lease)

    # The parent context can pop while the response body is still pending.
    ctx.pop()

    with pytest.raises(ValueError, match="stream failed"):
        list(stream)

    assert events == [
        "generator-finally",
        "close:stream",
        "teardown:ValueError",
    ]


def test_stream_client_close_order(app, client):
    events: list[str] = []

    @app.teardown_appcontext
    def teardown(error):
        events.append("teardown")

    @app.get("/")
    def index():
        ctx = app_ctx._get_current_object()
        connection = ctx.add_resource(Connection("client", events))
        flask.g.marker = "still-active"

        def generate():
            try:
                yield "one"
                yield "two"
            finally:
                events.append("generator-finally")

        lease = ctx.lease(connection)
        lease.defer(lambda: events.append(f"cleanup:{flask.g.marker}"))
        return flask.Response(flask.stream_with_context(generate(), lease=lease))

    response = client.get("/")
    response.close()

    assert events == [
        "generator-finally",
        "close:client",
        "cleanup:still-active",
        "teardown",
    ]


def test_two_streams_release_independently(app, client):
    events: list[str] = []

    @app.get("/<name>")
    def index(name):
        ctx = app_ctx._get_current_object()
        ctx.add_resource(Connection(name, events), key=name)

        def generate():
            for index in range(3):
                events.append(f"yield:{name}:{index}")
                yield f"{name}-{index}"

        lease = ctx.lease(name)
        return flask.Response(flask.stream_with_context(generate(), lease=lease))

    first = client.get("/first")
    second = client.get("/second")
    first_iter = iter(first.response)
    second_iter = iter(second.response)

    assert next(first_iter) == b"first-0"
    assert next(first_iter) == b"first-1"
    assert list(second_iter) == [b"second-0", b"second-1", b"second-2"]

    assert "close:second" in events
    assert "close:first" not in events

    assert next(first_iter) == b"first-2"

    with pytest.raises(StopIteration):
        next(first_iter)

    assert events.index("close:second") < events.index("close:first")


def test_two_streams_share_context_but_not_lease(app):
    events: list[str] = []
    ctx = app.app_context()
    ctx.push()
    first_lease = ctx.lease(ctx.add_resource(Connection("first", events)))
    second_lease = ctx.lease(ctx.add_resource(Connection("second", events)))

    def generate(name):
        for index in range(3):
            yield f"{name}-{index}"

    first = flask.stream_with_context(generate("first"), lease=first_lease)
    second = flask.stream_with_context(generate("second"), lease=second_lease)

    assert next(first) == "first-0"
    assert next(first) == "first-1"
    assert list(second) == ["second-0", "second-1", "second-2"]

    # Ending the second stream closes only its own connection.
    assert events == ["close:second"]

    assert next(first) == "first-2"
    first.close()
    ctx.pop()

    assert events == ["close:second", "close:first"]


def test_leased_g_resource_is_not_released_by_teardown(app):
    events: list[str] = []

    @app.teardown_appcontext
    def teardown(error):
        connection = flask.g.pop("db", None)

        if connection is not None and not app_ctx._get_current_object().is_leased(
            connection
        ):
            connection.close()

        events.append("teardown")

    with app.app_context() as ctx:
        flask.g.db = Connection("g", events)
        lease = ctx.lease("db")

    assert events == ["teardown"]
    lease.release()
    assert events == ["teardown", "close:g"]
