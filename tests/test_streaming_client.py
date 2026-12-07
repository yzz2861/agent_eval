"""Event-driven streaming support for the test client.

These tests drive a real WSGI request through FlaskClient.stream one
event at a time: the initial response, individual next chunks, and an
explicit close that simulates the client disconnecting before the
stream finished. They also chain two clients of the same app across two
blueprints, one of which fails midway, and check the teardown events,
visible session, and file handles at stop time.
"""

from __future__ import annotations

import pytest

import flask
from flask import Blueprint
from flask import Flask
from flask import session
from flask.testing import FlaskStreamResponse


def build_workbench_app(tmp_path):
    """Build the workbench app used by the streaming lifecycle scenario.

    The orders blueprint streams a work order record. The record is
    registered (and its file written) only after the first segment has
    been produced. The incidents blueprint streams a response that raises
    after its first segment, and also has a route that fails during
    dispatch.
    """
    app = Flask("stream_lifecycle_workbench")
    app.config.update(TESTING=True, SECRET_KEY="stream-lifecycle-secret")

    events: list[tuple[str, object]] = []
    handles: dict[str, object] = {}
    registered: set[str] = set()

    orders = Blueprint("orders", __name__, url_prefix="/orders")
    incidents = Blueprint("incidents", __name__, url_prefix="/incidents")

    @app.teardown_request
    def app_request_teardown(exc):
        events.append(
            ("app.request_teardown", type(exc).__name__ if exc is not None else None)
        )

    @app.teardown_appcontext
    def app_appcontext_teardown(exc):
        events.append(
            ("app.appcontext_teardown", type(exc).__name__ if exc is not None else None)
        )

    @orders.teardown_request
    def orders_teardown(exc):
        events.append(
            ("orders.teardown_request", type(exc).__name__ if exc is not None else None)
        )

    @incidents.teardown_request
    def incidents_teardown(exc):
        events.append(
            (
                "incidents.teardown_request",
                type(exc).__name__ if exc is not None else None,
            )
        )

    def open_record(name):
        path = tmp_path / f"{name}.log"
        handle = path.open("w", encoding="utf-8")
        handles[name] = handle
        return path, handle

    @orders.route("/stream/<order_id>")
    def order_stream(order_id):
        session["client"] = "orders"
        session["order_id"] = order_id

        def generate():
            _, handle = open_record(f"order-{order_id}")
            try:
                events.append(("orders.view", "first-segment"))
                yield f"first:{order_id}\n".encode()

                # The temporary work order is registered after the first
                # segment has been delivered, so a disconnect between the
                # segments still leaves the registration side effect.
                events.append(("orders.view", "register-work-order"))
                registered.add(order_id)
                handle.write(f"work order {order_id} registered\n")
                handle.flush()
                session["phase"] = "registered"

                events.append(("orders.view", "second-segment"))
                yield f"second:{order_id}\n".encode()
                events.append(("orders.view", "completed"))
            finally:
                events.append(("orders.view", "close-file"))
                handle.close()

        return app.response_class(generate(), mimetype="text/plain")

    @incidents.route("/stream/<incident_id>")
    def incident_stream(incident_id):
        session["client"] = "incidents"
        session["incident_id"] = incident_id

        def generate():
            _, handle = open_record(f"incident-{incident_id}")
            try:
                events.append(("incidents.view", "first-segment"))
                yield b"incident-first\n"
                events.append(("incidents.view", "failure"))
                raise RuntimeError(f"cross-blueprint failure {incident_id}")
            finally:
                events.append(("incidents.view", "close-file"))
                handle.close()

        return app.response_class(generate(), mimetype="text/plain")

    @incidents.route("/boom")
    def incident_boom():
        raise RuntimeError("dispatch failure in incidents blueprint")

    app.register_blueprint(orders)
    app.register_blueprint(incidents)

    return app, events, handles, registered


def test_stream_returns_headers_before_advancing_body(tmp_path):
    app, events, _, _ = build_workbench_app(tmp_path)
    client = app.test_client()

    stream = client.stream("/orders/stream/A1")

    assert isinstance(stream, FlaskStreamResponse)
    assert stream.status_code == 200
    assert stream.headers["Content-Type"] == "text/plain; charset=utf-8"
    # The WSGI app has run and sent headers, but no body chunk has been
    # pulled and the context teardown has not run.
    assert events == []
    assert flask.has_request_context()
    # The preserved request scope exposes the session set by the view.
    assert session["order_id"] == "A1"

    stream.close()

    assert not flask.has_request_context()


def test_stream_next_advances_one_event_at_a_time(tmp_path):
    app, events, handles, registered = build_workbench_app(tmp_path)
    client = app.test_client()
    stream = client.stream("/orders/stream/A2")

    assert next(stream) == b"first:A2\n"
    handle = handles["order-A2"]
    assert ("orders.view", "first-segment") in events
    # Registration happens only after the first segment is consumed.
    assert "A2" not in registered
    assert not handle.closed

    assert next(stream) == b"second:A2\n"
    assert "A2" in registered
    assert ("orders.view", "register-work-order") in events
    assert session["phase"] == "registered"
    assert not handle.closed

    # Active close before the generator reaches its natural end acts as a
    # client disconnect: the generator finalizes and the context tears down.
    stream.close()

    assert handle.closed
    assert ("orders.view", "close-file") in events
    assert events[-3:] == [
        ("orders.teardown_request", None),
        ("app.request_teardown", None),
        ("app.appcontext_teardown", None),
    ]

    # Closing again is a no-op for the lifecycle.
    stream.close()
    assert sum("teardown" in name for name, _ in events) == 3


def test_stream_exhaustion_runs_teardown_once(tmp_path):
    app, events, handles, _ = build_workbench_app(tmp_path)
    client = app.test_client()
    stream = client.stream("/orders/stream/EX1")

    assert list(stream) == [b"first:EX1\n", b"second:EX1\n"]

    assert handles["order-EX1"].closed
    assert events[-3:] == [
        ("orders.teardown_request", None),
        ("app.request_teardown", None),
        ("app.appcontext_teardown", None),
    ]

    stream.close()
    assert sum("teardown" in name for name, _ in events) == 3
    assert not flask.has_request_context()


def test_stream_context_manager_closes_on_exit(tmp_path):
    app, events, handles, _ = build_workbench_app(tmp_path)
    client = app.test_client()

    with client.stream("/orders/stream/CM1") as stream:
        assert stream.status_code == 200
        assert next(stream) == b"first:CM1\n"
        handle = handles["order-CM1"]
        assert not handle.closed

    assert handle.closed
    assert events[-1] == ("app.appcontext_teardown", None)
    assert not flask.has_request_context()


def test_stream_mid_stream_exception_reaches_teardown(tmp_path):
    app, events, handles, _ = build_workbench_app(tmp_path)
    client = app.test_client()
    stream = client.stream("/incidents/stream/INC1")

    assert stream.status_code == 200
    assert next(stream) == b"incident-first\n"
    handle = handles["incident-INC1"]
    assert not handle.closed

    with pytest.raises(RuntimeError, match="cross-blueprint failure INC1"):
        next(stream)

    # The generator's finally closed the record file while unwinding.
    assert handle.closed

    stream.close()

    assert events[-3:] == [
        ("incidents.teardown_request", "RuntimeError"),
        ("app.request_teardown", "RuntimeError"),
        ("app.appcontext_teardown", "RuntimeError"),
    ]
    assert not flask.has_request_context()


def test_stream_dispatch_exception_tears_down_immediately(tmp_path):
    app, events, _, _ = build_workbench_app(tmp_path)
    client = app.test_client()
    start = len(events)

    with pytest.raises(RuntimeError, match="dispatch failure in incidents"):
        client.stream("/incidents/boom")

    assert events[start:] == [
        ("incidents.teardown_request", "RuntimeError"),
        ("app.request_teardown", "RuntimeError"),
        ("app.appcontext_teardown", "RuntimeError"),
    ]
    assert not flask.has_request_context()


def test_two_clients_chain_cross_blueprint_lifecycle(tmp_path):
    app, events, handles, registered = build_workbench_app(tmp_path)
    client_a = app.test_client()
    client_b = app.test_client()

    # Client A drives the orders stream, registers the work order after the
    # first segment, then actively closes before completion.
    start_a = len(events)
    stream_a = client_a.stream("/orders/stream/WO-A")
    assert isinstance(stream_a, FlaskStreamResponse)
    assert stream_a.status_code == 200
    assert session["client"] == "orders"
    assert client_a.get_cookie("session", "localhost", "/") is not None

    assert next(stream_a) == b"first:WO-A\n"
    handle_a = handles["order-WO-A"]
    assert "WO-A" not in registered
    assert next(stream_a) == b"second:WO-A\n"
    assert "WO-A" in registered
    assert not handle_a.closed

    stream_a.close()  # client disconnect / stop

    assert handle_a.closed
    slice_a = events[start_a:]
    assert ("orders.view", "register-work-order") in slice_a
    assert ("orders.view", "close-file") in slice_a
    assert slice_a[-3:] == [
        ("orders.teardown_request", None),
        ("app.request_teardown", None),
        ("app.appcontext_teardown", None),
    ]
    assert not flask.has_request_context()

    # The registration reached disk and remains readable after the stop.
    record = tmp_path / "order-WO-A.log"
    assert record.exists()
    assert "work order WO-A registered" in record.read_text(encoding="utf-8")

    # Client B chains in against the other blueprint and fails mid-stream.
    start_b = len(events)
    stream_b = client_b.stream("/incidents/stream/INC-B")
    assert stream_b.status_code == 200
    assert session["client"] == "incidents"
    assert client_b.get_cookie("session", "localhost", "/") is not None

    assert next(stream_b) == b"incident-first\n"
    handle_b = handles["incident-INC-B"]
    assert not handle_b.closed

    with pytest.raises(RuntimeError, match="cross-blueprint failure INC-B"):
        next(stream_b)

    assert handle_b.closed
    stream_b.close()

    slice_b = events[start_b:]
    assert ("incidents.view", "close-file") in slice_b
    assert slice_b[-3:] == [
        ("incidents.teardown_request", "RuntimeError"),
        ("app.request_teardown", "RuntimeError"),
        ("app.appcontext_teardown", "RuntimeError"),
    ]
    assert not flask.has_request_context()

    # The two clients keep independent session cookies and scopes.
    assert client_a.get_cookie("session", "localhost", "/") is not None
    assert client_b.get_cookie("session", "localhost", "/") is not None


def test_stream_inside_preserved_client_block(tmp_path):
    app, events, handles, _ = build_workbench_app(tmp_path)
    client = app.test_client()

    with client:
        stream = client.stream("/orders/stream/PV1")
        assert flask.has_request_context()
        assert next(stream) == b"first:PV1\n"
        handle = handles["order-PV1"]
        assert not handle.closed

        stream.close()

        # The stream-scoped context is torn down with the response even
        # though the client block is still open.
        assert handle.closed
        assert not flask.has_request_context()

    assert events[-1] == ("app.appcontext_teardown", None)
    assert not flask.has_app_context()


def test_stream_iter_encoded_yields_bytes(tmp_path):
    app, _, _, _ = build_workbench_app(tmp_path)
    client = app.test_client()
    stream = client.stream("/orders/stream/IT1")

    chunks = list(stream.iter_encoded())

    assert chunks == [b"first:IT1\n", b"second:IT1\n"]
    stream.close()
